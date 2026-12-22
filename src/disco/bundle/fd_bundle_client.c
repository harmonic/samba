/* fd_bundle_client.c steps gRPC related tasks. */

#define _GNU_SOURCE /* SOL_TCP */
#include "fd_bundle_auth.h"
#include "fd_bundle_tile_private.h"
#include "fd_bundle_tile.h"
#include "proto/block.pb.h"
#include "proto/block_engine.pb.h"
#include "proto/bundle.pb.h"
#include "proto/packet.pb.h"
#include "../waker/fd_waker.h"
#include "proto/tpu.pb.h"
#include "../fd_txn_m.h"
#include "../../waltz/h2/fd_h2_conn.h"
#include "../../waltz/http/fd_url.h" /* fd_url_unescape */
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/ed25519/fd_x25519.h"
#include "../../third_party/nanopb/pb_decode.h"
#include "../../util/net/fd_ip4.h"

#include <fcntl.h>
#include <errno.h>
#include <unistd.h> /* close */
#include <poll.h> /* poll */
#include <sys/epoll.h>
#include <sys/socket.h> /* socket */
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

#define FD_BUNDLE_CLIENT_REQUEST_TIMEOUT ((long)8e9) /* 8 seconds */
#define FD_BUNDLE_CONN_TIMEOUT_NS        ((long)3e9) /* TCP connect plus TLS and HTTP/2 setup */


/* Forward declarations for harmonic block handlers */
static void fd_bundle_client_handle_block( fd_bundle_tile_t * ctx, pb_istream_t * istream );

__attribute__((weak)) long
fd_bundle_now( fd_bundle_tile_t const * ctx ) {
  return fd_clock_tile_now( ctx->clock );
}

/* fd_harmonic_block_lose drops the rest of our current block and has
   pack fall back now instead of at the slot's midpoint. */

static void
fd_harmonic_block_lose( fd_bundle_tile_t * ctx,
                        ulong              reason ) {
  ctx->harmonic_block_lost = 1;
  ctx->metrics.harmonic_block_lost_cnt[ reason ]++;
  fd_fseq_update( ctx->harmonic_lost_slot, ctx->harmonic_block_slot );
}

void
fd_bundle_client_reset( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( ctx->tcp_sock >= 0 ) ) {
    if( FD_UNLIKELY( 0!=close( ctx->tcp_sock ) ) ) {
      FD_LOG_ERR(( "close(tcp_sock=%i) failed (%i-%s)", ctx->tcp_sock, errno, fd_io_strerror( errno ) ));
    }
    ctx->tcp_sock = -1;
    ctx->tcp_sock_connected = 0;
    ctx->sock_in_epoll = 0;
    ctx->epoll_out_armed = 0;
  }
  ctx->defer_reset = 0;

  ctx->builder_info_avail       = 0;
  ctx->builder_info_wait        = 0;
  ctx->set_strategy_done        = 0;
  ctx->set_strategy_wait        = 0;
  ctx->set_jito_proxy_done      = 0;
  ctx->set_jito_proxy_wait      = 0;
  ctx->packet_subscription_live = 0;
  ctx->packet_subscription_wait = 0;
  ctx->bundle_subscription_live = 0;
  ctx->bundle_subscription_wait = 0;
  ctx->harmonic_block_subscription_live = 0;
  ctx->harmonic_block_subscription_wait = 0;
  ctx->metrics.harmonic_block_txn_drop_cnt[ FD_METRICS_ENUM_BLOCK_TXN_DROP_REASON_V_CONN_RESET_IDX ] += ctx->harmonic_pending_len-ctx->harmonic_publish_idx;
  ctx->harmonic_pending_len             = 0UL;
  ctx->harmonic_publish_idx             = 0UL;
  /* Once the engine may be streaming our block, a reset can lose part
     of it, and nothing tells us where a new stream would resume.  Drop
     the rest of the block and have pack fall back.
     leader_window_slot_end_ns is the end of harmonic_block_slot. */
  if( FD_UNLIKELY( ctx->harmonic_block_mode && !ctx->harmonic_block_lost &&
                   ctx->leader_window_inflight_slot==ctx->harmonic_block_slot &&
                   fd_bundle_now( ctx )<ctx->leader_window_slot_end_ns ) ) {
    FD_LOG_WARNING(( "HARMONIC: block engine connection reset during leader slot %lu, dropping the rest of its block", ctx->harmonic_block_slot ));
    fd_harmonic_block_lose( ctx, FD_METRICS_ENUM_BLOCK_LOST_REASON_V_CONN_RESET_IDX );
  }

  fd_memset( ctx->rtt, 0, sizeof(fd_rtt_estimate_t) );

  fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );

  fd_bundle_auther_reset( &ctx->auther );
  fd_grpc_client_reset( ctx->grpc_client );
}

static int
fd_bundle_client_do_connect( fd_bundle_tile_t const * ctx,
                             uint                     ip4_addr ) {
  struct sockaddr_in addr = {
    .sin_family      = AF_INET,
    .sin_addr.s_addr = ip4_addr,
    .sin_port        = fd_ushort_bswap( ctx->server_tcp_port )
  };
  int err = connect( ctx->tcp_sock, fd_type_pun_const( &addr ), sizeof(struct sockaddr_in) );
  /* FD_LIKELY is used here as EINPROGRESS is expected even to local tcp ports */
  if( FD_LIKELY( err==-1 ) ) {
    return errno;
  }
  return 0;
}

static int
fd_bundle_client_get_connect_result( fd_bundle_tile_t const * ctx ) {
  int so_err = 0;
  socklen_t so_err_sz = sizeof(so_err);
  if( FD_UNLIKELY( getsockopt( ctx->tcp_sock, SOL_SOCKET, SO_ERROR, &so_err, &so_err_sz )==-1 ) ) {
    return errno;
  }
  return so_err;
}

static void
fd_bundle_client_create_conn( fd_bundle_tile_t * ctx ) {
  fd_bundle_client_reset( ctx );

  /* FIXME IPv6 support */
  fd_addrinfo_t hints = {0};
  hints.ai_family = AF_INET;
  fd_addrinfo_t * res = NULL;
  uchar scratch[ 4096 ];
  void * pscratch = scratch;
  int err = fd_getaddrinfo( ctx->server_fqdn, &hints, &res, &pscratch, sizeof(scratch) );
  if( FD_UNLIKELY( err ) ) {
    FD_LOG_WARNING(( "fd_getaddrinfo `%s` failed (%d-%s)", ctx->server_fqdn, err, fd_gai_strerror( err ) ));
    fd_bundle_client_reset( ctx );
    ctx->metrics.transport_fail_cnt++;
    return;
  }
  uint const ip4_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
  ctx->server_ip4_addr = ip4_addr;

  int tcp_sock = socket( AF_INET, SOCK_STREAM|SOCK_CLOEXEC, 0 );
  if( FD_UNLIKELY( tcp_sock<0 ) ) {
    FD_LOG_ERR(( "socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  ctx->tcp_sock = tcp_sock;

  struct epoll_event ev = { .events = EPOLLIN|EPOLLOUT, .data.fd = tcp_sock };
  if( FD_UNLIKELY( -1==epoll_ctl( FD_WAKER_INNER_FD( ctx->waker_client_idx ), EPOLL_CTL_ADD, tcp_sock, &ev ) ) ) {
    FD_LOG_ERR(( "epoll_ctl(ADD,tcp_sock) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  ctx->sock_in_epoll   = 1;
  ctx->epoll_out_armed = 1;

  if( FD_UNLIKELY( 0!=setsockopt( tcp_sock, SOL_SOCKET, SO_RCVBUF, &ctx->so_rcvbuf, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_RCVBUF,%i) failed (%i-%s)", ctx->so_rcvbuf, errno, fd_io_strerror( errno ) ));
  }

  int tcp_nodelay = 1;
  if( FD_UNLIKELY( 0!=setsockopt( tcp_sock, SOL_TCP, TCP_NODELAY, &tcp_nodelay, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( fcntl( tcp_sock, F_SETFL, O_NONBLOCK )==-1 ) ) {
    FD_LOG_ERR(( "fcntl(tcp_sock,F_SETFL,O_NONBLOCK) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  char const * scheme = ctx->is_ssl ? "https" : "http";

  FD_LOG_INFO(( "Connecting to %s://" FD_IP4_ADDR_FMT ":%hu (%.*s)",
                scheme,
                FD_IP4_ADDR_FMT_ARGS( ip4_addr ), ctx->server_tcp_port,
                (int)ctx->server_sni_len, ctx->server_sni ));

  int connect_err = fd_bundle_client_do_connect( ctx, ip4_addr );
  /* FD_LIKELY as EINPROGRESS is expected */
  if( FD_LIKELY( connect_err ) ) {
    if( FD_UNLIKELY( connect_err!=EINPROGRESS ) ) {
      FD_LOG_WARNING(( "connect(tcp_sock," FD_IP4_ADDR_FMT ":%u) failed (%i-%s)",
                      FD_IP4_ADDR_FMT_ARGS( ip4_addr ), ctx->server_tcp_port,
                      connect_err, fd_io_strerror( connect_err ) ));
      fd_bundle_client_reset( ctx );
      ctx->metrics.transport_fail_cnt++;
      return;
    }
  }

  if( ctx->is_ssl ) {
    fd_tls_t * tls = ctx->tls;
    ulong sni_len = strlen( ctx->server_sni );
    fd_memcpy( tls->server_name, ctx->server_sni, sni_len );
    tls->server_name[ sni_len ] = '\0';
    tls->server_name_len = (ushort)sni_len;
    if( FD_UNLIKELY( !fd_rng_secure( tls->kex_private_key, 32UL ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
    fd_x25519_public( tls->kex_public_key, tls->kex_private_key );
    fd_tlsrec_conn_init( ctx->tls_conn, tls, 0 );
  }

  fd_grpc_client_reset( ctx->grpc_client );
  fd_keepalive_init( ctx->keepalive, ctx->rng, ctx->keepalive_interval, ctx->keepalive_interval, fd_bundle_now( ctx ) );
  ctx->conn_deadline = fd_bundle_now( ctx ) + FD_BUNDLE_CONN_TIMEOUT_NS;
}

static int
fd_bundle_client_drive_io( fd_bundle_tile_t * ctx,
                           long               now,
                           int *              charge_busy ) {
  if( ctx->is_ssl ) {
    return fd_grpc_client_rxtx_tls( ctx->grpc_client, ctx->tls_conn, ctx->tcp_sock, now, charge_busy );
  }

  return fd_grpc_client_rxtx_socket( ctx->grpc_client, ctx->tcp_sock, now, charge_busy );
}

static void
fd_bundle_client_request_builder_info( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return;

  block_engine_BlockBuilderFeeInfoRequest req = block_engine_BlockBuilderFeeInfoRequest_init_default;
  static char const path[] = "/block_engine.BlockEngineValidator/GetBlockBuilderFeeInfo";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo,
      &block_engine_BlockBuilderFeeInfoRequest_msg, &req,
      ctx->auther.access_token, ctx->auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->builder_info_wait = 1;
}

static void
fd_bundle_client_subscribe_packets( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return;

  block_engine_SubscribePacketsRequest req = block_engine_SubscribePacketsRequest_init_default;
  static char const path[] = "/block_engine.BlockEngineValidator/SubscribePackets";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets,
      &block_engine_SubscribePacketsRequest_msg, &req,
      ctx->auther.access_token, ctx->auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_HEADER,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->packet_subscription_wait = 1;
}

static void
fd_bundle_client_subscribe_bundles( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return;

  block_engine_SubscribeBundlesRequest req = block_engine_SubscribeBundlesRequest_init_default;
  static char const path[] = "/block_engine.BlockEngineValidator/SubscribeBundles";
  /* Harmonic: the Harmonic block engine serves bundles on SubscribeBundles2
     only, the Jito block engine on SubscribeBundles only */
  static char const path2[] = "/block_engine.BlockEngineValidator/SubscribeBundles2";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->grpc_client,
      ctx->harmonic_block_mode ? path2         : path,
      ctx->harmonic_block_mode ? sizeof(path2)-1 : sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles,
      &block_engine_SubscribeBundlesRequest_msg, &req,
      ctx->auther.access_token, ctx->auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_HEADER,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->bundle_subscription_wait = 1;
}

/* Subscribe to harmonic blocks: a stream of block.Block messages whose
   transactions carry explicit bundle boundaries. */
static void
fd_bundle_client_subscribe_blocks( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return;

  /* Include the version/commit_hash on the SubscribeBlocksRequest. */
  block_engine_SubscribeBlocksRequest req = block_engine_SubscribeBlocksRequest_init_default;
  fd_cstr_printf( req.version,     sizeof(req.version),     NULL, "%s", fd_version_cstr    );
  fd_cstr_printf( req.commit_hash, sizeof(req.commit_hash), NULL, "%s", fd_commit_ref_cstr );

  static char const path[] = "/block_engine.BlockEngineValidator/SubscribeBlocks2";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_SubscribeBlocks2,
      &block_engine_SubscribeBlocksRequest_msg, &req,
      ctx->auther.access_token, ctx->auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_HEADER,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->harmonic_block_subscription_wait = 1;
}

void
fd_bundle_client_send_ping( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( !ctx->grpc_client ) ) return; /* no client */
  fd_h2_conn_t * conn = fd_grpc_client_h2_conn( ctx->grpc_client );
  if( FD_UNLIKELY( !conn ) ) return; /* no conn */
  if( FD_UNLIKELY( conn->flags ) ) return; /* conn busy */
  fd_h2_rbuf_t * rbuf_tx = fd_grpc_client_rbuf_tx( ctx->grpc_client );

  if( FD_LIKELY( fd_h2_tx_ping( conn, rbuf_tx ) ) ) {
    long now = fd_bundle_now( ctx );
    fd_keepalive_tx( ctx->keepalive, ctx->rng, now );
    FD_LOG_DEBUG(( "Keepalive TX (deadline=+%gs)", (double)( ctx->keepalive->ts_deadline-now )/1e9 ));
  }
}

static void
fd_bundle_client_epoll_out( fd_bundle_tile_t * ctx,
                            int                want ) {
  if( FD_UNLIKELY( !ctx->sock_in_epoll ) ) return;
  if( FD_LIKELY( want==(int)ctx->epoll_out_armed ) ) return;
  struct epoll_event ev = { .events = EPOLLIN | (want ? EPOLLOUT : 0U), .data.fd = ctx->tcp_sock };
  if( FD_UNLIKELY( -1==epoll_ctl( FD_WAKER_INNER_FD( ctx->waker_client_idx ), EPOLL_CTL_MOD, ctx->tcp_sock, &ev ) ) )
    FD_LOG_ERR(( "epoll_ctl(MOD,tcp_sock) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  ctx->epoll_out_armed = !!want;
}

long
fd_bundle_client_next_deadline( fd_bundle_tile_t const * ctx,
                                long                     now ) {
  /* Connecting: completion/failure arrives as an EPOLLOUT/EPOLLERR
     event, or the setup times out. */
  if( FD_UNLIKELY( ctx->tcp_sock>=0 && !ctx->tcp_sock_connected ) ) return ctx->conn_deadline;

  /* Disconnected: next action is the reconnect attempt. */
  if( FD_UNLIKELY( ctx->tcp_sock<0 ) ) return fd_long_max( ctx->backoff_until, now );

  /* Decrypted TLS bytes buffered in the gRPC client do not make the fd
     readable: drain now or they wait for the next unrelated event.
     Except while TX is blocked: then they are held because the HTTP/2
     rings are full behind the parked send, and only the EPOLLOUT armed
     for that send can make progress. */
  if( FD_UNLIKELY( ctx->is_ssl &&
                   fd_grpc_client_tls_rx_pending( ctx->grpc_client ) &&
                   !fd_grpc_client_tls_tx_pending( ctx->grpc_client ) ) ) return now;

  long deadline = fd_grpc_client_next_deadline( ctx->grpc_client );
  if( FD_LIKELY( ctx->keepalive->interval ) )
    deadline = fd_long_min( deadline, ctx->keepalive->inflight ? ctx->keepalive->ts_deadline
                                                               : ctx->keepalive->ts_next_tx );
  if( FD_LIKELY( ctx->builder_info_avail & !ctx->builder_info_wait ) )
    deadline = fd_long_min( deadline, ctx->builder_info_valid_until );
  if( FD_LIKELY( ctx->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT ) )
    deadline = fd_long_min( deadline, fd_long_min( ctx->auther.refresh_at, ctx->auther.reauth_at ) );
  if( FD_UNLIKELY( ctx->backoff_until>now ) )
    deadline = fd_long_min( deadline, ctx->backoff_until );
  if( FD_UNLIKELY( !fd_grpc_client_is_connected( ctx->grpc_client ) ) )
    deadline = fd_long_min( deadline, ctx->conn_deadline );
  /* A queued leader window info goes out as soon as it can, and is
     dropped when its slot ends */
  if( FD_UNLIKELY( ctx->leader_window_pending ) )
    deadline = fd_long_min( deadline, ctx->harmonic_block_subscription_live ? now : ctx->leader_window_slot_end_ns );
  return deadline;
}

static void
fd_bundle_client_set_strategy( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return;

  block_engine_SetStrategyRequest req = block_engine_SetStrategyRequest_init_default;
  req.strategy = (block_engine_SchedulingStrategy)ctx->strategy;

  static char const path[] = "/block_engine.BlockEngineValidator/SetStrategy";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_SetStrategy,
      &block_engine_SetStrategyRequest_msg, &req,
      ctx->auther.access_token, ctx->auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->set_strategy_wait = 1;
  FD_LOG_INFO(( "Setting scheduling strategy: %s", fd_bundle_strategy_cstr( ctx->strategy ) ));
}

static void
fd_bundle_client_set_jito_proxy( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return;

  block_engine_SetJitoProxyRequest req = block_engine_SetJitoProxyRequest_init_default;
  req.enabled = ctx->jito_proxy;

  static char const path[] = "/block_engine.BlockEngineValidator/SetJitoProxy";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_SetJitoProxy,
      &block_engine_SetJitoProxyRequest_msg, &req,
      ctx->auther.access_token, ctx->auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->set_jito_proxy_wait = 1;
  FD_LOG_INFO(( "Setting Jito proxy: %s", ctx->jito_proxy ? "enabled" : "disabled" ));
}

void
fd_bundle_client_queue_leader_window_info( fd_bundle_tile_t * ctx,
                                           ulong              slot,
                                           long               slot_end_ns ) {
  if( FD_UNLIKELY( ctx->leader_window_pending ) ) {
    FD_LOG_WARNING(( "Leader window info for slot %lu was never sent (superseded by slot %lu)", ctx->leader_window_slot, slot ));
    ctx->metrics.leader_window_expired_cnt++;
  }
  ctx->leader_window_pending     = 1;
  ctx->leader_window_slot        = slot;
  ctx->leader_window_slot_end_ns = slot_end_ns;
}

void
fd_bundle_client_became_leader( fd_bundle_tile_t * ctx,
                                ulong              slot,
                                long               slot_end_ns ) {
  ctx->harmonic_block_slot = slot;
  ctx->harmonic_block_seq  = 0UL;
  ctx->harmonic_block_lost = 0;
  fd_bundle_client_queue_leader_window_info( ctx, slot, slot_end_ns );
  /* The engine only streams our block after the leader window info,
     which needs a live block stream.  Waiting for a reconnect would
     hold pack until the slot's midpoint, every slot of an outage. */
  if( FD_UNLIKELY( !ctx->harmonic_block_subscription_live ) ) {
    FD_LOG_WARNING(( "HARMONIC: block engine stream not live at leader slot %lu, falling back", slot ));
    ctx->leader_window_pending = 0;
    fd_harmonic_block_lose( ctx, FD_METRICS_ENUM_BLOCK_LOST_REASON_V_NOT_CONNECTED_IDX );
  }
}

ulong
fd_bundle_client_harmonic_publish( fd_bundle_tile_t *  ctx,
                                   fd_stem_context_t * stem,
                                   ulong               budget ) {
  ulong const start = ctx->harmonic_publish_idx;
  ulong       n     = start;
  while( n<ctx->harmonic_pending_len ) {
    ulong const id  = ctx->harmonic_staging[ n ].bundle_id;
    ulong       bsz = 0UL;
    while( n+bsz<ctx->harmonic_pending_len && ctx->harmonic_staging[ n+bsz ].bundle_id==id ) bsz++;
    if( FD_UNLIKELY( n-start+bsz>budget ) ) break;

    for( ulong i=0UL; i<bsz; i++ ) {
      fd_bundle_harmonic_staged_txn_t const * s = &ctx->harmonic_staging[ n+i ];

      fd_txn_m_t * txnm = fd_chunk_to_laddr( ctx->verify_out.mem, ctx->verify_out.chunk );
      *txnm = (fd_txn_m_t) {
        .reference_block_height = 0UL,
        .payload_sz             = s->payload_sz,
        .txn_t_sz               = 0U,
        .source_ipv4            = s->source_ipv4,
        .source_tpu             = FD_TXN_M_TPU_SOURCE_HARMONIC,
        .first_seen_nanos       = s->first_seen_nanos,
        .block_engine   = {
          .bundle_id        = s->bundle_id,
          .bundle_txn_cnt   = s->bundle_txn_cnt,
          .commission       = s->commission,
          .revert_protected = s->revert_protected,
        },
      };
      fd_memcpy( txnm->block_engine.commission_pubkey, s->commission_pubkey, 32UL );
      fd_memcpy( fd_txn_m_payload( txnm ), ctx->harmonic_payload+s->payload_off, s->payload_sz );

      ulong sz    = fd_txn_m_realized_footprint( txnm, 0, 0 );
      ulong tspub = (ulong)fd_frag_meta_ts_comp( fd_bundle_now( ctx ) );
      fd_stem_publish( stem, ctx->verify_out.idx, 1UL, ctx->verify_out.chunk, sz, 0UL, 0UL, tspub );
      ctx->verify_out.chunk = fd_dcache_compact_next( ctx->verify_out.chunk, sz, ctx->verify_out.chunk0, ctx->verify_out.wmark );

    }
    n += bsz;
  }
  ctx->harmonic_publish_idx = n;
  if( n==ctx->harmonic_pending_len ) {
    ctx->harmonic_pending_len = 0UL;
    ctx->harmonic_publish_idx = 0UL;
  }
  return n-start;
}

/* fd_bundle_client_send_leader_window_info sends the queued leader
   window info once the block subscription is live (the engine rejects
   it otherwise), or drops it once its slot has ended.  Returns 1 if a
   request was started. */

static int
fd_bundle_client_send_leader_window_info( fd_bundle_tile_t * ctx,
                                          long               now ) {
  if( FD_UNLIKELY( now>=ctx->leader_window_slot_end_ns ) ) {
    FD_LOG_WARNING(( "Leader window info for slot %lu was never sent (slot ended)", ctx->leader_window_slot ));
    ctx->metrics.leader_window_expired_cnt++;
    ctx->leader_window_pending = 0;
    return 0;
  }
  if( FD_UNLIKELY( !ctx->harmonic_block_subscription_live ) ) return 0;
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return 0;

  ulong slot             = ctx->leader_window_slot;
  long  end_timestamp_ns = ctx->leader_window_slot_end_ns;

  /* With end_timestamp set, start_timestamp is the send time and only
     measures latency */
  long start_timestamp_ns = fd_log_wallclock();
  block_engine_SubmitLeaderWindowInfoRequest req = block_engine_SubmitLeaderWindowInfoRequest_init_default;
  req.slot = slot;
  req.has_start_timestamp = 1;
  req.start_timestamp.seconds = start_timestamp_ns / (long)1e9;
  req.start_timestamp.nanos   = (int32_t)( start_timestamp_ns % (long)1e9 );
  req.has_end_timestamp = 1;
  req.end_timestamp.seconds = end_timestamp_ns / (long)1e9;
  req.end_timestamp.nanos   = (int32_t)( end_timestamp_ns % (long)1e9 );

  static char const path[] = "/block_engine.BlockEngineValidator/SubmitLeaderWindowInfo";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_SubmitLeaderWindowInfo,
      &block_engine_SubmitLeaderWindowInfoRequest_msg, &req,
      ctx->auther.access_token, ctx->auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return 0;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      start_timestamp_ns + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->leader_window_pending       = 0;
  ctx->leader_window_inflight_slot = slot;
  ctx->metrics.leader_window_submitted_cnt++;
  FD_LOG_INFO(( "Submitting leader window info for slot %lu", slot ));
  return 1;
}

int
fd_bundle_client_step_reconnect( fd_bundle_tile_t * ctx,
                                 long               now ) {
  /* Drive auth */
  if( FD_UNLIKELY( ctx->auther.needs_poll ) ) {
    fd_bundle_auther_poll( &ctx->auther, ctx->grpc_client, ctx->keyguard_client );
    return 1;
  }
  if( FD_UNLIKELY( ctx->auther.state<FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) return 0;
  if( ctx->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT ) {
    if( FD_UNLIKELY( now>=ctx->auther.reauth_at ) ) {
      FD_LOG_INFO(( "Re-authenticating with bundle server" ));
      fd_bundle_auther_reset( &ctx->auther );
      return 1;
    }
    if( FD_UNLIKELY( now>=ctx->auther.refresh_at ) ) {
      fd_bundle_auther_refresh( &ctx->auther );
      return 1;
    }
  }

  /* Leader window info is time critical */
  if( FD_UNLIKELY( ctx->leader_window_pending ) ) {
    if( FD_LIKELY( fd_bundle_client_send_leader_window_info( ctx, now ) ) ) return 1;
  }

  /* Set scheduling strategy (Harmonic block engine only) */
  if( FD_UNLIKELY( ctx->harmonic_block_mode && !ctx->set_strategy_done && !ctx->set_strategy_wait ) ) {
    fd_bundle_client_set_strategy( ctx );
    return 1;
  }

  /* Request block builder info */
  int const builder_info_expired = ( ctx->builder_info_valid_until - now )<0;
  if( FD_UNLIKELY( ( ( !ctx->builder_info_avail ) |
                     ( builder_info_expired     ) ) &
                   ( !ctx->builder_info_wait      ) ) ) {
    fd_bundle_client_request_builder_info( ctx );
    return 1;
  }

  /* Set Jito proxy (Harmonic block engine only) */
  if( FD_UNLIKELY( ctx->harmonic_block_mode && !ctx->set_jito_proxy_done && !ctx->set_jito_proxy_wait ) ) {
    fd_bundle_client_set_jito_proxy( ctx );
    return 1;
  }
  int const jito_ready = !ctx->harmonic_block_mode || ( ctx->jito_proxy && ctx->set_jito_proxy_done );

  /* Subscribe to packets */
  if( FD_UNLIKELY( jito_ready && !ctx->packet_subscription_live && !ctx->packet_subscription_wait ) ) {
    fd_bundle_client_subscribe_packets( ctx );
    return 1;
  }

  /* Subscribe to bundles */
  if( FD_UNLIKELY( jito_ready && !ctx->bundle_subscription_live && !ctx->bundle_subscription_wait ) ) {
    fd_bundle_client_subscribe_bundles( ctx );
    return 1;
  }

  /* Subscribe to blocks (harmonic block mode) */
  if( FD_UNLIKELY( ctx->harmonic_block_mode &&
                   !ctx->harmonic_block_subscription_live &&
                   !ctx->harmonic_block_subscription_wait ) ) {
    fd_bundle_client_subscribe_blocks( ctx );
    return 1;
  }

  /* Send a PING */
  if( FD_UNLIKELY( fd_keepalive_should_tx( ctx->keepalive, now ) ) ) {
    fd_bundle_client_send_ping( ctx );
    return 1;
  }

  return 0;
}

static void
fd_bundle_client_step1( fd_bundle_tile_t * ctx,
                        int *              charge_busy ) {
  if( FD_UNLIKELY( ctx->tcp_sock>=0 &&
                   !( ctx->tcp_sock_connected && fd_grpc_client_is_connected( ctx->grpc_client ) ) &&
                   fd_bundle_now( ctx )>=ctx->conn_deadline ) ) {
    FD_LOG_INFO(( "Bundle connect to " FD_IP4_ADDR_FMT ":%hu timed out (%s)", FD_IP4_ADDR_FMT_ARGS( ctx->server_ip4_addr ), ctx->server_tcp_port,
                  ctx->tcp_sock_connected ? "TLS/HTTP/2 setup" : "TCP connect" ));
    fd_bundle_client_reset( ctx );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
    return;
  }

  /* Wait for TCP socket to connect */
  if( FD_UNLIKELY( !ctx->tcp_sock_connected ) ) {
    if( FD_UNLIKELY( ctx->tcp_sock < 0 ) ) goto reconnect;

    struct pollfd pfds[1] = {
      { .fd = ctx->tcp_sock, .events = POLLOUT }
    };
    int poll_res = fd_syscall_poll( pfds, 1, 0 );
    if( FD_UNLIKELY( poll_res<0 ) ) {
      FD_LOG_ERR(( "fd_syscall_poll(tcp_sock) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( poll_res==0 ) return;

    int connect_result = 0;
    if( pfds[0].revents & (POLLERR|POLLHUP) ) {
      connect_result = fd_bundle_client_get_connect_result( ctx );
    connect_failed:
      FD_LOG_INFO(( "Bundle gRPC connect attempt failed (%i-%s)", connect_result, fd_io_strerror( connect_result ) ));
      fd_bundle_client_reset( ctx );
      ctx->metrics.transport_fail_cnt++;
      *charge_busy = 1;
      return;
    }
    if( FD_UNLIKELY( !(pfds[0].revents & POLLOUT) ) ) return;
    connect_result = fd_bundle_client_get_connect_result( ctx );
    if( FD_UNLIKELY( connect_result!=0 ) ) {
      goto connect_failed;
    }
    FD_LOG_DEBUG(( "Bundle TCP socket connected" ));
    ctx->tcp_sock_connected = 1;
    fd_bundle_client_epoll_out( ctx, 0 );
    *charge_busy = 1;
  }

  /* gRPC conn died? */
  if( FD_UNLIKELY( !ctx->grpc_client ) ) {
    long sleep_start;
  reconnect:
    sleep_start = fd_bundle_now( ctx );
    if( FD_UNLIKELY( fd_bundle_tile_should_stall( ctx, sleep_start ) ) ) {
      long wait_dur = ctx->backoff_until - sleep_start;
      fd_log_sleep( fd_long_min( wait_dur, 1e6 ) );
      return;
    }
    fd_bundle_client_create_conn( ctx );
    *charge_busy = 1;
    return;
  }

  /* Did a HTTP/2 PING time out */
  long check_ts = ctx->cached_ts = fd_bundle_now( ctx );
  if( FD_UNLIKELY( fd_keepalive_is_timeout( ctx->keepalive, check_ts ) ) ) {
    FD_LOG_WARNING(( "Bundle gRPC timed out (HTTP/2 PING went unanswered for %.2f seconds)",
                     (double)( check_ts - ctx->keepalive->ts_last_tx )/1e9 ));
    ctx->keepalive->inflight = 0;
    ctx->defer_reset = 1;
    *charge_busy = 1;
    return;
  }

  /* Drive I/O, SSL handshake, and any inflight requests */
  if( FD_UNLIKELY( -1==fd_bundle_client_drive_io( ctx, check_ts, charge_busy ) || ctx->defer_reset /* new error? */ ) ) {
    fd_bundle_client_reset( ctx );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
    return;
  }

  /* Are we ready to issue a new request? */
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->grpc_client ) ) ) return;
  long io_ts = fd_bundle_now( ctx );
  if( FD_UNLIKELY( fd_bundle_tile_should_stall( ctx, io_ts ) ) ) return;

  *charge_busy |= fd_bundle_client_step_reconnect( ctx, io_ts );
}

static void
fd_bundle_client_log_status( fd_bundle_tile_t * ctx ) {
  int status = fd_bundle_client_status( ctx );

  int const connected_now    = ( status==FD_BUNDLE_STATE_CONNECTED );
  int const connected_before = ( ctx->bundle_status_logged==FD_BUNDLE_STATE_CONNECTED );

  if( FD_UNLIKELY( connected_now!=connected_before ) ) {
    long ts = fd_log_wallclock();
    if( FD_LIKELY( ts-(ctx->last_bundle_status_log_nanos) >= (long)1e6 ) ) {
      if( connected_now ) FD_LOG_INFO(( "Connected to bundle server" ));
      else                FD_LOG_INFO(( "Disconnected from bundle server" ));
      ctx->last_bundle_status_log_nanos = ts;
      ctx->bundle_status_logged = (uchar)status;
    }
  }
}

void
fd_bundle_client_step( fd_bundle_tile_t * ctx,
                       int *              charge_busy ) {
  /* Edge-trigger logging with rate limiting */
  fd_bundle_client_step1( ctx, charge_busy );
  fd_bundle_client_log_status( ctx );

  if( FD_UNLIKELY( ctx->tcp_sock_connected && fd_grpc_client_tx_pending( ctx->grpc_client ) ) ) {
    int flush_err = ctx->is_ssl ? fd_grpc_client_tls_flush     ( ctx->grpc_client, ctx->tcp_sock )
                                : fd_grpc_client_tx_flush_socket( ctx->grpc_client, ctx->tcp_sock );
    if( FD_UNLIKELY( -1==flush_err ) ) {
      fd_bundle_client_reset( ctx );
      ctx->metrics.transport_fail_cnt++;
      *charge_busy = 1;
      return;
    }
  }

  /* Arm EPOLLOUT only on write demand: unsent HTTP/2 bytes, or a TLS
     handshake blocked on write (a permanently armed idle-writable
     socket would keep the epoll set ready forever). */
  if( FD_LIKELY( ctx->tcp_sock_connected && ctx->grpc_client ) ) {
    int want = fd_grpc_client_tx_pending( ctx->grpc_client );
    want |= ctx->is_ssl && fd_grpc_client_tls_tx_pending( ctx->grpc_client );
    fd_bundle_client_epoll_out( ctx, want );
  }
}

void
fd_bundle_tile_backoff( fd_bundle_tile_t * ctx,
                        long               now ) {
  uint iter = ctx->backoff_iter;
  if( now < ctx->backoff_reset ) iter = 0U;
  iter++;

  /* FIXME proper backoff */
  long wait_ns = (long)2e9;
  wait_ns = (long)( fd_rng_ulong( ctx->rng ) & ( (1UL<<fd_ulong_find_msb_w_default( (ulong)wait_ns, 0 ))-1UL ) );

  ctx->backoff_until = now +   wait_ns;
  ctx->backoff_reset = now + 2*wait_ns;

  ctx->backoff_iter = iter;
}

static void
fd_bundle_client_grpc_conn_established( void * app_ctx ) {
  (void)app_ctx;
  FD_LOG_INFO(( "Bundle gRPC connection established" ));
}

static void
fd_bundle_client_grpc_conn_dead( void * app_ctx,
                                 uint   h2_err,
                                 int    closed_by ) {
  fd_bundle_tile_t * ctx = app_ctx;
  FD_LOG_INFO(( "Bundle gRPC connection closed %s (%u-%s)",
                closed_by ? "by peer" : "due to error",
                h2_err, fd_h2_strerror( h2_err ) ));
  ctx->defer_reset = 1;
}

/* Buffers a bundle transaction for deferred publishing by after_credit. */

static void
fd_bundle_tile_publish_bundle_txn(
    fd_bundle_tile_t * ctx,
    void const *       txn,
    ulong              txn_sz,  /* <=FD_TXN_MTU */
    ulong              bundle_txn_cnt,
    uint               source_ipv4
) {
  if( FD_UNLIKELY( !ctx->builder_info_avail ) ) {
    ctx->metrics.missing_builder_info_fail_cnt++; /* unreachable */
    return;
  }

  if( FD_UNLIKELY( pending_txn_full( ctx->pending_txns ) ) ) {
    ctx->metrics.backpressure_drop_cnt++;
    return;
  }

  fd_bundle_pending_txn_t * entry = pending_txn_push_tail_nocopy( ctx->pending_txns );
  fd_memcpy( entry->payload, txn, txn_sz );
  entry->payload_sz       = (ushort)txn_sz;
  entry->source_ipv4      = source_ipv4;
  entry->first_seen_nanos = fd_bundle_now( ctx );
  entry->sig              = 1UL;
  entry->bundle_seq       = ctx->bundle_seq;
  entry->bundle_txn_cnt   = bundle_txn_cnt;
  entry->commission     = (uchar)ctx->builder_commission;
  fd_memcpy( entry->commission_pubkey, ctx->builder_pubkey, 32UL );
  entry->source_tpu     = FD_TXN_M_TPU_SOURCE_BUNDLE;
  ctx->metrics.txn_received_cnt++;
}

/* Buffers a regular transaction for deferred publishing by after_credit. */

static void
fd_bundle_tile_publish_txn(
    fd_bundle_tile_t * ctx,
    void const *       txn,
    ulong              txn_sz,  /* <=FD_TXN_MTU */
    uint               source_ipv4,
    uchar              source_tpu
) {
  int                       tpu     = source_tpu==FD_TXN_M_TPU_SOURCE_HTPU;
  fd_bundle_pending_txn_t * pending = tpu ? ctx->tpu_pending_txns : ctx->pending_txns;
  if( FD_UNLIKELY( pending_txn_full( pending ) ) ) {
    if( tpu ) ctx->metrics.tpu_backpressure_drop_cnt++;
    else      ctx->metrics.backpressure_drop_cnt++;
    return;
  }

  fd_bundle_pending_txn_t * entry = pending_txn_push_tail_nocopy( pending );
  fd_memcpy( entry->payload, txn, txn_sz );
  entry->payload_sz       = (ushort)txn_sz;
  entry->source_ipv4      = source_ipv4;
  entry->first_seen_nanos = fd_bundle_now( ctx );
  entry->sig              = 0UL;
  entry->bundle_seq       = 0UL;
  entry->bundle_txn_cnt   = 1UL;
  entry->commission     = 0U;
  fd_memset( entry->commission_pubkey, 0, 32UL );
  entry->source_tpu     = source_tpu;
  ctx->metrics.txn_received_cnt++;
}

/* Called for each transaction in a bundle.  Simply counts up
   bundle_txn_cnt, but does not publish anything. */

static bool
fd_bundle_client_visit_pb_bundle_txn_preflight(
    pb_istream_t *     istream,
    pb_field_t const * field,
    void **            arg
) {
  (void)istream; (void)field;
  fd_bundle_tile_t * ctx = *arg;
  ctx->bundle_txn_cnt++;
  return true;
}

/* Called for each transaction in a bundle.  Publishes each transaction
   to the tango message bus. */

static bool
fd_bundle_client_visit_pb_bundle_txn(
    pb_istream_t *     istream,
    pb_field_t const * field,
    void **            arg
) {
  (void)field;
  fd_bundle_tile_t * ctx = *arg;

  packet_Packet packet = packet_Packet_init_default;
  if( FD_UNLIKELY( !pb_decode( istream, &packet_Packet_msg, &packet ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (packet.Packet) failed" ));
    return false;
  }

  if( FD_UNLIKELY( packet.data.size == 0 ) ) {
    FD_LOG_INFO(( "Bundle server delivered an empty packet, ignoring" ));
    return true;
  }

  if( FD_UNLIKELY( packet.data.size > FD_TXN_MTU ) ) {
    FD_LOG_WARNING(( "Bundle server delivered an oversize transaction, ignoring" ));
    return true;
  }

  uint _ip4; uint ip4 = fd_uint_if( packet.has_meta, fd_cstr_to_ip4_addr( packet.meta.addr, &_ip4 ) ? _ip4 : ctx->server_ip4_addr, ctx->server_ip4_addr );
  fd_bundle_tile_publish_bundle_txn(
      ctx,
      packet.data.bytes, packet.data.size,
      ctx->bundle_txn_cnt,
      ip4
  );

  return true;
}

static void
fd_bundle_client_sample_rx_delay(
    fd_bundle_tile_t *                ctx,
    google_protobuf_Timestamp const * ts
) {
  ulong tsorig = (ulong)ts->seconds*(ulong)1e9 + (ulong)ts->nanos;
  fd_histf_sample( ctx->metrics.msg_rx_delay, fd_ulong_sat_sub( (ulong)ctx->cached_ts, tsorig ) );
}

/* Called for each BundleUuid in a SubscribeBundlesResponse. */

static bool
fd_bundle_client_visit_pb_bundle_uuid(
    pb_istream_t *     istream,
    pb_field_t const * field,
    void **            arg
) {
  (void)field;
  fd_bundle_tile_t * ctx = *arg;

  /* Reset bundle state */

  ctx->bundle_txn_cnt = 0UL;

  /* Do two decode passes.  This is required because we need to know the
     number of transactions in a bundle ahead of time.  However, due to
     the Protobuf wire encoding, we don't know the number of txns that
     will come until we've parsed everything.

     First pass: Count number of bundles. */

  pb_istream_t peek = *istream;
  bundle_BundleUuid bundle = bundle_BundleUuid_init_default;
  bundle.bundle.packets = (pb_callback_t) {
    .funcs.decode = fd_bundle_client_visit_pb_bundle_txn_preflight,
    .arg          = ctx
  };
  if( FD_UNLIKELY( !pb_decode( &peek, &bundle_BundleUuid_msg, &bundle ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (bundle.BundleUuid) failed: %s", peek.errmsg ));
    return false;
  }

  /* At this opint, ctx->bundle_txn_cnt is correctly set.  Too many txns
     is treated as a NOP.

     Second pass: Actually publish bundle packets */

  if( FD_UNLIKELY( ctx->bundle_txn_cnt>FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE ) ) return true;

  if( FD_UNLIKELY( pending_txn_avail( ctx->pending_txns )<ctx->bundle_txn_cnt ) ) {
    ctx->metrics.backpressure_drop_cnt += ctx->bundle_txn_cnt;
    return true;
  }

  ctx->bundle_seq++;
  bundle = (bundle_BundleUuid)bundle_BundleUuid_init_default;
  bundle.bundle.packets = (pb_callback_t) {
    .funcs.decode = fd_bundle_client_visit_pb_bundle_txn,
    .arg          = ctx
  };

  ctx->metrics.bundle_received_cnt++;

  if( FD_UNLIKELY( !pb_decode( istream, &bundle_BundleUuid_msg, &bundle ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (bundle.BundleUuid) failed (internal error): %s", istream->errmsg ));
    return false;
  }

  fd_bundle_client_sample_rx_delay( ctx, &bundle.bundle.header.ts );

  return true;
}

/* Handle a SubscribeBundlesResponse from a SubscribeBundles gRPC call. */

static void
fd_bundle_client_handle_bundle_batch(
    fd_bundle_tile_t * ctx,
    pb_istream_t *     istream
) {
  if( FD_UNLIKELY( !ctx->builder_info_avail ) ) {
    ctx->metrics.missing_builder_info_fail_cnt++; /* unreachable */
    return;
  }

  block_engine_SubscribeBundlesResponse res = block_engine_SubscribeBundlesResponse_init_default;
  res.bundles = (pb_callback_t) {
    .funcs.decode = fd_bundle_client_visit_pb_bundle_uuid,
    .arg          = ctx
  };
  if( FD_UNLIKELY( !pb_decode( istream, &block_engine_SubscribeBundlesResponse_msg, &res ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (block_engine.SubscribeBundlesResponse) failed: %s", istream->errmsg ));
    return;
  }
}

/* Called for each 'Packet' (a regular transaction) of a
   SubscribePacketsResponse. */

static bool
fd_bundle_client_visit_pb_packet(
    pb_istream_t *     istream,
    pb_field_t const * field,
    void **            arg
) {
  (void)field;
  fd_bundle_tile_t * ctx = *arg;

  packet_Packet packet = packet_Packet_init_default;
  if( FD_UNLIKELY( !pb_decode( istream, &packet_Packet_msg, &packet ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (packet.Packet) failed" ));
    return false;
  }

  if( FD_UNLIKELY( packet.data.size == 0 ) ) {
    FD_LOG_WARNING(( "Bundle server delivered an empty packet, ignoring" ));
    return true;
  }

  if( FD_UNLIKELY( packet.data.size > FD_TXN_MTU ) ) {
    FD_LOG_WARNING(( "Bundle server delivered an oversize transaction, ignoring" ));
    return true;
  }


  uint _ip4; uint ip4 = fd_uint_if( packet.has_meta, fd_cstr_to_ip4_addr( packet.meta.addr, &_ip4 ) ? _ip4 : 0U, 0U );
  fd_bundle_tile_publish_txn( ctx, packet.data.bytes, packet.data.size, ip4, FD_TXN_M_TPU_SOURCE_BUNDLE );
  ctx->metrics.packet_received_cnt++;

  return true;
}

/* TPU endpoint packet visitor - same as above but increments TPU-specific metrics */
static bool
fd_bundle_tpu_client_visit_pb_packet(
    pb_istream_t *     istream,
    pb_field_t const * field,
    void **            arg
) {
  (void)field;
  fd_bundle_tile_t * ctx = *arg;

  packet_Packet packet = packet_Packet_init_default;
  if( FD_UNLIKELY( !pb_decode( istream, &packet_Packet_msg, &packet ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of TPU (packet.Packet) failed" ));
    return false;
  }

  if( FD_UNLIKELY( packet.data.size == 0 ) ) {
    FD_LOG_WARNING(( "TPU endpoint delivered an empty packet, ignoring" ));
    return true;
  }

  if( FD_UNLIKELY( packet.data.size > FD_TXN_MTU ) ) {
    FD_LOG_WARNING(( "TPU endpoint delivered an oversize transaction, ignoring" ));
    return true;
  }

  uint _ip4; uint ip4 = fd_uint_if( packet.has_meta, fd_cstr_to_ip4_addr( packet.meta.addr, &_ip4 ) ? _ip4 : 0U, 0U );
  fd_bundle_tile_publish_txn( ctx, packet.data.bytes, packet.data.size, ip4, FD_TXN_M_TPU_SOURCE_HTPU );
  ctx->metrics.tpu_txn_received_cnt++;

  return true;
}

/* Handle a SubscribePacketsResponse from a SubscribePackets gRPC call. */

static void
fd_bundle_client_handle_packet_batch(
    fd_bundle_tile_t * ctx,
    pb_istream_t *     istream
) {
  block_engine_SubscribePacketsResponse res = block_engine_SubscribePacketsResponse_init_default;
  res.batch.packets = (pb_callback_t) {
    .funcs.decode = fd_bundle_client_visit_pb_packet,
    .arg          = ctx
  };
  if( FD_UNLIKELY( !pb_decode( istream, &block_engine_SubscribePacketsResponse_msg, &res ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (block_engine.SubscribePacketsResponse) failed" ));
    return;
  }

  fd_bundle_client_sample_rx_delay( ctx, &res.header.ts );
}

/* Handle a SubscribePacketsResponse from the TPU endpoint.
   Note: The relayer uses tpu.SubscribePacketsResponse which has a oneof msg
   containing either a heartbeat or a packet batch.

   Nanopb oneof workaround: When decoding a oneof field, nanopb memsets the union
   to zero if which_msg differs from the incoming field tag, clearing any callbacks.
   Additionally, pb_decode() calls pb_message_set_to_defaults() which resets which_msg
   to 0. To preserve our callback on batch.packets:
   1. Pre-set which_msg to batch_tag so the memset check (which_msg != tag) fails
   2. Use pb_decode_ex with PB_DECODE_NOINIT to skip the defaults reset
   If a heartbeat arrives, the memset happens, but we don't need callbacks for those.
   (nanopb's submsg_callback could replace this; see PB_HTYPE_ONEOF in pb_decode.c.) */
static void
fd_bundle_tpu_client_handle_packet_batch(
    fd_bundle_tile_t * ctx,
    pb_istream_t *     istream
) {
  tpu_SubscribePacketsResponse res = tpu_SubscribePacketsResponse_init_default;
  res.which_msg = tpu_SubscribePacketsResponse_batch_tag;
  res.msg.batch.packets = (pb_callback_t) {
    .funcs.decode = fd_bundle_tpu_client_visit_pb_packet,
    .arg          = ctx
  };

  if( FD_UNLIKELY( !pb_decode_ex( istream, &tpu_SubscribePacketsResponse_msg, &res, PB_DECODE_NOINIT ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of TPU (tpu.SubscribePacketsResponse) failed" ));
    return;
  }
}

/* Handle a BlockBuilderFeeInfoResponse from a GetBlockBuilderFeeInfo
   gRPC call. */

static void
fd_bundle_client_handle_builder_fee_info(
    fd_bundle_tile_t * ctx,
    pb_istream_t *     istream
) {
  block_engine_BlockBuilderFeeInfoResponse res = block_engine_BlockBuilderFeeInfoResponse_init_default;
  if( FD_UNLIKELY( !pb_decode( istream, &block_engine_BlockBuilderFeeInfoResponse_msg, &res ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (block_engine.BlockBuilderFeeInfoResponse) failed" ));
    return;
  }
  if( FD_UNLIKELY( res.commission > 100 ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "BlockBuilderFeeInfoResponse commission out of range (0-100): %lu", res.commission ));
    return;
  }

  fd_pubkey_t decoded_builder_pubkey;
  if( FD_UNLIKELY( !fd_base58_decode_32( res.pubkey, decoded_builder_pubkey.uc ) ||
                   fd_pubkey_check_zero( &decoded_builder_pubkey ) ) ) {
    FD_LOG_HEXDUMP_WARNING(( "Invalid pubkey in BlockBuilderFeeInfoResponse", res.pubkey, strnlen( res.pubkey, sizeof(res.pubkey) ) ));
    return;
  }

  ctx->builder_commission = (uchar)res.commission; /* Apply update atomically */
  fd_memcpy( ctx->builder_pubkey, decoded_builder_pubkey.uc, sizeof(ctx->builder_pubkey) );

  long validity_duration_ns = (long)( 60e9 * 5. ); /* 5 minutes */
  ctx->builder_info_avail = 1;
  ctx->builder_info_valid_until = fd_bundle_now( ctx ) + validity_duration_ns;
}

static void
fd_bundle_client_grpc_tx_complete(
    void * app_ctx,
    ulong  request_ctx
) {
  (void)app_ctx; (void)request_ctx;
}

void
fd_bundle_client_grpc_rx_start(
    void * app_ctx,
    ulong  request_ctx
) {
  fd_bundle_tile_t * ctx = app_ctx;
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    ctx->packet_subscription_live = 1;
    ctx->packet_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    ctx->bundle_subscription_live = 1;
    ctx->bundle_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_SubscribeBlocks2:
    ctx->harmonic_block_subscription_live = 1;
    ctx->harmonic_block_subscription_wait = 0;
    FD_LOG_INFO(( "Block subscription stream started" ));
    break;
  }
}

void
fd_bundle_client_grpc_rx_msg(
    void *       app_ctx,
    void const * protobuf,
    ulong        protobuf_sz,
    ulong        request_ctx
) {
  fd_bundle_tile_t * ctx = app_ctx;
  ctx->metrics.proto_received_bytes += protobuf_sz;
  pb_istream_t istream = pb_istream_from_buffer( protobuf, protobuf_sz );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_challenge_resp( &ctx->auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_tokens_resp( &ctx->auther, protobuf, protobuf_sz, fd_bundle_now( ctx ) ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_refresh_resp( &ctx->auther, protobuf, protobuf_sz, fd_bundle_now( ctx ) ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    fd_bundle_client_handle_bundle_batch( ctx, &istream );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    fd_bundle_client_handle_packet_batch( ctx, &istream );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    fd_bundle_client_handle_builder_fee_info( ctx, &istream );
    break;
  case FD_BUNDLE_CLIENT_REQ_SubscribeBlocks2:
    fd_bundle_client_handle_block( ctx, &istream );
    break;
  case FD_BUNDLE_CLIENT_REQ_SubmitLeaderWindowInfo: {
    /* Handle SubmitLeaderWindowInfoResponse (empty response) */
    block_engine_SubmitLeaderWindowInfoResponse res = block_engine_SubmitLeaderWindowInfoResponse_init_default;
    if( FD_UNLIKELY( !pb_decode( &istream, &block_engine_SubmitLeaderWindowInfoResponse_msg, &res ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      FD_LOG_WARNING(( "Protobuf decode of (block_engine.SubmitLeaderWindowInfoResponse) failed: %s", istream.errmsg ));
    }
    break;
  }
  case FD_BUNDLE_CLIENT_REQ_SetStrategy: {
    /* Handle SetStrategyResponse (empty response) */
    block_engine_SetStrategyResponse res = block_engine_SetStrategyResponse_init_default;
    if( FD_UNLIKELY( !pb_decode( &istream, &block_engine_SetStrategyResponse_msg, &res ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      FD_LOG_WARNING(( "Protobuf decode of (block_engine.SetStrategyResponse) failed: %s", istream.errmsg ));
      break;
    }
    ctx->set_strategy_done = 1;
    break;
  }
  case FD_BUNDLE_CLIENT_REQ_SetJitoProxy:
    break; /* empty response, rx_end has the status */
  default:
    FD_LOG_ERR(( "Received unexpected gRPC message (request_ctx=%lu)", request_ctx ));
  }
}

static void
fd_bundle_client_request_failed( fd_bundle_tile_t * ctx,
                                 ulong              request_ctx ) {
  fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    fd_bundle_auther_handle_request_fail( &ctx->auther );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    ctx->builder_info_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_SetStrategy:
    ctx->set_strategy_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_SetJitoProxy:
    ctx->set_jito_proxy_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    ctx->packet_subscription_live = 0;
    ctx->packet_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    ctx->bundle_subscription_live = 0;
    ctx->bundle_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_SubscribeBlocks2:
    ctx->harmonic_block_subscription_live = 0;
    ctx->harmonic_block_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_SubmitLeaderWindowInfo:
    ctx->metrics.leader_window_failed_cnt++;
    break;
  }
}

void
fd_bundle_client_grpc_rx_end(
    void *                app_ctx,
    ulong                 request_ctx,
    fd_grpc_resp_hdrs_t * resp
) {
  fd_bundle_tile_t * ctx = app_ctx;
  if( FD_UNLIKELY( resp->h2_status!=200 ) ) {
    FD_LOG_WARNING(( "gRPC request failed (HTTP status %u)", resp->h2_status ));
    fd_bundle_client_request_failed( ctx, request_ctx );
    fd_bundle_auther_reset( &ctx->auther );
    ctx->defer_reset = 1;
    return;
  }

  resp->grpc_msg_len = (uint)fd_url_unescape( resp->grpc_msg, resp->grpc_msg_len );
  if( !resp->grpc_msg_len ) {
    fd_memcpy( resp->grpc_msg, "unknown error", 13 );
    resp->grpc_msg_len = 13;
  }

  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    ctx->packet_subscription_live = 0;
    ctx->packet_subscription_wait = 0;
    fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );
    ctx->defer_reset = 1;
    FD_LOG_INFO(( "SubscribePackets stream failed (gRPC status %u-%s). Reconnecting ...",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
    return;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    ctx->bundle_subscription_live = 0;
    ctx->bundle_subscription_wait = 0;
    fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );
    ctx->defer_reset = 1;
    FD_LOG_INFO(( "SubscribeBundles stream failed (gRPC status %u-%s). Reconnecting ...",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
    return;
  case FD_BUNDLE_CLIENT_REQ_SubscribeBlocks2:
    ctx->harmonic_block_subscription_live = 0;
    ctx->harmonic_block_subscription_wait = 0;
    fd_bundle_tile_backoff( ctx, fd_bundle_now( ctx ) );
    ctx->defer_reset = 1;
    FD_LOG_INFO(( "SubscribeBlocks2 stream failed (gRPC status %u-%s). Reconnecting ...",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
    return;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    ctx->builder_info_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_SubmitLeaderWindowInfo:
    if( FD_UNLIKELY( resp->grpc_status!=FD_GRPC_STATUS_OK ) ) {
      FD_LOG_WARNING(( "SubmitLeaderWindowInfo for slot %lu failed (gRPC status %u-%s): %.*s",
                       ctx->leader_window_inflight_slot, resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ),
                       (int)resp->grpc_msg_len, resp->grpc_msg ));
      /* The engine lost our block subscription while our stream is still
         up.  Reconnect, or every later leader slot fails the same way. */
      if( FD_UNLIKELY( resp->grpc_status==FD_GRPC_STATUS_FAILED_PRECONDITION &&
                       ctx->harmonic_block_subscription_live ) ) {
        ctx->defer_reset = 1;
      }
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_SetStrategy:
    ctx->set_strategy_wait = 0;
    /* Engine does not support SetStrategy; continue without it */
    if( FD_UNLIKELY( resp->grpc_status!=FD_GRPC_STATUS_OK &&
                     resp->grpc_status!=FD_GRPC_STATUS_UNAUTHENTICATED &&
                     resp->grpc_status!=FD_GRPC_STATUS_PERMISSION_DENIED ) ) {
      FD_LOG_WARNING(( "SetStrategy rejected by block engine (gRPC status %u-%s), continuing without it",
                       resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
      ctx->set_strategy_done = 1;
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_SetJitoProxy:
    ctx->set_jito_proxy_wait = 0;
    ctx->set_jito_proxy_done = resp->grpc_status==FD_GRPC_STATUS_OK;
    break;
  default:
    break;
  }

  if( FD_UNLIKELY( resp->grpc_status!=FD_GRPC_STATUS_OK ) ) {
    FD_LOG_INFO(( "gRPC request failed (gRPC status %u-%s): %.*s",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ),
                  (int)resp->grpc_msg_len, resp->grpc_msg ));
    fd_bundle_client_request_failed( ctx, request_ctx );
    if( resp->grpc_status==FD_GRPC_STATUS_UNAUTHENTICATED ||
        resp->grpc_status==FD_GRPC_STATUS_PERMISSION_DENIED ) {
      fd_bundle_auther_reset( &ctx->auther );
    }
    return;
  }
}

void
fd_bundle_client_grpc_rx_timeout(
    void * app_ctx,
    ulong  request_ctx,  /* FD_BUNDLE_CLIENT_REQ_{...} */
    int    deadline_kind /* FD_GRPC_DEADLINE_{HEADER|RX_END} */
) {
  (void)deadline_kind;
  FD_LOG_WARNING(( "Request timed out: %s", fd_bundle_request_ctx_cstr( request_ctx ) ));
  fd_bundle_tile_t * ctx = app_ctx;
  if( FD_UNLIKELY( request_ctx==FD_BUNDLE_CLIENT_REQ_SubmitLeaderWindowInfo ) ) ctx->metrics.leader_window_failed_cnt++;
  ctx->defer_reset = 1;
}

static void
fd_bundle_client_grpc_ping_ack( void * app_ctx ) {
  fd_bundle_tile_t * ctx = app_ctx;
  long rtt_sample = fd_keepalive_rx( ctx->keepalive, fd_bundle_now( ctx ) );
  if( FD_LIKELY( rtt_sample ) ) {
    fd_rtt_sample( ctx->rtt, (float)rtt_sample, 0 );
    FD_LOG_DEBUG(( "Keepalive ACK" ));
  }
  ctx->metrics.ping_ack_cnt++;
}

fd_grpc_client_callbacks_t fd_bundle_client_grpc_callbacks = {
  .conn_established = fd_bundle_client_grpc_conn_established,
  .conn_dead        = fd_bundle_client_grpc_conn_dead,
  .tx_complete      = fd_bundle_client_grpc_tx_complete,
  .rx_start         = fd_bundle_client_grpc_rx_start,
  .rx_msg           = fd_bundle_client_grpc_rx_msg,
  .rx_end           = fd_bundle_client_grpc_rx_end,
  .rx_timeout       = fd_bundle_client_grpc_rx_timeout,
  .ping_ack         = fd_bundle_client_grpc_ping_ack,
};

int
fd_bundle_client_status( fd_bundle_tile_t const * ctx ) {
  if( FD_UNLIKELY( ( !ctx->tcp_sock_connected ) |
                   ( !ctx->grpc_client        ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  fd_h2_conn_t * conn = fd_grpc_client_h2_conn( ctx->grpc_client );
  if( FD_UNLIKELY( !conn ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED; /* no conn */
  }
  if( FD_UNLIKELY( conn->flags &
      ( FD_H2_CONN_FLAGS_DEAD |
        FD_H2_CONN_FLAGS_SEND_GOAWAY ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  if( FD_UNLIKELY( conn->flags &
      ( FD_H2_CONN_FLAGS_CLIENT_INITIAL      |
        FD_H2_CONN_FLAGS_WAIT_SETTINGS_ACK_0 |
        FD_H2_CONN_FLAGS_WAIT_SETTINGS_0     |
        FD_H2_CONN_FLAGS_SERVER_INITIAL ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING; /* connection is not ready */
  }

  if( FD_UNLIKELY( ctx->auther.state<FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) {
    return FD_BUNDLE_STATE_CONNECTING; /* not authenticated */
  }

  /* Without Jito there are no packet and bundle streams to wait for */
  int const jito_live = ( ctx->harmonic_block_mode && !ctx->jito_proxy )
                      ? ctx->set_jito_proxy_done
                      : ( ctx->packet_subscription_live & ctx->bundle_subscription_live );
  if( FD_UNLIKELY( ( !ctx->builder_info_avail ) |
                   ( !jito_live               ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING; /* not fully connected */
  }

  if( FD_UNLIKELY( fd_keepalive_is_timeout( ctx->keepalive, fd_bundle_now( ctx ) ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED; /* possible timeout */
  }

  if( FD_UNLIKELY( !fd_grpc_client_is_connected( ctx->grpc_client ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }

  /* As far as we know, the bundle connection is alive and well. */
  return FD_BUNDLE_STATE_CONNECTED;
}

#undef DISCONNECTED
#undef CONNECTING
#undef CONNECTED

int
fd_bundle_tpu_client_status( fd_bundle_tile_t const * ctx ) {
  /* If TPU connection is not enabled, always return disconnected */
  if( FD_UNLIKELY( !ctx->tpu_conn_enabled ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  if( FD_UNLIKELY( ( !ctx->tpu_tcp_sock_connected ) |
                   ( !ctx->tpu_grpc_client        ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  fd_h2_conn_t * conn = fd_grpc_client_h2_conn( ctx->tpu_grpc_client );
  if( FD_UNLIKELY( !conn ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }
  if( FD_UNLIKELY( conn->flags &
      ( FD_H2_CONN_FLAGS_DEAD |
        FD_H2_CONN_FLAGS_SEND_GOAWAY ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  if( FD_UNLIKELY( conn->flags &
      ( FD_H2_CONN_FLAGS_CLIENT_INITIAL      |
        FD_H2_CONN_FLAGS_WAIT_SETTINGS_ACK_0 |
        FD_H2_CONN_FLAGS_WAIT_SETTINGS_0     |
        FD_H2_CONN_FLAGS_SERVER_INITIAL ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }

  if( FD_UNLIKELY( ctx->tpu_auther.state<FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }

  if( FD_UNLIKELY( ( !ctx->tpu_config_avail             ) |
                   ( !ctx->tpu_packet_subscription_live ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }

  if( FD_UNLIKELY( fd_keepalive_is_timeout( ctx->tpu_keepalive, fd_bundle_now( ctx ) ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  if( FD_UNLIKELY( !fd_grpc_client_is_connected( ctx->tpu_grpc_client ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }

  return FD_BUNDLE_STATE_CONNECTED;
}

FD_FN_CONST char const *
fd_bundle_request_ctx_cstr( ulong request_ctx ) {
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    return "GenerateAuthChallenge";
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    return "GenerateAuthTokens";
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    return "RefreshAccessToken";
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    return "SubscribePackets";
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    return "SubscribeBundles";
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    return "GetBlockBuilderFeeInfo";
  case FD_BUNDLE_CLIENT_REQ_SubscribeBlocks2:
    return "SubscribeBlocks2";
  case FD_BUNDLE_CLIENT_REQ_SubmitLeaderWindowInfo:
    return "SubmitLeaderWindowInfo";
  case FD_BUNDLE_CLIENT_REQ_SetStrategy:
    return "SetStrategy";
  case FD_BUNDLE_CLIENT_REQ_SetJitoProxy:
    return "SetJitoProxy";
  default:
    return "unknown";
  }
}

/* ========== Block mode protobuf handlers ========== */

/* Stage one block transaction with its raw builder bundle_id; bundle
   metadata is assigned once the whole Block is decoded.  An empty
   payload is staged with payload_sz==0 so its bundle is dropped whole. */
static bool
fd_harmonic_block_client_visit_pb_txn(
    pb_istream_t *     istream,
    pb_field_t const * field,
    void **            arg
) {
  (void)field;
  fd_bundle_tile_t * ctx = *arg;

  if( FD_UNLIKELY( ctx->harmonic_pending_len>=ctx->harmonic_staging_max ) ) {
    /* Safety net: staging is sized by fd_bundle_harmonic_staging_max.
       Failing the decode resets the stream rather than silently
       truncating a block. */
    FD_LOG_WARNING(( "harmonic staging full (%lu/%lu)",
                     ctx->harmonic_pending_len, ctx->harmonic_staging_max ));
    return false;
  }

  block_Transaction txn = block_Transaction_init_default;
  if( FD_UNLIKELY( !pb_decode( istream, &block_Transaction_msg, &txn ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (block.Transaction) failed: %s", istream->errmsg ));
    return false;
  }
  if( FD_UNLIKELY( ctx->harmonic_payload_used+txn.transaction.size>ctx->harmonic_payload_max ) ) {
    FD_LOG_WARNING(( "harmonic staging payload full (%lu/%lu bytes)",
                     ctx->harmonic_payload_used, ctx->harmonic_payload_max ));
    return false;
  }

  fd_bundle_harmonic_staged_txn_t * s = &ctx->harmonic_staging[ ctx->harmonic_pending_len++ ];
  ctx->metrics.block_txn_rx_cnt++;
  s->bundle_id   = txn.bundle_id;
  s->payload_sz  = (ushort)txn.transaction.size;
  s->payload_off = ctx->harmonic_payload_used;
  if( FD_UNLIKELY( !txn.transaction.size ) ) {
    FD_LOG_WARNING(( "Block server delivered an empty transaction, dropping its bundle" ));
    return true;
  }
  fd_memcpy( ctx->harmonic_payload+s->payload_off, txn.transaction.bytes, txn.transaction.size );
  ctx->harmonic_payload_used += txn.transaction.size;
  s->source_ipv4      = ctx->server_ip4_addr;
  s->first_seen_nanos = fd_bundle_now( ctx );
  /* Until the engine's builder info arrives (it is cleared on reset),
     we are the builder, with no commission: a zero builder makes the
     crank refuse the block, and a stale one pays the previous one. */
  int builder_info = ctx->builder_info_avail;
  ctx->metrics.block_txn_builder_defaulted_cnt += (ulong)!builder_info;
  s->commission       = builder_info ? (uchar)ctx->builder_commission : (uchar)0;
  fd_memcpy( s->commission_pubkey, builder_info ? ctx->builder_pubkey : ctx->auther.pubkey, 32UL );
  return true;
}

/* Split the txns staged from one Block (staging[start..]) into bundles:
   a run of equal nonzero bundle_id is a revert protected bundle, and
   bundle_id 0 is a standalone transaction.  Each takes the next
   sequence number.  A bundle that cannot travel whole is dropped, and
   the gap in the sequence makes pack stop the block.  Returns 0 if the
   stream must be failed. */
static int
fd_harmonic_block_assign_bundles( fd_bundle_tile_t * ctx,
                                  ulong              start ) {
  fd_bundle_harmonic_staged_txn_t * staging = ctx->harmonic_staging;
  ulong const end = ctx->harmonic_pending_len;
  ulong       out = start;
  for( ulong i=start; i<end; ) {
    ulong const raw_id = staging[ i ].bundle_id;
    ulong       n      = 1UL;
    while( raw_id && i+n<end && staging[ i+n ].bundle_id==raw_id ) n++;

    if( FD_UNLIKELY( ctx->harmonic_block_seq>=FD_TXN_M_HARMONIC_SEQ_MASK ) ) {
      FD_LOG_WARNING(( "HARMONIC: block slot=%lu, too many bundles in block, failing stream", ctx->harmonic_block_slot ));
      return 0;
    }
    ctx->harmonic_block_seq++;
    ctx->metrics.block_bundle_rx_cnt++;

    int valid = n<=FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE;
    for( ulong j=i; j<i+n; j++ ) valid &= staging[ j ].payload_sz!=0;
    if( FD_UNLIKELY( !valid ) ) {
      FD_LOG_WARNING(( "HARMONIC: dropping block bundle slot=%lu seq=%lu with %lu txns",
                       ctx->harmonic_block_slot, ctx->harmonic_block_seq, n ));
      ctx->metrics.harmonic_block_txn_drop_cnt[ FD_METRICS_ENUM_BLOCK_TXN_DROP_REASON_V_INVALID_BUNDLE_IDX ] += n;
      i += n;
      continue;
    }

    ulong const id = FD_TXN_M_HARMONIC_BUNDLE_ID( ctx->harmonic_block_slot, ctx->harmonic_block_seq );
    for( ulong j=0UL; j<n; j++ ) {
      /* out<=i, so compacting forward never overwrites unread entries */
      if( FD_UNLIKELY( out!=i ) ) staging[ out+j ] = staging[ i+j ];
      staging[ out+j ].bundle_id        = id;
      staging[ out+j ].bundle_txn_cnt   = n;
      staging[ out+j ].revert_protected = !!raw_id;
    }
    out += n;
    i   += n;
  }
  ctx->harmonic_pending_len = out;
  return 1;
}

/* Discard the txns staged from the current Block (staging[start..]). */
static void
fd_harmonic_block_drop( fd_bundle_tile_t * ctx,
                        ulong              start,
                        ulong              reason_idx ) {
  ctx->metrics.harmonic_block_txn_drop_cnt[ reason_idx ] += ctx->harmonic_pending_len-start;
  ctx->harmonic_pending_len = start;
}

/* Handle a block.Block from the SubscribeBlocks2 stream. */
static void
fd_bundle_client_handle_block(
    fd_bundle_tile_t * ctx,
    pb_istream_t *     istream
) {
  ctx->metrics.block_rx_cnt++;

  /* Nothing staged refers to the arena anymore */
  if( !ctx->harmonic_pending_len ) ctx->harmonic_payload_used = 0UL;

  ulong const start = ctx->harmonic_pending_len;
  block_Block block = block_Block_init_default;
  block.transactions = (pb_callback_t) {
    .funcs.decode = fd_harmonic_block_client_visit_pb_txn,
    .arg          = ctx
  };
  if( FD_UNLIKELY( !pb_decode( istream, &block_Block_msg, &block ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (block.Block) failed: %s", istream->errmsg ));
    /* Part of the block is lost: the reset drops the rest of it.
       Blocks staged earlier are kept and still get published. */
    fd_harmonic_block_drop( ctx, start, FD_METRICS_ENUM_BLOCK_TXN_DROP_REASON_V_MALFORMED_IDX );
    ctx->defer_reset = 1;
    return;
  }

  if( FD_UNLIKELY( block.slot!=ctx->harmonic_block_slot ) ) {
    FD_LOG_INFO(( "HARMONIC: dropping block for slot %lu while leader for slot %lu", block.slot, ctx->harmonic_block_slot ));
    fd_harmonic_block_drop( ctx, start, FD_METRICS_ENUM_BLOCK_TXN_DROP_REASON_V_WRONG_SLOT_IDX );
    return;
  }
  if( FD_UNLIKELY( ctx->harmonic_block_lost ) ) {
    fd_harmonic_block_drop( ctx, start, FD_METRICS_ENUM_BLOCK_TXN_DROP_REASON_V_CONN_RESET_IDX );
    return;
  }

  if( FD_UNLIKELY( !fd_harmonic_block_assign_bundles( ctx, start ) ) ) {
    fd_harmonic_block_drop( ctx, start, FD_METRICS_ENUM_BLOCK_TXN_DROP_REASON_V_MALFORMED_IDX );
    ctx->defer_reset = 1;
  }
}

/* ========== TPU endpoint connection implementation ========== */

static void
fd_bundle_tpu_client_backoff( fd_bundle_tile_t * ctx,
                              long               now ) {
  uint iter = ctx->tpu_backoff_iter;
  if( now < ctx->tpu_backoff_reset ) iter = 0U;
  iter++;

  /* FIXME proper backoff */
  long wait_ns = (long)2e9;
  wait_ns = (long)( fd_rng_ulong( ctx->rng ) & ( (1UL<<fd_ulong_find_msb_w_default( (ulong)wait_ns, 0 ))-1UL ) );

  ctx->tpu_backoff_until = now +   wait_ns;
  ctx->tpu_backoff_reset = now + 2*wait_ns;

  ctx->tpu_backoff_iter = iter;
}

static void
fd_bundle_tpu_client_reset( fd_bundle_tile_t * ctx ) {
  FD_LOG_INFO(( "TPU endpoint reset (sock=%d sock_conn=%d defer=%d sub_live=%d sub_wait=%d cfg_avail=%d cfg_wait=%d)",
                ctx->tpu_tcp_sock,
                ctx->tpu_tcp_sock_connected,
                ctx->tpu_defer_reset,
                ctx->tpu_packet_subscription_live,
                ctx->tpu_packet_subscription_wait,
                ctx->tpu_config_avail,
                ctx->tpu_config_wait ));
  if( FD_UNLIKELY( ctx->tpu_tcp_sock >= 0 ) ) {
    if( FD_UNLIKELY( 0!=close( ctx->tpu_tcp_sock ) ) ) {
      FD_LOG_ERR(( "close(tpu_tcp_sock=%i) failed (%i-%s)", ctx->tpu_tcp_sock, errno, fd_io_strerror( errno ) ));
    }
    ctx->tpu_tcp_sock = -1;
    ctx->tpu_tcp_sock_connected = 0;
  }
  ctx->tpu_defer_reset = 0;

  ctx->tpu_packet_subscription_live = 0;
  ctx->tpu_packet_subscription_wait = 0;

  ctx->tpu_config_avail = 0;
  ctx->tpu_config_wait  = 0;

  /* Backoff for TPU connection */
  fd_bundle_tpu_client_backoff( ctx, fd_bundle_now( ctx ) );

  fd_bundle_auther_reset( &ctx->tpu_auther );
  if( ctx->tpu_grpc_client ) {
    fd_grpc_client_reset( ctx->tpu_grpc_client );
  }
}

static int
fd_bundle_tpu_client_do_connect( fd_bundle_tile_t const * ctx,
                                 uint                     ip4_addr ) {
  struct sockaddr_in addr = {
    .sin_family      = AF_INET,
    .sin_addr.s_addr = ip4_addr,
    .sin_port        = fd_ushort_bswap( ctx->tpu_server_tcp_port )
  };
  errno = 0;
  connect( ctx->tpu_tcp_sock, fd_type_pun_const( &addr ), sizeof(struct sockaddr_in) );
  return errno;
}

static void
fd_bundle_tpu_client_create_conn( fd_bundle_tile_t * ctx ) {
  fd_bundle_tpu_client_reset( ctx );

  /* FIXME IPv6 support */
  fd_addrinfo_t hints = {0};
  hints.ai_family = AF_INET;
  fd_addrinfo_t * res = NULL;
  uchar scratch[ 4096 ];
  void * pscratch = scratch;
  int err = fd_getaddrinfo( ctx->tpu_server_fqdn, &hints, &res, &pscratch, sizeof(scratch) );
  if( FD_UNLIKELY( err ) ) {
    FD_LOG_WARNING(( "fd_getaddrinfo `%s` (TPU endpoint) failed (%d-%s)", ctx->tpu_server_fqdn, err, fd_gai_strerror( err ) ));
    fd_bundle_tpu_client_reset( ctx );
    ctx->metrics.transport_fail_cnt++;
    return;
  }
  uint const ip4_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
  ctx->tpu_server_ip4_addr = ip4_addr;

  int tcp_sock = socket( AF_INET, SOCK_STREAM|SOCK_CLOEXEC, 0 );
  if( FD_UNLIKELY( tcp_sock<0 ) ) {
    FD_LOG_ERR(( "socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0) for TPU endpoint failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  ctx->tpu_tcp_sock = tcp_sock;

  if( FD_UNLIKELY( 0!=setsockopt( tcp_sock, SOL_SOCKET, SO_RCVBUF, &ctx->so_rcvbuf, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_RCVBUF,%i) for TPU endpoint failed (%i-%s)", ctx->so_rcvbuf, errno, fd_io_strerror( errno ) ));
  }

  int tcp_nodelay = 1;
  if( FD_UNLIKELY( 0!=setsockopt( tcp_sock, SOL_TCP, TCP_NODELAY, &tcp_nodelay, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt for TPU endpoint failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( fcntl( tcp_sock, F_SETFL, O_NONBLOCK )==-1 ) ) {
    FD_LOG_ERR(( "fcntl(tpu_tcp_sock,F_SETFL,O_NONBLOCK) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  char const * scheme = ctx->tpu_is_ssl ? "https" : "http";

  FD_LOG_INFO(( "Connecting to TPU endpoint %s://" FD_IP4_ADDR_FMT ":%hu (%.*s)",
                scheme,
                FD_IP4_ADDR_FMT_ARGS( ip4_addr ), ctx->tpu_server_tcp_port,
                (int)ctx->tpu_server_sni_len, ctx->tpu_server_sni ));

  int connect_err = fd_bundle_tpu_client_do_connect( ctx, ip4_addr );
  if( FD_UNLIKELY( connect_err ) ) {
    if( FD_UNLIKELY( connect_err!=EINPROGRESS ) ) {
      FD_LOG_WARNING(( "connect(tpu_tcp_sock," FD_IP4_ADDR_FMT ":%u) failed (%i-%s)",
                      FD_IP4_ADDR_FMT_ARGS( ip4_addr ), ctx->tpu_server_tcp_port,
                      connect_err, fd_io_strerror( connect_err ) ));
      fd_bundle_tpu_client_reset( ctx );
      ctx->metrics.transport_fail_cnt++;
      return;
    }
  }

  if( ctx->tpu_is_ssl ) {
    /* Init from a copy: the template is shared with the block engine
       connection, which must keep its own SNI and keylog callback */
    fd_tls_t tls = *ctx->tls;
    fd_memcpy( tls.server_name, ctx->tpu_server_sni, ctx->tpu_server_sni_len );
    tls.server_name[ ctx->tpu_server_sni_len ] = '\0';
    tls.server_name_len = (ushort)ctx->tpu_server_sni_len;
    if( FD_UNLIKELY( !fd_rng_secure( tls.kex_private_key, 32UL ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
    fd_x25519_public( tls.kex_public_key, tls.kex_private_key );
    if( FD_LIKELY( ctx->keylog_fd>=0 ) ) tls.secrets_fn = fd_bundle_tpu_tls_keylog;
    fd_tlsrec_conn_init( ctx->tpu_tls_conn, &tls, 0 );
  }

  fd_grpc_client_reset( ctx->tpu_grpc_client );
  fd_keepalive_init( ctx->tpu_keepalive, ctx->rng, ctx->keepalive_interval, ctx->keepalive_interval, fd_bundle_now( ctx ) );
  ctx->tpu_conn_deadline = fd_bundle_now( ctx ) + FD_BUNDLE_CONN_TIMEOUT_NS;
}

static int
fd_bundle_tpu_client_drive_io( fd_bundle_tile_t * ctx,
                               long               now,
                               int *              charge_busy ) {
  if( ctx->tpu_is_ssl ) {
    return fd_grpc_client_rxtx_tls( ctx->tpu_grpc_client, ctx->tpu_tls_conn, ctx->tpu_tcp_sock, now, charge_busy );
  }

  return fd_grpc_client_rxtx_socket( ctx->tpu_grpc_client, ctx->tpu_tcp_sock, now, charge_busy );
}

static void
fd_bundle_tpu_client_request_tpu_configs( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->tpu_grpc_client ) ) ) return;

  tpu_GetTpuConfigsRequest req = tpu_GetTpuConfigsRequest_init_default;
  static char const path[] = "/relayer.Relayer/GetTpuConfigs";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->tpu_grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_GetTpuConfigs,
      &tpu_GetTpuConfigsRequest_msg, &req,
      ctx->tpu_auther.access_token, ctx->tpu_auther.access_token_sz,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->tpu_config_wait = 1;
}

static void
fd_bundle_tpu_client_subscribe_packets( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->tpu_grpc_client ) ) ) return;

  tpu_SubscribePacketsRequest req = tpu_SubscribePacketsRequest_init_default;
  static char const path[] = "/relayer.Relayer/SubscribePackets";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      ctx->tpu_grpc_client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_SubscribePacketsTPU,
      &tpu_SubscribePacketsRequest_msg, &req,
      ctx->tpu_auther.access_token, ctx->tpu_auther.access_token_sz,
      0 /* server-streaming, not client-streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_HEADER,
      fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );

  ctx->tpu_packet_subscription_wait = 1;
}

static void
fd_bundle_tpu_client_send_ping( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( !ctx->tpu_grpc_client ) ) return;
  fd_h2_conn_t * conn = fd_grpc_client_h2_conn( ctx->tpu_grpc_client );
  if( FD_UNLIKELY( !conn ) ) return;
  if( FD_UNLIKELY( conn->flags ) ) return;
  fd_h2_rbuf_t * rbuf_tx = fd_grpc_client_rbuf_tx( ctx->tpu_grpc_client );
  if( FD_UNLIKELY( !rbuf_tx ) ) return;

  if( FD_LIKELY( fd_h2_tx_ping( conn, rbuf_tx ) ) ) {
    long now = fd_bundle_now( ctx );
    fd_keepalive_tx( ctx->tpu_keepalive, ctx->rng, now );
    FD_LOG_DEBUG(( "TPU Keepalive TX (deadline=+%gs)", (double)( ctx->tpu_keepalive->ts_deadline-now )/1e9 ));
  }
}

static int
fd_bundle_tpu_client_step_reconnect( fd_bundle_tile_t * ctx,
                                     long               now ) {
  /* Drive auth for TPU connection */
  if( FD_UNLIKELY( ctx->tpu_auther.needs_poll ) ) {
    fd_bundle_auther_poll( &ctx->tpu_auther, ctx->tpu_grpc_client, ctx->keyguard_client );
    return 1;
  }
  if( FD_UNLIKELY( ctx->tpu_auther.state<FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) {
    FD_LOG_DEBUG(( "TPU endpoint waiting on auth (state=%d)", ctx->tpu_auther.state ));
    return 0;
  }
  if( ctx->tpu_auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT ) {
    if( FD_UNLIKELY( now>=ctx->tpu_auther.reauth_at ) ) {
      FD_LOG_INFO(( "Re-authenticating with TPU endpoint" ));
      fd_bundle_auther_reset( &ctx->tpu_auther );
      return 1;
    }
    if( FD_UNLIKELY( now>=ctx->tpu_auther.refresh_at ) ) {
      fd_bundle_auther_refresh( &ctx->tpu_auther );
      return 1;
    }
  }

  /* Request TPU configs (periodically refresh) */
  int const tpu_config_expired = ( ctx->tpu_config_valid_until - now )<0;
  if( FD_UNLIKELY( ( ( !ctx->tpu_config_avail ) |
                     ( tpu_config_expired     ) ) &
                   ( !ctx->tpu_config_wait      ) ) ) {
    FD_LOG_INFO(( "TPU endpoint requesting GetTpuConfigs" ));
    fd_bundle_tpu_client_request_tpu_configs( ctx );
    return 1;
  }

  /* Subscribe to packets on TPU connection */
  if( FD_UNLIKELY( !ctx->tpu_packet_subscription_live && !ctx->tpu_packet_subscription_wait ) ) {
    FD_LOG_INFO(( "TPU endpoint subscribing to packets" ));
    fd_bundle_tpu_client_subscribe_packets( ctx );
    return 1;
  }

  /* Send a PING */
  if( FD_UNLIKELY( fd_keepalive_should_tx( ctx->tpu_keepalive, now ) ) ) {
    fd_bundle_tpu_client_send_ping( ctx );
    return 1;
  }

  return 0;
}

void
fd_bundle_tpu_client_step( fd_bundle_tile_t * ctx,
                           int *              charge_busy ) {
  if( FD_UNLIKELY( ctx->tpu_tcp_sock>=0 &&
                   !( ctx->tpu_tcp_sock_connected && fd_grpc_client_is_connected( ctx->tpu_grpc_client ) ) &&
                   fd_bundle_now( ctx )>=ctx->tpu_conn_deadline ) ) {
    FD_LOG_INFO(( "TPU endpoint connect to " FD_IP4_ADDR_FMT ":%hu timed out (%s)", FD_IP4_ADDR_FMT_ARGS( ctx->tpu_server_ip4_addr ), ctx->tpu_server_tcp_port,
                  ctx->tpu_tcp_sock_connected ? "TLS/HTTP/2 setup" : "TCP connect" ));
    fd_bundle_tpu_client_reset( ctx );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
    return;
  }

  /* Wait for TCP socket to connect */
  if( FD_UNLIKELY( !ctx->tpu_tcp_sock_connected ) ) {
    if( FD_UNLIKELY( ctx->tpu_tcp_sock < 0 ) ) goto reconnect_tpu;

    struct pollfd pfds[1] = {
      { .fd = ctx->tpu_tcp_sock, .events = POLLOUT }
    };
    int poll_res = fd_syscall_poll( pfds, 1, 0 );
    if( FD_UNLIKELY( poll_res<0 ) ) {
      FD_LOG_ERR(( "fd_syscall_poll(tpu_tcp_sock) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( poll_res==0 ) return;

    if( pfds[0].revents & (POLLERR|POLLHUP) ) {
      int connect_err = fd_bundle_tpu_client_do_connect( ctx, 0 );
      FD_LOG_INFO(( "Bundle gRPC TPU endpoint connect attempt failed (%i-%s)", connect_err, fd_io_strerror( connect_err ) ));
      fd_bundle_tpu_client_reset( ctx );
      ctx->metrics.transport_fail_cnt++;
      *charge_busy = 1;
      return;
    }
    if( pfds[0].revents & POLLOUT ) {
      FD_LOG_DEBUG(( "Bundle TCP TPU socket connected" ));
      ctx->tpu_tcp_sock_connected = 1;
      *charge_busy = 1;
      return;
    }
    return;
  }

  /* gRPC conn died? */
  if( FD_UNLIKELY( !ctx->tpu_grpc_client ) ) {
    long sleep_start;
  reconnect_tpu:
    sleep_start = fd_bundle_now( ctx );
    if( FD_UNLIKELY( sleep_start < ctx->tpu_backoff_until ) ) {
      /* Do not sleep here: the block stream must not stall */
      return;
    }
    FD_LOG_INFO(( "TPU endpoint attempting reconnect" ));
    fd_bundle_tpu_client_create_conn( ctx );
    *charge_busy = 1;
    return;
  }

  /* Did a HTTP/2 PING time out */
  long check_ts = fd_bundle_now( ctx );
  if( FD_UNLIKELY( fd_keepalive_is_timeout( ctx->tpu_keepalive, check_ts ) ) ) {
    FD_LOG_WARNING(( "Bundle gRPC TPU endpoint timed out (HTTP/2 PING went unanswered for %.2f seconds)",
                     (double)( check_ts - ctx->tpu_keepalive->ts_last_tx )/1e9 ));
    ctx->tpu_keepalive->inflight = 0;
    ctx->tpu_defer_reset = 1;
    *charge_busy = 1;
    return;
  }

  /* Drive I/O, SSL handshake, and any inflight requests */
  if( FD_UNLIKELY( -1==fd_bundle_tpu_client_drive_io( ctx, check_ts, charge_busy ) ||
                   ctx->tpu_defer_reset ) ) {
    fd_bundle_tpu_client_reset( ctx );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
    return;
  }

  /* Are we ready to issue a new request? */
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( ctx->tpu_grpc_client ) ) ) return;
  long io_ts = fd_bundle_now( ctx );
  if( FD_UNLIKELY( io_ts < ctx->tpu_backoff_until ) ) return;

  *charge_busy |= fd_bundle_tpu_client_step_reconnect( ctx, io_ts );
}

/* ========== Callbacks for TPU endpoint gRPC client ========== */

static void
fd_bundle_tpu_client_grpc_conn_established( void * app_ctx ) {
  (void)app_ctx;
  FD_LOG_INFO(( "TPU endpoint gRPC connection established" ));
}

static void
fd_bundle_tpu_client_grpc_conn_dead( void * app_ctx,
                                     uint   h2_err,
                                     int    closed_by ) {
  fd_bundle_tile_t * ctx = app_ctx;
  FD_LOG_INFO(( "TPU endpoint gRPC connection closed %s (%u-%s)",
                closed_by ? "by peer" : "locally",
                h2_err, fd_h2_strerror( h2_err ) ));
  ctx->tpu_defer_reset = 1;
}

static void
fd_bundle_tpu_client_grpc_tx_complete( void * app_ctx,
                                       ulong  request_ctx ) {
  (void)app_ctx;
  (void)request_ctx;
}

static void
fd_bundle_tpu_client_grpc_rx_start( void * app_ctx,
                                    ulong  request_ctx ) {
  fd_bundle_tile_t * ctx = app_ctx;
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_SubscribePacketsTPU:
    ctx->tpu_packet_subscription_live = 1;
    ctx->tpu_packet_subscription_wait = 0;
    FD_LOG_INFO(( "TPU SubscribePackets stream started" ));
    break;
  default:
    break;
  }
}

static void
fd_bundle_tpu_client_request_failed( fd_bundle_tile_t * ctx,
                                     ulong              request_ctx );

/* Parse a string IPv4 address and port.  An absent or invalid socket
   yields 0:0. */
static void
fd_bundle_tpu_parse_socket( shared_Socket const * sock,
                            uint *                ip4_addr,
                            ushort *              port ) {
  char ip_str[ sizeof(sock->ip.bytes)+1UL ];
  ulong len = fd_ulong_min( sock->ip.size, sizeof(sock->ip.bytes) );
  fd_memcpy( ip_str, sock->ip.bytes, len );
  ip_str[ len ] = '\0';

  uint addr = 0U;
  int  ok   = fd_cstr_to_ip4_addr( ip_str, &addr ) && addr && sock->port>0L && sock->port<=(long)USHORT_MAX;
  *ip4_addr = ok ? addr               : 0U;
  *port     = ok ? (ushort)sock->port : (ushort)0;
}

/* Handle a GetTpuConfigsResponse from the TPU endpoint. */
static void
fd_bundle_tpu_client_handle_tpu_configs(
    fd_bundle_tile_t * ctx,
    pb_istream_t *     istream
) {
  tpu_GetTpuConfigsResponse res = tpu_GetTpuConfigsResponse_init_default;
  if( FD_UNLIKELY( !pb_decode( istream, &tpu_GetTpuConfigsResponse_msg, &res ) ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (relayer.GetTpuConfigsResponse) failed" ));
    fd_bundle_tpu_client_request_failed( ctx, FD_BUNDLE_CLIENT_REQ_GetTpuConfigs );
    return;
  }

  fd_bundle_tpu_parse_socket( &res.tpu,            &ctx->tpu_config_tpu_ip4_addr,     &ctx->tpu_config_tpu_port     );
  fd_bundle_tpu_parse_socket( &res.tpu_forward,    &ctx->tpu_config_tpu_fwd_ip4_addr, &ctx->tpu_config_tpu_fwd_port );
  fd_bundle_tpu_parse_socket( &res.shred_receiver, &ctx->tpu_config_shred_ip4_addr,   &ctx->tpu_config_shred_port   );
  ctx->tpu_config_avail       = 1;
  ctx->tpu_config_valid_until = fd_bundle_now( ctx ) + (long)60e9;  /* 60 second TTL */

  FD_LOG_INFO(( "TPU configs: tpu=" FD_IP4_ADDR_FMT ":%u, tpu_fwd=" FD_IP4_ADDR_FMT ":%u, shred_receiver=" FD_IP4_ADDR_FMT ":%u",
                FD_IP4_ADDR_FMT_ARGS( ctx->tpu_config_tpu_ip4_addr ),     ctx->tpu_config_tpu_port,
                FD_IP4_ADDR_FMT_ARGS( ctx->tpu_config_tpu_fwd_ip4_addr ), ctx->tpu_config_tpu_fwd_port,
                FD_IP4_ADDR_FMT_ARGS( ctx->tpu_config_shred_ip4_addr ),   ctx->tpu_config_shred_port ));
}

static void
fd_bundle_tpu_client_grpc_rx_msg( void *       app_ctx,
                                  void const * protobuf,
                                  ulong        protobuf_sz,
                                  ulong        request_ctx ) {
  fd_bundle_tile_t * ctx = app_ctx;
  pb_istream_t istream = pb_istream_from_buffer( protobuf, protobuf_sz );

  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_challenge_resp( &ctx->tpu_auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_tokens_resp( &ctx->tpu_auther, protobuf, protobuf_sz, fd_bundle_now( ctx ) ) ) ) {
      ctx->metrics.decode_fail_cnt++;
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_refresh_resp( &ctx->tpu_auther, protobuf, protobuf_sz, fd_bundle_now( ctx ) ) ) ) {
      ctx->metrics.decode_fail_cnt++;
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_SubscribePacketsTPU:
    /* Handle packets from TPU endpoint */
    fd_bundle_tpu_client_handle_packet_batch( ctx, &istream );
    break;
  case FD_BUNDLE_CLIENT_REQ_GetTpuConfigs:
    fd_bundle_tpu_client_handle_tpu_configs( ctx, &istream );
    break;
  default:
    FD_LOG_WARNING(( "Unexpected RPC response on TPU endpoint (request_ctx=%lu)", request_ctx ));
    break;
  }
}

static void
fd_bundle_tpu_client_request_failed( fd_bundle_tile_t * ctx,
                                     ulong              request_ctx ) {
  fd_bundle_tpu_client_backoff( ctx, fd_bundle_now( ctx ) );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    fd_bundle_auther_handle_request_fail( &ctx->tpu_auther );
    break;
  case FD_BUNDLE_CLIENT_REQ_SubscribePacketsTPU:
    ctx->tpu_packet_subscription_live = 0;
    ctx->tpu_packet_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_GetTpuConfigs:
    ctx->tpu_config_wait = 0;
    break;
  }
}

static void
fd_bundle_tpu_client_grpc_rx_end( void *                app_ctx,
                                  ulong                 request_ctx,
                                  fd_grpc_resp_hdrs_t * resp ) {
  fd_bundle_tile_t * ctx = app_ctx;
  /* Handle HTTP-level failures */
  if( FD_UNLIKELY( resp->h2_status!=200 ) ) {
    FD_LOG_WARNING(( "TPU endpoint gRPC request failed (HTTP status %u)", resp->h2_status ));
    fd_bundle_tpu_client_request_failed( ctx, request_ctx );
    return;
  }

  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_SubscribePacketsTPU:
    ctx->tpu_packet_subscription_live = 0;
    ctx->tpu_packet_subscription_wait = 0;
    fd_bundle_tpu_client_backoff( ctx, fd_bundle_now( ctx ) );
    ctx->tpu_defer_reset = 1;
    FD_LOG_INFO(( "TPU SubscribePackets stream ended (gRPC status %u-%s). Reconnecting ...",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
    return;
  case FD_BUNDLE_CLIENT_REQ_GetTpuConfigs:
    ctx->tpu_config_wait = 0;
    break;
  default:
    break;
  }

  /* Handle gRPC-level failures */
  if( FD_UNLIKELY( resp->grpc_status!=FD_GRPC_STATUS_OK ) ) {
    FD_LOG_INFO(( "TPU endpoint gRPC request failed (gRPC status %u-%s)",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
    fd_bundle_tpu_client_request_failed( ctx, request_ctx );
    if( resp->grpc_status==FD_GRPC_STATUS_UNAUTHENTICATED ||
        resp->grpc_status==FD_GRPC_STATUS_PERMISSION_DENIED ) {
      fd_bundle_auther_reset( &ctx->tpu_auther );
    }
    return;
  }
}

static void
fd_bundle_tpu_client_grpc_rx_timeout( void * app_ctx,
                                      ulong  request_ctx,
                                      int    deadline_kind ) {
  fd_bundle_tile_t * ctx = app_ctx;
  (void)deadline_kind;

  FD_LOG_WARNING(( "TPU endpoint RPC timeout (request_ctx=%lu)", request_ctx ));
  ctx->tpu_defer_reset = 1; /* the reset clears request and auth state */
}

static void
fd_bundle_tpu_client_grpc_ping_ack( void * app_ctx ) {
  fd_bundle_tile_t * ctx = app_ctx;
  if( FD_LIKELY( fd_keepalive_rx( ctx->tpu_keepalive, fd_bundle_now( ctx ) ) ) ) FD_LOG_DEBUG(( "TPU Keepalive ACK" ));
}

fd_grpc_client_callbacks_t fd_bundle_tpu_client_grpc_callbacks = {
  .conn_established = fd_bundle_tpu_client_grpc_conn_established,
  .conn_dead        = fd_bundle_tpu_client_grpc_conn_dead,
  .tx_complete      = fd_bundle_tpu_client_grpc_tx_complete,
  .rx_start         = fd_bundle_tpu_client_grpc_rx_start,
  .rx_msg           = fd_bundle_tpu_client_grpc_rx_msg,
  .rx_end           = fd_bundle_tpu_client_grpc_rx_end,
  .rx_timeout       = fd_bundle_tpu_client_grpc_rx_timeout,
  .ping_ack         = fd_bundle_tpu_client_grpc_ping_ack,
};
