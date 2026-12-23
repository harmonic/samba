#ifndef HEADER_fd_src_disco_bundle_fd_bundle_tile_private_h
#define HEADER_fd_src_disco_bundle_fd_bundle_tile_private_h

#include "fd_bundle_auth.h"
#include "fd_keepalive.h"
#include "../fd_clock_tile.h"
#include "../stem/fd_stem.h"
#include "../keyguard/fd_keyswitch.h"
#include "../keyguard/fd_keyguard_client.h"
#include "../../waltz/grpc/fd_grpc_client.h"
#include "../../waltz/http/fd_url.h"
#include "../../waltz/resolv/fd_netdb.h"
#include "../../waltz/fd_rtt_est.h"
#include "../../util/hist/fd_histf.h"
#include "../metrics/generated/fd_metrics_enums.h"
#include "../tiles.h"
#include "proto/block_engine.pb.h"

#define FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE (5UL)

/* Harmonic block transactions are copied into an in-tile staging buffer
   and published only from after_credit (sharing per-iteration verify
   budget with pending txns).  The client is not stepped while anything
   is staged, so one step stages at most the Blocks that complete in it:
   one begun in earlier reads plus the newly read bytes, two gRPC
   buffers in all.  A valid transaction takes at least
   FD_TXN_MIN_SERIALIZED_SZ bytes plus 6 bytes of protobuf framing, which
   bounds the entry count; payloads are packed into a byte arena.

   Each staged txn carries its own block metadata (bundle_id,
   bundle_txn_cnt, commission, commission_pubkey) so that staged txns
   from different blocks can coexist in the buffer without losing
   per-block context. */

#define FD_BUNDLE_HARMONIC_STAGED_TXN_MIN_SZ (FD_TXN_MIN_SERIALIZED_SZ+6UL)

FD_FN_CONST static inline ulong
fd_bundle_harmonic_payload_max( ulong buf_sz ) {
  return 2UL*buf_sz;
}

FD_FN_CONST static inline ulong
fd_bundle_harmonic_staging_max( ulong buf_sz ) {
  return fd_bundle_harmonic_payload_max( buf_sz )/FD_BUNDLE_HARMONIC_STAGED_TXN_MIN_SZ;
}

typedef struct {
  ulong  payload_off;    /* into harmonic_payload */
  ushort payload_sz;
  uint   source_ipv4;
  long   first_seen_nanos;
  ulong  bundle_id;      /* FD_TXN_M_HARMONIC_BUNDLE_ID( slot, seq ) */
  ulong  bundle_txn_cnt; /* txns in this bundle, in [1, FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE] */
  uchar  commission;
  uchar  commission_pubkey[ 32 ];
  uchar  revert_protected; /* 0 for a standalone block txn */
} fd_bundle_harmonic_staged_txn_t;

/* Pending transaction buffer.  gRPC callbacks push decoded transactions
   here.  after_credit drains one bundle per call by writing to dcache
   and calling fd_stem_publish.  Harmonic block txns use
   harmonic_staging[] instead.

   Sized to match the bundle_verif output link depth. */

struct fd_bundle_pending_txn {
  uchar  payload[ FD_TXN_MTU ];
  ushort payload_sz;
  uint   source_ipv4;
  long   first_seen_nanos;
  uchar  source_tpu;
  ulong  sig;
  ulong  bundle_seq;
  ulong  bundle_txn_cnt;
  uchar  commission;
  uchar  commission_pubkey[ 32 ];
};

typedef struct fd_bundle_pending_txn fd_bundle_pending_txn_t;

#define DEQUE_NAME pending_txn
#define DEQUE_T    fd_bundle_pending_txn_t
#include "../../util/tmpl/fd_deque_dynamic.c"

/* Returns true if the drain loop should continue after popping an
   entry.  Bundles drain atomically (all txns with matching bundle_seq).
   Packets drain up to burst consecutive entries. */

static inline int
fd_bundle_drain_continue( fd_bundle_pending_txn_t * txns,
                          ulong                     drain_sig,
                          ulong                     drain_seq,
                          ulong                     drain_cnt,
                          ulong                     burst ) {
  if( pending_txn_empty( txns ) ) return 0;
  if( drain_sig==1UL ) return pending_txn_peek_head( txns )->bundle_seq==drain_seq;
  return drain_cnt<burst && pending_txn_peek_head( txns )->sig==0UL;
}

#include "../../waltz/tlsrec/fd_tlsrec.h"
#include "../../ballet/x509/fd_x509_ca_store.h"
#include "../../ballet/x509/fd_x509_verify.h"

struct fd_bundle_out_ctx {
  ulong       idx;
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
};

typedef struct fd_bundle_out_ctx fd_bundle_out_ctx_t;

/* fd_bundle_metrics_t contains private metric counters.  These get
   published to fd_metrics periodically. */

struct fd_bundle_metrics {
  ulong txn_received_cnt;
  ulong bundle_received_cnt;
  ulong packet_received_cnt;
  ulong proto_received_bytes;
  ulong ping_ack_cnt;

  ulong decode_fail_cnt;
  ulong transport_fail_cnt;
  ulong missing_builder_info_fail_cnt;
  ulong backpressure_drop_cnt;

  /* TPU endpoint metrics */
  ulong tpu_txn_received_cnt;
  ulong tpu_backpressure_drop_cnt;

  /* Leader window info metrics */
  ulong leader_window_submitted_cnt;
  ulong leader_window_failed_cnt;
  ulong leader_window_expired_cnt;

  /* Harmonic block metrics */
  ulong block_rx_cnt;
  ulong block_bundle_rx_cnt;
  ulong block_txn_rx_cnt;
  ulong harmonic_block_txn_drop_cnt[ FD_METRICS_ENUM_BLOCK_TXN_DROP_REASON_CNT ];
  ulong harmonic_block_lost_cnt[ FD_METRICS_ENUM_BLOCK_LOST_REASON_CNT ];
  ulong block_txn_builder_defaulted_cnt;

  fd_histf_t msg_rx_delay[1];
};

typedef struct fd_bundle_metrics fd_bundle_metrics_t;

/* fd_bundle_tile_t is the context object provided to callbacks from
   stem, and contains all state needed to progress the tile. */

struct fd_bundle_tile {
  /* Key switch */
  fd_keyswitch_t * keyswitch;

  /* Key guard */
  fd_keyguard_client_t keyguard_client[1];

  uint is_ssl : 1;
  int  keylog_fd;

  /* Native TLS */
  fd_tls_t           tls[1];
  fd_chacha_rng_t    tls_rng[1];
  fd_tlsrec_conn_t   tls_conn[1];
  fd_x509_ca_store_t ca_store[1];

  /* Config */
  char   server_fqdn[ FD_FQDN_BUF_MAX ]; /* cstr */
  ulong  server_fqdn_len;
  char   server_sni[ FD_SNI_BUF_MAX ]; /* cstr */
  ulong  server_sni_len;
  ushort server_tcp_port;

  /* Resolver */
  fd_netdb_fds_t netdb_fds[1];
  uint server_ip4_addr; /* last DNS lookup result */

  /* TCP socket */
  int  tcp_sock;
  int  so_rcvbuf;
  uint tcp_sock_connected : 1;
  uint defer_reset : 1;
  uint sock_in_epoll : 1;
  uint epoll_out_armed : 1;
  long cached_ts;
  long conn_deadline;

  ulong   waker_client_idx;
  ulong * waker_fseq;
  long    next_step_deadline;

  /* Keepalive via HTTP/2 PINGs (randomized) */
  long              keepalive_interval;
  fd_keepalive_t    keepalive[1];
  fd_rtt_estimate_t rtt[1];

  /* gRPC client */
  void *                   grpc_client_mem;
  ulong                    grpc_buf_max;
  fd_grpc_client_t *       grpc_client;
  fd_grpc_client_metrics_t grpc_metrics[1];
  ulong                    map_seed;

  /* Bundle authenticator */
  fd_bundle_auther_t auther;

  /* Bundle block builder info */
  uchar builder_pubkey[ 32 ];
  uchar builder_commission;  /* in [0,100] (percent) */
  uchar builder_info_avail : 1;  /* Block builder info available? (potentially stale) */
  uchar builder_info_wait  : 1;  /* Request already in-flight? */
  long  builder_info_valid_until;

  /* Leader window info submission */
  uchar leader_window_pending : 1;  /* Queued, not yet sent? */
  ulong leader_window_slot;         /* Queued slot */
  long  leader_window_slot_end_ns;  /* End of the queued slot */
  ulong leader_window_inflight_slot; /* Slot of the request in flight */

  /* Scheduling strategy selection */
  int   strategy;               /* block_engine_SchedulingStrategy value */
  ulong reconnect_seq;          /* bumped by the set-strategy and set-jito-proxy commands */
  ulong reconnect_seq_applied;  /* last reconnect_seq acted on */
  uchar set_strategy_done : 1;  /* SetStrategy RPC succeeded for this connection */
  uchar set_strategy_wait : 1;  /* Request already in-flight? */

  /* Jito packets and bundles from the Harmonic block engine */
  int   jito_proxy;               /* Wanted? */
  uchar set_jito_proxy_done : 1;  /* SetJitoProxy RPC succeeded for this connection */
  uchar set_jito_proxy_wait : 1;  /* Request already in-flight? */

  /* Bundle subscriptions */
  uchar packet_subscription_live : 1;  /* Want to subscribe to a stream? */
  uchar packet_subscription_wait : 1;  /* Request already in-flight? */
  uchar bundle_subscription_live : 1;
  uchar bundle_subscription_wait : 1;

  /* ========== TPU endpoint  ========== */

  uint tpu_conn_enabled : 1;  /* Is the TPU connection configured? */
  uint tpu_is_ssl : 1;

  fd_tlsrec_conn_t tpu_tls_conn[1];

  /* Config for TPU endpoint */
  char   tpu_server_fqdn[ 256 ]; /* cstr */
  ulong  tpu_server_fqdn_len;
  char   tpu_server_sni[ 256 ]; /* cstr */
  ulong  tpu_server_sni_len;
  ushort tpu_server_tcp_port;

  /* Resolver for TPU endpoint */
  uint tpu_server_ip4_addr; /* last DNS lookup result */

  /* TCP socket for TPU endpoint */
  int  tpu_tcp_sock;
  uint tpu_tcp_sock_connected : 1;
  uint tpu_defer_reset : 1;
  long tpu_conn_deadline;

  /* Keepalive for TPU endpoint */
  fd_keepalive_t tpu_keepalive[1];

  /* gRPC client for TPU endpoint */
  void *                   grpc_client_tpu_mem;
  fd_grpc_client_t *       tpu_grpc_client;
  fd_grpc_client_metrics_t tpu_grpc_metrics[1];

  /* Bundle authenticator for TPU endpoint */
  fd_bundle_auther_t tpu_auther;

  /* Bundle subscriptions for TPU endpoint */
  uchar tpu_packet_subscription_live : 1;  /* Want to subscribe to a stream? */
  uchar tpu_packet_subscription_wait : 1;  /* Request already in-flight? */

  /* Cached TPU configs from GetTpuConfigs RPC */
  uchar  tpu_config_avail : 1;  /* TPU config available? (potentially stale) */
  uchar  tpu_config_wait  : 1;  /* Request already in-flight? */
  long   tpu_config_valid_until;
  uint   tpu_config_tpu_ip4_addr;       /* network byte order */
  ushort tpu_config_tpu_port;           /* host byte order */
  uint   tpu_config_tpu_fwd_ip4_addr;   /* network byte order */
  ushort tpu_config_tpu_fwd_port;       /* host byte order */
  uint   tpu_config_shred_ip4_addr;     /* network byte order */
  ushort tpu_config_shred_port;         /* host byte order */

  /* Error backoff for TPU endpoint */
  uint  tpu_backoff_iter;
  long  tpu_backoff_until;
  long  tpu_backoff_reset;

  /* Bundle state */
  ulong bundle_seq;
  ulong bundle_txn_cnt;

  /* Error backoff */
  fd_rng_t rng[1];
  uint     backoff_iter;
  long     backoff_until;
  long     backoff_reset;

  /* Stem publish */
  fd_stem_context_t *       stem;
  fd_bundle_out_ctx_t       verify_out;
  fd_bundle_out_ctx_t       plugin_out;
  fd_bundle_out_ctx_t       gossip_out;
  fd_bundle_pending_txn_t * pending_txns;
  /* Relayer packets get their own queue: the engine client only steps
     while pending_txns is empty, so sharing it would let relayer
     inflow hold off the engine connection. */
  fd_bundle_pending_txn_t * tpu_pending_txns;

  /* App metrics */
  fd_bundle_metrics_t metrics;

  /* Check engine light */
  uchar bundle_status_recent;  /* most recently observed 'check engine light' */
  uchar bundle_status_plugin;  /* last 'plugin' update written */
  uchar bundle_status_logged;
  long  last_bundle_status_log_nanos;

  ulong next_leader_slot; /* from replay reset and next leader messages, or ULONG_MAX */
  ulong reset_slot;       /* from replay reset and next leader messages, or ULONG_MAX */
  int   sleep_mode;       /* 1 means sleeping, 0 means connecting/connected */
  long  sleep_check_ns;   /* next wallclock time to re-evaluate sleeping */

  fd_clock_tile_t clock[1]; /* fast wallclock-ns source for fd_bundle_now */
  int   halt_signing;     /* 1 means signing is halted, 0 means signing is not halted */

  /* Staged values from during_frag, committed in after_frag */
  ulong next_leader_slot_staged;
  ulong reset_slot_staged;

  int   in_kind[ 64 ];
  struct {
    fd_wksp_t * mem;
    ulong       chunk0;
    ulong       wmark;
  } replay_in;

  /* TPU status for gossip updates */
  uchar tpu_status_recent;  /* most recently observed TPU status */
  uchar tpu_connected_gossip; /* last connected state sent to gossip link */
  /* Relayer addresses last sent to gossip and shred */
  uint   tpu_gossip_tpu_ip4_addr;
  ushort tpu_gossip_tpu_port;
  uint   tpu_gossip_tpu_fwd_ip4_addr;
  ushort tpu_gossip_tpu_fwd_port;
  uint   tpu_gossip_shred_ip4_addr;
  ushort tpu_gossip_shred_port;

  /* ========== Harmonic block mode  ========== */

  int harmonic_block_mode;  /* If set, enables harmonic block subscription (third stream on same connection) */

  /* Harmonic block subscription state (uses main grpc_client/auther) */
  uchar harmonic_block_subscription_live : 1;
  uchar harmonic_block_subscription_wait : 1;

  /* Harmonic block state.  A block is streamed as block.Block messages
     whose transactions form bundles (a standalone transaction is a
     bundle of one).  harmonic_block_slot is the slot we last became
     leader for; Blocks for any other slot are dropped.
     harmonic_block_seq numbers its bundles starting at 1; pack uses it
     to detect a bundle dropped on the way.  harmonic_block_lost is set
     when the block stream is down at the start of the slot or resets
     while the engine may be streaming the block: the rest of the block
     is dropped, and harmonic_lost_slot tells pack to fall back. */
  ulong   harmonic_block_slot;
  ulong   harmonic_block_seq;
  int     harmonic_block_lost;
  ulong * harmonic_lost_slot; /* fseq read by pack */

  /* Staging for harmonic block txns (see the top of this file).
     Filled during gRPC decode, drained in after_credit from
     harmonic_publish_idx; restarts at index 0 and arena offset 0 once
     drained. */
  fd_bundle_harmonic_staged_txn_t * harmonic_staging;
  ulong                             harmonic_staging_max;
  ulong                             harmonic_pending_len; /* entries staged */
  ulong                             harmonic_publish_idx; /* entries published */
  uchar *                           harmonic_payload;
  ulong                             harmonic_payload_max;
  ulong                             harmonic_payload_used;

  /* Replay became_leader message */
  fd_became_leader_t _became_leader[1];
};

typedef struct fd_bundle_tile fd_bundle_tile_t;

/* Define 'request_ctx' IDs to identify different types of gRPC calls */

#define FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets            4
#define FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles            5
#define FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo      6

/* Harmonic block endpoint request context IDs */
#define FD_BUNDLE_CLIENT_REQ_SubscribeBlocks2                   7
/* Leader window info submission */
#define FD_BUNDLE_CLIENT_REQ_SubmitLeaderWindowInfo             8

/* TPU endpoint request context IDs */
#define FD_BUNDLE_CLIENT_REQ_SubscribePacketsTPU                9
#define FD_BUNDLE_CLIENT_REQ_GetTpuConfigs                      10

/* Scheduling strategy selection */
#define FD_BUNDLE_CLIENT_REQ_SetStrategy                        11

/* Jito proxy selection */
#define FD_BUNDLE_CLIENT_REQ_SetJitoProxy                       12

FD_PROTOTYPES_BEGIN

/* fd_bundle_strategy_parse returns the block_engine_SchedulingStrategy
   named by s ("fifo", "fba" or "mrev"), or -1.
   fd_bundle_strategy_cstr is the inverse, NULL if not one of those. */

static inline int
fd_bundle_strategy_parse( char const * s ) {
  if( !strcmp( s, "fifo" ) ) return block_engine_SchedulingStrategy_SCHEDULING_STRATEGY_FIFO;
  if( !strcmp( s, "fba"  ) ) return block_engine_SchedulingStrategy_SCHEDULING_STRATEGY_FBA;
  if( !strcmp( s, "mrev" ) ) return block_engine_SchedulingStrategy_SCHEDULING_STRATEGY_MREV;
  return -1;
}

static inline char const *
fd_bundle_strategy_cstr( int strategy ) {
  switch( strategy ) {
  case block_engine_SchedulingStrategy_SCHEDULING_STRATEGY_FIFO: return "fifo";
  case block_engine_SchedulingStrategy_SCHEDULING_STRATEGY_FBA:  return "fba";
  case block_engine_SchedulingStrategy_SCHEDULING_STRATEGY_MREV: return "mrev";
  default:                                                       return NULL;
  }
}

/* fd_bundle_now returns wallclock nanoseconds from the tile's
   fd_clock.  Backed by a weak symbol, allowing tests to override the
   clock source. */

long
fd_bundle_now( fd_bundle_tile_t const * ctx );

/* fd_bundle_client_grpc_callbacks provides callbacks for grpc_client. */

extern fd_grpc_client_callbacks_t fd_bundle_client_grpc_callbacks;

/* fd_bundle_client_step is an all-in-one routine to drive client logic.
   As long as the tile calls this periodically, the client will
   reconnect to the bundle server, authenticate, and subscribe to
   packets and bundles. */

void
fd_bundle_client_step( fd_bundle_tile_t * bundle,
                       int *              charge_busy );

/* fd_bundle_client_step_reconnect drives the 'reconnect' state machine.
   Once the HTTP/2 conn is established (SETTINGS exchanged), this
   function drives the auth logic, requests block builder info, sets up
   packet and bundle subscriptions, and PINGs. */

int
fd_bundle_client_step_reconnect( fd_bundle_tile_t * ctx,
                                 long               now );

/* fd_bundle_client_next_deadline returns when fd_bundle_client_step
   next needs to run absent any fd event.  While TCP is connecting,
   returns the connection setup deadline; while disconnected, returns
   the reconnect time (at least now).  Once connected, considers gRPC
   deadlines, keepalive, builder info expiry, auth token refresh and
   connection setup.  Returns now if decrypted bytes are buffered in
   the native TLS/gRPC client and TLS TX is not blocked; blocked TX
   waits for EPOLLOUT. */

long
fd_bundle_client_next_deadline( fd_bundle_tile_t const * ctx,
                                long                     now );

/* fd_bundle_tile_backoff is called whenever an error occurs.  Stalls
   forward progress for a randomized amount of time to prevent error
   floods. */

void
fd_bundle_tile_backoff( fd_bundle_tile_t * ctx,
                        long               now );

/* fd_bundle_pending_next returns the queue to drain next: the engine
   queue first, so the engine client is not held off longer than its
   own transactions take. */

static inline fd_bundle_pending_txn_t *
fd_bundle_pending_next( fd_bundle_tile_t const * ctx ) {
  return pending_txn_empty( ctx->pending_txns ) ? ctx->tpu_pending_txns : ctx->pending_txns;
}

/* fd_bundle_tile_should_stall returns 1 if forward progress should be
   temporarily prevented due to an error. */

FD_FN_PURE static inline int
fd_bundle_tile_should_stall( fd_bundle_tile_t const * ctx,
                             long                     now ) {
  return now < ctx->backoff_until;
}

/* fd_bundle_tile_housekeeping runs periodically at a low frequency. */

void
fd_bundle_tile_housekeeping( fd_bundle_tile_t * ctx );

/* fd_bundle_client_grpc_rx_start is the first RX callback of a stream. */

void
fd_bundle_client_grpc_rx_start(
    void * app_ctx,
    ulong  request_ctx
) ;

/* fd_bundle_client_grpc_rx_msg is called by grpc_client when a gRPC
   message arrives (unary or server-streaming response). */

void
fd_bundle_client_grpc_rx_msg(
    void *       app_ctx,      /* (fd_bundle_tile_t *) */
    void const * protobuf,
    ulong        protobuf_sz,
    ulong        request_ctx   /* FD_BUNDLE_CLIENT_REQ_{...} */
);

/* fd_bundle_client_grpc_rx_end is called by grpc_client when a gRPC
   server-streaming response finishes. */

void
fd_bundle_client_grpc_rx_end(
    void *                app_ctx,
    ulong                 request_ctx,
    fd_grpc_resp_hdrs_t * resp
);

/* fd_bundle_client_grpc_rx_timeout is called by grpc_client when a
   gRPC request deadline gets exceeded. */

void
fd_bundle_client_grpc_rx_timeout(
    void * app_ctx,
    ulong  request_ctx, /* FD_BUNDLE_CLIENT_REQ_{...} */
    int    deadline_kind /* FD_GRPC_DEADLINE_{HEADER|RX_END} */
);

/* fd_bundle_client_status provides a "check engine light" using
   FD_BUNDLE_STATE_{DISCONNECTED,CONNECTING,CONNECTED}.

   DISCONNECTED means TCP or HTTP/2 is unavailable/dead, GOAWAY is being
   sent, or keepalive has timed out.  CONNECTING means HTTP/2 setup,
   authentication, builder info or either subscription is not ready.
   CONNECTED means these checks pass and the gRPC client is connected. */

int
fd_bundle_client_status( fd_bundle_tile_t const * ctx );

/* fd_bundle_tpu_client_status provides a "check engine light" for the
   TPU connection.  Returns the same status codes as fd_bundle_client_status.
   If TPU connection is not enabled, always returns DISCONNECTED. */

int
fd_bundle_tpu_client_status( fd_bundle_tile_t const * ctx );

/* fd_bundle_request_ctx_cstr returns the gRPC method name for a
   FD_BUNDLE_CLIENT_REQ_* ID.  Returns "unknown" the ID is not
   recognized. */

FD_FN_CONST char const *
fd_bundle_request_ctx_cstr( ulong request_ctx );

/* fd_bundle_client_reset frees all connection-related resources. */

void
fd_bundle_client_reset( fd_bundle_tile_t * ctx );

/* fd_bundle_client_send_ping enqueues an HTTP/2 PING and starts the
   keepalive deadline.  Does nothing if the connection is unavailable,
   busy, or lacks TX ring space. */

void
fd_bundle_client_send_ping( fd_bundle_tile_t * ctx );

/* fd_bundle_client_queue_leader_window_info queues a notice to the
   block engine that we are leader for slot, ending at slot_end_ns.  The
   next client step sends it once the block subscription is live.  It
   replaces any notice not sent yet, and is dropped if not sent before
   slot_end_ns. */

void
fd_bundle_client_queue_leader_window_info( fd_bundle_tile_t * ctx,
                                           ulong              slot,
                                           long               slot_end_ns );

/* fd_bundle_client_became_leader starts our block for slot, ending at
   slot_end_ns: Blocks for any other slot are dropped from here on, and
   its leader window info is queued.  The engine streams a slot only
   after that request, so none of this block can have been received
   yet.  Without a live block stream the block is lost at once. */

void
fd_bundle_client_became_leader( fd_bundle_tile_t * ctx,
                                ulong              slot,
                                long               slot_end_ns );

/* fd_bundle_client_harmonic_publish publishes staged block txns to
   verify, whole bundles only and at most budget txns.  Returns the
   number published. */

ulong
fd_bundle_client_harmonic_publish( fd_bundle_tile_t *  ctx,
                                   fd_stem_context_t * stem,
                                   ulong               budget );

/* ========== TPU endpoint functions ========== */

/* fd_bundle_tpu_client_grpc_callbacks provides callbacks for TPU grpc_client. */

extern fd_grpc_client_callbacks_t fd_bundle_tpu_client_grpc_callbacks;

/* fd_bundle_tpu_client_step drives the TPU endpoint client logic.
   Similar to fd_bundle_client_step but for the TPU connection. */

void
fd_bundle_tpu_client_step( fd_bundle_tile_t * bundle,
                           int *              charge_busy );

/* fd_bundle_tpu_tls_keylog is the fd_tls secrets callback for the TPU
   connection (keylog_fd must be open). */

void
fd_bundle_tpu_tls_keylog( void const * handshake,
                          void const * recv_secret,
                          void const * send_secret,
                          uint         encryption_level );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_bundle_fd_bundle_tile_private_h */
