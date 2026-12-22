/* Tests where leader shreds are sent, with turbine destinations mocked. */

#include "fd_stake_ci.h"
#include "../stem/fd_stem.h"

#define ROOT_IDX        (0U)
#define NEXT_LEADER_IDX (1U)

static fd_shred_dest_t          mock_sdest[1];
static fd_shred_dest_weighted_t mock_dests[2];

static ulong sent_cnt;
static ulong sent_sig[ 1024 ];

static void
mock_stem_publish( fd_stem_context_t * stem   FD_PARAM_UNUSED,
                   ulong               out_idx,
                   ulong               sig,
                   ulong               chunk  FD_PARAM_UNUSED,
                   ulong               sz     FD_PARAM_UNUSED,
                   ulong               ctl    FD_PARAM_UNUSED,
                   ulong               tsorig FD_PARAM_UNUSED,
                   ulong               tspub  FD_PARAM_UNUSED ) {
  FD_TEST( out_idx==1UL /* NET_OUT_IDX */ );
  FD_TEST( sent_cnt<1024UL );
  sent_sig[ sent_cnt++ ] = sig;
}

#define fd_stake_ci_get_sdest_for_slot(ci,slot) ((void)(ci), (void)(slot), mock_sdest)
#define fd_shred_dest_compute_first(s,shreds,cnt,out) (__extension__({ \
    for( ulong _i=0UL; _i<(cnt); _i++ ) (out)[ _i ] = ROOT_IDX;        \
    (out); }))
#define fd_shred_dest_leader_for_slot(s,slot) (NEXT_LEADER_IDX)
#define fd_shred_dest_idx_to_dest(s,idx)      (mock_dests+(idx))
#define fd_stem_publish                       mock_stem_publish

#include "fd_shred_tile.c"

#define SHRED_CNT (2UL*FD_FEC_SHRED_CNT)

static fd_shred_ctx_t ctx[1];
static fd_fec_set_t   set[1];
static uchar          net_mem[ 2UL*FD_NET_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));

static fd_shred_dest_weighted_t
dest( uint ip4, ushort port ) {
  return (fd_shred_dest_weighted_t){ .ip4 = ip4, .port = port };
}

static void
relayer_update( int status, uint ip4, ushort port ) {
  fd_bundle_tpu_update_t * upd = (fd_bundle_tpu_update_t *)net_mem;
  *upd = (fd_bundle_tpu_update_t){ .status = status, .shred_ip4_addr = ip4, .shred_port = port };
  ctx->in_kind[ 0 ]    = IN_KIND_BUNDLE;
  ctx->in[ 0 ].mem     = (fd_wksp_t *)net_mem;
  ctx->in[ 0 ].chunk0  = 0UL;
  ctx->in[ 0 ].wmark   = 0UL;
  FD_TEST( !before_frag( ctx, 0UL, 0UL, FD_BUNDLE_TPU_UPDATE ) );
  during_frag( ctx, 0UL, 0UL, FD_BUNDLE_TPU_UPDATE, 0UL, sizeof(fd_bundle_tpu_update_t), 0UL );
  after_frag( ctx, 0UL, 0UL, FD_BUNDLE_TPU_UPDATE, sizeof(fd_bundle_tpu_update_t), 0UL, 0UL, NULL );
}

/* expect_sent fans out one leader FEC set and checks that the first
   SHRED_CNT packets go to first, and how many go to each address. */

static void
expect_sent( fd_shred_dest_weighted_t first, ulong total ) {
  sent_cnt = 0UL;
  fan_out( ctx, NULL, set, 1, 0, 0UL );
  FD_TEST( sent_cnt==total*SHRED_CNT );
  ulong sig = fd_disco_netmux_sig( first.ip4, first.port, first.ip4, DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) );
  for( ulong i=0UL; i<sent_cnt; i++ ) FD_TEST( (sent_sig[ i ]==sig)==(i<SHRED_CNT) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );

  fd_shredder_t shredder[1] = {0}; /* shred version not known yet */
  ctx->shredder    = shredder;
  ctx->net_out_mem = (fd_wksp_t *)net_mem;

  fd_shred_dest_weighted_t harmonic = dest( FD_IP4_ADDR( 10,0,0,1 ), 8002 );
  fd_shred_dest_weighted_t moved    = dest( FD_IP4_ADDR( 10,0,0,2 ), 8002 );
  fd_shred_dest_weighted_t adtl     = dest( FD_IP4_ADDR( 10,0,0,3 ), 9000 );
  mock_dests[ ROOT_IDX        ]     = dest( FD_IP4_ADDR( 10,0,0,4 ), 8001 );
  mock_dests[ NEXT_LEADER_IDX ]     = dest( FD_IP4_ADDR( 10,0,0,5 ), 8001 );
  ctx->adtl_dests_leader[ 0 ] = adtl;
  ctx->adtl_dests_leader_cnt  = 1UL;

  /* No relayer: configured destinations, then turbine */
  expect_sent( adtl, 3UL );

  /* The relayer's receiver goes first */
  relayer_update( FD_BUNDLE_TPU_UPDATE_CONNECTED, harmonic.ip4, harmonic.port );
  expect_sent( harmonic, 4UL );

  /* It is cleared on disconnect, and replaced if the relayer moves */
  relayer_update( FD_BUNDLE_TPU_UPDATE_DISCONNECTED, 0U, 0 );
  expect_sent( adtl, 3UL );
  relayer_update( FD_BUNDLE_TPU_UPDATE_CONNECTED, moved.ip4, moved.port );
  expect_sent( moved, 4UL );
  relayer_update( FD_BUNDLE_TPU_UPDATE_CONNECTED, harmonic.ip4, harmonic.port );

  /* Each shred goes to it only once, however else it is reachable */
  ctx->adtl_dests_leader[ 0 ] = harmonic;
  expect_sent( harmonic, 3UL );
  mock_dests[ ROOT_IDX ] = harmonic;
  expect_sent( harmonic, 2UL );
  mock_dests[ NEXT_LEADER_IDX ] = harmonic;
  expect_sent( harmonic, 1UL );

  /* Same host on another port is a different destination */
  mock_dests[ ROOT_IDX ] = dest( harmonic.ip4, 8001 );
  expect_sent( harmonic, 2UL );

  /* A relayer without a receiver clears it */
  relayer_update( FD_BUNDLE_TPU_UPDATE_CONNECTED, 0U, 0 );
  ctx->adtl_dests_leader[ 0 ] = adtl;
  expect_sent( adtl, 3UL );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
