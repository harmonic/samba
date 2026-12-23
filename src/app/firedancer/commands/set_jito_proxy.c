#define _GNU_SOURCE
#include "../../shared/fd_config.h"
#include "../../shared/fd_action.h"
#include "../../shared/fd_bootinfo.h"
#include "../../../disco/bundle/fd_bundle_tile_private.h"
#include "../../../util/fd_util.h"

static void
set_jito_proxy_cmd_args( int *    pargc,
                         char *** pargv,
                         args_t * args ) {
  if( FD_UNLIKELY( *pargc<1 ) ) FD_LOG_ERR(( "missing argument (true or false)" ));

  char const * enabled_str = (*pargv)[ 0 ];
  (*pargc)--;
  (*pargv)++;

  if(      !strcmp( enabled_str, "true"  ) ) args->set_jito_proxy.enabled = 1;
  else if( !strcmp( enabled_str, "false" ) ) args->set_jito_proxy.enabled = 0;
  else FD_LOG_ERR(( "unrecognized argument `%s` (expected true or false)", enabled_str ));
}

static void
set_jito_proxy_cmd_fn( args_t *   args,
                       config_t * config ) {
  fd_bootinfo_adopt( config );
  fd_bootinfo_check_layout( config );
  ulong bundle_tile_idx = fd_topo_find_tile( &config->topo, "bundle", 0UL );
  if( FD_UNLIKELY( bundle_tile_idx==ULONG_MAX ) ) {
    FD_LOG_ERR(( "Bundle tile not found in topology (is [tiles.bundle.enabled] set?)" ));
  }

  fd_topo_tile_t const * bundle_tile = &config->topo.tiles[ bundle_tile_idx ];
  fd_topo_obj_t const *  bundle_obj  = &config->topo.objs[ bundle_tile->tile_obj_id ];
  fd_topo_join_workspace( &config->topo, &config->topo.workspaces[ bundle_obj->wksp_id ], FD_SHMEM_JOIN_MODE_READ_WRITE, FD_TOPO_CORE_DUMP_LEVEL_DISABLED );

  fd_bundle_tile_t * bundle_ctx = fd_topo_obj_laddr( &config->topo, bundle_tile->tile_obj_id );

  if( FD_UNLIKELY( !bundle_ctx->harmonic_block_mode ) ) {
    fd_topo_leave_workspaces( &config->topo );
    FD_LOG_ERR(( "set-jito-proxy requires [tiles.bundle.harmonic_block_mode]" ));
  }

  int const    enabled      = args->set_jito_proxy.enabled;
  char const * enabled_cstr = enabled ? "enabled" : "disabled";
  if( FD_UNLIKELY( bundle_ctx->jito_proxy==enabled ) ) {
    FD_LOG_NOTICE(( "jito proxy: already %s (no change)", enabled_cstr ));
    fd_topo_leave_workspaces( &config->topo );
    return;
  }

  /* The tile owns defer_reset (a bitfield), so signal it via reconnect_seq */
  FD_COMPILER_MFENCE();
  FD_VOLATILE( bundle_ctx->jito_proxy ) = enabled;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( bundle_ctx->reconnect_seq ) = FD_VOLATILE_CONST( bundle_ctx->reconnect_seq )+1UL;
  FD_COMPILER_MFENCE();

  FD_LOG_NOTICE(( "jito proxy: %s (connection reset requested)", enabled_cstr ));

  fd_topo_leave_workspaces( &config->topo );
}

static void
set_jito_proxy_args_help( fd_action_help_t * help ) {
  fd_action_help_arg( help, "<true|false>", NULL, "Whether to receive Jito packets and bundles" );
}

action_t fd_action_set_jito_proxy = {
  .name           = "set-jito-proxy",
  .args           = set_jito_proxy_cmd_args,
  .fn             = set_jito_proxy_cmd_fn,
  .require_config = 0, /* fd_bootinfo_adopt uses the running validator's published config */
  .perm           = NULL,
  .description    = "Enable or disable Jito packets and bundles in the running bundle tile",
  .detail         = "Overwrites the Jito proxy setting in the running bundle tile, then asks\n"
                    "it to drop its block engine connection.  The new setting is sent to the\n"
                    "block engine with the SetJitoProxy RPC when the connection is\n"
                    "re-established.\n"
                    "\n"
                    "This change is not persisted.  Restarting the validator reverts to\n"
                    "[tiles.bundle.jito_proxy] from the configuration file.\n",
  .usage          = "set-jito-proxy <true|false>",
  .args_help      = set_jito_proxy_args_help,
  .is_diagnostic  = 1,
};
