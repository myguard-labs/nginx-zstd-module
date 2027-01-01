/*
 * Stand-ins for the three nginx headers that
 * src/ngx_http_zstd_accept_encoding.h includes, so that
 * ../test_accept_encoding_request_only.c can include that header whole.
 * Everything comes from ci/fuzz/ngx_shim.h, the surface the unit suite
 * and the fuzz target already compile the parser against.
 */

#ifndef NGX_AE_CONSUMER_CONFIG_H
#define NGX_AE_CONSUMER_CONFIG_H

#include "../../../fuzz/ngx_shim.h"

#endif /* NGX_AE_CONSUMER_CONFIG_H */
