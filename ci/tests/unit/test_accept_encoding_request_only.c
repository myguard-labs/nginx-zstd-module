/*
 * Compile-only: a consumer of src/ngx_http_zstd_accept_encoding.h that
 * asks about the whole request and never calls the single-value wrapper,
 * ngx_http_zstd_coding_weight(). The compression branch's two modules
 * are consumers of this kind.
 *
 * ci/tests/unit/run.sh compiles this file with -Werror and neither links
 * nor runs it. The header is included whole. The slice the other
 * fixtures use would not do: it also carries
 * ngx_http_zstd_accept_encoding() from ngx_http_zstd_common.h, which
 * calls the wrapper, and a wrapper with a caller is not unused. The
 * nginx headers the header asks for are the stand-ins in ae-consumer/,
 * which run.sh puts on the include path.
 *
 * As a plain static the wrapper is an unused function here, and run.sh's
 * control puts that specifier back to prove the compile then fails on it.
 */
#include "../../../src/ngx_http_zstd_accept_encoding.h"

ngx_int_t ngx_http_zstd_test_request_only(ngx_http_request_t *r);

ngx_int_t
ngx_http_zstd_test_request_only(ngx_http_request_t *r)
{
    return ngx_http_zstd_request_coding_weight(r, "zstd", sizeof("zstd") - 1,
                                               1);
}
