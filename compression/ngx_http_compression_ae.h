/*
 * Accept-Encoding for both compression modules: the response's Vary
 * lines and the request's first Accept-Encoding field line, as
 * header-statics, behind the include that brings the parser.
 *
 * The parser (RFC 9110 §12.5.3 / §12.4.2) is the parent's
 * ../src/ngx_http_zstd_accept_encoding.h, used as it stands. The
 * negotiation calls ngx_http_zstd_request_coding_weight(), which takes
 * the coding as data and length and reads EVERY Accept-Encoding line of
 * the request: RFC 9110 §5.3 makes repeated field lines one
 * comma-joined field. It reads headers_in.accept_encoding where nginx
 * declares that field and walks the header list where it does not (a
 * build without the gzip module and without --with-compat).
 *
 * Weight semantics: an explicit token always decides (even q=0, which
 * then overrides a permissive "*"); with no explicit token the "*"
 * wildcard applies only when the caller allows it — base codings do,
 * dictionary codings (dcz/dcb) must not, since only a client that
 * actually holds the dictionary can decode them.
 *
 * On top of the parser, in the filter's election: an expressed
 * whole-field gzip refusal VETOES core gzip through its own
 * gzip_tested/gzip_ok flags, and the one remaining first-line
 * asymmetry (an allowance visible only on a later line) fails closed
 * to identity in core's own read — never a wrong compression.
 */

#ifndef NGX_HTTP_COMPRESSION_AE_H
#define NGX_HTTP_COMPRESSION_AE_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "../src/ngx_http_zstd_accept_encoding.h"


/*
 * Vary: Accept-Encoding, emitted BY CONSTRUCTION on any response whose
 * representation was negotiated on Accept-Encoding — parent #163's
 * hardening, ported. The hazard it closes: r->gzip_vary alone is only
 * a REQUEST for the header. ngx_http_header_filter_module honours it
 * solely under "gzip_vary on" and CLEARS the flag otherwise, so the
 * default "gzip_vary off" used to ship a negotiated compressed body
 * with no Vary at all — and a shared cache would then hand the
 * zstd/brotli representation to a client that sent no matching
 * Accept-Encoding, i.e. an undecodable body. That correctness property
 * belonged to a directive this module does not own; now it does not.
 *
 * With the gzip module we still set r->gzip_vary (other modules read
 * the flag — e.g. a Vary-flattening filter that keys on it alone), then
 * defer to nginx when the directive is on and emit our own line when it
 * is off. The two emitters are mutually exclusive, so exactly one line
 * results in every build/directive combination. The dedup scan guards
 * the case where a preceding filter already pushed the field.
 *
 * Header-static like the parser — since the filter/static MODULE
 * SPLIT each module carries its own copy, so neither .so links symbols
 * from the other (the static module links nothing at all).
 */
static ngx_inline ngx_int_t
ngx_http_compression_vary(ngx_http_request_t *r)
{
    ngx_uint_t        i;
    ngx_table_elt_t  *v, *h;
    ngx_list_part_t  *part;
#if (NGX_HTTP_GZIP)
    ngx_http_core_loc_conf_t  *clcf;

    r->gzip_vary = 1;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    if (clcf != NULL && clcf->gzip_vary) {
        /* nginx's header filter emits the line from r->gzip_vary */
        return NGX_OK;
    }
#endif

    for (part = &r->headers_out.headers.part, h = part->elts, i = 0;
         /* void */;
         i++)
    {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].hash == 0) {
            continue;
        }

        if (h[i].key.len == sizeof("Vary") - 1
            && ngx_strncasecmp(h[i].key.data, (u_char *) "Vary",
                               sizeof("Vary") - 1) == 0)
        {
            /*
             * "Accept-Encoding" must be matched among the value's
             * comma-separated tokens (parent #200 row n11): an
             * exact-value compare misses an origin's
             * "Vary: Accept-Encoding, Cookie" and doubles the token
             * on a second line. Trim OWS per token, compare
             * case-insensitively (the values are header names).
             */
            u_char  *p = h[i].value.data;
            u_char  *end = h[i].value.data + h[i].value.len;

            while (p < end) {
                u_char  *tstart, *tend;

                while (p < end && (*p == ' ' || *p == '\t')) {
                    p++;
                }
                if (p >= end) {
                    break;
                }

                tstart = p;
                while (p < end && *p != ',') {
                    p++;
                }
                tend = p;

                while (tend > tstart
                       && (*(tend - 1) == ' ' || *(tend - 1) == '\t'))
                {
                    tend--;
                }

                if (tend - tstart == sizeof("Accept-Encoding") - 1
                    && ngx_strncasecmp(tstart,
                                       (u_char *) "Accept-Encoding",
                                       sizeof("Accept-Encoding") - 1) == 0)
                {
                    return NGX_OK;
                }

                if (p < end && *p == ',') {
                    p++;
                }
            }
        }
    }

    v = ngx_list_push(&r->headers_out.headers);
    if (v == NULL) {
        return NGX_ERROR;
    }
    v->hash = 1;
    v->next = NULL;
    ngx_str_set(&v->key, "Vary");
    ngx_str_set(&v->value, "Accept-Encoding");
    return NGX_OK;
}


/*
 * The Vary of a response chosen with the client's dictionary in view: ONE
 * line naming the three request fields that select it. The filter module
 * pushes it in a location with dictionaries
 * (ngx_http_compression_emit_vary), and the static module for a sidecar
 * it kept after asking the filter about the client's dictionary
 * (ngx_http_compression_vary_dict() below). Spelled once, so the two
 * modules cannot drift on it.
 */
#define NGX_HTTP_COMPRESSION_DICT_VARY                                       \
    "Accept-Encoding, Available-Dictionary, Sec-Fetch-Site"


/*
 * Make NGX_HTTP_COMPRESSION_DICT_VARY the response's Vary line.
 *
 * Three callers, and it is safe for all of them to reach it on one
 * request. The filter module, for a location with dictionaries. The
 * static module's dictionary bypass when it stands aside: whatever the
 * filter then does with the response, including nothing (a type or a
 * length it declines, or no filter module in the cycle), that response
 * was chosen on Available-Dictionary and must say so, or the identity
 * body goes into a shared cache with no Vary at all (the parent's static
 * module has pushed its key before declining since #222). And the bypass
 * when the filter turned the client's dictionary down and a sidecar is
 * served after all: under Accept-Encoding alone, a shared cache would
 * keep serving that sidecar to a client whose dictionary the filter
 * does hold.
 *
 * One line, however many callers. A line that already has the value is
 * left alone. A line with the value "Accept-Encoding" alone, which
 * ngx_http_compression_vary() above pushed for a usable sidecar, is
 * widened in place, and the r->gzip_vary delegation is withdrawn so the
 * core header filter adds no Accept-Encoding line beside this one.
 */
static ngx_inline ngx_int_t
ngx_http_compression_vary_dict(ngx_http_request_t *r)
{
    ngx_uint_t        i;
    ngx_table_elt_t  *v, *h;
    ngx_list_part_t  *part;

#if (NGX_HTTP_GZIP)
    r->gzip_vary = 0;
#endif

    for (part = &r->headers_out.headers.part, h = part->elts, i = 0;
         /* void */;
         i++)
    {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].hash == 0
            || h[i].key.len != sizeof("Vary") - 1
            || ngx_strncasecmp(h[i].key.data, (u_char *) "Vary",
                               sizeof("Vary") - 1) != 0)
        {
            continue;
        }

        if (h[i].value.len == sizeof(NGX_HTTP_COMPRESSION_DICT_VARY) - 1
            && ngx_strncasecmp(h[i].value.data,
                               (u_char *) NGX_HTTP_COMPRESSION_DICT_VARY,
                               sizeof(NGX_HTTP_COMPRESSION_DICT_VARY) - 1)
               == 0)
        {
            return NGX_OK;
        }

        if (h[i].value.len == sizeof("Accept-Encoding") - 1
            && ngx_strncasecmp(h[i].value.data, (u_char *) "Accept-Encoding",
                               sizeof("Accept-Encoding") - 1) == 0)
        {
            ngx_str_set(&h[i].value, NGX_HTTP_COMPRESSION_DICT_VARY);
            return NGX_OK;
        }
    }

    v = ngx_list_push(&r->headers_out.headers);
    if (v == NULL) {
        return NGX_ERROR;
    }
    v->hash = 1;
    v->next = NULL;
    ngx_str_set(&v->key, "Vary");
    ngx_str_set(&v->value, NGX_HTTP_COMPRESSION_DICT_VARY);
    return NGX_OK;
}


/* the request's FIRST Accept-Encoding header: parsed field with the
 * gzip module, list walk without. Presence/Vary decisions only — the
 * negotiation itself reads the WHOLE field via
 * ngx_http_zstd_request_coding_weight() */
static ngx_inline ngx_table_elt_t *
ngx_http_compression_ae_header(ngx_http_request_t *r)
{
#if (NGX_HTTP_GZIP)
    return r->headers_in.accept_encoding;
#else
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    part = &r->headers_in.headers.part;
    h = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len == sizeof("Accept-Encoding") - 1
            && ngx_strncasecmp(h[i].key.data, (u_char *) "Accept-Encoding",
                               sizeof("Accept-Encoding") - 1) == 0)
        {
            return &h[i];
        }
    }

    return NULL;
#endif
}


#endif /* NGX_HTTP_COMPRESSION_AE_H */
