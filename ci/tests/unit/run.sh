#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tests/unit/run.sh -- build and run the pure-function unit tests: the
# Accept-Encoding parser (src/ngx_http_zstd_accept_encoding.h) and the
# .zst frame-header probe (src/ngx_http_zstd_frame_probe.h).
#
#   ci/tests/unit/run.sh            # regenerate parser slice, build, run
#   ci/tests/unit/run.sh clean      # remove build products
#   COVERAGE=1 ci/tests/unit/run.sh # also instrument, so ci/tools/coverage.sh
#                                   # can gcov src/ afterwards
#
# Env:
#   CC   compiler (default cc). Takes a full driver line, so CC="gcc -m32"
#        runs the suite as a 32-bit binary.
#
# Exit: 0 all checks passed, 1 a check failed or the parser-extraction
# guard tripped.
#
# Runs in well under a second, needs no nginx build tree, no network and no
# root: unlike the skeleton's scan core, the Accept-Encoding parser is pure,
# self-contained ASCII walking (see the header comment atop
# src/ngx_http_zstd_accept_encoding.h) that needs only ngx_strncasecmp() /
# ngx_strcasestrn(), which ci/fuzz/ngx_shim.h reproduces as faithful, cited
# copies of the upstream src/core/ngx_string.c implementations. There is
# therefore no dependency on ci/tools/nginx-tree.sh or a .build/ tree here --
# this layer is deliberately the cheapest one, so it is the one a derived
# change can afford to run on every save.
#
# WHAT IT DOES *NOT* DO: it does not re-implement the parser. This script
# runs ci/fuzz/extract_parser.sh first, exactly as the fuzz build does, so
# the tests always link the SHIPPED src/ngx_http_zstd_accept_encoding.h
# (and the zstd wrappers in src/ngx_http_zstd_common.h) -- never a
# hand-copied version that can drift from production.
#
# -Werror applies throughout: unlike the skeleton's scan-core layer, there is
# no upstream translation unit linked in here to exempt.
#
# See test_accept_encoding.c's header comment for the list of mutations this
# suite has been observed to catch (each named there, with the check that
# went red).

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
FUZZ_DIR="$ROOT/ci/fuzz"
BIN="$DIR/test_accept_encoding"
LEGACY_BIN="$DIR/test_accept_encoding_legacy"
CHAIN_BIN="$DIR/test_accept_encoding_chain"
GZIPLESS_BIN="$DIR/test_accept_encoding_gzipless"
PROBE_BIN="$DIR/test_static_probe"
VERSION_BIN="$DIR/test_version_policy"

if [ "${1:-}" = "clean" ]; then
    rm -f "$BIN" "$LEGACY_BIN" "$CHAIN_BIN" "$GZIPLESS_BIN" "$PROBE_BIN" "$VERSION_BIN" \
        "$DIR"/*.o "$DIR"/*.gcda "$DIR"/*.gcno
    echo "unit test binary removed"
    exit 0
fi

# Regenerate the extracted parser slice so this binary always links the
# shipped src/ngx_http_zstd_accept_encoding.h, never a stale copy.
# test_accept_encoding.c includes ci/fuzz/ headers by RELATIVE path, so a static
# analyser invoked from anywhere parses it without -I flags. That is deliberate:
# an analyser that cannot resolve an include skips the whole TU and reports no
# findings, which is indistinguishable from a clean result.
bash "$FUZZ_DIR/extract_parser.sh"

CC="${CC:-cc}"

OWN_CFLAGS=(-g -O1 -Wall -Wextra -Wshadow -Werror)

if [ "${COVERAGE:-0}" = 1 ]; then
    OWN_CFLAGS+=(--coverage)
    LINK_EXTRA=(--coverage)
else
    LINK_EXTRA=()
fi

echo "==> Building $BIN with ${CC}"
# shellcheck disable=SC2086  # $CC may legitimately carry flags (e.g. "gcc -m32")
$CC "${OWN_CFLAGS[@]}" -I"$FUZZ_DIR" -c "$DIR/test_accept_encoding.c" \
    -o "$DIR/test_accept_encoding.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$BIN" "$DIR/test_accept_encoding.o"

echo "==> Running"
# Bounded: a regression in the quoted-string walk can hang the scanner outright
# (one of the documented mutations does exactly that). Without a local timeout
# the job burns its whole 15-minute budget and the log never says which layer
# failed.
timeout 60s "$BIN"

echo "==> Building $LEGACY_BIN with ${CC} (nginx 1.22.1 header shape)"
# The shim omits ngx_table_elt_t.next under this define, so this compilation
# catches an accidental legacy ->next access as well as exercising the list walk.
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -DNGX_ZSTD_LEGACY_SHIM -I"$FUZZ_DIR" \
    -c "$DIR/test_accept_encoding_legacy.c" -o "$DIR/test_accept_encoding_legacy.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$LEGACY_BIN" "$DIR/test_accept_encoding_legacy.o"

echo "==> Running nginx 1.22.1-shaped Accept-Encoding checks"
timeout 60s "$LEGACY_BIN"

echo "==> Building $CHAIN_BIN with ${CC} (nginx 1.23+ chained headers)"
# This reuses the legacy fixture with the modern shim shape, proving the
# ordered duplicate-field contract in both nginx storage layouts.
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -I"$FUZZ_DIR" \
    -c "$DIR/test_accept_encoding_legacy.c" -o "$DIR/test_accept_encoding_chain.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$CHAIN_BIN" "$DIR/test_accept_encoding_chain.o"

echo "==> Running nginx 1.23+-shaped Accept-Encoding checks"
timeout 60s "$CHAIN_BIN"

echo "==> Building $GZIPLESS_BIN with ${CC} (nginx 1.23+, no accept_encoding field)"
# The shape of a --without-http_gzip_module build without --with-compat:
# ngx_http_request.h declares headers_in.accept_encoding only under
# NGX_HTTP_GZIP || NGX_HTTP_HEADERS, and this shim omits the member the same
# way. The request-field helper must take the list walk here by build shape,
# not by version; the fixture's cases then run under that arm with the
# ->next links present and ignored.
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -DNGX_ZSTD_GZIPLESS_SHIM -I"$FUZZ_DIR" \
    -c "$DIR/test_accept_encoding_legacy.c" -o "$DIR/test_accept_encoding_gzipless.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$GZIPLESS_BIN" "$DIR/test_accept_encoding_gzipless.o"

echo "==> Running nginx 1.23+ gzip-less Accept-Encoding checks"
timeout 60s "$GZIPLESS_BIN"

echo "==> Control: a helper that selects on version alone must not compile gzip-less"
# The build above proves the shipped guard compiles against the gzip-less
# shim; this proves the shim would catch the guard regressing to its old
# version-only form. The slice is mutated back to that form in a scratch
# tree mirroring the fixture's relative includes, and the same compile must
# fail on the missing member. The mutation has to match exactly once, or the
# control is checking nothing.
GUARD='#if (nginx_version >= 1023000) && (NGX_HTTP_GZIP || NGX_HTTP_HEADERS)'
if [ "$(grep -cFx -- "$GUARD" "$FUZZ_DIR/generated_parser.inc")" != 1 ]; then
    echo "FAIL: generated_parser.inc does not carry the field guard exactly once; the control cannot mutate it" >&2
    exit 1
fi
CONTROL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zstd-ae-guard-control.XXXXXX")"
trap 'rm -rf "$CONTROL_DIR"' EXIT
mkdir -p "$CONTROL_DIR/x/unit" "$CONTROL_DIR/fuzz"
cp "$DIR/test_accept_encoding_legacy.c" "$CONTROL_DIR/x/unit/"
cp "$FUZZ_DIR/ngx_shim.h" "$CONTROL_DIR/fuzz/"
# Whole-line fixed-string replacement: the guard carries && and ||, which
# no sed delimiter survives.
awk -v old="$GUARD" -v new='#if (nginx_version >= 1023000)' \
    '$0 == old { print new; next } { print }' "$FUZZ_DIR/generated_parser.inc" \
    >"$CONTROL_DIR/fuzz/generated_parser.inc"
if grep -qF 'NGX_HTTP_HEADERS' "$CONTROL_DIR/fuzz/generated_parser.inc"; then
    echo "FAIL: the control's mutation did not remove the field guard" >&2
    exit 1
fi
# shellcheck disable=SC2086
if $CC "${OWN_CFLAGS[@]}" -DNGX_ZSTD_GZIPLESS_SHIM -I"$CONTROL_DIR/fuzz" \
    -c "$CONTROL_DIR/x/unit/test_accept_encoding_legacy.c" \
    -o "$CONTROL_DIR/version_only.o" 2>"$CONTROL_DIR/version_only.err"; then
    echo "FAIL: a version-only guard compiled against the gzip-less shim; the shim still declares accept_encoding" >&2
    exit 1
fi
if ! grep -q 'no member named .*accept_encoding' "$CONTROL_DIR/version_only.err"; then
    echo "FAIL: the version-only control failed for a reason other than the missing field:" >&2
    head -5 "$CONTROL_DIR/version_only.err" >&2
    exit 1
fi
echo "    version-only guard refused gzip-less on the missing accept_encoding member, as required"

echo "==> Compiling a consumer that asks about the whole request only (compile-only)"
# test_accept_encoding_request_only.c includes the shipped header itself and
# calls ngx_http_zstd_request_coding_weight() alone, so
# ngx_http_zstd_coding_weight() has no caller in that translation unit. The
# fixtures above cannot show that: the slice they include carries
# ngx_http_zstd_accept_encoding(), which calls the wrapper. The header's
# nginx includes resolve to the stand-ins in ae-consumer/. The object goes
# to the scratch tree and is never linked.
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -I"$DIR/ae-consumer" \
    -c "$DIR/test_accept_encoding_request_only.c" \
    -o "$CONTROL_DIR/request_only.o"

echo "==> Control: with the single-value wrapper a plain static, that consumer must not compile"
# The header is copied into a scratch tree mirroring the fixture's relative
# include, with the wrapper's specifier line put back to plain static, and
# the same compile must fail on that function being unused. The mutation
# has to land exactly once, or the control is checking nothing.
mkdir -p "$CONTROL_DIR/static/ci/tests/unit" "$CONTROL_DIR/static/src"
cp "$DIR/test_accept_encoding_request_only.c" "$CONTROL_DIR/static/ci/tests/unit/"
awk '
    NR > 1 && /^ngx_http_zstd_coding_weight\(/ && prev == "static ngx_inline ngx_int_t" {
        prev = "static ngx_int_t"; n++
    }
    NR > 1 { print prev }
    { prev = $0 }
    END { print prev; exit n == 1 ? 0 : 1 }
' "$ROOT/src/ngx_http_zstd_accept_encoding.h" \
    >"$CONTROL_DIR/static/src/ngx_http_zstd_accept_encoding.h" || {
    echo "FAIL: ngx_http_zstd_accept_encoding.h does not declare ngx_http_zstd_coding_weight() static ngx_inline exactly once; the control cannot mutate it" >&2
    exit 1
}
# shellcheck disable=SC2086
if $CC "${OWN_CFLAGS[@]}" -I"$DIR/ae-consumer" \
    -c "$CONTROL_DIR/static/ci/tests/unit/test_accept_encoding_request_only.c" \
    -o "$CONTROL_DIR/static/request_only.o" 2>"$CONTROL_DIR/static/request_only.err"; then
    echo "FAIL: a plain static ngx_http_zstd_coding_weight() compiled in a consumer that never calls it" >&2
    exit 1
fi
if ! grep -q 'ngx_http_zstd_coding_weight.*unused-function' "$CONTROL_DIR/static/request_only.err"; then
    echo "FAIL: the plain-static control failed for a reason other than the unused wrapper:" >&2
    head -5 "$CONTROL_DIR/static/request_only.err" >&2
    exit 1
fi
echo "    plain-static wrapper refused as an unused function, as required"

# ---------------------------------------------------------------------------
# The .zst frame-header probe (src/ngx_http_zstd_frame_probe.h:
# ngx_http_zstd_static_probe_frame). Unlike the parser suite above there
# is no extraction step: the probe lives in its own shipped header (#270)
# and the TU includes it directly, so the binary can never link a
# hand-copied drifted version. The probe is pure arithmetic over a fixed
# 18-byte buffer -- no nginx tree, no libzstd, no filesystem -- so it belongs
# in this cheapest layer too.
# ---------------------------------------------------------------------------

echo "==> Building $PROBE_BIN with ${CC}"
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -c "$DIR/test_static_probe.c" \
    -o "$DIR/test_static_probe.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$PROBE_BIN" "$DIR/test_static_probe.o"

echo "==> Running"
# Bounded for the same reason as above; the probe has no loop that can run
# away, but a timeout costs nothing and keeps the layer's failure mode
# uniform.
timeout 60s "$PROBE_BIN"

echo "==> Building $VERSION_BIN with ${CC}"
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -c "$DIR/test_version_policy.c" \
    -o "$DIR/test_version_policy.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$VERSION_BIN" "$DIR/test_version_policy.o"

echo "==> Running libzstd version policy checks"
timeout 60s "$VERSION_BIN"
