#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
source_script=$root/ci/tools/build-windows.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

block=$(awk '
    /^OPENSSL_INSTALL_MARKER=/ { copy = 1 }
    copy { print }
    copy && /^fi$/ { exit }
' "$source_script")
grep -q 'OPENSSL_INSTALL_MARKER=' <<<"$block"
grep -q 'nmake install_sw' <<<"$block"

VER_OPENSSL=fixture
OPENSSL_OPT=no-shared
# No certificate-compression algorithm in the recovery cases: the block's
# algorithm check then has nothing to ask the installed headers.
OPENSSL_CERT_COMP=
export VER_OPENSSL OPENSSL_OPT OPENSSL_CERT_COMP
tree=$tmp/objs/lib/openssl-$VER_OPENSSL
mkdir -p "$tree"
log=$tmp/nmake.log
export log

perl() { :; }
cygpath() { printf '%s\n' "$2"; }
nmake() {
    printf '%s\n' "${1:-build}" >>"$log"
    # zlib's own makefile, as nmake treats it: an archive that is there is
    # newer than its objects and left alone; a missing one is made from
    # all of them.
    if [ "${!#}" = zlib.lib ]; then
        [ -f zlib.lib ] || echo complete >zlib.lib
        return 0
    fi
    if [ "${1:-}" = install_sw ]; then
        mkdir -p "$PWD/openssl/include/openssl"
        : >"$PWD/openssl/include/openssl/evp.h"
        printf '%s\n' "${CONFIG_H:-}" >"$PWD/openssl/include/openssl/configuration.h"
        if [ "${FAIL_INSTALL:-0}" = 1 ]; then
            return 1
        fi
        mkdir -p "$PWD/openssl/lib"
        : >"$PWD/openssl/lib/libssl.lib"
        : >"$PWD/openssl/lib/libcrypto.lib"
    fi
}
export -f perl cygpath nmake

cd "$tmp"
FAIL_INSTALL=1
export FAIL_INSTALL
set +e
(
    set -e
    eval "$block"
)
status=$?
set -e
if [ "$status" -eq 0 ]; then
    echo 'interrupted OpenSSL install unexpectedly succeeded' >&2
    exit 1
fi
marker=$tree/openssl/.install-complete
[ -f "$tree/openssl/include/openssl/evp.h" ]
[ ! -e "$marker" ]
[ "$(grep -c '^install_sw$' "$log")" -eq 1 ]

FAIL_INSTALL=0
export FAIL_INSTALL
eval "$block"
[ -f "$marker" ]
[ -f "$tree/openssl/lib/libssl.lib" ]
[ -f "$tree/openssl/lib/libcrypto.lib" ]
[ "$(grep -c '^install_sw$' "$log")" -eq 2 ]

# A completed install is restartable and must not invoke nmake again.
eval "$block"
[ "$(grep -c '^install_sw$' "$log")" -eq 2 ]

# The marker is the record of how the tree was configured: it holds the
# option line, which the stale-tree check below compares.
[ "$(cat "$marker")" = "$OPENSSL_OPT" ]

# Certificate compression: an algorithm Configure accepted but the build
# does not have must stop the run by name and leave no marker.
unlink "$marker"
OPENSSL_CERT_COMP="zlib zstd"
CONFIG_H=$'#  define OPENSSL_NO_ZLIB_DYNAMIC\r\n#  define OPENSSL_NO_ZSTD\r\n#  define OPENSSL_NO_ZSTD_DYNAMIC\r'
export OPENSSL_CERT_COMP CONFIG_H
set +e
out=$( (
    set -e
    eval "$block"
) 2>&1)
status=$?
set -e
if [ "$status" -eq 0 ]; then
    echo 'a build without the configured zstd was accepted' >&2
    exit 1
fi
grep -q 'configured for zstd but built without' <<<"$out"
[ ! -e "$marker" ]

# The *_DYNAMIC twin of a define stays set in a static build and is not
# the algorithm being off; nor is another algorithm's define. CRLF line
# ends, as perl writes the header on Windows.
CONFIG_H=$'#  define OPENSSL_NO_ZLIB_DYNAMIC\r\n#  define OPENSSL_NO_ZSTD_DYNAMIC\r\n#  define OPENSSL_NO_BROTLI\r'
export CONFIG_H
eval "$block"
[ "$(cat "$marker")" = "$OPENSSL_OPT" ]

# Mutation control: without the end-of-name anchor the _DYNAMIC twin
# reads as the algorithm being off and the good build above is refused.
unlink "$marker"
mutant=${block/'[[:space:]]*\$"'/'"'}
[ "$mutant" != "$block" ]
set +e
(
    set -e
    eval "$mutant"
) >/dev/null 2>&1
status=$?
set -e
if [ "$status" -eq 0 ]; then
    echo 'the unanchored algorithm check accepted what it should refuse' >&2
    exit 1
fi
OPENSSL_CERT_COMP=
export OPENSSL_CERT_COMP
eval "$block"
[ -f "$marker" ]

# Mutation control: the old evp.h guard would accept the partial first
# install and fail to create the completion marker on retry.
unlink "$marker"
mutant=${block/\[ ! -f \"\$OPENSSL_INSTALL_MARKER\" \]/[ ! -f \"objs\/lib\/openssl-\$VER_OPENSSL\/openssl\/include\/openssl\/evp.h\" ]}
eval "$mutant"
if [ -e "$marker" ]; then
    echo 'evp.h-guard mutation unexpectedly repaired the partial install' >&2
    exit 1
fi

echo 'Windows OpenSSL interrupted-install recovery: PASS'

# A pre-built OpenSSL is reused only when it was configured the way this
# run would configure it; the marker's option line decides, and an empty
# marker (a tree from before the line was recorded) counts as the plain
# set.
stale=$(awk '
    /^_ossl=/ { copy = 1 }
    copy { print }
    copy && /^fi$/ { exit }
' "$source_script")
grep -q 'rm -rf "\$_ossl"' <<<"$stale"
OPENSSL_OPT_PLAIN=no-shared
export OPENSSL_OPT_PLAIN

stale_case() { # block marker-content|- options -> kept | removed
    local dir=$tmp/stale/objs/lib
    rm -rf "$tmp/stale"
    mkdir -p "$dir/openssl-$VER_OPENSSL/openssl"
    [ "$2" = - ] || printf '%s' "$2" >"$dir/openssl-$VER_OPENSSL/openssl/.install-complete"
    (
        cd "$dir"
        OPENSSL_OPT=$3
        eval "$1"
    ) >/dev/null 2>&1
    if [ -d "$dir/openssl-$VER_OPENSSL" ]; then echo kept; else echo removed; fi
}
expect() { # description want got
    if [ "$2" != "$3" ]; then
        echo "stale OpenSSL tree: $1: expected $2, got $3" >&2
        exit 1
    fi
}
expect 'old empty marker, plain build' kept "$(stale_case "$stale" '' no-shared)"
expect 'old empty marker, compression now on' removed "$(stale_case "$stale" '' 'no-shared zlib')"
expect 'same option line' kept "$(stale_case "$stale" 'no-shared zlib' 'no-shared zlib')"
expect 'compression switched off' removed "$(stale_case "$stale" 'no-shared zlib' no-shared)"
expect 'no marker (interrupted build, left to the recovery path)' kept "$(stale_case "$stale" - 'no-shared zlib')"

# Mutation control: without the empty-marker rule every existing
# workspace would rebuild OpenSSL once for nothing.
stale_mutant=${stale/'${_built:-$OPENSSL_OPT_PLAIN}'/'$_built'}
[ "$stale_mutant" != "$stale" ]
expect 'mutant drops the empty-marker rule' removed "$(stale_case "$stale_mutant" '' no-shared)"

echo 'Windows OpenSSL stale-tree and algorithm checks: PASS'

# The complete zlib is archived afresh on every run. After a run with
# certificate compression off, nginx's nine-object archive is there and
# newer than every object, so nmake alone would call it up to date and
# OpenSSL would fail to link against it.
zlib_block=$(awk '
    /^# zlib for certificate compression/ { seen = 1 }
    seen && /^if / { copy = 1 }
    copy { print }
    copy && /^fi$/ { exit }
' "$source_script")
grep -q 'win32/Makefile.msc' <<<"$zlib_block"
VER_ZLIB=fixture
WITH_CERT_COMPRESSION=1
export VER_ZLIB WITH_CERT_COMPRESSION
zdir=$tmp/objs/lib/zlib-$VER_ZLIB
mkdir -p "$zdir"
cd "$tmp"
echo nine-objects >"$zdir/zlib.lib"
eval "$zlib_block"
[ "$(cat "$zdir/zlib.lib")" = complete ]

# Mutation control: without the delete the stale archive survives.
echo nine-objects >"$zdir/zlib.lib"
zlib_mutant=$(sed '/rm -f zlib\.lib/d' <<<"$zlib_block")
[ "$zlib_mutant" != "$zlib_block" ]
eval "$zlib_mutant"
if [ "$(cat "$zdir/zlib.lib")" != nine-objects ]; then
    echo 'the stub nmake rebuilt a current archive; the control proves nothing' >&2
    exit 1
fi

# Off means off: the block leaves nginx's archive alone.
WITH_CERT_COMPRESSION=0
export WITH_CERT_COMPRESSION
eval "$zlib_block"
[ "$(cat "$zdir/zlib.lib")" = nine-objects ]

echo 'Windows complete-zlib rebuild: PASS'
