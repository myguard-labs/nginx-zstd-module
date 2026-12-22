#!/usr/bin/env bash
#
# Hermetic regression test for ci/tools/bump-versions.sh.
#
# Audit A30-F4 first: the script used stale pre-move paths (tools/keys/,
# tools/ci-build.sh) that do not exist after the tools/ -> ci/tools/ move,
# so a real bump could not import the PGP keyring, and a matrix/pin
# replacement that matched nothing failed silently, leaving a partial edit.
#
# Then the pins the weekly bump did not know about: the harness jobs'
# static mainline pin (HARNESS_NGINX_VERSION, in two workflows) and the
# Windows build's sources (ci/tools/windows-pins.sh) were bumped by hand or
# not at all. The cases below cover every pin the script rewrites, the
# forward-only rule for release-API feeds, the fail-loud / no-partial-edit
# rule for every mutator, the resolve/apply split (every digest fetched
# before any file is touched, so a dead mirror part-way edits nothing), and
# the staged apply (mutators edit copies, installed together, so a mutator
# failing on the second file leaves every tracked file unchanged).
#
# This test builds a scratch copy of the repo layout the script actually
# needs (ci/tools/ci-build.sh, ci/tools/keys/*.key, ci/tools/windows-pins.sh,
# .github/workflows/{ci-deep,harness-fault-arms}.yml) and stubs curl/gpg on
# PATH so no network is used. Each case name is asserted individually.
#
# Usage: ci/tools/test_bump_versions.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUMP_SCRIPT="$REPO_ROOT/ci/tools/bump-versions.sh"

fail=0
SANDBOXES=()
cleanup_sandboxes() {
    local dir
    for dir in "${SANDBOXES[@]}"; do
        rm -rf -- "$dir"
    done
}
trap cleanup_sandboxes EXIT
say() { printf '%s\n' "$*"; }
ok() { printf 'OK: %s\n' "$*"; }
bad() {
    printf 'FAIL: %s\n' "$*"
    fail=1
}

# The sandbox's current pins. Every stubbed feed answers these unless a case
# overrides it, so a case changes exactly the pins it names.
CUR_STABLE=1.30.4
CUR_MAINLINE=1.31.4
CUR_ANGIE=1.12.1
CUR_PCRE2=10.44
CUR_ZLIB=1.3.1
CUR_OPENSSL=4.0.1
CUR_ZSTD=1.5.7
CUR_ARCH=1.30.5

# make_sandbox VARNAME  -- creates a scratch repo layout under a temp dir and
# assigns its path to VARNAME.
make_sandbox() {
    # shellcheck disable=SC2034  # nameref out-parameter, assigned for the caller
    local -n out="$1"
    local dir
    dir="$(mktemp -d "${TMPDIR:-/tmp}/http-zstd-bump-test.XXXXXX")"
    SANDBOXES+=("$dir")
    mkdir -p "$dir/ci/tools/keys" "$dir/.github/workflows"
    cat >"$dir/ci/tools/keys/dummy.key" <<'EOF'
dummy keyring placeholder
EOF
    cat >"$dir/ci/tools/ci-build.sh" <<'EOF'
#!/bin/bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
declare -A ANGIE_SHA256=(
    ["1.12.1"]="aaaa"
)
declare -A NGINX_SHA256=(
    ["1.30.4"]="bbbb"
)
KEYRING_DIR="$SCRIPT_DIR/keys"
EOF
    cat >"$dir/ci/tools/windows-pins.sh" <<'EOF'
# sandbox copy of ci/tools/windows-pins.sh -- data only
# shellcheck shell=sh disable=SC2034
VER_NGINX=1.31.4
SHA_NGINX=cccc1
VER_PCRE2=10.44
SHA_PCRE2=cccc2
VER_OPENSSL=4.0.1
SHA_OPENSSL=cccc3
VER_ZLIB=1.3.1
SHA_ZLIB=cccc4
VER_NASM=3.02
SHA_NASM=cccc5
VER_ZSTD=1.5.7
SHA_ZSTD=cccc6
EOF
    cat >"$dir/.github/workflows/ci-deep.yml" <<'EOF'
env:
  NGINX_VERSION: ""
  HARNESS_NGINX_VERSION: "1.31.4"
jobs:
  build-flavors:
    strategy:
      matrix:
        include:
          - version: "1.31.2"
            label: mainline
          - version: "1.30.4"
            label: stable
          - version: "1.12.1"
            label: angie
EOF
    cat >"$dir/.github/workflows/harness-fault-arms.yml" <<'EOF'
env:
  FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true
  HARNESS_NGINX_VERSION: "1.31.4"
EOF
    mkdir -p "$dir/packaging/arch"
    cat >"$dir/packaging/arch/PKGBUILD" <<'EOF'
# sandbox copy of packaging/arch/PKGBUILD -- the pin lines, as makepkg reads them

pkgname=nginx-mod-zstd
pkgver=0.90.8
pkgrel=2
_nginxver=1.30.5

depends=(
  'glibc'
  "nginx=${_nginxver}"
  'zstd>=1.4.0'
)
makedepends=("nginx-src=${_nginxver}")
EOF
    printf '%s\n' \
        'pkgbase = nginx-mod-zstd' \
        '	pkgver = 0.90.8' \
        '	pkgrel = 2' \
        '	makedepends = nginx-src=1.30.5' \
        '	depends = glibc' \
        '	depends = nginx=1.30.5' \
        '	depends = zstd>=1.4.0' \
        '' \
        'pkgname = nginx-mod-zstd' >"$dir/packaging/arch/.SRCINFO"
    cp "$BUMP_SCRIPT" "$dir/ci/tools/bump-versions.sh"
    cp "$REPO_ROOT/ci/tools/nginx-releases.sh" "$dir/ci/tools/nginx-releases.sh"
    # shellcheck disable=SC2034  # nameref out-parameter, read by the caller
    out="$dir"
}

# stub_bin DIR -- creates PATH-shadowing curl/gpg stubs and prints the bin
# dir to prepend to PATH. Reads NEW_* env for what each feed's "latest"
# should resolve to; any not set answers the sandbox's current pin. FAIL_URL,
# when set, makes every fetch whose URL contains it fail like a dead mirror.
stub_bin() {
    local dir="$1" bindir="$1/bin"
    mkdir -p "$bindir"
    cat >"$bindir/curl" <<EOF
#!/bin/bash
# Fake GitHub release APIs (nginx included) / tarball fetch.
[ -z "\${CURL_ARGV_LOG:-}" ] || printf '%s\n' "\$@" >>"\$CURL_ARGV_LOG"
url=""
out=""
prev=""
fail_url="${FAIL_URL:-}"
nginx_feed="${NGINX_FEED:-json}"
for a in "\$@"; do
    case "\$a" in http*) url="\$a" ;; esac
    [ "\$prev" = "-o" ] && out="\$a"
    [ "\$prev" = "--config" ] && [ "\$a" = "-" ] && cat >>"\${CURL_HEADER_LOG:-/dev/null}"
    prev="\$a"
done
if [ -n "\$fail_url" ]; then
    case "\$url" in *"\$fail_url"*) echo "curl: (22) stub: \$url unreachable" >&2; exit 22 ;; esac
fi
case "\$url" in
    *api.github.com/repos/nginx/nginx/releases?per_page=30\&page=*)
        page="\${url##*page=}"
        # The feed as GitHub serves it, plus decoys every case must ignore:
        # a legacy line listed FIRST (order must not matter), a draft and a
        # prerelease newer than everything, and a tag of another shape.
        # A full page (30 entries) tells the script there may be more.
        full_page_of_mainline() { # 30 odd-minor entries older than the mainline pin
            local i sep=""
            echo "["
            for i in \$(seq 1 30); do
                echo " \${sep}{\"tag_name\": \"release-1.29.\$i\", \"draft\": false, \"prerelease\": false}"
                sep=","
            done
            echo "]"
        }
        case "\$nginx_feed" in
            html)
                echo "<html>Mainline version nginx-${NEW_MAINLINE:-$CUR_MAINLINE}.tar.gz</html>" ;;
            no-even)
                echo "[{\"tag_name\": \"release-${NEW_MAINLINE:-$CUR_MAINLINE}\", \"draft\": false, \"prerelease\": false}]" ;;
            malformed-only)
                echo '[{"tag_name": "release-9.98.1", "prerelease": false},'
                echo ' {"tag_name": "release-9.98.2", "draft": 0, "prerelease": false},'
                echo ' {"tag_name": "release-9.98.3", "draft": "false", "prerelease": false},'
                echo ' {"tag_name": "release-9.98.4", "draft": null, "prerelease": false},'
                echo ' {"tag_name": "release-9.98.5", "draft": false},'
                echo ' {"tag_name": "release-9.98.6", "draft": false, "prerelease": 0},'
                echo ' {"tag_name": "release-9.98.7", "draft": false, "prerelease": "false"},'
                echo ' {"tag_name": "release-9.98.8", "draft": false, "prerelease": null}]' ;;
            paged)
                # Stable only appears on page two, behind a full page of mainline.
                if [ "\$page" = 1 ]; then
                    echo "[{\"tag_name\": \"release-${NEW_MAINLINE:-$CUR_MAINLINE}\", \"draft\": false, \"prerelease\": false},"
                    for i in \$(seq 1 28); do
                        echo " {\"tag_name\": \"release-1.29.\$i\", \"draft\": false, \"prerelease\": false},"
                    done
                    echo " {\"tag_name\": \"release-1.29.30\", \"draft\": false, \"prerelease\": false}]"
                else
                    echo "[{\"tag_name\": \"release-1.28.0\", \"draft\": false, \"prerelease\": false},"
                    echo " {\"tag_name\": \"release-${NEW_STABLE:-$CUR_STABLE}\", \"draft\": false, \"prerelease\": false}]"
                fi ;;
            legacy-first)
                # Page one is full and carries a recently created LEGACY even
                # release beside the mainline; the newer stable line is on
                # page two. Stopping at "both parities seen" would pin the
                # legacy release as stable.
                if [ "\$page" = 1 ]; then
                    echo "[{\"tag_name\": \"release-${NEW_MAINLINE:-$CUR_MAINLINE}\", \"draft\": false, \"prerelease\": false},"
                    echo " {\"tag_name\": \"release-1.28.9\", \"draft\": false, \"prerelease\": false},"
                    for i in \$(seq 1 27); do
                        echo " {\"tag_name\": \"release-1.29.\$i\", \"draft\": false, \"prerelease\": false},"
                    done
                    echo " {\"tag_name\": \"release-1.29.30\", \"draft\": false, \"prerelease\": false}]"
                else
                    echo "[{\"tag_name\": \"release-${NEW_STABLE:-$CUR_STABLE}\", \"draft\": false, \"prerelease\": false}]"
                fi ;;
            endless)
                # Every page is full and never shows a stable: the cap must end it.
                full_page_of_mainline ;;
            capped)
                # Every page is full and carries BOTH parities, newer than the
                # pins: a read that stops at the cap must not pick from them.
                echo "["
                for i in \$(seq 1 15); do
                    echo " {\"tag_name\": \"release-1.30.\$((i + 4))\", \"draft\": false, \"prerelease\": false},"
                    echo " {\"tag_name\": \"release-1.31.\$((i + 4))\", \"draft\": false, \"prerelease\": false}\$([ "\$i" -lt 15 ] && echo ,)"
                done
                echo "]" ;;
            *)
                echo "[{\"tag_name\": \"release-1.28.0\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"release-1.33.0\", \"draft\": true, \"prerelease\": false},"
                echo " {\"tag_name\": \"release-1.33.1\", \"draft\": false, \"prerelease\": true},"
                echo " {\"tag_name\": \"release-9.98.1\", \"prerelease\": false},"
                echo " {\"tag_name\": \"release-9.98.2\", \"draft\": 0, \"prerelease\": false},"
                echo " {\"tag_name\": \"release-9.98.3\", \"draft\": \"false\", \"prerelease\": false},"
                echo " {\"tag_name\": \"release-9.98.4\", \"draft\": null, \"prerelease\": false},"
                echo " {\"tag_name\": \"release-9.98.5\", \"draft\": false},"
                echo " {\"tag_name\": \"release-9.98.6\", \"draft\": false, \"prerelease\": 0},"
                echo " {\"tag_name\": \"release-9.98.7\", \"draft\": false, \"prerelease\": \"false\"},"
                echo " {\"tag_name\": \"release-9.98.8\", \"draft\": false, \"prerelease\": null},"
                echo " {\"tag_name\": \"v9.9.9\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"release-${NEW_STABLE:-$CUR_STABLE}\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"release-${NEW_MAINLINE:-$CUR_MAINLINE}\", \"draft\": false, \"prerelease\": false}]" ;;
        esac
        exit 0 ;;
    *api.github.com/repos/webserver-llc/angie/releases/latest*)
        echo "{\"tag_name\": \"${NEW_ANGIE:-$CUR_ANGIE}\"}"
        exit 0 ;;
    *api.github.com/repos/PCRE2Project/pcre2/releases/latest*)
        echo "{\"tag_name\": \"pcre2-${NEW_PCRE2:-$CUR_PCRE2}\"}"
        exit 0 ;;
    *api.github.com/repos/madler/zlib/releases/latest*)
        echo "{\"tag_name\": \"v${NEW_ZLIB:-$CUR_ZLIB}\"}"
        exit 0 ;;
    *api.github.com/repos/openssl/openssl/releases?per_page=100\&page=*)
        # The paged list, newest-created first as GitHub serves it. The
        # pinned line's release is NEW_OPENSSL (default: the pin itself);
        # every shape also carries decoys the reader must skip: a draft and
        # a prerelease above everything, and a tag of another shape.
        page="\${url##*page=}"
        decoys() {
            echo " {\"tag_name\": \"openssl-9.9.9\", \"draft\": true, \"prerelease\": false},"
            echo " {\"tag_name\": \"openssl-9.9.8\", \"draft\": false, \"prerelease\": true},"
            echo " {\"tag_name\": \"OpenSSL_1_1_1w\", \"draft\": false, \"prerelease\": false},"
        }
        case "${OPENSSL_FEED:-json}" in
            multiline)
                # Five lines shipped the same day, the OLDEST line created
                # LAST: GitHub's "latest release" is 3.4.8 here, and a
                # reader that took it would hold at the pin and miss the
                # pinned major's release. That major has two lines, as 4.0
                # and 4.1 are: 4.0's patch was created after 4.1's and
                # comes first, and 4.1's previous release follows, so the
                # answer (NEW_OPENSSL, above 4.1.0) is neither the first
                # nor the last release the reader meets on the major.
                echo "["; decoys
                echo " {\"tag_name\": \"openssl-3.4.8\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-3.5.9\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-3.6.5\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-4.0.3\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-${NEW_OPENSSL:-$CUR_OPENSSL}\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-4.1.0\", \"draft\": false, \"prerelease\": false}]" ;;
            newer-major)
                # A new major above the pinned line, created after it.
                echo "["; decoys
                echo " {\"tag_name\": \"openssl-5.0.0\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-${NEW_OPENSSL:-$CUR_OPENSSL}\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-3.5.9\", \"draft\": false, \"prerelease\": false}]" ;;
            major-only)
                # Only a newer major on the feed: nothing on the pinned line.
                echo "["; decoys
                echo " {\"tag_name\": \"openssl-5.0.0\", \"draft\": false, \"prerelease\": false}]" ;;
            paged)
                # Page one is full of an older line; the pinned line's
                # release is on page two.
                if [ "\$page" = 1 ]; then
                    echo "["
                    for i in \$(seq 1 99); do
                        echo " {\"tag_name\": \"openssl-3.5.\$i\", \"draft\": false, \"prerelease\": false},"
                    done
                    echo " {\"tag_name\": \"openssl-3.5.100\", \"draft\": false, \"prerelease\": false}]"
                else
                    echo "[{\"tag_name\": \"openssl-${NEW_OPENSSL:-$CUR_OPENSSL}\", \"draft\": false, \"prerelease\": false}]"
                fi ;;
            html)
                echo "<html>openssl-${NEW_OPENSSL:-$CUR_OPENSSL}</html>" ;;
            capped)
                # Every page is full and carries the pinned line's newer
                # release: a read that stops at the cap must not pick it.
                echo "["
                for i in \$(seq 1 99); do
                    echo " {\"tag_name\": \"openssl-3.5.\$i\", \"draft\": false, \"prerelease\": false},"
                done
                echo " {\"tag_name\": \"openssl-${NEW_OPENSSL:-$CUR_OPENSSL}\", \"draft\": false, \"prerelease\": false}]" ;;
            *)
                echo "["; decoys
                echo " {\"tag_name\": \"openssl-${NEW_OPENSSL:-$CUR_OPENSSL}\", \"draft\": false, \"prerelease\": false},"
                echo " {\"tag_name\": \"openssl-3.5.9\", \"draft\": false, \"prerelease\": false}]" ;;
        esac
        exit 0 ;;
    *api.github.com/repos/facebook/zstd/releases/latest*)
        echo "{\"tag_name\": \"v${NEW_ZSTD:-$CUR_ZSTD}\"}"
        exit 0 ;;
    *archlinux.org/packages/extra/x86_64/nginx/json/*)
        # Arch's package data. The pkgrel is deliberately high: it is Arch's
        # own rebuild counter and must never move the pin.
        case "${ARCH_FEED:-json}" in
            html) echo "<html>nginx ${NEW_ARCH:-$CUR_ARCH}</html>" ;;
            *) echo "{\"pkgname\": \"nginx\", \"pkgver\": \"${NEW_ARCH:-$CUR_ARCH}\", \"pkgrel\": \"7\", \"last_update\": \"2026-10-19T07:23:20.697Z\"}" ;;
        esac
        exit 0 ;;
    *archlinux.org/packages/extra/x86_64/nginx-src/json/*)
        echo "{\"pkgname\": \"nginx-src\", \"pkgver\": \"${NEW_ARCH_SRC:-${NEW_ARCH:-$CUR_ARCH}}\", \"pkgrel\": \"7\"}"
        exit 0 ;;
esac
# tarball / .asc fetch: write a stand-in whose bytes depend only on the
# file name, so the same tarball from two hosts (zlib) hashes the same and
# a case can predict the digest the script records.
[ -n "\$out" ] && echo "dummy \${url##*/}" > "\$out"
exit 0
EOF
    cat >"$bindir/gpg" <<'EOF'
#!/bin/bash
# Accept any --import / --verify as success (hermetic stub).
exit 0
EOF
    chmod +x "$bindir/curl" "$bindir/gpg"
    if [ "${FAIL_SORT:-0}" = 1 ]; then
        cat >"$bindir/sort" <<'EOF'
#!/bin/sh
exit 42
EOF
        chmod +x "$bindir/sort"
    fi
    echo "$bindir"
}

# The digest the stub tarball for FILE hashes to.
stub_sha() { printf 'dummy %s\n' "$1" | sha256sum | awk '{print $1}'; }

# The files the updater may rewrite -- the one list every "edited nothing"
# case compares against, so another tracked file is added here once and
# every such case keeps proving what it claims.
TRACKED_FIXTURES=(
    .github/workflows/ci-deep.yml
    .github/workflows/harness-fault-arms.yml
    ci/tools/ci-build.sh
    ci/tools/windows-pins.sh
    packaging/arch/PKGBUILD
    packaging/arch/.SRCINFO
)
declare -A TRACKED_BEFORE=()
snapshot_tracked() { # remember every tracked file of $SANDBOX
    local f
    TRACKED_BEFORE=()
    for f in "${TRACKED_FIXTURES[@]}"; do
        TRACKED_BEFORE[$f]="$(sha256sum "$SANDBOX/$f" | awk '{print $1}')"
    done
}
changed_tracked() { # prints the tracked files that differ from the snapshot
    local f out=""
    for f in "${TRACKED_FIXTURES[@]}"; do
        [ "${TRACKED_BEFORE[$f]}" = "$(sha256sum "$SANDBOX/$f" | awk '{print $1}')" ] || out="$out $f"
    done
    printf '%s' "$out"
}

# run_case NAME [NEW_X=value ...] -- runs bump-versions.sh in a fresh sandbox
# with the stubbed feeds answering the given "latest" values and returns its
# exit status; sandbox path is left in SANDBOX for the caller to inspect.
run_case() {
    shift
    make_sandbox SANDBOX
    local bindir
    bindir="$(
        for kv in "$@"; do export "${kv?}"; done
        stub_bin "$SANDBOX"
    )"
    (
        cd "$SANDBOX"
        PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
    )
    return $?
}

pins_line() { grep -E "^$1=" "$SANDBOX/ci/tools/windows-pins.sh"; }
harness_line() { grep -c 'HARNESS_NGINX_VERSION: "'"$1"'"' "$SANDBOX/.github/workflows/$2"; }

say "== case: stable-only bump =="
if run_case stable-only NEW_STABLE=1.30.5; then
    if grep -q 'version: "1.30.5"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q '\["1.30.5"\]' "$SANDBOX/ci/tools/ci-build.sh"; then
        ok "stable-only: matrix and sha256 pin both updated"
    else
        bad "stable-only: pin(s) missing after bump"
    fi
else
    bad "stable-only: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: angie-only bump =="
if run_case angie-only NEW_ANGIE=1.13.0; then
    if grep -q 'version: "1.13.0"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q '\["1.13.0"\]' "$SANDBOX/ci/tools/ci-build.sh"; then
        ok "angie-only: matrix and sha256 pin both updated"
    else
        bad "angie-only: pin(s) missing after bump"
    fi
else
    bad "angie-only: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: both bump =="
if run_case both NEW_STABLE=1.30.5 NEW_ANGIE=1.13.0; then
    if grep -q 'version: "1.30.5"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q 'version: "1.13.0"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q '\["1.30.5"\]' "$SANDBOX/ci/tools/ci-build.sh" \
        && grep -q '\["1.13.0"\]' "$SANDBOX/ci/tools/ci-build.sh"; then
        ok "both: matrix and sha256 pins all updated"
    else
        bad "both: pin(s) missing after bump"
    fi
else
    bad "both: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: file modes survive a bump (every tracked file is rewritten) =="
make_sandbox SANDBOX
chmod 755 "$SANDBOX/ci/tools/ci-build.sh"
modes_before="$(cd "$SANDBOX" && stat -c '%a %n' "${TRACKED_FIXTURES[@]}")"
snapshot_tracked
bindir="$(NEW_STABLE=1.30.5 NEW_MAINLINE=1.31.5 NEW_ARCH=1.30.6 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
modes_after="$(cd "$SANDBOX" && stat -c '%a %n' "${TRACKED_FIXTURES[@]}")"
if [ "$rc" -ne 0 ]; then
    bad "modes: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
elif [ "$(changed_tracked)" != "$(printf ' %s' "${TRACKED_FIXTURES[@]}")" ]; then
    bad "modes: not every tracked file was rewritten, the check proves less than it says:$(changed_tracked)"
elif [ "$modes_after" != "$modes_before" ]; then
    bad "modes: a bump changed file modes: $(diff <(echo "$modes_before") <(echo "$modes_after") || true)"
else
    ok "modes: every rewritten file kept its mode, ci-build.sh stays executable"
fi

say "== case: no-change =="
if run_case no-change; then
    if grep -q 'CHANGED=0' "$SANDBOX/out.log"; then
        ok "no-change: script reports CHANGED=0 and exits 0"
    else
        bad "no-change: expected CHANGED=0, got: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "no-change: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: mainline bump (harness pin in both workflows + Windows nginx pin; matrix entry untouched) =="
if run_case mainline NEW_MAINLINE=1.31.5; then
    if [ "$(harness_line 1.31.5 ci-deep.yml)" = 1 ] \
        && [ "$(harness_line 1.31.5 harness-fault-arms.yml)" = 1 ] \
        && [ "$(pins_line VER_NGINX)" = "VER_NGINX=1.31.5" ] \
        && [ "$(pins_line SHA_NGINX)" = "SHA_NGINX=$(stub_sha nginx-1.31.5.tar.gz)" ] \
        && grep -q 'version: "1.31.2"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q 'version: "1.30.4"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && ! grep -q '1.31.5' "$SANDBOX/ci/tools/ci-build.sh"; then
        ok "mainline: both harness pins and the Windows nginx pin+digest updated, matrix and ci-build.sh untouched"
    else
        bad "mainline: unexpected result: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "mainline: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: windows library bumps (pcre2, zlib, openssl, zstd) =="
if run_case windows-libs NEW_PCRE2=10.48 NEW_ZLIB=1.3.2 NEW_OPENSSL=4.0.2 NEW_ZSTD=1.5.8; then
    if [ "$(pins_line VER_PCRE2)" = "VER_PCRE2=10.48" ] \
        && [ "$(pins_line SHA_PCRE2)" = "SHA_PCRE2=$(stub_sha pcre2-10.48.tar.gz)" ] \
        && [ "$(pins_line VER_ZLIB)" = "VER_ZLIB=1.3.2" ] \
        && [ "$(pins_line SHA_ZLIB)" = "SHA_ZLIB=$(stub_sha zlib-1.3.2.tar.gz)" ] \
        && [ "$(pins_line VER_OPENSSL)" = "VER_OPENSSL=4.0.2" ] \
        && [ "$(pins_line SHA_OPENSSL)" = "SHA_OPENSSL=$(stub_sha openssl-4.0.2.tar.gz)" ] \
        && [ "$(pins_line VER_ZSTD)" = "VER_ZSTD=1.5.8" ] \
        && [ "$(pins_line SHA_ZSTD)" = "SHA_ZSTD=$(stub_sha zstd-1.5.8.tar.gz)" ] \
        && [ "$(pins_line VER_NGINX)" = "VER_NGINX=1.31.4" ] \
        && [ "$(pins_line SHA_NASM)" = "SHA_NASM=cccc5" ]; then
        ok "windows-libs: all four version+digest pairs updated, nginx and nasm untouched"
    else
        bad "windows-libs: unexpected pins: $(cat "$SANDBOX/ci/tools/windows-pins.sh") -- $(cat "$SANDBOX/out.log")"
    fi
else
    bad "windows-libs: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: release feed behind the pin (must hold, never move backwards) =="
# An OpenSSL release on the pinned major line but below the pin -- the
# only way that feed can now sit behind the pin, since other lines are
# never candidates.
if run_case backwards NEW_OPENSSL=4.0.0; then
    if grep -q 'CHANGED=0' "$SANDBOX/out.log" \
        && grep -q 'not moving a pin backwards' "$SANDBOX/out.log" \
        && [ "$(pins_line VER_OPENSSL)" = "VER_OPENSSL=4.0.1" ] \
        && [ "$(pins_line SHA_OPENSSL)" = "SHA_OPENSSL=cccc3" ]; then
        ok "backwards: reported the hold, CHANGED=0, pin untouched"
    else
        bad "backwards: unexpected result: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "backwards: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: every nginx/Angie feed behind its pin (all must hold) =="
if run_case backwards-webservers NEW_STABLE=1.30.3 NEW_ANGIE=1.11.0 NEW_MAINLINE=1.31.3; then
    if grep -q 'CHANGED=0' "$SANDBOX/out.log" \
        && [ "$(grep -c 'not moving a pin backwards' "$SANDBOX/out.log")" -eq 4 ] \
        && grep -q 'version: "1.30.4"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q 'version: "1.12.1"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && [ "$(pins_line VER_NGINX)" = "VER_NGINX=1.31.4" ] \
        && [ "$(harness_line 1.31.4 ci-deep.yml)" = 1 ] \
        && [ "$(harness_line 1.31.4 harness-fault-arms.yml)" = 1 ]; then
        ok "backwards webservers: all four pins held without edits"
    else
        bad "backwards webservers: unexpected result: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "backwards webservers: script exited non-zero: $(cat "$SANDBOX/out.log")"
fi

say "== case: version comparator failure is fatal, never a backwards hold =="
if run_case comparator-failure NEW_ANGIE=1.11.0 FAIL_SORT=1; then
    bad "comparator-failure: updater exited 0 after sort -V failed"
elif ! grep -q 'FATAL: could not compare versions' "$SANDBOX/out.log"; then
    bad "comparator-failure: missing fatal diagnostic: $(cat "$SANDBOX/out.log")"
else
    ok "comparator-failure: failed closed with a fatal diagnostic"
fi

say "== case: transient fetch failure part-way (must edit NOTHING: every digest is fetched before any file is touched) =="
# Stable resolves first and its tarball fetch succeeds; the angie tarball
# fetch then fails. Before the resolve/apply split, the stable matrix and
# digest edits had already landed by then, leaving a half-bumped tree.
if run_case transient NEW_STABLE=1.30.5 NEW_ANGIE=1.13.0 FAIL_URL=angie-1.13.0.tar.gz; then
    bad "transient: script exited 0 despite a failed tarball fetch"
elif grep -q '1.30.5' "$SANDBOX/.github/workflows/ci-deep.yml" || grep -q '1.30.5' "$SANDBOX/ci/tools/ci-build.sh"; then
    bad "transient: the stable bump was written before the angie fetch failed (partial edit): $(cat "$SANDBOX/out.log")"
elif ! grep -q 'bump nginx stable: 1.30.4 -> 1.30.5' "$SANDBOX/out.log"; then
    bad "transient: the stable bump was not even resolved: $(cat "$SANDBOX/out.log")"
elif ! grep -q 'could not fetch' "$SANDBOX/out.log"; then
    bad "transient: exited non-zero but did not name the failed fetch: $(cat "$SANDBOX/out.log")"
else
    ok "transient: named the failed fetch, exited non-zero, no file edited"
fi

say "== case: missing nasm pin (not bumped, but required by build-windows.sh -- must FAIL before any edit) =="
make_sandbox SANDBOX
sed -i '/^SHA_NASM=/d' "$SANDBOX/ci/tools/windows-pins.sh"
snapshot_tracked
bindir="$(NEW_STABLE=1.30.5 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "missing-nasm: script exited 0 with SHA_NASM missing from windows-pins.sh"
elif [ -n "$(changed_tracked)" ]; then
    bad "missing-nasm: a file was mutated before the missing pin was reported (partial edit)"
elif ! grep -q 'does not set SHA_NASM' "$SANDBOX/out.log"; then
    bad "missing-nasm: exited non-zero but did not name the missing pin: $(cat "$SANDBOX/out.log")"
else
    ok "missing-nasm: exited non-zero, named the missing pin, and edited nothing"
fi

say "== case: apply-phase failure on the SECOND file (must leave EVERY tracked file byte-for-byte unchanged) =="
make_sandbox SANDBOX
# The stable entry is well-formed, the angie entry is drifted: the stable
# bump lands (on the staged copy), then the angie mutator fails. Before the
# staged apply, ci-deep.yml and ci-build.sh already carried the stable bump.
cat >"$SANDBOX/.github/workflows/ci-deep.yml" <<'EOF'
env:
  HARNESS_NGINX_VERSION: "1.31.4"
jobs:
  build-flavors:
    strategy:
      matrix:
        include:
          - version: "1.31.2"
            label: mainline
          - version: "1.30.4"
            label: stable
          - label: angie
            version: "1.12.1"
EOF
snapshot_tracked
bindir="$(NEW_STABLE=1.30.5 NEW_ANGIE=1.13.0 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "apply-failure: script exited 0 despite the drifted angie entry"
elif [ -n "$changed" ]; then
    bad "apply-failure: tracked file(s) changed despite the failed mutator:$changed -- $(cat "$SANDBOX/out.log")"
elif ! grep -q 'bump nginx stable: 1.30.4 -> 1.30.5' "$SANDBOX/out.log" || ! grep -q 'no matrix entry matched' "$SANDBOX/out.log"; then
    bad "apply-failure: unexpected log: $(cat "$SANDBOX/out.log")"
elif ! grep -Fq -- '.github/workflows/ci-deep.yml' "$SANDBOX/out.log" || grep -Fq -- 'updates/.github/workflows/ci-deep.yml' "$SANDBOX/out.log"; then
    bad "apply-failure: diagnostic did not name the tracked repository path: $(cat "$SANDBOX/out.log")"
else
    ok "apply-failure: the stable bump was resolved, the angie mutator failed, every tracked file unchanged"
fi

say "== case: authenticated release queries keep the token out of curl argv =="
make_sandbox SANDBOX
bindir="$(stub_bin "$SANDBOX")"
argv_log="$SANDBOX/curl.argv"
header_log="$SANDBOX/curl.header"
token='test-token-not-for-output'
if (
    cd "$SANDBOX"
    GH_TOKEN="$token" CURL_ARGV_LOG="$argv_log" CURL_HEADER_LOG="$header_log" \
        PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
); then
    if grep -Fq "$token" "$argv_log"; then
        bad "token-argv: the GitHub token appeared in curl arguments"
    elif ! grep -Fxq -- '--config' "$argv_log" || ! grep -Fxq -- '-' "$argv_log"; then
        bad "token-argv: authenticated queries did not use stdin config: $(cat "$argv_log")"
    elif ! grep -Fqx "header = \"Authorization: Bearer $token\"" "$header_log"; then
        bad "token-argv: the stdin header did not carry the bearer token"
    else
        ok "token-argv: authenticated header used stdin, carried the token, and kept argv clean"
    fi
else
    bad "token-argv: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: nginx feed is not JSON (HTML came back) fails closed without edits =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(NGINX_FEED=html stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "feed-not-json: script exited 0 on an HTML answer from the release feed"
elif [ -n "$changed" ]; then
    bad "feed-not-json: tracked file(s) changed despite the feed failure:$changed"
elif ! grep -Fq 'the nginx release feed is not JSON' "$SANDBOX/out.log"; then
    bad "feed-not-json: unexpected log: $(cat "$SANDBOX/out.log")"
else
    ok "feed-not-json: failed closed, named the bad feed, and edited nothing"
fi

say "== case: nginx feed with no even-minor release cannot invent a stable =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(NGINX_FEED=no-even stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "feed-no-even: script exited 0 with no stable release in the feed"
elif [ -n "$changed" ]; then
    bad "feed-no-even: tracked file(s) changed despite the missing line:$changed"
elif ! grep -Fq 'could not determine NEW_STABLE' "$SANDBOX/out.log"; then
    bad "feed-no-even: unexpected log: $(cat "$SANDBOX/out.log")"
else
    ok "feed-no-even: failed closed instead of pinning a mainline release as stable"
fi

say "== case: nginx feed with only schema-invalid release records fails closed without edits =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(NGINX_FEED=malformed-only stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "feed-malformed: script exited 0 with no schema-valid nginx release"
elif [ -n "$changed" ]; then
    bad "feed-malformed: tracked file(s) changed despite the invalid feed:$changed"
elif ! grep -Fq 'could not determine NEW_STABLE' "$SANDBOX/out.log"; then
    bad "feed-malformed: unexpected log: $(cat "$SANDBOX/out.log")"
else
    ok "feed-malformed: rejected missing and non-boolean eligibility flags and edited nothing"
fi

say "== case: branch transition -- a new even-minor stable above the mainline line moves stable only =="
if run_case transition NEW_STABLE=1.32.0; then
    if grep -q 'version: "1.32.0"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q '\["1.32.0"\]' "$SANDBOX/ci/tools/ci-build.sh" \
        && [ "$(harness_line 1.31.4 ci-deep.yml)" = 1 ] \
        && [ "$(harness_line 1.31.4 harness-fault-arms.yml)" = 1 ] \
        && [ "$(pins_line VER_NGINX)" = "VER_NGINX=1.31.4" ] \
        && ! grep -q '1.33' "$SANDBOX/.github/workflows/ci-deep.yml"; then
        ok "transition: stable moved to 1.32.0; mainline pins stayed on 1.31.4; the draft/prerelease 1.33.x were ignored"
    else
        bad "transition: unexpected result: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "transition: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: stable only on page two of the feed is still found =="
make_sandbox SANDBOX
argv_log="$SANDBOX/curl.argv"
bindir="$(NGINX_FEED=paged NEW_STABLE=1.30.5 stub_bin "$SANDBOX")"
if (
    cd "$SANDBOX"
    CURL_ARGV_LOG="$argv_log" PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
); then
    if grep -q 'version: "1.30.5"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q '\["1.30.5"\]' "$SANDBOX/ci/tools/ci-build.sh" \
        && grep -q 'releases?per_page=30&page=2' "$argv_log" \
        && ! grep -q 'releases?per_page=30&page=3' "$argv_log"; then
        ok "feed-page-two: read page two, found the stable there, stopped at the short page"
    else
        bad "feed-page-two: unexpected result: $(cat "$SANDBOX/out.log"); pages: $(grep -o 'page=[0-9]*' "$argv_log" | tr '\n' ' ')"
    fi
else
    bad "feed-page-two: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: a legacy even-minor release on page one must not hide the newer stable on page two =="
make_sandbox SANDBOX
argv_log="$SANDBOX/curl.argv"
bindir="$(NGINX_FEED=legacy-first NEW_STABLE=1.30.5 stub_bin "$SANDBOX")"
if (
    cd "$SANDBOX"
    CURL_ARGV_LOG="$argv_log" PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
); then
    if grep -q 'version: "1.30.5"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && grep -q '\["1.30.5"\]' "$SANDBOX/ci/tools/ci-build.sh" \
        && ! grep -q '1.28.9' "$SANDBOX/out.log" \
        && grep -q 'releases?per_page=30&page=2' "$argv_log"; then
        ok "feed-legacy-first: read past a page that already had both parities; stable is 1.30.5, not the legacy 1.28.9"
    else
        bad "feed-legacy-first: unexpected result: $(cat "$SANDBOX/out.log"); pages: $(grep -o 'page=[0-9]*' "$argv_log" | tr '\n' ' ')"
    fi
else
    bad "feed-legacy-first: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: a feed that never shows a stable stops at the page cap and fails closed =="
make_sandbox SANDBOX
argv_log="$SANDBOX/curl.argv"
snapshot_tracked
bindir="$(NGINX_FEED=endless stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    CURL_ARGV_LOG="$argv_log" PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "feed-endless: script exited 0 without ever seeing a stable release"
elif [ -n "$changed" ]; then
    bad "feed-endless: tracked file(s) changed:$changed"
elif ! grep -Fq 'did not end within 5 pages' "$SANDBOX/out.log"; then
    bad "feed-endless: unexpected log: $(cat "$SANDBOX/out.log")"
elif ! grep -q 'page=5' "$argv_log" || grep -q 'page=6' "$argv_log"; then
    bad "feed-endless: paging did not stop at the cap: $(grep -o 'page=[0-9]*' "$argv_log" | tr '\n' ' ')"
else
    ok "feed-endless: read five pages, no more, and refused the incomplete read"
fi

say "== case: every capped page full and carrying newer releases of both lines -- must refuse, not pick =="
make_sandbox SANDBOX
argv_log="$SANDBOX/curl.argv"
snapshot_tracked
bindir="$(NGINX_FEED=capped stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    CURL_ARGV_LOG="$argv_log" PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "feed-capped: script exited 0 after reading only the capped pages"
elif [ -n "$changed" ]; then
    bad "feed-capped: tracked file(s) changed from an incomplete read:$changed"
elif ! grep -Fq 'did not end within 5 pages' "$SANDBOX/out.log"; then
    bad "feed-capped: unexpected log: $(cat "$SANDBOX/out.log")"
elif grep -q 'bump nginx stable' "$SANDBOX/out.log"; then
    bad "feed-capped: a bump was resolved from the incomplete read: $(cat "$SANDBOX/out.log")"
else
    ok "feed-capped: refused at the cap with both lines visible on every page, edited nothing"
fi

say "== case: install failure on the SECOND changed file rolls back the first =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(NEW_STABLE=1.30.5 NEW_ANGIE=1.13.0 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    BUMP_VERSIONS_TEST_FAIL_INSTALL_AT=2 PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "install-failure: script exited 0 despite the injected failure"
elif [ -n "$changed" ]; then
    bad "install-failure: tracked file(s) changed despite rollback:$changed"
elif ! grep -q 'injected install failure at changed file 2' "$SANDBOX/out.log"; then
    bad "install-failure: unexpected log: $(cat "$SANDBOX/out.log")"
else
    ok "install-failure: every tracked file remained byte-identical"
fi

say "== case: interruption after the FIRST replacement rolls it back =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(NEW_STABLE=1.30.5 NEW_ANGIE=1.13.0 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    BUMP_VERSIONS_TEST_INTERRUPT_INSTALL_AT=1 PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "install-interrupt: script exited 0 despite the injected TERM"
elif [ -n "$changed" ]; then
    bad "install-interrupt: tracked file(s) changed despite rollback:$changed"
elif [ "$rc" -ne 143 ]; then
    bad "install-interrupt: expected status 143, got $rc: $(cat "$SANDBOX/out.log")"
else
    ok "install-interrupt: the replaced file was restored byte-identically"
fi

say "== case: format-drift (matrix entry does not match -- must FAIL LOUDLY, no partial edit) =="
make_sandbox SANDBOX
# Corrupt the matrix so version/label are no longer adjacent the way the
# script's pattern expects -- simulates a future reformat/reorder.
cat >"$SANDBOX/.github/workflows/ci-deep.yml" <<'EOF'
env:
  HARNESS_NGINX_VERSION: "1.31.4"
jobs:
  build-flavors:
    strategy:
      matrix:
        include:
          - label: mainline
            version: "1.31.2"
          - label: stable
            version: "1.30.4"
          - label: angie
            version: "1.12.1"
EOF
snapshot_tracked
bindir="$(NEW_STABLE=1.30.5 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "format-drift: script exited 0 on a no-op replacement (should FAIL LOUDLY)"
elif [ -n "$(changed_tracked)" ]; then
    bad "format-drift: files were mutated despite the failed match (partial edit)"
elif ! grep -qi 'no matrix entry matched' "$SANDBOX/out.log"; then
    bad "format-drift: exited non-zero but did not report the no-op match: $(cat "$SANDBOX/out.log")"
else
    ok "format-drift: exited non-zero, reported the no-op, and left both files untouched"
fi

say "== case: pins-file drift (a VER_ line missing -- must FAIL LOUDLY before ANY edit) =="
make_sandbox SANDBOX
sed -i '/^VER_PCRE2=/d' "$SANDBOX/ci/tools/windows-pins.sh"
snapshot_tracked
# A stable bump is pending too: the pins check must run before it lands.
bindir="$(NEW_STABLE=1.30.5 NEW_PCRE2=10.48 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "pins-drift: script exited 0 with a pin missing from windows-pins.sh"
elif [ -n "$(changed_tracked)" ]; then
    bad "pins-drift: a file was mutated before the missing pin was reported (partial edit)"
elif ! grep -q 'does not set VER_PCRE2' "$SANDBOX/out.log"; then
    bad "pins-drift: exited non-zero but did not name the missing pin: $(cat "$SANDBOX/out.log")"
else
    ok "pins-drift: exited non-zero, named the missing pin, and edited nothing"
fi

say "== case: harness drift (the two workflows disagree -- must FAIL LOUDLY, no edit) =="
make_sandbox SANDBOX
sed -i 's/HARNESS_NGINX_VERSION: "1.31.4"/HARNESS_NGINX_VERSION: "1.31.3"/' "$SANDBOX/.github/workflows/harness-fault-arms.yml"
snapshot_tracked
bindir="$(NEW_MAINLINE=1.31.5 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "harness-drift: script exited 0 with the two harness pins disagreeing"
elif [ -n "$(changed_tracked)" ]; then
    bad "harness-drift: a file was mutated despite the disagreement (partial edit)"
elif ! grep -q 'must build the same nginx' "$SANDBOX/out.log"; then
    bad "harness-drift: exited non-zero but did not report the disagreement: $(cat "$SANDBOX/out.log")"
else
    ok "harness-drift: exited non-zero, reported the disagreement, and edited nothing"
fi

pkgbuild_line() { grep -E "^$1=" "$SANDBOX/packaging/arch/PKGBUILD"; }
srcinfo_count() { grep -cFx -- "$(printf '\t%s' "$1")" "$SANDBOX/packaging/arch/.SRCINFO" || true; }

say "== case: arch pin bump (PKGBUILD _nginxver + pkgrel, the three .SRCINFO lines; nothing else) =="
if run_case arch-only NEW_ARCH=1.30.6; then
    if [ "$(pkgbuild_line _nginxver)" = "_nginxver=1.30.6" ] \
        && [ "$(pkgbuild_line pkgrel)" = "pkgrel=3" ] \
        && [ "$(pkgbuild_line pkgver)" = "pkgver=0.90.8" ] \
        && [ "$(srcinfo_count 'pkgrel = 3')" = 1 ] \
        && [ "$(srcinfo_count 'makedepends = nginx-src=1.30.6')" = 1 ] \
        && [ "$(srcinfo_count 'depends = nginx=1.30.6')" = 1 ] \
        && [ "$(srcinfo_count 'pkgver = 0.90.8')" = 1 ] \
        && ! grep -q '1\.30\.5' "$SANDBOX/packaging/arch/PKGBUILD" "$SANDBOX/packaging/arch/.SRCINFO" \
        && grep -q 'version: "1.30.4"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && ! grep -q '1.30.6' "$SANDBOX/ci/tools/ci-build.sh" \
        && grep -q 'bump arch nginx: 1.30.5 -> 1.30.6 (pkgrel 2 -> 3)' "$SANDBOX/out.log"; then
        ok "arch-only: all five pin lines moved together, pkgver and every other pin untouched"
    else
        bad "arch-only: unexpected result: $(cat "$SANDBOX/out.log"); $(cat "$SANDBOX/packaging/arch/PKGBUILD" "$SANDBOX/packaging/arch/.SRCINFO")"
    fi
else
    bad "arch-only: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: arch pin follows Arch, not nginx.org (a stable release Arch has not packaged yet moves only the stable pin) =="
if run_case arch-lags NEW_STABLE=1.30.6; then
    if grep -q 'version: "1.30.6"' "$SANDBOX/.github/workflows/ci-deep.yml" \
        && [ "$(pkgbuild_line _nginxver)" = "_nginxver=1.30.5" ] \
        && [ "$(pkgbuild_line pkgrel)" = "pkgrel=2" ] \
        && [ "$(srcinfo_count 'depends = nginx=1.30.5')" = 1 ] \
        && ! grep -q 'bump arch nginx' "$SANDBOX/out.log"; then
        ok "arch-lags: stable moved to 1.30.6, the Arch pin stayed on what Arch ships"
    else
        bad "arch-lags: unexpected result: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "arch-lags: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: Arch behind the pin (must hold, never move backwards) =="
if run_case arch-backwards NEW_ARCH=1.30.4; then
    if grep -q 'CHANGED=0' "$SANDBOX/out.log" \
        && grep -q 'hold arch nginx: release feed says 1.30.4, pinned 1.30.5 is newer' "$SANDBOX/out.log" \
        && [ "$(pkgbuild_line _nginxver)" = "_nginxver=1.30.5" ] \
        && [ "$(pkgbuild_line pkgrel)" = "pkgrel=2" ]; then
        ok "arch-backwards: reported the hold, CHANGED=0, pin untouched"
    else
        bad "arch-backwards: unexpected result: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "arch-backwards: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: Arch's nginx and nginx-src disagree (mid-publish -- must FAIL, no edit) =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(NEW_ARCH=1.30.6 NEW_ARCH_SRC=1.30.5 NEW_STABLE=1.30.6 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "arch-split: script exited 0 with nginx and nginx-src at different versions"
elif [ -n "$(changed_tracked)" ]; then
    bad "arch-split: a file was mutated despite the disagreement (partial edit):$(changed_tracked)"
elif ! grep -q 'Arch carries nginx 1.30.6 but nginx-src 1.30.5' "$SANDBOX/out.log"; then
    bad "arch-split: exited non-zero but did not report the disagreement: $(cat "$SANDBOX/out.log")"
else
    ok "arch-split: exited non-zero, named both versions, and edited nothing (the pending stable bump included)"
fi

say "== case: Arch package data is not JSON (HTML came back) fails closed without edits =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(ARCH_FEED=html NEW_STABLE=1.30.6 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "arch-not-json: script exited 0 on an HTML answer from archlinux.org"
elif [ -n "$(changed_tracked)" ]; then
    bad "arch-not-json: tracked file(s) changed despite the feed failure:$(changed_tracked)"
elif ! grep -Fq 'archlinux.org package data for nginx is not JSON' "$SANDBOX/out.log"; then
    bad "arch-not-json: unexpected log: $(cat "$SANDBOX/out.log")"
else
    ok "arch-not-json: failed closed, named the bad feed, and edited nothing"
fi

say "== case: .SRCINFO drift (its nginx line disagrees with the PKGBUILD -- must FAIL before ANY edit) =="
make_sandbox SANDBOX
sed -i 's/^\tdepends = nginx=1.30.5$/\tdepends = nginx=1.30.4/' "$SANDBOX/packaging/arch/.SRCINFO"
snapshot_tracked
# A stable bump is pending too: the agreement check must run before it lands.
bindir="$(NEW_ARCH=1.30.6 NEW_STABLE=1.30.6 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "srcinfo-drift: script exited 0 with .SRCINFO disagreeing with the PKGBUILD"
elif [ -n "$(changed_tracked)" ]; then
    bad "srcinfo-drift: a file was mutated before the drift was reported (partial edit):$(changed_tracked)"
elif ! grep -q "does not carry exactly one 'depends = nginx=1.30.5' line" "$SANDBOX/out.log"; then
    bad "srcinfo-drift: exited non-zero but did not name the stale line: $(cat "$SANDBOX/out.log")"
else
    ok "srcinfo-drift: exited non-zero, named the stale .SRCINFO line, and edited nothing"
fi

say "== case: PKGBUILD without a pkgrel line (must FAIL before ANY edit) =="
make_sandbox SANDBOX
sed -i '/^pkgrel=/d' "$SANDBOX/packaging/arch/PKGBUILD"
snapshot_tracked
bindir="$(NEW_ARCH=1.30.6 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "pkgbuild-drift: script exited 0 with pkgrel missing from the PKGBUILD"
elif [ -n "$(changed_tracked)" ]; then
    bad "pkgbuild-drift: a file was mutated before the missing pin was reported (partial edit)"
elif ! grep -q 'does not set pkgrel' "$SANDBOX/out.log"; then
    bad "pkgbuild-drift: exited non-zero but did not name the missing pin: $(cat "$SANDBOX/out.log")"
else
    ok "pkgbuild-drift: exited non-zero, named the missing pin, and edited nothing"
fi

say "== case: OpenSSL release of the pinned major behind four lines created later, one of them its own (must find it) =="
# The regression control for the line-aware reader: GitHub's "latest
# release" here is 3.4.8, created last. Taken as the answer it sorts below
# the 4.0.1 pin, so a latest-based reader holds and never sees 4.1.1. On
# the pinned major 4.0.3 comes before 4.1.1 and 4.1.0 after it, so a reader
# that kept the first or the last release it met there pins one of those.
make_sandbox SANDBOX
bindir="$(OPENSSL_FEED=multiline NEW_OPENSSL=4.1.1 stub_bin "$SANDBOX")"
if (
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
); then
    if [ "$(pins_line VER_OPENSSL)" = "VER_OPENSSL=4.1.1" ] \
        && [ "$(pins_line SHA_OPENSSL)" = "SHA_OPENSSL=$(stub_sha openssl-4.1.1.tar.gz)" ] \
        && grep -q 'bump windows openssl: 4.0.1 -> 4.1.1' "$SANDBOX/out.log" \
        && ! grep -q 'hold windows openssl' "$SANDBOX/out.log" \
        && ! grep -q 'notice openssl' "$SANDBOX/out.log"; then
        ok "openssl-multiline: found the pinned major's 4.1.1 between its 4.0.3 and 4.1.0, behind the other lines, no hold, no notice"
    else
        bad "openssl-multiline: unexpected result: $(cat "$SANDBOX/out.log"); $(pins_line VER_OPENSSL)"
    fi
else
    bad "openssl-multiline: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: a newer OpenSSL major is reported, never written; the pinned line still moves =="
make_sandbox SANDBOX
bindir="$(OPENSSL_FEED=newer-major NEW_OPENSSL=4.0.3 stub_bin "$SANDBOX")"
if (
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
); then
    if [ "$(pins_line VER_OPENSSL)" = "VER_OPENSSL=4.0.3" ] \
        && ! grep -q '5\.0\.0' "$SANDBOX/ci/tools/windows-pins.sh" \
        && grep -q 'notice openssl: 5.0.0 is out on a newer major line; the Windows pin stays on 4.x until moved by hand' "$SANDBOX/out.log" \
        && grep -q 'bump windows openssl: 4.0.1 -> 4.0.3' "$SANDBOX/out.log"; then
        ok "openssl-newer-major: pin moved to 4.0.3, 5.0.0 reported and left alone"
    else
        bad "openssl-newer-major: unexpected result: $(cat "$SANDBOX/out.log"); $(pins_line VER_OPENSSL)"
    fi
else
    bad "openssl-newer-major: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: a newer OpenSSL major with the pinned line current is a notice and CHANGED=0 =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(OPENSSL_FEED=newer-major stub_bin "$SANDBOX")"
if (
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
); then
    if grep -q 'CHANGED=0' "$SANDBOX/out.log" \
        && grep -q 'notice openssl: 5.0.0' "$SANDBOX/out.log" \
        && [ -z "$(changed_tracked)" ]; then
        ok "openssl-newer-major-only: notice printed, CHANGED=0, nothing edited"
    else
        bad "openssl-newer-major-only: unexpected result: $(cat "$SANDBOX/out.log")"
    fi
else
    bad "openssl-newer-major-only: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: OpenSSL feed with nothing on the pinned major fails closed without edits =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(OPENSSL_FEED=major-only NEW_STABLE=1.30.5 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
if [ "$rc" -eq 0 ]; then
    bad "openssl-major-only: script exited 0 with no release on the pinned major"
elif [ -n "$(changed_tracked)" ]; then
    bad "openssl-major-only: tracked file(s) changed despite the missing line:$(changed_tracked)"
elif ! grep -Fq 'could not determine NEW_OPENSSL' "$SANDBOX/out.log"; then
    bad "openssl-major-only: unexpected log: $(cat "$SANDBOX/out.log")"
elif ! grep -Fq 'notice openssl: 5.0.0 is out on a newer major line' "$SANDBOX/out.log"; then
    # The run that dies by name is the one where the notice explains why;
    # it has to print before the blank-version check ends the run.
    bad "openssl-major-only: the newer-major notice did not print before the fatal: $(cat "$SANDBOX/out.log")"
else
    ok "openssl-major-only: said 5.0.0 is out, then refused to pin a major the feed does not show, edited nothing (the pending stable bump included)"
fi

say "== case: OpenSSL release of the pinned line only on page two is still found =="
make_sandbox SANDBOX
argv_log="$SANDBOX/curl.argv"
bindir="$(OPENSSL_FEED=paged NEW_OPENSSL=4.0.3 stub_bin "$SANDBOX")"
if (
    cd "$SANDBOX"
    CURL_ARGV_LOG="$argv_log" PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
); then
    if [ "$(pins_line VER_OPENSSL)" = "VER_OPENSSL=4.0.3" ] \
        && grep -q 'openssl/openssl/releases?per_page=100&page=2' "$argv_log" \
        && ! grep -q 'openssl/openssl/releases?per_page=100&page=3' "$argv_log"; then
        ok "openssl-page-two: read page two, found 4.0.3 there, stopped at the short page"
    else
        bad "openssl-page-two: unexpected result: $(cat "$SANDBOX/out.log"); pages: $(grep -o 'openssl/openssl/releases?per_page=100&page=[0-9]*' "$argv_log" | tr '\n' ' ')"
    fi
else
    bad "openssl-page-two: script exited non-zero unexpectedly: $(cat "$SANDBOX/out.log")"
fi

say "== case: OpenSSL feed is not JSON (HTML came back) fails closed without edits =="
make_sandbox SANDBOX
snapshot_tracked
bindir="$(OPENSSL_FEED=html NEW_OPENSSL=4.0.3 NEW_STABLE=1.30.5 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "openssl-not-json: script exited 0 on an HTML answer from the release feed"
elif [ -n "$changed" ]; then
    bad "openssl-not-json: tracked file(s) changed despite the feed failure:$changed"
elif ! grep -Fq 'the OpenSSL release feed is not JSON' "$SANDBOX/out.log"; then
    bad "openssl-not-json: unexpected log: $(cat "$SANDBOX/out.log")"
else
    ok "openssl-not-json: failed closed, named the bad feed, and edited nothing (the pending stable bump included)"
fi

say "== case: every capped OpenSSL page full and carrying a newer release of the pinned line -- must refuse, not pick =="
make_sandbox SANDBOX
argv_log="$SANDBOX/curl.argv"
snapshot_tracked
bindir="$(OPENSSL_FEED=capped NEW_OPENSSL=4.0.3 stub_bin "$SANDBOX")"
rc=0
(
    cd "$SANDBOX"
    CURL_ARGV_LOG="$argv_log" PATH="$bindir:$PATH" bash ci/tools/bump-versions.sh >"$SANDBOX/out.log" 2>&1
) || rc=$?
changed="$(changed_tracked)"
if [ "$rc" -eq 0 ]; then
    bad "openssl-capped: script exited 0 after reading only the capped pages"
elif [ -n "$changed" ]; then
    bad "openssl-capped: tracked file(s) changed from an incomplete read:$changed"
elif ! grep -Fq 'the OpenSSL release feed did not end within 10 pages' "$SANDBOX/out.log"; then
    bad "openssl-capped: unexpected log: $(cat "$SANDBOX/out.log")"
elif ! grep -q 'openssl/openssl/releases?per_page=100&page=10' "$argv_log" \
    || grep -q 'openssl/openssl/releases?per_page=100&page=11' "$argv_log"; then
    bad "openssl-capped: paging did not stop at the cap: $(grep -o 'openssl/openssl/releases?per_page=100&page=[0-9]*' "$argv_log" | tr '\n' ' ')"
else
    ok "openssl-capped: read ten pages, no more, and refused with 4.0.3 on every one, edited nothing"
fi

if [ "$fail" -eq 0 ]; then
    say "all bump-versions.sh cases pass"
else
    say "one or more bump-versions.sh cases FAILED"
fi
exit "$fail"
