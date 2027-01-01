#!/usr/bin/env bash
# Fixture for apt_sources_guard.sh: its decisions, on files in a temporary
# directory, with no network and no root. The repair itself is proved on a
# hosted runner (see the guard's header); this keeps the decisions from
# rotting between the days an image is actually broken.
#
#   - an empty ubuntu.sources on Ubuntu is rewritten, through the mirror
#     list when there is one and through the archive when there is not;
#   - a populated file is left byte for byte as it was;
#   - a missing file stays missing (another image layout);
#   - an empty file on a system that is not Ubuntu stays empty.
#
# Control: a copy of the guard that rewrites whatever it finds must fail
# the "populated file" case, or that case proves nothing.
#
# Usage: test_apt_sources_guard.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
guard=$here/apt_sources_guard.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# run_guard SCRIPT: the guard against the fixture's three files
run_guard() {
    APT_GUARD_SOURCES=$work/ubuntu.sources \
        APT_GUARD_MIRRORS=$work/apt-mirrors.txt \
        APT_GUARD_OS_RELEASE=$work/os-release \
        APT_GUARD_SUDO='' \
        bash "$1" >"$work/out" 2>&1
}

ubuntu_release() {
    printf '%s\n' 'NAME="Ubuntu"' 'ID=ubuntu' 'VERSION_CODENAME=resolute' \
        >"$work/os-release"
}

# 1. Empty file, Ubuntu, a mirror list: rewritten through the list.
ubuntu_release
: >"$work/ubuntu.sources"
echo 'http://azure.archive.ubuntu.com/ubuntu/ priority:1' >"$work/apt-mirrors.txt"
run_guard "$guard" || fail "empty file: the guard exited non-zero"
grep -qx "URIs: mirror+file:$work/apt-mirrors.txt" "$work/ubuntu.sources" \
    || fail "empty file: no mirror-list URI in the rewritten file"
grep -qx 'Suites: resolute resolute-updates resolute-backports resolute-security' \
    "$work/ubuntu.sources" || fail "empty file: suites are not the codename's"
grep -qx 'Types: deb' "$work/ubuntu.sources" || fail "empty file: no Types line"
grep -q '^Signed-By: ' "$work/ubuntu.sources" || fail "empty file: no Signed-By line"
grep -q 'runner-images#15501' "$work/out" || fail "empty file: the repair was not announced"

# 2. Empty file, Ubuntu, no mirror list: the archive itself.
: >"$work/ubuntu.sources"
: >"$work/apt-mirrors.txt"
run_guard "$guard" || fail "no mirror list: the guard exited non-zero"
grep -qx 'URIs: http://archive.ubuntu.com/ubuntu/' "$work/ubuntu.sources" \
    || fail "no mirror list: no archive URI in the rewritten file"

# 3. Populated file: untouched.
printf '%s\n' 'Types: deb' 'URIs: http://example.invalid/ubuntu/' \
    'Suites: resolute' 'Components: main' >"$work/ubuntu.sources"
cp "$work/ubuntu.sources" "$work/before"
run_guard "$guard" || fail "populated file: the guard exited non-zero"
cmp -s "$work/before" "$work/ubuntu.sources" || fail "populated file: it was rewritten"
[ ! -s "$work/out" ] || fail "populated file: the guard said something"

# 3c. Control for 3: a guard that rewrites whatever it finds must be caught.
sed 's/^if \[ ! -e "\$sources" \] || \[ -s "\$sources" \]; then$/if [ ! -e "$sources" ]; then/' \
    "$guard" >"$work/mutant.sh"
if cmp -s "$guard" "$work/mutant.sh"; then
    fail "control: the mutation did not apply (the guard's test line changed)"
else
    run_guard "$work/mutant.sh" || true
    if cmp -s "$work/before" "$work/ubuntu.sources"; then
        fail "control: a guard that ignores the file's size left the file alone"
    fi
fi

# 4. Missing file: stays missing.
rm -f "$work/ubuntu.sources"
run_guard "$guard" || fail "missing file: the guard exited non-zero"
[ ! -e "$work/ubuntu.sources" ] || fail "missing file: the guard created it"

# 5. Empty file, not Ubuntu: stays empty.
printf '%s\n' 'NAME="Fedora Linux"' 'ID=fedora' 'VERSION_CODENAME=""' >"$work/os-release"
: >"$work/ubuntu.sources"
run_guard "$guard" || fail "not Ubuntu: the guard exited non-zero"
[ ! -s "$work/ubuntu.sources" ] || fail "not Ubuntu: the file was written"

if [ "$failures" -ne 0 ]; then
    echo "FAIL: $failures check(s)" >&2
    exit 1
fi
echo "PASS: apt sources guard"
