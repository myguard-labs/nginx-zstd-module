#!/usr/bin/env bash
# Repair an empty Ubuntu apt source before `apt-get update`.
#
# GitHub's ubuntu-26.04 runner image 20261207.23.1 boots some machines with
# a 0-byte /etc/apt/sources.list.d/ubuntu.sources
# (actions/runner-images#15501). `apt-get update` then succeeds, having
# read packages.microsoft.com and nothing else, and the install after it
# fails on every Ubuntu package that is not preinstalled:
#
#   E: Package 'build-essential' has no installation candidate
#   E: Unable to locate package libbrotli-dev
#
# Which machine a job lands on is chance, so the failure is intermittent,
# and it has nothing to do with the change under test.
#
# When the file exists and is empty, this writes the Ubuntu archive back
# into it, through the runner's own mirror list when that is there. A
# populated file, a missing file (another image layout) and a system that
# is not Ubuntu are left alone, so the script is safe to call from every
# job, before `sudo apt-get update`.
#
# Proved on a hosted runner by emptying the file (the reported state):
# without this script the workflow's own install line fails with the
# errors above, with it the same line installs.
# compression/tools/test_apt_sources_guard.sh covers the decisions with
# no network and no root.
#
# Usage: apt_sources_guard.sh
# Env, for the fixture: APT_GUARD_SOURCES, APT_GUARD_MIRRORS,
#   APT_GUARD_OS_RELEASE (the three files), APT_GUARD_SUDO (the command
#   that writes as root; default "sudo", empty to write as the caller).
set -euo pipefail

sources=${APT_GUARD_SOURCES:-/etc/apt/sources.list.d/ubuntu.sources}
mirrors=${APT_GUARD_MIRRORS:-/etc/apt/apt-mirrors.txt}
os_release=${APT_GUARD_OS_RELEASE:-/etc/os-release}
sudo_cmd=${APT_GUARD_SUDO-sudo}

if [ ! -e "$sources" ] || [ -s "$sources" ]; then
    exit 0
fi

id=
codename=
if [ -r "$os_release" ]; then
    # Read in a subshell: os-release is shell assignments, and none of
    # them should land in this script's own variables.
    # shellcheck disable=SC1090
    id=$(. "$os_release" && printf '%s' "${ID:-}")
    # shellcheck disable=SC1090
    codename=$(. "$os_release" && printf '%s' "${VERSION_CODENAME:-}")
fi

if [ "$id" != ubuntu ] || [ -z "$codename" ]; then
    echo "apt_sources_guard: $sources is empty, but this is not an Ubuntu" \
        "release with a codename; left alone" >&2
    exit 0
fi

# The image points apt at a mirror list it ships; fall back to the
# archive itself if that list is missing or empty too.
if [ -s "$mirrors" ]; then
    uri="mirror+file:$mirrors"
else
    uri=http://archive.ubuntu.com/ubuntu/
fi

echo "::warning title=empty ubuntu.sources::$sources was empty" \
    "(actions/runner-images#15501); rewritten for $codename via $uri"

write=(tee "$sources")
if [ -n "$sudo_cmd" ]; then
    write=("$sudo_cmd" "${write[@]}")
fi

printf '%s\n' \
    "Types: deb" \
    "URIs: $uri" \
    "Suites: $codename $codename-updates $codename-backports $codename-security" \
    "Components: main universe restricted multiverse" \
    "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg" \
    | "${write[@]}" >/dev/null
