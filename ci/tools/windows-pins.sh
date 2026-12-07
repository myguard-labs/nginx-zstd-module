# ci/tools/windows-pins.sh -- the pinned sources of the Windows build.
#
# THE one place the Windows build's versions and SHA-256 digests live.
# ci/tools/build-windows.sh sources this file (and refuses to run without
# it) and .github/workflows/windows-build.yml reads it into each job's
# environment; a version bump edits this file and nothing else. Plain
# KEY=value lines only -- no quoting, no expansion, no logic -- so any
# consumer (a workflow step, a bump script, a human) can read it as data.
#
# Bumping: the weekly Bump workflow (ci/tools/bump-versions.sh) rewrites
# these lines for every source but nasm, which has no release feed to
# query. By hand: set VER_X, then SHA_X to the tarball's sha256 (the build
# script prints the actual digest on a mismatch, so a stale digest is a
# copy-paste away from fixed). nginx tarballs also carry a detached PGP
# signature -- verify it with ci/tools/verify-nginx-tarball.sh before
# recording a new digest.
#
# Data only: every assignment here is consumed by the sourcing script,
# which shellcheck cannot see when it lints this file on its own.
# shellcheck shell=sh disable=SC2034
VER_NGINX=1.31.10
SHA_NGINX=a9b690957fca84abdae8a9b52d66b1bb459282d7f01fe4b94b498ed8e977bdb3
VER_PCRE2=10.49
SHA_PCRE2=929f0b20e62879252a15886b06c89f1edef61a363cbd5826fb041080a5e557ae
VER_OPENSSL=4.1.1
SHA_OPENSSL=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
VER_ZLIB=1.4
SHA_ZLIB=02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584
VER_NASM=3.02
SHA_NASM=f504227b2f529e658d41629075f0503b38d67d790af345f34eba4af60c6a5998
VER_ZSTD=1.6.0
SHA_ZSTD=2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8
