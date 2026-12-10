#!/usr/bin/env bash
# Build the pinned C reference outside the rbird source tree.
set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Usage: bash %s NEW_REFERENCE_DIRECTORY\n' "$0" >&2
    exit 2
fi

revision=c3669497e3949b942d86d07e343092cc439b4659
mkdir -- "$1"
cd -- "$1"
git init -q src
git -C src fetch --depth=1 https://gitlab.nic.cz/labs/bird.git refs/tags/v3.4.0
test "$(git -C src rev-parse 'FETCH_HEAD^{commit}')" = "$revision"
git -C src checkout -q --detach "$revision"
(cd src && autoreconf -fi)
mkdir build
cd build
../src/configure --disable-client --disable-libssh --disable-lto
make -j "${JOBS:-2}" bird birdcl
test "$(./bird --version 2>&1)" = 'BIRD version 3.4.0'
