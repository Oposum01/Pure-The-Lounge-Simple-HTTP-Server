#!/usr/bin/env bash
# Build the META user-mode emulator used by the harnesses.
#
# The source is kept in emu-harness/qemu-meta-src and the finished binary in
# emu-harness/qemu-meta, so a rebuild survives reboots and does not depend on
# /tmp. The build runs in an old-glibc container because qemu 1.3 predates the
# removal of struct ucontext / _syscall0 from modern libc headers.
#
# Usage: ./emu-harness/build_qemu_meta.sh
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/qemu-meta-src"
OUT="$HERE/qemu-meta"
IMAGE=${QEMU_META_IMAGE:-docker.io/library/ubuntu:20.04}

if [ ! -d "$SRC/.git" ]; then
    git clone --depth 1 -b meta-v1.3.1 \
        https://github.com/img-meta/qemu "$SRC"
fi

# The host UID/GID are passed in so the bind-mounted source ends up owned by
# the invoking user rather than root after the container has built in it.
HOST_UID=$(id -u)
HOST_GID=$(id -g)

podman run --rm \
    -e HOST_UID="$HOST_UID" -e HOST_GID="$HOST_GID" \
    -v "$HERE":/work:Z -w /work "$IMAGE" bash -lc '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    build-essential ca-certificates git pkg-config python2 \
    libglib2.0-dev libpixman-1-dev zlib1g-dev >/dev/null

cd /work/qemu-meta-src

# Modern glibc dropped struct ucontext and the local _syscall0 wrapper.
if ! grep -q "^#define _GNU_SOURCE" user-exec.c; then
    sed -i "1i #define _GNU_SOURCE" user-exec.c
fi
sed -i "s/struct ucontext/ucontext_t/g" user-exec.c
if ! grep -q "sys/sysmacros.h" linux-user/strace.c; then
    sed -i "/#include <sys\/types.h>/a #include <sys/sysmacros.h>" \
        linux-user/strace.c
fi
sed -i "s/^_syscall0(int, gettid)$/\/\* glibc provides gettid() \*\//" \
    linux-user/syscall.c

if [ ! -x meta-linux-user/qemu-meta ]; then
    ./configure --target-list=meta-linux-user --python=python2 \
        --disable-system --disable-docs --disable-werror
    make -j"$(nproc)"
fi

install -m 0755 meta-linux-user/qemu-meta /work/qemu-meta
chown -R "$HOST_UID:$HOST_GID" /work/qemu-meta-src /work/qemu-meta
'

echo "built $OUT"
"$OUT" --version
