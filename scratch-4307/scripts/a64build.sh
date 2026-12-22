#!/bin/bash
# a64build.sh <worktree> <tag>
cd $1; rm -f /tmp/w/a64-$2.rc; L=/tmp/w/a64logs-$2; mkdir -p $L
export CARGO_BUILD_JOBS=4 CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
just _soft-a64-el1 $L > $L/elf.path 2> $L/elf.err || { echo "el1 failed" > /tmp/w/a64-$2.rc; exit; }
cargo build --release --locked --offline --target aarch64-unknown-linux-gnu -p carrick-cli --no-default-features --features platform-linux > $L/build.log 2>&1
echo "a64 $2 rc=$? at $(git rev-parse --short HEAD)" > /tmp/w/a64-$2.rc
