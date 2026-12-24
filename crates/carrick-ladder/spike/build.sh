#!/bin/sh
# Builds hold.rs for both CPUs, into this folder.
set -eu
cd "$(dirname "$0")"
for a in x86_64:x86_64-unknown-none aarch64:aarch64-unknown-none-softfloat; do
    RUSTUP_TOOLCHAIN=1.96.0 rustc --edition=2024 --target ${a#*:} -C opt-level=s -C panic=abort -C relocation-model=static \
        -C link-arg=-e_start -C link-arg=--image-base=0x400000 -C link-arg=--strip-all hold.rs -o hold.${a%:*}
done
