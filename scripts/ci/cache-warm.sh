#!/usr/bin/env bash
# Warm one bounded shard of the hosted CI compiler cache union (#3705).
#
# Usage: scripts/ci/cache-warm.sh FAMILY SHARD
#
# Each matrix leg runs in a fresh ephemeral runner and writes directly to the
# shared Cloudflare R2 bucket (prefix sccache/<FAMILY>/). Splitting the
# monolithic linux-x64 and darwin-hosted unions across parallel shards keeps
# every leg well under its 90-minute timeout (>=45% headroom) and guarantees
# the critical PR test-batch graphs start with an empty target/ directory so
# Cargo freshness never skips sccache.
set -euo pipefail

if (( $# != 2 )); then
    echo "usage: cache-warm.sh FAMILY SHARD" >&2
    exit 2
fi

family=$1
shard=$2

case "${family}:${shard}" in
    linux-x64:cross)
        : "${FBSD_MAJOR:?FBSD_MAJOR must be set for linux-x64:cross}"
        : "${FBSD_SYSROOT:?FBSD_SYSROOT must be set for linux-x64:cross}"
        just check-kernel-portable
        just check-linux
        CC_x86_64_unknown_freebsd=clang \
            CXX_x86_64_unknown_freebsd=clang++ \
            AR_x86_64_unknown_freebsd=llvm-ar \
            CFLAGS_x86_64_unknown_freebsd="--target=x86_64-unknown-freebsd${FBSD_MAJOR} --sysroot=${FBSD_SYSROOT}" \
            CXXFLAGS_x86_64_unknown_freebsd="--target=x86_64-unknown-freebsd${FBSD_MAJOR} --sysroot=${FBSD_SYSROOT}" \
            just check-freebsd
        just check-netbsd
        just cross-check-macos
        just check-fuzz
        just doc
        ;;
    linux-x64:native)
        just ci-prebuild-xtask
        export CARRICK_XTASK_BIN="$PWD/target/debug/carrick-xtask"
        just check
        just test-loom --no-run
        just test-kernel-semantics --no-run
        cargo test --locked --offline --no-run -p carrick-host-linux
        cargo test --locked --offline --no-run -p carrick-softcpu-x86 --lib --tests
        cargo test --locked --offline --no-run -p carrick-x86-cpl0-host
        just clippy
        ;;
    linux-x64:tests)
        # Keep the default admission build and the exact all-feature xtask test
        # artifact consumed by lint-gates/lint-domains in one clean shard.
        just ci-prebuild-xtask
        export CARRICK_XTASK_BIN="$PWD/target/debug/carrick-xtask"
        just xtask test-batch --no-run test
        just xtask test-batch --no-run test-integration
        just ci-build-xtask-tests
        ;;
    darwin-hosted:build)
        just build
        just doc
        just check
        ;;
    darwin-hosted:unit)
        just ci-prebuild-xtask
        export CARRICK_XTASK_BIN="$PWD/target/debug/carrick-xtask"
        just xtask test-batch --no-run test
        ;;
    darwin-hosted:integration)
        just ci-prebuild-xtask
        export CARRICK_XTASK_BIN="$PWD/target/debug/carrick-xtask"
        just xtask test-batch --no-run test-integration
        just clippy
        just test-xtask --no-run
        ;;
    linux-arm64:all)
        just ci-prebuild-xtask
        cargo check --locked --offline -p carrick-kernel-example --tests
        cargo build --locked --offline -p carrick-kernel-example --tests
        cargo test --locked --offline --no-run -p carrick-kernel-example --tests
        cargo test --locked --offline --no-run -p carrick-el1-linux --lib
        # linux-unit-arm (#2809) compiles the unit test union.
        export CARRICK_XTASK_BIN="$PWD/target/debug/carrick-xtask"
        just xtask test-batch --no-run test
        ;;
    linux-arm64:soft)
        # Warm the exact release+debug-assertions compilation unit that
        # soft-aarch64-native builds on PRs (#4173).
        CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
            cargo test --locked --offline --release --no-run \
            -p carrick-softcpu-aarch64 -p carrick-host-jit -p carrick-softcpu-aarch64-host
        ;;
    *)
        echo "cache-warm: unknown family/shard pair '${family}:${shard}'" >&2
        exit 2
        ;;
esac
