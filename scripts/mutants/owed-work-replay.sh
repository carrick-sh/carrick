#!/usr/bin/env bash
# Mutants of "a call the ring owns, declined under owed host work, is rerun in
# ring" (carrick-personality-linux dispatch.rs, `finish`). `HostReplay` puts
# the host replay back: the root's wait4 then asks the host about a child only
# the ring knows, and the soft-CPU witness must go red on that forward.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores the mutated file on exit.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
rule=crates/carrick-personality-linux/src/dispatch.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$rule")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
trap 'git checkout -- "$rule"' EXIT

T=soft_root_wait4_under_pending_host_work_reruns_in_ring
REASON="the host must not answer a wait for a ring child"
FROM='        && run.forward_reason == ForwardReason::FamilyFallback
        && pending.owed_return_work()'
TO='        && run.forward_reason == ForwardReason::FamilyFallback
        && false
        && pending.owed_return_work()'

witness() { # log
    cargo build --locked -p carrick-el1-image >> "$1" 2>&1 || return 3
    local elf
    elf=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -printf '%T@ %p\n' | sort -rn | head -n 1 | cut -d' ' -f2-)
    [ -n "$elf" ] || return 3
    CARRICK_A64_ELF="$PWD/$elf" cargo test --locked --release -p carrick-softcpu-aarch64-host \
        --test soft_zone -- --ignored --nocapture --exact "$T" >> "$1" 2>&1
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
log="$logs/baseline.log"
witness "$log" || { echo "BASELINE-FAILED (log: $log)"; tail -40 "$log"; exit 1; }
grep -F -q "test result: ok. 1 passed" "$log" || { echo "BASELINE-RAN-NOTHING"; tail -20 "$log"; exit 1; }
echo "PASS baseline $T"

count=$(FROM=$FROM perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$rule")
[ "$count" = 1 ] || { echo "mutant pattern matched $count times in $rule" >&2; exit 2; }
FROM=$FROM TO=$TO perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$rule"
log="$logs/HostReplay.log"
rc=0
witness "$log" || rc=$?
[ "$rc" -ne 0 ] || { echo "SURVIVED HostReplay (log: $log)"; exit 1; }
grep -F -q -- "$REASON" "$log" || { echo "WRONG-REASON HostReplay rc=$rc"; tail -40 "$log"; exit 1; }
echo "KILLED HostReplay: $(grep -F -m1 'wait4 under pending_host_work' "$log")"
