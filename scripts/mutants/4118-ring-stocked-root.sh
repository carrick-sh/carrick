#!/usr/bin/env bash
# #4118: a root admitted to ring thread stock needs one clone service after
# CloneDispatchHostWork, while an unmanaged root needs an extra stock round.
# Run by soft-a64-dispatch on hosted Linux arm64 against its exact PR head.
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"
source_file=crates/carrick-el1-linux/src/aarch64_process.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ "$(uname -s)/$(uname -m)" != Linux/aarch64 ]; then
    echo "requires Linux/aarch64 native soft carrier" >&2
    exit 2
fi
if [ -n "$(git status --porcelain --untracked-files=no -- "$source_file")" ]; then
    echo "refusing to mutate a dirty root-admission source" >&2
    exit 2
fi
restore() { git restore --source=HEAD -- "$source_file"; }
trap restore EXIT

build_image() {
    cargo build --locked -p carrick-el1-image > "$logs/$1-build.log" 2>&1 || {
        cat "$logs/$1-build.log"
        return 1
    }
    image=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -printf '%T@ %p\n' | sort -nr | sed -n '1s/^[^ ]* //p')
    [ -n "$image" ] || { echo "production EL1 ELF not found" >&2; return 2; }
}
witness() {
    CARRICK_A64_ELF="$repo/$image" cargo test --locked --release \
        -p carrick-softcpu-aarch64-host --test soft_zone -- \
        --ignored --exact soft_root_thread_clone_under_pending_host_work_reruns_in_ring \
        --nocapture --test-threads=1
}

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
export CARRICK_LLVM_OBJDUMP="$sysroot/lib/rustlib/$host/bin/llvm-objdump"
echo "head $(git rev-parse HEAD); host $(uname -s)/$(uname -m)"
build_image baseline
baseline_image_hash=$(sha256sum "$image" | cut -d' ' -f1)
if ! witness > "$logs/baseline.log" 2>&1; then
    echo "BASELINE-FAILED: production owed-clone witness"; tail -40 "$logs/baseline.log"; exit 1
fi
grep -Fq 'test result: ok. 1 passed' "$logs/baseline.log" || {
    echo "BASELINE-RAN-NOTHING"; tail -40 "$logs/baseline.log"; exit 1
}
grep -Fq 'served=1 forwarded=0 clone_declines=1' "$logs/baseline.log" || {
    echo "BASELINE-WRONG-CAUSE"; tail -40 "$logs/baseline.log"; exit 1
}
echo "PASS baseline: clone declines once and completes once from ring stock"

python3 - "$source_file" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = path.read_text()
old = '''    let stock_claim = if let Some(controls) = page.slot_controls() {
        runtime.admit_root_thread_stock_if_unclaimed(NativeLifecycleResources { page, controls })?
    } else {
        None
    };'''
assert source.count(old) == 1, f"root admission pattern matched {source.count(old)} times"
path.write_text(source.replace(old, '    let stock_claim = None;'))
PY
build_image mutant
mutant_image_hash=$(sha256sum "$image" | cut -d' ' -f1)
[ "$baseline_image_hash" != "$mutant_image_hash" ] || {
    echo "MUTANT-IMAGE-UNCHANGED" >&2
    exit 2
}
rc=0
witness > "$logs/mutant.log" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "SURVIVED: owed-clone witness passed without root ring-stock admission"
    tail -40 "$logs/mutant.log"
    exit 1
fi
# --nocapture interleaves the census and panic with libtest's status line.
# Bind the failure to the exact test in the failures list and its assertion.
if [ "$rc" -ne 101 ] || \
   ! grep -Fxq '    soft_root_thread_clone_under_pending_host_work_reruns_in_ring' "$logs/mutant.log" || \
   ! grep -Fq 'test result: FAILED. 0 passed; 1 failed;' "$logs/mutant.log" || \
   ! grep -Fq 'served=2 forwarded=0 clone_declines=1 ' "$logs/mutant.log" || \
   ! grep -Fq 'failed: root ring stock must birth directly on the one rerun after owed work' "$logs/mutant.log"; then
    echo "WRONG-REASON: mutant exited $rc without served=2 clone failure"
    tail -40 "$logs/mutant.log"
    exit 1
fi
echo "KILLED root-stock-admission: witness exited $rc with served=2"
