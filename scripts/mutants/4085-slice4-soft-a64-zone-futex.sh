#!/usr/bin/env bash
# Single-site removal mutant for #4085 L4c slice 4 (Soft A64 site 4):
#
#   M-soft-a64-zone-futex-wait: bypass `(*outcome).into_zone_futex_wait()` in
#       crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
#       (replace with `Err(*outcome)` so ZoneFutexWait falls through to
#       `block_bound_forward`), proving
#       `soft_a64_service_syscall_routes_zone_futex_wait_park_and_eagain_via_typed_wait`
#       fails RED on Linux ARM64.
set -euo pipefail
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]] || {
    echo '4085-slice4-soft-a64-zone-futex: refusing a dirty tree' >&2
    exit 2
}

log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4085-slice4-soft-a64-zone-futex.XXXXXX)}
mkdir -p "$log_dir"

soft_a64_rs=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
runtime_features="platform-linux,syscall-shim,test-support,carrier-pool-test-control"
witness="soft_a64_service_syscall_routes_zone_futex_wait_park_and_eagain_via_typed_wait"

restore() {
    git restore --source=HEAD -- "$soft_a64_rs"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

host_os=$(uname -s)
host_arch=$(uname -m)
if [[ "$host_os/$host_arch" != "Linux/aarch64" ]]; then
    echo "4085-slice4-soft-a64-zone-futex: requires Linux/aarch64 (host=${host_os}/${host_arch})" >&2
    exit 1
fi

run_witness() {
    local logfile=$1
    RUST_TEST_THREADS=1 cargo test --locked -p carrick-runtime --lib \
        --no-default-features --features "$runtime_features" \
        -- --nocapture "$witness" > "$logfile" 2>&1
}

echo "=== Baseline green (${host_os}/${host_arch}, head=$(git rev-parse --short HEAD), logs=${log_dir}) ==="
run_witness "$log_dir/baseline.log"
grep -Fq "$witness ... ok" "$log_dir/baseline.log"
echo "baseline witness: ok"

echo "=== Mutant M-soft-a64-zone-futex-wait ==="
python3 - "$soft_a64_rs" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
src = p.read_text()
old = "let outcome = match (*outcome).into_zone_futex_wait() {"
new = "let outcome = match Err::<carrick_kernel::dispatch::ZoneFutexWait, _>(*outcome) {"
assert src.count(old) == 1, f"expected 1 match for target line, found {src.count(old)}"
p.write_text(src.replace(old, new, 1))
PY

if run_witness "$log_dir/mutant.log"; then
    echo "SURVIVED: M-soft-a64-zone-futex-wait stayed green!" >&2
    tail -n 30 "$log_dir/mutant.log" >&2
    exit 1
fi
echo "KILLED (RED as expected): M-soft-a64-zone-futex-wait"
grep -E "FAILED|panicked at" "$log_dir/mutant.log" | head -n 10 || true
restore
echo "=== All mutants killed and tree restored ==="
