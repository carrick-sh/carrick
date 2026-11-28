#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mktemp -d "$root/.test-kvm-serial.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
export PATH="$scratch:$PATH"
export ARGV_LOG="$scratch/argv"

cat > "$scratch/cargo" <<'CARGO'
#!/usr/bin/env bash
set -euo pipefail
[[ "$RUST_TEST_THREADS" == 1 ]]
printf '%s\0' "$@" >> "$ARGV_LOG"
if [[ "${!#}" == --list ]]; then
    printf '     Running tests/example.rs (target/debug/deps/example)\n' >&2
    printf '%s\n' 'test_serial_host_one: test' 'test_serial_host_two: test' 'test_parallel_one: test'
fi
CARGO
chmod +x "$scratch/cargo"

base=(test --locked --no-fail-fast -p carrick-vmm-kvm --test example)
run_serial() {
    export ARGV_LOG="$scratch/$1"
    bash "$root/scripts/ci/run-kvm-serial.sh" "$2" env RUST_TEST_THREADS=1 cargo "${base[@]}"
}

run_serial unfiltered ''
printf '%s\0' "${base[@]}" serial_host > "$scratch/expected-unfiltered"
cmp "$scratch/expected-unfiltered" "$ARGV_LOG"
echo 'PASS: unfiltered serial argv'

run_serial matching one
printf '%s\0' "${base[@]}" serial_host -- --list \
    "${base[@]}" -- --exact test_serial_host_one > "$scratch/expected-matching"
cmp "$scratch/expected-matching" "$ARGV_LOG"
echo 'PASS: matching serial argv'

run_serial missing absent
printf '%s\0' "${base[@]}" serial_host -- --list > "$scratch/expected-missing"
cmp "$scratch/expected-missing" "$ARGV_LOG"
echo 'PASS: no-match serial argv'
