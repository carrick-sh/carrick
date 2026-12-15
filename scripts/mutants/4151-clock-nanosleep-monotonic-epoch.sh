#!/usr/bin/env bash
# #4151 single-site removal mutants + 10/10 under-load witnesses for Soft A64
# host-uptime monotonic counter epoch (`CNTVCT_EL0`) and initial realtime
# calibration, plus x86 KVM ring clock_nanosleep witness.
#
# Runs on Linux x86_64 (local VM) and Linux aarch64 (`soft-a64-dispatch.yml`).
set -euo pipefail
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]] || { echo 'dirty tree' >&2; exit 2; }

log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4151-clock-nanosleep.XXXXXX)}
mkdir -p "$log_dir"
repeat=${REPEAT:-10}

facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
host_clock=crates/carrick-host/src/clock.rs
hogs=()

restore() {
    git restore --source=HEAD -- "$facade" "$host_clock"
}
stop_hogs() {
    if (( ${#hogs[@]} )); then
        kill "${hogs[@]}" 2>/dev/null || true
        wait "${hogs[@]}" 2>/dev/null || true
        hogs=()
    fi
    unset CARRICK_ALLOW_LOAD
}
cleanup() {
    stop_hogs
    restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_load() {
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do
        sh -c 'while :; do :; done' &
        hogs+=("$!")
    done
}

host_os=$(uname -s)
host_arch=$(uname -m)

echo "=== Baseline (host=${host_os}/${host_arch}, logs=${log_dir}) ==="
cargo test --locked -p carrick-host --lib host_realtime_offset_matches_wall_clock_minus_uptime \
    > "$log_dir/baseline-host-clock.log" 2>&1
cargo test --locked -p carrick-softcpu-aarch64-host --test soft_wake \
    soft_bring_up_virtual_counter_matches_host_monotonic_uptime_and_publishes_realtime_offset \
    > "$log_dir/baseline-soft-wake.log" 2>&1
echo "baseline host_clock + soft_wake: ok"

if [[ "$host_os/$host_arch" == "Linux/x86_64" && -r /dev/kvm && -w /dev/kvm ]]; then
    # Pre-build before starting CPU load so only the 10 KVM witness runs contend on CPU.
    cargo test --locked --no-run -p carrick-cli --no-default-features --features platform-linux \
        --test x86_kvm_run > "$log_dir/prebuild-x86-kvm.log" 2>&1
    if (( repeat > 0 )); then
        start_load
        ok=0
        for run in $(seq "$repeat"); do
            if cargo test --locked -p carrick-cli --no-default-features --features platform-linux \
                --test x86_kvm_run mounted_static_x86_clock_nanosleep_wakes_with_every_other_thread_parked \
                > "$log_dir/load-x86-kvm-$run.log" 2>&1; then
                ok=$((ok + 1))
            fi
        done
        stop_hogs
        echo "loaded x86 KVM witness: $ok/$repeat"
        [[ "$ok" == "$repeat" ]] || { echo "x86 KVM witness failed under load ($ok/$repeat)" >&2; exit 1; }
    fi
fi

if [[ "$host_os/$host_arch" == "Linux/aarch64" ]]; then
    # Run once before CPU load to compile the EL1 image, carrick binary, and test binary.
    CARRICK_SOFT_A64_TESTS=a64_soft_run \
        CARRICK_SOFT_A64_LOG_DIR="$log_dir/baseline-a64" \
        just test-soft-a64-runtime soft_run_clock_nanosleep_wakes_with_every_other_thread_parked \
        > "$log_dir/baseline-a64.log" 2>&1
    echo "baseline soft-a64 CLI witness: ok"
    if (( repeat > 0 )); then
        start_load
        ok=0
        for run in $(seq "$repeat"); do
            if CARRICK_SOFT_A64_TESTS=a64_soft_run \
                CARRICK_SOFT_A64_LOG_DIR="$log_dir/load-a64-$run" \
                just test-soft-a64-runtime soft_run_clock_nanosleep_wakes_with_every_other_thread_parked \
                > "$log_dir/load-a64-$run.log" 2>&1; then
                ok=$((ok + 1))
            fi
        done
        stop_hogs
        echo "loaded soft-a64 CLI witness: $ok/$repeat"
        [[ "$ok" == "$repeat" ]] || { echo "soft-a64 CLI witness failed under load ($ok/$repeat)" >&2; exit 1; }
    fi

    if [[ -n "${CARRICK_A64_PYTHON_ROOT:-}" ]]; then
        elf=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
        if [[ -z "$elf" ]]; then
            cargo build --locked -p carrick-el1-image > "$log_dir/el1-build.log" 2>&1
            elf=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
        fi
        CARRICK_A64_ELF="$PWD/$elf" cargo test --release --locked -p carrick-softcpu-aarch64-host \
            --test boot_probe -- --ignored --nocapture soft_cpu_runs_cpython_xxinterpchannels_thread_sleep \
            > "$log_dir/baseline-cpython-xxinterpchannels.log" 2>&1
        echo "baseline CPython _xxinterpchannels thread sleep: ok"
    fi
fi

mutate() {
    python3 -I - "$1" "$facade" "$host_clock" <<'PY'
from pathlib import Path
import sys

name, facade_path, host_clock_path = sys.argv[1:]
if name == 'M1-private-counter-epoch':
    p = Path(facade_path)
    before = """fn soft_physical_count() -> u64 {
    carrick_host::clock::host_clock_uptime_ns()
}"""
    after = """fn soft_physical_count() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    u64::try_from(EPOCH.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}"""
elif name == 'M2-zero-boot-offset':
    p = Path(facade_path)
    before = "        let boot_count = 0;"
    after = "        let boot_count = soft_physical_count();"
elif name == 'M3-no-realtime-offset-publish':
    p = Path(facade_path)
    before = "            zone.publish_initial_realtime_offset(carrick_host::clock::host_realtime_offset_ns());"
    after = "            // mutant: omit initial realtime offset publication"
elif name == 'M4-zero-host-realtime-offset':
    p = Path(host_clock_path)
    before = "    unix_ns.wrapping_sub(mono_ns)"
    after = "    let _ = (unix_ns, mono_ns); 0"
else:
    raise SystemExit(f'unknown mutant {name}')

text = p.read_text()
count = text.count(before)
if count != 1:
    raise SystemExit(f'{name}: anchor count {count} in {p}')
p.write_text(text.replace(before, after, 1))
PY
}

if (( $# == 0 )); then
    set -- M1-private-counter-epoch M2-zero-boot-offset M3-no-realtime-offset-publish M4-zero-host-realtime-offset
fi

for mutant in "$@"; do
    restore
    mutate "$mutant"
    rc=0
    case "$mutant" in
        M1-private-counter-epoch|M2-zero-boot-offset)
            cargo test --locked -p carrick-softcpu-aarch64-host --test soft_wake \
                soft_bring_up_virtual_counter_matches_host_monotonic_uptime_and_publishes_realtime_offset \
                > "$log_dir/$mutant-soft-wake.log" 2>&1 || rc=$?
            expected='SoftVirtualClock::now()'
            if [[ "$rc" == 0 ]] || ! grep -Fq "$expected" "$log_dir/$mutant-soft-wake.log"; then
                echo "$mutant (soft_wake): expected red '$expected', got exit $rc" >&2
                exit 1
            fi
            echo "$mutant (soft_wake): red exit=$rc assertion=$expected"
            if [[ "$host_os/$host_arch" == "Linux/aarch64" ]]; then
                cli_rc=0
                CARRICK_SOFT_A64_TESTS=a64_soft_run \
                    CARRICK_SOFT_A64_LOG_DIR="$log_dir/$mutant-cli" \
                    just test-soft-a64-runtime soft_run_clock_nanosleep_wakes_with_every_other_thread_parked \
                    > "$log_dir/$mutant-cli.log" 2>&1 || cli_rc=$?
                if [[ "$cli_rc" == 0 ]]; then
                    {
                        echo "=== $mutant unexpected CLI pass diagnostics ==="
                        cat /proc/uptime
                        python3 -c 'import time; print("host_monotonic_ns=", time.monotonic_ns())'
                        ls -la target/debug/carrick target/debug/deps/a64_soft_run* 2>&1 || true
                        git diff -- "$facade"
                        elf=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
                        CARRICK_A64_ELF="$PWD/$elf" CARRICK_VCPU=soft \
                            cargo test --locked -p carrick-cli --no-default-features --features syscall-shim,platform-linux \
                            --test a64_soft_run -- --exact --nocapture \
                            soft_run_clock_nanosleep_wakes_with_every_other_thread_parked 2>&1 || true
                    } > "$log_dir/$mutant-cli-diag.log"
                    cat "$log_dir/$mutant-cli-diag.log" >&2
                    echo "$mutant (a64_soft_run): expected red stall/failure, got exit 0" >&2
                    exit 1
                fi
                cli_expected='ring-served clock_nanosleep'
                if ! grep -Fq "$cli_expected" "$log_dir/$mutant-cli.log"; then
                    echo "$mutant (a64_soft_run): expected failure containing '$cli_expected', got exit $cli_rc" >&2
                    exit 1
                fi
                echo "$mutant (a64_soft_run): red exit=$cli_rc assertion=$cli_expected"
            fi
            ;;
        M3-no-realtime-offset-publish)
            cargo test --locked -p carrick-softcpu-aarch64-host --test soft_wake \
                soft_bring_up_virtual_counter_matches_host_monotonic_uptime_and_publishes_realtime_offset \
                > "$log_dir/$mutant-soft-wake.log" 2>&1 || rc=$?
            expected='soft A64 bring-up must publish ZoneTables::realtime_offset()'
            if [[ "$rc" == 0 ]] || ! grep -Fq "$expected" "$log_dir/$mutant-soft-wake.log"; then
                echo "$mutant (soft_wake): expected red '$expected', got exit $rc" >&2
                exit 1
            fi
            echo "$mutant (soft_wake): red exit=$rc assertion=$expected"
            ;;
        M4-zero-host-realtime-offset)
            cargo test --locked -p carrick-host --lib host_realtime_offset_matches_wall_clock_minus_uptime \
                > "$log_dir/$mutant-host-clock.log" 2>&1 || rc=$?
            expected='realtime offset must be non-zero'
            if [[ "$rc" == 0 ]] || ! grep -Fq "$expected" "$log_dir/$mutant-host-clock.log"; then
                echo "$mutant (host_clock): expected red '$expected', got exit $rc" >&2
                exit 1
            fi
            echo "$mutant (host_clock): red exit=$rc assertion=$expected"
            ;;
    esac
done
restore
echo "ALL #4151 MUTANTS KILLED CLEANLY"
