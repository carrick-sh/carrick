#!/usr/bin/env bash
# #3642 mutants: each one puts a cost or a wrong parse back, and must turn the
# named tests red by assertion. A build failure never counts as a kill.
# Run in a clean checkout on Linux x86_64 with /dev/kvm. Exits 0 only if the
# unmodified tree is green and every mutant is killed.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
export CARRICK_REQUIRE_KVM=1 CARRICK_VCPU=hardware
main=crates/carrick-cli/src/main.rs
spec=crates/carrick-spec/src/lib.rs
gate=crates/carrick-cli/tests/fixtures/overhead_budget.rs
staging=crates/carrick-x86-cpl0-host/src/cpl0_boot.rs
spec_tests=(cargo --locked test -p carrick-spec --lib)
cli_tests=(cargo --locked test -p carrick-cli --no-default-features
    --features syscall-shim,platform-linux --test x86_kvm_run --)
live=mounted_static_x86_child_socket_wake_stays_within_its_overhead_budget
# The row that needs no instruction counter, so every KVM lane runs it.
correct=mounted_static_x86_child_socket_wake_matches_native
active=
# proptest saves the case that killed M4 here, for the next run to replay.
saved=crates/carrick-spec/proptest-regressions
[[ ! -e $saved ]] || { echo "$saved exists; not a clean checkout"; exit 2; }
restore() {
    [[ -z $active ]] || git restore --source=HEAD -- "$active"
    active=
    rm -rf "$saved"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# mutant <id> <file> <sed edit> <expected text> <failing test> -- <command>
mutant() {
    local id=$1 file=$2 edit=$3 text=$4 test_name=$5 rc=0
    shift 6
    git diff --quiet HEAD -- "$file" || { echo "$file is not clean"; exit 2; }
    active=$file
    sed -i "$edit" "$file"
    git diff -- "$file" > "$logs/$id.diff"
    [[ -s $logs/$id.diff ]] || { echo "$id changed nothing"; exit 2; }
    "$@" > "$logs/$id.log" 2>&1 || rc=$?
    restore
    if [[ $rc != 101 ]] || ! grep -Fq "$test_name ... FAILED" "$logs/$id.log" \
        || ! grep -Fq -- "$text" "$logs/$id.log"; then
        echo "$id SURVIVED or did not build (exit $rc): $logs/$id.log"
        exit 1
    fi
    echo "$id killed: $(grep -F -m1 -- "$text" "$logs/$id.log")"
}

"${spec_tests[@]}" > "$logs/before-spec.log" 2>&1
"${cli_tests[@]}" "$live" "$correct" overhead_budget > "$logs/before-cli.log" 2>&1

# M1: main's own parser back, and with it the Unicode regex every start compiled.
parser='s/inner: parse_reference(input)?,/inner: input.parse::<Reference>()?,/'
mutant M1 "$spec" "$parser" 'OVER boot_and_connect instructions' "$live" -- "${cli_tests[@]}" "$live"
# M2: 8 s of waiting before `run` boots the guest. Load excuses part of a fixed wait,
# so it is far longer than the budget, and still ends before the hang timeout.
wait='s/^    run_cli(Cli::parse())/    if std::env::args().any(|arg| arg == "run") { std::thread::sleep(std::time::Duration::from_secs(8)); }\n&/'
mutant M2 "$main" "$wait" 'OVER total wait' "$correct" -- "${cli_tests[@]}" "$correct"
# M3: a Unicode class back in the tag.
mutant M3 "$spec" 's/\[a-zA-Z0-9_\.-\]{{0,127}}/[\\\\w.-]{{0,127}}/; s/\.unicode(false)/.unicode(true)/' \
    'compiles within its size budget' a_reference_is_ascii -- "${spec_tests[@]}"
# M4: no default `library/` namespace.
mutant M4 "$spec" 's/format!("library\/{path}")/path.to_owned()/' \
    'left == right` failed' an_ascii_reference_parses_as_oci_client_parses_it -- "${spec_tests[@]}"
# M5: the wait budget ignores the load on the host.
mutant M5 "$gate" 's/dilation: self.pace.dilation(start.at_ms, end.at_ms),/dilation: 1.0,/' \
    '300.0 ms beyond its sleeps, d=1.00' load_excuses_the_phase_it_was_in -- "${cli_tests[@]}" overhead_budget
# M6: one load figure for the whole run, most of which is asleep.
mutant M6 "$gate" 's/dilation: self.pace.dilation(start.at_ms, end.at_ms),/dilation: self.pace.dilation(0.0, self.end.at_ms),/' \
    '300.0 ms beyond its sleeps' a_quiet_sleep_does_not_hide_load_in_a_short_phase -- "${cli_tests[@]}" overhead_budget
# M7: M1 again, caught on a host with no KVM and no counter.
mutant M7 "$spec" "$parser" 'left == right` failed: "ubuntu:é"' a_reference_is_ascii -- "${spec_tests[@]}"
# M8: the counter is not inherited, so the carrier's work is not counted.
mutant M8 "$gate" 's/\.inherit(true)/.inherit(false)/' \
    'Instructions { user_m: 0.0' a_live_run_is_timed_and_counted_by_line -- "${cli_tests[@]}" overhead_budget
# M9: load excuses instructions as well as waiting.
mutant M9 "$gate" 's/executed.user_m > self.phase.user_budget_m/executed.user_m \/ self.dilation > self.phase.user_budget_m/' \
    'left == right` failed' each_phase_is_held_to_its_own_instructions_at_any_load -- "${cli_tests[@]}" overhead_budget
# M10: the initial guest image staged a byte at a time.
mutant M10 "$staging" 's/^    staged.extend_from_slice(bytes);/    for byte in bytes { staged.extend_from_slice(core::slice::from_ref(byte)); }/' \
    'OVER boot_and_connect instructions' "$live" -- "${cli_tests[@]}" "$live"
# M11: a counter that reads zero passes.
mutant M11 "$gate" 's/counted_m > 0.0,/counted_m >= 0.0,/' \
    'test did not panic as expected' 'a_counter_that_reads_zero_fails - should panic' -- "${cli_tests[@]}" overhead_budget
# M12: M2 again. The row that counts instructions checks the wait too.
mutant M12 "$main" "$wait" 'OVER total wait' "$live" -- "${cli_tests[@]}" "$live"
# M13: the kernel's instructions are counted but not held to a budget.
mutant M13 "$gate" 's/|| executed.kernel_m > self.phase.kernel_budget_m/|| false/' \
    'left == right` failed' each_phase_is_held_to_its_own_instructions_at_any_load -- "${cli_tests[@]}" overhead_budget

"${spec_tests[@]}" > "$logs/after-spec.log" 2>&1
"${cli_tests[@]}" "$live" "$correct" overhead_budget > "$logs/after-cli.log" 2>&1
echo "Green on the restored tree, 13 mutants killed. Logs in $logs"
