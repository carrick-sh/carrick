#!/usr/bin/env bash
# #4078 C3 single-site mutants: prove each stdio streaming site in
# debug_soft_run.rs and runner.rs is witnessed red when mutated alone.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

files=(
    crates/carrick-cli/src/debug_soft_run.rs
    crates/carrick-softcpu-aarch64-host/src/runner.rs
)
logs=${LOG_DIR:-/var/tmp/4078-r2/c3-mutants}
mkdir -p "$logs"

git diff --quiet HEAD -- "${files[@]}" || {
    echo "4078-c3-soft-run-stdio: tracked source dirty before mutant run" >&2
    exit 2
}

restore() {
    git restore --worktree -- "${files[@]}"
}
trap restore EXIT

expect_killed() {
    local name=$1 expected_substr=$2
    shift 2
    local log="$logs/$name.log"
    local rc=0
    echo "=== $name: $* ==="
    "$@" >"$log" 2>&1 || rc=$?
    echo "$name rc=$rc"
    if [[ $rc -ne 101 ]] || ! grep -q '^test result: FAILED' "$log"; then
        echo "MUTANT SURVIVED: $name (rc=$rc)" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    if ! grep -Fq "$expected_substr" "$log"; then
        echo "MUTANT FAILED FOR WRONG REASON: $name (missing: $expected_substr)" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    echo "KILLED: $name (matched: $expected_substr)"
}

# M1: revert debug_soft_run.rs from StdioMode::Inherit back to StdioMode::Captured.
python3 - <<'PY'
p = "crates/carrick-cli/src/debug_soft_run.rs"
s = open(p).read()
old = "stdio: carrick_spec::StdioMode::Inherit,"
new = "stdio: carrick_spec::StdioMode::Captured,"
assert s.count(old) == 1, f"expected 1 occurrence of {old!r}"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M1_cli_config_inherit \
    "carrick debug soft-run must inherit stdio so stdout/stderr stream live" \
    cargo test --locked -p carrick-cli --no-default-features --features platform-linux --bin carrick -- --exact debug_soft_run::tests::soft_run_config_uses_inherited_stdio
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    if [[ -z ${CARRICK_A64_ELF:-} ]]; then
        elf=$(find target/debug/build -path '*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
        test -n "$elf"
        export CARRICK_A64_ELF="$PWD/$elf"
    fi
    expect_killed M1_cli_live_stream_arm64 \
        "stdout did not stream LIVE" \
        cargo test --locked -p carrick-cli --no-default-features --features platform-linux --test a64_soft_run -- --exact soft_run_streams_stdout_and_stderr_before_guest_exit
fi
restore

# M2: omit dispatcher.set_stdio_sink(stdio_sink) in boot_soft_root.
python3 - <<'PY'
p = "crates/carrick-softcpu-aarch64-host/src/runner.rs"
s = open(p).read()
old = "    dispatcher.set_stdio_sink(stdio_sink);"
new = "    let _ = stdio_sink;"
assert s.count(old) == 1, f"expected 1 occurrence of {old!r}"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M2_runner_set_stdio_sink \
    "StdioMode::Inherit must stream stdout directly, not buffer into dispatcher.stdout()" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact runner::tests::boot_soft_root_applies_stdio_mode_and_refuses_piped
restore

# M3: accept StdioMode::Piped silently instead of returning Err in boot_soft_root.
python3 - <<'PY'
p = "crates/carrick-softcpu-aarch64-host/src/runner.rs"
s = open(p).read()
old = """        carrick_kernel::dispatch::StdioMode::Piped => {
            return Err(
                "StdioMode::Piped requires a caller-owned StdioSink via boot_soft_root_with_dispatcher"
                    .to_owned(),
            );
        }"""
new = """        carrick_kernel::dispatch::StdioMode::Piped => {
            carrick_kernel::dispatch::StdioSink::Captured
        }"""
assert s.count(old) == 1, "expected 1 occurrence of StdioMode::Piped refusal"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M3_runner_refuse_piped \
    "boot_soft_root must refuse StdioMode::Piped without a caller sink" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact runner::tests::boot_soft_root_applies_stdio_mode_and_refuses_piped
restore

echo "ALL 3 C3 SINGLE-SITE MUTANTS KILLED"
