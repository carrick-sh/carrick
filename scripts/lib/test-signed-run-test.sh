#!/usr/bin/env bash
# Linux/macOS harness for scripts/lib/test-signed-run.sh (#1114): drive the
# production per-test runner with a fake libtest executable. A test that
# aborts (SIGKILL, the d9dd906c7c `el1_ipc_pairs_blocking` shape) must not
# stop the tests after it; a hang is a deadline row; a clean zero-test exit
# fails; a spent binary budget turns every unrun test into a not-run row.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$(mktemp -d)
on_err() {
    local rc="$?" line="$1" cmd="$2"
    printf 'FAIL [line %s]: command exited %s: %s\n' "$line" "$rc" "$cmd" >&2
}
trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR
trap 'rm -rf "$root"' EXIT
export TMPDIR="$root"
. scripts/lib/test-signed-run.sh

fake="$root/el1_fake"
cat >"$fake" <<'FAKE'
#!/usr/bin/env bash
# Invoked as `<exe> [flags] <test> --exact`; the test name precedes --exact.
name=""
prev=""
for arg in "$@"; do
    [ "$arg" = --exact ] && name="$prev"
    prev="$arg"
done
printf '%s %s\n' "$name" "$CARRICK_RUN_ID" >>"$FAKE_LOG"
# Run whole (the opt-out): no `--exact`; FAKE_WHOLE picks the binary's fate.
if [ -z "$name" ]; then
    [ "${FAKE_WHOLE:-ok}" = abort ] && kill -9 $$
    printf 'running 2 tests\ntest one ... ok\ntest two ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored;\n'
    exit 0
fi
case "$name" in
    aborts) kill -9 $$ ;;
    hangs)
        fifo="${FAKE_HANG_FIFO_PREFIX}${CARRICK_RUN_ID}"
        if [ -p "$fifo" ]; then
            printf 'ready\n' >"$fifo"
        fi
        exec sleep 300
        ;;
    empty) echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out;' ;;
    needsreg) printf 'running 1 test\ntest needsreg ... \ntest-signed: needs developer registry localhost:5050 (localhost:5050/ltp:arm64)\n' >&2; exit 101 ;;
    exits77) exit 77 ;;
    *) printf 'running 1 test\ntest %s ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out;\n' "$name" ;;
esac
FAKE
chmod +x "$fake"

reap_run_id() { printf '%s\n' "$1" >>"$root/reaped"; }
capture_deadline_diagnostics() { echo "diagnostics for $3"; }
stop_watchdog() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }

# Deterministic clock and event-driven watchdog wait: no wall-clock `date +%s`
# boundary or `sleep 1` load race can affect harness verdicts (#2437).
test_signed_now_secs() {
    local now step
    now="$(cat "$root/now")"
    step="$(cat "$root/clock_step")"
    if [ "$step" -ne 0 ]; then
        printf '%s\n' "$((now + step))" >"$root/now"
    fi
    printf '%s\n' "$now"
}

test_signed_watchdog_wait() {
    local secs="$1" id_base="$3"
    local fifo="$root/hang-fifo-$id_base"
    if [ -p "$fifo" ]; then
        # Wait until the hanging test opens the FIFO to signal it is live,
        # advance the simulated clock by the deadline, and return 0 so the
        # production watchdog fires immediately.
        IFS= read -r _ <"$fifo"
        local now
        now="$(cat "$root/now")"
        printf '%s\n' "$((now + secs))" >"$root/now"
        return 0
    fi
    # Non-hanging tests must never be killed by wall-clock load jitter; wait
    # until test_signed_disarm_watchdog stops this watchdog.
    exec sleep 300
}

fail_assertion() {
    local case_name="$1" msg="$2"
    trap - ERR
    printf 'FAIL [%s]: %s\n' "$case_name" "$msg" >&2
    if [ -s "$root/receipt" ]; then
        printf -- '--- receipt ---\n' >&2
        cat "$root/receipt" >&2
    fi
    if [ -s "$root/log" ]; then
        printf -- '--- log ---\n' >&2
        cat "$root/log" >&2
    fi
    exit 1
}

assert_eq() {
    local case_name="$1" label="$2" expected="$3" actual="$4"
    if [ "$actual" != "$expected" ]; then
        fail_assertion "$case_name" "$label: expected '$expected', got '$actual'"
    fi
}

assert_grep() {
    local case_name="$1" flags="$2" pattern="$3" file="$4"
    if ! grep "$flags" "$pattern" "$file"; then
        fail_assertion "$case_name" "expected pattern '$pattern' (grep $flags) in $file, not found"
    fi
}

assert_not_grep() {
    local case_name="$1" flags="$2" pattern="$3" file="$4"
    if grep "$flags" "$pattern" "$file"; then
        fail_assertion "$case_name" "unexpected pattern '$pattern' (grep $flags) found in $file"
    fi
}

assert_empty_file() {
    local case_name="$1" label="$2" file="$3"
    if [ -s "$file" ]; then
        fail_assertion "$case_name" "$label: expected empty file $file, got: $(cat "$file")"
    fi
}

run_case() {
    selected="$root/selected"
    : >"$selected"
    rm -f "$root"/hang-fifo-*
    local idx=0
    for name in "$@"; do
        idx=$((idx + 1))
        printf '%s\t%s\n' "$fake" "$name" >>"$selected"
        if [ "$name" = hangs ]; then
            mkfifo "$root/hang-fifo-harness-b1-t$idx"
        fi
    done
    receipt_tmp="$root/receipt"
    : >"$receipt_tmp"
    : >"$root/reaped"
    printf '1000\n' >"$root/now"
    printf '%s\n' "${FAKE_CLOCK_STEP:-0}" >"$root/clock_step"
    export FAKE_LOG="$root/invoked"
    export FAKE_HANG_FIFO_PREFIX="$root/hang-fifo-"
    : >"$FAKE_LOG"
    run_id=harness
    requested_filter_json=null
    scratch=()
    active_exe_pid="" active_watchdog_pid="" active_exe_run_id=""
    failed=0
    local run_rc=0
    test_signed_run_executable_tests "$fake" "exe-id" 1 --nocapture >"$root/log" 2>&1 || run_rc=$?
    if [ "$run_rc" -ne 0 ]; then
        fail_assertion "${case_name:-run_case}" "test_signed_run_executable_tests exited $run_rc (expected 0)"
    fi
}
status_of() { jq -r --arg t "$1" 'select(.test_name == $t) | .terminal_status' "$root/receipt"; }

# 1. An aborting test, then tests that still run.
case_name="case1-abort-and-continue"
test_deadline_secs=5 binary_deadline_secs=0
run_case passes aborts after empty
assert_eq "$case_name" "failed" "1" "$failed"
assert_eq "$case_name" "status(passes)" "passed" "$(status_of passes)"
assert_eq "$case_name" "status(aborts)" "failed" "$(status_of aborts)"
assert_eq "$case_name" "status(after)" "passed" "$(status_of after)"
assert_eq "$case_name" "status(empty)" "failed" "$(status_of empty)"
assert_eq "$case_name" "receipt count" "4" "$(jq -s length "$root/receipt")"
assert_grep "$case_name" "-Fxq" 'test aborts ... FAILED' "$root/log"
assert_grep "$case_name" "-Fxq" 'test empty ... FAILED' "$root/log"
assert_grep "$case_name" "-q" 'test-signed: running .*el1_fake ' "$root/log"
# Every test ran in its own process with its own run id, reaped after it.
assert_eq "$case_name" "unique run ids" "4" "$(cut -d' ' -f2 "$root/invoked" | sort -u | wc -l | tr -d ' ')"
assert_grep "$case_name" "-Fxq" 'harness-b1-t2' "$root/reaped"
assert_grep "$case_name" "-Fxq" 'harness-b1-t3-cli' "$root/reaped"
# The run's flags reach each test; the filter does not.
assert_grep "$case_name" "-Fq" 'after harness-b1-t3' "$root/invoked"

# 2. A hang is killed at its deadline and recorded, and the next test runs.
case_name="case2-hang-deadline"
test_deadline_secs=1 binary_deadline_secs=0
run_case hangs after
assert_eq "$case_name" "status(hangs)" "deadline" "$(status_of hangs)"
assert_eq "$case_name" "status(after)" "passed" "$(status_of after)"
assert_grep "$case_name" "-q" 'test-signed: DEADLINE .*el1_fake hangs' "$root/log"

# 3. A spent binary budget leaves every unrun test as an itemized not-run.
case_name="case3-binary-budget"
test_deadline_secs=0 binary_deadline_secs=1
run_case hangs one two
assert_eq "$case_name" "status(hangs)" "deadline" "$(status_of hangs)"
assert_eq "$case_name" "status(one)" "not-run" "$(status_of one)"
assert_eq "$case_name" "status(two)" "not-run" "$(status_of two)"
for name in one two; do
    assert_grep "$case_name" "-Fq" "test-signed: NOT-RUN $fake $name (" "$root/log"
    assert_not_grep "$case_name" "-Fxq" "test $name ... FAILED" "$root/log"
done

# 3b. #1448: a test that needs a missing developer registry (its marker on its own
#     line, after libtest's `test name ... ` prefix) is a named NOT-RUN with its
#     reason, failing the run; an exit without the marker is a failure.
case_name="case3b-needs-registry"
test_deadline_secs=5 binary_deadline_secs=0
run_case needsreg after exits77
assert_eq "$case_name" "failed" "1" "$failed"
assert_eq "$case_name" "status(needsreg)" "not-run" "$(status_of needsreg)"
assert_eq "$case_name" "status(after)" "passed" "$(status_of after)"
assert_eq "$case_name" "status(exits77)" "failed" "$(status_of exits77)"
assert_grep "$case_name" "-Fq" "test-signed: NOT-RUN $fake needsreg (needs developer registry localhost:5050)" "$root/log"
assert_not_grep "$case_name" "-Fxq" 'test needsreg ... FAILED' "$root/log"
assert_grep "$case_name" "-Fxq" 'test exits77 ... FAILED' "$root/log"

# 3c. #2437: a clock tick between budget init and the first test still computes
#     budget exhaustion and deadline from a single clock read per iteration, so
#     the watchdog is never dropped with deadline=0.
case_name="case3c-single-clock-read-boundary"
test_deadline_secs=0 binary_deadline_secs=2
FAKE_CLOCK_STEP=1 run_case hangs one
assert_eq "$case_name" "failed" "1" "$failed"
assert_eq "$case_name" "status(hangs)" "deadline" "$(status_of hangs)"
assert_eq "$case_name" "status(one)" "not-run" "$(status_of one)"
assert_grep "$case_name" "-q" 'test-signed: DEADLINE .*el1_fake hangs (1s,' "$root/log"
assert_grep "$case_name" "-Fq" "test-signed: NOT-RUN $fake one (" "$root/log"

# 4. All passing: no failure.
case_name="case4-all-passing"
test_deadline_secs=5 binary_deadline_secs=0
run_case passes after
assert_eq "$case_name" "failed" "0" "$failed"

# 5. CARRICK_TEST_SIGNED_PER_TEST=0 is the exact opt-out: the binary runs
#    whole, once, and is receipted only if it exits 0 (the pre-#1114 shape).
case_name="case5-whole-binary-opt-out"
export CARRICK_TEST_SIGNED_PER_TEST=0
FAKE_WHOLE=ok run_case one two
assert_eq "$case_name" "whole-ok failed" "0" "$failed"
assert_eq "$case_name" "whole-ok invocation count" "1" "$(wc -l <"$root/invoked" | tr -d ' ')"
assert_eq "$case_name" "whole-ok status(one)" "passed" "$(status_of one)"
assert_eq "$case_name" "whole-ok status(two)" "passed" "$(status_of two)"
assert_grep "$case_name" "-Fxq" 'harness-b1' "$root/reaped"
export FAKE_WHOLE=abort
run_case one two
unset FAKE_WHOLE
assert_eq "$case_name" "whole-abort failed" "1" "$failed"
assert_eq "$case_name" "whole-abort receipt count" "0" "$(jq -s length "$root/receipt")"
assert_grep "$case_name" "-q" 'test-signed: FAIL .*el1_fake' "$root/log"
# Any other value is refused rather than guessed at.
export CARRICK_TEST_SIGNED_PER_TEST=yes
run_case one
assert_eq "$case_name" "invalid-opt-out failed" "1" "$failed"
assert_empty_file "$case_name" "invalid-opt-out invoked" "$root/invoked"
unset CARRICK_TEST_SIGNED_PER_TEST
printf 'signed per-test runner harness: passed\n'
