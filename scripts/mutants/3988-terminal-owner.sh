#!/usr/bin/env bash
# Witness runner for #3988 (L2a of #3948) on a Linux arm64 host
# (soft-a64-dispatch.yml `mutants:` input, or locally on arm64).
#
# 1. Load phase: the `terminal_owner` guest rows ($REPEAT times, default 10)
#    on the unmutated tree with every CPU busy (CARRICK_ALLOW_LOAD=1).
# 2. Mutants: each reverts one production site (or, for M-base, every
#    production hunk of the fix back to the L1 base) and runs the witness
#    rows that must go red.
#
# Usage: scripts/mutants/3988-terminal-owner.sh [mutant...]
# Prints `<mutant>: KILLED (...)` or `<mutant>: SURVIVED`, and
# `load: <ok>/<runs>`; exits nonzero when a mutant survived or failed to
# apply, or a load run failed. Logs go to $LOG_DIR (default /var/tmp/gates).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "3988-terminal-owner: refusing a dirty tree" >&2
    exit 2
fi
F=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
# The L1 head this layer stacks on, and every production file the fix
# touches: M-base restores all of them, so the rows run on the unfixed code.
BASE=ababd53e54f3992bf4f20dbf36995f79f9103145
PRODUCTION=(
    "$F"
    crates/carrick-softcpu-aarch64-host/src/runner.rs
    crates/carrick-softcpu-aarch64-host/src/lib.rs
    crates/carrick-hal/src/trap.rs
    crates/carrick-aarch64/src/engine.rs
    crates/carrick-runtime/src/vcpu_loop/binding.rs
    crates/carrick-cli/src/debug_soft_run.rs
)
LOG_DIR="${LOG_DIR:-/var/tmp/gates}"
REPEAT="${REPEAT:-10}"
mkdir -p "$LOG_DIR"
restore() { git checkout HEAD -- "${PRODUCTION[@]}"; }
trap restore EXIT
status=0

# --- 1. load phase -----------------------------------------------------------
if [ "$#" -eq 0 ] && [ "$REPEAT" -gt 0 ]; then
    export CARRICK_ALLOW_LOAD=1
    hogs=()
    for _ in $(seq "$(nproc)"); do
        sh -c 'while :; do :; done' &
        hogs+=("$!")
    done
    ok=0
    for run in $(seq "$REPEAT"); do
        log="$LOG_DIR/load-$run.log"
        if CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$LOG_DIR/load-$run" \
            just test-soft-a64-runtime soft_run_terminal_owner > "$log" 2>&1; then
            ok=$((ok + 1))
        else
            echo "load run $run: FAILED $(grep -E '^test .*FAILED' "$log" | tr '\n' ' ')"
        fi
    done
    kill "${hogs[@]}" 2>/dev/null
    wait "${hogs[@]}" 2>/dev/null
    unset CARRICK_ALLOW_LOAD
    echo "load: $ok/$REPEAT (every CPU busy, CARRICK_ALLOW_LOAD=1)"
    [ "$ok" -eq "$REPEAT" ] || status=1
fi

# --- 2. mutants --------------------------------------------------------------
mutate() {
    if [ "$1" = M-base ]; then
        git checkout "$BASE" -- "${PRODUCTION[@]}"
        return
    fi
    python3 -I - "$F" "$1" <<'PY'
import sys
path, which = sys.argv[1], sys.argv[2]
src = open(path).read()
s = src
def swap(old, new):
    global s
    if s.count(old) != 1:
        raise SystemExit(f"{which}: anchor matched {s.count(old)} times")
    s = s.replace(old, new)
def zero_after(anchor):
    """The first ClosingOwner after `anchor` becomes a fabricated Own(0)."""
    global s
    if s.count(anchor) != 1:
        raise SystemExit(f"{which}: anchor matched {s.count(anchor)} times")
    at = s.index(anchor)
    site = s.index("ThreadExitAuthority::ClosingOwner", at)
    s = s[:site] + "ThreadExitAuthority::Own(GuestExitStatus::from_linux_code(0))" + s[
        site + len("ThreadExitAuthority::ClosingOwner"):]
REFUSAL_HEAD = "let ThreadExitAuthority::Own(status) = authority else {"
if which == "M-literal-zero":
    # The last-member arm gives a cancelled member a fabricated status 0.
    start = s.index(REFUSAL_HEAD)
    end = s.index("};", start) + 2
    s = s[:start] + (
        "let status = match authority {\n"
        "    ThreadExitAuthority::Own(status) => status,\n"
        "    ThreadExitAuthority::ClosingOwner => GuestExitStatus::from_linux_code(0),\n"
        "};"
    ) + s[end:]
elif which == "M-site-before-entry-zero":
    # Only the entry-boundary site passes the old literal 0.
    zero_after("fn before_next_entry(")
elif which == "M-site-resume-blocked-zero":
    # Only the woken-member site in resume_blocked passes the old literal 0.
    zero_after("// A sibling woken out of a host continuation or zone wait by")
elif which == "M-site-group-exit-zero":
    # Only the owner-wait GroupExit cancellation passes the old literal 0.
    zero_after("OwnerWaitCancellation::GroupExit => self.settle_thread_exit(")
elif which == "M-merge-native-fatal":
    # A native owner's pending SIGKILL retires the member as a group exit.
    start = s.index("OwnerWaitCancellation::NativeFatal => {")
    end = s.index("OwnerWaitCancellation::Carrier => {", start)
    s = s[:start] + (
        "OwnerWaitCancellation::NativeFatal => self.settle_thread_exit(\n"
        "    lane,\n    binding,\n    context,\n    ThreadExitAuthority::ClosingOwner,\n),\n"
    ) + s[end:]
elif which == "M-bypass-idle-settle":
    # The idle lane publishes the terminal itself, with no settled receipt.
    start = s.index("if let Err(TrapError::NativeRootExit { status, binding }) = stopped.next {")
    end = s.index("return Ok(IdleStop::RootExit(exit));", start)
    end = s.index("}", end) + 1
    s = s[:start] + (
        "if let Err(TrapError::NativeRootExit { status, binding: _ }) = stopped.next {\n"
        "    let _ = self.publish_native_root_exit(lane, status, SoftTerminalOwner::LoadedRootExit)?;\n"
        "    return Ok(IdleStop::Unsupported);\n}"
    ) + s[end:]
elif which == "M-no-owner-take":
    # The exact owner never takes the delivered idle root exit.
    swap(
        "if let Some(exit) = self.take_delivered_root_exit(lane, binding, submission)? {",
        "if let Some(exit) = None::<ExecutorExit> {",
    )
else:
    raise SystemExit(f"unknown mutant {which}")
if s == src:
    raise SystemExit(f"{which}: the mutation changed nothing")
open(path, "w").write(s)
PY
}
ALL="M-base M-literal-zero M-site-before-entry-zero M-site-resume-blocked-zero M-site-group-exit-zero M-merge-native-fatal M-bypass-idle-settle M-no-owner-take"
for one in ${@:-$ALL}; do
    restore
    mutate "$one" || { echo "$one: MUTATION FAILED"; status=1; continue; }
    log="$LOG_DIR/mutant-$one.log"
    # Which rows witness each site: the runtime lib rows drive the production
    # pool where no guest row reaches the arm; the CLI rows drive
    # `carrick debug soft-run`.
    case "$one" in
        M-base) targets=lib,a64_soft_run filter=terminal_owner ;;
        M-literal-zero | M-site-*) targets=lib filter=terminal_owner ;;
        M-merge-native-fatal) targets=lib filter=native_fatal_owner_cancel ;;
        *) targets=a64_soft_run filter=terminal_owner ;;
    esac
    CARRICK_SOFT_A64_TESTS=$targets CARRICK_SOFT_A64_LOG_DIR="$LOG_DIR/$one" \
        just test-soft-a64-runtime "$filter" > "$log" 2>&1
    rc=$?
    if [ $rc -ne 0 ]; then
        echo "$one: KILLED (exit $rc) $(grep -E '^test .*FAILED|^error(\[|:)' "$log" | tr '\n' ' ')"
    else
        echo "$one: SURVIVED"
        status=1
    fi
done
exit $status
