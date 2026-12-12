#!/usr/bin/env bash
# Mutants for #3988 (L2a of #3948): each reverts one production site of the
# soft A64 terminal-owner change, runs the `terminal_owner` rows on a
# Linux arm64 host, and restores the tree.
# Usage: scripts/mutants/3988-terminal-owner.sh [mutant...]
# Prints `<mutant>: KILLED (...)` or `<mutant>: SURVIVED`; exits nonzero when
# any mutant survived or failed to apply. Logs go to $LOG_DIR (default
# /var/tmp/gates).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "3988-terminal-owner: refusing a dirty tree" >&2
    exit 2
fi
F=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
LOG_DIR="${LOG_DIR:-/var/tmp/gates}"
mkdir -p "$LOG_DIR"
trap 'git checkout -- "$F"' EXIT
mutate() {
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
REFUSAL_HEAD = "let ThreadExitAuthority::Own(status) = authority else {"
if which == "M-literal-zero":
    # Restore the cancelled last member's fabricated exit status 0.
    start = s.index(REFUSAL_HEAD)
    end = s.index("};", start) + 2
    s = s[:start] + (
        "let status = match authority {\n"
        "    ThreadExitAuthority::Own(status) => status,\n"
        "    ThreadExitAuthority::ClosingOwner => GuestExitStatus::from_linux_code(0),\n"
        "};"
    ) + s[end:]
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
elif which == "M-site-resume-blocked":
    # A cancelled member woken out of its wait is not retired there.
    swap(
        "            // A sibling woken out of a host continuation or zone wait by",
        "            #[cfg(any())]\n            return Ok(ExecutorExit::Syscall);\n"
        "            // A sibling woken out of a host continuation or zone wait by",
    )
    anchor = "            #[cfg(any())]\n            return Ok(ExecutorExit::Syscall);\n"
    start = s.rindex("        if context\n            .thread()\n            .control_slot()\n            .terminal_requested(&context.lifecycle_page())\n        {\n", 0, s.index(anchor))
    s = s[:start] + "        if false {\n" + s[s.index(anchor):].replace(anchor, "", 1)
elif which == "M-site-before-entry":
    # A cancelled member is not retired at its next entry boundary.
    head = "        let context = binding.fresh_context()?;\n        if context\n            .thread()\n            .control_slot()\n            .terminal_requested(&context.lifecycle_page())\n        {\n            return self.settle_thread_exit("
    swap(head, "        let context = binding.fresh_context()?;\n        if false {\n            return self.settle_thread_exit(")
else:
    raise SystemExit(f"unknown mutant {which}")
if s == src:
    raise SystemExit(f"{which}: the mutation changed nothing")
open(path, "w").write(s)
PY
}
status=0
for one in ${@:-M-bypass-idle-settle M-no-owner-take M-merge-native-fatal M-literal-zero M-site-resume-blocked M-site-before-entry}; do
    git checkout -- "$F"
    mutate "$one" || { echo "$one: MUTATION FAILED"; status=1; continue; }
    log="$LOG_DIR/mutant-$one.log"
    # The cancelled-last-member refusal is witnessed by the runtime lib row
    # (no guest row reaches that arm); every other site by the CLI rows.
    case "$one" in
        M-literal-zero) targets=lib ;;
        *) targets=a64_soft_run ;;
    esac
    CARRICK_SOFT_A64_TESTS=$targets CARRICK_SOFT_A64_LOG_DIR="$LOG_DIR/$one" \
        just test-soft-a64-runtime terminal_owner > "$log" 2>&1
    rc=$?
    if [ $rc -ne 0 ]; then
        echo "$one: KILLED (exit $rc) $(grep -E '^test .*terminal_owner.*FAILED|^error(\[|:)' "$log" | tr '\n' ' ')"
    else
        echo "$one: SURVIVED"
        status=1
    fi
done
exit $status
