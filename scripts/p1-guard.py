#!/usr/bin/env python3
"""P1's assert guard (#3368, spec revision 2 section 6).

Usage: scripts/p1-guard.py <base-rev> <head-rev>

- The 17 el1 lib tests and the 8 KVM tests that P1 must turn green keep
  byte-identical bodies (each `fn` brace-matched from its signature).
- In `host_contended_service_park` (the helper behind the 4 token-tag
  tests), exactly the allowed number of assert statements change; a
  multi-line `assert*!(...)` is one statement. Added non-assert lines are
  listed for review.
- Prints the diff of the shared helper files outside the guarded bodies.

Exit 0 only when every check passes. Pure git reads; nothing is built.
"""
import re
import subprocess
import sys

GUARDED = [
    "arm_terminal_entries_release_parked_anonymous_edit",
    "arm_host_born_fault_waiter_cancels_cleanly_on_exit_group_kill_and_sibling_exec",
    "exec_entry_cancels_parked_anonymous_edit_without_effects",
    "concurrent_native_exec_loser_is_killed_without_a_run_failure",
    "exec_settlement_retires_retained_ipc_operation_and_pin_once",
    "exit_group_wins_over_an_in_progress_native_exec_drain",
    "ipc_already_ready_refusal_retires_at_the_checkpoint",
    "ipc_backing_refusal_retires_the_operation_and_pin",
    "lost_exec_race_keeps_winner_signal_instead_of_sigsegv",
    "native_exec_drains_a_sibling_parked_in_an_owned_read",
    "native_exec_drains_a_spinning_sibling_without_reentering_el0",
    "post_arm_exec_adoption_failure_is_sigsegv",
    "refused_exec_preparation_is_cancelled_exactly_once",
    "sibling_exit_group_retires_an_entryless_leader_in_the_ring",
    "sibling_fatal_signal_retires_an_entryless_leader_in_the_ring",
    "sigkill_wins_over_an_in_progress_native_exec_drain",
    "sole_member_exec_closes_admission_before_adopting_successor",
    # The 8 KVM tests (carrick-vmm-kvm --test cpl0_initial_mm).
    "native_fork_child_exec_killed_while_parked_is_reaped",
    "native_fork_child_exec_default_terminate_while_parked",
    "native_fork_child_exec_fatal_signal_beats_caught_signal_while_parked",
    "native_fork_child_exec_sibling_fatal_signal_retires_parked_caller",
    "production_root_exec_with_a_running_sibling_thread_runs_the_successor",
    "production_root_exec_on_any_cpu_with_a_running_sibling_runs_the_successor",
    "production_root_exec_on_the_idle_peer_with_a_running_sibling_runs_the_successor",
    "serial_host_native_terminal_table_exhaustion_signals_or_faults_and_keeps_carrier_alive",
]
# The 4 token-tag tests stay byte-identical; their shared helper changes
# exactly ALLOWED_ASSERTS assert statements (spec r2 5.2).
TOKEN_TESTS = [
    "host_request_during_exception_service_park_yields_as_exception",
    "host_request_during_fault_service_park_yields_as_exception",
    "host_request_during_service_park_yields_then_reparks",
    "host_takeover_before_yield_receipt_is_not_now",
]
TOKEN_HELPER = "host_contended_service_park"
ALLOWED_ASSERTS = 2
HELPER_FILES = [
    "crates/carrick-el1-linux/src/native_process_runtime/host_test_support.rs",
    "crates/carrick-vmm-kvm/tests/cpl0_initial_mm.rs",
]


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def locate(rev, name):
    out = subprocess.run(
        ["git", "grep", "-n", "-E", rf"fn {name}(<[^>]*>)?\(", rev, "--", "crates"],
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()
    hits = [line.split(":", 3) for line in out]
    if len(hits) != 1:
        return None, f"{len(hits)} definitions"
    _, path, line, _ = hits[0]
    return (path, int(line)), None


def body(rev, name):
    where, err = locate(rev, name)
    if err:
        return None, None, err
    path, line = where
    text = git("show", f"{rev}:{path}").splitlines(keepends=True)
    # Include the attributes and doc comments above the signature, so an
    # added `#[ignore]` or `#[cfg]` changes the guarded body.
    start = line - 1
    while start > 0:
        above = text[start - 1].strip()
        if above.startswith(("#[", "///", "//")) or (above.endswith(")]") and "#[" not in above and start >= 2 and text[start - 2].strip().startswith("#[")):
            start -= 1
        else:
            break
    depth, started, out = 0, False, list(text[start:line - 1])
    for row in text[line - 1:]:
        out.append(row)
        for ch in strip_literals(row):
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
        if started and depth == 0:
            return path, "".join(out), None
    return path, None, "unbalanced braces"


def strip_literals(row):
    row = re.sub(r"//.*", "", row)
    row = re.sub(r'"(\\.|[^"\\])*"', '""', row)
    return re.sub(r"'(\\.|[^'\\])'", "''", row)


def assert_statements(src):
    """Each `assert*!(...)` / `debug_assert*!(...)` statement, whitespace-normalised."""
    stmts, i = [], 0
    for m in re.finditer(r"\b(debug_)?assert(_eq|_ne)?!\s*\(", src):
        if m.start() < i:
            continue
        depth, j = 0, m.end() - 1
        while j < len(src):
            if src[j] == "(":
                depth += 1
            elif src[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        stmts.append(" ".join(src[m.start():j + 1].split()))
        i = j + 1
    return stmts


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    base, head = sys.argv[1], sys.argv[2]
    failed = False
    for name in GUARDED + TOKEN_TESTS:
        _, a, err_a = body(base, name)
        _, b, err_b = body(head, name)
        if err_a or err_b:
            print(f"FAIL {name}: base {err_a or 'ok'}, head {err_b or 'ok'}")
            failed = True
        elif a != b:
            print(f"FAIL {name}: body changed")
            failed = True
        else:
            print(f"ok   {name}")
    _, a, err_a = body(base, TOKEN_HELPER)
    _, b, err_b = body(head, TOKEN_HELPER)
    if err_a or err_b:
        print(f"FAIL {TOKEN_HELPER}: base {err_a or 'ok'}, head {err_b or 'ok'}")
        failed = True
    else:
        sa, sb = assert_statements(a), assert_statements(b)
        removed = [s for s in sa if s not in sb]
        added = [s for s in sb if s not in sa]
        changed = max(len(removed), len(added))
        verdict = "ok  " if changed <= ALLOWED_ASSERTS and len(sa) == len(sb) else "FAIL"
        if verdict == "FAIL":
            failed = True
        print(f"{verdict} {TOKEN_HELPER}: {changed} assert statements changed "
              f"(allowed {ALLOWED_ASSERTS}; {len(sa)} -> {len(sb)})")
        for s in removed:
            print(f"     - {s[:160]}")
        for s in added:
            print(f"     + {s[:160]}")
    print("--- shared helper files (review outside guarded bodies):")
    print(subprocess.run(["git", "diff", "--stat", base, head, "--", *HELPER_FILES],
                         capture_output=True, text=True).stdout.rstrip() or "     (no change)")
    print("GUARD", "FAIL" if failed else "PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
