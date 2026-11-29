#!/usr/bin/env python3
"""Mutant map for the fork-stock loan key (#3250) and the answered-abort
settle order (#3332).

Usage: scripts/mutants/fork-stock-loan.py <worktree> <outdir> [only-name ...]

Each mutant is a list of exact, unique (file, old, new) replacements and the
witness that must fail under it. The script applies one mutant, runs
`cargo test -p carrick-hal --lib <witness>`, restores the file, and writes one
summary line per mutant to <outdir>/summary: `KILLED` only when the build
succeeds and the named witness itself fails (`test ...::<witness> ... FAILED`
with a panic), `SURVIVED` otherwise, including a mutant that doesn't build.
The exit status is the number of survivors.
Run it in a worktree you can dirty: it edits sources in place.
"""
import os, re, subprocess, sys

wt, out = sys.argv[1:3]
only = set(sys.argv[3:])
os.makedirs(out, exist_ok=True)
F = "crates/carrick-hal/src/fork_stock.rs"
SAME = "self.binding == current.binding && self.context == current.context"
A = "crates/carrick-el1-abi/src/fork_stock.rs"
GUARD = ("            if settlement.is_answered() {\n"
         "                return Err(ForkStockServiceError::InvalidRecord);\n"
         "            }\n")

M = [
    # The loan's return also needs the borrowing CPU (the pre-#3250 key).
    ("m1-return-needs-borrowing-cpu",
     "a_loan_returns_by_its_execution_on_another_cpu",
     [(F, SAME, "self.cpu == current.cpu && " + SAME)]),
    # Any pending loan answers the lookup (one loan per CPU used to).
    ("m2-lookup-finds-any-loan",
     "another_task_on_the_borrowing_cpu_cannot_return_the_loan",
     [(F, ".position(|loan| loan.execution.binding == execution.binding)",
          ".position(|_| true)")]),
    # The loan's execution is validated by its binding alone.
    ("m3-validate-binding-only",
     "a_loan_refuses_its_binding_under_another_context",
     [(F, SAME, "self.binding == current.binding")]),
    # The lookup keys the task alone, not the whole binding.
    ("m5-lookup-by-task-only",
     "a_new_generation_of_the_borrowing_task_is_another_execution",
     [(F, ".position(|loan| loan.execution.binding == execution.binding)",
          ".position(|loan| loan.execution.binding.task == execution.binding.task)")]),
    # The pending accessor answers by binding alone, ignoring the context.
    ("m6-pending-ignores-context",
     "a_loan_refuses_its_binding_under_another_context_on_the_borrowing_cpu",
     [(F, "            .filter(|pending| pending.execution.is_execution(execution))\n", "")]),
    # One loan per CPU again: any pending loan refuses the next.
    ("m4-one-loan-per-cpu",
     "two_executions_on_one_cpu_each_hold_their_own_loan",
     [(F, "        if self.pending_index(execution).is_some() {\n",
          "        if !self.pending.is_empty() {\n")]),
    # #3332: the abort branch no longer refuses an answered record first
    # (main's order before the fix).
    ("m7-no-answered-guard",
     "an_answered_abort_record_keeps_the_loan_and_clears_nothing",
     [(F, GUARD, "")]),
    # #3332: the answer word is never read, so an answered record looks
    # unanswered.
    ("m8-answer-word-ignored",
     "an_answered_abort_record_keeps_the_loan_and_clears_nothing",
     [(A, "        self.words[8] != 0\n", "        false\n")]),
]

survivors = 0
with open(os.path.join(out, "summary"), "w") as summary:
    for name, witness, edits in M:
        if only and name not in only:
            continue
        saved = {}
        for path, old, new in edits:
            full = os.path.join(wt, path)
            text = saved.setdefault(full, open(full).read())
            current = open(full).read()
            if current.count(old) != 1:
                sys.exit(f"{name}: {old!r} is not unique in {path}")
            open(full, "w").write(current.replace(old, new))
        log = os.path.join(out, name + ".log")
        with open(log, "w") as fh:
            rc = subprocess.call(
                ["cargo", "test", "-p", "carrick-hal", "--lib", witness],
                cwd=wt, stdout=fh, stderr=subprocess.STDOUT)
        for full, text in saved.items():
            open(full, "w").write(text)
            os.utime(full)
        text_log = open(log).read()
        failed = re.search(r"^test \S*::" + re.escape(witness) + r" \.\.\. FAILED$",
                           text_log, re.M) is not None
        killed = rc != 0 and failed and "panicked at" in text_log
        verdict = "KILLED" if killed else "SURVIVED"
        survivors += not killed
        summary.write(f"{name} {witness} rc={rc} {verdict}\n")
        summary.flush()
sys.exit(survivors)
