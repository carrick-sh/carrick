#!/usr/bin/env python3
"""Code mutant map for #3061 S1 (the loom adapter on H0's wait ledger).

Usage: scripts/model/loom-ledger-mutants.py <mutant>
Applies one exact, unique replacement to the checkout and prints the file it
changed; restore it with `git checkout -- <file>`. Each mutant restores one
bad construction of `crates/carrick-model/src/loom_ledger.rs`; the known
answers that must catch it are that module's tests
(`cargo test -p carrick-model --lib loom_ledger`) and the scheduler's
migration model (`cargo test -p carrick-sched-core --features loom --lib
loom_models::migration`). The scheduler's own seeded mutant,
`PutBackNoKick`, is in `carrick-sched-core` and is killed by
`put_back_with_no_kick_is_killed_by_i1`.
"""
import sys

P = "crates/carrick-model/src/loom_ledger.rs"
name = sys.argv[1]
M = {
    # A spurious send is left to `finish` (C2's pre-port shape).
    "send-defers-to-finish": (
        "        self.ledger.wake(wait);\n        match self.ledger.violation() {\n            Some(_) => self.ledger.check_wakes(),\n            None => Ok(()),\n        }",
        "        self.ledger.wake(wait);\n        Ok(())",
    ),
    # A publication accounted as changing nothing (C2's `account(.., true, ..)`).
    "publish-heartbeat": (
        "                Class::Done,\n                false,\n                |ledger| ledger.advance_to(wait, revision),",
        "                Class::Done,\n                true,\n                |ledger| ledger.advance_to(wait, revision),",
    ),
    # The park cites the wait's epoch at the halt, not the probe's.
    "park-at-now": (
        "            Some(&(probed, epoch)) if probed == wait => epoch,",
        "            Some(&(probed, _)) if probed == wait => inner.ledger.epoch(wait),",
    ),
    # A pending vector ends the halt, but the park stays recorded.
    "no-unpark": (
        "            if pending {\n                LoomLedger::unpark(inner, actor);\n            }",
        "            if pending {\n                let _ = LoomLedger::unpark;\n            }",
    ),
    # The send sets the pending bit and wakes no halt.
    "send-skips-wake": (
        "            inner.pending.insert(actor, true);\n            raise(inner.send(Self::wait(actor)));",
        "            inner.pending.insert(actor, true);",
    ),
    # The end check is skipped.
    "finish-noop": (
        "        self.with(|inner| raise(inner.ledger.check_wakes()));",
        "        self.with(|_| ());",
    ),
    # The end check calls every sleeper lost, so a moot kick withdrawn
    # before it published is rejected.
    "finish-rejects-every-sleeper": (
        "        self.with(|inner| raise(inner.ledger.check_wakes()));",
        "        self.with(|inner| {\n            raise(inner.ledger.check_wakes());\n            let sleeping = inner.probes.keys().any(|&a| !inner.ledger.is_runnable(a));\n            raise(if sleeping { Err((InvariantId::I1, format!(\"a sleeper\"))) } else { Ok(()) });\n        });",
    ),
}
a, b = M[name]
s = open(P).read()
assert s.count(a) == 1, (name, s.count(a))
open(P, "w").write(s.replace(a, b))
print(P)
