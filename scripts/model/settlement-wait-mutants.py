#!/usr/bin/env python3
"""Code mutant map for #3260 (a parked call's probe against a held settlement claim).

Usage: scripts/model/settlement-wait-mutants.py <mutant>
Applies one exact, unique replacement to the checkout and prints the file it
changed; restore it with `git checkout -- <file>`. Each mutant names the PR's
claim it breaks. The witnesses that must catch them:
- ARM venue, every mutant:
  `anonymous_edit_parks_once_on_a_held_settlement_claim_serial_host`
  (carrick-el1-linux --lib);
- x86 venue on KVM, `doorbell-under-root` and `claim-any-root` (exit 96):
  `production_anonymous_mmap_parks_on_a_held_settlement_claim_until_its_epilogue`
  (carrick-vmm-kvm --test cpl0_initial_mm). x86 reruns a woken call from its
  doorbell lap, so its reprobe is reached only after a failed park recheck,
  and `reprobe-under-root` is the ARM witness's alone.
The settlement-wait model's own mutants (the rejected constructions) are in
`crates/carrick-model/src/settlement_wait.rs`.
"""
import sys
name = sys.argv[1]
M = {
    # The doorbell's first-lap probe classifies a held claim under the root.
    "doorbell-under-root": ("crates/carrick-el1/src/memory.rs",
        "    if table.return_settlement_claimed_at(index.index()) {\n        return SettlementProbe::Park(SpaceWaitCause::Reservations);\n    }",
        "    if false && table.return_settlement_claimed_at(index.index()) {\n        return SettlementProbe::Park(SpaceWaitCause::Reservations);\n    }"),
    # The parked call's reprobe classifies a held claim under the root.
    "reprobe-under-root": ("crates/carrick-el1/src/memory.rs",
        "    if table.return_settlement_claimed_at(index.index()) {\n        return Some(Some(SpaceWaitCause::Reservations));\n    }",
        "    if false && table.return_settlement_claimed_at(index.index()) {\n        return Some(Some(SpaceWaitCause::Reservations));\n    }"),
    # The lock-free read answers for the wrong root.
    "claim-any-root": ("crates/carrick-core/src/mm/reservation/root.rs",
        "            .any(|word| SettlementClaim::held_for(word.load(Ordering::Acquire), index))\n    }\n\n    /// The carrier's exit epilogue",
        "            .any(|word| SettlementClaim::held_for(word.load(Ordering::Acquire), index + 1))\n    }\n\n    /// The carrier's exit epilogue"),
}
path, a, b = M[name]
s = open(path).read()
assert s.count(a) == 1, (name, s.count(a))
open(path, "w").write(s.replace(a, b))
print(path)
