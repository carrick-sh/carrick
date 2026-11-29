#!/usr/bin/env python3
"""Code mutant map for #3259 (a delegated call parks on a held bank window).

Usage: scripts/model/metadata-wait-mutants.py <mutant>
Applies one exact, unique replacement to the checkout and prints the file it
changed; restore it with `git checkout -- <file>`. Each mutant names the PR's
claim it breaks; the witnesses that must catch it are
`two_isa_held_bank_window_parks_the_call_on_metadata` (carrick-el1),
`anonymous_edit_parks_on_a_held_bank_window_until_its_close_serial_host`
(carrick-el1-linux), `cancellation_preserves_operation_token_domains`
(carrick-sched-core) and
`production_file_mmap_parks_on_a_peer_held_bank_window_until_its_close`
(carrick-vmm-kvm `cpl0_entry`). The bank-window model's own mutants are in
`crates/carrick-model/src/bank_window.rs`.
"""
import sys
name = sys.argv[1]
M = {
    "serving-forward": ("crates/carrick-el1/src/memory.rs",
        "                Some(cause) => DelegatedAnonymous::Contended(cause),\n                None => forward(match refusal {",
        "                Some(SpaceWaitCause::PendingEdit) => DelegatedAnonymous::Contended(SpaceWaitCause::PendingEdit),\n                Some(_) => forward(Leave::RootUnavailableBusy),\n                None => forward(match refusal {"),
    "reprobe-refuses": ("crates/carrick-el1/src/memory.rs",
        "                Err(refusal) => refusal.wait_cause().map(Some),\n            };",
        "                Err(_) => None,\n            };"),
    "file-reprobe-reruns": ("crates/carrick-el1/src/memory.rs",
        "                FileMmapPreflight::Proceed if table.bank_window_held() => {",
        "                FileMmapPreflight::Proceed if false && table.bank_window_held() => {"),
    "coordinator-five-causes": ("crates/carrick-core/src/wait.rs",
        "    const CAUSES: [SpaceWaitCause; 6] = SpaceWaitCause::ALL;",
        "    const CAUSES: [SpaceWaitCause; 5] = [\n        SpaceWaitCause::PreparedOverlap,\n        SpaceWaitCause::Editor,\n        SpaceWaitCause::Reservations,\n        SpaceWaitCause::PendingEdit,\n        SpaceWaitCause::Gate,\n    ];"),
    "token-excludes-metadata": ("crates/carrick-sched-core/src/object_wait.rs",
        "        || (index >= ORIGINAL_OBJECT_WAIT_QUEUES && index < DELEGATED_FILE_WAIT_BASE)\n}",
        "        || (index >= ORIGINAL_OBJECT_WAIT_QUEUES\n            && index < cause_queue_index(0, spaces::notification::SpaceWaitCause::Metadata))\n}"),
    "file-reprobe-unconditional": ("crates/carrick-el1/src/memory.rs",
        "                FileMmapPreflight::Proceed if table.bank_window_held() => {",
        "                FileMmapPreflight::Proceed if true || table.bank_window_held() => {"),
    "close-silent": ("crates/carrick-core-abi/src/mm/reservation.rs",
        "        self.flag.close();\n        self.waiters.wake_metadata_waiters();",
        "        self.flag.close();\n        let _ = &self.waiters;"),
}
path, a, b = M[name]
s = open(path).read()
assert s.count(a) == 1, (name, s.count(a))
open(path, "w").write(s.replace(a, b))
print(path)
