#!/usr/bin/env python3
"""Apply one #3368 S1 mutant to the tree: exact-string edits, each of which
must match exactly once, so a mutant that no longer applies fails loudly
instead of silently testing the unmutated code."""

import pathlib
import sys

FACADE = "crates/carrick-softcpu-aarch64-host/src/facade.rs"
DISPATCH = "crates/carrick-softcpu-aarch64/src/dispatch.rs"

MUTANTS = {
    # add_vcpu reuses the root's run seat.
    "M1": [
        (
            FACADE,
            "        let seat = Arc::new(SoftRunSeat::new(slot_mpidr(n)));\n",
            "        let seat = Arc::clone(&self.seat);\n",
        )
    ],
    # A waiting run never asks the holder to hand the borrow on.
    "M2": [
        (
            FACADE,
            "                queue.holder = Some(Arc::clone(seat));\n"
            "                return guard;\n"
            "            }\n"
            "            if let Some(holder) = &queue.holder {\n"
            "                holder.control.request_handoff();\n"
            "            }\n",
            "                queue.holder = Some(Arc::clone(seat));\n"
            "                return guard;\n"
            "            }\n",
        )
    ],
    # Giving up the borrow keeps the exclusive monitor.
    "M3": [
        (FACADE, "        self.monitor.clear();\n        exit\n", "        exit\n"),
        (FACADE, "                    drop(stage2);\n                    self.monitor.clear();\n", "                    drop(stage2);\n"),
    ],
    # boot_cpu ignores its slot.
    "M4": [
        (FACADE, "    cpu.named.mpidr = SystemValue(slot_mpidr(slot));\n", "    cpu.named.mpidr = SystemValue(slot_mpidr(0));\n"),
    ],
    # A host borrower kicks the root seat, not the borrow's recorded holder.
    "M5": [
        (
            FACADE,
            "            if let Some(guard) = self.probe(false) {\n"
            "                queue.host_waiters -= 1;\n"
            "                return guard;\n"
            "            }\n"
            "            if let Some(holder) = &queue.holder {\n"
            "                holder.control.request_handoff();\n"
            "            }\n",
            "            if let Some(guard) = self.probe(false) {\n"
            "                queue.host_waiters -= 1;\n"
            "                return guard;\n"
            "            }\n"
            "            if let Some(root) = self.seats.lock().unwrap_or_else(|p| p.into_inner()).first() {\n"
            "                root.kick();\n"
            "            }\n",
        )
    ],
    # write_gpa keeps refusing a held borrow.
    "M6": [
        (
            FACADE,
            "    fn write_gpa(&self, gpa: u64, bytes: &[u8]) -> Result<(), TrapError> {\n"
            "        self.stage2\n"
            "            .borrow_when_released()\n"
            "            .write_gpa_bytes(gpa, bytes)\n",
            "    fn write_gpa(&self, gpa: u64, bytes: &[u8]) -> Result<(), TrapError> {\n"
            "        self.stage2\n"
            "            .probe(false)\n"
            "            .ok_or_else(|| TrapError::Hypervisor(\"concurrent SoftStage2 access refused\".to_owned()))?\n"
            "            .write_gpa_bytes(gpa, bytes)\n",
        )
    ],
    # An SGI to another seat is raised on its writer's seat.
    "M7": [
        (FACADE, "                    seat.raise_sgi(intid);\n", "                    self.seat.raise_sgi(intid);\n"),
    ],
    # The soft carrier keeps its own affinity layout, not the shared one.
    "M8": [
        (FACADE, "    Mpidr::for_index(slot).raw()\n", "    0x8000_0000 | u64::from(slot)\n"),
    ],
    # A hand-off request never stops the holder at a block boundary (the
    # model's NoYield and OptionalYield): the request sits beside the run.
    "M9": [
        (
            DISPATCH,
            "            && (control.take(RunControl::KICK) || (blocks > 0 && control.take(RunControl::HANDOFF)))\n",
            "            && control.take(RunControl::KICK)\n",
        )
    ],
    # Fable P0-1: taking the borrow does not ask for the hand-off already
    # owed to an enrolled borrower (the request stays edge-triggered).
    "M10": [
        (
            FACADE,
            "                if queue.handoff_owed() {\n"
            "                    seat.control.request_handoff();\n"
            "                }\n",
            "",
        )
    ],
    # An SGI to another seat is also raised on its writer (Codex pre-review).
    "M11": [
        (
            FACADE,
            "                    seat.raise_sgi(intid);\n",
            "                    seat.raise_sgi(intid);\n                    self.seat.raise_sgi(intid);\n",
        )
    ],
}


def main() -> int:
    name = sys.argv[1]
    for path, old, new in MUTANTS[name]:
        file = pathlib.Path(path)
        text = file.read_text()
        count = text.count(old)
        if count != 1:
            print(f"{name}: expected one match in {path}, found {count}: {old!r}", file=sys.stderr)
            return 1
        file.write_text(text.replace(old, new))
    return 0


if __name__ == "__main__":
    sys.exit(main())
