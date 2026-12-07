#!/usr/bin/env python3
"""#3703 block-clock mutants: apply one named source mutant to the tree."""
import sys

APIC = "crates/carrick-softcpu-x86/src/apic.rs"
MACHINE = "crates/carrick-softcpu-x86/src/machine.rs"
CONTEXT = "crates/carrick-softcpu-x86/src/context.rs"

FOLD_THEN_SAMPLE = """    fn now_tsc(&self, tsc_hz: u64) -> u64 {
        self.fold();
        self.clock.now_tsc(tsc_hz)
    }
"""
UNPUBLISHED_SAMPLE = """    fn now_tsc(&self, tsc_hz: u64) -> u64 {
        self.poll_tsc(tsc_hz)
    }
"""
POLL_PENDING = """    fn poll_tsc(&self, tsc_hz: u64) -> u64 {
        let pending = self.pending_blocks.load(Ordering::Relaxed);
"""
FIRE_SETTLE = """        if fired {
            // No sibling may read the counter below a timer that has fired.
            self.msrs.settle_blocks();
        }
"""
PARK_FOLD = """        // A parked vCPU holds no progress back from its siblings.
        self.fold();
"""
SETTLE = """        if let Some(clock) = self.machine.cpu.context().msrs().clock() {
            clock.settle_blocks();
        }
"""
POLL_SITE = """        let now = self.msrs.poll_tsc(self.tsc_hz);"""

MUTANTS = {
    # The shared floor is written on every block again.
    "M1-fold-every-block": (APIC, "if pending >= BLOCK_TSC_FOLD_BLOCKS {", "if pending >= 1 {"),
    # A guest read returns the vCPU's own unpublished progress.
    "M2-read-unpublished": (APIC, FOLD_THEN_SAMPLE, UNPUBLISHED_SAMPLE),
    # A lane holds two batches back: past the 63-block budget.
    "M3-double-batch": (
        APIC,
        "if pending >= BLOCK_TSC_FOLD_BLOCKS {",
        "if pending >= 2 * BLOCK_TSC_FOLD_BLOCKS {",
    ),
    # The timer poll forgets the vCPU's unpublished blocks.
    "M4-poll-ignores-own-blocks": (
        APIC,
        POLL_PENDING,
        POLL_PENDING.replace("self.pending_blocks.load(Ordering::Relaxed)", "0u64"),
    ),
    # The timer fires on unpublished blocks and never publishes them.
    "M5-fire-unpublished": (CONTEXT, FIRE_SETTLE, "        let _ = fired;\n"),
    # Leaving the block loop keeps the remainder.
    "M6-no-settle-on-exit": (MACHINE, SETTLE, ""),
    # Every timer poll publishes (the per-block shared write is back).
    "M7-poll-publishes": (CONTEXT, POLL_SITE, "        let now = self.now_tsc();"),
    # A vCPU parks in HLT holding its blocks.
    "M8-park-unpublished": (APIC, PARK_FOLD, ""),
}


def main() -> None:
    path, old, new = MUTANTS[sys.argv[1]]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    if source.count(old) != 1:
        sys.exit(f"{sys.argv[1]}: expected one match in {path}, found {source.count(old)}")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(source.replace(old, new))


if __name__ == "__main__":
    main()
