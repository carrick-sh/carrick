#!/usr/bin/env python3
"""#3703 block-clock mutants: apply one named source mutant to the tree.

Each mutant deletes or weakens one fold site of the flush-before-read
design: a launch counts retired blocks in a local, stores the vCPU's total
in its `MsrFile` as each block retires,
and publishes them to the shared clock in batches and before every
guest-visible counter value.
"""
import sys

APIC = "crates/carrick-softcpu-x86/src/apic.rs"
MSR = "crates/carrick-softcpu-x86/src/msr.rs"
MACHINE = "crates/carrick-softcpu-x86/src/machine.rs"
CONTEXT = "crates/carrick-softcpu-x86/src/context.rs"
CARRIER = "crates/carrick-vmm-soft/src/carrier.rs"

BATCH_TEST = "            if retired_total >= publish_at {\n"
READ_PUBLISH = """            self.publish_blocks();
            return self.tsc_base.wrapping_add(clock.now_tsc(tsc_hz));
"""
WRITE_PUBLISH = """                    self.publish_blocks();
                    self.tsc_base = value.wrapping_sub(clock.now_tsc(caps.tsc_hz));
"""
POLL_FALLBACK = """            .unwrap_or_else(|| {
                self.publish_blocks();
                clock.now_tsc(tsc_hz)
"""
CHAIN_RETIRE = """            msrs.set_retired_blocks(retired_total);
"""
CHAIN_RESULT = """        Ok(ChainedLaunch {
            blocks,
"""
RETIRE_AT_CHAIN_EXIT = """        self.machine
            .cpu
            .context()
            .msrs()
            .set_retired_blocks(retired_total);
"""
FIRE_PUBLISH = """        if fired {
            // No sibling may read the counter below a timer that has fired.
            self.msrs.publish_blocks();
        }
"""
POLL_SITE = "        let now = self.msrs.poll_tsc(self.tsc_hz);"
DROP_PUBLISH = """        // A vCPU that is not in its block loop holds no blocks back.
        self.machine.cpu.context().msrs().publish_blocks();
"""
HALT_PUBLISH = """    // A halted vCPU holds no blocks back, whether it parks below or not.
    ctx.msrs().publish_blocks();
"""
FLOOR_ADD = """            self.block_ticks
                .0
                .fetch_add(self.ticks_per_block.wrapping_mul(blocks), Ordering::Relaxed);
"""
PEEK_OWN = "            .saturating_add(unpublished_blocks.saturating_mul(self.ticks_per_block));\n"
PEEK_ANSWER = "        Some(self.host_tsc(tsc_hz).max(own_floor))\n"
PEER_CLOCK = """        if let Some(peer) = self.peer.as_mut() {
            peer.machine_mut()
                .set_shared_block_tsc_clock(Arc::clone(&clock));
        }
"""

MUTANTS = {
    # run_chain publishes on every block: the shared write per block is back.
    "M1-fold-every-block": (MACHINE, BATCH_TEST, "            if true {\n"),
    # run_chain holds two batches back: past the 63-block skew budget.
    "M3-double-batch": (
        MACHINE,
        BATCH_TEST,
        "            if retired_total >= publish_at + BLOCK_TSC_FOLD_BLOCKS {\n",
    ),
    # run_chain never publishes on its batch: only reads, halts and exits do.
    "M10-never-fold-on-batch": (MACHINE, BATCH_TEST, "            if false {\n"),
    # A guest read (RDTSC, RDMSR(IA32_TSC), LAPIC access) skips the publish.
    "M2-read-unpublished": (MSR, READ_PUBLISH, READ_PUBLISH.replace("            self.publish_blocks();\n", "")),
    # WRMSR(IA32_TSC) takes its base against a counter missing the vCPU's blocks.
    "M15-tsc-write-unpublished": (MSR, WRITE_PUBLISH, WRITE_PUBLISH.replace("                    self.publish_blocks();\n", "")),
    # The timer poll forgets the vCPU's unpublished blocks.
    "M4-poll-ignores-own-blocks": (
        MSR,
        ".peek_tsc(tsc_hz, self.held_blocks())",
        ".peek_tsc(tsc_hz, 0)",
    ),
    # The shared clock's peek forgets the unpublished blocks it is handed.
    "M16-peek-ignores-own-blocks": (APIC, PEEK_OWN, ";\n"),
    # The shared clock cannot peek: every poll publishes.
    "M17-peek-declines": (APIC, PEEK_ANSWER, "        let _ = (tsc_hz, own_floor);\n        None\n"),
    # On a clock that cannot peek, the poll samples without publishing.
    "M18-poll-fallback-unpublished": (MSR, POLL_FALLBACK, POLL_FALLBACK.replace("                self.publish_blocks();\n", "")),
    # The timer fires on unpublished blocks and never publishes them.
    "M5-fire-unpublished": (CONTEXT, FIRE_PUBLISH, "        let _ = fired;\n"),
    # Every timer poll publishes (a guest read's publish on every launch).
    "M7-poll-publishes": (CONTEXT, POLL_SITE, "        let now = self.now_tsc();"),
    # Leaving the block loop keeps the remainder.
    "M6-no-publish-on-exit": (MACHINE, DROP_PUBLISH, ""),
    # A halting vCPU keeps its blocks, parked or not.
    "M8-halt-unpublished": (MACHINE, HALT_PUBLISH, ""),
    # #3709's accounting: a chain's blocks reach the vCPU's count when the chain ends.
    "M9-account-at-chain-exit": [
        (MACHINE, CHAIN_RETIRE, ""),
        (MACHINE, CHAIN_RESULT, RETIRE_AT_CHAIN_EXIT + CHAIN_RESULT),
    ],
    # The shared clock drops what a vCPU publishes.
    "M13-floor-drops-publication": (APIC, FLOOR_ADD, ""),
    # set_execution_clock leaves the peer vCPU on the machine's old counter.
    "M11-peer-off-the-shared-clock": (CARRIER, PEER_CLOCK, ""),
    # ... or leaves slot 0 on it.
    "M14-slot0-off-the-shared-clock": (
        CARRIER,
        "        self.runner.machine_mut().set_shared_block_tsc_clock(clock);\n",
        "        drop(clock);\n",
    ),
}


def main() -> None:
    edits = MUTANTS[sys.argv[1]]
    for path, old, new in [edits] if isinstance(edits, tuple) else edits:
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        if source.count(old) != 1:
            sys.exit(f"{sys.argv[1]}: expected one match in {path}, found {source.count(old)}")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source.replace(old, new))


if __name__ == "__main__":
    main()
