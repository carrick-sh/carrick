#!/usr/bin/env python3
"""Apply one #3368 S1 mutant to the tree: exact-string edits, each of which
must match exactly once, so a mutant that no longer applies fails loudly
instead of silently testing the unmutated code."""

import pathlib
import sys

ARBITER = "crates/carrick-softmmu/src/arbiter.rs"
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
            ARBITER,
            "                queue.holder = Some(Arc::clone(seat));\n"
            "                return guard;\n"
            "            }\n"
            "            if let Some(holder) = &queue.holder {\n"
            "                holder.request_handoff();\n"
            "            }\n",
            "                queue.holder = Some(Arc::clone(seat));\n"
            "                return guard;\n"
            "            }\n",
        )
    ],
    # #3397 review P1-2: `run`'s return keeps the exclusive monitor.
    "M3R": [
        (FACADE, "        self.monitor.clear();\n        exit\n", "        exit\n"),
    ],
    # #3397 review P1-2: the WFI park keeps the exclusive monitor.
    "M3P": [
        (FACADE, "                    drop(stage2);\n                    self.monitor.clear();\n", "                    drop(stage2);\n"),
    ],
    # #3392: the hand-off inside `run` keeps the exclusive monitor (the
    # give-up W3's hand-off now takes, since it no longer returns).
    "M3B": [
        (FACADE, "                    self.monitor.clear();\n                    drop(stage2);\n", "                    drop(stage2);\n"),
    ],
    # #3392: a hand-off ends the run as a kick again.
    "M15": [
        (FACADE, "                Stop::Handoff => {\n", "                Stop::Handoff => return Ok(Aarch64Exit::Kicked),\n                #[allow(unreachable_patterns)]\n                Stop::Handoff => {\n"),
    ],
    # boot_cpu ignores its slot.
    "M4": [
        (FACADE, "    cpu.named.mpidr = SystemValue(slot_mpidr(slot));\n", "    cpu.named.mpidr = SystemValue(slot_mpidr(0));\n"),
    ],
    # A host borrower asks nobody to hand the borrow on.
    "M5": [
        (
            ARBITER,
            "                queue.serving += 1;\n"
            "                return guard;\n"
            "            }\n"
            "            if let Some(holder) = &queue.holder {\n"
            "                holder.request_handoff();\n"
            "            }\n",
            "                queue.serving += 1;\n"
            "                return guard;\n"
            "            }\n",
        )
    ],
    # write_gpa keeps refusing a held borrow.
    "M6": [
        (
            ARBITER,
            "    #[cfg(test)]\n    pub fn try_borrow(&self) -> Option<SeatBorrow<'_, T, S>> {\n",
            "    pub fn try_borrow(&self) -> Option<SeatBorrow<'_, T, S>> {\n",
        ),
        (
            FACADE,
            "    fn write_gpa(&self, gpa: u64, bytes: &[u8]) -> Result<(), TrapError> {\n"
            "        self.stage2\n"
            "            .arbiter\n"
            "            .borrow_when_released()\n"
            "            .write_gpa_bytes(gpa, bytes)\n",
            "    fn write_gpa(&self, gpa: u64, bytes: &[u8]) -> Result<(), TrapError> {\n"
            "        self.stage2\n"
            "            .arbiter\n"
            "            .try_borrow()\n"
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
            "                    Boundary::HandOff if control.take(RunControl::HANDOFF) => {\n"
            "                        break Stop::Handoff;\n"
            "                    }\n",
            "",
        )
    ],
    # Fable P0-1: taking the borrow does not ask for the hand-off already
    # owed to an enrolled borrower (the request stays edge-triggered).
    "M10": [
        (
            ARBITER,
            "                if queue.handoff_owed() {\n"
            "                    seat.request_handoff();\n"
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
    # #3392: a borrow does not record its thread, so the nesting check
    # never fires and a re-borrow of the held arbiter waits for itself.
    "M12": [
        (
            ARBITER,
            "                self.holder_thread\n"
            "                    .store(current_thread_token(), Ordering::Relaxed);\n",
            "",
        )
    ],
    # #3392: a release keeps its thread recorded, so the thread's next
    # borrow of the same arbiter is refused as nesting.
    "M13": [
        (ARBITER, "        self.arbiter.holder_thread.store(0, Ordering::Relaxed);\n", ""),
    ],
    # #3392: the borrow guard becomes `Send`, so the recorded thread can
    # drift from the thread that releases it.
    "M14": [
        (ARBITER, "    _thread: PhantomData<*const ()>,\n", "    _thread: PhantomData<()>,\n"),
    ],
    # #3392: the host's fast path probes even while a run is queued, so it
    # takes a free borrow that run is owed (the model's HostFastPathBarges).
    "M16": [
        (
            ARBITER,
            "        if !queue.handoff_owed()\n            && let Some(guard) = self.probe(false)\n",
            "        if let Some(guard) = self.probe(false)\n",
        )
    ],
    # #3392: a host borrower waits without a ticket (the model's HostBarges),
    # so a run that hands off and retakes the borrow at once wins the race.
    "M17": [
        (
            ARBITER,
            "        self.contended.fetch_add(1, Ordering::Relaxed);\n"
            "        let ticket = queue.next_ticket;\n"
            "        queue.next_ticket += 1;\n"
            "        loop {\n"
            "            if queue.serving == ticket\n"
            "                && let Some(guard) = self.probe(false)\n"
            "            {\n"
            "                queue.serving += 1;\n"
            "                return guard;\n"
            "            }\n",
            "        self.contended.fetch_add(1, Ordering::Relaxed);\n"
            "        loop {\n"
            "            if let Some(guard) = self.probe(false) {\n"
            "                return guard;\n"
            "            }\n",
        )
    ],
    # #3392 item 2, the model's HandoffInsideExclusive: the hand-off rule
    # ignores the open monitor (the rule before the tenure).
    "M18": [
        (
            DISPATCH,
            "        self.has_quantum() && (!monitor_open || self.deferred >= self.rule.cap)\n",
            "        self.has_quantum()\n",
        )
    ],
    # The model's NoTenureCap: the open monitor alone withholds the hand-off.
    "M19": [
        (
            DISPATCH,
            "        self.has_quantum() && (!monitor_open || self.deferred >= self.rule.cap)\n",
            "        self.has_quantum() && !monitor_open\n",
        )
    ],
    # The model's DeferConsumesRequest: withholding takes the request bit.
    "M20": [
        (
            DISPATCH,
            "                    Boundary::Withhold | Boundary::HandOff | Boundary::Run => {}\n",
            "                    Boundary::Withhold => control.withdraw_handoff(),\n"
            "                    Boundary::HandOff | Boundary::Run => {}\n",
        )
    ],
    # No quantum: a run hands off before it has run a block.
    "M21": [
        (
            DISPATCH,
            "        self.ran >= self.rule.quantum.get()\n",
            "        true\n",
        )
    ],
    # Taking the borrow again keeps the last tenure's withheld count.
    "M22": [
        (
            DISPATCH,
            "    pub fn acquire(&mut self) {\n        self.ran = 0;\n        self.deferred = 0;\n",
            "    pub fn acquire(&mut self) {\n        self.ran = 0;\n",
        )
    ],
    # The native chain polls HANDOFF while the monitor withholds it, so each
    # chained block is one more withheld boundary.
    "M23": [
        (
            DISPATCH,
            "                | if handoff { RunControl::HANDOFF } else { 0 }\n",
            "                | RunControl::HANDOFF\n",
        )
    ],
    # A chained launch before the quantum is not bounded to end at it.
    "M24": [
        (
            DISPATCH,
            "(budget - blocks).min(CHAIN_QUANTUM).min(until_quantum)",
            "(budget - blocks).min(CHAIN_QUANTUM)",
        )
    ],
    # The production Q falls back to 1 block (the A/B's 5x).
    "M25": [
        (
            DISPATCH,
            "    pub const DEFAULT_QUANTUM: NonZeroU64 = NonZeroU64::new(CHAIN_QUANTUM).unwrap();\n",
            "    pub const DEFAULT_QUANTUM: NonZeroU64 = NonZeroU64::MIN;\n",
        )
    ],
    # #3409: a cross-seat SGI does not end the writer's launch.
    "M26": [
        (
            DISPATCH,
            "            if !cpu.sgi_writes.is_empty() {\n                break Stop::SgiSent;\n            }\n",
            "",
        )
    ],
    # The SGI stop returns `Kicked` to the engine (a guest kick IRQ).
    "M27": [
        (
            FACADE,
            "                Stop::SgiSent => {\n"
            "                    spent += report.blocks;\n"
            "                    if spent >= self.block_quantum {\n"
            "                        quanta += 1;\n"
            "                        spent = 0;\n"
            "                    }\n"
            "                }\n",
            "                Stop::SgiSent => return Ok(Aarch64Exit::Kicked),\n",
        )
    ],
    # The SGI stop is a context switch: it clears the exclusive monitor.
    "M28": [
        (
            FACADE,
            "                Stop::SgiSent => {\n                    spent += report.blocks;\n",
            "                Stop::SgiSent => {\n                    self.monitor.clear();\n                    spent += report.blocks;\n",
        )
    ],
    # The SGI stop is charged a whole quantum.
    "M30": [
        (
            FACADE,
            "                    spent += report.blocks;\n",
            "                    spent = self.block_quantum;\n",
        )
    ],
    # The SGI stop ends the quantum's count: its blocks never carry.
    "M29": [
        (
            FACADE,
            "                    spent += report.blocks;\n",
            "                    spent += 0;\n",
        )
    ],

    # #3409: dropping tenure.acquire() after a hand-off leaves tenure expired.
    "M31": [
        (
            FACADE,
            "                    stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);\n"
            "                    self.tenure.acquire();\n"
            "                }\n"
            "                // The WFI retired.",
            "                    stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);\n"
            "                }\n"
            "                // The WFI retired.",
        )
    ],
    # #3409: dropping tenure.acquire() after a WFI park leaves pre-WFI tenure.
    "M32": [
        (
            FACADE,
            "                    self.seat.park(deadline);\n"
            "                    stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);\n"
            "                    self.tenure.acquire();\n",
            "                    self.seat.park(deadline);\n"
            "                    stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);\n",
        )
    ],
    # #3409: a hand-off wrongly consumes one of max_quanta_per_exit.
    "M33": [
        (
            FACADE,
            "                Stop::Handoff => {\n"
            "                    self.handoffs.handoffs += 1;\n",
            "                Stop::Handoff => {\n"
            "                    quanta += 1;\n"
            "                    self.handoffs.handoffs += 1;\n",
        )
    ],
    # #3409: forced hand-off stops emitting carrick:soft-handoff-forced.
    "M34": [
        (
            FACADE,
            "                        carrick_kernel::probes::soft_handoff_forced(\n"
            "                            self.seat.mpidr,\n"
            "                            u64::from(self.tenure.deferred()),\n"
            "                        );\n",
            "",
        )
    ],
    # #3409: skip tenure.acquire() ONLY on seat 0's second hand-off.
    "M35": [
        (
            FACADE,
            "                    stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);\n"
            "                    self.tenure.acquire();\n"
            "                }\n"
            "                // The WFI retired.",
            "                    stage2 = stage2_owner.arbiter.borrow_for_run(&self.seat);\n"
            "                    if !(self.seat.mpidr & 0xff == 0 && self.handoffs.handoffs == 2) {\n"
            "                        self.tenure.acquire();\n"
            "                    }\n"
            "                }\n"
            "                // The WFI retired.",
        )
    ],
    # #3409: DTrace script aggregates sum(0) instead of count().
    "M36": [
        (
            "scripts/dtrace/soft-handoff-forced.d",
            "    @by_seat[arg0, arg1] = count();\n"
            "    @forced = count();\n",
            "    @by_seat[arg0, arg1] = sum(0);\n"
            "    @forced = sum(0);\n",
        )
    ],
    # #3409: USDT probe body replaced with a no-op in carrick-observability.
    "M37": [
        (
            "crates/carrick-observability/src/probes.rs",
            "    pub fn soft_handoff_forced(mpidr: u64, deferred: u64) {\n"
            "        carrick_usdt::soft__handoff__forced!(|| (mpidr, deferred));\n"
            "    }\n",
            "    pub fn soft_handoff_forced(_mpidr: u64, _deferred: u64) {}\n",
        )
    ],
    # #3409: DTrace script exits immediately in BEGIN.
    "M38": [
        (
            "scripts/dtrace/soft-handoff-forced.d",
            "BEGIN\n{\n    started = 1;\n}\n",
            "BEGIN\n{\n    started = 1;\n    exit(0);\n}\n",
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
