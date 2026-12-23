//! The guest programs: position-independent AAPCS64 leaf functions, copied
//! into guest RAM for the engine and called in place for the native runs.
use crate::machine::Ram;

pub struct Prog(unsafe extern "C" fn(), unsafe extern "C" fn());

impl Prog {
    pub fn entry(&self) -> usize {
        self.0 as usize
    }

    pub fn words(&self) -> &'static [u32] {
        let (start, end) = (self.0 as usize, self.1 as usize);
        // SAFETY: both symbols bound one assembled function in this binary.
        unsafe { std::slice::from_raw_parts(start as *const u32, (end - start) / 4) }
    }
}

macro_rules! program {
    ($name:ident, $start:ident, $end:ident, $($line:literal),+ $(,)?) => {
        core::arch::global_asm!(
            ".arch armv8.1-a", ".text", ".balign 64",
            concat!(".globl ", stringify!($start)), concat!(stringify!($start), ":"),
            $($line,)+
            "ret",
            concat!(".globl ", stringify!($end)), concat!(stringify!($end), ":"),
        );
        unsafe extern "C" { fn $start(); fn $end(); }
        pub static $name: Prog = Prog($start, $end);
    };
}

// x0 = word, x1 = adds.
program!(
    ADD_LLSC,
    spk_llsc,
    spk_llsc_e,
    "1: ldxr x9, [x0]",
    "add x9, x9, #1",
    "stxr w10, x9, [x0]",
    "cbnz w10, 1b",
    "subs x1, x1, #1",
    "b.ne 1b"
);
program!(
    ADD_LSE,
    spk_lse,
    spk_lse_e,
    "mov x9, #1",
    "1: ldadd x9, x10, [x0]",
    "subs x1, x1, #1",
    "b.ne 1b"
);
program!(
    ADD_CAS,
    spk_cas,
    spk_cas_e,
    "1: ldr x9, [x0]",
    "2: add x10, x9, #1",
    "mov x11, x9",
    "cas x11, x10, [x0]",
    "cmp x11, x9",
    "mov x9, x11",
    "b.ne 2b",
    "subs x1, x1, #1",
    "b.ne 1b"
);
// A spinlock at x0 + 64 guards a plain counter; the busy side exit leaves the
// window with the reservation open.
program!(
    ADD_LOCKED,
    spk_lock,
    spk_lock_e,
    "add x2, x0, #64",
    "mov w12, #1",
    "1: ldaxr w9, [x2]",
    "cbnz w9, 1b",
    "stxr w10, w12, [x2]",
    "cbnz w10, 1b",
    "ldr x11, [x0]",
    "add x11, x11, #1",
    "str x11, [x0]",
    "stlr wzr, [x2]",
    "subs x1, x1, #1",
    "b.ne 1b"
);

// x0 = word, x1 = stop flag. Returns the adds done.
program!(
    ADD_UNTIL,
    spk_until,
    spk_until_e,
    "mov x2, #0",
    "1: ldxr x9, [x0]",
    "add x9, x9, #1",
    "stxr w10, x9, [x0]",
    "cbnz w10, 1b",
    "add x2, x2, #1",
    "ldr x11, [x1]",
    "cbz x11, 1b",
    "mov x0, x2"
);
// x0 = word, x1 = stores, x2 = stop flag. Returns the stores found undone.
program!(
    STORE_CHECK,
    spk_store,
    spk_store_e,
    "mov x3, #1",
    "mov x4, #0",
    "1: lsl x5, x3, #32",
    "str x3, [x0, #8]",
    "str x5, [x0]",
    "dmb ish",
    "mov x7, #16",
    "2: ldr x6, [x0]",
    "lsr x6, x6, #32",
    "cmp x6, x3",
    "b.ne 3f",
    "subs x7, x7, #1",
    "b.ne 2b",
    "b 4f",
    "3: add x4, x4, #1",
    "4: add x3, x3, #1",
    "cmp x3, x1",
    "b.ls 1b",
    "mov x5, #1",
    "str x5, [x2]",
    "mov x0, x4"
);

// x0 = head, x1 = rounds. Each round pops two nodes and pushes both back.
// Node: +0 next, +8 owned. Returns ownership violations.
program!(
    STACK,
    spk_stack,
    spk_stack_e,
    "mov x4, #0",
    "mov x5, #0",
    "1: ldaxr x9, [x0]",
    "cbz x9, 8f",
    "ldr x10, [x9]",
    "stxr w11, x10, [x0]",
    "cbnz w11, 1b",
    "2: ldaxr x13, [x0]",
    "cbz x13, 8f",
    "ldr x10, [x13]",
    "stxr w11, x10, [x0]",
    "cbnz w11, 2b",
    "ldr x12, [x9, #8]",
    "ldr x14, [x13, #8]",
    "orr x12, x12, x14",
    "cbz x12, 3f",
    "add x4, x4, #1",
    "3: mov x12, #1",
    "str x12, [x9, #8]",
    "str x12, [x13, #8]",
    "dmb ish",
    "str xzr, [x9, #8]",
    "str xzr, [x13, #8]",
    "4: ldr x10, [x0]",
    "str x10, [x9]",
    "ldxr x12, [x0]",
    "cmp x12, x10",
    "b.ne 4b",
    "stlxr w11, x9, [x0]",
    "cbnz w11, 4b",
    "5: ldr x10, [x0]",
    "str x10, [x13]",
    "ldxr x12, [x0]",
    "cmp x12, x10",
    "b.ne 5b",
    "stlxr w11, x13, [x0]",
    "cbnz w11, 5b",
    "subs x1, x1, #1",
    "b.ne 1b",
    "b 9f",
    // Empty: only a corrupted stack gets here for long.
    "8: clrex",
    "add x5, x5, #1",
    "tbz x5, #20, 1b",
    "add x4, x4, #1",
    "9: mov x0, x4"
);

// x0 = word, x1 = my flag, x2 = peer's flag, x3 = windows. Returns successes.
program!(
    HOLD,
    spk_hold,
    spk_hold_e,
    "mov x4, #0",
    "mov x5, #1",
    "1: ldxr x9, [x0]",
    "stlr x5, [x1]",
    "2: ldar x10, [x2]",
    "cmp x10, x5",
    "b.lo 2b",
    "stxr w11, x9, [x0]",
    "cmp w11, #0",
    "cinc x4, x4, eq",
    "add x5, x5, #1",
    "cmp x5, x3",
    "b.ls 1b",
    "mov x0, x4"
);
// x4 = whether to rewrite the word with the value it holds.
program!(
    DISTURB,
    spk_disturb,
    spk_disturb_e,
    "mov x5, #1",
    "1: ldar x10, [x1]",
    "cmp x10, x5",
    "b.lo 1b",
    "cbz x4, 2f",
    "ldr x9, [x0]",
    "str x9, [x0]",
    "dmb ish",
    "2: stlr x5, [x2]",
    "add x5, x5, #1",
    "cmp x5, x3",
    "b.ls 1b"
);
// x0 = va, x1 = its descriptor, x2/x3 = two leaves, x4 = windows. EL1 only.
program!(
    RECYCLE,
    spk_recycle,
    spk_recycle_e,
    "mov x5, #0",
    "lsr x10, x0, #12",
    "1: ldxr x9, [x0]",
    "str x3, [x1]",
    "dsb ishst",
    "tlbi vae1is, x10",
    "dsb ish",
    "isb",
    "stxr w11, x9, [x0]",
    "cmp w11, #0",
    "cinc x5, x5, eq",
    "str x2, [x1]",
    "dsb ishst",
    "tlbi vae1is, x10",
    "dsb ish",
    "isb",
    "subs x4, x4, #1",
    "b.ne 1b",
    "mov x0, x5"
);

// x0 = va, x1 = its descriptor, x2 = leaf, x3 = the frame's other mapping,
// x4 = stop flag, x5 = rounds. EL1 only. Unmaps only once the reader has read
// through the mapping, and keeps the poison until the reader has tried again.
program!(
    UNMAP,
    spk_unmap,
    spk_unmap_e,
    "lsr x10, x0, #12",
    "mov x9, #1",
    "1: str x2, [x1]",
    "dsb ish",
    "ldr x6, [x4, #64]",
    "add x6, x6, #2",
    "2: ldr x7, [x4, #64]",
    "cmp x7, x6",
    "b.lo 2b",
    "str xzr, [x1]",
    "dsb ishst",
    "tlbi vae1is, x10",
    "dsb ish",
    "isb",
    "str x9, [x3]",
    "dsb ish",
    "ldr x6, [x4, #128]",
    "add x6, x6, #2",
    "3: ldr x7, [x4, #128]",
    "cmp x7, x6",
    "b.lo 3b",
    "str xzr, [x3]",
    "dsb ish",
    "subs x5, x5, #1",
    "b.ne 1b",
    "str x9, [x4]"
);
// x0 = va, x1 = stop flag (+64: good reads, +128: attempts). Returns stale
// reads, good reads, faults (counted in x16 from 1 by the fault handler, which
// skips the load; a program that leaves x16 at 0 expects no fault).
program!(
    READER,
    spk_reader,
    spk_reader_e,
    "mov x3, #0",
    "mov x4, #0",
    "mov x5, #0",
    "mov x16, #1",
    "1: mov x9, #2",
    "ldr x9, [x0]",
    "cmp x9, #1",
    "cinc x3, x3, eq",
    "cbnz x9, 2f",
    "add x4, x4, #1",
    "str x4, [x1, #64]",
    "2: add x5, x5, #1",
    "str x5, [x1, #128]",
    "ldr x10, [x1]",
    "cbz x10, 1b",
    "mov x0, x3",
    "mov x1, x4",
    "sub x2, x16, #1"
);
// x0 = va. Returns the faults a DC CVAU there takes.
program!(
    CLEAN,
    spk_clean,
    spk_clean_e,
    "mov x16, #1",
    "dc cvau, x0",
    "sub x0, x16, #1"
);
// Anything but a data abort in a program that expects one ends the run.
program!(
    FAULT_VECTOR,
    spk_vector,
    spk_vector_e,
    "mrs x17, esr_el1",
    "lsr x17, x17, #26",
    "sub x17, x17, #0x25",
    "cbnz x17, 9f",
    "cbz x16, 9f",
    "mrs x17, elr_el1",
    "add x17, x17, #4",
    "msr elr_el1, x17",
    "add x16, x16, #1",
    "eret",
    "9: hvc #3"
);

// x0 = code, x1 = version (+8: calls done), x2 = rewrites. Retargets the branch
// at x0 once the caller has finished a call since the last rewrite.
program!(
    REWRITE,
    spk_rewrite,
    spk_rewrite_e,
    "mov x3, #1",
    "1: ldr x7, [x1, #8]",
    "2: ldr x8, [x1, #8]",
    "cmp x8, x7",
    "b.eq 2b",
    "and x4, x3, #63",
    "lsl x5, x4, #1",
    "add x5, x5, #16",
    "movz w6, #0x1400, lsl #16",
    "orr w6, w6, w5",
    "str w6, [x0]",
    "dc cvau, x0",
    "dsb ish",
    "ic ivau, x0",
    "dsb ish",
    "isb",
    "stlr x3, [x1]",
    "add x3, x3, #1",
    "cmp x3, x2",
    "b.ls 1b"
);
// Returns stale calls, calls, and the first stale one: the version it had read,
// shifted by 32, how far behind that the code was, by 8, and how many versions
// passed during the call.
program!(
    CALL_LATEST,
    spk_latest,
    spk_latest_e,
    "mov x17, x30",
    "mov x8, #0",
    "mov x13, x0",
    "mov x14, #0",
    "mov x15, #0",
    "1: ldar x9, [x1]",
    "isb",
    "blr x13",
    "ldar x10, [x1]",
    "sub x11, x0, x9",
    "and x11, x11, #63",
    "sub x12, x10, x9",
    "add x12, x12, #1",
    "cmp x12, #62",
    "b.hi 2f",
    "cmp x11, x12",
    "b.ls 2f",
    "add x14, x14, #1",
    "cbnz x8, 2f",
    "neg x11, x11",
    "and x11, x11, #63",
    "sub x12, x12, #1",
    "orr x8, x12, x11, lsl #8",
    "orr x8, x8, x9, lsl #32",
    "2: add x15, x15, #1",
    "str x15, [x1, #8]",
    "cmp x9, x2",
    "b.lo 1b",
    "mov x0, x14",
    "mov x1, x15",
    "mov x2, x8",
    "mov x30, x17"
);

// x0 = word, x1 = the first value to wait for, x2 = last, x3 = misses allowed.
// Two CPUs take turns: wait for my value, store the next one. A value that
// doesn't come within 2^25 looks is a miss: store anyway, or leave at the last
// one allowed. Returns the misses, the value waited for and the last one seen.
program!(
    TURNS,
    spk_turns,
    spk_turns_e,
    "mov x4, #0",
    "1: mov x6, #0",
    "2: ldr x5, [x0]",
    "cmp x5, x1",
    "b.eq 3f",
    "add x6, x6, #1",
    "tbz x6, #25, 2b",
    "add x4, x4, #1",
    "cmp x4, x3",
    "b.hs 4f",
    "3: add x7, x1, #1",
    "str x7, [x0]",
    "add x1, x1, #2",
    "cmp x1, x2",
    "b.lo 1b",
    "4: mov x0, x4",
    "mov x2, x5"
);

/// The branch at `at` and its 64 targets, each returning its own number.
pub fn write_targets(ram: &Ram, at: u64) {
    let mut words = vec![0x1400_0000 | 16];
    words.resize(16, 0);
    for k in 0..64 {
        words.extend([0x5280_0000 | k << 5, 0xd65f_03c0]); // movz w0, #k; ret
    }
    ram.load(at, &words);
}

// x0 = X, x1 = Y, x2 = results, x3 = my flag, x4 = peer's flag, x5 = slots.
macro_rules! litmus {
    ($name:ident, $start:ident, $end:ident, $($line:literal),+) => {
        program!($name, $start, $end,
            "mov x6, #0", "mov w10, #1", "mov w11, #0", "mov w12, #0",
            "1: add x7, x6, #1", "str x7, [x3]",
            "2: ldr x9, [x4]", "cmp x9, x7", "b.lo 2b",
            $($line,)+
            "str x11, [x2]", "str x12, [x2, #8]", "add x2, x2, #16",
            "add x0, x0, #256", "add x1, x1, #256",
            "mov x6, x7", "cmp x6, x5", "b.lo 1b");
    };
}
litmus!(MP_W, spk_mpw, spk_mpw_e, "str w10, [x0]", "str w10, [x1]");
litmus!(MP_R, spk_mpr, spk_mpr_e, "ldr w11, [x1]", "ldr w12, [x0]");
litmus!(
    MP_W_DMB,
    spk_mpwd,
    spk_mpwd_e,
    "str w10, [x0]",
    "dmb ish",
    "str w10, [x1]"
);
litmus!(
    MP_R_DMB,
    spk_mprd,
    spk_mprd_e,
    "ldr w11, [x1]",
    "dmb ish",
    "ldr w12, [x0]"
);
litmus!(
    MP_W_REL,
    spk_mpwr,
    spk_mpwr_e,
    "str w10, [x0]",
    "stlr w10, [x1]"
);
litmus!(
    MP_R_ACQ,
    spk_mpra,
    spk_mpra_e,
    "ldar w11, [x1]",
    "ldr w12, [x0]"
);
litmus!(SB_0, spk_sb0, spk_sb0_e, "str w10, [x0]", "ldr w11, [x1]");
litmus!(SB_1, spk_sb1, spk_sb1_e, "str w10, [x1]", "ldr w11, [x0]");
litmus!(
    SB_0_DMB,
    spk_sb0d,
    spk_sb0d_e,
    "str w10, [x0]",
    "dmb ish",
    "ldr w11, [x1]"
);
litmus!(
    SB_1_DMB,
    spk_sb1d,
    spk_sb1d_e,
    "str w10, [x1]",
    "dmb ish",
    "ldr w11, [x0]"
);
litmus!(
    SB_0_SC,
    spk_sb0s,
    spk_sb0s_e,
    "stlr w10, [x0]",
    "ldar w11, [x1]"
);
litmus!(
    SB_1_SC,
    spk_sb1s,
    spk_sb1s_e,
    "stlr w10, [x1]",
    "ldar w11, [x0]"
);

// x0 = data, x1 = loops. Eight, eight and five instructions a loop.
program!(
    LOOP_ALU,
    spk_alu,
    spk_alu_e,
    "1: add x9, x9, x1",
    "eor x10, x10, x9",
    "lsl x11, x9, #3",
    "sub x12, x11, x10",
    "and x13, x12, x9",
    "orr x14, x13, x10",
    "subs x1, x1, #1",
    "b.ne 1b"
);
program!(
    LOOP_MEM,
    spk_mem,
    spk_mem_e,
    "1: ldr x9, [x0]",
    "add x9, x9, #1",
    "str x9, [x0]",
    "ldp x10, x11, [x0, #16]",
    "stp x11, x10, [x0, #16]",
    "ldrb w12, [x0, #40]",
    "subs x1, x1, #1",
    "b.ne 1b"
);
program!(
    LOOP_CALL,
    spk_call,
    spk_call_e,
    "mov x17, x30",
    "b 1f",
    "2: add x9, x9, #1",
    "ret",
    "1: bl 2b",
    "subs x1, x1, #1",
    "b.ne 1b",
    "mov x30, x17"
);
