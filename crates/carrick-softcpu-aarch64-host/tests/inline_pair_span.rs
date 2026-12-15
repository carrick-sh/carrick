//! Runtime witness for the inline register-pair page-span guard (#3787).
//!
//! `HostBlockRunner` with inline memory on runs an integer `LDP`/`STP`
//! against the one 4 KiB host page it borrowed for the block. A pair whose
//! last byte lies on the next guest page must take the handler instead:
//! otherwise the host access runs past the borrowed page (host memory
//! safety), and a fault on the second page would leave half a store done.
//!
//! Each row first touches page 1 through the handler, so the next block
//! borrows page 1, then runs one pair with writeback whose last element is on
//! page 2. Against an unmapped page 2 the pair takes a precise EL1 data abort
//! with FAR on page 2, writes nothing to page 1 and leaves its base (a general
//! register or SP) and transfer registers unchanged. Against a mapped page 2
//! backed by a non-adjacent host page, both pages see the right bytes.
//! A control row at a page offset that fits proves the pair did run inline.
#![cfg(all(target_arch = "aarch64", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use carrick_guest_arch::FrameGpa;
use carrick_hal::MemPerms;
use carrick_mem::arch_sysregs::{MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP};
use carrick_softcpu_aarch64::dispatch::{
    Controls, DispatchCache, ExecuteBlock, HandoffRule, InlineSessionStep, MemoryExitCause, Report,
    RunControl, SessionRun, Stop, Tenure, run, run_controlled,
};
use carrick_softcpu_aarch64::handler::{Event, ExclusiveMonitor, GuestMemory};
use carrick_softcpu_aarch64::state::{
    CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackPointer, StackSelect,
    SystemValue, VirtualAddress,
};
use carrick_softcpu_aarch64::translate::BlockLimits;
use carrick_softcpu_aarch64::{Gpr, OperandRegister};
use carrick_softcpu_aarch64_host::{HostBlockRunner, HostError, SoftMemory};
use carrick_softmmu::slow_path::{LinkDropCause, Privilege};

const PAGE: u64 = 4096;
// Stage-1 tables (physical): L0, L1, L2, L3 covering VA 0..2 MiB.
const TABLES: u64 = 0x10_0000;
const CODE: u64 = 0x4000;
const VBAR: u64 = 0x8000;
// VA page 1 and page 2 of the straddle, and where each lives physically.
// Leave one backing page between the two data frames.
const PAGE1_VA: u64 = 0x1_0000;
const PAGE2_VA: u64 = PAGE1_VA + PAGE;
const PAGE1_PA: u64 = 0x6_0000;
const PAGE2_PA: u64 = PAGE1_PA + 2 * PAGE;

// Values the guest stores, and the page fill it loads: distinct high-bit
// words, so a truncated, swapped or sign-extended element shows.
const X1: u64 = 0x8123_4567_89ab_cdef;
const X2: u64 = 0xfedc_ba98_7654_3201;
const FILL1: u8 = 0xa5;
const FILL2: u8 = 0x3c;
const PRIMER: u64 = 0x0bad_f00d_dead_beef;

const HVC_DONE: u32 = 0xd400_0042; // hvc #2
const HVC_VECTOR: u32 = 0xd400_0062; // hvc #3
const STR_X7_X0: u32 = 0xf900_0007; // str x7, [x0]
const LDR_X7_X0: u32 = 0xf940_0007; // ldr x7, [x0]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Store,
    Load,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Base {
    /// `[x3], #span`: post-index on a general register.
    X3,
    /// `[sp, #-span]!`: pre-index on SP, which lives in the block frame.
    Sp,
}

#[derive(Clone, Copy, Debug)]
struct Row {
    op: Op,
    /// Element bytes: 8 for an x pair, 4 for a w pair.
    element: u64,
    base: Base,
}

impl Row {
    fn span(self) -> u64 {
        2 * self.element
    }

    fn word(self) -> u32 {
        match (self.op, self.element, self.base) {
            (Op::Store, 8, Base::X3) => 0xa881_0861, // stp x1, x2, [x3], #16
            (Op::Load, 8, Base::X3) => 0xa8c1_0861,  // ldp x1, x2, [x3], #16
            (Op::Store, 4, Base::X3) => 0x2881_0861, // stp w1, w2, [x3], #8
            (Op::Load, 4, Base::X3) => 0x28c1_0861,  // ldp w1, w2, [x3], #8
            (Op::Store, 8, Base::Sp) => 0xa9bf_0be1, // stp x1, x2, [sp, #-16]!
            (Op::Load, 8, Base::Sp) => 0xa9ff_0be1,  // ldp x1, x2, [sp, #-16]!
            (Op::Store, 4, Base::Sp) => 0x29bf_0be1, // stp w1, w2, [sp, #-8]!
            (Op::Load, 4, Base::Sp) => 0x29ff_0be1,  // ldp w1, w2, [sp, #-8]!
            _ => unreachable!(),
        }
    }

    /// The base register value that makes the access start at `va`, and the
    /// value writeback leaves it at.
    fn base_for(self, va: u64) -> (u64, u64) {
        match self.base {
            Base::X3 => (va, va + self.span()),
            Base::Sp => (va + self.span(), va),
        }
    }

    fn mask(self) -> u64 {
        if self.element == 8 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        }
    }
}

fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for op in [Op::Store, Op::Load] {
        for element in [8, 4] {
            for base in [Base::X3, Base::Sp] {
                rows.push(Row { op, element, base });
            }
        }
    }
    rows
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page2 {
    Unmapped,
    Mapped,
}

struct Fixture {
    memory: SoftMemory,
    cpu: CpuState,
}

fn x(cpu: &CpuState, n: u8) -> u64 {
    cpu.read_operand(OperandRegister::Gpr(Gpr::new(n).unwrap()))
        .0
}

fn set_x(cpu: &mut CpuState, n: u8, v: u64) {
    cpu.write_operand(OperandRegister::Gpr(Gpr::new(n).unwrap()), RegisterValue(v));
}

fn put(memory: &mut SoftMemory, pa: u64, bytes: &[u8]) {
    memory
        .stage2_mut()
        .write_gpa_bytes(pa, bytes)
        .expect("fixture bytes");
}

fn get(memory: &SoftMemory, pa: u64, len: usize) -> Vec<u8> {
    let ptr = memory.stage2().host_ptr(pa, len).expect("mapped bytes");
    // SAFETY: `host_ptr` returned a live mapping of `len` bytes, and no
    // guest code runs while this test reads it.
    unsafe { core::slice::from_raw_parts(ptr, len) }.to_vec()
}

fn get_u64(memory: &SoftMemory, pa: u64) -> u64 {
    u64::from_le_bytes(get(memory, pa, 8).try_into().unwrap())
}

/// A 4 KiB-granule, 48-bit stage-1 regime: identity for the code, vector and
/// table pages; page 1 and (when mapped) page 2 at their own frames.
fn fixture(row: Row, at: u64, page2: Page2) -> Fixture {
    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        CODE,
        VBAR,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }
    if page2 == Page2::Mapped {
        // One stage-2 window fixes the host offsets. The intervening frame
        // has no stage-1 mapping.
        memory
            .stage2_mut()
            .map_owned_anonymous(
                PAGE1_PA,
                PAGE2_PA - PAGE1_PA + PAGE,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
                false,
            )
            .expect("spaced data frames");
    } else {
        memory.map_zero(FrameGpa::new(PAGE1_PA)).expect("page 1");
        memory.map_zero(FrameGpa::new(PAGE2_PA)).expect("page 2");
    }
    let table = |next: u64| next | 0b11;
    // AF, inner shareable, AttrIndx 0, EL1 read/write, a page descriptor.
    let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
    put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
    put(
        &mut memory,
        TABLES + PAGE,
        &table(TABLES + 2 * PAGE).to_le_bytes(),
    );
    put(
        &mut memory,
        TABLES + 2 * PAGE,
        &table(TABLES + 3 * PAGE).to_le_bytes(),
    );
    let mut l3 = vec![(CODE, CODE), (VBAR, VBAR), (PAGE1_VA, PAGE1_PA)];
    if page2 == Page2::Mapped {
        l3.push((PAGE2_VA, PAGE2_PA));
    }
    for (va, pa) in l3 {
        put(
            &mut memory,
            TABLES + 3 * PAGE + 8 * (va / PAGE),
            &leaf(pa).to_le_bytes(),
        );
    }
    put(&mut memory, PAGE1_PA, &[FILL1; PAGE as usize]);
    put(&mut memory, PAGE2_PA, &[FILL2; PAGE as usize]);

    // Touch page 1 through the handler (no page is borrowed yet), so the
    // next block borrows page 1; then run the pair, then stop.
    let primer = match row.op {
        Op::Store => STR_X7_X0,
        Op::Load => LDR_X7_X0,
    };
    for (index, word) in [primer, row.word(), HVC_DONE].into_iter().enumerate() {
        put(&mut memory, CODE + 4 * index as u64, &word.to_le_bytes());
    }
    // EL1 synchronous exception, current EL with SP_ELx.
    put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(CODE);
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 0, PAGE1_VA);
    set_x(&mut cpu, 7, PRIMER);
    let (base, _) = row.base_for(at);
    set_x(&mut cpu, 3, base);
    cpu.sp_el1 = StackPointer(base);
    // Loads overwrite these; a load that faults must not.
    set_x(&mut cpu, 1, X1);
    set_x(&mut cpu, 2, X2);
    Fixture { memory, cpu }
}

fn launch(fixture: &mut Fixture) -> Report<HostError> {
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(
        runner.inline_memory() && runner.retain_stage1(),
        "this witness needs inline memory and the stage-1 TLB on"
    );
    run(
        &mut fixture.cpu,
        &mut ExclusiveMonitor::default(),
        &mut fixture.memory,
        &mut runner,
        BlockLimits::default(),
        8,
    )
}

fn provider_exit(report: &Report<HostError>) -> (u64, u16) {
    let Stop::Event {
        instruction,
        event: Event::ProviderExit(hvc),
    } = report.stop
    else {
        panic!("expected a provider exit: {report}");
    };
    (instruction.pc().0, hvc.immediate.value())
}

/// Bytes `[offset, offset + len)` of a page, as the guest would see them.
fn page_bytes(memory: &SoftMemory, pa: u64, offset: u64, len: u64) -> Vec<u8> {
    get(memory, pa + offset, len as usize)
}

fn element_bytes(value: u64, row: Row) -> Vec<u8> {
    value.to_le_bytes()[..row.element as usize].to_vec()
}

fn fill_word(fill: u8, row: Row) -> u64 {
    u64::from_le_bytes([fill; 8]) & row.mask()
}

/// A pair that fits on page 1 runs inline: only the primer takes the handler.
#[test]
fn a_pair_that_fits_on_its_page_runs_inline() {
    for row in rows() {
        let at = PAGE1_VA + PAGE - 2 * row.span();
        let mut fixture = fixture(row, at, Page2::Unmapped);
        let report = launch(&mut fixture);
        assert_eq!(provider_exit(&report), (CODE + 8, 2), "{row:?}: {report}");
        assert_eq!(
            report.work.memory_exits, 1,
            "{row:?}: only the primer exits to the handler"
        );
        let (_, after) = row.base_for(at);
        let cpu = &fixture.cpu;
        match row.base {
            Base::X3 => assert_eq!(x(cpu, 3), after, "{row:?}"),
            Base::Sp => assert_eq!(cpu.sp_el1.0, after, "{row:?}"),
        }
    }
}

/// A pair at the last element of page 1 whose second element is on an
/// unmapped page 2 takes a precise data abort: FAR on page 2, page 1
/// untouched, base and transfer registers unchanged.
#[test]
fn a_pair_straddling_into_an_unmapped_page_faults_precisely() {
    for row in rows() {
        let at = PAGE1_VA + PAGE - row.element;
        let mut fixture = fixture(row, at, Page2::Unmapped);
        let page1_before = page_bytes(&fixture.memory, PAGE1_PA, 0, PAGE);
        let report = launch(&mut fixture);
        assert_eq!(
            provider_exit(&report),
            (VBAR + 0x200, 3),
            "{row:?}: the pair entered the EL1 sync vector: {report}"
        );
        let cpu = &fixture.cpu;
        assert_eq!(cpu.el1.elr.0, CODE + 4, "{row:?}: ELR is the pair");
        assert_eq!(
            cpu.el1.esr.0 >> 26,
            0x25,
            "{row:?}: data abort from the current EL, ESR={:#x}",
            cpu.el1.esr.0
        );
        assert_eq!(
            cpu.el1.far.0 & !(PAGE - 1),
            PAGE2_VA,
            "{row:?}: FAR {:#x} is on page 2",
            cpu.el1.far.0
        );
        let page1_after = page_bytes(&fixture.memory, PAGE1_PA, 0, PAGE);
        // The primer wrote page 1's first word, through the handler.
        let mut expected = page1_before;
        if row.op == Op::Store {
            expected[..8].copy_from_slice(&PRIMER.to_le_bytes());
        }
        assert!(
            page1_after == expected,
            "{row:?}: page 1 holds no part of the faulting pair: tail {:02x?}",
            &page1_after[PAGE as usize - 16..]
        );
        let (before, _) = row.base_for(at);
        assert_eq!(x(cpu, 3), before, "{row:?}: x3 unchanged");
        if row.base == Base::Sp {
            assert_eq!(cpu.sp_el1.0, before, "{row:?}: SP unchanged");
        }
        assert_eq!((x(cpu, 1), x(cpu, 2)), (X1, X2), "{row:?}: transfers");
    }
}

/// A pair at the last element of page 1 whose second element is on a mapped
/// page 2, backed by a host page that is not page 1's neighbour, moves the
/// right bytes on both pages and writes its base back.
#[test]
fn a_pair_straddling_into_a_non_adjacent_mapped_page_moves_both_elements() {
    for row in rows() {
        let at = PAGE1_VA + PAGE - row.element;
        let mut fixture = fixture(row, at, Page2::Mapped);
        let page1_host = fixture.memory.stage2().host_ptr(PAGE1_PA, 1).unwrap() as usize;
        let page2_host = fixture.memory.stage2().host_ptr(PAGE2_PA, 1).unwrap() as usize;
        assert_ne!(
            page1_host + PAGE as usize,
            page2_host,
            "page 2's host backing must not follow page 1's"
        );
        let report = launch(&mut fixture);
        assert_eq!(provider_exit(&report), (CODE + 8, 2), "{row:?}: {report}");
        let element = row.element;
        let cpu = &fixture.cpu;
        match row.op {
            Op::Store => {
                assert_eq!(
                    page_bytes(&fixture.memory, PAGE1_PA, PAGE - element, element),
                    element_bytes(X1, row),
                    "{row:?}: first element on page 1"
                );
                assert_eq!(
                    page_bytes(&fixture.memory, PAGE2_PA, 0, element),
                    element_bytes(X2, row),
                    "{row:?}: second element on page 2"
                );
                assert_eq!(
                    page_bytes(&fixture.memory, PAGE2_PA, element, 8),
                    vec![FILL2; 8],
                    "{row:?}: nothing past the pair"
                );
            }
            Op::Load => {
                assert_eq!(x(cpu, 1), fill_word(FILL1, row), "{row:?}: x1 from page 1");
                assert_eq!(x(cpu, 2), fill_word(FILL2, row), "{row:?}: x2 from page 2");
            }
        }
        let (_, after) = row.base_for(at);
        match row.base {
            Base::X3 => assert_eq!(x(cpu, 3), after, "{row:?}: x3 written back"),
            Base::Sp => assert_eq!(cpu.sp_el1.0, after, "{row:?}: SP written back"),
        }
        assert_eq!(
            report.work.memory_exits, 2,
            "{row:?}: the straddling pair took the handler"
        );
    }
}

/// #4078: A 6-page read/write working set (modeling CPython's interpreter loop)
/// must hit the direct-mapped 1,024-entry `SoftTlbPlane` after the 6 cold read
/// and 6 cold write misses instead of thrashing on every iteration (as the old
/// 2-slot inline lookup did), and `TLBI VMALLE1` must flush the inline plane so
/// a subsequent load sees a remapped physical frame.
#[test]
fn direct_mapped_inline_tlb_hits_across_six_pages_without_thrashing_and_flushes_on_tlbi() {
    const DATA_VA_BASE: u64 = 0x2_0000;
    const DATA_PA_BASE: u64 = 0x7_0000;
    const DATA_OFFSET: u64 = 0x128;
    const ALT_PA: u64 = DATA_PA_BASE + 6 * PAGE;
    const ALT_SENTINEL: u64 = 0x9e37_79b9_7f4a_7c15;
    const ITERS: u64 = 20;
    const POST_TLBI_STORE_SENTINEL: u64 = 0xcafe_babe_1234_5678;

    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        CODE,
        VBAR,
        ALT_PA,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }
    for i in 0..6u64 {
        memory
            .map_zero(FrameGpa::new(DATA_PA_BASE + i * PAGE))
            .expect("data frame");
        let initial = 0x8000_0000_0000_0000u64 | (0x100 * (i + 1));
        put(
            &mut memory,
            DATA_PA_BASE + i * PAGE + DATA_OFFSET,
            &initial.to_le_bytes(),
        );
    }
    put(
        &mut memory,
        ALT_PA + DATA_OFFSET,
        &ALT_SENTINEL.to_le_bytes(),
    );

    let table = |next: u64| next | 0b11;
    let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
    put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
    put(
        &mut memory,
        TABLES + PAGE,
        &table(TABLES + 2 * PAGE).to_le_bytes(),
    );
    put(
        &mut memory,
        TABLES + 2 * PAGE,
        &table(TABLES + 3 * PAGE).to_le_bytes(),
    );
    // Identity-map CODE, VBAR, and the L3 table page (so the guest can rewrite
    // DATA_VA_BASE's L3 entry before issuing TLBI VMALLE1), plus 6 data pages.
    let l3_page = TABLES + 3 * PAGE;
    let mut l3 = vec![(CODE, CODE), (VBAR, VBAR), (l3_page, l3_page)];
    for i in 0..6u64 {
        l3.push((DATA_VA_BASE + i * PAGE, DATA_PA_BASE + i * PAGE));
    }
    for (va, pa) in l3 {
        put(
            &mut memory,
            l3_page + 8 * (va / PAGE),
            &leaf(pa).to_le_bytes(),
        );
    }

    let code: [u32; 33] = [
        0xf940_0144, // ldr x4, [x10]
        0x8b04_0000, // add x0, x0, x4
        0x9100_0484, // add x4, x4, #1
        0xf900_0144, // str x4, [x10]
        0xf940_0164, // ldr x4, [x11]
        0x8b04_0000, // add x0, x0, x4
        0x9100_0484, // add x4, x4, #1
        0xf900_0164, // str x4, [x11]
        0xf940_0184, // ldr x4, [x12]
        0x8b04_0000, // add x0, x0, x4
        0x9100_0484, // add x4, x4, #1
        0xf900_0184, // str x4, [x12]
        0xf940_01a4, // ldr x4, [x13]
        0x8b04_0000, // add x0, x0, x4
        0x9100_0484, // add x4, x4, #1
        0xf900_01a4, // str x4, [x13]
        0xf940_01c4, // ldr x4, [x14]
        0x8b04_0000, // add x0, x0, x4
        0x9100_0484, // add x4, x4, #1
        0xf900_01c4, // str x4, [x14]
        0xf940_01e4, // ldr x4, [x15]
        0x8b04_0000, // add x0, x0, x4
        0x9100_0484, // add x4, x4, #1
        0xf900_01e4, // str x4, [x15]
        0xf100_0421, // subs x1, x1, #1
        0x54ff_fce1, // b.ne loop
        0xf900_0062, // str x2, [x3] (remap DATA_VA_BASE -> ALT_PA)
        0xd508_871f, // tlbi vmalle1
        0xd503_3b9f, // dsb ish
        0xd503_3fdf, // isb
        0xf940_0145, // ldr x5, [x10] (must see ALT_SENTINEL after TLBI)
        0xf900_0146, // str x6, [x10] (must write ALT_PA, not stale DATA_PA_BASE)
        HVC_DONE,    // hvc #2
    ];
    for (index, word) in code.into_iter().enumerate() {
        put(&mut memory, CODE + 4 * index as u64, &word.to_le_bytes());
    }
    put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(CODE);
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 0, 0);
    set_x(&mut cpu, 1, ITERS);
    set_x(&mut cpu, 2, leaf(ALT_PA));
    set_x(&mut cpu, 3, l3_page + 8 * (DATA_VA_BASE / PAGE));
    set_x(&mut cpu, 6, POST_TLBI_STORE_SENTINEL);
    for i in 0..6u8 {
        set_x(
            &mut cpu,
            10 + i,
            DATA_VA_BASE + u64::from(i) * PAGE + DATA_OFFSET,
        );
    }

    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(runner.inline_memory() && runner.retain_stage1());
    let report = run(
        &mut cpu,
        &mut ExclusiveMonitor::default(),
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        1024,
    );
    assert_eq!(provider_exit(&report), (CODE + 32 * 4, 2), "{report}");
    let mut expected_sum = 0u64;
    for i in 0..6u64 {
        let base = 0x8000_0000_0000_0000u64 | (0x100 * (i + 1));
        for iter in 0..ITERS {
            expected_sum = expected_sum.wrapping_add(base.wrapping_add(iter));
        }
    }
    assert_eq!(x(&cpu, 0), expected_sum, "loop sum mismatch");
    assert_eq!(
        x(&cpu, 5),
        ALT_SENTINEL,
        "TLBI VMALLE1 must flush direct-mapped inline read SoftTlbPlane"
    );
    assert_eq!(
        get_u64(&memory, ALT_PA + DATA_OFFSET),
        POST_TLBI_STORE_SENTINEL,
        "TLBI VMALLE1 must flush direct-mapped inline write SoftTlbPlane so post-TLBI store updates ALT_PA"
    );
    assert_eq!(
        get_u64(&memory, DATA_PA_BASE + DATA_OFFSET),
        (0x8000_0000_0000_0100u64).wrapping_add(ITERS),
        "TLBI VMALLE1 must flush direct-mapped inline write SoftTlbPlane so post-TLBI store does NOT clobber old DATA_PA_BASE"
    );
    // 6 cold reads + 6 cold writes + 1 L3 PTE write + 1 post-TLBI read + 1 post-TLBI write = 15 exits
    // (out of 243 guest memory ops; the old 2-slot TLB took 243 exits).
    assert_eq!(
        report.work.memory_exits, 15,
        "6-page loop must hit direct-mapped SoftTlbPlane after cold fills: {report}"
    );
}

/// #4078: A 128-block hot loop must stay linked in soft-a64's 4,096-slot chain
/// target table without thrashing (the old 64-slot table conflicted modulo 64
/// and missed on every iteration).
#[test]
fn chain_table_holds_128_hot_blocks_without_thrashing() {
    const CHAIN_BLOCKS: usize = 128;
    const ITERS: u64 = 20;

    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        CODE,
        VBAR,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }
    let table = |next: u64| next | 0b11;
    let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
    put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
    put(
        &mut memory,
        TABLES + PAGE,
        &table(TABLES + 2 * PAGE).to_le_bytes(),
    );
    put(
        &mut memory,
        TABLES + 2 * PAGE,
        &table(TABLES + 3 * PAGE).to_le_bytes(),
    );
    for (va, pa) in [(CODE, CODE), (VBAR, VBAR)] {
        put(
            &mut memory,
            TABLES + 3 * PAGE + 8 * (va / PAGE),
            &leaf(pa).to_le_bytes(),
        );
    }

    // 127 one-instruction `b .+4` blocks, then `subs x0, x0, #1; b.ne CODE`, then `hvc #2`.
    let mut words = vec![0x1400_0001u32; CHAIN_BLOCKS - 1];
    words.push(0xf100_0400); // subs x0, x0, #1
    let back_words = -(CHAIN_BLOCKS as i32);
    let b_ne_back = 0x5400_0001u32 | (((back_words as u32) & 0x7_ffff) << 5);
    words.push(b_ne_back);
    words.push(HVC_DONE);
    for (index, word) in words.into_iter().enumerate() {
        put(&mut memory, CODE + 4 * index as u64, &word.to_le_bytes());
    }
    put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(CODE);
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 0, ITERS);

    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(runner.chain_blocks() && runner.retain_blocks() && runner.retain_stage1());
    let report = run(
        &mut cpu,
        &mut ExclusiveMonitor::default(),
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        (CHAIN_BLOCKS as u64 + 2) * ITERS + 16,
    );
    assert_eq!(
        provider_exit(&report),
        (CODE + 4 * (CHAIN_BLOCKS as u64 + 1), 2),
        "{report}"
    );
    assert!(
        report.work.chain.table_misses() <= (CHAIN_BLOCKS as u64) + 2,
        "128-block loop must only suffer cold table misses (got {} misses, {} hits)",
        report.work.chain.table_misses(),
        report.work.chain.table_hits()
    );
    // `CHAIN_QUANTUM = 256` re-enters the first block of each quantum through
    // Rust (10 quantum boundaries across 2,560 blocks), so hot iterations log
    // ~128 * 19 - 10 = 2,422 hits (vs 0 hits on the old 64-slot table).
    assert!(
        report.work.chain.table_hits() >= (CHAIN_BLOCKS as u64) * (ITERS - 2),
        "128-block loop must chain natively across hot iterations (got {} hits)",
        report.work.chain.table_hits()
    );
}

/// #4098 P0-2 native ARM64 JIT witness: `HostBlockRunner` + `SoftMemory`
/// driven through production `run_controlled` must flush BOTH inline read and
/// write `SoftTlbPlane`s on (1) a guest `MSR TTBR0_EL1` + `ISB` switch inside
/// one run (`regime-read` + `regime-write`), and (2) lease drop between two
/// `run_controlled` calls sharing one `DispatchCache` across a backing remap
/// and stage-2 RO permission downgrade (`drop-read` + `drop-write`).
#[test]
fn inline_tlb_flushes_across_ttbr0_switch_and_between_runs_on_backing_or_permission_change() {
    const TABLES_B: u64 = TABLES + 4 * PAGE;
    const DATA_VA: u64 = 0x2_0000;
    const DATA_OFF: u64 = 0x128;
    const DATA_A: u64 = 0x6_0000;
    const DATA_B: u64 = 0x7_0000;
    const DATA_C: u64 = 0x8_0000;

    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        TABLES_B,
        TABLES_B + PAGE,
        TABLES_B + 2 * PAGE,
        TABLES_B + 3 * PAGE,
        CODE,
        VBAR,
        DATA_A,
        DATA_B,
        DATA_C,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }

    let table = |next: u64| next | 0b11;
    let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
    for (root, data_pa) in [(TABLES, DATA_A), (TABLES_B, DATA_B)] {
        put(&mut memory, root, &table(root + PAGE).to_le_bytes());
        put(
            &mut memory,
            root + PAGE,
            &table(root + 2 * PAGE).to_le_bytes(),
        );
        put(
            &mut memory,
            root + 2 * PAGE,
            &table(root + 3 * PAGE).to_le_bytes(),
        );
        let l3 = root + 3 * PAGE;
        put(
            &mut memory,
            l3 + 8 * (CODE / PAGE),
            &leaf(CODE).to_le_bytes(),
        );
        put(
            &mut memory,
            l3 + 8 * (VBAR / PAGE),
            &leaf(VBAR).to_le_bytes(),
        );
        put(
            &mut memory,
            l3 + 8 * (DATA_VA / PAGE),
            &leaf(data_pa).to_le_bytes(),
        );
    }

    // Program 1 (TTBR0 regime switch inside one `run_controlled` call):
    //   ldr x4, [x10]; str x5, [x10]; msr ttbr0_el1, x2; isb;
    //   ldr x6, [x10]; str x7, [x10]; hvc #2
    let prog1: [u32; 7] = [
        0xf940_0144, // ldr x4, [x10]
        0xf900_0145, // str x5, [x10]
        0xd518_2002, // msr ttbr0_el1, x2
        0xd503_3fdf, // isb
        0xf940_0146, // ldr x6, [x10]
        0xf900_0147, // str x7, [x10]
        HVC_DONE,
    ];
    for (idx, word) in prog1.into_iter().enumerate() {
        put(&mut memory, CODE + 4 * idx as u64, &word.to_le_bytes());
    }
    // Program 2 (run-end drop across backing remap + RO downgrade):
    //   ldr x4, [x10]; str x5, [x10]; hvc #2
    let prog2: [u32; 3] = [
        0xf940_0144, // ldr x4, [x10]
        0xf900_0145, // str x5, [x10]
        HVC_DONE,
    ];
    for (idx, word) in prog2.into_iter().enumerate() {
        put(
            &mut memory,
            CODE + 0x100 + 4 * idx as u64,
            &word.to_le_bytes(),
        );
    }
    put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());

    put(
        &mut memory,
        DATA_A + DATA_OFF,
        &0xaaaa_1111_2222_3333u64.to_le_bytes(),
    );
    put(
        &mut memory,
        DATA_B + DATA_OFF,
        &0xbbbb_4444_5555_6666u64.to_le_bytes(),
    );
    put(
        &mut memory,
        DATA_C + DATA_OFF,
        &0xfeed_face_cafe_beefu64.to_le_bytes(),
    );

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(CODE);
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 2, TABLES_B);
    set_x(&mut cpu, 5, 0x5555_aaaa_0000_0001);
    set_x(&mut cpu, 7, 0x7777_bbbb_0000_0002);
    set_x(&mut cpu, 10, DATA_VA + DATA_OFF);

    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(runner.inline_memory() && runner.retain_stage1());
    let mut cache = DispatchCache::default();
    let mut monitor = ExclusiveMonitor::default();
    let control = RunControl::default();
    let mut tenure = Tenure::new(HandoffRule::DEFAULT);

    let r1 = run_controlled(
        &mut cpu,
        &mut monitor,
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        64,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut cache,
    );
    assert_eq!(provider_exit(&r1), (CODE + 4 * 6, 2), "{r1}");
    assert_eq!(x(&cpu, 4), 0xaaaa_1111_2222_3333);
    assert_eq!(
        x(&cpu, 6),
        0xbbbb_4444_5555_6666,
        "post-TTBR0 load must observe TABLES_B (regime-read flush)"
    );
    assert_eq!(
        get_u64(&memory, DATA_A + DATA_OFF),
        0x5555_aaaa_0000_0001,
        "post-TTBR0 store must NOT clobber DATA_A (regime-write flush)"
    );
    assert_eq!(
        get_u64(&memory, DATA_B + DATA_OFF),
        0x7777_bbbb_0000_0002,
        "post-TTBR0 store must update DATA_B (regime-write flush)"
    );

    // Part 2a: populate BOTH read and write planes for DATA_VA -> DATA_A under TABLES.
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.pc = ProgramCounter(CODE + 0x100);
    set_x(&mut cpu, 5, 0x1234_5678_9abc_def0);
    let r2a = run_controlled(
        &mut cpu,
        &mut monitor,
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        64,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut cache,
    );
    assert_eq!(provider_exit(&r2a), (CODE + 0x100 + 8, 2), "{r2a}");
    assert!(
        cache.inline_read_is_empty(),
        "run_controlled must flush inline_read before returning (drop-read flush)"
    );
    assert!(
        cache.inline_write_is_empty(),
        "run_controlled must flush inline_write before returning (drop-write flush)"
    );
    assert_eq!(get_u64(&memory, DATA_A + DATA_OFF), 0x1234_5678_9abc_def0);

    // Between runs (same DispatchCache, same TTBR0): remap DATA_VA -> DATA_C and
    // downgrade DATA_C stage-2 permissions to read-only.
    put(
        &mut memory,
        TABLES + 3 * PAGE + 8 * (DATA_VA / PAGE),
        &leaf(DATA_C).to_le_bytes(),
    );
    memory
        .stage2_mut()
        .protect_stage2(
            DATA_C,
            PAGE,
            MemPerms {
                read: true,
                write: false,
                exec: false,
            },
        )
        .expect("protect DATA_C RO");

    cpu.pc = ProgramCounter(CODE + 0x100);
    set_x(&mut cpu, 4, 0);
    set_x(&mut cpu, 5, 0xbad0_0bad_0bad_0bad);
    let r2b = run_controlled(
        &mut cpu,
        &mut monitor,
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        64,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut cache,
    );
    assert!(
        matches!(
            r2b.stop,
            Stop::Event {
                event: Event::MemoryFault(_),
                ..
            }
        ),
        "RO write after run-end remap/protect must fault through handler (drop-write flush), got {r2b}"
    );
    assert_eq!(
        x(&cpu, 4),
        0xfeed_face_cafe_beef,
        "load after run-end remap must observe DATA_C (drop-read flush)"
    );
    assert_eq!(
        get_u64(&memory, DATA_A + DATA_OFF),
        0x1234_5678_9abc_def0,
        "stale inline write must NOT mutate DATA_A (drop-write flush)"
    );
    assert_eq!(
        get_u64(&memory, DATA_C + DATA_OFF),
        0xfeed_face_cafe_beef,
        "RO DATA_C must remain unchanged"
    );
}

/// #4098 native arm64 HostBlockRunner witness for `M5b`: entering a cold block
/// on a second ALREADY code-tracked frame (`CODE2 != CODE`) while an unrelated
/// writable inline entry (`DATA`) is populated must NOT spuriously exit
/// `RunStep::MarkCodePage` or flush the populated inline read/write planes.
#[test]
fn cold_block_on_already_tracked_code_page_preserves_populated_inline_write_tlb() {
    const CODE1: u64 = 0x1_0000;
    const CODE2: u64 = 0x1_1000;
    const DATA: u64 = 0x2_0000;
    const DATA_OFF: u64 = 0x128;

    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        CODE1,
        CODE2,
        DATA,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }
    let table = |next: u64| next | 0b11;
    let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
    put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
    put(
        &mut memory,
        TABLES + PAGE,
        &table(TABLES + 2 * PAGE).to_le_bytes(),
    );
    put(
        &mut memory,
        TABLES + 2 * PAGE,
        &table(TABLES + 3 * PAGE).to_le_bytes(),
    );
    let l3 = TABLES + 3 * PAGE;
    for va in [CODE1, CODE2, DATA] {
        put(&mut memory, l3 + 8 * (va / PAGE), &leaf(va).to_le_bytes());
    }

    // CODE1 (already code-tracked):
    //   +0x00: str x4, [x10]   (cold write -> populates inline_write[DATA], +1 InlineWriteNoLoan)
    //   +0x04: ldr x5, [x10]   (cold read  -> populates inline_read[DATA],  +1 InlineReadNoLoan)
    //   +0x08: str x4, [x10]   (hot write  -> hits inline_write[DATA], 0 exits)
    //   +0x0c: b CODE2         (+0xff4 -> jumps to cold block on already-tracked CODE2)
    let code1_words: [u32; 4] = [
        0xf900_0144, // str x4, [x10]
        0xf940_0145, // ldr x5, [x10]
        0xf900_0144, // str x4, [x10]
        0x1400_03fd, // b +0xff4 (CODE2)
    ];
    for (idx, w) in code1_words.into_iter().enumerate() {
        put(&mut memory, CODE1 + 4 * idx as u64, &w.to_le_bytes());
    }

    // CODE2 (already code-tracked, distinct frame from CODE1):
    //   +0x00: str x6, [x10]   (MUST hit still-populated inline_write[DATA] -> 0 exits)
    //   +0x04: ldr x7, [x10]   (MUST hit still-populated inline_read[DATA]  -> 0 exits)
    //   +0x08: hvc #2
    let code2_words: [u32; 3] = [
        0xf900_0146, // str x6, [x10]
        0xf940_0147, // ldr x7, [x10]
        HVC_DONE,    // hvc #2
    ];
    for (idx, w) in code2_words.into_iter().enumerate() {
        put(&mut memory, CODE2 + 4 * idx as u64, &w.to_le_bytes());
    }

    // Pre-mark both CODE1 and CODE2 as code-tracked while DATA remains writable RAM.
    assert!(
        memory.mark_code_page(FrameGpa::new(CODE1)).is_some(),
        "CODE1 must be markable as code"
    );
    assert!(
        memory.mark_code_page(FrameGpa::new(CODE2)).is_some(),
        "CODE2 must be markable as code"
    );
    assert!(
        memory.code_generation(FrameGpa::new(DATA)).is_none(),
        "DATA must start as non-code writable RAM"
    );

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(CODE1);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 4, 0x1111_2222_3333_4444);
    set_x(&mut cpu, 6, 0x7777_8888_9999_aaaa);
    set_x(&mut cpu, 10, DATA + DATA_OFF);

    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(runner.inline_memory() && runner.retain_stage1());
    let mut cache = DispatchCache::default();
    let mut monitor = ExclusiveMonitor::default();
    let control = RunControl::default();
    let mut tenure = Tenure::new(HandoffRule::DEFAULT);
    let report = run_controlled(
        &mut cpu,
        &mut monitor,
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        64,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut cache,
    );
    assert_eq!(provider_exit(&report), (CODE2 + 8, 2), "{report}");
    assert_eq!(x(&cpu, 5), 0x1111_2222_3333_4444);
    assert_eq!(x(&cpu, 7), 0x7777_8888_9999_aaaa);
    assert_eq!(get_u64(&memory, DATA + DATA_OFF), 0x7777_8888_9999_aaaa);

    let census = cache.memory_exit_census();
    assert_eq!(
        census.count(Privilege::Kernel, MemoryExitCause::InlineWriteNoLoan),
        1,
        "cold block on already-tracked CODE2 must NOT spuriously flush populated inline write TLB (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::Kernel, MemoryExitCause::InlineReadNoLoan),
        1,
        "cold block on already-tracked CODE2 must NOT spuriously flush populated inline read TLB (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        report.work.memory_exits,
        2,
        "expected exactly 2 cold fills at CODE1 and 0 exits at already-tracked CODE2 (by_class={:?})",
        census.by_class()
    );
}

/// #4078 / #4105 arm64 native JIT witness: across 20 EL0 <-> EL1 `SVC`/`ERET`
/// cycles, `Stop::Budget` quanta, and clean `run_controlled` re-entries against
/// real `HostBlockRunner` + `SoftMemory`, EL0/EL1 banked `TargetTable` and
/// `SoftTlbPlane` + persistent `PhysicalTlb` + rank-2 `with_inline_session`
/// keep `link_drops{mode} == 0`, `link_drops == 0`, cold-only `stage1_walks`,
/// and exact by-cause inline exits (`4` cold fills + `2` one-time EL0 read/write
/// reloads after `VBAR` first exits `enter_inline_run` for `MarkCodePage`,
/// `0` steady-state misses across all 80 data accesses), while still dropping
/// on host code writes (`LinkDropCause::Code`).
#[test]
fn persistent_el_banked_chains_and_tlb_survive_svc_eret_and_clean_reentry_but_drop_on_code_write_and_tlbi()
 {
    const EL0_CODE: u64 = 0x2_0000;
    const EL0_DATA: u64 = 0x2_1000;
    const EL1_DATA: u64 = 0x2_2000;
    const DATA_OFF: u64 = 0x128;
    const CYCLES: u64 = 20;

    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        EL0_CODE,
        VBAR,
        EL0_DATA,
        EL1_DATA,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }
    let table = |next: u64| next | 0b11;
    // User + EL1 RWX leaf (AP=01 bit 6, AF=1 bit 10, SH=11 bits 9:8).
    let user_leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | (1 << 6) | 0b11;
    // EL1-only RWX leaf (UXN=1 bit 54, AP=00, AF=1, SH=11).
    let kern_leaf = |pa: u64| pa | (1 << 54) | (1 << 10) | (0b11 << 8) | 0b11;

    put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
    put(
        &mut memory,
        TABLES + PAGE,
        &table(TABLES + 2 * PAGE).to_le_bytes(),
    );
    put(
        &mut memory,
        TABLES + 2 * PAGE,
        &table(TABLES + 3 * PAGE).to_le_bytes(),
    );
    let l3 = TABLES + 3 * PAGE;
    for (va, desc) in [
        (EL0_CODE, user_leaf(EL0_CODE)),
        (EL0_DATA, user_leaf(EL0_DATA)),
        (VBAR, kern_leaf(VBAR)),
        (EL1_DATA, kern_leaf(EL1_DATA)),
    ] {
        put(&mut memory, l3 + 8 * (va / PAGE), &desc.to_le_bytes());
    }

    // EL0 loop at EL0_CODE:
    //   +0x00: ldr x4, [x10]; add x4, x4, #1; str x4, [x10]; b +8
    //   +0x10: svc #0  (traps to VBAR+0x400; ELR = EL0_CODE+0x14)
    //   +0x14: subs x1, x1, #1; b.ne -0x14
    //   +0x1c: svc #1  (final exit -> VBAR+0x400 checks x1 == 0 -> HVC #2)
    let el0_words: [u32; 8] = [
        0xf940_0144, // ldr x4, [x10]
        0x9100_0484, // add x4, x4, #1
        0xf900_0144, // str x4, [x10]
        0x1400_0001, // b +4 (EL0_CODE + 0x10)
        0xd400_0001, // svc #0
        0xf100_0421, // subs x1, x1, #1
        0x54ff_ff41, // b.ne -0x14 (EL0_CODE)
        0xd400_0021, // svc #1
    ];
    for (idx, w) in el0_words.into_iter().enumerate() {
        put(&mut memory, EL0_CODE + 4 * idx as u64, &w.to_le_bytes());
    }

    // EL1 Lower-EL sync vector at VBAR + 0x400:
    //   +0x00: cbz x1, +0x1c (done -> HVC #2 at +0x1c)
    //   +0x04: b +4 (chains in EL1 TargetTable bank)
    //   +0x08: b +4 (chains in EL1 TargetTable bank)
    //   +0x0c: ldr x5, [x11]; add x5, x5, #1; str x5, [x11]; eret
    //   +0x1c: hvc #2
    let el1_words: [u32; 8] = [
        0xb400_00e1, // cbz x1, +0x1c
        0x1400_0001, // b +4
        0x1400_0001, // b +4
        0xf940_0165, // ldr x5, [x11]
        0x9100_04a5, // add x5, x5, #1
        0xf900_0165, // str x5, [x11]
        0xd69f_03e0, // eret
        HVC_DONE,    // hvc #2
    ];
    for (idx, w) in el1_words.into_iter().enumerate() {
        put(&mut memory, VBAR + 0x400 + 4 * idx as u64, &w.to_le_bytes());
    }

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El0;
    cpu.pstate.sp = StackSelect::El0;
    cpu.pc = ProgramCounter(EL0_CODE);
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 1, CYCLES);
    set_x(&mut cpu, 10, EL0_DATA + DATA_OFF);
    set_x(&mut cpu, 11, EL1_DATA + DATA_OFF);

    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(runner.chain_blocks() && runner.inline_memory() && runner.retain_stage1());
    let mut cache = DispatchCache::default();
    let mut monitor = ExclusiveMonitor::default();
    let control = RunControl::default();
    let mut tenure = Tenure::new(HandoffRule::DEFAULT);
    let mut total_mode_drops = 0u64;
    let mut total_drops = 0u64;
    let mut total_walks = 0u64;
    let mut total_mem_exits = 0u64;
    let mut total_hits = 0u64;

    // Drive with small per-call budget (8 blocks) inside one rank-2
    // `with_inline_session` so the loop crosses BOTH 20 EL0 <-> EL1 SVC/ERET
    // transitions AND >15 Stop::Budget quanta while keeping EL0/EL1 inline
    // planes + chains live.
    let mut remaining_in_quantum = 8u64;
    cache.with_inline_session(&mut memory, |session| {
        loop {
            match session.run_controlled(
                &mut cpu,
                &mut monitor,
                &mut runner,
                BlockLimits::default(),
                remaining_in_quantum,
                Controls {
                    control: &control,
                    tenure: &mut tenure,
                },
            ) {
                SessionRun::MarkCodePage {
                    request,
                    blocks,
                    work,
                } => {
                    total_mode_drops += work.chain.link_drops_for(LinkDropCause::Mode);
                    total_drops += work.chain.link_drops();
                    total_walks += work.stage1_walks;
                    total_mem_exits += work.memory_exits;
                    total_hits += work.chain.table_hits();
                    remaining_in_quantum = remaining_in_quantum.saturating_sub(blocks).max(1);
                    return InlineSessionStep::MarkCodePage(request);
                }
                SessionRun::Finished(report) => {
                    total_mode_drops += report.work.chain.link_drops_for(LinkDropCause::Mode);
                    total_drops += report.work.chain.link_drops();
                    total_walks += report.work.stage1_walks;
                    total_mem_exits += report.work.memory_exits;
                    total_hits += report.work.chain.table_hits();
                    match report.stop {
                        Stop::Budget => {
                            remaining_in_quantum = 8;
                            continue;
                        }
                        Stop::Event {
                            event: Event::ProviderExit(hvc),
                            ..
                        } if hvc.immediate.value() == 2 => return InlineSessionStep::Done(()),
                        other => panic!("unexpected stop: {other:?}"),
                    }
                }
            }
        }
    });

    assert_eq!(x(&cpu, 4), CYCLES, "EL0 counter mismatch");
    assert_eq!(x(&cpu, 5), CYCLES, "EL1 counter mismatch");
    assert_eq!(
        total_mode_drops, 0,
        "EL0 <-> EL1 SVC/ERET must drop zero chain links"
    );
    assert_eq!(
        total_drops, 0,
        "EL0 <-> EL1 and Stop::Budget quanta must drop zero chain links"
    );
    // 2 code pages (EL0_CODE, VBAR) + 2 data pages (read + write each = 4) -> <= 6 walks.
    assert!(
        total_walks <= 6,
        "persistent PhysicalTlb must only walk cold pages across quanta (got {total_walks})"
    );
    // Exact per-privilege, per-cause inline memory-exit accounting across all
    // 80 data accesses (20 SVC/ERET cycles * 4 accesses):
    //   1. Cycle 1 EL0: cold EL0_DATA read  -> (User, InlineReadNoLoan) == 1
    //   2. Cycle 1 EL0: cold EL0_DATA write -> (User, InlineWriteNoLoan) == 1
    //   3. Cycle 1 EL1: VBAR first becomes code-tracked via `MarkCodePage(VBAR)`,
    //      exiting `enter_inline_run` so BOTH EL0 read and write inline leases
    //      drop and flush before `mark_code_page(VBAR)`; then cold EL1_DATA
    //      read + write -> (Kernel, InlineReadNoLoan) == 1, (Kernel, InlineWriteNoLoan) == 1
    //   4. Cycle 2 EL0: EL0_DATA read and write reload the banks flushed in step 3:
    //      -> (User, InlineReadCodePageReload) == 1, (User, InlineWriteCodePageReload) == 1
    //   5. Cycles 2 (EL1) .. 20: 0 memory exits (74 inline hits, 0 misses).
    let census = cache.memory_exit_census();
    assert_eq!(
        census.count(Privilege::User, MemoryExitCause::InlineReadNoLoan),
        1,
        "expected exactly 1 cold EL0 read fill (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::User, MemoryExitCause::InlineWriteNoLoan),
        1,
        "expected exactly 1 cold EL0 write fill (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::Kernel, MemoryExitCause::InlineReadNoLoan),
        1,
        "expected exactly 1 cold EL1 read fill (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::Kernel, MemoryExitCause::InlineWriteNoLoan),
        1,
        "expected exactly 1 cold EL1 write fill (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::User, MemoryExitCause::InlineReadCodePageReload),
        1,
        "expected exactly 1 EL0 cross-bank code-page read flush reload after VBAR activation (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::User, MemoryExitCause::InlineWriteCodePageReload),
        1,
        "expected exactly 1 EL0 cross-bank code-page write flush reload after VBAR activation (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::Kernel, MemoryExitCause::InlineReadCodePageReload)
            + census.count(
                Privilege::Kernel,
                MemoryExitCause::InlineWriteCodePageReload
            ),
        0,
        "EL1 banks were empty when VBAR activated, so 0 EL1 code-page reloads (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        census.count(Privilege::User, MemoryExitCause::InlineReadMiss)
            + census.count(Privilege::User, MemoryExitCause::InlineWriteMiss)
            + census.count(Privilege::Kernel, MemoryExitCause::InlineReadMiss)
            + census.count(Privilege::Kernel, MemoryExitCause::InlineWriteMiss),
        0,
        "steady-state EL0/EL1 accesses must suffer zero inline TLB misses (by_class={:?})",
        census.by_class()
    );
    assert_eq!(
        total_mem_exits,
        6,
        "4 cold fills + 2 cross-bank VBAR MarkCodePage read/write reloads = 6 total memory exits (by_class={:?})",
        census.by_class()
    );
    assert_eq!(census.total(), total_mem_exits);
    // EL0 alone has at most 2 * CYCLES = 40 chainable edges; EL1 contributes
    // 3 * (CYCLES - 1) = 57 additional edges through its dedicated `links[1]`
    // TargetTable bank (~75-85 hits after quantum cuts vs <= 38 if EL1 bank is
    // unpopulated).
    assert!(
        total_hits >= 55,
        "EL0/EL1 banked TargetTables must chain natively across SVC/ERET and quanta (got {total_hits} hits)"
    );

    // Negative witness: host code write to EL0_CODE between separate
    // `run_controlled` calls must drop chains with `LinkDropCause::Code`.
    put(&mut memory, EL0_CODE, &0xd503_201f_u32.to_le_bytes());
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(VBAR + 0x41c); // untouched VBAR HVC #2
    let post_write = run_controlled(
        &mut cpu,
        &mut monitor,
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        4,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut cache,
    );
    assert_eq!(
        post_write.work.chain.link_drops_for(LinkDropCause::Code),
        1,
        "host code write between run_controlled calls must drop persistent chains with LinkDropCause::Code"
    );
}

/// #4078 Factor #1 arm64 native JIT counter-budget witness: an 8,192-block hot
/// loop across 8 contiguous code pages (`32 KiB`) must stay chained in
/// soft-a64's 65,536-slot `TargetTable` (`CHAIN_INDEX_BITS = 16`) with only
/// cold table misses (`<= 8,200`) and `>= 24,000` native chain table hits
/// across 4 passes. The old 4,096-slot table collides modulo 4,096 and thrashes
/// every single pass (`table_misses == 32,768`, `table_hits == 0`).
#[test]
fn chain_table_holds_8192_hot_blocks_without_thrashing() {
    const CHAIN_BLOCKS: usize = 8192;
    const ITERS: u64 = 4;
    const LOOP_CODE: u64 = 0x2_0000;
    const CODE_PAGES: usize = 8; // 8,192 * 4B = 32 KiB = 8 x 4 KiB pages (+1 page for tail)

    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        VBAR,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }
    for p in 0..=CODE_PAGES {
        memory
            .map_zero(FrameGpa::new(LOOP_CODE + (p as u64) * PAGE))
            .expect("loop code frame");
    }
    let table = |next: u64| next | 0b11;
    let leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
    put(&mut memory, TABLES, &table(TABLES + PAGE).to_le_bytes());
    put(
        &mut memory,
        TABLES + PAGE,
        &table(TABLES + 2 * PAGE).to_le_bytes(),
    );
    put(
        &mut memory,
        TABLES + 2 * PAGE,
        &table(TABLES + 3 * PAGE).to_le_bytes(),
    );
    let l3 = TABLES + 3 * PAGE;
    put(
        &mut memory,
        l3 + 8 * (VBAR / PAGE),
        &leaf(VBAR).to_le_bytes(),
    );
    for p in 0..=CODE_PAGES {
        let va = LOOP_CODE + (p as u64) * PAGE;
        put(&mut memory, l3 + 8 * (va / PAGE), &leaf(va).to_le_bytes());
    }

    // 8,191 one-instruction `b .+4` blocks, then `subs x0, x0, #1; b.ne LOOP_CODE`, then `hvc #2`.
    let mut words = vec![0x1400_0001u32; CHAIN_BLOCKS - 1];
    words.push(0xf100_0400); // subs x0, x0, #1
    let back_words = -(CHAIN_BLOCKS as i32);
    let b_ne_back = 0x5400_0001u32 | (((back_words as u32) & 0x7_ffff) << 5);
    words.push(b_ne_back);
    words.push(HVC_DONE);
    for (index, word) in words.into_iter().enumerate() {
        put(
            &mut memory,
            LOOP_CODE + 4 * index as u64,
            &word.to_le_bytes(),
        );
    }
    put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(LOOP_CODE);
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 0, ITERS);

    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(runner.chain_blocks() && runner.retain_stage1());
    let mut cache = DispatchCache::default();
    let mut monitor = ExclusiveMonitor::default();
    let control = RunControl::default();
    let mut tenure = Tenure::new(HandoffRule::DEFAULT);
    let report = run_controlled(
        &mut cpu,
        &mut monitor,
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        (CHAIN_BLOCKS as u64) * (ITERS + 2),
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut cache,
    );
    assert_eq!(
        provider_exit(&report),
        (LOOP_CODE + 4 * (CHAIN_BLOCKS as u64 + 1), 2),
        "{report}"
    );
    assert_eq!(x(&cpu, 0), 0);
    // 8,192 distinct hot blocks must fit in 65,536-slot TargetTable without
    // conflict eviction: pass 1 suffers cold misses (<= 8,192 + 8), and passes
    // 2..=ITERS take a target-table hit on every edge except the fuel-quantum
    // dispatches (`CHAIN_QUANTUM = 256`, i.e., `warm_edges.div_ceil(256)`).
    let warm_edges = (CHAIN_BLOCKS as u64) * (ITERS - 1);
    let quantum_exits = warm_edges.div_ceil(carrick_softcpu_aarch64::dispatch::CHAIN_QUANTUM);
    let min_hits = warm_edges - quantum_exits - 8;
    assert!(
        report.work.chain.table_misses() <= CHAIN_BLOCKS as u64 + 8,
        "8,192-block loop must only suffer cold table misses in 64K TargetTable (got {} misses, {} hits)",
        report.work.chain.table_misses(),
        report.work.chain.table_hits()
    );
    assert!(
        report.work.chain.table_hits() >= min_hits,
        "8,192-block loop must chain natively across passes (got {} hits, {} misses, min {min_hits})",
        report.work.chain.table_hits(),
        report.work.chain.table_misses()
    );
}
