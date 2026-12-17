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
    // Hot iterations chain natively on every edge (vs 0 hits on the old
    // 64-slot table); `chain_table_holds_8192_hot_blocks_without_thrashing`
    // pins the exact warm-edge count.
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
    // 2..=ITERS take a target-table hit on every edge. With the monitor closed
    // a launch is bounded by the run budget and the tenure quantum, not by
    // `CHAIN_QUANTUM` (#4171), so the warm passes run in one launch and no
    // edge returns to the dispatcher for the chain quantum.
    let warm_edges = (CHAIN_BLOCKS as u64) * (ITERS - 1);
    let min_hits = warm_edges - 8;
    assert_eq!(
        report.work.quantum_exits, 0,
        "no closed-monitor launch ends at the chain quantum: {report}"
    );
    assert!(
        report.work.dispatches <= CHAIN_BLOCKS as u64 + 8,
        "only the cold pass and the `hvc` dispatch (got {} dispatches)",
        report.work.dispatches
    );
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnalignedPage2Mode {
    Unmapped,
    MappedRw,
    MappedRo,
}

const UNALIGNED_DEV_VA: u64 = 0x1_4000;
const UNALIGNED_DEV_PA: u64 = 0x6_4000;
const UNALIGNED_SENTINEL_BYTE: u8 = 0x5a;

fn make_unaligned_stage1(page2: UnalignedPage2Mode) -> SoftMemory {
    let mut memory = SoftMemory::new().expect("physical inventory");
    for pa in [
        TABLES,
        TABLES + PAGE,
        TABLES + 2 * PAGE,
        TABLES + 3 * PAGE,
        CODE,
        VBAR,
        UNALIGNED_DEV_PA,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }
    if page2 != UnalignedPage2Mode::Unmapped {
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
    // AttrIndx 0 = Normal WB (0xff), AttrIndx 1 = Device-nGnRnE (0x00).
    // AP[2:1] = 0b00 (EL1 RW), 0b10 (EL1 RO).
    let leaf_normal = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
    let leaf_normal_ro = |pa: u64| pa | (1 << 10) | (0b11 << 8) | (0b10 << 6) | 0b11;
    let leaf_device = |pa: u64| pa | (1 << 10) | (1 << 2) | 0b11;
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
        (CODE, leaf_normal(CODE)),
        (VBAR, leaf_normal(VBAR)),
        (PAGE1_VA, leaf_normal(PAGE1_PA)),
        (UNALIGNED_DEV_VA, leaf_device(UNALIGNED_DEV_PA)),
    ] {
        put(&mut memory, l3 + 8 * (va / PAGE), &desc.to_le_bytes());
    }
    match page2 {
        UnalignedPage2Mode::Unmapped => {}
        UnalignedPage2Mode::MappedRw => {
            put(
                &mut memory,
                l3 + 8 * (PAGE2_VA / PAGE),
                &leaf_normal(PAGE2_PA).to_le_bytes(),
            );
        }
        UnalignedPage2Mode::MappedRo => {
            put(
                &mut memory,
                l3 + 8 * (PAGE2_VA / PAGE),
                &leaf_normal_ro(PAGE2_PA).to_le_bytes(),
            );
        }
    }
    put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());
    put(&mut memory, PAGE1_PA, &[FILL1; PAGE as usize]);
    put(&mut memory, PAGE2_PA, &[FILL2; PAGE as usize]);
    put(
        &mut memory,
        UNALIGNED_DEV_PA,
        &[UNALIGNED_SENTINEL_BYTE; PAGE as usize],
    );
    memory
}

fn make_unaligned_cpu(sctlr: u64, mair: u64) -> CpuState {
    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(CODE);
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(mair);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(TABLES);
    cpu.el1.sctlr = Sctlr(sctlr);
    cpu
}

/// #4078 Rank #1a arm64 native JIT witness:
/// 1. Unaligned same-page `Scalar` (2/4/8B, with pre/post-index writeback) and
///    `Pair` (8/16B) loads/stores execute inline when `SCTLR_EL1.A == 0` on
///    Normal memory, preserving NZCV and taking only cold misses (`<= 2`).
/// 2. `SCTLR_EL1.A == 1` still raises synchronous `Alignment` faults on
///    already-warmed Normal RAM with memory and writeback unchanged.
/// 3. **Normal memory only:** Device pages (`MAIR` `attr & 0xf0 == 0`) — both
///    statically mapped and live-remapped via `MSR MAIR_EL1` — NEVER enter
///    `SoftTlbPlane` and ALWAYS raise `Alignment` faults on unaligned accesses
///    and `DC ZVA` even when `SCTLR_EL1.A == 0`.
/// 4. **Exclusives & atomics** (`LDAR`, `STLR`, `LDXR`, `LDAXR`, `STXR`,
///    `LDADD`) ALWAYS raise `Alignment` faults on warmed Normal RAM even when
///    `SCTLR_EL1.A == 0`.
/// 5. **Never split page-crossing accesses:** unaligned cross-page `Scalar`
///    (2/4/8B) and `Pair` (8/16B) on warmed Page 1 cross cleanly onto a mapped
///    non-adjacent Page 2, and fault cleanly with zero partial write and zero
///    writeback when Page 2 is unmapped (L3 Translation fault).
#[test]
fn unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split() {
    const DEV_VA: u64 = UNALIGNED_DEV_VA;
    const DEV_PA: u64 = UNALIGNED_DEV_PA;
    const ITERS: u64 = 500;
    const TEST_NZCV: u64 = 0xb000_0000; // N=1, Z=0, C=1, V=1
    const SENTINEL_U64: u64 = 0x5a5a_5a5a_5a5a_5a5a;

    use UnalignedPage2Mode as Page2Mode;
    let b_ne = |back_words: i32| 0x5400_0001u32 | (((back_words as u32) & 0x7_ffff) << 5);
    let make_stage1 = make_unaligned_stage1;
    let make_cpu = make_unaligned_cpu;

    // --- Part A: SCTLR_EL1.A == 0 on Normal RAM runs 500 unaligned same-page loops inline ---
    {
        let mut memory = make_stage1(Page2Mode::Unmapped);
        let mut cpu = make_cpu(SCTLR_EL1_BOOTSTRAP & !(1 << 1), MAIR_EL1_BOOTSTRAP);
        // Loop body:
        //   0: msr nzcv, x10
        //   1: strh w1, [x0]          (+1)
        //   2: ldrh w4, [x0]
        //   3: str  w1, [x14]         (+3)
        //   4: ldr  w15, [x14]
        //   5: str  x1, [x3, #8]!     (pre-index writeback on unaligned +5 -> +13)
        //   6: ldr  x16, [x3], #-8    (post-index writeback back to +5)
        //   7: stp  x1, x2, [x5]      (unaligned +33 pair store)
        //   8: ldp  x6, x8, [x5]      (unaligned +33 pair load)
        //   9: mrs  x11, nzcv
        //  10: subs x12, x12, #1
        //  11: b.ne -11
        //  12: hvc #2
        let words = [
            0xd51b_420a, // msr nzcv, x10
            0x7900_0001, // strh w1, [x0]
            0x7940_0004, // ldrh w4, [x0]
            0xb900_01c1, // str w1, [x14]
            0xb940_01cf, // ldr w15, [x14]
            0xf800_8c61, // str x1, [x3, #8]!
            0xf85f_8470, // ldr x16, [x3], #-8
            0xa900_08a1, // stp x1, x2, [x5]
            0xa940_20a6, // ldp x6, x8, [x5]
            0xd53b_420b, // mrs x11, nzcv
            0xf100_058c, // subs x12, x12, #1
            b_ne(-11),   // b.ne loop
            HVC_DONE,
        ];
        for (idx, w) in words.into_iter().enumerate() {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        set_x(&mut cpu, 0, PAGE1_VA + 1);
        set_x(&mut cpu, 14, PAGE1_VA + 3);
        set_x(&mut cpu, 3, PAGE1_VA + 5);
        set_x(&mut cpu, 5, PAGE1_VA + 33);
        set_x(&mut cpu, 1, X1);
        set_x(&mut cpu, 2, X2);
        set_x(&mut cpu, 10, TEST_NZCV);
        set_x(&mut cpu, 12, ITERS);

        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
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
            ITERS * 16,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(provider_exit(&report), (CODE + 4 * 12, 2), "{report}");
        assert_eq!(x(&cpu, 12), 0);
        assert_eq!(x(&cpu, 4), X1 & 0xffff, "unaligned LDRH mismatch");
        assert_eq!(x(&cpu, 15), X1 & 0xffff_ffff, "unaligned LDR W mismatch");
        assert_eq!(x(&cpu, 16), X1, "unaligned LDR X writeback mismatch");
        assert_eq!(x(&cpu, 3), PAGE1_VA + 5, "pre/post writeback base mismatch");
        assert_eq!(x(&cpu, 6), X1, "unaligned LDP first mismatch");
        assert_eq!(x(&cpu, 8), X2, "unaligned LDP second mismatch");
        assert_eq!(
            x(&cpu, 11),
            TEST_NZCV,
            "unaligned inline ops must preserve guest NZCV"
        );
        assert_eq!(get_u64(&memory, PAGE1_PA + 13), X1);
        assert_eq!(get_u64(&memory, PAGE1_PA + 33), X1);
        assert_eq!(get_u64(&memory, PAGE1_PA + 41), X2);
        let read_misses = cache
            .memory_exit_census()
            .count(Privilege::Kernel, MemoryExitCause::InlineReadMiss);
        let write_misses = cache
            .memory_exit_census()
            .count(Privilege::Kernel, MemoryExitCause::InlineWriteMiss);
        assert!(
            read_misses <= 2 && write_misses <= 2,
            "unaligned same-page Normal ops with A=0 must hit SoftTlbPlane inline (got inline_read_miss={read_misses}, inline_write_miss={write_misses})"
        );
    }

    // --- Part B: SCTLR_EL1.A == 1 faults on warmed Normal RAM with state unchanged ---
    for (word, write, far_delta, label) in [
        (0xf940_0064u32, false, 0u64, "ldr x4, [x3]"),
        (0xf900_0061u32, true, 0u64, "str x1, [x3]"),
        (0xf800_8c61u32, true, 8u64, "str x1, [x3, #8]!"),
        (0xa940_2066u32, false, 0u64, "ldp x6, x8, [x3]"),
        (0xa900_0861u32, true, 0u64, "stp x1, x2, [x3]"),
    ] {
        let mut memory = make_stage1(Page2Mode::Unmapped);
        let mut cpu = make_cpu(SCTLR_EL1_BOOTSTRAP | (1 << 1), MAIR_EL1_BOOTSTRAP);
        // Warm BOTH read and write SoftTlbPlanes with aligned accesses first!
        for (idx, w) in [STR_X7_X0, LDR_X7_X0, word, HVC_DONE]
            .into_iter()
            .enumerate()
        {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        set_x(&mut cpu, 0, PAGE1_VA);
        set_x(&mut cpu, 7, PRIMER);
        set_x(&mut cpu, 3, PAGE1_VA + 3);
        set_x(&mut cpu, 1, X1);
        set_x(&mut cpu, 2, X2);
        set_x(&mut cpu, 4, PRIMER);
        set_x(&mut cpu, 6, PRIMER);
        set_x(&mut cpu, 8, PRIMER);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = run(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            16,
        );
        assert_eq!(
            provider_exit(&report),
            (VBAR + 0x200, 3),
            "{label} with SCTLR_EL1.A=1 must trap to Alignment vector: {report}"
        );
        assert_eq!(cpu.el1.elr.0, CODE + 8, "{label}: ELR");
        assert_eq!(cpu.el1.far.0, PAGE1_VA + 3 + far_delta, "{label}: FAR");
        assert_eq!(
            cpu.el1.esr.0,
            0x9600_0021 | (u64::from(write) << 6),
            "{label}: ESR must be Alignment abort"
        );
        assert_eq!(x(&cpu, 3), PAGE1_VA + 3, "{label}: writeback must not run");
        assert_eq!(
            page_bytes(&memory, PAGE1_PA, 8, 24),
            vec![FILL1; 24],
            "{label}: RAM must not change"
        );
    }

    // --- Part C1: Device page (MAIR=0x00_ff, AttrIndx=1) warmed with aligned access ---
    for (word, write, label) in [
        (0xf940_0064u32, false, "device ldr x4, [x3]"),
        (0xf900_0061u32, true, "device str x1, [x3]"),
        (0xa940_2066u32, false, "device ldp x6, x8, [x3]"),
        (0xa900_0861u32, true, "device stp x1, x2, [x3]"),
        (0xd50b_7423u32, true, "device dc zva, x3"),
    ] {
        let mut memory = make_stage1(Page2Mode::Unmapped);
        let mut cpu = make_cpu(SCTLR_EL1_BOOTSTRAP & !(1 << 1), 0x00_ff);
        // Warm aligned read & write on DEV_VA first — Device page must NOT enter SoftTlbPlane!
        for (idx, w) in [STR_X7_X0, LDR_X7_X0, word, HVC_DONE]
            .into_iter()
            .enumerate()
        {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        set_x(&mut cpu, 0, DEV_VA);
        set_x(&mut cpu, 7, PRIMER);
        set_x(&mut cpu, 3, DEV_VA + 3);
        set_x(&mut cpu, 1, X1);
        set_x(&mut cpu, 2, X2);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = run(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            16,
        );
        assert_eq!(
            provider_exit(&report),
            (VBAR + 0x200, 3),
            "{label} must fault on Device memory even with A=0: {report}"
        );
        assert_eq!(cpu.el1.far.0, DEV_VA + 3, "{label}: FAR");
        assert_eq!(
            cpu.el1.esr.0,
            0x9600_0021 | (u64::from(write) << 6),
            "{label}: ESR must be Alignment abort"
        );
        assert_eq!(
            get_u64(&memory, DEV_PA + 8),
            SENTINEL_U64,
            "{label}: Device RAM past primer must not be modified"
        );
    }

    // --- Part C2: Live MSR MAIR_EL1 Normal -> Device invalidates warmed SoftTlbPlane ---
    for (word, label) in [
        (0xf900_0061u32, "post-mair str x1, [x3]"),
        (0xd50b_7423u32, "post-mair dc zva, x3"),
    ] {
        let mut memory = make_stage1(Page2Mode::Unmapped);
        let mut cpu = make_cpu(SCTLR_EL1_BOOTSTRAP & !(1 << 1), MAIR_EL1_BOOTSTRAP);
        // Warm PAGE1_VA as Normal RAM (aligned store -> populates INLINE_WRITE_TLB),
        // then `msr mair_el1, x13` (0x00 -> Device!), then retry unaligned store / DC ZVA.
        for (idx, w) in [
            STR_X7_X0,
            0xd518_a20d, // msr mair_el1, x13
            word,
            HVC_DONE,
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        set_x(&mut cpu, 0, PAGE1_VA);
        set_x(&mut cpu, 7, PRIMER);
        set_x(&mut cpu, 13, 0); // remap AttrIndx 0 from Normal (0xff) to Device (0x00)
        set_x(&mut cpu, 3, PAGE1_VA + 19);
        set_x(&mut cpu, 1, X1);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = run(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            16,
        );
        assert_eq!(
            provider_exit(&report),
            (VBAR + 0x200, 3),
            "{label}: MSR MAIR_EL1 Normal->Device must flush stale inline loan and fault: {report}"
        );
        assert_eq!(cpu.el1.far.0, PAGE1_VA + 19, "{label}: FAR");
        assert_eq!(cpu.el1.esr.0, 0x9600_0061, "{label}: ESR Alignment write");
        assert_eq!(
            page_bytes(&memory, PAGE1_PA, 16, 48),
            vec![FILL1; 48],
            "{label}: zero bytes modified after Normal->Device remap"
        );
    }

    // --- Part D: Exclusives & atomics ALWAYS fault on misalignment on warmed Normal RAM ---
    for (word, write, label) in [
        (0xc8df_fc64u32, false, "ldar x4, [x3]"),
        (0xc89f_fc61u32, true, "stlr x1, [x3]"),
        (0xc85f_7c64u32, false, "ldxr x4, [x3]"),
        (0xc85f_fc64u32, false, "ldaxr x4, [x3]"),
        (0xc804_7c61u32, true, "stxr w4, x1, [x3]"),
        (0xf821_0064u32, false, "ldadd x1, x4, [x3]"),
    ] {
        let mut memory = make_stage1(Page2Mode::Unmapped);
        let mut cpu = make_cpu(SCTLR_EL1_BOOTSTRAP & !(1 << 1), MAIR_EL1_BOOTSTRAP);
        // Warm BOTH read and write SoftTlbPlane first!
        for (idx, w) in [STR_X7_X0, LDR_X7_X0, word, HVC_DONE]
            .into_iter()
            .enumerate()
        {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        set_x(&mut cpu, 0, PAGE1_VA);
        set_x(&mut cpu, 7, PRIMER);
        set_x(&mut cpu, 3, PAGE1_VA + 19);
        set_x(&mut cpu, 1, X1);
        set_x(&mut cpu, 4, PRIMER);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = run(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            16,
        );
        assert_eq!(
            provider_exit(&report),
            (VBAR + 0x200, 3),
            "{label} must still fault on misalignment with A=0 on warmed Normal RAM: {report}"
        );
        assert_eq!(cpu.el1.far.0, PAGE1_VA + 19, "{label}: FAR");
        assert_eq!(
            cpu.el1.esr.0,
            0x9600_0021 | (u64::from(write) << 6),
            "{label}: ESR must be Alignment abort"
        );
        assert_eq!(x(&cpu, 4), PRIMER, "{label}: X4 must not change");
        assert_eq!(
            page_bytes(&memory, PAGE1_PA, 16, 16),
            vec![FILL1; 16],
            "{label}: RAM must not change"
        );
    }

    // --- Part E: Unaligned cross-page Scalar (2/4/8B) & Pair (16B) never split ---
    for (word, is_write, start_off, span, wb_delta, label) in [
        (0x7900_0061u32, true, 0xfffu64, 2usize, 0i64, "strh cross"),
        (0x7940_0064u32, false, 0xfffu64, 2usize, 0i64, "ldrh cross"),
        (0xb900_0061u32, true, 0xffdu64, 4usize, 0i64, "str w cross"),
        (0xb940_0064u32, false, 0xffdu64, 4usize, 0i64, "ldr w cross"),
        (0xf900_0061u32, true, 0xffbu64, 8usize, 0i64, "str x cross"),
        (0xf940_0064u32, false, 0xffbu64, 8usize, 0i64, "ldr x cross"),
        (
            0xf800_8c61u32,
            true,
            0xffbu64 - 8,
            8usize,
            8i64,
            "str x pre-index cross",
        ),
        (0xa900_0861u32, true, 0xff3u64, 16usize, 0i64, "stp x cross"),
        (
            0xa900_0861u32,
            true,
            0xff5u64,
            16usize,
            0i64,
            "stp x second-half cross",
        ),
        (
            0xa940_2066u32,
            false,
            0xff3u64,
            16usize,
            0i64,
            "ldp x cross",
        ),
    ] {
        let base_va = PAGE1_VA + start_off;
        let effective_va = base_va.wrapping_add(wb_delta as u64);
        let first_bytes = (PAGE - (effective_va - PAGE1_VA)) as usize;
        let second_bytes = span - first_bytes;

        // E1: Page 2 mapped RW at non-adjacent PAGE2_PA -> exact cross-page read/write!
        {
            let mut memory = make_stage1(Page2Mode::MappedRw);
            let mut cpu = make_cpu(SCTLR_EL1_BOOTSTRAP & !(1 << 1), MAIR_EL1_BOOTSTRAP);
            let primer = if is_write { STR_X7_X0 } else { LDR_X7_X0 };
            for (idx, w) in [primer, word, HVC_DONE].into_iter().enumerate() {
                put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
            }
            set_x(&mut cpu, 0, PAGE1_VA);
            set_x(&mut cpu, 7, PRIMER);
            set_x(&mut cpu, 3, base_va);
            set_x(&mut cpu, 1, X1);
            set_x(&mut cpu, 2, X2);
            let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
            let report = run(
                &mut cpu,
                &mut ExclusiveMonitor::default(),
                &mut memory,
                &mut runner,
                BlockLimits::default(),
                16,
            );
            assert_eq!(provider_exit(&report), (CODE + 8, 2), "{label} mapped");
            assert_eq!(x(&cpu, 3), effective_va, "{label} mapped writeback");
            if is_write {
                let mut expected = Vec::with_capacity(span);
                expected.extend_from_slice(&X1.to_le_bytes()[..span.min(8)]);
                if span == 16 {
                    expected.extend_from_slice(&X2.to_le_bytes());
                }
                assert_eq!(
                    page_bytes(
                        &memory,
                        PAGE1_PA,
                        effective_va - PAGE1_VA,
                        first_bytes as u64
                    ),
                    expected[..first_bytes],
                    "{label}: page 1 cross bytes"
                );
                assert_eq!(
                    page_bytes(&memory, PAGE2_PA, 0, second_bytes as u64),
                    expected[first_bytes..],
                    "{label}: page 2 cross bytes"
                );
            } else {
                let mut raw = vec![FILL1; first_bytes];
                raw.extend(core::iter::repeat_n(FILL2, second_bytes));
                if span == 16 {
                    let lo = u64::from_le_bytes(raw[..8].try_into().unwrap());
                    let hi = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                    assert_eq!(x(&cpu, 6), lo, "{label}: pair lo");
                    assert_eq!(x(&cpu, 8), hi, "{label}: pair hi");
                } else {
                    let mut buf = [0u8; 8];
                    buf[..span].copy_from_slice(&raw);
                    assert_eq!(x(&cpu, 4), u64::from_le_bytes(buf), "{label}: scalar load");
                }
            }
        }

        // E2: Page 2 unmapped -> L3 Translation abort at PAGE2_VA, zero partial write, zero writeback!
        {
            let mut memory = make_stage1(Page2Mode::Unmapped);
            let mut cpu = make_cpu(SCTLR_EL1_BOOTSTRAP & !(1 << 1), MAIR_EL1_BOOTSTRAP);
            let primer = if is_write { STR_X7_X0 } else { LDR_X7_X0 };
            for (idx, w) in [primer, word, HVC_DONE].into_iter().enumerate() {
                put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
            }
            set_x(&mut cpu, 0, PAGE1_VA);
            set_x(&mut cpu, 7, PRIMER);
            set_x(&mut cpu, 3, base_va);
            set_x(&mut cpu, 1, X1);
            set_x(&mut cpu, 2, X2);
            set_x(&mut cpu, 4, PRIMER);
            set_x(&mut cpu, 6, PRIMER);
            set_x(&mut cpu, 8, PRIMER);
            let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
            let report = run(
                &mut cpu,
                &mut ExclusiveMonitor::default(),
                &mut memory,
                &mut runner,
                BlockLimits::default(),
                16,
            );
            assert_eq!(
                provider_exit(&report),
                (VBAR + 0x200, 3),
                "{label} unmapped page 2 must fault: {report}"
            );
            assert_eq!(cpu.el1.far.0, PAGE2_VA, "{label}: FAR must be PAGE2_VA");
            assert_eq!(
                cpu.el1.esr.0,
                0x9600_0007 | (u64::from(is_write) << 6),
                "{label}: ESR must be L3 translation fault"
            );
            assert_eq!(
                x(&cpu, 3),
                base_va,
                "{label}: base/writeback must stay untouched"
            );
            assert_eq!(
                page_bytes(
                    &memory,
                    PAGE1_PA,
                    effective_va - PAGE1_VA,
                    first_bytes as u64
                ),
                vec![FILL1; first_bytes],
                "{label}: page 1 must have zero partial write"
            );
            assert_eq!(
                page_bytes(&memory, PAGE2_PA, 0, 16),
                vec![FILL2; 16],
                "{label}: unmapped page 2 backing untouched"
            );
        }
    }
}

/// #4078 Rank #1a arm64 native JIT witness for cross-page RW->RO permission checks:
/// With Page 1 RW Normal warmed in `INLINE_WRITE_TLB` and Page 2 mapped read-only
/// (`AP_EL1_RO`), every unaligned cross-page scalar/pair store (including `stp x`
/// whose first half is fully on RW Page 1 and second half straddles onto RO Page 2)
/// exits `span_miss` and raises an L3 Permission fault (`ESR=0x9600_004f`,
/// `FAR=PAGE2_VA`) with zero partial write to Page 1, zero write to RO Page 2, and
/// zero writeback; cross-page reads into RO Page 2 succeed.
#[test]
fn unaligned_cross_page_write_into_ro_page_faults_without_partial_write() {
    for (word, is_write, start_off, span, wb_delta, label) in [
        (0x7900_0061u32, true, 0xfffu64, 2usize, 0i64, "strh cross"),
        (0x7940_0064u32, false, 0xfffu64, 2usize, 0i64, "ldrh cross"),
        (0xb900_0061u32, true, 0xffdu64, 4usize, 0i64, "str w cross"),
        (0xb940_0064u32, false, 0xffdu64, 4usize, 0i64, "ldr w cross"),
        (0xf900_0061u32, true, 0xffbu64, 8usize, 0i64, "str x cross"),
        (0xf940_0064u32, false, 0xffbu64, 8usize, 0i64, "ldr x cross"),
        (
            0xf800_8c61u32,
            true,
            0xff3u64,
            8usize,
            8i64,
            "str x pre cross",
        ),
        (0xa900_0861u32, true, 0xff3u64, 16usize, 0i64, "stp x cross"),
        (
            0xa900_0861u32,
            true,
            0xff5u64,
            16usize,
            0i64,
            "stp x second-half cross",
        ),
        (
            0xa940_2066u32,
            false,
            0xff3u64,
            16usize,
            0i64,
            "ldp x cross",
        ),
    ] {
        let base_va = PAGE1_VA + start_off;
        let effective_va = base_va.wrapping_add(wb_delta as u64);
        let first_bytes = (PAGE - (effective_va - PAGE1_VA)) as usize;
        let second_bytes = span - first_bytes;

        let mut memory = make_unaligned_stage1(UnalignedPage2Mode::MappedRo);
        let mut cpu = make_unaligned_cpu(SCTLR_EL1_BOOTSTRAP & !(1 << 1), MAIR_EL1_BOOTSTRAP);
        let primer = if is_write { STR_X7_X0 } else { LDR_X7_X0 };
        for (idx, w) in [primer, word, HVC_DONE].into_iter().enumerate() {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        set_x(&mut cpu, 0, PAGE1_VA);
        set_x(&mut cpu, 7, PRIMER);
        set_x(&mut cpu, 3, base_va);
        set_x(&mut cpu, 1, X1);
        set_x(&mut cpu, 2, X2);
        set_x(&mut cpu, 4, PRIMER);
        set_x(&mut cpu, 6, PRIMER);
        set_x(&mut cpu, 8, PRIMER);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = run(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            16,
        );
        if is_write {
            assert_eq!(
                provider_exit(&report),
                (VBAR + 0x200, 3),
                "{label} RO page 2 write must fault with Permission: {report}"
            );
            assert_eq!(cpu.el1.far.0, PAGE2_VA, "{label} RO: FAR must be PAGE2_VA");
            assert_eq!(
                cpu.el1.esr.0, 0x9600_004f,
                "{label} RO: ESR must be EL1 L3 permission write fault"
            );
            assert_eq!(
                x(&cpu, 3),
                base_va,
                "{label} RO: base/writeback must stay untouched"
            );
            assert_eq!(
                page_bytes(
                    &memory,
                    PAGE1_PA,
                    effective_va - PAGE1_VA,
                    first_bytes as u64
                ),
                vec![FILL1; first_bytes],
                "{label} RO: page 1 must have zero partial write"
            );
            assert_eq!(
                page_bytes(&memory, PAGE2_PA, 0, 16),
                vec![FILL2; 16],
                "{label} RO: read-only page 2 must stay untouched"
            );
        } else {
            assert_eq!(
                provider_exit(&report),
                (CODE + 8, 2),
                "{label} RO page 2 read must succeed: {report}"
            );
            let mut raw = vec![FILL1; first_bytes];
            raw.extend(core::iter::repeat_n(FILL2, second_bytes));
            if span == 16 {
                let lo = u64::from_le_bytes(raw[..8].try_into().unwrap());
                let hi = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                assert_eq!(x(&cpu, 6), lo, "{label} RO: pair lo");
                assert_eq!(x(&cpu, 8), hi, "{label} RO: pair hi");
            } else {
                let mut buf = [0u8; 8];
                buf[..span].copy_from_slice(&raw);
                assert_eq!(
                    x(&cpu, 4),
                    u64::from_le_bytes(buf),
                    "{label} RO: scalar load"
                );
            }
        }
    }
}

/// #4078 Rank #1a arm64 native JIT witness for inline `DC ZVA`:
/// 1. Honours `DCZID_EL0.BS` (64 bytes): 500 `DC ZVA` iterations with
///    unaligned `Xt` at both `EL1` and `EL0` (`DZE=1`) zero exact `[base, base+64)`
///    without touching `base-1` or `base+64`, preserve `Xt` & NZCV, and incur
///    `dc_zva` slow-path exits `<= 1`.
/// 2. Honours `DCZID_EL0.DZP`: `EL0` with `SCTLR_EL1.DZE == 0` traps with
///    `EC=0x18` (`0x6212_dc68`) without modifying RAM — even after `EL1` or
///    earlier `EL0 (DZE=1)` warmed `INLINE_WRITE_TLB`.
/// 3. Self-modifying code invalidation: `DC ZVA` targeting a translated &
///    chained block invalidates `TargetTable` (`LinkDropCause::Code >= 1`) and
///    executes the zeroed instruction (`0x0000_0000` -> `Undefined`), both for
///    an initially code-tracked page and a page warmed as writable data before
///    `MarkCodePage`.
#[test]
fn inline_dc_zva_honours_dczid_bs_dzp_and_invalidates_translated_code() {
    const ITERS: u64 = 500;
    const TEST_NZCV: u64 = 0xb000_0000;
    const FILL_ZVA: u8 = 0x5a;
    const SMC_VA: u64 = 0x3_0000;
    const SMC2_VA: u64 = 0x3_1000;
    const DC_ZVA_X3: u32 = 0xd50b_7423;
    const DC_ZVA_XZR: u32 = 0xd50b_743f;
    let b_ne = |back: i32| 0x5400_0001u32 | (((back as u32) & 0x7_ffff) << 5);

    let make_mem = || -> SoftMemory {
        let mut memory = SoftMemory::new().expect("physical inventory");
        for pa in [
            TABLES,
            TABLES + PAGE,
            TABLES + 2 * PAGE,
            TABLES + 3 * PAGE,
            CODE,
            VBAR,
            PAGE1_PA,
            SMC_VA,
            SMC2_VA,
        ] {
            memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
        }
        let table = |next: u64| next | 0b11;
        // ARMv8 D5.4.4: EL0-writable pages (AP = 0b01) are implicitly PXN at EL1.
        // Map EL1 vector/SMC pages as EL1 RWX (AP = 0b00), shared EL0+EL1 code
        // as RO-exec (AP = 0b11, executable at both EL0 and EL1), and PAGE1_VA
        // data as EL0+EL1 RW (AP = 0b01).
        let leaf_el1_rwx = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11;
        let leaf_all_rx = |pa: u64| pa | (1 << 10) | (0b11 << 8) | (0b11 << 6) | 0b11;
        let leaf_all_rw = |pa: u64| pa | (1 << 10) | (0b11 << 8) | (0b01 << 6) | 0b11;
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
            (CODE, leaf_all_rx(CODE)),
            (VBAR, leaf_el1_rwx(VBAR)),
            (PAGE1_VA, leaf_all_rw(PAGE1_PA)),
            (SMC_VA, leaf_el1_rwx(SMC_VA)),
            (SMC2_VA, leaf_el1_rwx(SMC2_VA)),
        ] {
            put(&mut memory, l3 + 8 * (va / PAGE), &desc.to_le_bytes());
        }
        put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());
        put(&mut memory, VBAR + 0x400, &HVC_VECTOR.to_le_bytes());
        put(&mut memory, PAGE1_PA, &[FILL_ZVA; PAGE as usize]);
        memory
    };

    // --- Part A: 500 DC ZVA loops at EL1 (DZE=0) and EL0 (DZE=1) run inline ---
    for (el, sctlr_extra, privilege, label) in [
        (ExceptionLevel::El1, 0u64, Privilege::Kernel, "EL1 DZE=0"),
        (
            ExceptionLevel::El0,
            1u64 << 14, // DZE=1
            Privilege::User,
            "EL0 DZE=1",
        ),
    ] {
        let mut memory = make_mem();
        // Pre-warm PAGE1_VA into INLINE_WRITE_TLB at offset +0x00 so every
        // DC ZVA iteration targeting [0x80..0xc0) executes inline (ensuring a
        // cold handler::dc_zva call cannot mask a broken inline zero length).
        //   0: str  x7, [x0]
        //   1: msr  nzcv, x10
        //   2: dc   zva, x3
        //   3: mrs  x11, nzcv
        //   4: subs x12, x12, #1
        //   5: b.ne -4
        //   6: svc #0 (EL0) or hvc #2 (EL1)
        let stop_word = if el == ExceptionLevel::El0 {
            0xd400_0001 // svc #0 -> traps to VBAR+0x400 (hvc #3)
        } else {
            HVC_DONE
        };
        let words = [
            STR_X7_X0,   // str x7, [x0] (warms PAGE1_VA at +0x00)
            0xd51b_420a, // msr nzcv, x10
            DC_ZVA_X3,   // dc zva, x3
            0xd53b_420b, // mrs x11, nzcv
            0xf100_058c, // subs x12, x12, #1
            b_ne(-4),    // b.ne loop (to msr nzcv, x10)
            stop_word,
        ];
        for (idx, w) in words.into_iter().enumerate() {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        let mut cpu = CpuState::default();
        cpu.pstate.el = el;
        cpu.pstate.sp = if el == ExceptionLevel::El1 {
            StackSelect::El1
        } else {
            StackSelect::El0
        };
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES);
        cpu.el1.sctlr = Sctlr((SCTLR_EL1_BOOTSTRAP & !(1 << 1)) | sctlr_extra);
        // Unaligned Xt = PAGE1_VA + 0x80 + 0x27 -> must zero [0x80..0xc0) (64 bytes).
        let unaligned_xt = PAGE1_VA + 0x80 + 0x27;
        set_x(&mut cpu, 0, PAGE1_VA);
        set_x(&mut cpu, 7, PRIMER);
        set_x(&mut cpu, 3, unaligned_xt);
        set_x(&mut cpu, 10, TEST_NZCV);
        set_x(&mut cpu, 12, ITERS);

        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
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
            ITERS * 8,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        if el == ExceptionLevel::El0 {
            assert_eq!(
                provider_exit(&report),
                (VBAR + 0x400, 3),
                "{label}: {report}"
            );
            assert_eq!(cpu.el1.esr.0 >> 26, 0x15, "{label}: expected SVC #0 exit");
        } else {
            assert_eq!(provider_exit(&report), (CODE + 24, 2), "{label}: {report}");
        }
        assert_eq!(x(&cpu, 12), 0, "{label}: loop count");
        assert_eq!(x(&cpu, 3), unaligned_xt, "{label}: Xt must be preserved");
        assert_eq!(x(&cpu, 11), TEST_NZCV, "{label}: NZCV must be preserved");
        assert_eq!(
            page_bytes(&memory, PAGE1_PA, 0x80, 64),
            vec![0u8; 64],
            "{label}: [0x80..0xc0) (DCZID_EL0.BS=64B) must be zeroed"
        );
        assert_eq!(
            page_bytes(&memory, PAGE1_PA, 0x7f, 1),
            vec![FILL_ZVA],
            "{label}: byte before 64B block must stay untouched"
        );
        assert_eq!(
            page_bytes(&memory, PAGE1_PA, 0xc0, 1),
            vec![FILL_ZVA],
            "{label}: byte after 64B block must stay untouched"
        );
        let zva_exits = cache
            .memory_exit_census()
            .count(privilege, MemoryExitCause::DataCacheZero);
        assert!(
            zva_exits <= 1,
            "{label}: 500 DC ZVA iterations must hit INLINE_WRITE_TLB after 1 cold fill (got dc_zva={zva_exits})"
        );
    }

    // --- Part A2: DC ZVA, XZR on unmapped VA 0 faults cleanly with FAR=0 ---
    {
        let mut memory = make_mem();
        for (idx, w) in [DC_ZVA_XZR, HVC_DONE].into_iter().enumerate() {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP & !(1 << 1));
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = run(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            8,
        );
        assert_eq!(provider_exit(&report), (VBAR + 0x200, 3), "{report}");
        assert_eq!(cpu.el1.far.0, 0, "DC ZVA XZR fault must report FAR=0");
        assert_eq!(
            cpu.el1.esr.0, 0x9600_0047,
            "expected L3 write translation fault for DC ZVA XZR"
        );
    }

    // --- Part B: EL0 DZP=1 (DZE=0) traps EC=0x18 even after EL1 or EL0(DZE=1) warmed write TLB ---
    {
        let mut memory = make_mem();
        // Run 1: EL0 with DZE=1 runs `str x7, [x0]; dc zva, x3` at CODE+0
        // (warming EL0 INLINE_WRITE_TLB and caching the inline-DC-ZVA block!),
        // then `svc #0`.
        // Run 2: clear DZE=0 and re-enter CODE+0 at EL0 with refilled [0x80..0xc0);
        // `str x7, [x0]` warms EL0's INLINE_WRITE_TLB within the SAME run, then
        // `dc zva, x3` MUST NOT reuse the DZE=1 block or hit INLINE_WRITE_TLB,
        // and MUST trap EC=0x18 without zeroing [0x80..0xc0)!
        for (idx, w) in [STR_X7_X0, DC_ZVA_X3, 0xd400_0001u32]
            .into_iter()
            .enumerate()
        {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El0;
        cpu.pstate.sp = StackSelect::El0;
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES);
        cpu.el1.sctlr = Sctlr((SCTLR_EL1_BOOTSTRAP & !(1 << 1)) | (1 << 14)); // DZE=1
        set_x(&mut cpu, 0, PAGE1_VA);
        set_x(&mut cpu, 7, PRIMER);
        set_x(&mut cpu, 3, PAGE1_VA + 0x80 + 0x27);

        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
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
            8,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(provider_exit(&r1), (VBAR + 0x400, 3), "{r1}");
        assert_eq!(
            cpu.el1.esr.0 >> 26,
            0x15,
            "first run with DZE=1 must reach SVC"
        );
        assert_eq!(page_bytes(&memory, PAGE1_PA, 0x80, 64), vec![0u8; 64]);

        // Refill [0x80..0xc0), clear SCTLR_EL1.DZE, and re-run the EXACT SAME PC at EL0.
        put(&mut memory, PAGE1_PA + 0x80, &[FILL_ZVA; 64]);
        cpu.pstate.el = ExceptionLevel::El0;
        cpu.pstate.sp = StackSelect::El0;
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP & !(1 << 1) & !(1 << 14)); // DZE=0 -> DZP=1
        let r2 = run_controlled(
            &mut cpu,
            &mut monitor,
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            8,
            Controls {
                control: &control,
                tenure: &mut tenure,
            },
            &mut cache,
        );
        assert_eq!(provider_exit(&r2), (VBAR + 0x400, 3), "{r2}");
        assert_eq!(
            cpu.el1.esr.0, 0x6212_dc68,
            "EL0 DC ZVA with DZE=0 must trap with EC=0x18 SYS64 ISS"
        );
        assert_eq!(cpu.el1.elr.0, CODE + 4);
        assert_eq!(
            page_bytes(&memory, PAGE1_PA, 0x80, 64),
            vec![FILL_ZVA; 64],
            "trapped EL0 DC ZVA must leave RAM untouched"
        );
    }

    // --- Part C: Self-modifying code invalidation via DC ZVA ---
    // Sub-case C1 (initially code-tracked) and C2 (warmed in INLINE_WRITE_TLB first,
    // then executed via MarkCodePage, then zeroed by DC ZVA).
    // Include a same-page data store (`str x1, [x16]`) after MarkCodePage and
    // before re-chaining `target_fn` so allowing code-tracked pages into
    // INLINE_WRITE_TLB would cause DC ZVA to silently bypass code invalidation.
    for (target_page, pre_warm_as_data, label) in [
        (SMC_VA, false, "SMC code-tracked with write-warm attempt"),
        (
            SMC2_VA,
            true,
            "SMC pre-warmed as writable data before MarkCodePage",
        ),
    ] {
        let mut memory = make_mem();
        let target_fn = target_page + 0x80;
        let scratch_slot = target_page + 0x100;
        // Function at target_fn: `add x4, x4, #1; ret`
        let fn_word0 = 0x9100_0484u32; // add x4, x4, #1
        let fn_word1 = 0xd65f_03c0u32; // ret
        if !pre_warm_as_data {
            put(&mut memory, target_fn, &fn_word0.to_le_bytes());
            put(&mut memory, target_fn + 4, &fn_word1.to_le_bytes());
        }
        // Main driver at CODE:
        // If pre_warm_as_data:
        //   dc zva, x3           (warms target_page into INLINE_WRITE_TLB as data!)
        //   str x15, [x14]       (writes `add x4, x4, #1; ret` into target_fn)
        // Common:
        //   blr x14              (call 1 -> MarkCodePage + execute -> x4 == 1)
        //   str x1, [x16]        (same-page data write attempting to warm INLINE_WRITE_TLB)
        //   blr x14              (call 2 -> re-compile & link target_fn -> x4 == 2)
        //   blr x14              (call 3 -> chained hit -> x4 == 3)
        //   dc zva, x3           (zeroes [target_fn..target_fn+64) -> MUST invalidate!)
        //   blr x14              (call 4 -> MUST fetch 0x0000_0000 -> Undefined!)
        //   hvc #2
        let mut driver = Vec::new();
        if pre_warm_as_data {
            driver.push(DC_ZVA_X3);
            driver.push(0xf900_01cf); // str x15, [x14]
        }
        driver.extend([
            0xd63f_01c0, // blr x14 (call 1)
            0xf900_0201, // str x1, [x16]
            0xd63f_01c0, // blr x14 (call 2)
            0xd63f_01c0, // blr x14 (call 3, chained)
            DC_ZVA_X3,   // dc zva, x3
            0xd63f_01c0, // blr x14 (call 4 -> must fault Undefined)
            HVC_DONE,
        ]);
        for (idx, w) in driver.into_iter().enumerate() {
            put(&mut memory, CODE + 4 * idx as u64, &w.to_le_bytes());
        }
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(CODE);
        cpu.el1.vbar = VirtualAddress(VBAR);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(TABLES);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP & !(1 << 1));
        set_x(&mut cpu, 1, X1);
        set_x(&mut cpu, 14, target_fn);
        set_x(&mut cpu, 16, scratch_slot);
        set_x(&mut cpu, 3, target_fn + 7); // unaligned inside target_fn's 64B line
        set_x(&mut cpu, 4, 0);
        set_x(
            &mut cpu,
            15,
            u64::from(fn_word0) | (u64::from(fn_word1) << 32),
        );

        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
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
        assert_eq!(
            provider_exit(&report),
            (VBAR + 0x200, 3),
            "{label}: branching to DC-ZVA-zeroed code must take Undefined abort, not run stale block: {report}"
        );
        assert_eq!(
            cpu.el1.esr.0 >> 26,
            0x00,
            "{label}: expected Unknown/Undefined exception (EC=0x00), got ESR={:#x}",
            cpu.el1.esr.0
        );
        assert_eq!(
            cpu.el1.elr.0, target_fn,
            "{label}: Undefined ELR must be target_fn"
        );
        assert_eq!(
            x(&cpu, 4),
            3,
            "{label}: fourth call must NOT execute stale cached `add x4, x4, #1`"
        );
        assert_eq!(
            page_bytes(&memory, target_page, 0x80, 64),
            vec![0u8; 64],
            "{label}: zeroed code line must be all zeroes"
        );
        assert!(
            report.work.chain.link_drops_for(LinkDropCause::Code) >= 1,
            "{label}: DC ZVA to code page must drop TargetTable links with LinkDropCause::Code"
        );
    }
}

/// #4036 + #4038 native ARM64 JIT (`HostBlockRunner` + `SoftMemory`) witness:
/// 1. Narrow data `TLBI VAE1` drops zero native `TargetTable` links and keeps
///    untouched data pages warm inline, while code-page `TLBI VAE1` invalidates.
/// 2. Pooled ASID 1 <-> ASID 2 (`MSR TTBR0_EL1`) survives `Stop::Budget` quanta
///    inside `with_inline_session` with zero identity/TLB drops, native
///    `TargetTable` hits, warm pooled inline banks, and strict VA isolation.
/// 3. Self-modifying code via a pre-warmed aliased RW mapping (`ALIAS_RW_VA` ->
///    `SHARED_CODE_PA`) mapped RX in BOTH ASID 1 and ASID 2 invalidates native
///    JIT links in BOTH ASIDs without `TLBI`.
/// 4. Shared global (`nG=0`) code page narrow `TLBI VAE1` in ASID 1 ONLY
///    invalidates BOTH ASID 1 and ASID 2.
/// 5. `TLBI ASIDE1` on ASID 1 isolates ASID 2's warm banks, and `TLBI VMALLE1`
///    clears all pooled slots.
#[test]
fn native_a64_narrow_tlbi_asid_pooling_and_aliased_smc_across_asids() {
    const ROOT_A: u64 = 0x10_0000;
    const ROOT_B: u64 = 0x11_0000;
    const TRAMP_VA: u64 = 0x2_0000;
    const P1_WORK_VA: u64 = 0x2_1000;
    const P1_WORK_PA_NEW: u64 = 0x2_2000;
    const WORK_VA: u64 = 0x2_3000;
    const WORK_PA_A: u64 = 0x2_3000;
    const WORK_PA_B: u64 = 0x2_4000;
    const WORK_PA_A2: u64 = 0x2_5000;
    const WORK_PA_B2: u64 = 0x2_6000;
    const DATA_VA: u64 = 0x2_7000;
    const DATA_PA_A: u64 = 0x2_7000;
    const DATA_PA_B: u64 = 0x2_8000;
    const DATA_PA_A2: u64 = 0x2_9000;
    const KEEP_DATA_VA: u64 = 0x2_a000;
    const KEEP_PA: u64 = 0x2_a000;
    const SHARED_CODE_VA: u64 = 0x2_b000;
    const SHARED_CODE_PA: u64 = 0x2_b000;
    const SHARED_CODE_PA_NEW: u64 = 0x2_c000;
    const ALIAS_RW_VA: u64 = 0x2_d000;
    const TCR_4K_16B_ASID: u64 = 16 | (16 << 16) | (0b10 << 30) | (1 << 36);

    let table = |next: u64| next | 0b11;
    let global_leaf = |pa: u64| pa | (1 << 10) | (0b11 << 8) | 0b11; // nG=0
    let ng_leaf = |pa: u64| pa | (1 << 11) | (1 << 10) | (0b11 << 8) | 0b11; // nG=1
    let b_rel = |from: u64, to: u64| -> u32 {
        let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
        0x1400_0000 | ((words as u32) & 0x03ff_ffff)
    };
    let b_ne_rel = |from: u64, to: u64| -> u32 {
        let words = ((to.wrapping_sub(from) as i64) >> 2) as i32;
        0x5400_0001 | (((words as u32) & 0x7_ffff) << 5)
    };
    let movz_x =
        |rd: u32, imm16: u16| -> u32 { 0xd280_0000 | (u32::from(imm16) << 5) | (rd & 0x1f) };

    let mut memory = SoftMemory::new().expect("physical inventory");
    for base in [ROOT_A, ROOT_B] {
        for off in 0..4u64 {
            memory
                .map_zero(FrameGpa::new(base + off * PAGE))
                .expect("table frame");
        }
    }
    for pa in [
        VBAR,
        TRAMP_VA,
        P1_WORK_VA,
        P1_WORK_PA_NEW,
        WORK_PA_A,
        WORK_PA_B,
        WORK_PA_A2,
        WORK_PA_B2,
        DATA_PA_A,
        DATA_PA_B,
        DATA_PA_A2,
        KEEP_PA,
        SHARED_CODE_PA,
        SHARED_CODE_PA_NEW,
    ] {
        memory.map_zero(FrameGpa::new(pa)).expect("fixture frame");
    }

    let install_root = |memory: &mut SoftMemory, root: u64, entries: &[(u64, u64)]| {
        put(memory, root, &table(root + PAGE).to_le_bytes());
        put(memory, root + PAGE, &table(root + 2 * PAGE).to_le_bytes());
        put(
            memory,
            root + 2 * PAGE,
            &table(root + 3 * PAGE).to_le_bytes(),
        );
        let l3 = root + 3 * PAGE;
        for &(va, desc) in entries {
            put(memory, l3 + 8 * ((va >> 12) & 0x1ff), &desc.to_le_bytes());
        }
    };
    let set_l3 = |memory: &mut SoftMemory, root: u64, va: u64, desc: u64| {
        let l3 = root + 3 * PAGE;
        put(memory, l3 + 8 * ((va >> 12) & 0x1ff), &desc.to_le_bytes());
    };
    let put_words = |memory: &mut SoftMemory, pa: u64, words: &[u32]| {
        for (i, &w) in words.iter().enumerate() {
            put(memory, pa + 4 * i as u64, &w.to_le_bytes());
        }
    };

    let l3_a = ROOT_A + 3 * PAGE;
    install_root(
        &mut memory,
        ROOT_A,
        &[
            (VBAR, global_leaf(VBAR)),
            (TRAMP_VA, global_leaf(TRAMP_VA)),
            (l3_a, ng_leaf(l3_a)),
            (P1_WORK_VA, ng_leaf(P1_WORK_VA)),
            (WORK_VA, ng_leaf(WORK_PA_A)),
            (DATA_VA, ng_leaf(DATA_PA_A)),
            (KEEP_DATA_VA, ng_leaf(KEEP_PA)),
            (SHARED_CODE_VA, global_leaf(SHARED_CODE_PA)),
            (ALIAS_RW_VA, ng_leaf(SHARED_CODE_PA)),
        ],
    );
    install_root(
        &mut memory,
        ROOT_B,
        &[
            (VBAR, global_leaf(VBAR)),
            (TRAMP_VA, global_leaf(TRAMP_VA)),
            (WORK_VA, ng_leaf(WORK_PA_B)),
            (DATA_VA, ng_leaf(DATA_PA_B)),
            (KEEP_DATA_VA, ng_leaf(KEEP_PA)),
            (SHARED_CODE_VA, global_leaf(SHARED_CODE_PA)),
        ],
    );

    put(
        &mut memory,
        DATA_PA_A,
        &0xaaaa_1111_0000_0001u64.to_le_bytes(),
    );
    put(
        &mut memory,
        DATA_PA_A2,
        &0xaaaa_2222_0000_0002u64.to_le_bytes(),
    );
    put(
        &mut memory,
        DATA_PA_B,
        &0xbbbb_1111_0000_0003u64.to_le_bytes(),
    );
    put(
        &mut memory,
        KEEP_PA,
        &0xcccc_3333_0000_0004u64.to_le_bytes(),
    );
    put(&mut memory, VBAR + 0x200, &HVC_VECTOR.to_le_bytes());

    // TRAMP_VA + 0x00 (Phase 1 narrow TLBI VAE1 loop):
    //   +0x00: tlbi vae1, x15; ldr x2, [x11]; ldr x3, [x12]; b P1_WORK_VA
    // TRAMP_VA + 0x20 (Phase 1b live-session inline TLB narrow TLBI VAE1 eviction):
    //   +0x20: ldr x2, [x11]; ldr x3, [x12]; str x16, [x17]; tlbi vae1, x15;
    //          ldr x2, [x11]; ldr x3, [x12]; hvc #2
    put_words(
        &mut memory,
        TRAMP_VA,
        &[
            0xd508_872f, // tlbi vae1, x15
            0xf940_0162, // ldr x2, [x11]
            0xf940_0183, // ldr x3, [x12]
            b_rel(TRAMP_VA + 0x0c, P1_WORK_VA),
        ],
    );
    put_words(
        &mut memory,
        TRAMP_VA + 0x20,
        &[
            0xf940_0162, // ldr x2, [x11]  (warms DATA_VA in live inline read bank)
            0xf940_0183, // ldr x3, [x12]  (warms KEEP_DATA_VA in live inline read bank)
            0xf900_0230, // str x16, [x17] (remaps DATA_VA L3 PTE in-guest inside same session!)
            0xd508_872f, // tlbi vae1, x15 (narrow TLBI VAE1 evicts ONLY DATA_VA from live inline bank)
            0xf940_0162, // ldr x2, [x11]  (must observe DATA_PA_A2, never stale inline DATA_PA_A!)
            0xf940_0183, // ldr x3, [x12]  (must still hit KEEP_DATA_VA inline)
            HVC_DONE,
        ],
    );
    put_words(
        &mut memory,
        P1_WORK_VA,
        &[
            movz_x(4, 0x111),
            0xf100_0421, // subs x1, x1, #1
            b_ne_rel(P1_WORK_VA + 8, TRAMP_VA),
            HVC_DONE,
        ],
    );
    put_words(
        &mut memory,
        P1_WORK_PA_NEW,
        &[
            movz_x(4, 0x112),
            0xf100_0421,
            b_ne_rel(P1_WORK_VA + 8, TRAMP_VA),
            HVC_DONE,
        ],
    );

    // TRAMP_VA + 0x40 (Phase 2 pooled ASID 1 <-> ASID 2 loop):
    //   +0x40: msr ttbr0_el1, x10; isb; ldr x5, [x11]; b WORK_VA (returns to +0x50)
    //   +0x50: add x4, x2, #0; msr ttbr0_el1, x12; isb; ldr x7, [x11]; b WORK_VA (returns to +0x64? No: use separate single-ASID entry at +0x80!)
    // Better: single-ASID call via +0x40:
    //   +0x40: msr ttbr0_el1, x10; isb; ldr x5, [x11]; b WORK_VA
    //   +0x50: subs x1, x1, #1; b.ne +0x48; hvc #2
    // And two-ASID alternating loop at +0x60 (uses WORK_VA + 0 for ASID 1 -> +0x70, WORK_VA + 8 for ASID 2 -> +0x80):
    //   +0x60: msr ttbr0_el1, x10; isb; ldr x5, [x11]; b WORK_VA
    //   +0x70: msr ttbr0_el1, x12; isb; ldr x7, [x11]; b WORK_VA+8
    //   +0x80: subs x1, x1, #1; b.ne +0x60; hvc #2
    put_words(
        &mut memory,
        TRAMP_VA + 0x40,
        &[
            0xd518_200a, // msr ttbr0_el1, x10
            0xd503_3fdf, // isb
            0xf940_0165, // ldr x5, [x11]
            b_rel(TRAMP_VA + 0x4c, WORK_VA + 0x10),
            0xf100_0421, // +0x50: subs x1, x1, #1
            b_ne_rel(TRAMP_VA + 0x54, TRAMP_VA + 0x48),
            HVC_DONE,
        ],
    );
    put_words(
        &mut memory,
        TRAMP_VA + 0x60,
        &[
            0xd518_200a, // msr ttbr0_el1, x10 (ASID 1)
            0xd503_3fdf,
            0xf940_0165, // ldr x5, [x11]
            b_rel(TRAMP_VA + 0x6c, WORK_VA),
            0xd518_200c, // +0x70: msr ttbr0_el1, x12 (ASID 2)
            0xd503_3fdf,
            0xf940_0167, // ldr x7, [x11]
            b_rel(TRAMP_VA + 0x7c, WORK_VA + 8),
            0xf100_0421, // +0x80: subs x1, x1, #1
            b_ne_rel(TRAMP_VA + 0x84, TRAMP_VA + 0x60),
            HVC_DONE,
        ],
    );
    // WORK_PA_A / B / A2 / B2:
    //   +0x00: movz x4, #tag; b TRAMP_VA+0x70
    //   +0x08: movz x6, #tag; b TRAMP_VA+0x80
    //   +0x10: movz x2, #tag; b TRAMP_VA+0x50
    for &(pa, tag) in &[
        (WORK_PA_A, 0x211u16),
        (WORK_PA_B, 0x222),
        (WORK_PA_A2, 0x711),
        (WORK_PA_B2, 0x722),
    ] {
        put_words(
            &mut memory,
            pa,
            &[
                movz_x(4, tag),
                b_rel(WORK_VA + 4, TRAMP_VA + 0x70),
                movz_x(6, tag),
                b_rel(WORK_VA + 0x0c, TRAMP_VA + 0x80),
                movz_x(2, tag),
                b_rel(WORK_VA + 0x14, TRAMP_VA + 0x50),
            ],
        );
    }

    // TRAMP_VA + 0xa0 (Phase 3/4 shared code & aliased SMC):
    //   +0xa0: str x20, [x13, #0x100]; hvc #2  (pre-warm ALIAS_RW_VA inline write loan BEFORE MarkCodePage!)
    //   +0xb0: msr ttbr0_el1, x10; isb; b SHARED_CODE_VA
    //   +0xbc: subs x1, x1, #1; b.ne +0xb8; hvc #2
    //   +0xd0: msr ttbr0_el1, x10; isb; str w14, [x13]; b SHARED_CODE_VA
    //   +0xe0: msr ttbr0_el1, x10; isb; tlbi vae1, x15; b SHARED_CODE_VA
    //   +0xf0: tlbi aside1, x15; hvc #2
    //   +0xf8: tlbi vmalle1; hvc #2
    put_words(
        &mut memory,
        TRAMP_VA + 0xa0,
        &[
            0xf900_81b4, // str x20, [x13, #0x100] (imm12 = 0x100/8 = 0x20 -> 0x20<<10 = 0x8000, Rn=13=0x1a0, Rt=20=0x14)
            HVC_DONE,
        ],
    );
    put_words(
        &mut memory,
        TRAMP_VA + 0xb0,
        &[
            0xd518_200a,
            0xd503_3fdf,
            b_rel(TRAMP_VA + 0xb8, SHARED_CODE_VA),
            0xf100_0421, // +0xbc: subs x1, x1, #1
            b_ne_rel(TRAMP_VA + 0xc0, TRAMP_VA + 0xb8),
            HVC_DONE,
        ],
    );
    put_words(
        &mut memory,
        TRAMP_VA + 0xd0,
        &[
            0xd518_200a,
            0xd503_3fdf,
            0xb900_01ae, // str w14, [x13]
            b_rel(TRAMP_VA + 0xdc, SHARED_CODE_VA),
        ],
    );
    put_words(
        &mut memory,
        TRAMP_VA + 0xe0,
        &[
            0xd518_200a,
            0xd503_3fdf,
            0xd508_872f, // tlbi vae1, x15
            b_rel(TRAMP_VA + 0xec, SHARED_CODE_VA),
        ],
    );
    put_words(&mut memory, TRAMP_VA + 0xf0, &[0xd508_874f, HVC_DONE]);
    put_words(&mut memory, TRAMP_VA + 0xf8, &[0xd508_871f, HVC_DONE]);

    put_words(
        &mut memory,
        SHARED_CODE_PA,
        &[movz_x(2, 0x444), b_rel(SHARED_CODE_VA + 4, TRAMP_VA + 0xbc)],
    );
    put_words(
        &mut memory,
        SHARED_CODE_PA_NEW,
        &[movz_x(2, 0x666), b_rel(SHARED_CODE_VA + 4, TRAMP_VA + 0xbc)],
    );

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.el1.vbar = VirtualAddress(VBAR);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_4K_16B_ASID);
    cpu.named.ttbr0 = SystemValue((1u64 << 48) | ROOT_A);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);

    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    assert!(runner.chain_blocks() && runner.inline_memory() && runner.retain_stage1());
    let mut cache = DispatchCache::default();
    let mut monitor = ExclusiveMonitor::default();
    let control = RunControl::default();
    let mut tenure = Tenure::new(HandoffRule::DEFAULT);

    #[derive(Clone, Copy)]
    struct Totals {
        tlb_drops: u64,
        id_drops: u64,
        code_drops: u64,
        walks: u64,
        mem_exits: u64,
        hits: u64,
    }
    let run_session = |memory: &mut SoftMemory,
                       cpu: &mut CpuState,
                       monitor: &mut ExclusiveMonitor,
                       runner: &mut HostBlockRunner,
                       cache: &mut DispatchCache<_>,
                       tenure: &mut Tenure,
                       quantum: u64|
     -> Totals {
        let mut t = Totals {
            tlb_drops: 0,
            id_drops: 0,
            code_drops: 0,
            walks: 0,
            mem_exits: 0,
            hits: 0,
        };
        let mut remaining = quantum;
        cache.with_inline_session(memory, |session| {
            loop {
                match session.run_controlled(
                    cpu,
                    monitor,
                    runner,
                    BlockLimits::default(),
                    remaining,
                    Controls {
                        control: &control,
                        tenure,
                    },
                ) {
                    SessionRun::MarkCodePage {
                        request,
                        blocks,
                        work,
                    } => {
                        t.tlb_drops += work.chain.link_drops_for(LinkDropCause::Tlb);
                        t.id_drops += work.chain.link_drops_for(LinkDropCause::Identity);
                        t.code_drops += work.chain.link_drops_for(LinkDropCause::Code);
                        t.walks += work.stage1_walks;
                        t.mem_exits += work.memory_exits;
                        t.hits += work.chain.table_hits();
                        remaining = remaining.saturating_sub(blocks).max(1);
                        return InlineSessionStep::MarkCodePage(request);
                    }
                    SessionRun::Finished(report) => {
                        t.tlb_drops += report.work.chain.link_drops_for(LinkDropCause::Tlb);
                        t.id_drops += report.work.chain.link_drops_for(LinkDropCause::Identity);
                        t.code_drops += report.work.chain.link_drops_for(LinkDropCause::Code);
                        t.walks += report.work.stage1_walks;
                        t.mem_exits += report.work.memory_exits;
                        t.hits += report.work.chain.table_hits();
                        match report.stop {
                            Stop::Budget => {
                                remaining = quantum;
                                continue;
                            }
                            Stop::Event {
                                event: Event::ProviderExit(hvc),
                                ..
                            } if hvc.immediate.value() == 2 => return InlineSessionStep::Done(t),
                            other => panic!("unexpected stop={other:?} pc={:#x}", cpu.pc.0),
                        }
                    }
                }
            }
        })
    };

    // Phase 1: 20 iterations of narrow data `TLBI VAE1 DATA_VA` on native JIT.
    cpu.pc = ProgramCounter(TRAMP_VA);
    set_x(&mut cpu, 1, 20);
    set_x(&mut cpu, 11, DATA_VA);
    set_x(&mut cpu, 12, KEEP_DATA_VA);
    set_x(&mut cpu, 15, (1u64 << 48) | (DATA_VA >> 12));
    let t1 = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(x(&cpu, 2), 0xaaaa_1111_0000_0001);
    assert_eq!(x(&cpu, 3), 0xcccc_3333_0000_0004);
    assert_eq!(x(&cpu, 4), 0x111);
    assert_eq!(
        t1.tlb_drops, 0,
        "native JIT data-page TLBI VAE1 must drop zero chain links"
    );
    assert!(
        t1.hits >= 30,
        "native TargetTable must stay hot across 20 data TLBI VAE1s (hits={})",
        t1.hits
    );
    assert!(
        t1.walks <= 26,
        "data-page TLBI VAE1 must not flush untouched pages from PhysicalTlb (walks={})",
        t1.walks
    );
    // Phase 1b: In-session live inline bank eviction via narrow `TLBI VAE1`:
    // Guest warms DATA_VA and KEEP_DATA_VA in the live inline read bank, rewrites
    // DATA_VA's L3 PTE -> DATA_PA_A2 inside the SAME `with_inline_session`, issues
    // `TLBI VAE1 DATA_VA`, and reloads both VAs. `DATA_VA` MUST observe DATA_PA_A2
    // (evicted from the live inline bank!) while `KEEP_DATA_VA` remains untouched
    // and zero code chain links drop.
    cpu.pc = ProgramCounter(TRAMP_VA + 0x20);
    set_x(&mut cpu, 11, DATA_VA);
    set_x(&mut cpu, 12, KEEP_DATA_VA);
    set_x(&mut cpu, 15, (1u64 << 48) | (DATA_VA >> 12));
    set_x(&mut cpu, 16, ng_leaf(DATA_PA_A2));
    set_x(&mut cpu, 17, l3_a + 8 * ((DATA_VA >> 12) & 0x1ff));
    let t1b = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(
        x(&cpu, 2),
        0xaaaa_2222_0000_0002,
        "in-session narrow TLBI VAE1 must evict DATA_VA from the live inline read bank"
    );
    assert_eq!(x(&cpu, 3), 0xcccc_3333_0000_0004);
    assert_eq!(t1b.tlb_drops, 0);
    assert!(
        t1b.mem_exits <= 4,
        "narrow TLBI VAE1 must preserve KEEP_DATA_VA in the live inline bank (got {} mem_exits)",
        t1b.mem_exits
    );
    // Code-page TLBI VAE1 on P1_WORK_VA invalidates native JIT links!
    set_l3(&mut memory, ROOT_A, P1_WORK_VA, ng_leaf(P1_WORK_PA_NEW));
    cpu.pc = ProgramCounter(TRAMP_VA);
    set_x(&mut cpu, 1, 1);
    set_x(&mut cpu, 15, (1u64 << 48) | (P1_WORK_VA >> 12));
    let t1c = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(
        x(&cpu, 4),
        0x112,
        "code-page TLBI VAE1 must run remapped native JIT code"
    );
    assert!(
        t1c.tlb_drops >= 1,
        "code-page TLBI VAE1 must drop native TargetTable links"
    );

    // Phase 2: 20 cycles alternating ASID 1 <-> ASID 2 across `Stop::Budget` quanta (quantum = 8).
    cpu.pc = ProgramCounter(TRAMP_VA + 0x60);
    set_x(&mut cpu, 1, 20);
    set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
    set_x(&mut cpu, 11, DATA_VA);
    set_x(&mut cpu, 12, (2u64 << 48) | ROOT_B);
    let t2 = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        8,
    );
    assert_eq!(x(&cpu, 4), 0x211);
    assert_eq!(x(&cpu, 5), 0xaaaa_2222_0000_0002);
    assert_eq!(x(&cpu, 6), 0x222);
    assert_eq!(x(&cpu, 7), 0xbbbb_1111_0000_0003);
    assert_eq!(
        t2.id_drops, 0,
        "pooled ASID 1 <-> ASID 2 must drop zero identity links"
    );
    assert_eq!(
        t2.tlb_drops, 0,
        "pooled ASID 1 <-> ASID 2 must drop zero TLB links"
    );
    assert!(
        t2.hits >= 50,
        "pooled native TargetTable banks must chain across ASID switches and quanta (hits={})",
        t2.hits
    );
    assert!(
        t2.mem_exits <= 6,
        "pooled ASID inline banks must stay warm across Stop::Budget quanta (mem_exits={})",
        t2.mem_exits
    );

    // Phase 3: Pre-warm ALIAS_RW_VA inline write loan BEFORE SHARED_CODE_VA runs,
    // then warm SHARED_CODE_VA in BOTH ASID 1 and ASID 2, then SMC via ALIAS_RW_VA in ASID 1!
    cpu.pc = ProgramCounter(TRAMP_VA + 0xa0);
    cpu.named.ttbr0 = SystemValue((1u64 << 48) | ROOT_A);
    set_x(&mut cpu, 13, ALIAS_RW_VA);
    set_x(&mut cpu, 20, 0xdead_beef_cafe_1234);
    let _ = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    // Warm SHARED_CODE_VA in ASID 1 and ASID 2.
    for &(ttbr0, label) in &[
        ((1u64 << 48) | ROOT_A, "ASID 1"),
        ((2u64 << 48) | ROOT_B, "ASID 2"),
    ] {
        cpu.pc = ProgramCounter(TRAMP_VA + 0xb0);
        set_x(&mut cpu, 10, ttbr0);
        set_x(&mut cpu, 1, 4);
        let _ = run_session(
            &mut memory,
            &mut cpu,
            &mut monitor,
            &mut runner,
            &mut cache,
            &mut tenure,
            64,
        );
        assert_eq!(x(&cpu, 2), 0x444, "{label} warm SHARED_CODE_VA");
    }
    // Patch SHARED_CODE_PA via ALIAS_RW_VA in ASID 1 (NO TLBI, NO IC!).
    cpu.pc = ProgramCounter(TRAMP_VA + 0xd0);
    set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
    set_x(&mut cpu, 13, ALIAS_RW_VA);
    set_x(&mut cpu, 14, u64::from(movz_x(2, 0x555)));
    set_x(&mut cpu, 1, 1);
    let t3 = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(
        x(&cpu, 2),
        0x555,
        "ASID 1 must execute SMC patched via ALIAS_RW_VA"
    );
    assert!(
        t3.code_drops >= 1,
        "aliased SMC must drop native links with LinkDropCause::Code"
    );
    // Switch to ASID 2 with NO TLBI: MUST also execute 0x555!
    cpu.pc = ProgramCounter(TRAMP_VA + 0xb0);
    set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
    set_x(&mut cpu, 1, 3);
    let _ = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(
        x(&cpu, 2),
        0x555,
        "ASID 2 native TargetTable must ALSO unlink on aliased SMC in ASID 1"
    );

    // Phase 4: Shared global (`nG=0`) code page narrow `TLBI VAE1` in ASID 1 ONLY -> invalidates BOTH ASIDs!
    cpu.pc = ProgramCounter(TRAMP_VA + 0xb0);
    set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
    set_x(&mut cpu, 1, 3);
    let _ = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    let code_epoch_before = memory.code_epoch();
    set_l3(
        &mut memory,
        ROOT_A,
        SHARED_CODE_VA,
        global_leaf(SHARED_CODE_PA_NEW),
    );
    set_l3(
        &mut memory,
        ROOT_B,
        SHARED_CODE_VA,
        global_leaf(SHARED_CODE_PA_NEW),
    );
    assert_eq!(memory.code_epoch(), code_epoch_before);

    cpu.pc = ProgramCounter(TRAMP_VA + 0xe0);
    set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
    set_x(&mut cpu, 15, (1u64 << 48) | (SHARED_CODE_VA >> 12));
    set_x(&mut cpu, 1, 1);
    let t4 = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(x(&cpu, 2), 0x666);
    assert!(t4.tlb_drops >= 1);

    cpu.pc = ProgramCounter(TRAMP_VA + 0xb0);
    set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
    set_x(&mut cpu, 1, 1);
    let _ = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(
        x(&cpu, 2),
        0x666,
        "ASID 2 must ALSO invalidate global (nG=0) SHARED_CODE_VA after ASID 1 narrow TLBI VAE1"
    );

    // Phase 5: `TLBI ASIDE1` on ASID 1 isolates ASID 2, then `TLBI VMALLE1` clears all!
    // Re-warm WORK_VA (+0x10 entry) in ASID 1 and ASID 2.
    for &(ttbr0, expected) in &[
        ((1u64 << 48) | ROOT_A, 0x211u64),
        ((2u64 << 48) | ROOT_B, 0x222),
    ] {
        cpu.pc = ProgramCounter(TRAMP_VA + 0x40);
        set_x(&mut cpu, 10, ttbr0);
        set_x(&mut cpu, 11, DATA_VA);
        set_x(&mut cpu, 1, 3);
        let _ = run_session(
            &mut memory,
            &mut cpu,
            &mut monitor,
            &mut runner,
            &mut cache,
            &mut tenure,
            64,
        );
        assert_eq!(x(&cpu, 2), expected);
    }
    let code_epoch_before = memory.code_epoch();
    set_l3(&mut memory, ROOT_A, WORK_VA, ng_leaf(WORK_PA_A2));
    set_l3(&mut memory, ROOT_B, WORK_VA, ng_leaf(WORK_PA_B2));
    assert_eq!(memory.code_epoch(), code_epoch_before);

    cpu.pc = ProgramCounter(TRAMP_VA + 0xf0); // tlbi aside1, x15 (ASID 1 only)
    set_x(&mut cpu, 15, 1u64 << 48);
    let t5a = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert!(t5a.tlb_drops >= 1, "TLBI ASIDE1 must drop ASID 1 links");

    cpu.pc = ProgramCounter(TRAMP_VA + 0x40);
    set_x(&mut cpu, 10, (1u64 << 48) | ROOT_A);
    set_x(&mut cpu, 1, 1);
    let _ = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(x(&cpu, 2), 0x711, "TLBI ASIDE1 must invalidate ASID 1");

    cpu.pc = ProgramCounter(TRAMP_VA + 0x40);
    set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
    set_x(&mut cpu, 1, 1);
    let t5b = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(
        x(&cpu, 2),
        0x222,
        "TLBI ASIDE1 on ASID 1 must leave ASID 2 warm"
    );
    assert_eq!(
        t5b.walks, 0,
        "ASID 2 must suffer zero walks after ASID 1 TLBI ASIDE1"
    );

    cpu.pc = ProgramCounter(TRAMP_VA + 0xf8); // tlbi vmalle1
    let t5c = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert!(
        t5c.tlb_drops >= 1,
        "TLBI VMALLE1 must clear remaining warm slots"
    );

    cpu.pc = ProgramCounter(TRAMP_VA + 0x40);
    set_x(&mut cpu, 10, (2u64 << 48) | ROOT_B);
    set_x(&mut cpu, 1, 1);
    let _ = run_session(
        &mut memory,
        &mut cpu,
        &mut monitor,
        &mut runner,
        &mut cache,
        &mut tenure,
        64,
    );
    assert_eq!(x(&cpu, 2), 0x722, "TLBI VMALLE1 must invalidate ASID 2");
}
