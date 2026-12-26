//! Comprehensive Level 0 test suite for `carrick-soft-x86`.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![expect(
    clippy::disallowed_methods,
    clippy::little_endian_bytes,
    clippy::wildcard_enum_match_arm,
    reason = "imported from main at 0dca8939e7: 1.7c"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use carrick_soft_x86::{
    CpuidRegs, ExtentRecord, ExtentTable, FrameGpa, JitCodeBuffer, LinearPlacement, MmioHoles,
    OwnerGeneration, PF_ERR_INSTR, PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE, RetirementWaitError,
    RootGpa, SOFT_TLB_OFFSET_MASK, SOFT_TLB_PAGE_MASK, SOFT_TLB_PAGE_SIZE, SensitiveOp,
    SoftAccessKind, SoftCpu, SoftCpuExit, SoftMmuMemory, X86Exception, X86ExceptionVector,
    read_guest_bytes, reg, translate_va, translate_with_frame, write_guest_bytes,
};

const LINUX_SYS_WRITE: u64 = 1;
const LINUX_SYS_GETPID: u64 = 39;
const LINUX_SYS_EXIT_GROUP: u64 = 231;

const fn regs(eax: u32, ebx: u32, ecx: u32, edx: u32) -> CpuidRegs {
    CpuidRegs { eax, ebx, ecx, edx }
}

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_RSVD: u64 = 1 << 51;
const PTE_NX: u64 = 1 << 63;
const PTE_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PagePerms(u8);

impl PagePerms {
    const fn new(r: bool, w: bool, x: bool, u: bool) -> Self {
        Self((r as u8) | ((w as u8) << 1) | ((x as u8) << 2) | ((u as u8) << 3))
    }
    const USER_RW: Self = Self::new(true, true, false, true);
    const USER_RX: Self = Self::new(true, false, true, true);
    const USER_RO: Self = Self::new(true, false, false, true);
    const USER_RWX: Self = Self::new(true, true, true, true);
    const KERNEL_RW: Self = Self::new(true, true, false, false);
    const KERNEL_RX: Self = Self::new(true, false, true, false);
}

/// Test-only 4-level x86_64 page-table fixture implementing [`SoftMmuMemory`].
struct TestSoftMmuMemory {
    _backing: Vec<AtomicU64>,
    placement: LinearPlacement,
    extents: ExtentTable,
    next_frame_gpa: u64,
    va_to_frame: BTreeMap<u64, FrameGpa>,
}

impl TestSoftMmuMemory {
    const POOL_BYTES: u64 = 16 * 1024 * 1024;
    const GEN: OwnerGeneration = OwnerGeneration::FIRST;

    fn root() -> RootGpa {
        RootGpa::page_aligned(FrameGpa::new(0)).expect("aligned root")
    }

    fn new() -> Self {
        let words = ((Self::POOL_BYTES + SOFT_TLB_PAGE_SIZE) as usize) / 8;
        let mut backing = Vec::with_capacity(words);
        backing.resize_with(words, || AtomicU64::new(0));
        let aligned = (backing.as_ptr() as usize + (SOFT_TLB_OFFSET_MASK as usize))
            & !(SOFT_TLB_OFFSET_MASK as usize);
        // SAFETY: the initialized AtomicU64 pool includes a page of alignment
        // padding and covers POOL_BYTES from aligned. _backing owns it without
        // resizing for every walk and JIT access; tests run each CPU serially.
        let placement =
            unsafe { LinearPlacement::new(aligned, Self::POOL_BYTES, MmioHoles::empty()) }
                .expect("valid placement");
        let mut extents = ExtentTable::new();
        let rec = ExtentRecord::new(FrameGpa::new(0), Self::POOL_BYTES, Self::GEN);
        assert!(extents.install(rec));
        extents.set_root_generation(Self::root(), Self::GEN);
        Self {
            _backing: backing,
            placement,
            extents,
            next_frame_gpa: SOFT_TLB_PAGE_SIZE,
            va_to_frame: BTreeMap::new(),
        }
    }

    fn alloc_frame(&mut self) -> FrameGpa {
        let gpa = self.next_frame_gpa;
        self.next_frame_gpa = self.next_frame_gpa.wrapping_add(SOFT_TLB_PAGE_SIZE);
        assert!(self.next_frame_gpa <= Self::POOL_BYTES, "test pool OOM");
        FrameGpa::new(gpa)
    }

    fn word_ref(&self, gpa: u64) -> &AtomicU64 {
        let addr = self.placement.base_host_addr() + (gpa as usize);
        // SAFETY: `gpa` is 8-byte aligned and within `[0, POOL_BYTES)`.
        unsafe { &*(addr as *const AtomicU64) }
    }

    fn ensure_table_child(&mut self, table_gpa: u64, index: usize) -> u64 {
        let slot_gpa = table_gpa + (index as u64) * 8;
        let cur = self.word_ref(slot_gpa).load(Ordering::Relaxed);
        if (cur & PTE_PRESENT) != 0 {
            return cur & PTE_ADDR_MASK;
        }
        let child = self.alloc_frame().raw();
        let entry = child | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        self.word_ref(slot_gpa).store(entry, Ordering::Relaxed);
        child
    }

    fn leaf_pte(frame_gpa: FrameGpa, p: PagePerms) -> u64 {
        if (p.0 & 1) == 0 {
            return 0;
        }
        let mut pte = (frame_gpa.raw() & PTE_ADDR_MASK) | PTE_PRESENT;
        if (p.0 & 2) != 0 {
            pte |= PTE_WRITABLE;
        }
        if (p.0 & 8) != 0 {
            pte |= PTE_USER;
        }
        if (p.0 & 16) != 0 {
            pte |= PTE_RSVD;
        }
        if (p.0 & 4) == 0 {
            pte |= PTE_NX;
        }
        pte
    }

    fn install_leaf_pte(&mut self, va: u64, frame_gpa: FrameGpa, perms: PagePerms) {
        let va_page = va & SOFT_TLB_PAGE_MASK;
        let mut tbl = Self::root().address().raw();
        for shift in [39, 30, 21] {
            tbl = self.ensure_table_child(tbl, ((va_page >> shift) & 0x1ff) as usize);
        }
        let pte_gpa = tbl + ((va_page >> 12) & 0x1ff) * 8;
        self.word_ref(pte_gpa)
            .store(Self::leaf_pte(frame_gpa, perms), Ordering::Relaxed);
        self.va_to_frame.insert(va_page, frame_gpa);
    }

    fn map_alias(&mut self, va: u64, frame_gpa: FrameGpa, perms: PagePerms) {
        self.install_leaf_pte(va, frame_gpa, perms);
    }

    fn frame_for_va(&self, va: u64) -> Option<FrameGpa> {
        self.va_to_frame.get(&(va & SOFT_TLB_PAGE_MASK)).copied()
    }

    fn map_range(&mut self, va_start: u64, len: usize, perms: PagePerms) {
        let mut page = va_start & SOFT_TLB_PAGE_MASK;
        let end = (va_start + len as u64 + SOFT_TLB_OFFSET_MASK) & SOFT_TLB_PAGE_MASK;
        while len > 0 && page < end {
            let f = self
                .va_to_frame
                .get(&page)
                .copied()
                .unwrap_or_else(|| self.alloc_frame());
            self.install_leaf_pte(page, f, perms);
            page = page.wrapping_add(SOFT_TLB_PAGE_SIZE);
        }
    }

    fn set_page_perms(&mut self, va: u64, perms: PagePerms) -> bool {
        let Some(frame_gpa) = self.frame_for_va(va) else {
            return false;
        };
        self.install_leaf_pte(va, frame_gpa, perms);
        true
    }

    fn host_byte_ptr(&self, va: u64) -> Option<*mut u8> {
        let frame_gpa = self.frame_for_va(va)?;
        let off = (frame_gpa.raw() as usize) + ((va & 0xfff) as usize);
        Some((self.placement.base_host_addr() + off) as *mut u8)
    }

    fn write_direct(&mut self, va: u64, data: &[u8]) -> bool {
        let mut copied = 0;
        while copied < data.len() {
            let current = va + copied as u64;
            let Some(frame) = self.frame_for_va(current) else {
                return false;
            };
            let offset = current & SOFT_TLB_OFFSET_MASK;
            let len = (data.len() - copied).min((SOFT_TLB_PAGE_SIZE - offset) as usize);
            if carrick_soft::write_host_bytes(
                self,
                FrameGpa::new(frame.raw() + offset),
                Self::GEN,
                &data[copied..copied + len],
            )
            .is_err()
            {
                return false;
            }
            copied += len;
        }
        true
    }

    fn read_direct(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let src = self.host_byte_ptr(va.wrapping_add(i as u64))?.cast_const();
            // SAFETY: `src` lies within `_backing`.
            out.push(unsafe { *src });
        }
        Some(out)
    }
}

// SAFETY: _backing owns the aligned, initialized full placement for the memory
// lifetime. It never moves or resizes; table accesses are atomic, native guest
// accesses run synchronously, and no concurrent host references access the pool.
unsafe impl SoftMmuMemory for TestSoftMmuMemory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        f(&self.placement)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.extents)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.extents)
    }
    fn is_seat_member(&self, seat: &carrick_soft_x86::SoftVcpuSeat) -> bool {
        self.extents.is_member(seat)
    }
}

const fn pf(rip: u64, err: u32, cr2: u64) -> SoftCpuExit {
    SoftCpuExit::Exception(X86Exception::page_fault(rip, err, cr2))
}
const fn gp(rip: u64) -> SoftCpuExit {
    SoftCpuExit::Exception(X86Exception::general_protection(rip, 0))
}
const fn de(rip: u64) -> SoftCpuExit {
    SoftCpuExit::Exception(X86Exception::divide_error(rip))
}
const fn ud(rip: u64) -> SoftCpuExit {
    SoftCpuExit::Exception(X86Exception::invalid_opcode(rip))
}
const fn sys(rip: u64, next_rip: u64) -> SoftCpuExit {
    SoftCpuExit::Syscall { rip, next_rip }
}

struct ProgramResult {
    exception: Option<X86Exception>,
    exit_code: i32,
    stdout: Vec<u8>,
}

std::arch::global_asm!(include_str!("support/programs.s"), options(raw));

/// The bytes of a program from `support/programs.s`.
macro_rules! program {
    ($begins:ident, $ends:ident) => {{
        unsafe extern "C" {
            static $begins: u8;
            static $ends: u8;
        }
        let (at, end) = (&raw const $begins, &raw const $ends);
        // SAFETY: the file has them in this order, and nobody writes there.
        unsafe { std::slice::from_raw_parts(at, end.addr() - at.addr()) }
    }};
}

/// Put a program into `TestSoftMmuMemory` and run it to `exit_group`.
fn run_program(code: &[u8]) -> ProgramResult {
    const AT: u64 = 0x20_1000;
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(AT, code.len(), PagePerms::USER_RX);
    assert!(mem.write_direct(AT, code));

    let (stack_base, stack_size, aux_scratch) =
        (0x7fff_fff0_0000u64, 65536usize, 0x7fff_ffef_0000u64);
    mem.map_range(stack_base, stack_size, PagePerms::USER_RW);
    mem.map_range(aux_scratch, 4096, PagePerms::USER_RW);
    assert!(mem.write_direct(aux_scratch, b"fixture\0"));
    assert!(mem.write_direct(aux_scratch + 16, &[0x42u8; 16]));

    let words: [u64; 10] = [1, aux_scratch, 0, 0, 6, 4096, 25, aux_scratch + 16, 0, 0];
    let rsp = (stack_base + stack_size as u64 - (words.len() * 8) as u64) & !0xf;
    for (i, w) in words.iter().enumerate() {
        assert!(mem.write_direct(rsp + (i * 8) as u64, &w.to_le_bytes()));
    }

    let mut cpu = SoftCpu::new(mem.extents()).expect("create SoftCpu");
    cpu.context_mut().rip = AT;
    cpu.context_mut().gpr[reg::RSP] = rsp;

    let mut stdout = Vec::new();
    for _step in 0..200_000 {
        match cpu.step_block(&mut mem).expect("step block") {
            SoftCpuExit::Continue { .. } => {}
            SoftCpuExit::Syscall { next_rip, .. } => match cpu.context_mut().gpr[reg::RAX] {
                LINUX_SYS_WRITE => {
                    let (buf_va, len) = (
                        cpu.context_mut().gpr[reg::RSI],
                        cpu.context_mut().gpr[reg::RDX] as usize,
                    );
                    let mut data = vec![0u8; len];
                    read_guest_bytes(
                        cpu.context_mut(),
                        &mut mem,
                        buf_va,
                        &mut data,
                        SoftAccessKind::Read,
                    )
                    .expect("read guest write buffer");
                    stdout.extend_from_slice(&data);
                    cpu.context_mut().gpr[reg::RAX] = len as u64;
                    cpu.context_mut().rip = next_rip;
                }
                LINUX_SYS_GETPID => {
                    cpu.context_mut().gpr[reg::RAX] = 1234;
                    cpu.context_mut().rip = next_rip;
                }
                LINUX_SYS_EXIT_GROUP => {
                    return ProgramResult {
                        exception: None,
                        exit_code: cpu.context_mut().gpr[reg::RDI] as i32,
                        stdout,
                    };
                }
                other => panic!(
                    "unexpected syscall {other} at rip=0x{:x}",
                    cpu.context_mut().rip
                ),
            },
            SoftCpuExit::Exception(exc) => {
                return ProgramResult {
                    exception: Some(exc),
                    exit_code: -1,
                    stdout,
                };
            }
            other => panic!("unexpected exit {other:?}"),
        }
    }
    panic!("fixture did not exit within step budget");
}

#[test]
fn retired_fixtures_run_over_soft_memory() {
    let res = run_program(program!(hello_begins, hello_ends));
    assert_eq!(
        (res.stdout.as_slice(), res.exit_code),
        (&b"native-elf ok\n"[..], 21)
    );
    let res = run_program(program!(pkru_begins, pkru_ends));
    assert_eq!(
        res.exception.unwrap().vector,
        X86ExceptionVector::InvalidOpcode
    );
    for code in [
        program!(rdssp_begins, rdssp_ends),
        program!(calls_begins, calls_ends),
        program!(xstate_begins, xstate_ends),
    ] {
        assert_eq!(run_program(code).exit_code, 37);
    }
}

// Synthetic revocation fixture: remove families from the shared profile to
// witness admission/cache invalidation, never install another production profile.
struct RevokedFeatures;
impl carrick_soft_x86::CpuidAuthority for RevokedFeatures {
    fn mirrors_osxsave(&self) -> bool {
        false
    }
    fn cpuid(&self, leaf: u32, subleaf: u32) -> carrick_soft_x86::CpuidRegs {
        let mut r = carrick_soft_x86::GuestCpuidView::default().cpuid(leaf, subleaf);
        match (leaf, subleaf) {
            (1, _) => {
                r.ecx &= !((1 << 0)
                    | (1 << 1)
                    | (1 << 9)
                    | (1 << 12)
                    | (1 << 13)
                    | (1 << 19)
                    | (1 << 20)
                    | (1 << 22)
                    | (1 << 23)
                    | (1 << 25)
                    | (1 << 28)
                    | (1 << 29));
                r.edx &= !((1 << 0) | (1 << 19) | (1 << 23));
            }
            (7, 0) => r.ebx &= !((1 << 3) | (1 << 5) | (1 << 8)),
            (0xd, 0) => {
                r.eax &= !4;
                r.ebx = 576;
                r.ecx = 576;
            }
            (0xd, 2) => r = carrick_soft_x86::CpuidRegs::default(),
            (0x8000_0001, _) => r.ecx &= !(1 << 5),
            _ => {}
        }
        r
    }
}

fn setup_snippet(code: &[u8]) -> (SoftCpu, TestSoftMmuMemory, u64) {
    let (code_va, stack_va) = (0x0040_0000u64, 0x0080_0000u64);
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(code_va, 4096, PagePerms::USER_RX);
    mem.write_direct(code_va, code);
    mem.map_range(stack_va, 8192, PagePerms::USER_RW);
    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RSP] = stack_va + 4096;
    (cpu, mem, code_va)
}

fn step_ok(cpu: &mut SoftCpu, mem: &mut TestSoftMmuMemory, exp: SoftCpuExit) {
    assert_eq!(cpu.step_block(mem).unwrap(), exp);
}

// ---------------------------------------------------------------------------
// Physical retirement through the neutral invalidation domain (#681 slice 2,
// #607): the soft CPU's block entry is its safe point and host-side guest
// access admits a parked CPU before probing its TLB.
// ---------------------------------------------------------------------------

const RETIRE_DATA_VA: u64 = 0x2000_0000;
const RETIRE_VALUE: u64 = 0x1122_3344_5566_7788;
const RETIRE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// `mov rax, [rdi]; syscall` over a data page whose frame is its own
/// extent, so retiring that extent leaves code and page tables live.
fn setup_retirable_data() -> (TestSoftMmuMemory, u64, FrameGpa) {
    let (code_va, stack_va) = (0x0040_0000u64, 0x0080_0000u64);
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(code_va, 4096, PagePerms::USER_RX);
    mem.write_direct(code_va, &[0x48, 0x8B, 0x07, 0x0F, 0x05]);
    mem.map_range(stack_va, 8192, PagePerms::USER_RW);
    mem.map_range(RETIRE_DATA_VA, 4096, PagePerms::USER_RW);
    assert!(mem.write_direct(RETIRE_DATA_VA, &RETIRE_VALUE.to_le_bytes()));
    let data = mem.frame_for_va(RETIRE_DATA_VA).unwrap();
    let pool = mem
        .extents_mut()
        .remove(FrameGpa::new(0), None)
        .unwrap()
        .unwrap();
    // No CPU is seated yet: the split completes at once.
    let completion = pool.pending.try_complete().expect("no CPU seated");
    mem.extents_mut().reclaim(&completion);
    let page = SOFT_TLB_PAGE_SIZE;
    let tail = TestSoftMmuMemory::POOL_BYTES - data.raw() - page;
    for (base, len) in [
        (0, data.raw()),
        (data.raw(), page),
        (data.raw() + page, tail),
    ] {
        assert!(mem.extents_mut().install(ExtentRecord::new(
            FrameGpa::new(base),
            len,
            TestSoftMmuMemory::GEN
        )));
    }
    (mem, code_va, data)
}

fn retirable_cpu(mem: &TestSoftMmuMemory, code_va: u64) -> SoftCpu {
    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RSP] = 0x0080_0000 + 4096;
    cpu.context_mut().gpr[reg::RDI] = RETIRE_DATA_VA;
    cpu.context_mut().cr3 = TestSoftMmuMemory::root().address().raw();
    cpu
}

fn bounded_relax() -> impl FnMut() -> Result<(), &'static str> {
    let deadline = std::time::Instant::now() + RETIRE_WAIT;
    move || {
        if std::time::Instant::now() > deadline {
            return Err("retirement wait exceeded its bound");
        }
        std::thread::yield_now();
        Ok(())
    }
}

/// Red-first (#607) at the soft CPU: a running peer whose inline JIT probe
/// hits a translation of the data frame. Without a shootdown that reaches
/// it, its next block reads the retired frame through the stale entry.
#[test]
fn running_peer_that_hits_through_step_block_misses_after_retirement() {
    let (mem, code_va, data) = setup_retirable_data();
    let mem = std::sync::Arc::new(std::sync::Mutex::new(mem));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let peer = {
        let mem = std::sync::Arc::clone(&mem);
        std::thread::spawn(move || {
            let mut cpu = retirable_cpu(&mem.lock().unwrap(), code_va);
            let expect = SoftCpuExit::Syscall {
                rip: code_va + 3,
                next_rip: code_va + 5,
            };
            // One run of blocks: running throughout, parked when it drops.
            let mut run = cpu.run();
            assert_eq!(run.step_block(&mut *mem.lock().unwrap()).unwrap(), expect);
            let misses = run.context().tlb_stats().misses;
            run.context_mut().set_rip(code_va);
            run.context_mut().gpr_mut()[reg::RAX] = 0;
            assert_eq!(run.step_block(&mut *mem.lock().unwrap()).unwrap(), expect);
            assert_eq!(run.context().gpr[reg::RAX], RETIRE_VALUE);
            assert_eq!(
                run.context().tlb_stats().misses,
                misses,
                "the second load hit the inline TLB"
            );
            ready_tx.send(()).unwrap();
            // Running between blocks until the retirement kicks it.
            let deadline = std::time::Instant::now() + RETIRE_WAIT;
            while !run.exit_requested() {
                assert!(std::time::Instant::now() < deadline, "no kick");
                std::thread::yield_now();
            }
            run.context_mut().set_rip(code_va);
            run.context_mut().gpr_mut()[reg::RAX] = 0;
            let exit = run.step_block(&mut *mem.lock().unwrap()).unwrap();
            let rax = run.context().gpr[reg::RAX];
            drop(run);
            (exit, rax)
        })
    };
    ready_rx.recv_timeout(RETIRE_WAIT).unwrap();
    let retirement = mem
        .lock()
        .unwrap()
        .extents_mut()
        .remove(data, None)
        .unwrap()
        .unwrap();
    let pending = retirement
        .pending
        .try_complete()
        .expect_err("the running peer has not reached block entry");
    let completion = pending
        .wait(None, bounded_relax())
        .map_err(|(_, error)| error)
        .unwrap();
    mem.lock().unwrap().extents_mut().reclaim(&completion);
    let (exit, rax) = peer.join().unwrap();
    assert_eq!(exit, pf(code_va, PF_ERR_USER, RETIRE_DATA_VA));
    assert_eq!(rax, 0, "no byte of the retired frame was read");
}

/// Host-side `translate_va` on a parked CPU after the retirement completed:
/// the admission serves the retirement before the TLB is probed.
#[test]
fn host_translate_va_after_completion_misses_on_a_parked_cpu() {
    let (mut mem, code_va, data) = setup_retirable_data();
    let mut cpu = retirable_cpu(&mem, code_va);
    let mut bytes = [0u8; 8];
    for _ in 0..2 {
        read_guest_bytes(
            cpu.context_mut(),
            &mut mem,
            RETIRE_DATA_VA,
            &mut bytes,
            SoftAccessKind::Read,
        )
        .unwrap();
    }
    assert_eq!(u64::from_le_bytes(bytes), RETIRE_VALUE);
    assert!(
        cpu.context().tlb_stats().hits > 0,
        "the helper hit its fill"
    );
    assert!(
        !cpu.context().seat().is_running(),
        "helpers leave it parked"
    );

    let retirement = mem.extents_mut().remove(data, None).unwrap().unwrap();
    let completion = retirement
        .pending
        .try_complete()
        .expect("a parked CPU never holds a retirement");
    mem.extents_mut().reclaim(&completion);
    assert!(
        translate_va(
            cpu.context_mut(),
            &mut mem,
            RETIRE_DATA_VA,
            SoftAccessKind::Read
        )
        .is_err(),
        "translate_va served a stale TLB addend"
    );
    assert!(
        read_guest_bytes(
            cpu.context_mut(),
            &mut mem,
            RETIRE_DATA_VA,
            &mut bytes,
            SoftAccessKind::Read,
        )
        .is_err()
    );
}

/// A CPU seated in inventory A, holding cached translations, gets nothing
/// through a memory of inventory B on any TLB-using path: B's retirements
/// would never reach its TLB, so every path fails closed before probing.
#[test]
fn a_cpu_of_another_inventory_gets_no_cached_translation_on_any_path() {
    let (mut mem_a, code_va, _) = setup_retirable_data();
    let (mut mem_b, _, _) = setup_retirable_data();
    let mut cpu = retirable_cpu(&mem_a, code_va);
    let mut bytes = [0u8; 8];
    for _ in 0..2 {
        read_guest_bytes(
            cpu.context_mut(),
            &mut mem_a,
            RETIRE_DATA_VA,
            &mut bytes,
            SoftAccessKind::Read,
        )
        .unwrap();
    }
    assert!(
        cpu.context().tlb_stats().hits > 0,
        "the TLB holds the entry"
    );
    let ctx = cpu.context_mut();
    assert!(translate_va(ctx, &mut mem_b, RETIRE_DATA_VA, SoftAccessKind::Read).is_err());
    assert!(translate_with_frame(ctx, &mut mem_b, RETIRE_DATA_VA, SoftAccessKind::Read).is_err());
    assert!(
        read_guest_bytes(
            ctx,
            &mut mem_b,
            RETIRE_DATA_VA,
            &mut bytes,
            SoftAccessKind::Read
        )
        .is_err()
    );
    assert!(write_guest_bytes(ctx, &mut mem_b, RETIRE_DATA_VA, &bytes).is_err());
    assert_eq!(
        cpu.step_block(&mut mem_b),
        Err(carrick_soft_x86::EmitError::ForeignInventory { va: code_va })
    );
    // The gate, not a missing entry, refused: inventory A still hits.
    assert!(
        translate_va(
            cpu.context_mut(),
            &mut mem_a,
            RETIRE_DATA_VA,
            SoftAccessKind::Read
        )
        .is_ok()
    );
}

/// Running and host admission are scopes: a finished run, a single
/// `step_block`, and a dropped `HostAccess` all leave the CPU parked, so a
/// host retirement completes at once instead of waiting on a forgotten park.
#[test]
fn every_run_and_host_access_parks_when_it_ends() {
    let (mut mem, code_va, data) = setup_retirable_data();
    let mut cpu = retirable_cpu(&mem, code_va);
    let expect = SoftCpuExit::Syscall {
        rip: code_va + 3,
        next_rip: code_va + 5,
    };
    step_ok(&mut cpu, &mut mem, expect);
    assert!(
        !cpu.context().seat().is_running(),
        "step_block parks after its block"
    );
    {
        let mut run = cpu.run();
        run.context_mut().set_rip(code_va);
        assert_eq!(run.step_block(&mut mem).unwrap(), expect);
        assert!(run.context().seat().is_running());
    }
    assert!(!cpu.context().seat().is_running(), "a dropped run parks");
    {
        let access = cpu.context_mut().admit_host_access(mem.extents()).unwrap();
        assert!(access.seat().is_running());
        // Dropped without any explicit release.
    }
    assert!(!cpu.context().seat().is_running(), "a dropped access parks");
    let retirement = mem.extents_mut().remove(data, None).unwrap().unwrap();
    let completion = retirement
        .pending
        .try_complete()
        .expect("no CPU is left running");
    mem.extents_mut().reclaim(&completion);
}

/// A CPU that retires from inside its own execution is served inline and
/// never kicked, so it completes without waiting on its own safe point.
#[test]
fn retirement_issued_by_a_running_cpu_completes_without_waiting_on_itself() {
    let (mut mem, code_va, data) = setup_retirable_data();
    let mut cpu = retirable_cpu(&mem, code_va);
    let expect = SoftCpuExit::Syscall {
        rip: code_va + 3,
        next_rip: code_va + 5,
    };
    let mut run = cpu.run();
    assert_eq!(run.step_block(&mut mem).unwrap(), expect);
    assert!(run.context().seat().is_running());

    // When a retirement is published without this running CPU as requester,
    // this CPU still owes it: waiting with `None` on this thread is refused,
    // not wedged, and passing `Some(run.requester())` serves it inline.
    let unserved = mem.extents_mut().retire_abandoned(None).unwrap();
    let (unserved, error) = unserved
        .wait(None, bounded_relax())
        .expect_err("its own thread runs a counted CPU that still owes the retirement");
    assert_eq!(error, RetirementWaitError::SelfWait);
    let c0 = unserved
        .wait(Some(run.requester()), bounded_relax())
        .map_err(|(_, error)| error)
        .unwrap();
    mem.extents_mut().reclaim(&c0);

    let kicks = mem.extents().retirement_kicks();
    let retirement = mem
        .extents_mut()
        .remove(data, Some(run.requester()))
        .unwrap()
        .unwrap();
    assert!(retirement.pending.counts(run.context().seat().cpu()));
    assert_eq!(
        mem.extents().retirement_kicks(),
        kicks,
        "never kicks itself"
    );
    let completion = retirement
        .pending
        .wait(Some(run.requester()), bounded_relax())
        .map_err(|(_, error)| error)
        .unwrap();
    mem.extents_mut().reclaim(&completion);
    run.context_mut().set_rip(code_va);
    assert_eq!(
        run.step_block(&mut mem).unwrap(),
        pf(code_va, PF_ERR_USER, RETIRE_DATA_VA)
    );
}

#[test]
fn page_fault_witnesses_read_write_ro_nx_smap_and_straddle_fetch() {
    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x48, 0x8B, 0x07, 0x0F, 0x05]);
    cpu.context_mut().gpr[reg::RDI] = 0xdead_0000;
    cpu.context_mut().gpr[reg::RAX] = 0x1234_5678;
    step_ok(&mut cpu, &mut mem, pf(code_va, PF_ERR_USER, 0xdead_0000));
    assert_eq!(cpu.context_mut().gpr[reg::RAX], 0x1234_5678);

    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x48, 0x89, 0x07, 0x0F, 0x05]);
    let ro_va = 0x0090_0000u64;
    mem.map_range(ro_va, 4096, PagePerms::USER_RO);
    cpu.context_mut().gpr[reg::RDI] = ro_va + 8;
    let pwu = PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER;
    step_ok(&mut cpu, &mut mem, pf(code_va, pwu, ro_va + 8));

    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x48, 0x8B, 0x07, 0x0F, 0x05]);
    let sup_va = 0x00a0_0000u64;
    mem.map_range(sup_va, 4096, PagePerms::KERNEL_RW);
    cpu.context_mut().gpr[reg::RDI] = sup_va;
    step_ok(
        &mut cpu,
        &mut mem,
        pf(code_va, PF_ERR_PRESENT | PF_ERR_USER, sup_va),
    );

    let nx_va = 0x00b0_0000u64;
    mem.map_range(nx_va, 4096, PagePerms::USER_RW);
    mem.write_direct(nx_va, &[0x90, 0x0F, 0x05]);
    cpu.context_mut().rip = nx_va;
    let pui = PF_ERR_PRESENT | PF_ERR_USER | PF_ERR_INSTR;
    step_ok(&mut cpu, &mut mem, pf(nx_va, pui, nx_va));

    let straddle_rip = code_va + 0xFFA;
    mem.write_direct(straddle_rip, &[0x48, 0xB8, 1, 2, 3, 4]);
    cpu.context_mut().rip = straddle_rip;
    let ui = PF_ERR_USER | PF_ERR_INSTR;
    step_ok(&mut cpu, &mut mem, pf(straddle_rip, ui, code_va + 0x1000));

    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x48, 0x8B, 0x07, 0x0F, 0x05]);
    mem.set_page_perms(code_va, PagePerms::KERNEL_RX);
    cpu.context_mut().set_smap_enabled(true);
    let user_data = 0x00c0_0000u64;
    mem.map_range(user_data, 4096, PagePerms::USER_RW);
    mem.write_direct(user_data, &0xCAFE_BABE_1234_5678u64.to_le_bytes());
    cpu.context_mut().set_cpl(0);
    cpu.context_mut().flush_tlb();
    cpu.context_mut().gpr[reg::RDI] = user_data;
    step_ok(&mut cpu, &mut mem, pf(code_va, PF_ERR_PRESENT, user_data));
    cpu.context_mut().rflags |= 1 << 18;
    cpu.context_mut().sync_tlb_tag_bits();
    step_ok(&mut cpu, &mut mem, sys(code_va + 3, code_va + 5));
    assert_eq!(cpu.context_mut().gpr[reg::RAX], 0xCAFE_BABE_1234_5678);
}

#[test]
fn invalid_opcode_witnesses_ud2_and_bad_encodings() {
    let (mut cpu, mut mem, code_va) = setup_snippet(&[0xB8, 42, 0, 0, 0, 0x0F, 0x0B]);
    step_ok(&mut cpu, &mut mem, ud(code_va + 5));
    assert_eq!(
        (cpu.context_mut().gpr[reg::RAX], cpu.context_mut().rip),
        (42, code_va + 5)
    );
    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x06]);
    step_ok(&mut cpu, &mut mem, ud(code_va));
}

#[test]
fn general_protection_witnesses_privileged_at_cpl3_and_sensitive_at_cpl0() {
    let cases: &[(&[u8], SensitiveOp)] = &[
        (&[0xFA], SensitiveOp::Cli),
        (&[0xFB], SensitiveOp::Sti),
        (&[0xF4], SensitiveOp::Hlt),
        (&[0x0F, 0x01, 0xF8], SensitiveOp::Swapgs),
        (&[0x48, 0xCF], SensitiveOp::Iretq),
        (&[0x48, 0x0F, 0x07], SensitiveOp::Sysret),
        (&[0x0F, 0x30], SensitiveOp::Wrmsr),
        (&[0x0F, 0x32], SensitiveOp::Rdmsr),
        (
            &[0x0F, 0x20, 0xD8],
            SensitiveOp::MovFromCr {
                cr: 3,
                gpr: reg::RAX,
            },
        ),
        (
            &[0x0F, 0x22, 0xD8],
            SensitiveOp::MovToCr {
                cr: 3,
                gpr: reg::RAX,
            },
        ),
        (&[0x0F, 0x01, 0xD1], SensitiveOp::Xsetbv),
        (&[0x0F, 0x01, 0xCA], SensitiveOp::Clac),
        (&[0x0F, 0x01, 0xCB], SensitiveOp::Stac),
        (
            &[0xE6, 0x80],
            SensitiveOp::OutImm {
                port: 0x80,
                size: 1,
            },
        ),
        (&[0xEE], SensitiveOp::OutDx { size: 1 }),
        (
            &[0xE4, 0x80],
            SensitiveOp::InImm {
                port: 0x80,
                size: 1,
            },
        ),
        (&[0xEC], SensitiveOp::InDx { size: 1 }),
        (&[0x0F, 0x01, 0x3F], SensitiveOp::Invlpg),
        (&[0x0F, 0x01, 0x17], SensitiveOp::Lgdt),
        (&[0x0F, 0x01, 0x1F], SensitiveOp::Lidt),
        (&[0x0F, 0x00, 0xD8], SensitiveOp::Ltr),
    ];

    for &(bytes, op) in cases {
        let (mut cpu, mut mem, code_va) = setup_snippet(bytes);
        let expected = match op {
            SensitiveOp::Clac | SensitiveOp::Stac => ud(code_va),
            _ => gp(code_va),
        };
        step_ok(&mut cpu, &mut mem, expected);
        mem.set_page_perms(code_va, PagePerms::KERNEL_RX);
        mem.set_page_perms(0x0080_1000, PagePerms::KERNEL_RW);
        cpu.context_mut().set_cpl(0);
        cpu.context_mut().flush_tlb();
        cpu.context_mut().rip = code_va;
        let next_rip = code_va + bytes.len() as u64;
        let expected_cpl0 = match op {
            SensitiveOp::OutImm { .. }
            | SensitiveOp::OutDx { .. }
            | SensitiveOp::InImm { .. }
            | SensitiveOp::InDx { .. } => SoftCpuExit::Sensitive {
                rip: code_va,
                next_rip,
                op,
            },
            SensitiveOp::Hlt => SoftCpuExit::Hlt {
                rip: code_va,
                next_rip,
            },
            SensitiveOp::Cli
            | SensitiveOp::Sti
            | SensitiveOp::Swapgs
            | SensitiveOp::MovFromCr { .. }
            | SensitiveOp::MovToCr { .. }
            | SensitiveOp::Clac
            | SensitiveOp::Stac
            | SensitiveOp::Invlpg => SoftCpuExit::Continue { next_rip },
            SensitiveOp::Sysret => SoftCpuExit::Continue { next_rip: 0 },
            SensitiveOp::Lgdt | SensitiveOp::Lidt => pf(code_va, 0, 0),
            SensitiveOp::Iretq
            | SensitiveOp::Wrmsr
            | SensitiveOp::Rdmsr
            | SensitiveOp::Xsetbv
            | SensitiveOp::Ltr => gp(code_va),
            _ => unreachable!(),
        };
        step_ok(&mut cpu, &mut mem, expected_cpl0);
    }
}

#[test]
fn general_protection_witnesses_non_canonical_and_unaligned_sse() {
    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x48, 0x8B, 0x07, 0x0F, 0x05]);
    cpu.context_mut().gpr[reg::RDI] = 0x0001_0000_0000_0000;
    step_ok(&mut cpu, &mut mem, gp(code_va));

    cpu.context_mut().rip = 0x0002_0000_0000_0000;
    step_ok(&mut cpu, &mut mem, gp(0x0002_0000_0000_0000));

    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x0F, 0x28, 0x07, 0x0F, 0x05]);
    let data_va = 0x0090_0000u64;
    mem.map_range(data_va, 4096, PagePerms::USER_RW);
    mem.write_direct(data_va + 4, &[0x11u8; 16]);
    cpu.context_mut().gpr[reg::RDI] = data_va + 4;
    step_ok(&mut cpu, &mut mem, gp(code_va));

    mem.write_direct(code_va, &[0x0F, 0x10, 0x07, 0x0F, 0x05]);
    cpu.context_mut().rip = code_va;
    step_ok(&mut cpu, &mut mem, sys(code_va + 3, code_va + 5));
    assert_eq!(
        cpu.context_mut().read_xmm(0),
        u128::from_le_bytes([0x11u8; 16])
    );
}

#[test]
fn divide_error_witnesses_div_idiv_zero_overflow_and_fault_priority() {
    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x48, 0xF7, 0xF1, 0x0F, 0x05]);
    cpu.context_mut().gpr[reg::RAX] = 100;
    step_ok(&mut cpu, &mut mem, de(code_va));
    assert_eq!(
        X86Exception::divide_error(code_va).vector,
        X86ExceptionVector::DivideError
    );

    cpu.context_mut().rip = code_va;
    (
        cpu.context_mut().gpr[reg::RDX],
        cpu.context_mut().gpr[reg::RAX],
        cpu.context_mut().gpr[reg::RCX],
    ) = (1, 0, 1);
    step_ok(&mut cpu, &mut mem, de(code_va));

    mem.write_direct(code_va, &[0x48, 0xF7, 0xF9, 0x0F, 0x05]);
    cpu.context_mut().rip = code_va;
    (
        cpu.context_mut().gpr[reg::RAX],
        cpu.context_mut().gpr[reg::RDX],
        cpu.context_mut().gpr[reg::RCX],
    ) = (i64::MIN as u64, u64::MAX, (-1i64) as u64);
    step_ok(&mut cpu, &mut mem, de(code_va));

    cpu.context_mut().rip = code_va;
    (
        cpu.context_mut().gpr[reg::RAX],
        cpu.context_mut().gpr[reg::RDX],
        cpu.context_mut().gpr[reg::RCX],
    ) = ((-100i64) as u64, u64::MAX, 7);
    step_ok(&mut cpu, &mut mem, sys(code_va + 3, code_va + 5));
    assert_eq!(
        (
            cpu.context_mut().gpr[reg::RAX] as i64,
            cpu.context_mut().gpr[reg::RDX] as i64
        ),
        (-14, -2)
    );

    mem.write_direct(code_va, &[0x48, 0xF7, 0x37, 0x0F, 0x05]);
    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RDI] = 0x0000_5555_beef_0000;
    step_ok(
        &mut cpu,
        &mut mem,
        pf(code_va, PF_ERR_USER, 0x0000_5555_beef_0000),
    );
}

#[test]
fn page_crossing_bounce_buffer_handles_read_write_rmw_and_second_page_fault_atomicity() {
    let code = &[
        0x48, 0x8B, 0x07, 0x48, 0x01, 0x1F, 0x48, 0x89, 0x06, 0x0F, 0x05,
    ];
    let (mut cpu, mut mem, code_va) = setup_snippet(code);
    let base_va = 0x1000_0000u64;
    mem.map_range(base_va, 3 * 4096, PagePerms::USER_RW);

    let (straddle_a, straddle_b, init_val) =
        (base_va + 0xFFD, base_va + 0x1FF9, 0x0102_0304_0506_0708u64);
    mem.write_direct(straddle_a, &init_val.to_le_bytes());
    (
        cpu.context_mut().gpr[reg::RDI],
        cpu.context_mut().gpr[reg::RSI],
        cpu.context_mut().gpr[reg::RBX],
    ) = (straddle_a, straddle_b, 0x1000_0000_0000_0001);

    step_ok(&mut cpu, &mut mem, sys(code_va + 9, code_va + 11));
    assert_eq!(cpu.context_mut().gpr[reg::RAX], init_val);

    let updated_a = u64::from_le_bytes(mem.read_direct(straddle_a, 8).unwrap().try_into().unwrap());
    assert_eq!(updated_a, init_val.wrapping_add(0x1000_0000_0000_0001));
    let written_b = u64::from_le_bytes(mem.read_direct(straddle_b, 8).unwrap().try_into().unwrap());
    assert_eq!(written_b, init_val);

    mem.set_page_perms(base_va + 0x1000, PagePerms::USER_RO);
    cpu.context_mut().flush_tlb();
    let before_bytes = mem.read_direct(straddle_a, 8).unwrap();

    mem.write_direct(code_va, &[0x48, 0x89, 0x1F, 0x0F, 0x05]);
    cpu.context_mut().rip = code_va;
    (
        cpu.context_mut().gpr[reg::RDI],
        cpu.context_mut().gpr[reg::RBX],
    ) = (straddle_a, u64::MAX);

    let pwu = PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER;
    step_ok(&mut cpu, &mut mem, pf(code_va, pwu, base_va + 0x1000));
    assert_eq!(before_bytes, mem.read_direct(straddle_a, 8).unwrap());
}

/// The host must never see a lock across two cache lines. Its CPU would stop the whole machine for it, and its kernel may
/// slow us down for that, or end us. So this CPU stops its neighbours, and the host locks nothing but a copy.
#[test]
fn a_lock_across_two_lines_isnt_the_hosts() {
    // With RAX as the address, RCX as the operand, and the size. The two that compare store nothing but what they read.
    type Case = (&'static [u8], u64, fn(u64) -> u64);
    let cases: [Case; 9] = [
        (&[0x66, 0xf0, 0xff, 0x00], 2, |old| old + 1), // lock inc word ptr [rax]
        (&[0xf0, 0xff, 0x00], 4, |old| old + 1),       // lock inc dword ptr [rax]
        (&[0xf0, 0x48, 0xff, 0x00], 8, |old| old + 1), // lock inc qword ptr [rax]
        (&[0xf0, 0x48, 0x0f, 0xc1, 0x08], 8, |old| old + 5), // lock xadd [rax], rcx
        (&[0x48, 0x87, 0x08], 8, |_| 5),               // xchg [rax], rcx
        (&[0xf0, 0x0f, 0xb3, 0x08], 4, |old| old & !(1 << 5)), // lock btr dword ptr [rax], ecx
        (&[0xf0, 0x48, 0x0f, 0xab, 0x08], 8, |old| old | 1 << 60), // lock bts [rax], rcx
        (&[0xf0, 0x48, 0x0f, 0xb1, 0x08], 8, |old| old), // lock cmpxchg [rax], rcx
        (&[0xf0, 0x0f, 0xc7, 0x08], 8, |old| old),     // lock cmpxchg8b [rax]
    ];
    let (line, page) = (0x0080_0040, 0x0080_1000);
    let start = 0x0000_0000_1234_5678_u64;
    for (code, size, new) in cases {
        let bytes = [code, &[0x0f, 0x05]].concat();
        let (mut cpu, mut mem, va) = setup_snippet(&bytes);
        let end = va + code.len() as u64;
        // The number of a bit can lead to another word: bit 700 is bit 60 of the tenth one.
        let (operand, ahead) = if code.contains(&0xab) {
            (700, 80)
        } else {
            (5, 0)
        };
        let mut run = |at: u64| {
            mem.write_direct(at - 8, &[0xee; 32]);
            mem.write_direct(at, &start.to_le_bytes()[..size as usize]);
            let ctx = cpu.context_mut();
            ctx.rip = va;
            (ctx.gpr[reg::RAX], ctx.gpr[reg::RCX]) = (at - ahead, operand);
            let before = ctx.times_alone();
            step_ok(&mut cpu, &mut mem, sys(end, end + 2));
            let mut want = [0xee; 32];
            want[8..][..size as usize].copy_from_slice(&new(start).to_le_bytes()[..size as usize]);
            let found = mem.read_direct(at - 8, 32).unwrap();
            assert_eq!(found, want, "{code:02x?} at {at:x}");
            cpu.context().times_alone() - before
        };
        for end in [line, page] {
            // The first time it has no translation yet, and the second time it has.
            for _ in 0..2 {
                assert_eq!(run(end - size), 0, "{code:02x?} in one line");
                assert_eq!(run(end - size + 1), 1, "{code:02x?} across two");
                assert_eq!(run(end - 1), 1, "{code:02x?} across two");
                assert_eq!(run(end), 0, "{code:02x?} in the next line");
            }
        }
    }
    // Whoever doesn't lock stops nobody within a page.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x48, 0xff, 0x00, 0x0f, 0x05]);
    cpu.context_mut().gpr[reg::RAX] = line - 1;
    step_ok(&mut cpu, &mut mem, sys(va + 3, va + 5));
    assert_eq!(cpu.context().times_alone(), 0);
}

#[test]
fn virtualized_r14_r15_and_fs_gs_bases_work_transparently() {
    let code = &[
        0x4F, 0x8D, 0x74, 0xBE, 0x10, 0x4D, 0x8B, 0x3E, 0x64, 0x4C, 0x03, 0x3C, 0x25, 0x08, 0x00,
        0x00, 0x00, 0x65, 0x4C, 0x03, 0x3C, 0x25, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ];
    let (mut cpu, mut mem, code_va) = setup_snippet(code);
    let (data_va, tls_va) = (0x2000_0000u64, 0x3000_0000u64);
    mem.map_range(data_va, 4096, PagePerms::USER_RW);
    mem.map_range(tls_va, 4096, PagePerms::USER_RW);

    (
        cpu.context_mut().gpr[reg::R14],
        cpu.context_mut().gpr[reg::R15],
    ) = (data_va, 0x20);
    let target_addr = data_va + 0x20 * 4 + 0x10;
    mem.write_direct(target_addr, &1000u64.to_le_bytes());
    cpu.context_mut().set_fs_base(tls_va + 0x100).unwrap();
    cpu.context_mut().set_gs_base(tls_va + 0x200).unwrap();
    mem.write_direct(tls_va + 0x108, &200u64.to_le_bytes());
    mem.write_direct(tls_va + 0x210, &34u64.to_le_bytes());

    step_ok(&mut cpu, &mut mem, sys(code_va + 26, code_va + 28));
    assert_eq!(
        (
            cpu.context_mut().gpr[reg::R14],
            cpu.context_mut().gpr[reg::R15]
        ),
        (target_addr, 1234)
    );
}

#[test]
fn cflow_call_and_ret_fault_atomicity_preserves_rsp_and_rip() {
    let (mut cpu, mut mem, code_va) = setup_snippet(&[0xE8, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x05]);
    let unmapped_sp = 0x0000_7000_0000_0000u64;
    cpu.context_mut().gpr[reg::RSP] = unmapped_sp;
    let wu = PF_ERR_WRITE | PF_ERR_USER;
    step_ok(&mut cpu, &mut mem, pf(code_va, wu, unmapped_sp - 8));
    assert_eq!(
        (cpu.context_mut().rip, cpu.context_mut().gpr[reg::RSP]),
        (code_va, unmapped_sp)
    );

    let (data_va, ro_stack_va) = (0x2000_0000u64, 0x3000_0000u64);
    mem.map_range(data_va, 4096, PagePerms::USER_RW);
    mem.map_range(ro_stack_va, 4096, PagePerms::USER_RO);
    mem.write_direct(data_va, &(code_va + 0x100).to_le_bytes());
    mem.write_direct(code_va, &[0xFF, 0x17, 0x0F, 0x05]);
    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RDI] = data_va;
    cpu.context_mut().gpr[reg::RSP] = ro_stack_va + 0x100;
    let pwu = PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER;
    step_ok(&mut cpu, &mut mem, pf(code_va, pwu, ro_stack_va + 0xF8));
    assert_eq!(
        (cpu.context_mut().rip, cpu.context_mut().gpr[reg::RSP]),
        (code_va, ro_stack_va + 0x100)
    );

    mem.write_direct(code_va, &[0xC3, 0x0F, 0x05]);
    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RSP] = unmapped_sp;
    step_ok(&mut cpu, &mut mem, pf(code_va, PF_ERR_USER, unmapped_sp));
    assert_eq!(
        (cpu.context_mut().rip, cpu.context_mut().gpr[reg::RSP]),
        (code_va, unmapped_sp)
    );
}

#[test]
fn string_instructions_rep_movsb_stosb_cmpsb_work_across_pages() {
    let code = &[
        0xFC, 0xF3, 0xA4, 0x0F, 0x05, 0xF3, 0xAA, 0x0F, 0x05, 0xF3, 0xA6, 0x0F, 0x05,
    ];
    let (mut cpu, mut mem, code_va) = setup_snippet(code);
    let (src_va, dst_va) = (0x2000_0000u64, 0x3000_0000u64);
    mem.map_range(src_va, 8192, PagePerms::USER_RW);
    mem.map_range(dst_va, 8192, PagePerms::USER_RW);

    let pattern: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    mem.write_direct(src_va + 0xFF0, &pattern);
    cpu.context_mut().gpr[reg::RSI] = src_va + 0xFF0;
    cpu.context_mut().gpr[reg::RDI] = dst_va + 0xFF0;
    cpu.context_mut().gpr[reg::RCX] = 32;

    step_ok(&mut cpu, &mut mem, sys(code_va + 3, code_va + 5));
    let g = &cpu.context_mut().gpr;
    assert_eq!(
        (g[reg::RCX], g[reg::RSI], g[reg::RDI]),
        (0, src_va + 0x1010, dst_va + 0x1010)
    );
    assert_eq!(mem.read_direct(dst_va + 0xFF0, 32).unwrap(), pattern);

    cpu.context_mut().rip = code_va + 5;
    cpu.context_mut().gpr[reg::RDI] = dst_va + 0xFF8;
    cpu.context_mut().gpr[reg::RAX] = 0x5A;
    cpu.context_mut().gpr[reg::RCX] = 16;
    step_ok(&mut cpu, &mut mem, sys(code_va + 7, code_va + 9));
    assert_eq!(
        (
            cpu.context_mut().gpr[reg::RCX],
            mem.read_direct(dst_va + 0xFF8, 16).unwrap()
        ),
        (0, vec![0x5Au8; 16])
    );

    cpu.context_mut().rip = code_va + 9;
    cpu.context_mut().gpr[reg::RSI] = src_va + 0xFF0;
    cpu.context_mut().gpr[reg::RDI] = dst_va + 0xFF0;
    cpu.context_mut().gpr[reg::RCX] = 32;
    step_ok(&mut cpu, &mut mem, sys(code_va + 11, code_va + 13));
    assert_eq!(
        (
            cpu.context_mut().gpr[reg::RCX],
            cpu.context_mut().rflags & (1 << 6)
        ),
        (23, 0)
    );
}

/// If `REPE SCAS` meets a missing page half way, whoever serves the fault sees the flags as they were before the
/// instruction (Intel's manual, volume 2B, "REPE/REPZ"). The registers say how far it came. Then the page is there, and the
/// program goes on to the right end. The engine takes a break after 4096 rounds, and nothing of all this may show it.
#[test]
fn a_fault_in_the_middle_of_a_comparison_keeps_the_flags() {
    let code = [0xf3, 0xae, 0x0f, 0x05]; // repe scasb; syscall
    let (data, before) = (0x1000_0000_u64, 0x202 | 0x881); // OF, SF and CF. A comparison of equal bytes gives ZF and PF
    for good in [1, 100, 4095, 4096, 4097, 9000] {
        let (mut cpu, mut mem, va) = setup_snippet(&code);
        mem.map_range(data, 3 * 4096, PagePerms::USER_RW);
        let hole = data + 3 * 4096;
        let ctx = cpu.context_mut();
        ctx.rflags = before;
        (ctx.gpr[reg::RAX], ctx.gpr[reg::RCX]) = (0, good + 7);
        ctx.gpr[reg::RDI] = hole - good;
        let run = |cpu: &mut SoftCpu, mem: &mut TestSoftMmuMemory| {
            loop {
                match cpu.step_block(mem).unwrap() {
                    SoftCpuExit::Continue { .. } => {}
                    end => break end,
                }
            }
        };
        assert_eq!(run(&mut cpu, &mut mem), pf(va, PF_ERR_USER, hole));
        let ctx = cpu.context();
        assert_eq!((ctx.gpr[reg::RDI], ctx.gpr[reg::RCX]), (hole, 7));
        assert_eq!(ctx.rflags, before, "the flags after {good} rounds");

        // The fourth byte of the page is another one: 0 less 1 gives CF, PF, AF and SF.
        mem.map_range(hole, 4096, PagePerms::USER_RW);
        mem.write_direct(hole, &[0, 0, 0, 1, 0]);
        assert_eq!(run(&mut cpu, &mut mem), sys(va + 2, va + 4));
        let ctx = cpu.context();
        let end = (ctx.gpr[reg::RDI], ctx.gpr[reg::RCX], ctx.rflags);
        assert_eq!(
            end,
            (hole + 4, 3, 0x202 | 0x95),
            "the program's end after {good} rounds"
        );
    }
}

#[test]
fn alias_writes_advance_code_frame_generation() {
    let (mut cpu, mut mem, code_va) = setup_snippet(&[0x48, 0x89, 0x07, 0x0F, 0x05]);
    let (code2_va, alias_va) = (0x2000_0000u64, 0x5000_3000u64);
    mem.map_range(code2_va, 4096, PagePerms::USER_RWX);
    let shared_frame = mem.frame_for_va(code2_va).unwrap();
    mem.map_alias(alias_va, shared_frame, PagePerms::USER_RW);
    mem.write_direct(code2_va, &[0x90, 0x0F, 0x05]);

    let (_, auth_frame) =
        translate_with_frame(cpu.context_mut(), &mut mem, code2_va, SoftAccessKind::Read)
            .expect("resolve shared frame");

    cpu.context_mut().gpr[reg::RDI] = alias_va + 0x100;
    cpu.context_mut().gpr[reg::RAX] = 11;
    step_ok(&mut cpu, &mut mem, sys(code_va + 3, code_va + 5));
    assert_eq!(mem.extents().code().version(auth_frame), 0);

    cpu.context_mut().rip = code2_va;
    step_ok(&mut cpu, &mut mem, sys(code2_va + 1, code2_va + 3));
    assert_eq!(mem.extents().code().version(auth_frame), 1);

    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RDI] = alias_va + 0x100;
    cpu.context_mut().gpr[reg::RAX] = 22;
    step_ok(&mut cpu, &mut mem, sys(code_va + 3, code_va + 5));
    assert_eq!(mem.extents().code().version(auth_frame), 2);
}

#[repr(C)]
#[derive(Clone, Debug, Default)]
struct NativeDiffState {
    gpr: [u64; 16],
    rflags: u64,
    host_rsp_save: u64,
}

const NATIVE_DIFF_PROLOGUE: &[u8; 88] = b"\
\x55\x53\x41\x54\x41\x55\x41\x56\x41\x57\x57\x48\x89\xA7\x88\x00\x00\x00\xFF\xB7\x80\x00\x00\x00\x9D\x48\x8B\x07\x48\x8B\x4F\x08\x48\x8B\x57\x10\x48\x8B\x5F\x18\x48\x8B\x67\x20\x48\x8B\x6F\x28\x48\x8B\x77\x30\x4C\x8B\x47\x40\x4C\x8B\x4F\x48\x4C\x8B\x57\x50\x4C\x8B\x5F\x58\x4C\x8B\x67\x60\x4C\x8B\x6F\x68\x4C\x8B\x77\x70\x4C\x8B\x7F\x78\x48\x8B\x7F\x38";

const NATIVE_DIFF_EPILOGUE_TAIL: &[u8; 84] = b"\
\x48\x89\x4F\x08\x48\x89\x57\x10\x48\x89\x5F\x18\x48\x89\x67\x20\x48\x89\x6F\x28\x48\x89\x77\x30\x4C\x89\x47\x40\x4C\x89\x4F\x48\x4C\x89\x57\x50\x4C\x89\x5F\x58\x4C\x89\x67\x60\x4C\x89\x6F\x68\x4C\x89\x77\x70\x4C\x89\x7F\x78\x48\x8B\xA7\x88\x00\x00\x00\x9C\x58\x48\x89\x87\x80\x00\x00\x00\x5F\x41\x5F\x41\x5E\x41\x5D\x41\x5C\x5B\x5D\xC3";

struct Xorshift64(u64);

impl Xorshift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn gen_random_block(rng: &mut Xorshift64) -> Vec<u8> {
    const REGS: [u8; 14] = [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let num_insns = 8 + (rng.next() as usize % 16);
    let mut out = Vec::new();
    for _ in 0..num_insns {
        let pick = (rng.next() % 12) as u8;
        let dst = REGS[(rng.next() as usize) % REGS.len()];
        let src = REGS[(rng.next() as usize) % REGS.len()];
        let rex_w = if (rng.next() & 1) != 0 { 0x48 } else { 0x40 };
        let rex_r = if dst >= 8 { 0x04 } else { 0 };
        let rex_b = if src >= 8 { 0x01 } else { 0 };
        let (rex, modrm_rr) = (rex_w | rex_r | rex_b, 0xC0 | ((dst & 7) << 3) | (src & 7));

        match pick {
            0..=4 => {
                const OPS: [u8; 8] = [0x03, 0x2B, 0x33, 0x0B, 0x23, 0x3B, 0x13, 0x1B];
                if rex != 0x40 {
                    out.push(rex);
                }
                out.extend_from_slice(&[OPS[(rng.next() as usize) % OPS.len()], modrm_rr]);
            }
            5 => {
                if rex != 0x40 {
                    out.push(rex);
                }
                out.extend_from_slice(&[0x0F, 0xAF, modrm_rr]);
            }
            6 => {
                const SUBOPS: [u8; 5] = [4, 5, 7, 0, 1];
                let sub = SUBOPS[(rng.next() as usize) % SUBOPS.len()];
                let r_b = rex_w | if dst >= 8 { 0x01 } else { 0 };
                if r_b != 0x40 {
                    out.push(r_b);
                }
                let imm = (rng.next() as u8) & 31;
                out.extend_from_slice(&[0xC1, 0xC0 | (sub << 3) | (dst & 7), imm]);
            }
            7 => {
                let disp = (rng.next() % 120) as u8;
                out.extend_from_slice(&[0x48 | rex_r, 0x8B, 0x45 | ((dst & 7) << 3), disp]);
            }
            8 => {
                let (disp, r) = ((rng.next() % 120) as u8, 0x48 | ((src >> 3) * 4));
                out.extend_from_slice(&[r, 0x89, 0x45 | ((src & 7) << 3), disp]);
            }
            9 => {
                let (disp, r) = ((rng.next() % 120) as u8, 0x48 | ((src >> 3) * 4));
                let op = if (rng.next() & 1) == 0 { 0x01 } else { 0x31 };
                out.extend_from_slice(&[r, op, 0x45 | ((src & 7) << 3), disp]);
            }
            10 if src != 4 && src != 12 && dst != 4 => {
                let r = 0x48 | rex_r | rex_b | ((dst >> 3) * 2);
                let (sib, disp) = (0x80 | ((dst & 7) << 3) | (src & 7), (rng.next() % 64) as u8);
                out.extend_from_slice(&[r, 0x8D, 0x44 | ((dst & 7) << 3), sib, disp]);
            }
            _ => {
                if src >= 8 {
                    out.push(0x41);
                }
                out.push(0x50 + (src & 7));
                if dst >= 8 {
                    out.push(0x41);
                }
                out.push(0x58 + (dst & 7));
            }
        }
    }
    out
}

#[test]
fn differential_property_tests_match_native_host_x86_64_cpu() {
    let mut rng = Xorshift64(0x853c_49e6_748f_ea9b);
    let mut native_jit = JitCodeBuffer::new(64 * 1024).expect("native diff JIT");
    const ARITH_FLAGS: u64 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);

    for trial in 0..200 {
        let body = gen_random_block(&mut rng);
        let mut guest_code = body.clone();
        guest_code.extend_from_slice(&[0x0F, 0x05]);

        let (code_va, data_va, stack_va) = (0x0040_0000u64, 0x2000_0000u64, 0x3000_0000u64);
        let mut mem = TestSoftMmuMemory::new();
        let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
        mem.map_range(code_va, 4096, PagePerms::USER_RX);
        mem.write_direct(code_va, &guest_code);
        mem.map_range(data_va, 8192, PagePerms::USER_RW);
        mem.map_range(stack_va, 8192, PagePerms::USER_RW);

        let host_data: Vec<u8> = (0..8192).map(|_| rng.next() as u8).collect();
        let host_stack: Vec<u8> = (0..8192).map(|_| rng.next() as u8).collect();
        mem.write_direct(data_va, &host_data);
        mem.write_direct(stack_va, &host_stack);

        let mut init_gprs = [0u64; 16];
        init_gprs.iter_mut().for_each(|g| *g = rng.next());
        let (rbp_offset, rsp_offset) = (0xFE0u64, 4096u64);
        let init_flags = 0x202 | (rng.next() & ARITH_FLAGS);

        cpu.context_mut().flush_tlb();
        cpu.context_mut().gpr = init_gprs;
        (
            cpu.context_mut().gpr[reg::RBP],
            cpu.context_mut().gpr[reg::RSP],
        ) = (data_va + rbp_offset, stack_va + rsp_offset);
        (cpu.context_mut().rip, cpu.context_mut().rflags) = (code_va, init_flags);

        let end_va = code_va + body.len() as u64;
        step_ok(&mut cpu, &mut mem, sys(end_va, end_va + 2));

        let (mut host_data_mut, mut host_stack_mut) = (host_data, host_stack);
        let mut native_state = NativeDiffState {
            gpr: init_gprs,
            rflags: init_flags,
            host_rsp_save: 0,
        };
        native_state.gpr[reg::RBP] = (host_data_mut.as_mut_ptr() as u64) + rbp_offset;
        native_state.gpr[reg::RSP] = (host_stack_mut.as_mut_ptr() as u64) + rsp_offset;
        let sb = ((&raw mut native_state) as usize as u64).to_le_bytes();

        let mut native_code = Vec::with_capacity(200 + body.len());
        for s in [
            &NATIVE_DIFF_PROLOGUE[..],
            &body,
            &[0x48, 0xA3],
            &sb,
            &[0x48, 0x89, 0xF8, 0x48, 0xBF],
            &sb,
            &[0x48, 0x89, 0x47, 0x38],
            &NATIVE_DIFF_EPILOGUE_TAIL[..],
        ] {
            native_code.extend_from_slice(s);
        }

        let native_exec = native_jit.publish(&native_code).unwrap();
        // SAFETY: `native_code` is such a function, and `native_jit` keeps it. It touches only the state.
        unsafe {
            let run_fn: unsafe extern "sysv64" fn(*mut NativeDiffState) =
                std::mem::transmute(native_exec as usize);
            run_fn(&raw mut native_state);
        }

        let (d_base, s_base) = (
            host_data_mut.as_ptr() as u64,
            host_stack_mut.as_ptr() as u64,
        );
        for r in 0..16 {
            let (soft_v, nat_v) = match r {
                reg::RBP => (
                    cpu.context_mut().gpr[r] - data_va,
                    native_state.gpr[r] - d_base,
                ),
                reg::RSP => (
                    cpu.context_mut().gpr[r] - stack_va,
                    native_state.gpr[r] - s_base,
                ),
                _ => (cpu.context_mut().gpr[r], native_state.gpr[r]),
            };
            assert_eq!(soft_v, nat_v, "trial {trial}: GPR {r} mismatch");
        }
        assert_eq!(
            cpu.context_mut().rflags & ARITH_FLAGS,
            native_state.rflags & ARITH_FLAGS
        );
        assert_eq!(mem.read_direct(data_va, 8192).unwrap(), host_data_mut);
        assert_eq!(mem.read_direct(stack_va, 8192).unwrap(), host_stack_mut);
    }
}

// Review regressions: safe to run against the pre-fix translator as well.
#[test]
fn implicit_masked_store_cannot_write_a_host_address() {
    let mut host_bytes = [0x55u8; 16];
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0xf7, 0xc1, 0x0f, 0x05]);
    cpu.context_mut().gpr[reg::RDI] = host_bytes.as_mut_ptr() as u64;
    cpu.context_mut().write_xmm(0, u128::MAX);
    cpu.context_mut().write_xmm(1, u128::MAX);
    let result = cpu.step_block(&mut mem).unwrap();
    assert_eq!(host_bytes, [0x55; 16], "guest store escaped soft memory");
    assert_eq!(
        result,
        pf(
            va,
            PF_ERR_WRITE | PF_ERR_USER,
            cpu.context_mut().gpr[reg::RDI]
        )
    );
}

#[test]
fn ignored_legacy_segment_prefixes_execute_in_long_mode() {
    for prefix in [0x26, 0x2e, 0x36, 0x3e] {
        let (mut cpu, mut mem, va) = setup_snippet(&[prefix, 0x66, 0x90, 0x0f, 0x05]);
        step_ok(&mut cpu, &mut mem, sys(va + 3, va + 5));
    }
    let (mut cpu, mut mem, va) =
        setup_snippet(&[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, 0x0f, 0x05]);
    step_ok(&mut cpu, &mut mem, sys(va + 10, va + 12));

    for marker in [0xfa, 0xfb] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0x0f, 0x1e, marker, 0x0f, 0x05]);
        step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
    }
    let (mut cpu, mut mem, va) = setup_snippet(&[0x3e, 0xff, 0xe0]);
    cpu.context_mut().gpr[reg::RAX] = va + 3;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 3 },
    );
    let (mut cpu, mut mem, va) = setup_snippet(&[0x2e, 0x74, 0]);
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 3 },
    );
}

#[test]
fn unsupported_ymm_state_is_neither_advertised_nor_executed() {
    use carrick_soft_x86::CpuidAuthority;

    let views: [Box<dyn CpuidAuthority>; 1] = [Box::new(RevokedFeatures)];
    for view in views {
        let (_, mut mem, va) = setup_snippet(&[]);
        let mut cpu = SoftCpu::with_cpuid_view(mem.extents(), view).unwrap();
        cpu.context_mut().gpr[reg::RAX] = 1;
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xa2]);
        assert_eq!(
            cpu.context().gpr[reg::RCX] & ((1 << 28) | (1 << 12) | (1 << 29)),
            0
        );
        cpu.context_mut().gpr[reg::RAX] = 0x0d;
        cpu.context_mut().gpr[reg::RCX] = 0;
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xa2]);
        assert_eq!(cpu.context().gpr[reg::RAX], 3);

        // XSETBV must refuse component 2 because the view does not expose it,
        // not because of CPL or OSXSAVE (Intel SDM Vol. 2, XSETBV).
        cpu.context_mut().cpl = 0;
        cpu.context_mut().cr4 &= !((1 << 20) | (1 << 21));
        cpu.context_mut().cr4 |= 1 << 18;
        cpu.context_mut().gpr[reg::RCX] = 0;
        cpu.context_mut().gpr[reg::RDX] = 0;
        cpu.context_mut().gpr[reg::RAX] = 7;
        assert_eq!(avx_run(&mut cpu, &mut mem, va, &[0x0f, 0x01, 0xd1]), gp(va));
        assert_eq!(cpu.context().xcr0, 3);
        // A block end must never make disabled YMM upper halves observable.
        assert_eq!(
            avx_run(&mut cpu, &mut mem, va, &[0xc5, 0xfc, 0x57, 0xc0]),
            ud(va)
        );
    }
}

#[test]
fn complete_f3_instruction_at_page_end_does_not_fetch_next_page() {
    for bytes in [&[0xf3, 0x90][..], &[0xf3, 0xc3], &[0xf3, 0xa4]] {
        let (mut cpu, mut mem, va) = setup_snippet(&[]);
        let ip = va + 4096 - bytes.len() as u64;
        mem.write_direct(ip, bytes);
        let planned =
            carrick_soft_x86::plan_block_from_memory(ip, 1, 4096, cpu.context_mut(), &mut mem);
        assert!(
            planned.is_ok(),
            "complete F3 encoding spuriously fetched: {bytes:x?}: {planned:?}"
        );
    }
}

#[test]
fn oversized_and_unknown_memory_images_never_enter_native_memory_path() {
    for bytes in [&[0xdd, 0x37][..], &[0xdd, 0x27], &[0xd9, 0x27]] {
        // fnsave/frstor/fldenv
        let decoded = carrick_soft_x86::classify(bytes, 0x400000).unwrap();
        assert_ne!(
            decoded.class,
            carrick_soft_x86::InsnClass::Body,
            "unbounded legacy state image admitted"
        );
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        cpu.context_mut().gpr[reg::RDI] = 0x2000_0ff0;
        mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
        let write = bytes[1] == 0x37;
        step_ok(
            &mut cpu,
            &mut mem,
            pf(
                va,
                PF_ERR_USER | if write { PF_ERR_WRITE } else { 0 },
                0x2000_1000,
            ),
        );
    }
}

#[test]
fn native_admission_denies_unimplemented_host_features() {
    use carrick_soft_x86::{InsnClass, classify};
    let cases: &[&[u8]] = &[
        &[0x0f, 0xc7, 0x2f],             // xsaves
        &[0x0f, 0xc7, 0x1f],             // xrstors
        &[0x0f, 0x01, 0xc8],             // monitor
        &[0x0f, 0x01, 0xc9],             // mwait
        &[0x66, 0x0f, 0x38, 0x82, 0x07], // invpcid
        &[0x0f, 0x01, 0xc1],             // vmcall
        &[0xf3, 0x0f, 0xc7, 0xf8],       // rdpid
        &[0x0f, 0x01, 0xfc],             // clzero
        &[0x66, 0x0f, 0x38, 0xf8, 0x07], // movdir64b
        &[0xf2, 0x0f, 0x38, 0xf8, 0x07], // enqcmd
        &[0xf3, 0x0f, 0x38, 0xf8, 0x07], // enqcmds
        &[0xf3, 0x0f, 0xae, 0xf0],       // umonitor
    ];
    for bytes in cases {
        assert_eq!(
            classify(bytes, 0x400000).unwrap().class,
            InsnClass::InvalidOpcode,
            "{bytes:x?}"
        );
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        cpu.context_mut().gpr[reg::RDI] = 1; // dangerous if admitted natively
        step_ok(&mut cpu, &mut mem, ud(va));
    }
    let (mut cpu, mut mem, va) = setup_snippet(&[0x0f, 0x33]); // rdpmc requires a privileged exit
    step_ok(&mut cpu, &mut mem, gp(va));
}

#[test]
fn breakpoints_and_software_interrupts_have_typed_exits() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xcc, 0xcd, 0x80]);
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::Breakpoint,
            va + 1,
            None,
            None,
        )),
    );
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::SoftwareInterrupt {
            vector: 0x80,
            rip: va + 1,
            next_rip: va + 3,
        },
    );
}

#[test]
fn guest_rsp_values_survive_native_ops_memory_helpers_and_exits() {
    // mov rsp,1; mov rax,rsp; add rsp,7; mov [rsp],rax
    let (mut cpu, mut mem, va) = setup_snippet(&[
        0xbc, 1, 0, 0, 0, 0x48, 0x89, 0xe0, 0x48, 0x83, 0xc4, 7, 0x48, 0x89, 0x04, 0x24,
    ]);
    step_ok(
        &mut cpu,
        &mut mem,
        pf(va + 12, PF_ERR_USER | PF_ERR_WRITE, 8),
    );
    assert_eq!(cpu.context_mut().gpr[reg::RSP], 8);
    assert_eq!(cpu.context_mut().gpr[reg::RAX], 1);
}

#[test]
fn rip_relative_word_lea_preserves_upper_destination_bits() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x44, 0x8d, 0x3d, 1, 0, 0, 0, 0x0f, 0x05]);
    cpu.context_mut().gpr[reg::R15] = 0x1234_5678_9abc_ffff;
    step_ok(&mut cpu, &mut mem, sys(va + 8, va + 10));
    assert_eq!(
        cpu.context_mut().gpr[reg::R15],
        0x1234_5678_9abc_0000 | ((va + 9) & 0xffff)
    );
}

#[test]
fn masked_store_crosses_pages_without_changing_disabled_bytes() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0xf7, 0xc1, 0x0f, 0x05]);
    let addr = 0x2000_0ff8;
    mem.map_range(0x2000_0000, 8192, PagePerms::USER_RW);
    mem.write_direct(addr, &[0x55; 16]);
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().write_xmm(0, u128::MAX);
    cpu.context_mut().write_xmm(1, 0x80 | (0x80 << 120));
    step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
    let mut expected = [0x55; 16];
    expected[0] = 0xff;
    expected[15] = 0xff;
    assert_eq!(mem.read_direct(addr, 16).unwrap(), expected);
}

#[test]
fn sse_exceptions_and_reserved_mxcsr_bits_are_guest_faults() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0x0f, 0x5e, 0xc1, 0x0f, 0x05]); // divss xmm0,xmm1
    cpu.context_mut().write_xmm(0, 1.0f32.to_bits() as u128);
    cpu.context_mut().write_xmm(1, 0);
    cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1d80u32.to_le_bytes()); // unmask zero divide
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::SimdFloatingPoint,
            va,
            None,
            None,
        )),
    );
    assert_eq!(cpu.context_mut().read_xmm(0), 1.0f32.to_bits() as u128);
    assert_ne!(cpu.context_mut().fxsave.0[24] & 4, 0);
    cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
    cpu.context_mut().rip = va;
    step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
    assert_eq!(
        cpu.context_mut().read_xmm(0) as u32,
        f32::INFINITY.to_bits()
    );
    let (mut cpu, mut mem, va) = setup_snippet(&[0x0f, 0xae, 0x17]); // ldmxcsr [rdi]
    mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
    mem.write_direct(0x2000_0000, &0x8000_1f80u32.to_le_bytes());
    cpu.context_mut().gpr[reg::RDI] = 0x2000_0000;
    step_ok(&mut cpu, &mut mem, gp(va));
}

// Proves XSAVE masks and refusal of compaction under the shared view.
// Keep the gated name until ci-receipt resolves macro-generated tests (#2438).
#[test]
fn xsave_masks_and_compacted_headers_control_restore() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x0f, 0xae, 0x27]); // xsave [rdi]
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    let mut image = [0x55u8; 576];
    image[512..].fill(0);
    mem.write_direct(addr, &image);
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().gpr[reg::RAX] = 2;
    cpu.context_mut().write_xmm(0, 0x1234);
    cpu.step_block(&mut mem).unwrap();
    let saved = mem.read_direct(addr, 576).unwrap();
    assert_eq!(&saved[..24], &[0x55; 24]);
    assert_eq!(&saved[32..160], &[0x55; 128]);
    assert_eq!(&saved[160..176], &0x1234u128.to_le_bytes());
    assert_eq!(&saved[512..520], &2u64.to_le_bytes());
    mem.write_direct(va, &[0x0f, 0xc7, 0x27]); // xsavec
    cpu.context_mut().rip = va;
    cpu.context_mut().gpr[reg::RAX] = 2;
    let before = mem.read_direct(addr, 576).unwrap();
    step_ok(&mut cpu, &mut mem, ud(va));
    assert_eq!(mem.read_direct(addr, 576).unwrap(), before);
    mem.write_direct(va, &[0x0f, 0xae, 0x2f]); // xrstor
    mem.write_direct(addr + 520, &1u64.to_le_bytes()); // reserved standard XCOMP_BV
    cpu.context_mut().rip = va;
    step_ok(&mut cpu, &mut mem, gp(va));
}

#[test]
fn legacy_x87_images_cross_pages_with_full_span_and_atomic_faults() {
    let addr = 0x2000_0fe0;
    let (mut cpu, mut mem, va) = setup_snippet(&[0xdd, 0x37]); // fnsave (108 bytes)
    mem.map_range(0x2000_0000, 8192, PagePerms::USER_RW);
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().fxsave.0[..2].copy_from_slice(&0x027fu16.to_le_bytes());
    cpu.step_block(&mut mem).unwrap();
    assert_eq!(&mem.read_direct(addr, 2).unwrap(), &0x027fu16.to_le_bytes());
    assert_eq!(
        &mem.read_direct(addr + 8, 2).unwrap(),
        &0xffffu16.to_le_bytes()
    );
    assert_eq!(&cpu.context_mut().fxsave.0[..2], &0x037fu16.to_le_bytes());
    mem.write_direct(va, &[0xdd, 0x27]); // frstor
    cpu.context_mut().rip = va;
    cpu.step_block(&mut mem).unwrap();
    assert_eq!(&cpu.context_mut().fxsave.0[..2], &0x027fu16.to_le_bytes());
    mem.set_page_perms(0x2000_1000, PagePerms::USER_RO);
    cpu.context_mut().flush_tlb();
    mem.write_direct(va, &[0xdd, 0x37]);
    cpu.context_mut().rip = va;
    let before = mem.read_direct(addr, 108).unwrap();
    step_ok(
        &mut cpu,
        &mut mem,
        pf(va, PF_ERR_USER | PF_ERR_WRITE | PF_ERR_PRESENT, 0x2000_1000),
    );
    assert_eq!(mem.read_direct(addr, 108).unwrap(), before);
    assert_eq!(&cpu.context_mut().fxsave.0[..2], &0x027fu16.to_le_bytes());
}

#[test]
fn legacy_save_image_matches_native_x87_formats() {
    use carrick_soft_x86::FxsaveArea;
    #[repr(C, align(16))]
    struct NativeX87 {
        guest: FxsaveArea,
        host: FxsaveArea,
        image: [u8; 108],
    }
    let mut run = NativeX87 {
        guest: FxsaveArea::default(),
        host: FxsaveArea::default(),
        image: [0; 108],
    };
    run.guest.0[..2].copy_from_slice(&0x027fu16.to_le_bytes());
    run.guest.0[2..4].copy_from_slice(&0x1800u16.to_le_bytes());
    run.guest.0[4] = 0b1010_0110;
    for i in 0..8 {
        let off = 32 + i * 16;
        let (significand, exponent) = match i % 3 {
            0 => (0u64, 0u16),
            1 => (1u64 << 63, 0x3fff),
            _ => (1u64 << 63, 0x7fff),
        };
        run.guest.0[off..off + 8].copy_from_slice(&significand.to_le_bytes());
        run.guest.0[off + 8..off + 10].copy_from_slice(&exponent.to_le_bytes());
    }
    let (mut cpu, mut mem, _) = setup_snippet(&[0xdd, 0x37]);
    cpu.context_mut().fxsave = run.guest.clone();
    cpu.context_mut().gpr[reg::RDI] = 0x2000_0000;
    mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
    cpu.step_block(&mut mem).unwrap();
    let code = [
        0x48, 0x0f, 0xae, 0x87, 0, 2, 0, 0, 0x48, 0x0f, 0xae, 0x0f, 0xdd, 0xb7, 0, 4, 0, 0, 0x48,
        0x0f, 0xae, 0x8f, 0, 2, 0, 0, 0xc3,
    ];
    let mut jit = JitCodeBuffer::new(4096).unwrap();
    let entry = jit.publish(&code).unwrap();
    let execute: unsafe extern "sysv64" fn(*mut NativeX87) =
        // SAFETY: `code` is such a function, and `jit` keeps it.
        unsafe { std::mem::transmute(entry as usize) };
    // SAFETY: it touches only `run`.
    unsafe {
        execute(&mut run);
    }
    assert_eq!(mem.read_direct(0x2000_0000, 108).unwrap(), run.image);
}

#[test]
fn scalar_cmpsd_never_uses_unchecked_native_copy() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xf2, 0x0f, 0xc2, 0xc1, 0, 0x0f, 0x05]);
    let planned =
        carrick_soft_x86::plan_block_from_memory(va, 64, 4096, cpu.context_mut(), &mut mem)
            .unwrap();
    let emitted = carrick_soft_x86::emit_block(&planned).unwrap();
    let native_comparison =
        iced_x86::Decoder::new(64, &emitted.code, iced_x86::DecoderOptions::NONE)
            .into_iter()
            .any(|i| i.mnemonic() == iced_x86::Mnemonic::Cmpsd && !i.is_string_instruction());
    assert!(
        !native_comparison,
        "scalar SSE CMPSD escaped the checked helper"
    );
}

#[test]
fn scalar_cmpsd_reports_guest_invalid_operation() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xf2, 0x0f, 0xc2, 0xc1, 0, 0x0f, 0x05]);
    cpu.context_mut().write_xmm(0, 0x7ff0_0000_0000_0001);
    cpu.context_mut().write_xmm(1, 1.0f64.to_bits() as u128);
    cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1f00u32.to_le_bytes());
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::SimdFloatingPoint,
            va,
            None,
            None,
        )),
    );
    assert_eq!(cpu.context_mut().read_xmm(0), 0x7ff0_0000_0000_0001);
}

#[test]
fn fxsave_preserves_software_tail() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x48, 0x0f, 0xae, 0x07]);
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    mem.write_direct(addr, &[0x55; 512]);
    cpu.context_mut().gpr[reg::RDI] = addr;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 4 },
    );
    assert_eq!(mem.read_direct(addr + 464, 48).unwrap(), [0x55; 48]);
}

#[test]
fn fxsave_pointer_width_follows_rex_w() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x0f, 0xae, 0x0f]); // fxrstor, REX.W=0
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    let mut image = carrick_soft_x86::FxsaveArea::default().0;
    image[8..12].copy_from_slice(&0x89ab_cdefu32.to_le_bytes());
    image[12..14].copy_from_slice(&0x23u16.to_le_bytes());
    image[16..20].copy_from_slice(&0x7654_3210u32.to_le_bytes());
    image[20..22].copy_from_slice(&0x2bu16.to_le_bytes());
    mem.write_direct(addr, &image);
    cpu.context_mut().gpr[reg::RDI] = addr;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 3 },
    );
    cpu.context_mut().gpr[reg::RDI] = addr + 1024;
    mem.write_direct(va, &[0x48, 0x0f, 0xae, 0x07]); // fxsave64
    cpu.context_mut().rip = va;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 4 },
    );
    assert_eq!(
        mem.read_direct(addr + 1032, 8).unwrap(),
        0x89ab_cdefu64.to_le_bytes()
    );
    assert_eq!(
        mem.read_direct(addr + 1040, 8).unwrap(),
        0x7654_3210u64.to_le_bytes()
    );
    mem.write_direct(va, &[0x0f, 0xae, 0x07]); // fxsave, REX.W=0
    cpu.context_mut().rip = va;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 3 },
    );
    assert_eq!(
        mem.read_direct(addr + 1036, 2).unwrap(),
        0x23u16.to_le_bytes()
    );
    assert_eq!(
        mem.read_direct(addr + 1044, 2).unwrap(),
        0x2bu16.to_le_bytes()
    );
}

#[test]
fn sse_helper_validates_memory_before_arithmetic() {
    let bytes = &[0xf3, 0x0f, 0x58, 0x07, 0x0f, 0x05]; // addss xmm0,[rdi]
    for present in [true, false] {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        let addr = 0x2000_0ffe;
        mem.map_range(
            0x2000_0000,
            if present { 8192 } else { 4096 },
            PagePerms::USER_RW,
        );
        if present {
            mem.write_direct(addr, &2.0f32.to_bits().to_le_bytes());
        }
        cpu.context_mut().gpr[reg::RDI] = addr;
        cpu.context_mut().write_xmm(0, 1.0f32.to_bits() as u128);
        if present {
            step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
            assert_eq!(cpu.context_mut().read_xmm(0), 3.0f32.to_bits() as u128);
        } else {
            step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, 0x2000_1000));
            assert_eq!(cpu.context_mut().read_xmm(0), 1.0f32.to_bits() as u128);
        }
    }
}

/// The engine gives up on what it can't do for a kernel, and the machine with it. A program must never get that far:
/// whatever it runs, it goes on or gets a fault.
#[test]
fn no_instruction_of_a_program_stops_the_machine() {
    let kinds = one_of_every_kind();
    let mut stops = Vec::new();
    for (kind, bytes) in &kinds {
        for registers in [0, 0x33, 0x0080_0000, u64::MAX] {
            let (mut cpu, mut mem, _) = setup_snippet(bytes);
            cpu.context_mut().gpr = [registers; 16];
            match cpu.step_block(&mut mem) {
                Ok(SoftCpuExit::Sensitive { .. }) | Err(_) => {
                    stops.push(format!("{kind:?}"));
                    break;
                }
                Ok(
                    SoftCpuExit::Continue { .. }
                    | SoftCpuExit::Syscall { .. }
                    | SoftCpuExit::SoftwareInterrupt { .. }
                    | SoftCpuExit::Exception(_)
                    | SoftCpuExit::Hlt { .. },
                ) => {}
            }
        }
    }
    println!("{} kinds", kinds.len());
    assert!(stops.is_empty(), "these stop it: {stops:?}");
}
#[test]
fn unsupported_implicit_address_forms_refuse_before_mutation() {
    let cases: &[&[u8]] = &[
        &[0x67, 0xf3, 0xa4], // address-size MOVSB
        &[0x64, 0xa4],
        &[0x65, 0xac], // FS MOVSB, GS LODSB
        &[0x67, 0xd7],
        &[0x64, 0xd7],
        &[0x65, 0xd7], // XLAT
        &[0x0f, 0xa0],
        &[0x0f, 0xa8], // PUSH FS/GS
        &[0x0f, 0xa1],
        &[0x0f, 0xa9], // POP FS/GS
    ];
    for &bytes in cases {
        let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0x0f, 0x05]].concat());
        let data = cpu.context().gpr[reg::RSP];
        mem.write_direct(data, &[0x55; 16]);
        let ctx = cpu.context_mut();
        ctx.gpr[reg::RCX] = 1;
        ctx.gpr[reg::RSI] = data;
        ctx.gpr[reg::RDI] = data + 8;
        ctx.gpr[reg::RBX] = data;
        ctx.set_fs_base(4096).unwrap();
        ctx.set_gs_base(8192).unwrap();
        let before = (ctx.gpr, ctx.rflags, ctx.fs_base(), ctx.gs_base());
        step_ok(&mut cpu, &mut mem, ud(va));
        let ctx = cpu.context();
        assert_eq!((ctx.gpr, ctx.rflags, ctx.fs_base(), ctx.gs_base()), before);
        assert_eq!(mem.read_direct(data, 16).unwrap(), [0x55; 16]);
    }
}

#[test]
fn unavailable_features_raise_ud_and_cpuid_matches_the_layer() {
    for bytes in [
        &[0x0f, 0x01, 0xf9][..],
        &[0x0f, 0x01, 0xee],
        &[0x0f, 0x01, 0xef],
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        step_ok(&mut cpu, &mut mem, ud(va));
    }
    let (mut cpu, mut mem, _) = setup_snippet(&[0x0f, 0xa2]);
    cpu.context_mut().gpr[reg::RAX] = 1;
    cpu.step_block(&mut mem).unwrap();
    assert_eq!(cpu.context().gpr[reg::RDX] & ((1 << 24) | 1), (1 << 24) | 1);
    assert_eq!(
        cpu.context().gpr[reg::RCX] & ((1 << 26) | (1 << 27)),
        (1 << 26) | (1 << 27)
    );
    assert_eq!(
        cpu.context().cr4 & ((1 << 9) | (1 << 18)),
        (1 << 9) | (1 << 18)
    );
    // EM remains clear; the shared view advertises x87 as well as SSE.
    assert_eq!(cpu.context().cr0 & (1 << 2), 0);
    let (mut cpu, mut mem, va) = setup_snippet(&[0xd8, 0xc1]);
    cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
    step_ok(&mut cpu, &mut mem, ud(va));
}

#[test]
fn exact_denormal_results_fault_when_underflow_is_unmasked() {
    for (prefix, left, right) in [
        (
            &[0xf3][..],
            f32::MIN_POSITIVE.to_bits() as u128,
            0.5f32.to_bits() as u128,
        ),
        (
            &[0xf2][..],
            f64::MIN_POSITIVE.to_bits() as u128,
            0.5f64.to_bits() as u128,
        ),
        (
            &[][..],
            u128::from_le_bytes(
                f32::MIN_POSITIVE
                    .to_bits()
                    .to_le_bytes()
                    .repeat(4)
                    .try_into()
                    .unwrap(),
            ),
            u128::from_le_bytes(0.5f32.to_bits().to_le_bytes().repeat(4).try_into().unwrap()),
        ),
        (
            &[0x66][..],
            u128::from_le_bytes(
                f64::MIN_POSITIVE
                    .to_bits()
                    .to_le_bytes()
                    .repeat(2)
                    .try_into()
                    .unwrap(),
            ),
            u128::from_le_bytes(0.5f64.to_bits().to_le_bytes().repeat(2).try_into().unwrap()),
        ),
    ] {
        for ftz in [0, 1 << 15] {
            let code = [prefix, &[0x0f, 0x59, 0xc1, 0x0f, 0x05]].concat(); // mulss/sd/ps/pd
            let (mut cpu, mut mem, va) = setup_snippet(&code);
            cpu.context_mut().write_xmm(0, left);
            cpu.context_mut().write_xmm(1, right);
            cpu.context_mut().fxsave.0[24..28].copy_from_slice(&(0x1780u32 | ftz).to_le_bytes());
            step_ok(
                &mut cpu,
                &mut mem,
                SoftCpuExit::Exception(X86Exception::new(
                    X86ExceptionVector::SimdFloatingPoint,
                    va,
                    None,
                    None,
                )),
            );
            assert_eq!(cpu.context().read_xmm(0), left);
            assert_eq!(
                cpu.context().fxsave.0[24] & 0x30,
                0x10,
                "exact tiny result sets UE, not PE"
            );
        }
    }
    // A selected denormal input and an untouched scalar upper lane are not arithmetic underflow.
    for bytes in [&[0xf3, 0x0f, 0x5d, 0xc1][..], &[0xf3, 0x0f, 0x59, 0xc1]] {
        let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0x0f, 0x05]].concat());
        let a = if bytes[2] == 0x5d {
            1
        } else {
            1.0f32.to_bits()
        };
        cpu.context_mut().write_xmm(0, (1u128 << 32) | a as u128);
        cpu.context_mut().write_xmm(1, 1.0f32.to_bits() as u128);
        cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1780u32.to_le_bytes());
        step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
        assert_eq!(cpu.context().fxsave.0[24] & 0x10, 0);
    }
}

#[test]
fn xrstor_standard_and_compacted_reserved_ranges_follow_the_sdm() {
    for rex in [&[][..], &[0x48][..]] {
        for compact in [false, true] {
            for byte in [528, 535, 536, 575] {
                let code = [rex, &[0x0f, 0xae, 0x2f]].concat(); // xrstor/64 [rdi]
                let (mut cpu, mut mem, va) = setup_snippet(&code);
                let addr = 0x2000_0000;
                mem.map_range(addr, 4096, PagePerms::USER_RW);
                let mut image = [0u8; 576];
                if compact {
                    image[520..528].copy_from_slice(&(1u64 << 63).to_le_bytes());
                }
                image[byte] = 1;
                mem.write_direct(addr, &image);
                cpu.context_mut().gpr[reg::RDI] = addr;
                let expected = if compact || byte < 536 {
                    gp(va)
                } else {
                    SoftCpuExit::Continue {
                        next_rip: va + code.len() as u64,
                    }
                };
                step_ok(&mut cpu, &mut mem, expected);
            }
        }
    }
}

#[test]
fn xsave_header_faults_are_write_faults() {
    for bytes in [
        &[0x0f, 0xae, 0x27][..],
        &[0x0f, 0xae, 0x37],
        &[0x0f, 0xc7, 0x27],
    ] {
        for present in [false, true] {
            let (mut cpu, mut mem, va) = setup_snippet(bytes); // xsave/opt/c [rdi]
            let base = 0x2000_0000;
            mem.map_range(base, 4096, PagePerms::USER_RW);
            if present {
                mem.map_range(base + 4096, 4096, PagePerms::USER_RO);
            }
            cpu.context_mut().gpr[reg::RDI] = base + 4096 - 512;
            if bytes != [0x0f, 0xae, 0x27] {
                step_ok(&mut cpu, &mut mem, ud(va));
                continue;
            }
            step_ok(
                &mut cpu,
                &mut mem,
                pf(
                    va,
                    PF_ERR_USER | PF_ERR_WRITE | if present { PF_ERR_PRESENT } else { 0 },
                    base + 4096,
                ),
            );
        }
    }
}

// Intel SDM Vol. 2 REP; Vol. 3 debug/alignment exceptions. These are
// architectural state/work assertions, independent of host timing.
#[test]
fn rep_budget_is_restartable_at_three_scales() {
    for count in [4097u64, 8193, 32769] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0xa4, 0x48, 0xff, 0xc3, 0x0f, 0x05]);
        let (src, dst) = (0x2000_0000, 0x3000_0000);
        mem.map_range(src, count as usize, PagePerms::USER_RW);
        mem.map_range(dst, count as usize, PagePerms::USER_RW);
        mem.write_direct(src, &vec![0x5a; count as usize]);
        cpu.context_mut().gpr[reg::RSI] = src;
        cpu.context_mut().gpr[reg::RDI] = dst;
        cpu.context_mut().gpr[reg::RCX] = count;
        step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip: va });
        assert_eq!(
            cpu.context().gpr[reg::RCX],
            count - 4096,
            "REP iteration budget"
        );
        assert_eq!(cpu.context().gpr[reg::RSI], src + 4096);
        assert_eq!(cpu.context().gpr[reg::RDI], dst + 4096);
        assert_eq!(
            cpu.context().gpr[reg::RBX],
            0,
            "following instruction ran before yield"
        );
        assert_eq!(
            mem.read_direct(dst, 4097).unwrap(),
            [&vec![0x5a; 4096][..], &[0]].concat()
        );
    }
}

#[test]
fn popf_tf_traps_after_exactly_the_following_instruction() {
    let (mut cpu, mut mem, va) =
        setup_snippet(&[0x9d, 0x48, 0xff, 0xc0, 0x48, 0xff, 0xc3, 0x0f, 0x05]);
    let rsp = cpu.context().gpr[reg::RSP];
    mem.write_direct(rsp, &0x302u64.to_le_bytes());
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 1 },
    );
    assert_ne!(cpu.context().rflags & 0x100, 0, "guest TF was lost");
    let result = cpu.step_block(&mut mem).unwrap();
    assert!(
        matches!(result, SoftCpuExit::Exception(e) if e.vector as u8 == 1 && e.rip == va + 4 && e.error_code.is_none()),
        "TF vector: {result:?}"
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 1);
    assert_eq!(cpu.context().gpr[reg::RBX], 0);
}

#[test]
fn alignment_check_covers_cold_and_warm_memory_paths() {
    for bytes in [
        &[0x48, 0x8b, 0x07][..],
        &[0x48, 0x89, 0x07],
        &[0x48, 0xff, 0x07],
        &[0x50],
        &[0xc3],
    ] {
        for warm in [false, true] {
            let (mut cpu, mut mem, va) = setup_snippet(bytes);
            cpu.max_block_insns = 1;
            let addr = 0x2000_0001;
            mem.map_range(addr, 4096, PagePerms::USER_RW);
            cpu.context_mut().gpr[reg::RDI] = addr;
            cpu.context_mut().gpr[reg::RSP] = addr + 16;
            cpu.context_mut().rflags |= 1 << 18;
            if warm {
                for kind in [SoftAccessKind::Read, SoftAccessKind::Write] {
                    translate_with_frame(cpu.context_mut(), &mut mem, addr, kind).unwrap();
                }
            }
            let result = cpu.step_block(&mut mem).unwrap();
            assert!(
                matches!(result, SoftCpuExit::Exception(e) if e.vector as u8 == 17 && e.rip == va && e.error_code == Some(0)),
                "AC vector for {bytes:x?}, warm={warm}: {result:?}"
            );
            assert_eq!(mem.read_direct(addr, 8).unwrap(), [0; 8]);
        }
    }
}

#[test]
fn cpl3_sensitive_vector_table_matches_sdm() {
    // System queries read only guest architectural state when UMIP=0. Host
    // system state must never be read by any instruction.
    let cases: &[(&str, &[u8], Option<u8>)] = &[
        ("clac", &[0x0f, 0x01, 0xca], Some(6)),
        ("stac", &[0x0f, 0x01, 0xcb], Some(6)),
        ("iretq", &[0x48, 0xcf], Some(13)),
        ("clts", &[0x0f, 0x06], Some(13)),
        ("invd", &[0x0f, 0x08], Some(13)),
        ("wbinvd", &[0x0f, 0x09], Some(13)),
        ("lmsw", &[0x0f, 0x01, 0xf0], Some(13)),
        ("lldt", &[0x0f, 0x00, 0xd0], Some(13)),
        ("mov from dr", &[0x0f, 0x21, 0xc0], Some(13)),
        ("mov to dr", &[0x0f, 0x23, 0xc0], Some(13)),
        ("verr", &[0x0f, 0x00, 0xe0], None),
        ("verw", &[0x0f, 0x00, 0xe8], None),
        ("mov from ds", &[0x8c, 0xd8], None),
        ("mov to ds", &[0x8e, 0xd8], None),
        ("icebp", &[0xf1], Some(1)),
    ];
    let mut failures = Vec::new();
    for &(name, bytes, vector) in cases {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        cpu.context_mut().cr4 &= !(1 << 11); // UMIP off
        let before = cpu.context().gpr;
        let result = cpu.step_block(&mut mem).unwrap();
        let correct = match (vector, result) {
            (Some(v), SoftCpuExit::Exception(e)) => {
                e.vector as u8 == v
                    && e.rip == va + if v == 1 { bytes.len() as u64 } else { 0 }
                    && e.error_code == if v == 13 { Some(0) } else { None }
            }
            (None, SoftCpuExit::Continue { next_rip }) => next_rip == va + bytes.len() as u64,
            _ => false,
        };
        if !correct {
            failures.push(format!("{name}: {result:?}"));
        }
        assert_eq!(cpu.context().gpr, before, "{name} leaked host state");
    }
    assert!(
        failures.is_empty(),
        "CPL3 vector table: {}",
        failures.join("; ")
    );

    // UMIP=0 queries read only guest GDTR/IDTR/LDTR/TR/CR0, never host registers.
    for (name, bytes, expected_rax) in [
        ("sldt", &[0x0f, 0x00, 0xc0][..], Some(0u64)),
        ("str", &[0x0f, 0x00, 0xc8][..], Some(0u64)),
        ("smsw", &[0x0f, 0x01, 0xe0][..], Some(0x8005_0033u64)),
        ("sgdt", &[0x0f, 0x01, 0x07][..], None),
        ("sidt", &[0x0f, 0x01, 0x0f][..], None),
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        let dst = 0x2000_0000;
        mem.map_range(dst, 4096, PagePerms::USER_RW);
        mem.write_direct(dst, &[0xaa; 10]);
        cpu.context_mut().cr4 &= !(1 << 11);
        cpu.context_mut().gpr[reg::RDI] = dst;
        cpu.context_mut().gpr[reg::RAX] = 0xdead_beef_cafe_babe;
        step_ok(
            &mut cpu,
            &mut mem,
            SoftCpuExit::Continue {
                next_rip: va + bytes.len() as u64,
            },
        );
        if let Some(rax) = expected_rax {
            assert_eq!(cpu.context().gpr[reg::RAX], rax, "{name} wrong guest value");
        } else {
            assert_eq!(
                mem.read_direct(dst, 10).unwrap(),
                [0u8; 10],
                "{name} leaked host descriptor table"
            );
        }
    }
}

#[test]
fn rep_copy_translation_work_is_page_chunked() {
    for count in [64usize, 512, 4096] {
        let (mut cpu, mut mem, _) = setup_snippet(&[0xf3, 0xa4]);
        cpu.max_block_insns = 1;
        let (src, dst) = (0x2000_0000, 0x3000_0000);
        mem.map_range(src, count, PagePerms::USER_RW);
        mem.map_range(dst, count, PagePerms::USER_RW);
        cpu.context_mut().gpr[reg::RSI] = src;
        cpu.context_mut().gpr[reg::RDI] = dst;
        cpu.context_mut().gpr[reg::RCX] = count as u64;
        cpu.context_mut().reset_tlb_stats();
        cpu.step_block(&mut mem).unwrap();
        let stats = cpu.context().tlb_stats();
        assert!(
            stats.hits + stats.misses <= 4,
            "page-chunk translation budget: n={count}, {stats:?}"
        );
    }
}

#[test]
fn rep_all_string_widths_obey_the_iteration_budget() {
    for (prefix, width) in [
        (&[][..], 1),
        (&[0x66][..], 2),
        (&[][..], 4),
        (&[0x48][..], 8),
    ] {
        for (byte, source, destination) in [
            (0xa4, true, true),
            (0xaa, false, true),
            (0xac, true, false),
            (0xa6, true, true),
            (0xae, false, true),
        ] {
            let opcode = byte + u8::from(width != 1);
            let code = [&[0xf3][..], prefix, &[opcode]].concat();
            let (mut cpu, mut mem, va) = setup_snippet(&code);
            cpu.max_block_insns = 1;
            let (src, dst) = (0x2000_0000, 0x3000_0000);
            let len = 4097 * width;
            mem.map_range(src, len, PagePerms::USER_RW);
            mem.map_range(dst, len, PagePerms::USER_RW);
            cpu.context_mut().gpr[reg::RSI] = src;
            cpu.context_mut().gpr[reg::RDI] = dst;
            cpu.context_mut().gpr[reg::RCX] = 4097;
            // All-zero CMPS/SCAS continue while equal.
            step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip: va });
            assert_eq!(cpu.context().gpr[reg::RCX], 1, "{code:x?}");
            assert_eq!(
                cpu.context().gpr[reg::RSI],
                src + if source { 4096 * width as u64 } else { 0 }
            );
            assert_eq!(
                cpu.context().gpr[reg::RDI],
                dst + if destination { 4096 * width as u64 } else { 0 }
            );
            step_ok(
                &mut cpu,
                &mut mem,
                SoftCpuExit::Continue {
                    next_rip: va + code.len() as u64,
                },
            );
            assert_eq!(cpu.context().gpr[reg::RCX], 0);
        }
    }
}

#[test]
fn rep_copy_preserves_direction_overlap_and_fault_progress() {
    for reverse in [false, true] {
        for width in [1usize, 2, 4, 8] {
            for alias in [false, true] {
                let mut code = vec![0xf3];
                if width == 2 {
                    code.push(0x66);
                }
                if width == 8 {
                    code.push(0x48);
                }
                code.push(if width == 1 { 0xa4 } else { 0xa5 });
                let (mut cpu, mut mem, va) = setup_snippet(&code);
                cpu.max_block_insns = 1;
                let base = 0x2000_0000;
                mem.map_range(base, 4096, PagePerms::USER_RW);
                let other = if alias {
                    mem.map_alias(
                        0x3000_0000,
                        mem.frame_for_va(base).unwrap(),
                        PagePerms::USER_RW,
                    );
                    0x3000_0000
                } else {
                    base
                };
                let initial: Vec<u8> = (0..128).collect();
                mem.write_direct(base, &initial);
                // Overlap by one byte, including within a multi-byte element.
                let (s, d) = if reverse { (64 + width, 64) } else { (16, 17) };
                let mut expected = initial;
                for i in 0..8 {
                    let off = if reverse {
                        -(i as isize * width as isize)
                    } else {
                        i as isize * width as isize
                    };
                    let (s, d) = ((s as isize + off) as usize, (d as isize + off) as usize);
                    let value = expected[s..s + width].to_vec();
                    expected[d..d + width].copy_from_slice(&value);
                }
                cpu.context_mut().gpr[reg::RSI] = base + s as u64;
                cpu.context_mut().gpr[reg::RDI] = other + d as u64;
                cpu.context_mut().gpr[reg::RCX] = 8;
                if reverse {
                    cpu.context_mut().rflags |= 1 << 10;
                }
                step_ok(
                    &mut cpu,
                    &mut mem,
                    SoftCpuExit::Continue {
                        next_rip: va + code.len() as u64,
                    },
                );
                assert_eq!(
                    mem.read_direct(base, 128).unwrap(),
                    expected,
                    "width={width}, DF={reverse}, alias={alias}"
                );
            }
        }
    }
    // First page commits, second page faults without consuming its element.
    for destination_fault in [false, true] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0xa4]);
        let (src, dst) = (0x2000_0000, 0x3000_0000);
        mem.map_range(
            src,
            if destination_fault { 8192 } else { 4096 },
            PagePerms::USER_RW,
        );
        mem.map_range(
            dst,
            if destination_fault { 4096 } else { 8192 },
            PagePerms::USER_RW,
        );
        mem.write_direct(src + 4080, &[0x5a; 16]);
        cpu.context_mut().gpr[reg::RSI] = src + 4080;
        cpu.context_mut().gpr[reg::RDI] = dst + 4080;
        cpu.context_mut().gpr[reg::RCX] = 32;
        step_ok(
            &mut cpu,
            &mut mem,
            pf(
                va,
                PF_ERR_USER | if destination_fault { PF_ERR_WRITE } else { 0 },
                if destination_fault {
                    dst + 4096
                } else {
                    src + 4096
                },
            ),
        );
        assert_eq!(cpu.context().gpr[reg::RCX], 16);
        assert_eq!(cpu.context().gpr[reg::RSI], src + 4096);
        assert_eq!(cpu.context().gpr[reg::RDI], dst + 4096);
        assert_eq!(mem.read_direct(dst + 4080, 16).unwrap(), [0x5a; 16]);
        let missing = if destination_fault {
            dst + 4096
        } else {
            src + 4096
        };
        mem.map_range(missing, 4096, PagePerms::USER_RW);
        cpu.max_block_insns = 1;
        step_ok(
            &mut cpu,
            &mut mem,
            SoftCpuExit::Continue { next_rip: va + 2 },
        );
        assert_eq!(cpu.context().gpr[reg::RCX], 0);
    }
}

/// The engine copies as much at once as lies on one page. Backwards that ends where the page begins. Below it, in the machine's
/// memory, lies a page that the program has nothing to do with.
#[test]
fn a_copy_backwards_stays_on_its_pages() {
    const COUNT: usize = 24;
    for (prefix, op, width) in [
        (&[0xf3][..], 0xa4, 1),
        (&[0xf3, 0x66], 0xa5, 2),
        (&[0xf3], 0xa5, 4),
        (&[0xf3, 0x48], 0xa5, 8),
    ] {
        // Once an element ends where a page begins, and once it lies across.
        for skew in [0, width / 2] {
            let code = [prefix, &[op]].concat();
            let (mut cpu, mut mem, va) = setup_snippet(&code);
            cpu.max_block_insns = 1;
            let (from, to, other) = (0x2000_0000, 0x3000_0000, 0x4000_0000);
            // In the machine's memory the other page is right below, and the program's next one isn't.
            for (second, below) in [(from + 4096, other), (to + 4096, other + 4096)] {
                mem.map_range(below, 4096, PagePerms::USER_RW);
                mem.map_range(second, 4096, PagePerms::USER_RW);
            }
            for first in [from, to] {
                mem.map_range(first, 4096, PagePerms::USER_RW);
            }
            let source: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
            mem.write_direct(from, &source);
            mem.write_direct(to, &[0xee; 8192]);
            mem.write_direct(other, &[0xdd; 8192]);
            // Eight of them begin on the second page.
            let last = 4096 + 7 * width + skew;
            let ctx = cpu.context_mut();
            ctx.gpr[reg::RSI] = from + last as u64;
            ctx.gpr[reg::RDI] = to + last as u64;
            ctx.gpr[reg::RCX] = COUNT as u64;
            ctx.rflags |= 1 << 10;
            let next_rip = va + code.len() as u64;
            step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip });
            let copied = last + width - COUNT * width..last + width;
            let mut wanted = vec![0xee; 8192];
            wanted[copied.clone()].copy_from_slice(&source[copied]);
            let how = format!("{width} bytes at a time, {skew} of them across");
            assert!(
                mem.read_direct(other, 8192).unwrap() == [0xdd; 8192],
                "it wrote to a page that isn't the program's: {how}"
            );
            assert!(
                mem.read_direct(to, 8192).unwrap() == wanted,
                "the copy isn't what it should be: {how}"
            );
            assert_eq!(cpu.context().gpr[reg::RCX], 0, "{how}");
        }
    }
}

#[test]
fn rep_comparisons_terminate_and_restore_flags_on_fault() {
    for (prefix, value, count, zf) in [(0xf3, 1, 1, false), (0xf2, 0, 1, true)] {
        let (mut cpu, mut mem, va) = setup_snippet(&[prefix, 0xae]);
        cpu.max_block_insns = 1;
        let addr = 0x2000_0000;
        mem.map_range(addr, 4096, PagePerms::USER_RW);
        mem.write_direct(addr, &[value]);
        cpu.context_mut().gpr[reg::RDI] = addr;
        cpu.context_mut().gpr[reg::RCX] = 5000;
        step_ok(
            &mut cpu,
            &mut mem,
            SoftCpuExit::Continue { next_rip: va + 2 },
        );
        assert_eq!(cpu.context().gpr[reg::RCX], 5000 - count);
        assert_eq!(cpu.context().rflags & (1 << 6) != 0, zf);
    }
    for (prefix, value) in [(0xf3, 0), (0xf2, 1)] {
        let (mut cpu, mut mem, va) = setup_snippet(&[prefix, 0xae]);
        let addr = 0x2000_0000;
        mem.map_range(addr, 4096, PagePerms::USER_RW);
        mem.write_direct(addr + 4095, &[value]);
        cpu.context_mut().gpr[reg::RDI] = addr + 4095;
        cpu.context_mut().gpr[reg::RCX] = 2;
        let before = cpu.context().rflags;
        step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, addr + 4096));
        assert_eq!(cpu.context().rflags, before);
        assert_eq!(cpu.context().gpr[reg::RCX], 1);
    }
}

#[test]
fn tf_observes_control_flow_rep_and_fault_priority() {
    for bytes in [&[0xeb, 0x02][..], &[0x0f, 0xa2]] {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        cpu.context_mut().rflags |= 0x100;
        let next = va + if bytes[0] == 0xeb { 4 } else { 2 };
        step_ok(
            &mut cpu,
            &mut mem,
            SoftCpuExit::Exception(X86Exception::new(
                X86ExceptionVector::Debug,
                next,
                None,
                None,
            )),
        );
    }
    let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0xaa]);
    let dst = 0x2000_0000;
    mem.map_range(dst, 4096, PagePerms::USER_RW);
    cpu.context_mut().rflags |= 0x100;
    cpu.context_mut().gpr[reg::RDI] = dst;
    cpu.context_mut().gpr[reg::RCX] = 2;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(X86ExceptionVector::Debug, va, None, None)),
    );
    assert_eq!(cpu.context().gpr[reg::RCX], 1);
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::Debug,
            va + 2,
            None,
            None,
        )),
    );
    for (bytes, fault) in [
        (&[0x0f, 0x0b][..], ud(va)),
        (&[0x48, 0x8b, 0x07][..], pf(va, PF_ERR_USER, 0)),
    ] {
        let (mut cpu, mut mem, _) = setup_snippet(bytes);
        cpu.context_mut().rflags |= 0x100;
        step_ok(&mut cpu, &mut mem, fault);
    }
    // POPF clearing TF is itself single-stepped when TF was set on entry.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x9d]);
    let rsp = cpu.context().gpr[reg::RSP];
    mem.write_direct(rsp, &0x202u64.to_le_bytes());
    cpu.context_mut().rflags |= 0x100;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::Debug,
            va + 1,
            None,
            None,
        )),
    );
    assert_eq!(cpu.context().rflags & 0x100, 0);
}

#[test]
fn alignment_check_enable_conditions_and_fault_priority() {
    for (cpl, am, ac) in [(3, true, false), (3, false, true), (0, true, true)] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0x48, 0x8b, 0x07]);
        cpu.max_block_insns = 1;
        mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
        cpu.context_mut().gpr[reg::RDI] = 0x2000_0001;
        if ac {
            cpu.context_mut().rflags |= 1 << 18;
        }
        if !am {
            cpu.context_mut().cr0 &= !(1 << 18);
        }
        if cpl == 0 {
            mem.set_page_perms(va, PagePerms::KERNEL_RX);
            cpu.context_mut().set_cpl(0);
        }
        step_ok(
            &mut cpu,
            &mut mem,
            SoftCpuExit::Continue { next_rip: va + 3 },
        );
    }
    for bytes in [&[0x48, 0x8b, 0x07][..], &[0x48, 0x89, 0x07]] {
        for present in [false, true] {
            let (mut cpu, mut mem, va) = setup_snippet(bytes);
            mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
            if present {
                mem.map_range(0x2000_1000, 4096, PagePerms::USER_RO);
            }
            cpu.context_mut().gpr[reg::RDI] = 0x2000_0fff;
            cpu.context_mut().rflags |= 1 << 18;
            let write = bytes[1] == 0x89;
            let expected = if !present || write {
                pf(
                    va,
                    PF_ERR_USER
                        | if write { PF_ERR_WRITE } else { 0 }
                        | if present { PF_ERR_PRESENT } else { 0 },
                    0x2000_1000,
                )
            } else {
                SoftCpuExit::Exception(X86Exception::new(
                    X86ExceptionVector::AlignmentCheck,
                    va,
                    Some(0),
                    None,
                ))
            };
            step_ok(&mut cpu, &mut mem, expected);
            assert_eq!(mem.read_direct(0x2000_0fff, 1).unwrap(), [0]);
        }
    }
    // POPF enables AC without letting it reach host flags or executing a
    // misaligned successor through the TLB fast path in the same block.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x9d, 0x48, 0x8b, 0x07]);
    let rsp = cpu.context().gpr[reg::RSP];
    mem.write_direct(rsp, &0x40202u64.to_le_bytes());
    cpu.context_mut().gpr[reg::RDI] = rsp + 1;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 1 },
    );
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::AlignmentCheck,
            va + 1,
            Some(0),
            None,
        )),
    );
}

#[test]
fn umip_only_restricts_the_five_system_queries() {
    for bytes in [
        &[0x0f, 0x01, 0x07][..],
        &[0x0f, 0x01, 0x0f],
        &[0x0f, 0x00, 0xc0],
        &[0x0f, 0x00, 0xc8],
        &[0x0f, 0x01, 0xe0],
        &[0x0f, 0x00, 0xe0],
        &[0x0f, 0x00, 0xe8],
        &[0x8c, 0xd8],
        &[0x8e, 0xd8],
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        cpu.context_mut().cr4 |= 1 << 11;
        let restricted = matches!(
            carrick_soft_x86::classify(bytes, va).unwrap().class,
            carrick_soft_x86::InsnClass::Sensitive(
                SensitiveOp::Sgdt
                    | SensitiveOp::Sidt
                    | SensitiveOp::Sldt
                    | SensitiveOp::Str
                    | SensitiveOp::Smsw
            )
        );
        if restricted {
            step_ok(&mut cpu, &mut mem, gp(va));
        } else {
            let next_rip = va + bytes.len() as u64;
            step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip });
        }
    }
}

#[test]
fn reverse_rep_fault_cr2_names_the_current_element() {
    for destination_fault in [false, true] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0xa4]);
        let (src, dst) = (0x2000_0ff0, 0x3000_0ff0);
        mem.map_range(
            if destination_fault { src } else { dst },
            4096,
            PagePerms::USER_RW,
        );
        cpu.context_mut().gpr[reg::RSI] = src;
        cpu.context_mut().gpr[reg::RDI] = dst;
        cpu.context_mut().gpr[reg::RCX] = 32;
        cpu.context_mut().rflags |= 1 << 10;
        step_ok(
            &mut cpu,
            &mut mem,
            pf(
                va,
                PF_ERR_USER | if destination_fault { PF_ERR_WRITE } else { 0 },
                if destination_fault { dst } else { src },
            ),
        );
        assert_eq!(cpu.context().gpr[reg::RCX], 32);
        assert_eq!(cpu.context().gpr[reg::RSI], src);
        assert_eq!(cpu.context().gpr[reg::RDI], dst);
    }
}

#[test]
fn alignment_check_applies_to_checked_image_and_string_helpers() {
    for bytes in [
        &[0x0f, 0xae, 0x17][..],
        &[0x0f, 0xae, 0x1f],
        &[0xdd, 0x37],
        &[0xd9, 0x37],
        &[0xf3, 0x48, 0xa5],
        &[0xf3, 0x48, 0xab],
        &[0xf3, 0x48, 0xad],
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        cpu.max_block_insns = 1;
        let data = 0x2000_0000;
        mem.map_range(data, 8192, PagePerms::USER_RW);
        cpu.context_mut().rflags |= 1 << 18;
        cpu.context_mut().gpr[reg::RDI] = data + 1;
        cpu.context_mut().gpr[reg::RSI] = data + 4097;
        cpu.context_mut().gpr[reg::RCX] = 1;
        step_ok(
            &mut cpu,
            &mut mem,
            SoftCpuExit::Exception(X86Exception::new(
                X86ExceptionVector::AlignmentCheck,
                va,
                Some(0),
                None,
            )),
        );
        assert_eq!(mem.read_direct(data, 128).unwrap(), [0; 128]);
        assert_eq!(cpu.context().gpr[reg::RCX], 1);
    }
}

#[test]
fn avx_xstate_component_round_trip_and_initial_state() {
    // SDM Vol. 1 chapter 13: standard YMM_Hi128 is 256 bytes at 576.
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[0x0f, 0xae, 0x2f]); // xrstor [rdi]
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    let mut image = [0u8; 832];
    image[..512].copy_from_slice(&carrick_soft_x86::FxsaveArea::default().0);
    image[512..520].copy_from_slice(&7u64.to_le_bytes());
    for (i, byte) in image[576..].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    mem.write_direct(addr, &image);
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().gpr[reg::RAX] = 7;
    assert!(matches!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Continue { .. }
    ));
    for opcode in [&[0x0f, 0xae, 0x27][..], &[0x0f, 0xae, 0x37]] {
        // xsave, xsaveopt
        mem.write_direct(addr + 576, &[0; 256]);
        mem.write_direct(va, opcode);
        cpu.context_mut().rip = va;
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
        assert_eq!(mem.read_direct(addr + 576, 256).unwrap(), image[576..]);
    }
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xc5, 0xfc, 0x77]),
        SoftCpuExit::Continue { .. }
    )); // clobber all YMM
    assert_eq!(&cpu.context().ymm_hi128, &[0; 256]);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xae, 0x2f]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(&cpu.context().ymm_hi128, &image[576..]);
    // A requested component absent from XSTATE_BV is initialized, not retained.
    mem.write_direct(addr + 512, &3u64.to_le_bytes());
    mem.write_direct(va, &[0x0f, 0xae, 0x2f]);
    cpu.context_mut().rip = va;
    cpu.step_block(&mut mem).unwrap();
    mem.write_direct(va, &[0x0f, 0xae, 0x27]);
    cpu.context_mut().rip = va;
    cpu.step_block(&mut mem).unwrap();
    assert_eq!(mem.read_direct(addr + 576, 256).unwrap(), [0; 256]);
}

#[test]
fn avx_vex_two_and_three_byte_three_operand_execution() {
    // VEX.256 VPADDD ymm0,ymm1,ymm2: distinct source1 (vvvv) and destination.
    for code in [
        &[0xc5, 0xf5, 0xfe, 0xc2][..],
        &[0xc4, 0xe1, 0x75, 0xfe, 0xc2],
    ] {
        let (mut cpu, mut mem, va) = setup_avx_snippet(&[code, &[0xeb, 0]].concat());
        cpu.context_mut().xcr0 = 7;
        cpu.context_mut().write_xmm(1, u128::from_le_bytes([1; 16]));
        cpu.context_mut().write_xmm(2, u128::from_le_bytes([2; 16]));
        assert!(
            matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ),
            "VEX at {va:x}"
        );
        assert_eq!(cpu.context().read_xmm(0), u128::from_le_bytes([3; 16]));
        assert_eq!(cpu.context().read_xmm(1), u128::from_le_bytes([1; 16]));
    }
}

#[repr(C, align(64))]
struct AvxOracle {
    guest: [u8; 832],
    host: [u8; 832],
    gprs: [u64; 3],
    flags: u64,
    padding: [u8; 32],
    operand: [u8; 32],
}

fn native_avx_oracle(bytes: &[u8], image: [u8; 832], memory: bool) -> AvxOracle {
    let mut run = AvxOracle {
        guest: image,
        host: [0; 832],
        gprs: [0; 3],
        flags: 0,
        padding: [0; 32],
        operand: [0x3f; 32],
    };
    let mut code = Vec::new();
    let mask = [0xb8, 7, 0, 0, 0, 0xba, 0, 0, 0, 0]; // eax=7,edx=0
    code.extend_from_slice(&mask);
    code.extend_from_slice(&[0x48, 0x0f, 0xae, 0xa7]); // xsave64 [rdi+832]
    code.extend_from_slice(&832u32.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x0f, 0xae, 0x2f]); // xrstor64 [rdi]
    code.extend_from_slice(&[
        0xb8, 0x78, 0x56, 0x34, 0x12, 0xb9, 3, 0, 0, 0, 0xba, 7, 0, 0, 0,
    ]);
    if memory {
        let mut native = iced_x86::Decoder::new(64, bytes, iced_x86::DecoderOptions::NONE).decode();
        native.set_memory_base(iced_x86::Register::RDI);
        native.set_memory_index(iced_x86::Register::None);
        native.set_memory_displacement64(std::mem::offset_of!(AvxOracle, operand) as u64);
        native.set_memory_displ_size(8);
        code.extend_from_slice(&avx_encode(native));
    } else {
        code.extend_from_slice(bytes);
    }
    code.extend_from_slice(&[0x0f, 0xae, 0xf8]); // sfence: drain non-temporal operand stores
    for (modrm, offset) in [(0x87, 1664u32), (0x8f, 1672), (0x97, 1680)] {
        code.extend_from_slice(&[0x48, 0x89, modrm]);
        code.extend_from_slice(&offset.to_le_bytes());
    }
    code.extend_from_slice(&[0x9c, 0x8f, 0x87]); // pushfq; pop [rdi+1688]
    code.extend_from_slice(&1688u32.to_le_bytes());
    code.extend_from_slice(&mask);
    code.extend_from_slice(&[0x48, 0x0f, 0xae, 0x27]); // xsave64 [rdi]
    code.extend_from_slice(&[0x48, 0x0f, 0xae, 0xaf]); // xrstor64 [rdi+832]
    code.extend_from_slice(&832u32.to_le_bytes());
    code.push(0xc3);
    let mut buffer = JitCodeBuffer::new(code.len()).unwrap();
    let address = buffer.publish(&code).unwrap();
    // SAFETY: the caller selects register-only AVX encodings touching only
    // XMM/YMM and RAX/RCX/RDX. The thunk owns aligned xstate buffers, masks
    // native exceptions, and restores host xstate before returning to Rust.
    let execute: unsafe extern "sysv64" fn(*mut AvxOracle) =
        unsafe { std::mem::transmute(address as usize) };
    // SAFETY: as above.
    unsafe {
        execute(&mut run);
    }
    run
}

#[test]
fn avx_each_register_encoding_matches_independent_xsave_native_oracle() {
    use iced_x86::{
        CpuidFeature, Decoder, DecoderOptions, EncodingKind, InstructionInfoFactory, OpKind,
    };
    use std::collections::BTreeMap;
    assert!(
        std::is_x86_feature_detected!("avx2"),
        "AVX oracle requires AVX2 host"
    );
    let mut encodings = BTreeMap::new();
    // Intel SDM Vol. 2 VEX maps 0F,0F38,0F3A; both L and W, mandatory
    // prefixes and explicit/unused vvvv. Deduplicate by decoded Code so every
    // admitted register form has a witness, including 128/256-bit variants.
    for map in 1..=3u8 {
        for w in [0, 0x80] {
            for l in [0, 4] {
                for pp in 0..4 {
                    for vvvv in [0x70, 0x78] {
                        for opcode in 0..=255u8 {
                            let bytes = [0xc4, 0xe0 | map, w | l | pp | vvvv, opcode, 0xc2, 0x31];
                            let insn = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
                            if insn.is_invalid()
                                || insn.encoding() != EncodingKind::VEX
                                || !insn
                                    .cpuid_features()
                                    .iter()
                                    .all(|f| matches!(f, CpuidFeature::AVX | CpuidFeature::AVX2))
                                || insn
                                    .op_kinds()
                                    .any(|k| k != OpKind::Register && k != OpKind::Immediate8)
                                || !InstructionInfoFactory::new()
                                    .info(&insn)
                                    .used_memory()
                                    .is_empty()
                            {
                                continue;
                            }
                            encodings
                                .entry(insn.code())
                                .or_insert((insn, bytes[..insn.len()].to_vec()));
                        }
                    }
                }
            }
        }
    }
    assert!(
        encodings.len() >= 300,
        "unexpectedly small instruction population: {}",
        encodings.len()
    );
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let mut mnemonics = std::collections::BTreeSet::new();
    for (insn, bytes) in encodings.values() {
        mnemonics.insert(insn.mnemonic());
        for salt in [0u8, 0x53, 0xff] {
            let mut initial = [0u8; 832];
            initial[..512].copy_from_slice(&carrick_soft_x86::FxsaveArea::default().0);
            initial[512..520].copy_from_slice(&7u64.to_le_bytes());
            for i in 0..16 {
                let data: [u8; 32] = std::array::from_fn(|b| {
                    (i as u8)
                        .wrapping_mul(23)
                        .wrapping_add(b as u8)
                        .wrapping_add(salt)
                });
                initial[160 + i * 16..176 + i * 16].copy_from_slice(&data[..16]);
                initial[576 + i * 16..592 + i * 16].copy_from_slice(&data[16..]);
                cpu.context_mut()
                    .write_xmm(i, u128::from_le_bytes(data[..16].try_into().unwrap()));
                cpu.context_mut().ymm_hi128[i * 16..i * 16 + 16].copy_from_slice(&data[16..]);
            }
            let oracle = native_avx_oracle(bytes, initial, false);
            mem.write_direct(va, &[bytes.as_slice(), &[0xeb, 0]].concat());
            cpu.context_mut().rip = va;
            cpu.context_mut().xcr0 = 7;
            cpu.context_mut().rflags = 0x202;
            cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
            for (r, value) in [reg::RAX, reg::RCX, reg::RDX]
                .into_iter()
                .zip([0x12345678, 3, 7])
            {
                cpu.context_mut().gpr[r] = value;
            }
            assert!(
                matches!(
                    cpu.step_block(&mut mem).unwrap(),
                    SoftCpuExit::Continue { .. }
                ),
                "{:?} {bytes:x?}",
                insn.code()
            );
            assert_eq!(
                &cpu.context().fxsave.0[160..416],
                &oracle.guest[160..416],
                "XMM {:?} salt {salt}",
                insn.code()
            );
            assert_eq!(
                &cpu.context().ymm_hi128,
                &oracle.guest[576..],
                "YMM {:?} salt {salt}",
                insn.code()
            );
            assert_eq!(
                &cpu.context().fxsave.0[24..28],
                &oracle.guest[24..28],
                "MXCSR {:?}",
                insn.code()
            );
            for (r, value) in [reg::RAX, reg::RCX, reg::RDX].into_iter().zip(oracle.gprs) {
                assert_eq!(cpu.context().gpr[r], value, "GPR {:?}", insn.code());
            }
            if insn.rflags_modified() != 0 {
                assert_eq!(
                    cpu.context().rflags & 0x8d5,
                    oracle.flags & 0x8d5,
                    "flags {:?}",
                    insn.code()
                );
            }
        }
    }
    println!(
        "AVX oracle: {} instruction forms, {} mnemonics, three input populations",
        encodings.len(),
        mnemonics.len()
    );
}

// Exercise AVX with explicit guest admission. XSAVEOPT/XSAVEC are a
// synthetic test extension, deliberately absent from the shared pinned view.
struct AvxTestView;
impl carrick_soft_x86::CpuidAuthority for AvxTestView {
    fn mirrors_osxsave(&self) -> bool {
        false
    }
    fn cpuid(&self, leaf: u32, subleaf: u32) -> carrick_soft_x86::CpuidRegs {
        if (leaf, subleaf) == (0xd, 1) {
            return regs(3, 832, 0, 0);
        }
        carrick_soft_x86::GuestCpuidView::default().cpuid(leaf, subleaf)
    }
}
fn setup_avx_snippet(code: &[u8]) -> (SoftCpu, TestSoftMmuMemory, u64) {
    let (mut cpu, mem, va) = setup_snippet(code);
    cpu.set_cpuid_view(Box::new(AvxTestView)).unwrap();
    (cpu, mem, va)
}

fn avx_encode(insn: iced_x86::Instruction) -> Vec<u8> {
    let mut encoder = iced_x86::Encoder::new(64);
    encoder.encode(&insn, 0).unwrap();
    encoder.take_buffer()
}

fn avx_run(cpu: &mut SoftCpu, mem: &mut TestSoftMmuMemory, va: u64, bytes: &[u8]) -> SoftCpuExit {
    mem.write_direct(va, &[bytes, &[0xeb, 0]].concat());
    cpu.context_mut().rip = va;
    cpu.step_block(mem).unwrap()
}

#[test]
fn avx_memory_widths_high_registers_and_fault_atomicity() {
    use iced_x86::{Code, Instruction, MemoryOperand, Register};
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let addr = 0x2000_0ff0;
    mem.map_range(0x2000_0000, 8192, PagePerms::USER_RW);
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().gpr[reg::R14] = addr;
    let pattern: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    mem.write_direct(addr, &pattern);
    let load = avx_encode(
        Instruction::with2(
            Code::VEX_Vmovdqu_ymm_ymmm256,
            Register::YMM15,
            MemoryOperand::with_base(Register::R14),
        )
        .unwrap(),
    );
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &load),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(cpu.context().read_xmm(15).to_le_bytes(), pattern[..16]);
    assert_eq!(&cpu.context().ymm_hi128[240..], &pattern[16..]);
    let store = avx_encode(
        Instruction::with2(
            Code::VEX_Vmovdqu_ymmm256_ymm,
            MemoryOperand::with_base(Register::R14),
            Register::YMM15,
        )
        .unwrap(),
    );
    mem.write_direct(addr, &[0; 32]);
    mem.set_page_perms(0x2000_1000, PagePerms::USER_RO);
    cpu.context_mut().flush_tlb();
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &store),
        pf(va, PF_ERR_PRESENT | PF_ERR_USER | PF_ERR_WRITE, 0x2000_1000)
    );
    assert_eq!(mem.read_direct(addr, 32).unwrap(), [0; 32]);
    mem.set_page_perms(0x2000_1000, PagePerms::USER_RW);
    cpu.context_mut().flush_tlb();
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &store),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(mem.read_direct(addr, 32).unwrap(), pattern);
    // Legacy SSE preserves YMM_Hi128; VEX.128 clears exactly its destination.
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0x66, 0x45, 0x0f, 0xef, 0xff]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(&cpu.context().ymm_hi128[240..], &pattern[16..]);
    let load128 = avx_encode(
        Instruction::with2(
            Code::VEX_Vmovdqu_xmm_xmmm128,
            Register::XMM15,
            MemoryOperand::with_base(Register::R14),
        )
        .unwrap(),
    );
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &load128),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(&cpu.context().ymm_hi128[240..], &[0; 16]);
    // Aligned move faults before translating the noncanonical operand.
    let aligned = avx_encode(
        Instruction::with2(
            Code::VEX_Vmovaps_ymm_ymmm256,
            Register::YMM15,
            MemoryOperand::with_base(Register::R14),
        )
        .unwrap(),
    );
    assert_eq!(avx_run(&mut cpu, &mut mem, va, &aligned), gp(va));
}

#[test]
fn avx_masked_memory_does_not_touch_inactive_page() {
    use iced_x86::{Code, Instruction, MemoryOperand, Register};
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
    let addr = 0x2000_0ff0;
    mem.write_direct(addr, &[0x39; 16]);
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().write_xmm(1, u128::MAX);
    cpu.context_mut().ymm_hi128[16..32].fill(0);
    let load = avx_encode(
        Instruction::with3(
            Code::VEX_Vmaskmovps_ymm_ymm_m256,
            Register::YMM0,
            Register::YMM1,
            MemoryOperand::with_base(Register::RDI),
        )
        .unwrap(),
    );
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &load),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(cpu.context().read_xmm(0), u128::from_le_bytes([0x39; 16]));
    assert_eq!(&cpu.context().ymm_hi128[..16], &[0; 16]);
    cpu.context_mut()
        .write_xmm(0, u128::from_le_bytes([0x27; 16]));
    let store = avx_encode(
        Instruction::with3(
            Code::VEX_Vmaskmovps_m256_ymm_ymm,
            MemoryOperand::with_base(Register::RDI),
            Register::YMM1,
            Register::YMM0,
        )
        .unwrap(),
    );
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &store),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(mem.read_direct(addr, 16).unwrap(), [0x27; 16]);
    cpu.context_mut().ymm_hi128[19] = 0x80; // enable lane 4 on absent page
    let before = cpu.context().read_xmm(0);
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &load),
        pf(va, PF_ERR_USER, addr + 16)
    );
    assert_eq!(cpu.context().read_xmm(0), before);
    cpu.context_mut().write_xmm(0, 0);
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &store),
        pf(va, PF_ERR_USER | PF_ERR_WRITE, addr + 16)
    );
    assert_eq!(mem.read_direct(addr, 16).unwrap(), [0x27; 16]);
    // VEX MASKMOVDQU's implicit RDI must never become a native host pointer.
    cpu.context_mut().write_xmm(1, u128::MAX);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xc5, 0xf9, 0xf7, 0xc1]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(mem.read_direct(addr, 16).unwrap(), [0; 16]);
}

#[test]
fn avx_gather_retains_completed_lanes_on_page_fault() {
    use iced_x86::{Code, Instruction, MemoryOperand, Register};
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    mem.write_direct(addr, &[17, 0, 0, 0, 29, 0, 0, 0]);
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().write_xmm(0, u128::MAX);
    cpu.context_mut().ymm_hi128[..16].fill(0xff);
    let indices: Vec<u8> = [0u32, 1, 1024, 2]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    cpu.context_mut()
        .write_xmm(1, u128::from_le_bytes(indices.try_into().unwrap()));
    cpu.context_mut().write_xmm(2, u128::MAX);
    cpu.context_mut().ymm_hi128[32..48].fill(0);
    let gather = avx_encode(
        Instruction::with3(
            Code::VEX_Vpgatherdd_ymm_vm32y_ymm,
            Register::YMM0,
            MemoryOperand::new(
                Register::RDI,
                Register::YMM1,
                4,
                0,
                0,
                false,
                Register::None,
            ),
            Register::YMM2,
        )
        .unwrap(),
    );
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &gather),
        pf(va, PF_ERR_USER, addr + 4096)
    );
    let data = cpu.context().read_xmm(0).to_le_bytes();
    assert_eq!(&data[..8], &[17, 0, 0, 0, 29, 0, 0, 0]);
    assert_eq!(&data[8..], &[0xff; 8]);
    assert_eq!(cpu.context().read_xmm(2) as u64, 0);
    mem.map_range(addr + 4096, 4096, PagePerms::USER_RW);
    mem.write_direct(addr + 4096, &43u32.to_le_bytes());
    cpu.context_mut().flush_tlb();
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &gather),
        SoftCpuExit::Continue { .. }
    ));
    let data = cpu.context().read_xmm(0).to_le_bytes();
    assert_eq!(&data[..12], &[17, 0, 0, 0, 29, 0, 0, 0, 43, 0, 0, 0]);
    assert_eq!(cpu.context().read_xmm(2), 0);
    assert_eq!(&cpu.context().ymm_hi128[32..48], &[0; 16]);
}

#[test]
fn avx_controls_and_vzero_obey_architectural_fault_order() {
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let code = [0xc5, 0xfc, 0x77]; // vzeroall, no explicit register operands
    cpu.context_mut().ymm_hi128.fill(0x71);
    cpu.context_mut().cr0 |= 8;
    assert_eq!(avx_run(&mut cpu, &mut mem, va, &code), ud(va)); // XCR0.AVX disabled before TS
    cpu.context_mut().xcr0 = 7;
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &code),
        SoftCpuExit::Exception(X86Exception::device_not_available(va))
    );
    cpu.context_mut().cr0 &= !8;
    cpu.context_mut().cr4 &= !(1 << 18);
    assert_eq!(avx_run(&mut cpu, &mut mem, va, &code), ud(va));
    assert_eq!(&cpu.context().ymm_hi128, &[0x71; 256]);
    cpu.context_mut().cr4 |= 1 << 18;
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &code),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(&cpu.context().ymm_hi128, &[0; 256]);
    assert_eq!(&cpu.context().fxsave.0[160..416], &[0; 256]);
}

#[test]
fn avx_each_memory_encoding_matches_native_operand_and_register_results() {
    use iced_x86::{CpuidFeature, Decoder, DecoderOptions, EncodingKind, Mnemonic, OpKind};
    let mut encodings = BTreeMap::new();
    for map in 1..=3u8 {
        for w in [0, 0x80] {
            for l in [0, 4] {
                for pp in 0..4 {
                    for vvvv in [0x70, 0x78] {
                        for opcode in 0..=255u8 {
                            let bytes = [0xc4, 0xe0 | map, w | l | pp | vvvv, opcode, 0x07, 0x31]; // [rdi]
                            let insn = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
                            if insn.is_invalid()
                                || insn.encoding() != EncodingKind::VEX
                                || insn.is_vsib()
                                || !insn
                                    .cpuid_features()
                                    .iter()
                                    .all(|f| matches!(f, CpuidFeature::AVX | CpuidFeature::AVX2))
                                || !insn.op_kinds().any(|k| k == OpKind::Memory)
                                || matches!(
                                    insn.mnemonic(),
                                    Mnemonic::Vldmxcsr
                                        | Mnemonic::Vstmxcsr
                                        | Mnemonic::Vmaskmovps
                                        | Mnemonic::Vmaskmovpd
                                        | Mnemonic::Vpmaskmovd
                                        | Mnemonic::Vpmaskmovq
                                )
                            {
                                continue;
                            }
                            encodings
                                .entry(insn.code())
                                .or_insert((insn, bytes[..insn.len()].to_vec()));
                        }
                    }
                }
            }
        }
    }
    assert!(encodings.len() >= 400, "memory forms: {}", encodings.len());
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    for (insn, bytes) in encodings.values() {
        let mut initial = [0u8; 832];
        initial[..512].copy_from_slice(&carrick_soft_x86::FxsaveArea::default().0);
        initial[512..520].copy_from_slice(&7u64.to_le_bytes());
        for i in 0..16 {
            let data: [u8; 32] =
                std::array::from_fn(|b| (i as u8).wrapping_mul(23).wrapping_add(b as u8));
            initial[160 + i * 16..176 + i * 16].copy_from_slice(&data[..16]);
            initial[576 + i * 16..592 + i * 16].copy_from_slice(&data[16..]);
            cpu.context_mut()
                .write_xmm(i, u128::from_le_bytes(data[..16].try_into().unwrap()));
            cpu.context_mut().ymm_hi128[i * 16..i * 16 + 16].copy_from_slice(&data[16..]);
        }
        let oracle = native_avx_oracle(bytes, initial, true);
        mem.write_direct(addr, &[0x3f; 32]);
        cpu.context_mut().xcr0 = 7;
        cpu.context_mut().rflags = 0x202;
        cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        for (r, value) in [reg::RAX, reg::RCX, reg::RDX, reg::RDI]
            .into_iter()
            .zip([0x12345678, 3, 7, addr])
        {
            cpu.context_mut().gpr[r] = value;
        }
        assert!(
            matches!(
                avx_run(&mut cpu, &mut mem, va, bytes),
                SoftCpuExit::Continue { .. }
            ),
            "{:?}",
            insn.code()
        );
        assert_eq!(
            &cpu.context().fxsave.0[160..416],
            &oracle.guest[160..416],
            "XMM {:?}",
            insn.code()
        );
        assert_eq!(
            &cpu.context().ymm_hi128,
            &oracle.guest[576..],
            "YMM {:?}",
            insn.code()
        );
        assert_eq!(
            &cpu.context().fxsave.0[24..28],
            &oracle.guest[24..28],
            "MXCSR {:?}",
            insn.code()
        );
        assert_eq!(
            mem.read_direct(addr, 32).unwrap(),
            oracle.operand,
            "memory {:?}",
            insn.code()
        );
        for (r, value) in [reg::RAX, reg::RCX, reg::RDX].into_iter().zip(oracle.gprs) {
            assert_eq!(cpu.context().gpr[r], value, "GPR {:?}", insn.code());
        }
        if insn.rflags_modified() != 0 {
            assert_eq!(
                cpu.context().rflags & 0x8d5,
                oracle.flags & 0x8d5,
                "flags {:?}",
                insn.code()
            );
        }
    }
    println!("AVX oracle: {} memory instruction forms", encodings.len());
}

#[test]
fn avx_unmasked_exact_underflow_preserves_destination() {
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().write_xmm(0, 0x1234);
    cpu.context_mut().write_xmm(1, 0x0080_0000); // smallest normal f32
    cpu.context_mut().write_xmm(2, 0x3f00_0000); // 0.5
    cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1780u32.to_le_bytes());
    let result = avx_run(&mut cpu, &mut mem, va, &[0xc5, 0xf2, 0x59, 0xc2]); // vmulss xmm0,xmm1,xmm2
    assert_eq!(
        result,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::SimdFloatingPoint,
            va,
            None,
            None
        ))
    );
    assert_eq!(cpu.context().read_xmm(0), 0x1234);
    assert_ne!(cpu.context().fxsave.0[24] & 0x10, 0);
}

#[test]
fn avx_dot_product_reports_intermediate_underflow_even_when_sum_is_zero() {
    for bytes in [
        &[0xc4, 0xe3, 0x71, 0x40, 0xc2, 0x3f][..], // vdpps xmm0,xmm1,xmm2,0x3f
        &[0xc4, 0xe3, 0x71, 0x41, 0xc2, 0x3f],     // vdppd xmm0,xmm1,xmm2,0x3f
    ] {
        let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
        cpu.context_mut().xcr0 = 7;
        cpu.context_mut().write_xmm(0, 0x1234);
        if bytes[3] == 0x40 {
            cpu.context_mut().write_xmm(1, 0x8080_0000_0080_0000);
            cpu.context_mut().write_xmm(2, 0x3f00_0000_3f00_0000);
        } else {
            cpu.context_mut()
                .write_xmm(1, (0x8010_0000_0000_0000u128 << 64) | 0x0010_0000_0000_0000);
            cpu.context_mut()
                .write_xmm(2, (0x3fe0_0000_0000_0000u128 << 64) | 0x3fe0_0000_0000_0000);
        }
        cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1780u32.to_le_bytes());
        assert_eq!(
            avx_run(&mut cpu, &mut mem, va, bytes),
            SoftCpuExit::Exception(X86Exception::new(
                X86ExceptionVector::SimdFloatingPoint,
                va,
                None,
                None
            ))
        );
        assert_eq!(cpu.context().read_xmm(0), 0x1234);
        assert_ne!(cpu.context().fxsave.0[24] & 0x10, 0);
    }
}

#[test]
fn avx_gather_normalizes_mask_and_suppresses_alignment_checks() {
    use iced_x86::{Code, Instruction, MemoryOperand, Register};
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    mem.write_direct(addr + 1, &0x11223344u32.to_le_bytes());
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().cr0 |= 1 << 18;
    cpu.context_mut().rflags |= 1 << 18;
    cpu.context_mut().write_xmm(1, 1 | (4096u128 << 32));
    cpu.context_mut()
        .write_xmm(2, 0x80000001 | (0x80000001u128 << 32) | (1u128 << 64));
    let gather = avx_encode(
        Instruction::with3(
            Code::VEX_Vpgatherdd_xmm_vm32x_xmm,
            Register::XMM0,
            MemoryOperand::new(
                Register::RDI,
                Register::XMM1,
                1,
                0,
                0,
                false,
                Register::None,
            ),
            Register::XMM2,
        )
        .unwrap(),
    );
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &gather),
        pf(va, PF_ERR_USER, addr + 4096)
    );
    assert_eq!(cpu.context().read_xmm(0) as u32, 0x11223344);
    assert_eq!(cpu.context().read_xmm(2), 0xffff_ffff_0000_0000);
}

#[test]
fn avx_packed_memory_and_masked_lanes_suppress_ac_and_ignore_em() {
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let addr = 0x2000_0001;
    mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
    mem.write_direct(addr, &[1; 32]);
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().cr0 |= (1 << 18) | 4; // AM and EM
    cpu.context_mut().rflags |= 1 << 18; // AC
    cpu.context_mut().write_xmm(1, 0);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xc5, 0xf5, 0xfe, 0x07]),
        SoftCpuExit::Continue { .. }
    )); // vpaddd ymm0,ymm1,[rdi]
    assert_eq!(cpu.context().read_xmm(0).to_le_bytes(), [1; 16]);
    cpu.context_mut().write_xmm(1, u128::MAX);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xc4, 0xe2, 0x75, 0x2c, 0x07]),
        SoftCpuExit::Continue { .. }
    )); // vmaskmovps
    // MXCSR VEX aliases obey the same EM rule; use aligned memory to isolate it.
    cpu.context_mut().gpr[reg::RDI] = addr + 3;
    mem.write_direct(addr + 3, &0x3f80u32.to_le_bytes());
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xc5, 0xf8, 0xae, 0x17]),
        SoftCpuExit::Continue { .. }
    )); // vldmxcsr
    assert_eq!(&cpu.context().fxsave.0[24..28], &0x3f80u32.to_le_bytes());
}

#[test]
fn avx_xsetbv_and_component_masks_preserve_unrequested_state() {
    let (_, mut mem, va) = setup_avx_snippet(&[]);
    let mut cpu = SoftCpu::with_cpuid_view(
        mem.extents(),
        Box::new(carrick_soft_x86::GuestCpuidView::default()),
    )
    .unwrap();
    cpu.context_mut().cpl = 0;
    cpu.context_mut().cr4 &= !((1 << 20) | (1 << 21)); // supervisor fixture executes user-mapped code
    cpu.context_mut().gpr[reg::RAX] = 7;
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0x01, 0xd1]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(cpu.context().xcr0, 7);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0x01, 0xd0]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(cpu.context().gpr[reg::RAX], 7);
    cpu.context_mut().gpr[reg::RAX] = 5;
    assert_eq!(avx_run(&mut cpu, &mut mem, va, &[0x0f, 0x01, 0xd1]), gp(va));
    assert_eq!(cpu.context().xcr0, 7);
    cpu.context_mut().cpl = 3;
    let addr = 0x2000_0000;
    mem.map_range(addr, 4096, PagePerms::USER_RW);
    let mut image = [0u8; 832];
    image[24..28].copy_from_slice(&0x3f80u32.to_le_bytes());
    image[512..520].copy_from_slice(&4u64.to_le_bytes());
    image[576..].fill(0x71);
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().gpr[reg::RAX] = 4;
    cpu.context_mut().write_xmm(0, 0x1234);
    mem.write_direct(addr, &image);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xae, 0x2f]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(cpu.context().read_xmm(0), 0x1234);
    assert_eq!(&cpu.context().ymm_hi128, &[0x71; 256]);
    assert_eq!(&cpu.context().fxsave.0[24..28], &0x3f80u32.to_le_bytes());
    // Compacted AVX-only restores ignore MXCSR, unlike the standard form.
    image[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    image[520..528].copy_from_slice(&((1u64 << 63) | 4).to_le_bytes());
    image[576..].fill(0x25);
    mem.write_direct(addr, &image);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xae, 0x2f]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(&cpu.context().ymm_hi128, &[0x25; 256]);
    assert_eq!(&cpu.context().fxsave.0[24..28], &0x3f80u32.to_le_bytes());
    cpu.context_mut().gpr[reg::RAX] = 2;
    image[512..520].fill(0); // initialize requested SSE, preserve AVX
    mem.write_direct(addr, &image);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xae, 0x2f]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(cpu.context().read_xmm(0), 0);
    assert_eq!(&cpu.context().ymm_hi128, &[0x25; 256]);
}

#[test]
fn avx_rounding_and_unmasked_invalid_operation_are_guest_state() {
    use iced_x86::{Code, Instruction, Register};
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    cpu.context_mut().xcr0 = 7;
    let convert = avx_encode(
        Instruction::with2(
            Code::VEX_Vcvtss2si_r32_xmmm32,
            Register::R15D,
            Register::XMM1,
        )
        .unwrap(),
    );
    for (mode, positive, negative) in [(0, 2u32, -2i32), (1, 1, -2), (2, 2, -1), (3, 1, -1)] {
        for (input, expected) in [(1.5f32, positive), (-1.5, negative as u32)] {
            cpu.context_mut().write_xmm(1, u128::from(input.to_bits()));
            cpu.context_mut().gpr[reg::R15] = u64::MAX;
            cpu.context_mut().fxsave.0[24..28]
                .copy_from_slice(&(0x1f80u32 | (mode << 13)).to_le_bytes());
            assert!(matches!(
                avx_run(&mut cpu, &mut mem, va, &convert),
                SoftCpuExit::Continue { .. }
            ));
            assert_eq!(cpu.context().gpr[reg::R15], u64::from(expected));
        }
    }
    cpu.context_mut().write_xmm(0, 0x1122);
    cpu.context_mut().write_xmm(1, 0);
    cpu.context_mut().write_xmm(2, 0);
    cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1f00u32.to_le_bytes());
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &[0xc5, 0xf2, 0x5e, 0xc2]),
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::SimdFloatingPoint,
            va,
            None,
            None
        ))
    );
    assert_eq!(cpu.context().read_xmm(0), 0x1122);
    assert_ne!(cpu.context().fxsave.0[24] & 1, 0);
}

#[test]
fn avx_xstate_second_page_fault_publishes_no_partial_component() {
    let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
    let addr = 0x2000_0d00;
    mem.map_range(0x2000_0000, 4096, PagePerms::USER_RW);
    let mut image = [0x55u8; 768];
    image[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
    image[512..576].fill(0);
    image[512] = 7;
    mem.write_direct(addr, &image);
    cpu.context_mut().xcr0 = 7;
    cpu.context_mut().gpr[reg::RAX] = 7;
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().write_xmm(0, 0x1234);
    cpu.context_mut().ymm_hi128.fill(0x71);
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xae, 0x27]),
        pf(va, PF_ERR_USER | PF_ERR_WRITE, addr + 768)
    );
    assert_eq!(mem.read_direct(addr, 768).unwrap(), image);
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &[0x0f, 0xae, 0x2f]),
        pf(va, PF_ERR_USER, addr + 768)
    );
    assert_eq!(cpu.context().read_xmm(0), 0x1234);
    assert_eq!(&cpu.context().ymm_hi128, &[0x71; 256]);
}

#[test]
fn avx_gather_and_masked_move_require_enabled_vector_state() {
    // Intel SDM Vol. 2: AVX/AVX2 #UD checks precede memory access, including
    // the software gather and masked-move paths that do not use a native leaf.
    let cases: &[(&str, &[u8])] = &[
        (
            "vpgatherdd ymm0,[rdi+ymm2*4],ymm1",
            &[0xc4, 0xe2, 0x75, 0x90, 0x04, 0x97],
        ),
        (
            "vmaskmovps ymm0,ymm1,[rdi]",
            &[0xc4, 0xe2, 0x75, 0x2c, 0x07],
        ),
    ];
    for (name, bytes) in cases {
        for (xcr0, osxsave) in [(3, true), (7, false)] {
            let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
            cpu.context_mut().xcr0 = xcr0;
            if osxsave {
                cpu.context_mut().cr4 |= 1 << 18;
            } else {
                cpu.context_mut().cr4 &= !(1 << 18);
            }
            cpu.context_mut().ymm_hi128.fill(0x71);
            let before = cpu.context().fxsave.clone();
            assert_eq!(
                avx_run(&mut cpu, &mut mem, va, bytes),
                ud(va),
                "{name}: XCR0={xcr0}, OSXSAVE={osxsave}"
            );
            assert_eq!(cpu.context().fxsave.0, before.0);
            assert_eq!(cpu.context().ymm_hi128, [0x71; 256]);
        }
    }
}

#[test]
fn avx_v3_extensions_execute_and_evex_remains_refused() {
    // Valid v3 and crypto encodings from the Intel SDM. EVEX remains outside
    // the admitted profile even with vector state enabled.
    let cases: &[(&str, &[u8])] = &[
        ("FMA vfmadd132ps", &[0xc4, 0xe2, 0x71, 0x98, 0xc2]),
        ("F16C vcvtph2ps", &[0xc4, 0xe2, 0x79, 0x13, 0xc1]),
        ("BMI1 andn", &[0xc4, 0xe2, 0x70, 0xf2, 0xc2]),
        ("BMI2 pdep", &[0xc4, 0xe2, 0x73, 0xf5, 0xc2]),
        ("VEX vaesenc", &[0xc4, 0xe2, 0x71, 0xdc, 0xc2]),
        ("VEX vpclmulqdq", &[0xc4, 0xe3, 0x71, 0x44, 0xc2, 0]),
        ("EVEX vaddps", &[0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2]),
    ];
    for (name, bytes) in cases {
        let decoded = iced_x86::Decoder::new(64, bytes, iced_x86::DecoderOptions::NONE).decode();
        assert!(!decoded.is_invalid(), "invalid fixture: {name}");
        assert_eq!(decoded.len(), bytes.len(), "incomplete fixture: {name}");
        let (mut cpu, mut mem, va) = setup_avx_snippet(&[]);
        cpu.context_mut().xcr0 = 7;
        assert_ne!(cpu.context().cr4 & (1 << 18), 0);
        let result = avx_run(&mut cpu, &mut mem, va, bytes);
        if name.starts_with("EVEX") {
            assert_eq!(result, ud(va), "{name}");
        } else {
            assert!(
                matches!(result, SoftCpuExit::Continue { .. }),
                "{name}: {result:?}"
            );
        }
    }
}

// Native baseline-SSE2 oracle. Only caller-saved RAX/RCX/RDX and XMM0
// are used; FXSAVE/FXRSTOR preserve the caller's floating-point state.
#[repr(C, align(16))]
struct ScalarOracle {
    host: [u8; 512],
    xmm: u128,
    gprs: [u64; 3],
    flags: u64,
    operand: [u64; 6],
}

fn native_scalar_oracle(bytes: &[u8], xmm: u128, gprs: [u64; 3]) -> ScalarOracle {
    let mut run = ScalarOracle {
        host: [0; 512],
        xmm,
        gprs,
        flags: 0,
        operand: [u64::MAX; 6],
    };
    let mut code = vec![0x48, 0x0f, 0xae, 0x07]; // fxsave64 [rdi]
    code.extend_from_slice(&[0xf3, 0x0f, 0x6f, 0x87]); // movdqu xmm0,[rdi+512]
    code.extend_from_slice(&512u32.to_le_bytes());
    for (modrm, offset) in [(0x87, 528u32), (0x8f, 536), (0x97, 544)] {
        code.extend_from_slice(&[0x48, 0x8b, modrm]);
        code.extend_from_slice(&offset.to_le_bytes());
    }
    code.extend_from_slice(&[0x48, 0x8d, 0x97]); // rdx=&operand[2]
    code.extend_from_slice(
        &(std::mem::offset_of!(ScalarOracle, operand) as u32 + 16).to_le_bytes(),
    );
    code.extend_from_slice(bytes);
    for (modrm, offset) in [(0x87, 528u32), (0x8f, 536), (0x97, 544)] {
        code.extend_from_slice(&[0x48, 0x89, modrm]);
        code.extend_from_slice(&offset.to_le_bytes());
    }
    code.extend_from_slice(&[0x9c, 0x8f, 0x87]); // pushfq; pop [rdi+flags]
    code.extend_from_slice(&(std::mem::offset_of!(ScalarOracle, flags) as u32).to_le_bytes());
    code.extend_from_slice(&[0xf3, 0x0f, 0x7f, 0x87]);
    code.extend_from_slice(&512u32.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x0f, 0xae, 0x0f, 0xc3]); // fxrstor64 [rdi]; ret
    let mut buffer = JitCodeBuffer::new(code.len()).unwrap();
    let address = buffer.publish(&code).unwrap();
    // SAFETY: the private callers supply only scalar/XMM0 instructions using
    // caller-saved registers and the owned operand. The thunk preserves host
    // xstate, balances the stack and keeps RDI as the record pointer.
    let execute: unsafe extern "sysv64" fn(*mut ScalarOracle) =
        unsafe { std::mem::transmute(address as usize) };
    // SAFETY: as above.
    unsafe { execute(&mut run) };
    run
}

// Intel SDM Vol. 2 PMOVMSKB/PINSRW/BTR/TZCNT; native instructions are
// independent oracles. Each snippet drives the production block translator.
#[test]
fn legacy_probe_pmovmskb_matches_native() {
    for bits in [0, u128::MAX, 0x80ff_007f_aa55_0180_8080_0102_03ff_fe00] {
        let native = native_scalar_oracle(&[0x66, 0x0f, 0xd7, 0xc0], bits, [0; 3]).gprs[0];
        let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0xd7, 0xc0, 0x0f, 0x05]);
        cpu.context_mut().write_xmm(0, bits);
        cpu.context_mut().gpr[reg::RAX] = u64::MAX;
        step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
        assert_eq!(cpu.context().gpr[reg::RAX], native);
    }
}

#[test]
fn legacy_probe_pinsrw_matches_native() {
    let before = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
    let native =
        native_scalar_oracle(&[0x66, 0x0f, 0xc4, 0xc0, 0xff], before, [0xdead_beef, 0, 0]).xmm;
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0xc4, 0xc0, 0xff, 0x0f, 0x05]);
    cpu.context_mut().write_xmm(0, before);
    cpu.context_mut().gpr[reg::RAX] = 0xdead_beef;
    step_ok(&mut cpu, &mut mem, sys(va + 5, va + 7));
    assert_eq!(cpu.context().read_xmm(0), native);
}

#[test]
fn legacy_probe_btr_memory_matches_native() {
    for index in [-65i64, -1, 0, 63, 64, 127] {
        let oracle = native_scalar_oracle(&[0x48, 0x0f, 0xb3, 0x0a], 0, [0, index as u64, 0]);
        let native = oracle.operand;
        let carry = oracle.flags & 1;
        let (mut cpu, mut mem, va) = setup_snippet(&[0x48, 0x0f, 0xb3, 0x0f, 0x0f, 0x05]);
        let data = 0x2000_0000;
        mem.map_range(data, 4096, PagePerms::USER_RW);
        mem.write_direct(data, &[0xff; 48]);
        cpu.context_mut().gpr[reg::RDI] = data + 16;
        cpu.context_mut().gpr[reg::RCX] = index as u64;
        step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
        for (i, word) in native.iter().enumerate() {
            let got = mem.read_direct(data + i as u64 * 8, 8);
            assert_eq!(got.unwrap(), word.to_le_bytes(), "index {index}");
        }
        assert_eq!(cpu.context().rflags & 1, carry);
        assert_eq!(cpu.context().gpr[reg::RCX], index as u64);
    }
}

#[test]
fn legacy_probe_tzcnt_without_bmi1_is_bsf() {
    for input in [0u64, 1, 0x8000_0000, 1 << 63] {
        // BSF's zero-input destination is undefined; compare only ZF there.
        let oracle = native_scalar_oracle(&[0x48, 0x0f, 0xbc, 0xc1], 0, [0x1234, input, 0]);
        let native = oracle.gprs[0];
        let zero = (oracle.flags >> 6) & 1;
        let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0x48, 0x0f, 0xbc, 0xc1, 0x0f, 0x05]);
        cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
        cpu.context_mut().gpr[reg::RCX] = input;
        cpu.context_mut().gpr[reg::RAX] = 0x1234;
        step_ok(&mut cpu, &mut mem, sys(va + 5, va + 7));
        assert_eq!((cpu.context().rflags >> 6) & 1, zero);
        if input != 0 {
            assert_eq!(cpu.context().gpr[reg::RAX], native);
        }
    }
}

#[test]
fn legacy_probe_bit_string_widths_lock_and_fault_atomicity() {
    for (prefix, width) in [(vec![0x66], 2usize), (vec![], 4), (vec![0x48], 8)] {
        for lock in [false, true] {
            for index in [-1i64, 0, 17, 65] {
                let mut code = Vec::new();
                if lock {
                    code.push(0xf0);
                }
                code.extend_from_slice(&prefix);
                code.extend_from_slice(&[0x0f, 0xb3, 0x07]); // btr [rdi], ax/eax/rax
                let len = code.len() as u64;
                code.extend_from_slice(&[0x0f, 0x05]);
                let (mut cpu, mut mem, va) = setup_snippet(&code);
                let data = 0x2000_0000;
                mem.map_range(data, 4096, PagePerms::USER_RW);
                mem.write_direct(data, &[0xff; 64]);
                cpu.context_mut().gpr[reg::RDI] = data + 16;
                cpu.context_mut().gpr[reg::RAX] = index as u64;
                step_ok(&mut cpu, &mut mem, sys(va + len, va + len + 2));
                let mut expected = vec![0xff; 64];
                let byte = (16 + index.div_euclid(8)) as usize;
                expected[byte] &= !(1 << index.rem_euclid(8));
                assert_eq!(
                    mem.read_direct(data, 64).unwrap(),
                    expected,
                    "width {width}, index {index}"
                );
                assert_eq!(cpu.context().gpr[reg::RAX], index as u64);
                assert_eq!(cpu.context().rflags & 1, 1);
            }
        }
    }
    // The index selects an unmapped word even though the base is readable.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x48, 0x0f, 0xb3, 0x0f, 0x0f, 0x05]);
    let data = 0x2000_0000;
    mem.map_range(data, 4096, PagePerms::USER_RW);
    mem.write_direct(data + 4093, &[0xff; 3]);
    cpu.context_mut().gpr[reg::RDI] = data + 4093 - 8;
    cpu.context_mut().gpr[reg::RCX] = 64;
    cpu.context_mut().rflags = 0x203;
    step_ok(
        &mut cpu,
        &mut mem,
        pf(va, PF_ERR_USER | PF_ERR_WRITE, data + 4096),
    );
    assert_eq!(cpu.context().rip, va);
    assert_eq!(cpu.context().rflags & 1, 1);
    assert_eq!(mem.read_direct(data + 4093, 3).unwrap(), [0xff; 3]);
}

#[test]
fn legacy_probe_pinsrw_memory_fault_preserves_xmm() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0xc4, 0x07, 0xff, 0x0f, 0x05]);
    let data = 0x2000_0000;
    mem.map_range(data, 4096, PagePerms::USER_RW);
    mem.write_direct(data + 4095, &[0xab]);
    cpu.context_mut().gpr[reg::RDI] = data + 4095;
    cpu.context_mut().write_xmm(0, u128::MAX);
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, data + 4096));
    assert_eq!(cpu.context().read_xmm(0), u128::MAX);
    mem.map_range(data + 4096, 4096, PagePerms::USER_RW);
    mem.write_direct(data + 4096, &[0xcd]);
    step_ok(&mut cpu, &mut mem, sys(va + 5, va + 7));
    assert_eq!(
        cpu.context().read_xmm(0),
        (u128::MAX >> 16) | (0xcdabu128 << 112)
    );
}

#[test]
fn legacy_probe_tzcnt_bmi1_follows_guest_cpuid() {
    use carrick_soft_x86::{CpuidAuthority, CpuidRegs, GuestCpuidView};
    struct Bmi1;
    impl CpuidAuthority for Bmi1 {
        fn mirrors_osxsave(&self) -> bool {
            false
        }
        fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidRegs {
            let mut result = GuestCpuidView::default().cpuid(leaf, subleaf);
            if (leaf, subleaf) == (7, 0) {
                result.ebx |= 1 << 3;
            }
            result
        }
    }
    for input in [0u64, 1, 2, 1 << 63] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0x48, 0x0f, 0xbc, 0xc1, 0x0f, 0x05]);
        cpu.set_cpuid_view(Box::new(Bmi1)).unwrap();
        cpu.context_mut().gpr[reg::RCX] = input;
        step_ok(&mut cpu, &mut mem, sys(va + 5, va + 7));
        let count = u64::from(input.trailing_zeros());
        assert_eq!(cpu.context().gpr[reg::RAX], count);
        assert_eq!(
            cpu.context().rflags & 0x41,
            u64::from(input == 0) | (u64::from(count == 0) << 6)
        );
        if std::is_x86_feature_detected!("bmi1") {
            let oracle = native_scalar_oracle(&[0xf3, 0x48, 0x0f, 0xbc, 0xc1], 0, [0, input, 0]);
            let native = oracle.gprs[0];
            let flags = oracle.flags;
            assert_eq!(native, count);
            assert_eq!(cpu.context().rflags & 0x41, flags & 0x41);
        }
        // Replacing the authority switches the same decoded encoding to BSF.
        cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
        cpu.context_mut().rip = va;
        step_ok(&mut cpu, &mut mem, sys(va + 5, va + 7));
        assert_eq!((cpu.context().rflags >> 6) & 1, u64::from(input == 0));
    }
}

#[test]
fn legacy_probe_bit_string_family_and_immediate_indexes() {
    for (opcode, expected) in [
        (0xa3, 0xffffu64),
        (0xab, 0xffff),
        (0xb3, 0xfffe),
        (0xbb, 0xfffe),
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, opcode, 0x0f, 0x0f, 0x05]);
        let data = 0x2000_0000;
        mem.map_range(data, 4096, PagePerms::USER_RW);
        mem.write_direct(data, &[0xff; 4]);
        cpu.context_mut().gpr[reg::RDI] = data;
        cpu.context_mut().gpr[reg::RCX] = 16; // select the second word
        step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
        assert_eq!(
            mem.read_direct(data, 4).unwrap(),
            [0xff, 0xff, expected as u8, (expected >> 8) as u8]
        );
        assert_eq!(cpu.context().rflags & 1, 1);
    }
    // Immediate indexes are masked, never sign-extended or used as a word offset.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0xba, 0x37, 0xff, 0x0f, 0x05]);
    let data = 0x2000_0000;
    mem.map_range(data, 4096, PagePerms::USER_RW);
    mem.write_direct(data, &[0xff; 4]);
    cpu.context_mut().gpr[reg::RDI] = data;
    step_ok(&mut cpu, &mut mem, sys(va + 5, va + 7));
    assert_eq!(mem.read_direct(data, 4).unwrap(), [0xff, 0x7f, 0xff, 0xff]);
}

#[test]
fn legacy_probe_high_registers_remain_guest_state() {
    // pmovmskb r15d,xmm14; pinsrw xmm15,r14d,3; syscall
    let (mut cpu, mut mem, va) = setup_snippet(&[
        0x66, 0x45, 0x0f, 0xd7, 0xfe, 0x66, 0x45, 0x0f, 0xc4, 0xfe, 3, 0x0f, 0x05,
    ]);
    cpu.context_mut().write_xmm(14, u128::MAX);
    cpu.context_mut().write_xmm(15, 0);
    cpu.context_mut().gpr[reg::R14] = 0xcafe;
    cpu.context_mut().gpr[reg::R15] = u64::MAX;
    step_ok(&mut cpu, &mut mem, sys(va + 11, va + 13));
    assert_eq!(cpu.context().gpr[reg::R15], 0xffff);
    assert_eq!(cpu.context().gpr[reg::R14], 0xcafe);
    assert_eq!(cpu.context().read_xmm(15), 0xcafeu128 << 48);
    // btr [r15],r14: both reserved host registers are virtualized.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x4d, 0x0f, 0xb3, 0x37, 0x0f, 0x05]);
    let data = 0x2000_0000;
    mem.map_range(data, 4096, PagePerms::USER_RW);
    mem.write_direct(data, &[0xff; 16]);
    cpu.context_mut().gpr[reg::R15] = data;
    cpu.context_mut().gpr[reg::R14] = 65;
    step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
    assert_eq!(cpu.context().gpr[reg::R15], data);
    assert_eq!(cpu.context().gpr[reg::R14], 65);
    assert_eq!(mem.read_direct(data + 8, 1).unwrap(), [0xfd]);
}

#[test]
fn legacy_probe_bit_string_eip_relative_wraps_before_translation() {
    let code_va = 0x0040_0000u64;
    let mut code = vec![0x67, 0x48, 0x0f, 0xb3, 0x0d]; // btr [eip+disp32],rcx
    code.extend_from_slice(&(0u32.wrapping_sub((code_va + 9) as u32)).to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05]);
    let mut absolute = vec![0x67, 0x48, 0x0f, 0xb3, 0x0c, 0x25, 0, 0, 0, 0];
    absolute.extend_from_slice(&[0x0f, 0x05]);
    for (code, len) in [(code, 9), (absolute, 10)] {
        let (mut cpu, mut mem, va) = setup_snippet(&code);
        mem.map_range(0xffff_f000, 4096, PagePerms::USER_RW);
        mem.write_direct(0xffff_fff8, &[0xff; 8]);
        cpu.context_mut().gpr[reg::RCX] = u64::MAX;
        step_ok(&mut cpu, &mut mem, sys(va + len, va + len + 2));
        assert_eq!(
            mem.read_direct(0xffff_fff8, 8).unwrap(),
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]
        );
    }
}

#[test]
fn legacy_extended_families_match_native() {
    for bytes in [
        &[0xf2, 0x0f, 0x7c, 0xc2][..],         // haddps (SSE3)
        &[0x66, 0x0f, 0x38, 0x00, 0xc2],       // pshufb (SSSE3)
        &[0x66, 0x0f, 0x3a, 0x0e, 0xc2, 0x31], // pblendw (SSE4.1)
        &[0x66, 0x0f, 0x3a, 0x63, 0xc2, 0x31], // pcmpistri (SSE4.2)
        &[0xf3, 0x48, 0x0f, 0xb8, 0xc1],       // popcnt rax,rcx
    ] {
        let mut initial = [0u8; 832];
        initial[..512].copy_from_slice(&carrick_soft_x86::FxsaveArea::default().0);
        initial[512..520].copy_from_slice(&7u64.to_le_bytes());
        for i in 0..16 {
            initial[160 + i * 16..176 + i * 16].fill((i + 1) as u8);
        }
        let oracle = native_avx_oracle(bytes, initial, false);
        let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0xeb, 0]].concat());
        cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
            .unwrap();
        cpu.context_mut().fxsave.0.copy_from_slice(&initial[..512]);
        for (r, v) in [reg::RAX, reg::RCX, reg::RDX]
            .into_iter()
            .zip([0x12345678, 3, 7])
        {
            cpu.context_mut().gpr[r] = v;
        }
        assert!(
            matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ),
            "{bytes:x?} at {va:x}"
        );
        assert_eq!(
            &cpu.context().fxsave.0[160..416],
            &oracle.guest[160..416],
            "{bytes:x?}"
        );
        for (i, r) in [reg::RAX, reg::RCX, reg::RDX].into_iter().enumerate() {
            assert_eq!(cpu.context().gpr[r], oracle.gprs[i], "{bytes:x?}");
        }
    }
}

#[test]
fn legacy_lzcnt_without_feature_is_bsr() {
    for input in [0u64, 1, 2, 1 << 63] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0xf3, 0x48, 0x0f, 0xbd, 0xc1, 0x0f, 0x05]);
        cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
        cpu.context_mut().gpr[reg::RCX] = input;
        step_ok(&mut cpu, &mut mem, sys(va + 5, va + 7));
        assert_eq!((cpu.context().rflags >> 6) & 1, u64::from(input == 0));
        if input != 0 {
            assert_eq!(
                cpu.context().gpr[reg::RAX],
                63 - u64::from(input.leading_zeros())
            );
        }
    }
}

#[test]
fn legacy_extended_all_encodings_match_native_and_guest_admission() {
    use iced_x86::{CpuidFeature, Decoder, DecoderOptions, EncodingKind, OpKind};
    let mut encodings = BTreeMap::new();
    for prefix in [0, 0x66, 0xf2, 0xf3] {
        for rex in [0, 0x48] {
            for map in [0, 0x38, 0x3a] {
                for op in 0..=255u8 {
                    for memory in [false, true] {
                        let mut bytes = Vec::new();
                        if prefix != 0 {
                            bytes.push(prefix);
                        }
                        if rex != 0 {
                            bytes.push(rex);
                        }
                        bytes.push(0x0f);
                        if map != 0 {
                            bytes.push(map);
                        }
                        bytes.extend_from_slice(&[op, if memory { 0x07 } else { 0xc2 }, 0x31]);
                        let insn = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
                        if insn.is_invalid()
                            || insn.encoding() != EncodingKind::Legacy
                            || !insn.cpuid_features().iter().all(|f| {
                                matches!(
                                    f,
                                    CpuidFeature::SSE3
                                        | CpuidFeature::SSSE3
                                        | CpuidFeature::SSE4_1
                                        | CpuidFeature::SSE4_2
                                        | CpuidFeature::POPCNT
                                )
                            })
                            || !(insn.op_kinds().enumerate().any(|(i, k)| {
                                k == OpKind::Register && insn.op_register(i as u32).is_xmm()
                            }) || matches!(
                                insn.mnemonic(),
                                iced_x86::Mnemonic::Crc32 | iced_x86::Mnemonic::Popcnt
                            ))
                        {
                            continue;
                        }
                        if insn.op_kinds().any(|k| k == OpKind::Memory) != memory
                            || (memory
                                && (insn.memory_base() != iced_x86::Register::RDI
                                    || insn.memory_index() != iced_x86::Register::None))
                        {
                            continue;
                        }
                        bytes.truncate(insn.len());
                        encodings
                            .entry((insn.code(), memory))
                            .or_insert((insn, bytes));
                    }
                }
            }
        }
    }
    assert!(encodings.len() > 100, "{}", encodings.len());
    let (mut cpu, mut mem, va) = setup_snippet(&[]);
    let data = 0x2000_0000;
    mem.map_range(data, 4096, PagePerms::USER_RW);
    for ((_, memory), (insn, bytes)) in &encodings {
        for salt in [0, 0x53, 0xff] {
            let mut initial = [0u8; 832];
            initial[..512].copy_from_slice(&carrick_soft_x86::FxsaveArea::default().0);
            initial[512..520].copy_from_slice(&7u64.to_le_bytes());
            for i in 0..256 {
                initial[160 + i] = (i as u8).wrapping_add(salt);
            }
            let oracle = native_avx_oracle(bytes, initial, *memory);
            mem.write_direct(va, &[bytes.as_slice(), &[0xeb, 0]].concat());
            mem.write_direct(data, &[0x3f; 32]);
            cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
                .unwrap();
            cpu.context_mut().rip = va;
            cpu.context_mut().rflags = 0x202;
            cpu.context_mut().fxsave.0.copy_from_slice(&initial[..512]);
            cpu.context_mut().gpr[reg::RDI] = data;
            for (r, v) in [reg::RAX, reg::RCX, reg::RDX]
                .into_iter()
                .zip([0x12345678, 3, 7])
            {
                cpu.context_mut().gpr[r] = v;
            }
            assert!(
                matches!(
                    cpu.step_block(&mut mem).unwrap(),
                    SoftCpuExit::Continue { .. }
                ),
                "{:?} {bytes:x?}",
                insn.code()
            );
            assert_eq!(
                &cpu.context().fxsave.0[160..416],
                &oracle.guest[160..416],
                "{:?} salt {salt}",
                insn.code()
            );
            for (i, r) in [reg::RAX, reg::RCX, reg::RDX].into_iter().enumerate() {
                assert_eq!(cpu.context().gpr[r], oracle.gprs[i], "{:?}", insn.code());
            }
            if insn.rflags_modified() != 0 {
                assert_eq!(
                    cpu.context().rflags & 0x8d5,
                    oracle.flags & 0x8d5,
                    "{:?}",
                    insn.code()
                );
            }
            if *memory {
                assert_eq!(
                    mem.read_direct(data, 32).unwrap(),
                    oracle.operand,
                    "{:?}",
                    insn.code()
                );
            }
            // The identical executable bytes must refuse before memory access
            // or register mutation when the installed view lacks the family.
            cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
            cpu.context_mut().rip = va;
            cpu.context_mut().gpr[reg::RDI] = 0x1234_0000;
            let before = cpu.context().gpr;
            let xmm = cpu.context().fxsave.0;
            step_ok(&mut cpu, &mut mem, ud(va));
            assert_eq!(cpu.context().gpr, before);
            assert_eq!(cpu.context().fxsave.0, xmm);
        }
    }
    eprintln!("legacy encodings witnessed: {}", encodings.len());
}

#[test]
fn legacy_extended_faults_and_unadvertised_extensions() {
    // Legacy aligned SIMD still requires alignment; PCMPSTR and LDDQU do not.
    for (bytes, aligned) in [
        (&[0xf2, 0x0f, 0x7c, 0x07][..], true),
        (&[0x66, 0x0f, 0x3a, 0x63, 0x07, 0][..], false),
        (&[0xf2, 0x0f, 0xf0, 0x07][..], false),
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0xeb, 0]].concat());
        cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
            .unwrap();
        let data = 0x2000_0000;
        mem.map_range(data, 4096, PagePerms::USER_RW);
        cpu.context_mut().gpr[reg::RDI] = data + 1;
        if aligned {
            step_ok(&mut cpu, &mut mem, gp(va));
        } else {
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ));
        }
        cpu.context_mut().rip = va;
        cpu.context_mut().gpr[reg::RDI] = data + 4096 - 8;
        let before = cpu.context().fxsave.0;
        if aligned {
            step_ok(&mut cpu, &mut mem, gp(va));
        } else {
            step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, data + 4096));
        }
        assert_eq!(cpu.context().fxsave.0, before);
    }
    // Explicitly revoke the shared profile extensions: host support must not bypass admission.
    for bytes in [
        &[0xc4, 0xe2, 0xf8, 0xf2, 0xc1][..], // andn (BMI1)
        &[0x0f, 0x38, 0xf0, 0x07],           // movbe
        &[0x66, 0x0f, 0x38, 0xdc, 0xc1],     // aesenc
        &[0x66, 0x0f, 0x3a, 0x44, 0xc1, 0],  // pclmulqdq
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
        step_ok(&mut cpu, &mut mem, ud(va));
    }
}

#[test]
fn legacy_scalar_counts_obey_sized_results_and_feature_switches() {
    use carrick_soft_x86::{CpuidAuthority, CpuidRegs, GuestCpuidView};
    struct Counts;
    impl CpuidAuthority for Counts {
        fn mirrors_osxsave(&self) -> bool {
            false
        }
        fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidRegs {
            let mut r = GuestCpuidView::default().cpuid(leaf, subleaf);
            if leaf == 1 {
                r.ecx |= 1 << 23;
            }
            if leaf == 0x8000_0001 {
                r.ecx |= 1 << 5;
            }
            r
        }
    }
    for (prefix, width) in [
        (vec![0xf3, 0x66], 16),
        (vec![0xf3], 32),
        (vec![0xf3, 0x48], 64),
    ] {
        for opcode in [0xb8, 0xbd] {
            // POPCNT and LZCNT
            for input in [0u64, 1, 0x8000, 1 << 31, 1 << 63] {
                let mut bytes = prefix.clone();
                bytes.extend_from_slice(&[0x0f, opcode, 0xc1]);
                let len = bytes.len() as u64;
                bytes.extend_from_slice(&[0x0f, 0x05]);
                let (mut cpu, mut mem, va) = setup_snippet(&bytes);
                cpu.set_cpuid_view(Box::new(Counts)).unwrap();
                cpu.context_mut().gpr[reg::RAX] = u64::MAX;
                cpu.context_mut().gpr[reg::RCX] = input;
                step_ok(&mut cpu, &mut mem, sys(va + len, va + len + 2));
                let value = if width == 64 {
                    input
                } else {
                    input & ((1 << width) - 1)
                };
                let count = if opcode == 0xb8 {
                    u64::from(value.count_ones())
                } else {
                    u64::from((value << (64 - width)).leading_zeros()).min(width)
                };
                let expected = if width == 16 {
                    !0xffffu64 | count
                } else {
                    count
                };
                assert_eq!(cpu.context().gpr[reg::RAX], expected);
            }
        }
    }
}

fn check_same_page_rmw_fault(bytes: &[u8]) {
    let mut code = bytes.to_vec();
    code.extend_from_slice(&[0x0f, 0x05]);
    let (mut cpu, mut mem, va) = setup_snippet(&code);
    let data = 0x2000_0000;
    cpu.context_mut().gpr[reg::RDI] = data;
    cpu.context_mut().gpr[reg::RAX] = 7;
    cpu.context_mut().gpr[reg::RCX] = 9;
    cpu.context_mut().rflags = 0x203;
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER | PF_ERR_WRITE, data));
    assert_eq!(cpu.context().rip, va);
    assert_eq!(cpu.context().gpr[reg::RAX], 7);
    assert_eq!(cpu.context().rflags, 0x203);
    mem.map_range(data, 4096, PagePerms::USER_RW);
    mem.write_direct(data, &5u32.to_le_bytes());
    step_ok(
        &mut cpu,
        &mut mem,
        sys(va + bytes.len() as u64, va + code.len() as u64),
    );
    let expected = if bytes[0] == 0x01 { 12u32 } else { 5 };
    assert_eq!(mem.read_direct(data, 4).unwrap(), expected.to_le_bytes());
    if bytes[0] != 0x01 {
        assert_eq!(cpu.context().gpr[reg::RAX], 5);
        assert_eq!(cpu.context().rflags & 0x40, 0);
    }
}

#[test]
fn same_page_add_fault_is_write() {
    check_same_page_rmw_fault(&[0x01, 0x07]);
}

#[test]
fn same_page_failed_cmpxchg_fault_is_write() {
    check_same_page_rmw_fault(&[0x0f, 0xb1, 0x0f]);
}

#[test]
fn cmpxchg16b_success_failure_and_alignment() {
    for locked in [false, true] {
        let prefix = if locked { &[0xf0][..] } else { &[][..] };
        let code = [prefix, &[0x48, 0x0f, 0xc7, 0x0f, 0x0f, 0x05]].concat();
        for offset in [0, 1, 4080, 4081] {
            let (mut cpu, mut mem, va) = setup_x87_snippet(&code);
            let addr = 0x800000 + offset;
            mem.write_direct(addr, &7u128.to_le_bytes());
            let ctx = cpu.context_mut();
            ctx.gpr[reg::RDI] = addr;
            ctx.gpr[reg::RAX] = 7;
            ctx.gpr[reg::RDX] = 0;
            ctx.gpr[reg::RBX] = 11;
            ctx.gpr[reg::RCX] = 13;
            ctx.rflags = 0x8d7; // CMPXCHG16B changes only ZF.
            if offset & 15 != 0 {
                step_ok(
                    &mut cpu,
                    &mut mem,
                    SoftCpuExit::Exception(X86Exception::general_protection(va, 0)),
                );
                assert_eq!(mem.read_direct(addr, 16).unwrap(), 7u128.to_le_bytes());
                continue;
            }
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Syscall { .. }
            ));
            assert_ne!(cpu.context().rflags & 64, 0);
            assert_eq!(cpu.context().rflags & 0x895, 0x895);
            let replacement = (13u128 << 64) | 11;
            assert_eq!(
                mem.read_direct(addr, 16).unwrap(),
                replacement.to_le_bytes()
            );
            cpu.context_mut().rip = va;
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Syscall { .. }
            ));
            assert_eq!(cpu.context().rflags & 64, 0);
            assert_eq!(cpu.context().rflags & 0x895, 0x895);
            assert_eq!(cpu.context().gpr[reg::RAX], 11);
            assert_eq!(cpu.context().gpr[reg::RDX], 13);
        }
    }
}

#[test]
fn x87_integer_round_trip_preserves_more_than_binary64_precision() {
    // fldcw [rdi]; fnstcw [rsi]; fild qword [rdx]; fxam;
    // fnstsw ax; fistp qword [rcx]; syscall. Exercise the public execution
    // entry with the control-word sequence used around libc conversions.
    let code = [
        0xd9, 0x2f, 0xd9, 0x3e, 0xdf, 0x2a, 0xd9, 0xe5, 0xdf, 0xe0, 0xdf, 0x39, 0x0f, 0x05,
    ];
    for rounding in 0..4u16 {
        for value in [
            i64::MIN,
            -9_007_199_254_740_993,
            9_007_199_254_740_993,
            i64::MAX,
        ] {
            let (mut cpu, mut mem, _) = setup_x87_snippet(&code);
            let cw = 0x037f | (rounding << 10);
            mem.write_direct(0x800000, &cw.to_le_bytes());
            mem.write_direct(0x800010, &value.to_le_bytes());
            let ctx = cpu.context_mut();
            ctx.gpr[reg::RDI] = 0x800000;
            ctx.gpr[reg::RSI] = 0x800008;
            ctx.gpr[reg::RDX] = 0x800010;
            ctx.gpr[reg::RCX] = 0x800018;
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Syscall { .. }
            ));
            assert_eq!(mem.read_direct(0x800008, 2).unwrap(), cw.to_le_bytes());
            assert_eq!(mem.read_direct(0x800018, 8).unwrap(), value.to_le_bytes());
            // FXAM: C3:C2:C0=010 for a normal finite value; C1 is its sign.
            let status = cpu.context().gpr[reg::RAX] as u16;
            assert_eq!(status & 0x4700, 0x0400 | if value < 0 { 0x0200 } else { 0 });
            assert_eq!(cpu.context().fxsave.0[4], 0); // FISTP consumed ST0.
        }
    }
}

#[test]
fn x87_extended_precision_load_arithmetic_store() {
    // fld tbyte [rdi]; fld1; faddp; fstp tbyte [rsi]; syscall.
    // 2^63 + 1 is exact in extended precision, but not in binary64.
    let (mut cpu, mut mem, va) =
        setup_x87_snippet(&[0xdb, 0x2f, 0xd9, 0xe8, 0xde, 0xc1, 0xdb, 0x3e, 0x0f, 0x05]);
    let mut input = [0u8; 10];
    input[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    input[8..].copy_from_slice(&0x403eu16.to_le_bytes());
    mem.write_direct(0x800000, &input);
    cpu.context_mut().gpr[reg::RDI] = 0x800000;
    cpu.context_mut().gpr[reg::RSI] = 0x801ffc; // crosses a page; map the successor
    mem.map_range(0x802000, 4096, PagePerms::USER_RW);
    assert!(matches!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Syscall { .. }
    ));
    input[0] = 1;
    assert_eq!(mem.read_direct(0x801ffc, 10).unwrap(), input);
    assert_eq!(&cpu.context().fxsave.0[8..16], &(va + 6).to_le_bytes());
    assert_eq!(&cpu.context().fxsave.0[16..24], &0x801ffcu64.to_le_bytes());
    assert_eq!(cpu.context().fxsave.0[4], 0); // both pushes popped
}

#[test]
fn x87_instructions_match_native_control_status_and_extended_registers() {
    #[repr(C, align(16))]
    struct Image([u8; 544]);
    // Independent native execution: operands use RDI; RSI holds the image.
    // Preserve host x87/SSE, execute one instruction, capture AX/RFLAGS and
    // the complete x87 stack before restoring the host, without a WAIT.
    let mut cases: Vec<Vec<u8>> = vec![];
    for op in [0xd8, 0xdc, 0xde] {
        // arithmetic and comparisons, with/without pop
        for group in 0..8 {
            cases.push(vec![op, 0xc1 + group * 8]);
        }
    }
    for modrm in [
        0xc0, 0xc1, 0xc9, 0xd0, 0xe0, 0xe1, 0xe4, 0xe5, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee,
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
        0xff,
    ] {
        cases.push(vec![0xd9, modrm]);
    }
    for (op, values) in [
        (0xda, &[0xc1, 0xc9, 0xd1, 0xd9, 0xe9][..]),
        (0xdb, &[0xc1, 0xc9, 0xd1, 0xd9, 0xe2, 0xe3, 0xe9, 0xf1]),
        (0xdd, &[0xc1, 0xd1, 0xd9, 0xe1, 0xe9]),
        (0xdf, &[0xc1, 0xe0, 0xe9, 0xf1]),
    ] {
        for &v in values {
            cases.push(vec![op, v]);
        }
    }
    for (op, groups) in [
        (0xd8, &[0, 1, 2, 3, 4, 5, 6, 7][..]),
        (0xda, &[0, 1, 2, 3, 4, 5, 6, 7]),
        (0xdc, &[0, 1, 2, 3, 4, 5, 6, 7]),
        (0xde, &[0, 1, 2, 3, 4, 5, 6, 7]),
        (0xd9, &[0, 2, 3, 5, 7]),
        (0xdb, &[0, 1, 2, 3, 5, 7]),
        (0xdd, &[0, 1, 2, 3, 7]),
        (0xdf, &[0, 1, 2, 3, 4, 5, 6, 7]),
    ] {
        for &g in groups {
            cases.push(vec![op, 7 + g * 8]);
        }
    }
    for bytes in cases {
        let decoded = iced_x86::Decoder::new(64, &bytes, iced_x86::DecoderOptions::NONE).decode();
        if decoded.is_invalid() {
            continue;
        }
        for (precision, rounding, tags, masks) in [0, 2, 3].into_iter().flat_map(|pc| {
            (0..4u16)
                .flat_map(move |rc| [(pc, rc, 0xffu8, 0x3fu16), (pc, rc, 3, 0x3f), (pc, rc, 3, 0)])
        }) {
            let (mut cpu, mut mem, _) =
                setup_x87_snippet(&[bytes.as_slice(), &[0x0f, 0x05]].concat());
            let mut reference = Image([0; 544]);
            reference.0[..512].copy_from_slice(&cpu.context().fxsave.0);
            reference.0[..2].copy_from_slice(
                &(0x0040u16 | (precision << 8) | masks | (rounding << 10)).to_le_bytes(),
            );
            reference.0[4] = tags;
            for i in 0..8 {
                // Full stack, ST0=1.5, ST1=2.25: also witnesses stack overflow.
                reference.0[32 + i * 16..40 + i * 16].copy_from_slice(
                    &(if i == 0 {
                        0xc000000000000000u64
                    } else {
                        0x9000000000000000u64
                    })
                    .to_le_bytes(),
                );
                reference.0[40 + i * 16..42 + i * 16]
                    .copy_from_slice(&(if i == 0 { 0x3fffu16 } else { 0x4000u16 }).to_le_bytes());
            }
            cpu.context_mut()
                .fxsave
                .0
                .copy_from_slice(&reference.0[..512]);
            cpu.context_mut().gpr[reg::RAX] = 0x12345678;
            cpu.context_mut().gpr[reg::RDI] = 0x800000;
            let flags = [2, 3, 0x42, 6][rounding as usize];
            cpu.context_mut().rflags = flags;
            let mut operand = [0u8; 16];
            operand[..8].copy_from_slice(&(-2.5f64).to_le_bytes());
            if decoded.mnemonic() == iced_x86::Mnemonic::Fldcw {
                operand[..2].copy_from_slice(&0x037fu16.to_le_bytes());
            }
            mem.write_direct(0x800000, &operand);
            let mut host = Image([0; 544]);
            let mut native = vec![
                0x48, 0x0f, 0xae, 0x02, 0x48, 0x0f, 0xae, 0x0e, 0xb8, 0x78, 0x56, 0x34, 0x12, 0x51,
                0x9d,
            ];
            native.extend_from_slice(&bytes);
            native.extend_from_slice(&[
                0x9c, 0x59, 0x48, 0x89, 0x86, 0, 2, 0, 0, 0x48, 0x89, 0x8e, 8, 2, 0, 0, 0x48, 0x0f,
                0xae, 0x06, 0x48, 0x0f, 0xae, 0x0a, 0xc3,
            ]);
            let mut jit = JitCodeBuffer::new(native.len()).unwrap();
            let entry = jit.publish(&native).unwrap();
            // SAFETY: fixed wrapper preserves host FP state, all operands point
            // to live aligned images, and only the listed x87 instructions run.
            unsafe {
                let run: unsafe extern "sysv64" fn(*mut u8, *mut u8, *mut u8, u64) =
                    std::mem::transmute(entry);
                run(
                    operand.as_mut_ptr(),
                    reference.0.as_mut_ptr(),
                    host.0.as_mut_ptr(),
                    flags,
                );
            }
            assert!(
                matches!(
                    cpu.step_block(&mut mem).unwrap(),
                    SoftCpuExit::Syscall { .. }
                ),
                "{bytes:02x?}"
            );
            assert_eq!(
                &cpu.context().fxsave.0[..5],
                &reference.0[..5],
                "status/control {bytes:02x?} rc={rounding}"
            );
            for i in 0..8 {
                assert_eq!(
                    &cpu.context().fxsave.0[32 + i * 16..42 + i * 16],
                    &reference.0[32 + i * 16..42 + i * 16],
                    "ST{i} {bytes:02x?}"
                );
            }
            assert_eq!(
                mem.read_direct(0x800000, 16).unwrap(),
                operand,
                "memory {bytes:02x?}"
            );
            if bytes == [0xdf, 0xe0] {
                assert_eq!(
                    cpu.context().gpr[reg::RAX],
                    u64::from_le_bytes(reference.0[512..520].try_into().unwrap())
                );
            }
            // SYSCALL saves flags but does not change arithmetic condition codes.
            assert_eq!(
                cpu.context().rflags & 0x8d5,
                u64::from_le_bytes(reference.0[520..528].try_into().unwrap()) & 0x8d5,
                "flags {bytes:02x?}"
            );
        }
    }
}

#[test]
fn x87_pending_exceptions_and_faults_preserve_guest_state() {
    let (mut cpu, mut mem, va) = setup_x87_snippet(&[]);
    cpu.context_mut().fxsave.0[0] &= !1; // unmask invalid operation
    assert!(matches!(
        avx_run(
            &mut cpu,
            &mut mem,
            va,
            &[0xd9, 0xee, 0xd9, 0xee, 0xde, 0xf9]
        ),
        SoftCpuExit::Continue { .. }
    )); // 0/0
    assert_ne!(cpu.context().fxsave.0[2] & 1, 0);
    // Nonwaiting status/control instructions remain usable with pending #MF.
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xdf, 0xe0]),
        SoftCpuExit::Continue { .. }
    ));
    assert_ne!(cpu.context().gpr[reg::RAX] & 1, 0);
    let pending = cpu.context().fxsave.clone();
    for instruction in [&[0xd9, 0x27][..], &[0xdd, 0x27]] {
        // FLDENV / FRSTOR
        cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
        assert_eq!(
            avx_run(&mut cpu, &mut mem, va, instruction),
            SoftCpuExit::Exception(X86Exception::new(
                X86ExceptionVector::X87FloatingPoint,
                va,
                None,
                None
            ))
        );
        assert_eq!(cpu.context().fxsave.0, pending.0);
    }

    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &[0xd9, 0xe8]),
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::X87FloatingPoint,
            va,
            None,
            None
        ))
    );
    assert_eq!(cpu.context().fxsave.0, pending.0);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xdb, 0xe2]),
        SoftCpuExit::Continue { .. }
    )); // fnclex
    assert_eq!(cpu.context().fxsave.0[2] & 0x3f, 0);
    assert!(matches!(
        avx_run(&mut cpu, &mut mem, va, &[0xdb, 0xe3, 0xd9, 0xe8]),
        SoftCpuExit::Continue { .. }
    ));
    let before = cpu.context().fxsave.clone();
    cpu.context_mut().gpr[reg::RDI] = 0x801ffc;
    mem.write_direct(0x801ffc, &[0x55; 4]);
    assert_eq!(
        avx_run(&mut cpu, &mut mem, va, &[0xdb, 0x3f]),
        pf(va, PF_ERR_USER | PF_ERR_WRITE, 0x802000)
    );
    assert_eq!(cpu.context().fxsave.0, before.0);
    assert_eq!(mem.read_direct(0x801ffc, 4).unwrap(), [0x55; 4]);
    for cr0 in [4, 8, 12] {
        cpu.context_mut().cr0 |= cr0;
        assert_eq!(
            avx_run(&mut cpu, &mut mem, va, &[0xd9, 0xe8]),
            SoftCpuExit::Exception(X86Exception::device_not_available(va))
        );
        cpu.context_mut().cr0 &= !12;
    }
    // Different contexts keep independent stacks/control words across gateways.
    let (mut peer, mut other, peer_va) = setup_x87_snippet(&[]);
    assert!(matches!(
        avx_run(&mut peer, &mut other, peer_va, &[0xd9, 0xee]),
        SoftCpuExit::Continue { .. }
    ));
    assert_eq!(cpu.context().fxsave.0, before.0);
    assert_ne!(
        &cpu.context().fxsave.0[32..42],
        &peer.context().fxsave.0[32..42]
    );
}

#[test]
fn cmpxchg16b_failure_still_requires_write_permission() {
    let (mut cpu, mut mem, va) = setup_x87_snippet(&[0xf0, 0x48, 0x0f, 0xc7, 0x0f]);
    mem.map_range(0x20000000, 4096, PagePerms::USER_RO);
    mem.write_direct(0x20000000, &7u128.to_le_bytes());
    cpu.context_mut().gpr[reg::RDI] = 0x20000000;
    cpu.context_mut().gpr[reg::RAX] = 9;
    step_ok(
        &mut cpu,
        &mut mem,
        pf(va, PF_ERR_PRESENT | PF_ERR_USER | PF_ERR_WRITE, 0x20000000),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 9);
    assert_eq!(
        mem.read_direct(0x20000000, 16).unwrap(),
        7u128.to_le_bytes()
    );
}

#[test]
fn cmpxchg16b_locked_updates_are_atomic_against_native_peer() {
    let loop_bytes = [
        0x31, 0xc0, 0x31, 0xd2, 0x48, 0x89, 0xc3, 0x48, 0x83, 0xc3, 1, 0x48, 0x89, 0xd1, 0x48,
        0x83, 0xd1, 0, 0xf0, 0x48, 0x0f, 0xc7, 0x0f, 0x75, 0xeb, 0x48, 0xff, 0xce, 0x75, 0xe6,
    ];
    // Bound attempts, rather than successes: an unthrottled native writer can
    // legitimately invalidate every soft comparison. Keep the conditional
    // branch as a block boundary so its flags witness each CAS outcome.
    let mut soft_loop = loop_bytes;
    soft_loop[24] = 0; // JNZ +0: both outcomes reach the decrement.
    let (mut cpu, mut mem, va) = setup_x87_snippet(&[soft_loop.as_slice(), &[0x0f, 0x05]].concat());
    let addr = 0x800000;
    let ptr = mem.placement.base_host_addr() + mem.va_to_frame[&addr].raw() as usize;
    cpu.context_mut().gpr[reg::RDI] = addr;
    cpu.context_mut().gpr[reg::RSI] = 2000;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (start_tx, start_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let stop_ref = &stop;
    // Scoped custody and the deadline retain backing storage through cleanup.
    std::thread::scope(|scope| {
        let peer = scope.spawn(move || {
            let native = [&[0x53][..], &loop_bytes, &[0x5b, 0xc3]].concat();
            let mut jit = JitCodeBuffer::new(native.len()).unwrap();
            let entry = jit.publish(&native).unwrap();
            ready_tx.send(()).unwrap();
            start_rx.recv_timeout(RETIRE_WAIT).unwrap();
            // SAFETY: the parent retains the aligned backing allocation until join.
            // Both actors access this location only through LOCK CMPXCHG16B. The
            // wrapper preserves RBX and uses the SysV RDI/RSI argument registers.
            let deadline = std::time::Instant::now() + RETIRE_WAIT;
            let mut updates = 0u128;
            while !stop_ref.load(std::sync::atomic::Ordering::Acquire)
                && std::time::Instant::now() < deadline
            {
                // SAFETY: as above.
                unsafe {
                    let run: unsafe extern "sysv64" fn(usize, u64) = std::mem::transmute(entry);
                    run(ptr, 1024);
                }
                updates += 1024;
            }
            done_tx.send(updates).unwrap();
        });
        ready_rx.recv_timeout(RETIRE_WAIT).unwrap();
        start_tx.send(()).unwrap();
        let deadline = std::time::Instant::now() + RETIRE_WAIT;
        let mut failed_cas = 0u128;
        let mut attempts = 0;
        let mut overlapping_failures = 0;
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "atomic update loop did not finish"
            );
            match cpu.step_block(&mut mem).unwrap() {
                SoftCpuExit::Continue { .. } => {
                    // JNZ at +23 ends the CAS block before DEC changes ZF.
                    if cpu.context().rip == va + 25 {
                        if cpu.context().rflags & 0x40 == 0 {
                            failed_cas += 1;
                            // Exclude an initial stale expectation: a later
                            // failure requires progress after a soft CAS has
                            // already sampled the concurrently updated word.
                            overlapping_failures += u64::from(attempts != 0);
                        }
                        attempts += 1;
                    }
                }
                SoftCpuExit::Syscall { .. } => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Release);
        let native_updates = done_rx.recv_timeout(RETIRE_WAIT).unwrap();
        peer.join().unwrap();
        assert_eq!(attempts, 2000);
        assert!(failed_cas > 0, "soft CAS never saw a native update");
        assert!(overlapping_failures > 0, "only the initial soft CAS failed");
        assert_eq!(
            mem.read_direct(addr, 16).unwrap(),
            (native_updates + 2000 - failed_cas).to_le_bytes()
        );
    });
}

#[test]
fn x87_environment_load_save_matches_native_tags_and_exception_summary() {
    use carrick_soft_x86::FxsaveArea;
    #[repr(C, align(16))]
    struct Run {
        guest: FxsaveArea,
        host: FxsaveArea,
        operand: [u8; 512],
    }
    // Loading environments must preserve TOP and physical tags, and derive
    // ES/B from the loaded exception flags/masks exactly as native does.
    // No waiting instruction follows a potentially pending exception.
    for (short, full) in [(false, false), (true, false), (false, true), (true, true)] {
        for (cw, sw) in [(0x037fu16, 0x2800u16), (0x037e, 0x2801), (0x037f, 0xa881)] {
            let mut input = [0u8; 512];
            input[..2].copy_from_slice(&cw.to_le_bytes());
            let (sw_off, tag_off) = if short { (2, 4) } else { (4, 8) };
            input[sw_off..sw_off + 2].copy_from_slice(&sw.to_le_bytes());
            input[tag_off..tag_off + 2].copy_from_slice(&0xe493u16.to_le_bytes());
            let prefix = if short { &[0x66][..] } else { &[][..] };
            let opcode = if full { 0xdd } else { 0xd9 };
            let load = [prefix, &[opcode, 0x27]].concat(); // fldenv/frstor [rdi]
            let save = [prefix, &[opcode, 0x37]].concat(); // fnstenv/fnsave [rdi]
            let mut run = Run {
                guest: FxsaveArea::default(),
                host: FxsaveArea::default(),
                operand: input,
            };
            // RDI=operand, RSI=guest, RDX=host. Independent native oracle.
            let mut code = vec![0x48, 0x0f, 0xae, 0x02, 0x48, 0x0f, 0xae, 0x0e];
            code.extend_from_slice(&load);
            code.extend_from_slice(&save);
            code.extend_from_slice(&[0x48, 0x0f, 0xae, 0x06, 0x48, 0x0f, 0xae, 0x0a, 0xc3]);
            let mut jit = JitCodeBuffer::new(code.len()).unwrap();
            let entry = jit.publish(&code).unwrap();
            // SAFETY: aligned live images, nonwaiting capture, host restored
            // before returning to Rust, no native guest addresses.
            unsafe {
                let execute: unsafe extern "sysv64" fn(*mut u8, *mut u8, *mut u8) =
                    std::mem::transmute(entry);
                execute(
                    run.operand.as_mut_ptr(),
                    run.guest.0.as_mut_ptr(),
                    run.host.0.as_mut_ptr(),
                );
            }
            let (mut cpu, mut mem, va) = setup_x87_snippet(&[]);
            cpu.context_mut().gpr[reg::RDI] = 0x800000;
            mem.write_direct(0x800000, &input);
            assert!(matches!(
                avx_run(&mut cpu, &mut mem, va, &load),
                SoftCpuExit::Continue { .. }
            ));
            assert!(matches!(
                avx_run(&mut cpu, &mut mem, va, &save),
                SoftCpuExit::Continue { .. }
            ));
            let len = if short { 14 } else { 28 } + if full { 80 } else { 0 };
            assert_eq!(
                mem.read_direct(0x800000, len).unwrap(),
                run.operand[..len],
                "environment short={short} cw={cw:x} sw={sw:x}"
            );
            assert_eq!(
                &cpu.context().fxsave.0[..5],
                &run.guest.0[..5],
                "state short={short} cw={cw:x} sw={sw:x}"
            );
        }
    }
}

#[test]
fn x87_fxrstor_fxsave_matches_native_with_pending_exceptions() {
    use carrick_soft_x86::FxsaveArea;
    for (cw, sw) in [(0x037fu16, 0x2800u16), (0x037e, 0x2801), (0x037f, 0xa881)] {
        let mut input = FxsaveArea::default();
        input.0[..2].copy_from_slice(&cw.to_le_bytes());
        input.0[2..4].copy_from_slice(&sw.to_le_bytes());
        input.0[4] = 0xa6;
        for i in 0..8 {
            input.0[32 + i * 16..40 + i * 16]
                .copy_from_slice(&(0x8000000000000000u64 + i as u64).to_le_bytes());
            input.0[40 + i * 16..42 + i * 16].copy_from_slice(&0x3fffu16.to_le_bytes());
        }
        let mut native = input.clone();
        let mut host = FxsaveArea::default();
        // Save host, load input, nonwaiting save, restore host. RDI/RSI are
        // aligned images; there is deliberately no FWAIT in this oracle.
        let code = [
            0x48, 0x0f, 0xae, 0x06, 0x48, 0x0f, 0xae, 0x0f, 0x48, 0x0f, 0xae, 0x07, 0x48, 0x0f,
            0xae, 0x0e, 0xc3,
        ];
        let mut jit = JitCodeBuffer::new(code.len()).unwrap();
        let entry = jit.publish(&code).unwrap();
        // SAFETY: both operands are live aligned images; host restored before Rust.
        unsafe {
            let execute: unsafe extern "sysv64" fn(*mut u8, *mut u8) = std::mem::transmute(entry);
            execute(native.0.as_mut_ptr(), host.0.as_mut_ptr());
        }
        let (mut cpu, mut mem, va) = setup_x87_snippet(&[]);
        mem.write_direct(0x800000, &input.0);
        cpu.context_mut().gpr[reg::RDI] = 0x800000;
        assert!(matches!(
            avx_run(&mut cpu, &mut mem, va, &[0x48, 0x0f, 0xae, 0x0f]),
            SoftCpuExit::Continue { .. }
        ));
        assert!(matches!(
            avx_run(&mut cpu, &mut mem, va, &[0x48, 0x0f, 0xae, 0x07]),
            SoftCpuExit::Continue { .. }
        ));
        let saved = mem.read_direct(0x800000, 512).unwrap();
        assert_eq!(&saved[..5], &native.0[..5], "cw={cw:x} sw={sw:x}");
        for i in 0..8 {
            assert_eq!(
                &saved[32 + i * 16..42 + i * 16],
                &native.0[32 + i * 16..42 + i * 16]
            );
        }
        cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
        // Pending #MF precedes an operand #PF; nonwaiting FNSTCW still
        // accesses memory. FWAIT observes the pending exception as well.
        if cw & 1 == 0 {
            for bytes in [&[0xd9, 0x07][..], &[0x9b]] {
                assert_eq!(
                    avx_run(&mut cpu, &mut mem, va, bytes),
                    SoftCpuExit::Exception(X86Exception::new(
                        X86ExceptionVector::X87FloatingPoint,
                        va,
                        None,
                        None
                    ))
                );
            }
            assert_eq!(
                avx_run(&mut cpu, &mut mem, va, &[0xd9, 0x3f]),
                pf(va, PF_ERR_USER | PF_ERR_WRITE, 0xdead0000)
            );
        }
    }
}

fn setup_x87_snippet(code: &[u8]) -> (SoftCpu, TestSoftMmuMemory, u64) {
    let (mut cpu, mem, va) = setup_snippet(code);
    cpu.set_cpuid_view(Box::new(X87Features {
        fpu: true,
        cx16: true,
        sse3: true,
    }))
    .unwrap();
    (cpu, mem, va)
}

struct X87Features {
    fpu: bool,
    cx16: bool,
    sse3: bool,
}
impl carrick_soft_x86::CpuidAuthority for X87Features {
    fn mirrors_osxsave(&self) -> bool {
        false
    }
    fn cpuid(&self, leaf: u32, subleaf: u32) -> carrick_soft_x86::CpuidRegs {
        use carrick_soft_x86::GuestCpuidView;
        let mut r = GuestCpuidView::default().cpuid(leaf, subleaf);
        if leaf == 1 {
            r.edx = (r.edx & !1) | u32::from(self.fpu);
            r.ecx =
                (r.ecx & !((1 << 13) | 1)) | (u32::from(self.cx16) << 13) | u32::from(self.sse3);
        }
        r
    }
}

#[test]
fn x87_cx16_and_fisttp_obey_installed_view() {
    for bytes in [
        &[0xd9, 0xe8][..],
        &[0xf0, 0x48, 0x0f, 0xc7, 0x0f],
        &[0xdb, 0x0f],
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0x0f, 0x05]].concat());
        cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
        // Invalid memory must not win over missing feature #UD.
        cpu.context_mut().gpr[reg::RDI] = 0xdead0001;
        let before = cpu.context().fxsave.0;
        step_ok(&mut cpu, &mut mem, ud(va));
        assert_eq!(cpu.context().fxsave.0, before);
        cpu.set_cpuid_view(Box::new(X87Features {
            fpu: true,
            cx16: true,
            sse3: false,
        }))
        .unwrap();
        cpu.context_mut().rip = va;
        if bytes == [0xdb, 0x0f] {
            step_ok(&mut cpu, &mut mem, ud(va));
        }
        cpu.set_cpuid_view(Box::new(X87Features {
            fpu: true,
            cx16: true,
            sse3: true,
        }))
        .unwrap();
        cpu.context_mut().rip = va;
        cpu.context_mut().gpr[reg::RDI] = 0x800000;
        step_ok(
            &mut cpu,
            &mut mem,
            sys(va + bytes.len() as u64, va + bytes.len() as u64 + 2),
        );
        cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
        cpu.context_mut().rip = va;
        let before = cpu.context().fxsave.0;
        step_ok(&mut cpu, &mut mem, ud(va));
        assert_eq!(cpu.context().fxsave.0, before);
    }
}

#[test]
fn advertised_sse_census_matches_native() {
    let cases: &[&[u8]] = &[
        &[0x0f, 0xc6, 0xc2, 0x31],
        &[0x0f, 0x2e, 0xc2],
        &[0x0f, 0x50, 0xc0],
        &[0x0f, 0x12, 0xc2],
        &[0x0f, 0x16, 0xc2],
        &[0x0f, 0x14, 0xc2],
        &[0xf3, 0x48, 0x0f, 0x2a, 0xc1],
        &[0x0f, 0x53, 0xc2],
        &[0x66, 0x0f, 0x64, 0xc2],
        &[0x66, 0x0f, 0x66, 0xc2],
        &[0x66, 0x0f, 0x73, 0xd0, 7],
        &[0x66, 0x0f, 0x72, 0xd0, 7],
        &[0x66, 0x0f, 0x73, 0xd8, 7],
        &[0x66, 0x0f, 0x72, 0xf0, 7], // PSLLD imm
        &[0x66, 0x0f, 0x71, 0xf0, 7], // PSLLW imm
        &[0x66, 0x0f, 0x71, 0xd0, 7], // PSRLW imm
        &[0x66, 0x0f, 0xf4, 0xc2],
        &[0x66, 0x0f, 0xd5, 0xc2],
        &[0x66, 0x0f, 0xf5, 0xc2],
        &[0x66, 0x0f, 0xf6, 0xc2],
        &[0x66, 0x0f, 0xda, 0xc2],
        &[0x66, 0x0f, 0xde, 0xc2],
        &[0x66, 0x0f, 0xe0, 0xc2],
        &[0x66, 0x0f, 0xd8, 0xc2],
        &[0x66, 0x0f, 0x67, 0xc2],
        &[0x66, 0x0f, 0x68, 0xc2],
        &[0x66, 0x0f, 0x69, 0xc2],
        &[0x66, 0x0f, 0x6a, 0xc2],
        &[0x66, 0x0f, 0x6d, 0xc2],
        &[0x66, 0x0f, 0xc6, 0xc2, 1],
        &[0x66, 0x0f, 0x15, 0xc2],
        &[0x66, 0x0f, 0x2e, 0xc2],
        &[0x66, 0x0f, 0x2f, 0xc2],
        &[0xf2, 0x48, 0x0f, 0x2a, 0xc1],
        &[0xf2, 0x48, 0x0f, 0x2c, 0xc2],
        &[0xf3, 0x0f, 0x5a, 0xc2],
        &[0x0f, 0x5b, 0xc2],
        &[0x66, 0x0f, 0xc5, 0xc2, 3],
        &[0x66, 0x0f, 0xe7, 0x07],
        &[0x48, 0x0f, 0xc3, 0x07],
    ];
    let mut expanded: Vec<Vec<u8>> = cases.iter().map(|b| b.to_vec()).collect();
    // Exercise legal memory variants through the independent decoder, retaining
    // only the same mnemonic (MOVHLPS, for example, becomes MOVLPS in memory).
    for bytes in cases {
        let mut decoder = iced_x86::Decoder::new(64, bytes, iced_x86::DecoderOptions::NONE);
        let insn = decoder.decode();
        let offsets = decoder.get_constant_offsets(&insn);
        let mut memory = bytes.to_vec();
        let modrm = bytes.len() - offsets.immediate_size() - 1;
        memory[modrm] = (memory[modrm] & 0x38) | 7;
        let candidate =
            iced_x86::Decoder::new(64, &memory, iced_x86::DecoderOptions::NONE).decode();
        if !candidate.is_invalid()
            && candidate.mnemonic() == insn.mnemonic()
            && candidate.op_kinds().any(|k| k == iced_x86::OpKind::Memory)
        {
            expanded.push(memory);
        }
    }
    for bytes in &expanded {
        let insn = iced_x86::Decoder::new(64, bytes, iced_x86::DecoderOptions::NONE).decode();
        assert!(!insn.is_invalid(), "{bytes:x?}");
        for salt in [0u8, 0x53, 0xff] {
            let mut initial = [0u8; 832];
            initial[..512].copy_from_slice(&carrick_soft_x86::FxsaveArea::default().0);
            initial[512..520].copy_from_slice(&7u64.to_le_bytes());
            for i in 0..256 {
                initial[160 + i] = (i as u8).wrapping_add(salt);
            }
            let memory = insn.op_kinds().any(|k| k == iced_x86::OpKind::Memory);
            let oracle = native_avx_oracle(bytes, initial, memory);
            let (mut cpu, mut mem, va) = setup_snippet(&[bytes.as_slice(), &[0xeb, 0]].concat());
            cpu.context_mut().fxsave.0.copy_from_slice(&initial[..512]);
            cpu.context_mut().ymm_hi128.fill(0xa5);
            cpu.context_mut().gpr[reg::RDI] = 0x800000;
            for (r, v) in [reg::RAX, reg::RCX, reg::RDX]
                .into_iter()
                .zip([0x12345678, 3, 7])
            {
                cpu.context_mut().gpr[r] = v;
            }
            mem.write_direct(0x800000, &[0x3f; 32]);
            let exit = cpu.step_block(&mut mem).unwrap();
            assert!(
                matches!(exit, SoftCpuExit::Continue { .. }),
                "{:?}: {exit:?} at {va:x}",
                insn.code()
            );
            assert_eq!(
                &cpu.context().fxsave.0[160..416],
                &oracle.guest[160..416],
                "{:?}",
                insn.code()
            );
            assert_eq!(
                &cpu.context().fxsave.0[24..28],
                &oracle.guest[24..28],
                "{:?}",
                insn.code()
            );
            for (i, r) in [reg::RAX, reg::RCX, reg::RDX].into_iter().enumerate() {
                assert_eq!(cpu.context().gpr[r], oracle.gprs[i], "{:?}", insn.code());
            }
            assert_eq!(cpu.context().ymm_hi128, [0xa5; 256]);
            if insn.rflags_modified() != 0 {
                assert_eq!(
                    cpu.context().rflags & 0x8d5,
                    oracle.flags & 0x8d5,
                    "{:?}",
                    insn.code()
                );
            }
            if memory {
                assert_eq!(
                    mem.read_direct(0x800000, 32).unwrap(),
                    oracle.operand,
                    "{:?}",
                    insn.code()
                );
            }
        }
    }
}

/// One encoding of every kind of instruction that 64-bit code can have, but for the newest (EVEX, XOP and their like).
fn one_of_every_kind() -> BTreeMap<iced_x86::Code, Vec<u8>> {
    let mut kinds = BTreeMap::new();
    let mut add = |bytes: Vec<u8>| {
        let insn = iced_x86::Decoder::new(64, &bytes, iced_x86::DecoderOptions::NONE).decode();
        if !insn.is_invalid() {
            kinds
                .entry(insn.code())
                .or_insert_with(|| bytes[..insn.len()].to_vec());
        }
    };
    for opcode in 0..=255u8 {
        // Two registers, or memory at [RAX+RCX]. For some opcodes, the last byte is a part of the name.
        for modrm in (0xc0..=0xff).chain((0..8).map(|n| 4 | n << 3)) {
            let end = [opcode, modrm, 8, 1, 0, 0, 0, 0, 0, 0];
            for prefix in [&[][..], &[0x66], &[0xf2], &[0xf3], &[0x67]] {
                for rex in [&[][..], &[0x48]] {
                    for map in [&[][..], &[0x0f], &[0x0f, 0x38], &[0x0f, 0x3a]] {
                        add([prefix, rex, map, &end].concat());
                    }
                }
            }
            for (map, more) in (1..=3u8).flat_map(|map| (0..16).map(move |more| (map, more))) {
                // W, L and the prefix in all their values; the third register is XMM7 or RDI.
                let last = (more & 8) << 4 | (more & 4) | (more & 3);
                for vvvv in [0x40, 0x78] {
                    add([&[0xc4, 0xe0 | map, last | vvvv][..], &end].concat());
                }
            }
        }
    }
    kinds
}

/// MMX, but for `MOVQ` between memory and two MMX registers, `PADDB` and `EMMS`.
const LACKING_MMX: &str = "
    Cvtpi2ps_xmm_mmm64 Cvtpi2pd_xmm_mmm64 Cvttps2pi_mm_xmmm64 Cvttpd2pi_mm_xmmm128 Cvtps2pi_mm_xmmm64
    Cvtpd2pi_mm_xmmm128 Punpcklbw_mm_mmm32 Punpcklwd_mm_mmm32 Punpckldq_mm_mmm32 Packsswb_mm_mmm64 Pcmpgtb_mm_mmm64
    Pcmpgtw_mm_mmm64 Pcmpgtd_mm_mmm64 Packuswb_mm_mmm64 Punpckhbw_mm_mmm64 Punpckhwd_mm_mmm64 Punpckhdq_mm_mmm64
    Packssdw_mm_mmm64 Movd_mm_rm32 Movq_mm_rm64 Pshufw_mm_mmm64_imm8 Psrlw_mm_imm8 Psraw_mm_imm8 Psllw_mm_imm8
    Psrld_mm_imm8 Psrad_mm_imm8 Pslld_mm_imm8 Psrlq_mm_imm8 Psllq_mm_imm8 Pcmpeqb_mm_mmm64 Pcmpeqw_mm_mmm64
    Pcmpeqd_mm_mmm64 Movd_rm32_mm Movq_rm64_mm Pinsrw_mm_r32m16_imm8 Pinsrw_mm_r64m16_imm8 Pextrw_r32_mm_imm8
    Pextrw_r64_mm_imm8 Psrlw_mm_mmm64 Psrld_mm_mmm64 Psrlq_mm_mmm64 Paddq_mm_mmm64 Pmullw_mm_mmm64 Movq2dq_xmm_mm
    Movdq2q_mm_xmm Pmovmskb_r32_mm Pmovmskb_r64_mm Psubusb_mm_mmm64 Psubusw_mm_mmm64 Pminub_mm_mmm64 Pand_mm_mmm64
    Paddusb_mm_mmm64 Paddusw_mm_mmm64 Pmaxub_mm_mmm64 Pandn_mm_mmm64 Pavgb_mm_mmm64 Psraw_mm_mmm64 Psrad_mm_mmm64
    Pavgw_mm_mmm64 Pmulhuw_mm_mmm64 Pmulhw_mm_mmm64 Movntq_m64_mm Psubsb_mm_mmm64 Psubsw_mm_mmm64 Pminsw_mm_mmm64
    Por_mm_mmm64 Paddsb_mm_mmm64 Paddsw_mm_mmm64 Pmaxsw_mm_mmm64 Pxor_mm_mmm64 Psllw_mm_mmm64 Pslld_mm_mmm64
    Psllq_mm_mmm64 Pmuludq_mm_mmm64 Pmaddwd_mm_mmm64 Psadbw_mm_mmm64 Maskmovq_rDI_mm_mm Psubb_mm_mmm64
    Psubw_mm_mmm64 Psubd_mm_mmm64 Psubq_mm_mmm64 Paddw_mm_mmm64 Paddd_mm_mmm64 Pshufb_mm_mmm64 Phaddw_mm_mmm64
    Phaddd_mm_mmm64 Phaddsw_mm_mmm64 Pmaddubsw_mm_mmm64 Phsubw_mm_mmm64 Phsubd_mm_mmm64 Phsubsw_mm_mmm64
    Psignb_mm_mmm64 Psignw_mm_mmm64 Psignd_mm_mmm64 Pmulhrsw_mm_mmm64 Pabsb_mm_mmm64 Pabsw_mm_mmm64 Pabsd_mm_mmm64
    Palignr_mm_mmm64_imm8
";
/// String I/O, far calls and returns, `ENTER` with 16 bits, `PUSH`, `POP`, `LFS` and `LGS` for FS and GS, `LSS`, `PREFETCHW`
/// with a register, and four leftovers of the first coprocessors.
const LACKING: &str = "
    Insb_m8_DX Insw_m16_DX Insd_m32_DX Outsb_DX_m8 Outsw_DX_m16 Outsd_DX_m32 Retfw_imm16 Retfd_imm16 Retfq_imm16
    Retfw Retfd Retfq Enterw_imm16_imm8 Fstpnce_sti Fneni Fndisi Fnsetpm Call_m1616 Call_m1632 Call_m1664 Jmp_m1616 Jmp_m1632 Jmp_m1664
    Reservednop_rm16_r16_0F0D Reservednop_rm32_r32_0F0D Reservednop_rm64_r64_0F0D Pushw_FS Pushq_FS Popw_FS Popq_FS
    Pushw_GS Pushq_GS Popw_GS Popq_GS Lss_r16_m1616 Lss_r32_m1632 Lss_r64_m1664 Lfs_r16_m1616 Lfs_r32_m1632 Lfs_r64_m1664
    Lgs_r16_m1616 Lgs_r32_m1632 Lgs_r64_m1664
";

/// What the table promises and the engine doesn't have ends as `#UD`, and has a name. Whoever builds one takes it out of
/// the list.
#[test]
fn what_the_engine_lacks_has_a_name() {
    let kinds = one_of_every_kind();
    let mut lacking = Vec::new();
    for (&kind, bytes) in &kinds {
        let class = carrick_soft_x86::classify(bytes, 0).unwrap().class;
        if class != carrick_soft_x86::InsnClass::InvalidOpcode {
            continue;
        }
        let (mut cpu, mut mem, va) = setup_snippet(bytes);
        assert_eq!(cpu.lacking(), None);
        step_ok(&mut cpu, &mut mem, ud(va));
        if let Some(what) = cpu.lacking() {
            assert_eq!(what, carrick_soft_x86::Lacking { rip: va, kind });
            lacking.push(format!("{kind:?}"));
        }
    }
    println!("{} of {} kinds are lacking", lacking.len(), kinds.len());
    let listed = [LACKING_MMX, LACKING]
        .into_iter()
        .flat_map(str::split_whitespace);
    let (lacking, listed): (BTreeSet<_>, BTreeSet<_>) = (
        lacking.into_iter().collect(),
        listed.map(str::to_owned).collect(),
    );
    let repaired: Vec<_> = listed.difference(&lacking).collect();
    let unlisted: Vec<_> = lacking.difference(&listed).collect();
    assert!(
        repaired.is_empty() && unlisted.is_empty(),
        "no longer lacking: {repaired:?}\nlacking, but not in the list: {unlisted:?}"
    );
}

/// `PREFETCH`, `PREFETCHW` and their neighbours are hints. They do nothing, wherever they point, and no fault comes of it. So it
/// is on a Ryzen 9 7950X3D, which has all eight.
#[test]
fn a_hint_to_write_is_only_a_hint() {
    for middle in 0..8 {
        for to in [0x0080_0000, 0xdead_0000_0000_0000] {
            let (mut cpu, mut mem, va) = setup_snippet(&[0x0f, 0x0d, middle << 3, 0x0f, 0x05]);
            cpu.context_mut().gpr[reg::RAX] = to;
            let before = cpu.context().gpr;
            let exit = cpu.step_block(&mut mem).unwrap();
            assert_eq!(exit, sys(va + 3, va + 5), "/{middle} at {to:x}");
            assert_eq!(cpu.context().gpr, before);
        }
    }
}

/// Nobody promised these, so they are the guest's own mistake and have no name.
#[test]
fn what_nobody_promised_has_no_name() {
    let undefined = [0x0f, 0x0b];
    let paddw = [0x0f, 0xfd, 0xc1];
    let (mut cpu, mut mem, va) = setup_snippet(&undefined);
    step_ok(&mut cpu, &mut mem, ud(va));
    assert_eq!(cpu.lacking(), None);
    let (mut cpu, mut mem, va) = setup_snippet(&paddw);
    cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
    step_ok(&mut cpu, &mut mem, ud(va));
    assert_eq!(cpu.lacking(), None);
}

#[test]
fn advertised_mmx_uses_virtual_x87_image() {
    let code = [
        0x0f, 0x6f, 0x07, 0x0f, 0xfc, 0xc0, 0x0f, 0x7f, 0x06, 0x0f, 0x77, 0x0f, 0x05,
    ];
    let (mut cpu, mut mem, va) = setup_snippet(&code);
    cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
        .unwrap();
    cpu.context_mut().gpr[reg::RDI] = 0x800000;
    cpu.context_mut().gpr[reg::RSI] = 0x800010;
    mem.write_direct(0x800000, &[0x81; 8]);
    step_ok(&mut cpu, &mut mem, sys(va + 11, va + 13));
    assert_eq!(mem.read_direct(0x800010, 8).unwrap(), [2; 8]);
    assert_eq!(cpu.context().fxsave.0[4], 0); // EMMS empties all x87 tags
}

#[test]
fn advertised_mmx_em_precedes_ts_and_operand_faults() {
    for bytes in [&[0x0f, 0x6f, 0x07][..], &[0x0f, 0xfc, 0xc0], &[0x0f, 0x77]] {
        for (controls, invalid) in [(4, true), (8, false), (12, true)] {
            let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0x0f, 0x05]].concat());
            cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
                .unwrap();
            cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
            cpu.context_mut().cr0 |= controls;
            let before = cpu.context().fxsave.0;
            let expected = if invalid {
                ud(va)
            } else {
                SoftCpuExit::Exception(X86Exception::device_not_available(va))
            };
            step_ok(&mut cpu, &mut mem, expected);
            assert_eq!(cpu.context().fxsave.0, before);
            assert_eq!(cpu.context().rip, va);
        }
    }
}

#[test]
fn advertised_clflush_checks_guest_translation() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x0f, 0xae, 0x3f, 0x0f, 0x05]);
    cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
        .unwrap();
    cpu.context_mut().gpr[reg::RDI] = 0x800001;
    step_ok(&mut cpu, &mut mem, sys(va + 3, va + 5));
    cpu.context_mut().rip = va;
    cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, 0xdead0000));
}

#[test]
fn advertised_baseline_faults_and_feature_revocation() {
    // Compare a NaN with IE unmasked: status publishes, flags and destination do not.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0x2f, 0xc1, 0x0f, 0x05]);
    cpu.context_mut().write_xmm(0, 0x7ff8_0000_0000_0001);
    cpu.context_mut().write_xmm(1, 0);
    cpu.context_mut().fxsave.0[24..28].copy_from_slice(&0x1f00u32.to_le_bytes());
    let before = cpu.context().rflags;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::new(
            X86ExceptionVector::SimdFloatingPoint,
            va,
            None,
            None,
        )),
    );
    assert_eq!(cpu.context().rflags, before);
    assert_eq!(cpu.context().fxsave.0[24] & 1, 1);
    // Aligned packed input is validated before native execution.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0x64, 0x07, 0x0f, 0x05]);
    cpu.context_mut().gpr[reg::RDI] = 0x800001;
    step_ok(&mut cpu, &mut mem, gp(va));
    cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, 0xdead0000));
    // MMX cross-page load must retain both virtual register file and RIP.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x0f, 0x6f, 0x07, 0x0f, 0x05]);
    cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
        .unwrap();
    cpu.context_mut().gpr[reg::RDI] = 0x801ffc;
    let before = cpu.context().fxsave.0;
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, 0x802000));
    assert_eq!(cpu.context().fxsave.0, before);
    // Replacing the authority revokes already prepared MMX and CLFLUSH code.
    for bytes in [&[0x0f, 0x6f, 0x07][..], &[0x0f, 0xae, 0x3f], &[0x0f, 0x77]] {
        let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0x0f, 0x05]].concat());
        cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
            .unwrap();
        cpu.context_mut().gpr[reg::RDI] = 0x800000;
        step_ok(
            &mut cpu,
            &mut mem,
            sys(va + bytes.len() as u64, va + bytes.len() as u64 + 2),
        );
        cpu.set_cpuid_view(Box::new(RevokedFeatures)).unwrap();
        cpu.context_mut().rip = va;
        cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
        let before = cpu.context().fxsave.0;
        step_ok(&mut cpu, &mut mem, ud(va));
        assert_eq!(cpu.context().fxsave.0, before);
    }
}

// Unlike a mask-equality assertion this executes every witness. There is no
// fallback for a newly advertised bit. CPL0 controls and memory prerequisites
// are fixture inputs, never accepted faults standing in for execution.
#[test]
fn advertised_bit_allowlist_executes_through_step_block() {
    use carrick_soft_x86::CpuidAuthority;
    // (leaf, subleaf, output register, bit, instruction, ECX input)
    type Witness = (u32, u32, usize, u32, &'static [u8], u64);
    let witnesses: &[Witness] = &[
        (1, 0, 3, 0, &[0xd9, 0xe8], 0),       // FPU: fld1
        (1, 0, 3, 2, &[0x0f, 0x21, 0xc0], 0), // DE: mov rax,dr0
        (1, 0, 3, 3, &[0x0f, 0x20, 0xe0], 0), // PSE: read paging controls
        (1, 0, 3, 4, &[0x0f, 0x31], 0),
        (1, 0, 3, 5, &[0x0f, 0x32], 0xc0000080),
        (1, 0, 3, 6, &[0x0f, 0x20, 0xe0], 0),
        (1, 0, 3, 7, &[0x0f, 0x20, 0xe0], 0),
        (1, 0, 3, 8, &[0x0f, 0xc7, 0x0f], 0),
        (1, 0, 3, 9, &[0x0f, 0x32], 0x1b),
        (1, 0, 3, 13, &[0x0f, 0x20, 0xe0], 0),
        (1, 0, 3, 15, &[0x0f, 0x44, 0xc0], 0),
        (1, 0, 3, 16, &[0x0f, 0x32], 0x277),
        (1, 0, 3, 19, &[0x0f, 0xae, 0x3f], 0),
        (1, 0, 3, 23, &[0x0f, 0xfc, 0xc0], 0),
        (1, 0, 3, 24, &[0x0f, 0xae, 0x07], 0),
        (1, 0, 3, 25, &[0x0f, 0xc6, 0xc0, 0], 0),
        (1, 0, 3, 26, &[0x66, 0x0f, 0x64, 0xc0], 0),
        (1, 0, 2, 0, &[0xf2, 0x0f, 0x7c, 0xc0], 0),
        (1, 0, 2, 1, &[0x66, 0x0f, 0x3a, 0x44, 0xc0, 0], 0),
        (1, 0, 2, 9, &[0x66, 0x0f, 0x38, 0x00, 0xc0], 0),
        (1, 0, 2, 12, &[0xc4, 0xe2, 0x71, 0x98, 0xc2], 0),
        (1, 0, 2, 13, &[0x48, 0x0f, 0xc7, 0x0f], 0),
        (1, 0, 2, 17, &[0x0f, 0x20, 0xd8], 0),
        (1, 0, 2, 19, &[0x66, 0x0f, 0x3a, 0x0e, 0xc0, 0], 0),
        (1, 0, 2, 20, &[0x66, 0x0f, 0x3a, 0x63, 0xc0, 0], 0),
        (1, 0, 2, 22, &[0x0f, 0x38, 0xf0, 0x07], 0),
        (1, 0, 2, 23, &[0xf3, 0x0f, 0xb8, 0xc0], 0),
        (1, 0, 2, 24, &[0x0f, 0x30], 0x6e0),
        (1, 0, 2, 25, &[0x66, 0x0f, 0x38, 0xdc, 0xc0], 0),
        (1, 0, 2, 26, &[0x0f, 0xae, 0x27], 0),
        (1, 0, 2, 27, &[0x0f, 0x01, 0xd0], 0),
        (1, 0, 2, 28, &[0xc5, 0xf0, 0x58, 0xc2], 0),
        (1, 0, 2, 29, &[0xc4, 0xe2, 0x79, 0x13, 0xc0], 0),
        (1, 0, 2, 21, &[0x0f, 0x32], 0x802), // x2APIC: its id
        (7, 0, 1, 0, &[0xf3, 0x48, 0x0f, 0xae, 0xc0], 0), // FSGSBASE: rdfsbase rax
        (7, 0, 1, 3, &[0xc4, 0xe2, 0x70, 0xf2, 0xc2], 0),
        (7, 0, 1, 5, &[0xc5, 0xf5, 0xfe, 0xc2], 0),
        (7, 0, 1, 7, &[0x0f, 0x20, 0xe0], 0),
        (7, 0, 1, 8, &[0xc4, 0xe2, 0xf3, 0xf7, 0xc2], 0),
        (7, 0, 1, 20, &[0x0f, 0x01, 0xca], 0),
        (7, 0, 2, 2, &[0x0f, 0x01, 0x07], 0),
        (0xd, 1, 0, 0, &[0x0f, 0xae, 0x37], 0),
        (0xd, 1, 0, 1, &[0x0f, 0xc7, 0x27], 0),
        (0x80000001, 0, 2, 0, &[0x9f], 0),
        (0x80000001, 0, 2, 5, &[0xf3, 0x0f, 0xbd, 0xc0], 0),
        (0x80000001, 0, 3, 11, &[0x0f, 0x05], 0),
        (0x80000001, 0, 3, 20, &[0x0f, 0x32], 0xc0000080),
        (0x80000001, 0, 3, 26, &[0x0f, 0x20, 0xe0], 0), // 1 GiB pages: read paging controls
        (0x80000001, 0, 3, 29, &[0x48, 0x89, 0xc0], 0),
        (0x80000007, 0, 3, 8, &[0x0f, 0x31], 0),
    ];
    let views: Vec<Box<dyn CpuidAuthority>> =
        vec![Box::new(carrick_soft_x86::GuestCpuidView::default())];
    let mut failures = Vec::new();
    for view in views {
        for (leaf, sub, register) in [
            (1, 0, 2),
            (1, 0, 3),
            (7, 0, 1),
            (7, 0, 2),
            (0xd, 1, 0),
            (0x80000001, 0, 2),
            (0x80000001, 0, 3),
            (0x80000007, 0, 3),
        ] {
            let r = view.cpuid(leaf, sub);
            let mask = [r.eax, r.ebx, r.ecx, r.edx][register];
            for bit in 0..32 {
                if mask & (1 << bit) == 0 {
                    continue;
                }
                let Some((_, _, _, _, bytes, ecx)) = witnesses
                    .iter()
                    .find(|w| (w.0, w.1, w.2, w.3) == (leaf, sub, register, bit))
                else {
                    failures.push(format!(
                        "{leaf:x}:{sub} reg {register} bit {bit}: no execution witness"
                    ));
                    continue;
                };
                let (mut cpu, mut mem, _) = setup_snippet(&[*bytes, &[0xeb, 0]].concat());
                // Delegate to exactly the selected authority, without substituting
                // host CPUID or silently dropping any advertised feature.
                struct Snapshot(Vec<(u32, u32, carrick_soft_x86::CpuidRegs)>);
                impl CpuidAuthority for Snapshot {
                    fn mirrors_osxsave(&self) -> bool {
                        false
                    }
                    fn cpuid(&self, l: u32, s: u32) -> carrick_soft_x86::CpuidRegs {
                        self.0
                            .iter()
                            .find(|r| r.0 == l && r.1 == s)
                            .map_or(carrick_soft_x86::CpuidRegs::default(), |r| r.2)
                    }
                }
                cpu.set_cpuid_view(Box::new(Snapshot(
                    [
                        (0, 0),
                        (1, 0),
                        (7, 0),
                        (0xd, 0),
                        (0xd, 1),
                        (0x15, 0),
                        (0x80000001, 0),
                        (0x80000008, 0),
                    ]
                    .into_iter()
                    .map(|(l, s)| (l, s, view.cpuid(l, s)))
                    .collect(),
                )))
                .unwrap();
                cpu.context_mut().cpl = 0;
                cpu.context_mut().cr4 &= !((1 << 20) | (1 << 21));
                cpu.context_mut().cr4 |= 1 << 18;
                cpu.context_mut().xcr0 = if view.cpuid(0xd, 0).eax & 4 != 0 {
                    7
                } else {
                    3
                };
                cpu.context_mut().gpr[reg::RDI] = 0x800000;
                cpu.context_mut().gpr[reg::RAX] = 0;
                cpu.context_mut().gpr[reg::RDX] = 0;
                cpu.context_mut().gpr[reg::RCX] = *ecx;
                let exit = cpu.step_block(&mut mem);
                if !matches!(
                    exit,
                    Ok(SoftCpuExit::Continue { .. }) | Ok(SoftCpuExit::Syscall { .. })
                ) {
                    failures.push(format!("{leaf:x}:{sub} reg {register} bit {bit}"));
                }
            }
        }
    }
    // x2APIC comes with 1.7b, and FSGSBASE with the pull request before it (N7 in #4561).
    assert_eq!(failures, ["1:0 reg 2 bit 21", "7:0 reg 1 bit 0"]);
}

#[test]
fn advertised_baseline_controls_and_store_fault_atomicity() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0x64, 0x07, 0x0f, 0x05]);
    cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
    cpu.context_mut().cr0 |= 8;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Exception(X86Exception::device_not_available(va)),
    );
    cpu.context_mut().cr4 &= !(1 << 9);
    step_ok(&mut cpu, &mut mem, ud(va));
    // MOVNTI needs SSE2 CPUID but neither FP controls nor execution state.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x48, 0x0f, 0xc3, 0x07, 0x0f, 0x05]);
    cpu.context_mut().cr0 |= 12;
    cpu.context_mut().cr4 &= !(1 << 9);
    cpu.context_mut().gpr[reg::RDI] = 0x800003;
    cpu.context_mut().gpr[reg::RAX] = 0x1122_3344_5566_7788;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 4 },
    );
    assert_eq!(
        mem.read_direct(0x800003, 8).unwrap(),
        0x1122_3344_5566_7788u64.to_le_bytes()
    );
    cpu.context_mut().rip = va;
    cpu.context_mut().gpr[reg::RDI] = 0x801ffc;
    mem.write_direct(0x801ffc, &[0xaa; 4]);
    step_ok(
        &mut cpu,
        &mut mem,
        pf(va, PF_ERR_USER | PF_ERR_WRITE, 0x802000),
    );
    assert_eq!(mem.read_direct(0x801ffc, 4).unwrap(), [0xaa; 4]);
}

#[test]
fn advertised_sse2_pcmpgtb_uses_signed_lanes() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x0f, 0x64, 0xc1, 0x0f, 0x05]);
    cpu.context_mut().write_xmm(
        0,
        u128::from_le_bytes([
            0x80, 0x7f, 0xff, 0, 1, 0x81, 0x7e, 2, 0x80, 0x7f, 0xff, 0, 1, 0x81, 0x7e, 2,
        ]),
    );
    cpu.context_mut().write_xmm(1, 0);
    step_ok(&mut cpu, &mut mem, sys(va + 4, va + 6));
    assert_eq!(
        cpu.context().read_xmm(0).to_le_bytes(),
        [
            0, 0xff, 0, 0, 0xff, 0, 0xff, 0xff, 0, 0xff, 0, 0, 0xff, 0, 0xff, 0xff,
        ]
    );
}

#[test]
fn unchanged_loop_walks_once_at_three_scales() {
    for blocks in [64, 512, 4096] {
        let (mut cpu, mut mem, va) = setup_snippet(&[0xeb, 0xfe]);
        for _ in 0..blocks {
            assert_eq!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { next_rip: va }
            );
        }
        // Once to find the page, and once more after it became code.
        assert_eq!(
            cpu.context().walker.stats().walks,
            2,
            "{blocks} executed blocks"
        );
    }
}
#[test]
fn unchanged_loop_translates_once_at_three_scales() {
    // `jmp $`, then a sixteen-instruction block on one page (#3644): the
    // block's later instructions are fetched from the page its first
    // instruction admitted, so the code-page walk budget is per page, not
    // per instruction.
    let long_block: Vec<u8> = std::iter::repeat_n([0x48, 0xff, 0xc0], 15)
        .flatten()
        .chain([0xeb, 0xd1])
        .collect();
    for (snippet, blocks) in [&[0xeb, 0xfe][..], &long_block]
        .into_iter()
        .flat_map(|snippet| [64, 512, 4096].map(|blocks| (snippet, blocks)))
    {
        let (mut cpu, mut mem, va) = setup_snippet(snippet);
        for _ in 0..blocks {
            assert_eq!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { next_rip: va }
            );
        }
        assert_eq!(cpu.translation_count(), 1, "{blocks} executed blocks");
        assert_eq!(cpu.emission_count(), 1);
        assert_eq!(cpu.code_walk_count(), 2, "{} code bytes", snippet.len());
        assert_eq!(cpu.context().tlb_stats().write_evictions, 3); // mode, local activation, domain debt
        if snippet.len() > 2 {
            assert_eq!(cpu.context().gpr[reg::RAX], 15 * blocks as u64);
        }
        // Every entry after the one that recorded the block as its own
        // successor reaches it through that link, at every scale.
        assert_eq!(cpu.linked_entry_count(), blocks as u64 - 2);
    }
}

/// The rest of a page needs no second walk (#3644). `tests/rows` has the CPU that stores there meanwhile.
#[test]
fn a_block_walks_once_for_each_page() {
    let code = [
        0x48, 0xff, 0xc0, 0x48, 0xff, 0xc0, 0x48, 0xff, 0xc0, 0xeb, 0xf5,
    ];
    let (mut cpu, mut mem, va) = setup_snippet(&code);
    // The first walk makes the page into code, and the CPU is out while it waits. So it walks again.
    for walks in [2, 0] {
        let before = cpu.code_walk_count();
        assert_eq!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { next_rip: va }
        );
        assert_eq!(cpu.code_walk_count() - before, walks);
    }
    assert_eq!(cpu.context().gpr[reg::RAX], 6);
}

#[test]
fn cached_loop_observes_alias_write_remap_and_execute_revocation() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xeb, 0xfe]);
    cpu.step_block(&mut mem).unwrap();
    let alias = 0x5000_0000;
    let frame = mem.frame_for_va(va).unwrap();
    mem.map_alias(alias, frame, PagePerms::USER_RW);
    write_guest_bytes(cpu.context_mut(), &mut mem, alias, &[0x0f, 0x05]).unwrap();
    assert_eq!(cpu.step_block(&mut mem).unwrap(), sys(va, va + 2));
    assert_eq!(cpu.translation_count(), 2);

    let replacement = 0x6000_0000;
    mem.map_range(replacement, 4096, PagePerms::USER_RX);
    mem.write_direct(replacement, &[0xeb, 0xfe]);
    let frame = mem.frame_for_va(replacement).unwrap();
    mem.map_alias(va, frame, PagePerms::USER_RX);
    cpu.context_mut().flush_tlb();
    cpu.context_mut().rip = va;
    assert_eq!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Continue { next_rip: va }
    );
    assert_eq!(cpu.translation_count(), 3);
    cpu.context_mut().flush_tlb();
    let walks = cpu.code_walk_count();
    assert_eq!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Continue { next_rip: va }
    );
    assert_eq!(cpu.code_walk_count(), walks + 1);
    assert_eq!(cpu.translation_count(), 3);
    mem.set_page_perms(va, PagePerms::USER_RO);
    cpu.context_mut().evict_tlb_va(va);
    assert!(matches!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Exception(_)
    ));
}

#[test]
fn cached_straddling_instruction_tracks_both_code_frames() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0x90]);
    mem.map_range(va + 4096, 4096, PagePerms::USER_RX);
    mem.write_direct(va + 4095, &[0x0f, 0x05]);
    for _ in 0..2 {
        cpu.context_mut().rip = va + 4095;
        assert_eq!(cpu.step_block(&mut mem).unwrap(), sys(va + 4095, va + 4097));
    }
    assert_eq!(cpu.translation_count(), 1);
    let alias = 0x5000_0000;
    let frame = mem.frame_for_va(va + 4096).unwrap();
    mem.map_alias(alias, frame, PagePerms::USER_RW);
    write_guest_bytes(cpu.context_mut(), &mut mem, alias, &[0x0b]).unwrap();
    cpu.context_mut().rip = va + 4095;
    assert_eq!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Exception(X86Exception::invalid_opcode(va + 4095))
    );
    assert_eq!(cpu.translation_count(), 2);
}

#[test]
fn peer_reactivation_cannot_resurrect_an_old_translation() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xeb, 0xfe]);
    let mut peer = SoftCpu::new(mem.extents()).unwrap();
    cpu.step_block(&mut mem).unwrap();
    let (ptr, frame) =
        translate_with_frame(cpu.context_mut(), &mut mem, va, SoftAccessKind::Execute).unwrap();
    // The embedder takes all memory away, and gives it back.
    let whole = ExtentRecord::new(
        FrameGpa::new(0),
        TestSoftMmuMemory::POOL_BYTES,
        TestSoftMmuMemory::GEN,
    );
    let gone = mem.extents_mut().remove(whole.base, None).unwrap().unwrap();
    let done = gone.pending.try_complete().expect("both CPUs are parked");
    mem.extents_mut().reclaim(&done);
    assert!(mem.extents_mut().install(whole));
    assert!(!mem.extents().code().is_code(frame));
    // It holds no code, so its bytes can be put there.
    // SAFETY: this fixture owns the live backing, and both CPUs are parked.
    unsafe { std::ptr::copy_nonoverlapping([0x0f_u8, 0x05].as_ptr(), ptr, 2) };
    peer.context_mut().rip = va;
    assert_eq!(peer.step_block(&mut mem).unwrap(), sys(va, va + 2));
    cpu.context_mut().rip = va;
    assert_eq!(cpu.step_block(&mut mem).unwrap(), sys(va, va + 2));
    assert_eq!(cpu.translation_count(), 2);
}

#[test]
fn peer_warm_write_tlb_cannot_hide_cross_modification() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xeb, 0xfe]);
    let alias = 0x5000_0000;
    mem.map_alias(alias, mem.frame_for_va(va).unwrap(), PagePerms::USER_RW);
    let mut peer = SoftCpu::new(mem.extents()).unwrap();
    write_guest_bytes(peer.context_mut(), &mut mem, alias, &[0xeb, 0xfe]).unwrap();
    cpu.step_block(&mut mem).unwrap();
    write_guest_bytes(peer.context_mut(), &mut mem, alias, &[0x0f, 0x05]).unwrap();
    assert_eq!(cpu.step_block(&mut mem).unwrap(), sys(va, va + 2));
}

#[test]
fn peer_native_store_cross_modification() {
    // B's store block lives on another physical page; first execute it while
    // A's target is data, leaving the native write TLB warm before activation.
    let (mut cpu, mut mem, va) = setup_snippet(&[0xeb, 0xfe]);
    let store = va + 4096;
    let alias = 0x5000_0000;
    mem.map_alias(alias, mem.frame_for_va(va).unwrap(), PagePerms::USER_RW);
    mem.map_range(store, 4096, PagePerms::USER_RX);
    mem.write_direct(store, &[0x66, 0x89, 0x03, 0xeb, 0xfb]); // mov [rbx],ax; jmp store
    let mut peer = SoftCpu::new(mem.extents()).unwrap();
    peer.context_mut().rip = store;
    peer.context_mut().gpr[reg::RBX] = alias;
    peer.context_mut().gpr[reg::RAX] = 0xfeeb;
    peer.step_block(&mut mem).unwrap();
    cpu.step_block(&mut mem).unwrap();
    peer.context_mut().gpr[reg::RAX] = 0x050f;
    peer.step_block(&mut mem).unwrap();
    assert_eq!(cpu.step_block(&mut mem).unwrap(), sys(va, va + 2));
}

/// A code page whose frame is its own extent, so the extent can be retired
/// and reinstalled while the page tables and the stack stay live.
fn setup_retirable_code(code: &[u8]) -> (TestSoftMmuMemory, u64, FrameGpa) {
    let (code_va, stack_va) = (0x0040_0000u64, 0x0080_0000u64);
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(code_va, 4096, PagePerms::USER_RX);
    mem.write_direct(code_va, code);
    mem.map_range(stack_va, 8192, PagePerms::USER_RW);
    let frame = mem.frame_for_va(code_va).unwrap();
    let pool = mem
        .extents_mut()
        .remove(FrameGpa::new(0), None)
        .unwrap()
        .unwrap();
    let completion = pool.pending.try_complete().expect("no CPU seated");
    mem.extents_mut().reclaim(&completion);
    let page = SOFT_TLB_PAGE_SIZE;
    let tail = TestSoftMmuMemory::POOL_BYTES - frame.raw() - page;
    for (base, len) in [
        (0, frame.raw()),
        (frame.raw(), page),
        (frame.raw() + page, tail),
    ] {
        assert!(mem.extents_mut().install(ExtentRecord::new(
            FrameGpa::new(base),
            len,
            TestSoftMmuMemory::GEN
        )));
    }
    (mem, code_va, frame)
}

/// Extent removal clears the code pages in its span (`ExtentTable::remove` →
/// `clear_code_pages_in_span`) and must move the domain's code epoch: a block
/// two CPUs cached before the removal is stale once the same guest frame is
/// reinstalled over the same host bytes with new contents. The TLB check
/// alone cannot see it (same VA, same frame, same host page), so the
/// epoch-fresh shortcut at block entry is what a missed bump would poison.
#[test]
fn extent_removal_and_reinstall_cannot_resurrect_cached_translations_on_two_cpus() {
    let (mut mem, va, frame) = setup_retirable_code(&[0xeb, 0xfe]);
    let mut cpu = retirable_cpu(&mem, va);
    let mut peer = retirable_cpu(&mem, va);
    // Both CPUs cache `jmp .` and re-enter it on a validated epoch.
    for cpu in [&mut cpu, &mut peer] {
        for _ in 0..3 {
            assert_eq!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { next_rip: va }
            );
        }
        assert_eq!(cpu.translation_count(), 1);
    }
    let host = mem.host_byte_ptr(va).unwrap();
    let retirement = mem.extents_mut().remove(frame, None).unwrap().unwrap();
    let completion = retirement
        .pending
        .try_complete()
        .expect("parked CPUs never hold a retirement");
    mem.extents_mut().reclaim(&completion);
    // The frame has no owner: its next owner initialises the same host bytes.
    // SAFETY: the fixture owns the live backing and both CPUs are parked.
    unsafe { std::ptr::copy_nonoverlapping([0x0f_u8, 0x05].as_ptr(), host, 2) };
    assert!(mem.extents_mut().install(ExtentRecord::new(
        frame,
        SOFT_TLB_PAGE_SIZE,
        TestSoftMmuMemory::GEN
    )));
    for (name, cpu) in [("remover", &mut cpu), ("peer", &mut peer)] {
        assert_eq!(
            cpu.step_block(&mut mem).unwrap(),
            sys(va, va + 2),
            "{name} ran the translation of the removed extent"
        );
        assert_eq!(cpu.translation_count(), 2, "{name}");
    }
}

/// The peer stores one byte of code while another CPU plans a block. `left` says when: before that many more looks at
/// the table of extents.
struct PeerWriteWhilePlanning {
    inner: std::cell::RefCell<TestSoftMmuMemory>,
    peer: std::cell::RefCell<SoftCpu>,
    at: u64,
    byte: u8,
    left: std::cell::Cell<Option<u32>>,
}

// SAFETY: delegates every access to the inner fixture, which owns the backing.
unsafe impl SoftMmuMemory for PeerWriteWhilePlanning {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        self.inner.borrow().with_placement(f)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        match self.left.get() {
            Some(0) => {
                self.left.set(None);
                let (mut peer, mut mem) = (self.peer.borrow_mut(), self.inner.borrow_mut());
                write_guest_bytes(peer.context_mut(), &mut *mem, self.at, &[self.byte])
                    .expect("peer code write");
            }
            left => self.left.set(left.map(|n| n - 1)),
        }
        self.inner.borrow().with_extents(f)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        self.inner.get_mut().with_extents_mut(f)
    }
    fn is_seat_member(&self, seat: &carrick_soft_x86::SoftVcpuSeat) -> bool {
        self.inner.borrow().is_seat_member(seat)
    }
}

/// A CPU may run the old byte if it's stored while the CPU plans the block. It must not keep it: every later entry
/// sees the new one, whenever it came.
#[test]
fn peer_code_write_during_planning_cannot_stamp_the_stale_block_fresh() {
    let mut old = 0;
    for when in 0.. {
        let (mut cpu, mut mem, va) = setup_snippet(&[0x90]);
        mem.map_range(va + 4096, 4096, PagePerms::USER_RX);
        // `nop` on the first page's last byte, `syscall` on the second page.
        mem.write_direct(va + 4095, &[0x90, 0x0f, 0x05]);
        let alias = 0x5000_0000;
        mem.map_alias(alias, mem.frame_for_va(va).unwrap(), PagePerms::USER_RW);
        let peer = SoftCpu::new(mem.extents()).unwrap();
        let mut mem = PeerWriteWhilePlanning {
            inner: mem.into(),
            peer: peer.into(),
            at: alias + 4095,
            byte: 0xf4, // hlt (#GP at CPL3) replaces the nop
            left: Some(when).into(),
        };
        let mut enter = |mem: &mut PeerWriteWhilePlanning| {
            cpu.context_mut().rip = va + 4095;
            loop {
                match cpu.step_block(mem).unwrap() {
                    // The first time, the block ends with its page, because the CPU has waited.
                    SoftCpuExit::Continue { next_rip } => assert_eq!(next_rip, va + 4096),
                    exit => break exit,
                }
            }
        };
        let first = enter(&mut mem);
        if mem.left.get().is_some() {
            assert!(when > 4 && old > 0, "the peer never wrote in the middle");
            return;
        }
        if first == sys(va + 4096, va + 4098) {
            old += 1;
        } else {
            assert_eq!(first, gp(va + 4095), "{when}");
        }
        assert_eq!(
            enter(&mut mem),
            gp(va + 4095),
            "{when}: it kept the old byte"
        );
    }
}

#[test]
fn hot_set_over_128_blocks_translates_once_per_key() {
    for count in [129, 201, 1001] {
        let (mut cpu, mut mem, va) = setup_hot_set(count);
        for _ in 0..10 * count {
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ));
        }
        assert_eq!(cpu.context().rip, va);
        // One walk for each block, and one more for each page when it becomes code.
        at_most(&cpu, count as u64, (count + count.div_ceil(256)) as u64);
        assert_eq!(cpu.translation_count(), count as u64, "{count} hot blocks");
        assert_eq!(cpu.emission_count(), count as u64);
    }
}

#[test]
fn self_modifying_loop_replaces_stale_key_without_evicting_hot_peer() {
    for laps in [64, 512, 4096] {
        // The guest increments a byte on its own code frame through an RW
        // alias, then branches to an independent hot block which returns here.
        let (mut cpu, mut mem, va) = setup_snippet(&[]);
        let hot = va + 4096;
        mem.map_range(hot, 4096, PagePerms::USER_RX);
        let mut modifying = vec![0xfe, 0x03, 0xe9]; // inc byte [rbx]; jmp hot
        modifying.extend_from_slice(&((hot - (va + 7)) as i32).to_le_bytes());
        mem.write_direct(va, &modifying);
        let mut returning = vec![0xe9];
        returning.extend_from_slice(&((va as i64 - hot as i64 - 5) as i32).to_le_bytes());
        mem.write_direct(hot, &returning);
        let alias = 0x5000_0000;
        mem.map_alias(alias, mem.frame_for_va(va).unwrap(), PagePerms::USER_RW);
        cpu.context_mut().gpr[reg::RBX] = alias + 128;
        for _ in 0..laps {
            assert_eq!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { next_rip: hot }
            );
            assert_eq!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { next_rip: va }
            );
        }
        assert_eq!(mem.read_direct(va + 128, 1).unwrap(), [laps as u8]);
        at_most(&cpu, 1 + laps, 1 + 2 * laps);
        assert_eq!(cpu.translation_count(), laps + 1);
        assert_eq!(cpu.emission_count(), laps + 1);
    }
}

/// The most blocks that were translated, and the most pages walked for their code.
fn at_most(cpu: &SoftCpu, blocks: u64, walks: u64) {
    assert!(cpu.translation_count() <= blocks && cpu.emission_count() <= blocks);
    assert!(cpu.code_walk_count() <= walks);
}

#[test]
fn typed_host_write_invalidates_cached_code_and_rejects_wrong_owner() {
    let (mut cpu, mut mem, va) = setup_snippet(&[0xeb, 0xfe]);
    cpu.step_block(&mut mem).unwrap();
    let frame = mem.frame_for_va(va).unwrap();
    let other = OwnerGeneration::FIRST.checked_next().unwrap();
    assert!(carrick_soft::write_host_bytes(&mut mem, frame, other, &[0x0f, 0x05]).is_err());
    assert_eq!(mem.read_direct(va, 2).unwrap(), [0xeb, 0xfe]);
    carrick_soft::write_host_bytes(&mut mem, frame, TestSoftMmuMemory::GEN, &[0x0f, 0x05]).unwrap();
    assert_eq!(cpu.step_block(&mut mem).unwrap(), sys(va, va + 2));
    assert_eq!(cpu.translation_count(), 2);
}

fn setup_hot_set(count: usize) -> (SoftCpu, TestSoftMmuMemory, u64) {
    let (cpu, mut mem, va) = setup_snippet(&[]);
    mem.map_range(va, count * 16, PagePerms::USER_RX);
    for i in 0..count {
        let here = va + i as u64 * 16;
        let next = va + ((i + 1) % count) as u64 * 16;
        let mut code = vec![0xe9];
        code.extend_from_slice(&((next as i64 - here as i64 - 5) as i32).to_le_bytes());
        assert!(mem.write_direct(here, &code));
    }
    (cpu, mem, va)
}

/// A language runtime's working set stays resident (#3863). One CPython
/// regrtest row translates about 93,000 distinct blocks; under the earlier
/// 16,384-block bound its hot code was translated again on nearly every
/// pass. 60,000 blocks, each a direct jump to the next, run a second pass
/// here without one translation or eviction, and every one of their exits
/// keeps its link word (two a resident block).
#[test]
fn a_runtime_sized_working_set_stays_resident_and_linked() {
    const WORKING_SET: usize = 60_000;
    let (mut cpu, mut mem, va) = setup_hot_set(WORKING_SET);
    for pass in 0..2 {
        for _ in 0..WORKING_SET {
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ));
        }
        assert_eq!(cpu.context().rip, va);
        assert_eq!(
            cpu.translation_count(),
            WORKING_SET as u64,
            "pass {pass} translated a block again"
        );
    }
    let residency = cpu.code_residency();
    assert_eq!(
        (residency.blocks, residency.evictions),
        (WORKING_SET, 0),
        "the working set was not all resident"
    );
    assert_eq!(
        cpu.chain_link_count(),
        WORKING_SET,
        "a block past the link words' bound lost its chained exit"
    );
}

#[test]
fn capacity_eviction_keeps_other_resident_blocks() {
    let capacity = carrick_soft_x86::X86_RESIDENCY.blocks.get();
    let (mut cpu, mut mem, va) = setup_hot_set(capacity + 1);
    for _ in 0..=capacity {
        cpu.step_block(&mut mem).unwrap();
    }
    assert_eq!(cpu.translation_count(), capacity as u64 + 1);
    let residency = cpu.code_residency();
    assert_eq!((residency.blocks, residency.evictions), (capacity, 1));
    // One key was evicted, the oldest unreferenced one. The second key is
    // still resident.
    cpu.context_mut().rip = va + 16;
    assert_eq!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Continue { next_rip: va + 32 }
    );
    assert_eq!(cpu.translation_count(), capacity as u64 + 1);
}

#[test]
fn typed_host_write_preflights_the_entire_physical_span() {
    let (mut cpu, mut mem, va) = setup_snippet(&[]);
    let frame = FrameGpa::new(TestSoftMmuMemory::POOL_BYTES - SOFT_TLB_PAGE_SIZE);
    mem.map_alias(va, frame, PagePerms::USER_RX);
    carrick_soft::write_host_bytes(&mut mem, frame, TestSoftMmuMemory::GEN, &[0xeb, 0xfe]).unwrap();
    cpu.step_block(&mut mem).unwrap();
    // The first byte is valid but the second falls outside the inventory.
    // Neither bytes nor the first frame's generation may change on refusal.
    let (_, authenticated) =
        translate_with_frame(cpu.context_mut(), &mut mem, va, SoftAccessKind::Execute).unwrap();
    let version = mem.extents().code().version(authenticated);
    assert!(
        carrick_soft::write_host_bytes(
            &mut mem,
            FrameGpa::new(TestSoftMmuMemory::POOL_BYTES - 1),
            TestSoftMmuMemory::GEN,
            &[0xcc, 0xcc]
        )
        .is_err()
    );
    assert_eq!(mem.read_direct(va + 4095, 1).unwrap(), [0]);
    assert_eq!(mem.extents().code().version(authenticated), version);
    assert_eq!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Continue { next_rip: va }
    );
    assert_eq!(cpu.translation_count(), 1);
    // Data walks do not inflate the instruction-fetch budget.
    let mut bytes = [0; 2];
    read_guest_bytes(
        cpu.context_mut(),
        &mut mem,
        va,
        &mut bytes,
        SoftAccessKind::Read,
    )
    .unwrap();
    assert_eq!(cpu.code_walk_count(), 3); // two for the cold plan + explicit execute walk above
}

#[test]
fn advertised_mmx_fxsave_image_matches_native() {
    #[repr(C, align(16))]
    struct Image([u8; 512]);
    // MOVQ load/register/store, PADDB and EMMS. Each instruction starts with
    // distinctive nonzero x87 metadata and exponent fields, including TOP.
    for bytes in [
        &[0x0f, 0x6f, 0x07][..],
        &[0x0f, 0x6f, 0xc1],
        &[0x0f, 0x7f, 0x07],
        &[0x0f, 0xfc, 0xc1],
        &[0x0f, 0x77],
    ] {
        for top in [0u16, 3, 7] {
            let (mut cpu, mut mem, va) = setup_snippet(&[bytes, &[0x0f, 0x05]].concat());
            cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
                .unwrap();
            let mut image = Image(cpu.context().fxsave.0);
            image.0[2..4].copy_from_slice(&(top << 11).to_le_bytes());
            image.0[4] = 0xff;
            image.0[6..8].copy_from_slice(&0x123u16.to_le_bytes());
            image.0[8..16].copy_from_slice(&0x1234_5678u64.to_le_bytes());
            image.0[16..24].copy_from_slice(&0x7654_3210u64.to_le_bytes());
            for i in 0..8 {
                image.0[32 + i * 16..40 + i * 16]
                    .copy_from_slice(&(0x8000_0000_0000_0100u64 + i as u64).to_le_bytes());
                image.0[40 + i * 16..42 + i * 16]
                    .copy_from_slice(&(0x3ff0u16 + i as u16).to_le_bytes());
            }
            let initial = image.0;
            cpu.context_mut().fxsave.0 = initial;
            cpu.context_mut().gpr[reg::RDI] = 0x800000;
            let mut operand = [0x81u8; 8];
            mem.write_direct(0x800000, &operand);
            let mut host = Image([0; 512]);
            let mut loaded = Image([0; 512]);
            // SysV: RDI=operand, RSI=guest image, RDX=host image.
            // Save host, load guest, execute, save result, restore host.
            let mut native = vec![0x48, 0x0f, 0xae, 0x02, 0x48, 0x0f, 0xae, 0x0e];
            native.extend_from_slice(&[0x48, 0x0f, 0xae, 0x01]); // fxsave64 [rcx]
            native.extend_from_slice(bytes);
            native.extend_from_slice(&[0x48, 0x0f, 0xae, 0x06, 0x48, 0x0f, 0xae, 0x0a, 0xc3]);
            let mut jit = JitCodeBuffer::new(native.len()).unwrap();
            let entry = jit.publish(&native).unwrap();
            // SAFETY: the fixed leaf touches only the live aligned images and
            // eight-byte operand; it restores host FP state before returning.
            unsafe {
                let run: unsafe extern "sysv64" fn(*mut u8, *mut u8, *mut u8, *mut u8) =
                    std::mem::transmute(entry);
                run(
                    operand.as_mut_ptr(),
                    image.0.as_mut_ptr(),
                    host.0.as_mut_ptr(),
                    loaded.0.as_mut_ptr(),
                );
            }
            assert_eq!(&image.0[6..24], &loaded.0[6..24], "native MMX metadata");
            step_ok(
                &mut cpu,
                &mut mem,
                sys(va + bytes.len() as u64, va + bytes.len() as u64 + 2),
            );
            let actual = &cpu.context().fxsave.0;
            assert_eq!(
                &actual[..5],
                &image.0[..5],
                "control/status/tags {bytes:x?}"
            );
            assert_eq!(
                &actual[6..24],
                &initial[6..24],
                "virtual FOP/FIP/FDP {bytes:x?}"
            );
            for i in 0..8 {
                assert_eq!(
                    &actual[32 + i * 16..42 + i * 16],
                    &image.0[32 + i * 16..42 + i * 16],
                    "ST{i} including exponent, TOP={top}, {bytes:x?}"
                );
            }
            assert_eq!(mem.read_direct(0x800000, 8).unwrap(), operand);
        }
    }
}

/// Legacy high-byte registers (AH/CH/DH/BH) cannot be encoded with a REX
/// prefix (SDM Vol. 2A §2.2.1.2), but the native memory path rebases the
/// operand on R14. Store, load, read-modify-write, exchange and CMPXCHG
/// (implicit AL) must keep their architectural results (#671 M1-0: the
/// CPL0 ring's `user_fault_gate::replace` stores DH).
#[test]
fn high_byte_register_memory_operands_survive_the_r14_rebase() {
    let code = &[
        0x88, 0x71, 0x10, // mov [rcx+0x10], dh
        0x8a, 0x79, 0x11, // mov bh, [rcx+0x11]
        0x02, 0x61, 0x12, // add ah, [rcx+0x12]
        0x86, 0x71, 0x13, // xchg [rcx+0x13], dh
        0x0f, 0xb0, 0x79, 0x14, // cmpxchg [rcx+0x14], bh
        0x0f, 0x05,
    ];
    let (mut cpu, mut mem, va) = setup_snippet(code);
    let data = 0x2000_0000u64;
    mem.map_range(data, 4096, PagePerms::USER_RW);
    mem.write_direct(data + 0x10, &[0, 0x5c, 0x30, 0x77, 0x01]);
    let gpr = &mut cpu.context_mut().gpr;
    gpr[reg::RCX] = data;
    gpr[reg::RDX] = 0xab00;
    gpr[reg::RBX] = 0x1111_1111_1111_1111;
    gpr[reg::RAX] = 0x2222_2222_2222_2201;
    step_ok(&mut cpu, &mut mem, sys(va + 16, va + 18));
    let gpr = cpu.context_mut().gpr;
    assert_eq!(
        (gpr[reg::RAX], gpr[reg::RBX], gpr[reg::RDX]),
        (0x2222_2222_2222_5201, 0x1111_1111_1111_5c11, 0x7700)
    );
    assert_eq!(
        mem.read_direct(data + 0x10, 5).unwrap(),
        [0xab, 0x5c, 0x30, 0xab, 0x5c]
    );
    // CMPXCHG matched AL: its ZF survives the stand-in's MOVs.
    assert_ne!(cpu.context().rflags & (1 << 6), 0);
}

/// The high-byte stand-in is chosen after the memory operand is rebased on
/// R14: the original base and index no longer address anything, so non-REX
/// CMPXCHG forms whose addressing plus implicit AL name all of RAX..RBX
/// still encode (#671 M1-3 review P0-2), in 64- and 32-bit address size.
/// (code, rcx, rdx, rbx, offset, stored byte)
type HighByteCmpxchgCase = (&'static [u8], u64, u64, u64, u64, u8);

#[test]
fn high_byte_cmpxchg_with_a_full_base_index_pair_survives_the_r14_rebase() {
    let data = 0x2000_0000u64;
    let cases: [HighByteCmpxchgCase; 4] = [
        // cmpxchg [rcx + rbx], dh
        (&[0x0f, 0xb0, 0x34, 0x19], data, 0xab00, 0x10, 0x10, 0xab),
        // cmpxchg [rcx + rdx], bh
        (&[0x0f, 0xb0, 0x3c, 0x11], data, 0x20, 0x5c00, 0x20, 0x5c),
        // cmpxchg [rdx + rbx], ch
        (&[0x0f, 0xb0, 0x2c, 0x1a], 0x7700, data, 0x30, 0x30, 0x77),
        // cmpxchg [ecx + ebx], dh
        (
            &[0x67, 0x0f, 0xb0, 0x34, 0x19],
            data,
            0xcd00,
            0x40,
            0x40,
            0xcd,
        ),
    ];
    for (insn, rcx, rdx, rbx, offset, stored) in cases {
        let mut code = insn.to_vec();
        code.extend_from_slice(&[0x0f, 0x05]);
        let (mut cpu, mut mem, va) = setup_snippet(&code);
        mem.map_range(data, 4096, PagePerms::USER_RW);
        mem.write_direct(data + offset, &[0x01]);
        let gpr = &mut cpu.context_mut().gpr;
        gpr[reg::RCX] = rcx;
        gpr[reg::RDX] = rdx;
        gpr[reg::RBX] = rbx;
        gpr[reg::RAX] = 0x2222_2222_2222_2201;
        let end = va + insn.len() as u64;
        step_ok(&mut cpu, &mut mem, sys(end, end + 2));
        let gpr = cpu.context().gpr;
        assert_eq!(
            (gpr[reg::RAX], gpr[reg::RCX], gpr[reg::RDX], gpr[reg::RBX]),
            (0x2222_2222_2222_2201, rcx, rdx, rbx),
            "{insn:02x?}"
        );
        assert_eq!(
            mem.read_direct(data + offset, 1).unwrap(),
            [stored],
            "{insn:02x?}"
        );
        assert_ne!(cpu.context().rflags & (1 << 6), 0, "{insn:02x?} ZF");
    }
}

/// A register-only instruction with a high-byte source and an SP
/// destination virtualizes guest RSP into a host register that must not
/// need REX (#671 M1-3 review P1): `movzx esp, ah`, then `movsx sp, bh`.
#[test]
fn high_byte_source_into_the_stack_pointer_encodes_without_rex() {
    let code = &[
        0x0f, 0xb6, 0xe4, // movzx esp, ah
        0x66, 0x0f, 0xbe, 0xe7, // movsx sp, bh
        0x0f, 0x05,
    ];
    let (mut cpu, mut mem, va) = setup_snippet(code);
    let gpr = &mut cpu.context_mut().gpr;
    gpr[reg::RAX] = 0x1234_5600;
    gpr[reg::RBX] = 0x8000;
    gpr[reg::RSP] = 0xffff_ffff_ffff_ffff;
    step_ok(&mut cpu, &mut mem, sys(va + 7, va + 9));
    let gpr = cpu.context().gpr;
    assert_eq!(
        (gpr[reg::RSP], gpr[reg::RAX], gpr[reg::RBX]),
        (0xff80, 0x1234_5600, 0x8000)
    );
}

/// #671 M1-2: an executor worker thread owns a production carrier CPU, so a
/// stopped soft CPU moves to another host thread and runs a block there.
/// Red before `SoftCpuContext: Send`: the move does not compile.
#[test]
fn stopped_soft_cpu_moves_to_another_host_thread_and_runs() {
    // mov eax, 39 (getpid); syscall
    let (cpu, mem, code_va) = setup_snippet(&[0xb8, 39, 0, 0, 0, 0x0f, 0x05]);
    let (cpu, exit) = std::thread::spawn(move || {
        let (mut cpu, mut mem) = (cpu, mem);
        let exit = cpu.step_block(&mut mem).unwrap();
        (cpu, exit)
    })
    .join()
    .unwrap();
    assert_eq!(
        exit,
        SoftCpuExit::Syscall {
            rip: code_va + 5,
            next_rip: code_va + 7,
        }
    );
    assert_eq!(cpu.context().gpr[reg::RAX], LINUX_SYS_GETPID);
}

/// `jmp short $+2` x `blocks`, then `jmp` back: `blocks + 1` distinct blocks.
fn setup_working_set(blocks: usize) -> (SoftCpu, TestSoftMmuMemory, u64) {
    setup_working_set_of(blocks, &[])
}

/// `blocks` one-shot blocks, each `body` then a jump to the next, and a
/// final jump back to the first.
fn setup_working_set_of(blocks: usize, body: &[u8]) -> (SoftCpu, TestSoftMmuMemory, u64) {
    let (code_va, stack_va) = (0x0040_0000u64, 0x0080_0000u64);
    let block: Vec<u8> = body.iter().copied().chain([0xeb, 0x00]).collect();
    let mut code: Vec<u8> = std::iter::repeat_n(block, blocks).flatten().collect();
    let back = -(code.len() as i32 + 5);
    code.push(0xe9);
    code.extend_from_slice(&back.to_le_bytes());
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(
        code_va,
        code.len().next_multiple_of(4096),
        PagePerms::USER_RX,
    );
    assert!(mem.write_direct(code_va, &code));
    mem.map_range(stack_va, 8192, PagePerms::USER_RW);
    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RSP] = stack_va + 4096;
    (cpu, mem, code_va)
}

/// A 4,096-block working set repeated 3, 10 and 30 times translates and
/// emits each block once: re-emission must not grow with the pass count.
#[test]
fn working_set_of_4096_blocks_stays_resident_across_passes() {
    let blocks = 4096;
    let mut census = Vec::new();
    for passes in [3u64, 10, 30] {
        let (mut cpu, mut mem, va) = setup_working_set(blocks);
        for _ in 0..passes {
            for _ in 0..=blocks {
                assert!(matches!(
                    cpu.step_block(&mut mem).unwrap(),
                    SoftCpuExit::Continue { .. }
                ));
            }
            assert_eq!(cpu.context().rip, va);
        }
        census.push((passes, cpu.translation_count(), cpu.emission_count()));
    }
    let distinct = blocks as u64 + 1;
    assert!(
        census
            .iter()
            .all(|&(_, translated, emitted)| translated == distinct && emitted == distinct),
        "the x86 soft CPU re-emits a resident working set: \
         (passes, translations, emissions) = {census:?}, {distinct} distinct blocks"
    );
}

/// #4078 Factor #1 x86 production-entry witness: a 1,024-target indirect-jump
/// dispatch loop (`jmp rax` cycling through 1,024 distinct targets under
/// default `SoftCpu` settings) exercises `BlockCache::get_hashed_link` on every
/// indirect target (exceeding the 2-entry per-block successor predictor) and
/// must hit the shared 4,096-entry L1 index at >=70% in steady state.
#[test]
fn indirect_dispatch_of_1024_targets_hits_4k_block_cache_l1() {
    const TARGETS: usize = 1024;
    const PASSES: usize = 4;
    const DISPATCH_VA: u64 = 0x0040_0000;
    const TARGET_BASE: u64 = 0x0041_0000;
    const TARGET_STRIDE: u64 = 16;
    const TABLE_VA: u64 = 0x0060_0000;
    const STACK_VA: u64 = 0x0080_0000;

    // Dispatcher at DISPATCH_VA:
    //   mov rax, [rsi + rcx*8]  (48 8b 04 ce)
    //   inc rcx                 (48 ff c1)
    //   and rcx, 0x3ff          (48 81 e1 ff 03 00 00)
    //   jmp rax                 (ff e0)
    let dispatch_code: [u8; 16] = [
        0x48, 0x8b, 0x04, 0xce, 0x48, 0xff, 0xc1, 0x48, 0x81, 0xe1, 0xff, 0x03, 0x00, 0x00, 0xff,
        0xe0,
    ];
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(DISPATCH_VA, 4096, PagePerms::USER_RX);
    assert!(mem.write_direct(DISPATCH_VA, &dispatch_code));

    let targets_len = (TARGETS as u64 * TARGET_STRIDE).next_multiple_of(4096) as usize;
    mem.map_range(TARGET_BASE, targets_len, PagePerms::USER_RX);
    let table_len = (TARGETS * 8).next_multiple_of(4096);
    mem.map_range(TABLE_VA, table_len, PagePerms::USER_RW);
    mem.map_range(STACK_VA, 8192, PagePerms::USER_RW);

    let mut target_code = vec![0x90u8; targets_len];
    let mut table_bytes = Vec::with_capacity(TARGETS * 8);
    for i in 0..TARGETS {
        let va = TARGET_BASE + (i as u64) * TARGET_STRIDE;
        let off = i * (TARGET_STRIDE as usize);
        let rel = (DISPATCH_VA as i64 - (va as i64 + 5)) as i32;
        target_code[off] = 0xe9;
        target_code[off + 1..off + 5].copy_from_slice(&rel.to_le_bytes());
        table_bytes.extend_from_slice(&va.to_le_bytes());
    }
    assert!(mem.write_direct(TARGET_BASE, &target_code));
    assert!(mem.write_direct(TABLE_VA, &table_bytes));

    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().rip = DISPATCH_VA;
    cpu.context_mut().gpr[reg::RSP] = STACK_VA + 4096;
    cpu.context_mut().gpr[reg::RSI] = TABLE_VA;
    cpu.context_mut().gpr[reg::RCX] = 0;

    // Warm pass: execute all 1,024 dispatch -> target -> dispatch cycles.
    for _ in 0..(TARGETS * 2) {
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
    }
    assert_eq!(cpu.context().rip, DISPATCH_VA);
    assert_eq!(cpu.context().gpr[reg::RCX], 0);
    let after_warm = cpu.block_cache_l1_stats();

    // Steady-state passes.
    for _ in 0..(PASSES * TARGETS * 2) {
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
    }
    assert_eq!(cpu.context().rip, DISPATCH_VA);
    let steady = cpu.block_cache_l1_stats().since(after_warm);
    let total = steady.hits() + steady.misses();
    assert!(
        total >= (PASSES * TARGETS) as u64,
        "1,024-target indirect jump loop must exercise get_hashed_link (total={total})"
    );
    assert!(
        steady.hits() * 100 >= total * 70,
        "soft-x86 BlockCache L1 must hit >=70% on 1,024 indirect targets (hits={} misses={})",
        steady.hits(),
        steady.misses()
    );
}

/// The code-arena cost contract (#3710): publishing a translated block edits
/// no host mapping. Blocks go into large shared regions, so the mapping
/// calls a run makes are bounded by a constant at 1,024, 4,096 and 1.5x the
/// block budget (98,304 blocks under `X86_RESIDENCY`, so 32,768 evictions
/// release their code too). One mapping per block made 1 `mmap`, 1 `mprotect`
/// and 1 `munmap` for each. What a block has besides its code lies in smaller regions, which nobody runs: there a new region
/// must be good for hundreds of blocks.
#[test]
fn translating_blocks_makes_no_mapping_call_per_block() {
    let resident = carrick_soft_x86::X86_RESIDENCY.blocks.get();
    let over_budget = resident * 3 / 2;
    let mut census = Vec::new();
    for blocks in [1024usize, 4096, over_budget] {
        let (mut cpu, mut mem, _) = setup_working_set(blocks);
        // The first block pays for the process's gateway and the first region.
        cpu.step_block(&mut mem).unwrap();
        let before = cpu.code_mapping_calls();
        let data = cpu.data_mapping_calls();
        for _ in 1..blocks {
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ));
        }
        assert_eq!(cpu.translation_count(), blocks as u64);
        let evictions = cpu.code_residency().evictions;
        assert_eq!(evictions, blocks.saturating_sub(resident) as u64);
        if blocks == over_budget {
            assert!(evictions > 0, "the top scale point must exercise eviction");
        }
        census.push((blocks, cpu.code_mapping_calls().since(before)));
        let data = cpu.data_mapping_calls().since(data).total();
        assert!(
            data <= blocks as u64 / 512,
            "{data} calls for {blocks} blocks"
        );
    }
    assert!(
        census.iter().all(|(_, calls)| calls.total() <= 8),
        "the x86 soft CPU edits host mappings per translated block: {census:?}"
    );
    assert!(
        census.iter().all(|(_, calls)| calls.mprotect == 0),
        "publishing a block changed a mapping's protection: {census:?}"
    );
}

/// W^X for translated code, read from the host's own mapping table (#3710):
/// after `SoftCpu::step_block` has translated, evicted and replaced blocks,
/// each region of the CPU's code arena is one `r-x` shared mapping, and no
/// mapping of any arena object in the process is writable (no writable
/// alias, at any address). A page that is writable and executable through
/// one mapping, or writable through a second one, fails here.
#[test]
fn translated_code_is_never_mapped_writable() {
    let arena_mappings = || -> Vec<(usize, usize, String)> {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| line.contains("memfd:carrick-jit"))
            .map(|line| {
                let mut fields = line.split_whitespace();
                let (start, end) = fields.next().unwrap().split_once('-').unwrap();
                (
                    usize::from_str_radix(start, 16).unwrap(),
                    usize::from_str_radix(end, 16).unwrap(),
                    fields.next().unwrap().to_string(),
                )
            })
            .collect()
    };
    let blocks = carrick_soft_x86::X86_RESIDENCY.blocks.get() + 4096;
    let (mut cpu, mut mem, _) = setup_working_set(blocks);
    for step in 0..blocks {
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
        if step % 2048 == 0 || step + 1 == blocks {
            let spans = cpu.code_arena_spans();
            assert!(!spans.is_empty());
            let maps = arena_mappings();
            for &(start, end) in &spans {
                let over: Vec<_> = maps
                    .iter()
                    .filter(|&&(s, e, _)| s < end && e > start)
                    .collect();
                assert_eq!(over, [&(start, end, "r-xs".to_string())], "step {step}");
            }
            assert!(
                maps.iter().all(|(_, _, perms)| perms == "r-xs"),
                "step {step}: an arena object is mapped other than read-execute: {maps:?}"
            );
        }
    }
    assert_eq!(cpu.code_residency().evictions, 4096);
}

/// Eviction returns arena memory (#3710). 1.5x the resident block budget of
/// one-shot blocks: every evicted block's slot goes back, so the arena
/// holds exactly the resident blocks, `CodeBytes` counts exactly their
/// slots, and what is mapped never passes the resident bytes by more than
/// one region. A second pass of the same size reuses the freed slots: it maps
/// no further region.
#[test]
fn eviction_returns_code_arena_memory() {
    use carrick_soft::arena::REGION_BYTES;
    // Half as many blocks again as the cache keeps.
    let blocks = carrick_soft_x86::X86_RESIDENCY.blocks.get() * 3 / 2;
    let (mut cpu, mut mem, va) = setup_working_set(blocks);
    let mut peak_live = 0;
    for _ in 0..blocks {
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
        peak_live = peak_live.max(cpu.code_arena().live_bytes);
    }
    let (arena, residency) = (cpu.code_arena(), cpu.code_residency());
    assert_eq!(
        residency.evictions,
        (blocks - carrick_soft_x86::X86_RESIDENCY.blocks.get()) as u64
    );
    assert_eq!(arena.live_blocks, residency.blocks);
    assert_eq!(arena.live_bytes, residency.code_bytes.get());
    assert_eq!(peak_live, residency.peak_code_bytes.get());
    assert!(
        arena.peak_mapped_bytes <= peak_live.next_multiple_of(REGION_BYTES) + REGION_BYTES,
        "evicted blocks kept their memory: {arena:?}, peak live {peak_live}"
    );
    assert_eq!(
        arena.regions_created,
        (arena.peak_mapped_bytes / REGION_BYTES) as u64
    );

    cpu.step_block(&mut mem).unwrap();
    assert_eq!(cpu.context().rip, va);
    for _ in 0..blocks {
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
    }
    let again = cpu.code_arena();
    assert_eq!(again.live_blocks, cpu.code_residency().blocks);
    assert_eq!(again.peak_mapped_bytes, arena.peak_mapped_bytes);
    assert_eq!(again.regions_created, arena.regions_created);
}

/// Emptied regions go back to the host through the soft CPU's own
/// invalidation (#3710). 16,384 resident blocks span more than one
/// region; `SoftCpu::set_cpuid_view` drops every cached block, so every
/// region but the one kept empty is unmapped (one `munmap` each), nothing
/// stays live, and the CPU then translates into the kept region without
/// mapping another.
#[test]
fn dropping_every_block_unmaps_all_but_one_code_region() {
    use carrick_soft::arena::{DATA_REGION_BYTES, REGION_BYTES};
    let blocks = 16 * 1024;
    assert!(blocks <= carrick_soft_x86::X86_RESIDENCY.blocks.get());
    // 32 `inc rax` per block: each block's code takes several slot quanta,
    // so these blocks hold more than one region of code.
    let body = [0x48u8, 0xff, 0xc0].repeat(32);
    let (mut cpu, mut mem, _) = setup_working_set_of(blocks, &body);
    for _ in 0..blocks {
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
    }
    let full = cpu.code_arena();
    assert_eq!(full.live_blocks, blocks);
    assert!(
        full.regions >= 2 && full.regions_released == 0,
        "the working set must span regions for this witness: {full:?}"
    );
    let before = cpu.code_mapping_calls();

    cpu.set_cpuid_view(Box::new(carrick_soft_x86::GuestCpuidView::default()))
        .unwrap();

    let emptied = cpu.code_arena();
    let calls = cpu.code_mapping_calls().since(before);
    assert_eq!(
        (
            emptied.live_blocks,
            emptied.live_bytes,
            emptied.regions,
            emptied.mapped_bytes,
            emptied.regions_released,
        ),
        (0, 0, 1, REGION_BYTES, (full.regions - 1) as u64),
        "regions emptied by invalidation stayed mapped: {emptied:?}"
    );
    assert_eq!(
        (calls.mmap, calls.mprotect, calls.munmap),
        (0, 0, (full.regions - 1) as u64)
    );
    assert_eq!(cpu.code_arena_spans().len(), 1);
    assert!(full.data_bytes > DATA_REGION_BYTES);
    assert_eq!(emptied.data_bytes, DATA_REGION_BYTES);

    assert!(matches!(
        cpu.step_block(&mut mem).unwrap(),
        SoftCpuExit::Continue { .. }
    ));
    let after = cpu.code_arena();
    assert_eq!(
        (after.live_blocks, after.regions, after.regions_created),
        (1, 1, full.regions_created)
    );
}

/// A successor link into an evicted block (#3709 on the arena, #3710). Hot
/// block A ends in `jz B`; its other arm C stays hot too. B runs once, so A
/// holds a link to it, then a cold scan of one-shot blocks, four times what
/// the cache keeps, evicts B while A and C stay resident: B's cache slot and its arena slot now hold
/// other blocks' code. When A next branches to B, the stale link must miss
/// and B be translated again; following it would run the slot's new code.
#[test]
fn a_link_into_an_evicted_block_never_runs_the_slot_s_new_code() {
    let resident = carrick_soft_x86::X86_RESIDENCY.blocks.get();
    let (chunk, chunks) = (64usize, resident / 16);
    let (code_va, stack_va) = (0x0040_0000u64, 0x0080_0000u64);
    // A: test rcx, rcx; jz B.  C: jmp rax.  B: mov edx, 0x5eed_1234; jmp rax.
    let mut code: Vec<u8> = vec![0x48, 0x85, 0xc9, 0x74, 0x02, 0xff, 0xe0];
    let b_va = code_va + code.len() as u64;
    code.extend_from_slice(&[0xba, 0x34, 0x12, 0xed, 0x5e, 0xff, 0xe0]);
    // Cold chunk: `jmp short $+2` x 63, `jmp rbx` (back to A).
    let cold_va = code_va + code.len() as u64;
    for _ in 0..chunks {
        code.extend(std::iter::repeat_n([0xeb, 0x00], chunk - 1).flatten());
        code.extend_from_slice(&[0xff, 0xe3]);
    }
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(
        code_va,
        code.len().next_multiple_of(4096),
        PagePerms::USER_RX,
    );
    assert!(mem.write_direct(code_va, &code));
    mem.map_range(stack_va, 8192, PagePerms::USER_RW);
    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().gpr[reg::RSP] = stack_va + 4096;
    cpu.context_mut().gpr[reg::RBX] = code_va;
    cpu.context_mut().rip = code_va;
    let run = |cpu: &mut SoftCpu, mem: &mut TestSoftMmuMemory, blocks: usize| {
        for _ in 0..blocks {
            assert!(matches!(
                cpu.step_block(mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ));
        }
    };
    let chunk_va = |n: usize| cold_va + (2 * chunk * n) as u64;
    // A -> B -> chunk 0 -> A: A now links to B.
    cpu.context_mut().gpr[reg::RCX] = 0;
    cpu.context_mut().gpr[reg::RAX] = chunk_va(0);
    run(&mut cpu, &mut mem, 1);
    assert_eq!(cpu.context().rip, b_va);
    run(&mut cpu, &mut mem, 1 + chunk);
    assert_eq!(
        (cpu.context().rip, cpu.context().gpr[reg::RDX]),
        (code_va, 0x5eed_1234)
    );
    // A -> C -> chunk n -> A, for every other chunk: B is never entered.
    cpu.context_mut().gpr[reg::RCX] = 1;
    cpu.context_mut().gpr[reg::RDX] = 0;
    for n in 1..chunks {
        cpu.context_mut().gpr[reg::RAX] = chunk_va(n);
        run(&mut cpu, &mut mem, 2 + chunk);
        assert_eq!(cpu.context().rip, code_va, "chunk {n}");
    }
    assert_eq!(cpu.context().gpr[reg::RDX], 0);
    let translated = cpu.translation_count();
    assert_eq!(
        translated,
        (3 + chunk * chunks) as u64,
        "A and C stayed hot"
    );
    assert!(cpu.code_residency().evictions > 2 * resident as u64);
    // A -> B again, through A's link to a block that is gone.
    cpu.context_mut().gpr[reg::RCX] = 0;
    cpu.context_mut().gpr[reg::RAX] = chunk_va(7);
    run(&mut cpu, &mut mem, 1);
    assert_eq!(cpu.context().rip, b_va);
    run(&mut cpu, &mut mem, 1);
    assert_eq!(
        (cpu.context().rip, cpu.context().gpr[reg::RDX]),
        (chunk_va(7), 0x5eed_1234),
        "the stale link ran another block's code"
    );
    assert_eq!(
        cpu.translation_count(),
        translated + 1,
        "B was translated again"
    );
    let arena = cpu.code_arena();
    assert_eq!(arena.live_blocks, cpu.code_residency().blocks);
}

/// A 16-block hot loop interleaved with cold one-shot blocks well past the
/// resident budget (4x `X86_RESIDENCY`): the cold scan may evict only cold code.
#[test]
fn hot_loop_survives_a_cold_scan() {
    let resident = carrick_soft_x86::X86_RESIDENCY.blocks.get();
    let (hot, chunk, chunks) = (16usize, 64usize, resident / 16);
    assert!(chunk * chunks >= 4 * resident);
    let (code_va, stack_va) = (0x0040_0000u64, 0x0080_0000u64);
    // Hot loop: `jmp short $+2` x 15, `jmp rax`. Cold chunk: x 63, `jmp rbx`.
    let mut code: Vec<u8> = Vec::new();
    code.extend(std::iter::repeat_n([0xeb, 0x00], hot - 1).flatten());
    code.extend_from_slice(&[0xff, 0xe0]);
    let cold_va = code_va + code.len() as u64;
    for _ in 0..chunks {
        code.extend(std::iter::repeat_n([0xeb, 0x00], chunk - 1).flatten());
        code.extend_from_slice(&[0xff, 0xe3]);
    }
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(
        code_va,
        code.len().next_multiple_of(4096),
        PagePerms::USER_RX,
    );
    assert!(mem.write_direct(code_va, &code));
    mem.map_range(stack_va, 8192, PagePerms::USER_RW);
    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().gpr[reg::RSP] = stack_va + 4096;
    cpu.context_mut().gpr[reg::RBX] = code_va;
    let run = |cpu: &mut SoftCpu, mem: &mut TestSoftMmuMemory, blocks: usize| {
        for _ in 0..blocks {
            assert!(matches!(
                cpu.step_block(mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ));
        }
    };
    cpu.context_mut().rip = code_va;
    cpu.context_mut().gpr[reg::RAX] = cold_va;
    run(&mut cpu, &mut mem, hot);
    let after_first_loop = cpu.translation_count();
    for next in 1..=chunks {
        run(&mut cpu, &mut mem, chunk);
        assert_eq!(cpu.context().rip, code_va);
        cpu.context_mut().gpr[reg::RAX] = cold_va + (2 * chunk * next) as u64;
        let before = cpu.translation_count();
        run(&mut cpu, &mut mem, hot);
        assert_eq!(
            cpu.translation_count(),
            before,
            "the hot loop was re-translated after {next} cold chunks"
        );
    }
    assert_eq!(
        cpu.translation_count(),
        after_first_loop + (chunk * chunks) as u64
    );
    assert_eq!(
        cpu.code_residency().evictions,
        (hot + chunk * chunks - resident) as u64,
        "the cold scan must evict past the full resident budget"
    );
}

impl TestSoftMmuMemory {
    fn extents(&self) -> &ExtentTable {
        &self.extents
    }
    fn extents_mut(&mut self) -> &mut ExtentTable {
        &mut self.extents
    }
}

// ---------------------------------------------------------------------------
// #3863: direct branches and `PUSH`/`POP r64` stay inside translated code.
// The counters are the production ones the block loop keeps: a direct branch
// that reaches the Rust resolver, or a push that reaches the complex-step
// helper, is counted there.
// ---------------------------------------------------------------------------

/// SDM Vol. 2A, Jcc: the condition named by the low opcode nibble.
fn jcc_condition_holds(nibble: u8, rflags: u64) -> bool {
    let (cf, pf, zf, sf, of) = (
        rflags & 1 != 0,
        rflags & 4 != 0,
        rflags & 0x40 != 0,
        rflags & 0x80 != 0,
        rflags & 0x800 != 0,
    );
    let base = match nibble >> 1 {
        0 => of,
        1 => cf,
        2 => zf,
        3 => cf || zf,
        4 => sf,
        5 => pf,
        6 => sf != of,
        _ => zf || sf != of,
    };
    base != (nibble & 1 != 0)
}

#[test]
fn direct_jcc_and_jmp_resolve_inside_translated_code() {
    // Every condition code, short and near encodings, over all 32 settings of
    // CF, PF, ZF, SF and OF.
    for nibble in 0u8..16 {
        for near in [false, true] {
            let (snippet, len, disp): (Vec<u8>, u64, u64) = if near {
                // jcc rel32 with a displacement that needs all four bytes
                let d = 0x0001_2345u32;
                let mut s = vec![0x0f, 0x80 | nibble];
                s.extend_from_slice(&d.to_le_bytes());
                (s, 6, u64::from(d))
            } else {
                (vec![0x70 | nibble, 0x35], 2, 0x35)
            };
            for combo in 0u64..32 {
                let flags = 2
                    | (combo & 1)
                    | ((combo >> 1) & 1) << 2
                    | ((combo >> 2) & 1) << 6
                    | ((combo >> 3) & 1) << 7
                    | ((combo >> 4) & 1) << 11;
                let (mut cpu, mut mem, va) = setup_snippet(&snippet);
                cpu.context_mut().rflags = flags;
                let (taken, fallthrough) = (va + len + disp, va + len);
                let want = if jcc_condition_holds(nibble, flags) {
                    taken
                } else {
                    fallthrough
                };
                assert_ne!(taken, fallthrough);
                step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip: want });
                assert_eq!(
                    cpu.context().rip,
                    want,
                    "jcc {nibble:#x} near={near} flags={flags:#x}"
                );
                assert_eq!(
                    cpu.context().rflags & 0x8d5,
                    flags & 0x8d5,
                    "a branch leaves the arithmetic flags alone"
                );
                assert_eq!(
                    cpu.cflow_resolution_count(),
                    0,
                    "jcc {nibble:#x} near={near} left translated code for the resolver"
                );
            }
        }
    }
    // jmp rel8 and jmp rel32.
    for (snippet, len, disp) in [
        (vec![0xeb, 0x35], 2u64, 0x35u64),
        (vec![0xe9, 0x45, 0x23, 0x01, 0x00], 5, 0x0001_2345),
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(&snippet);
        let want = va + len + disp;
        step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip: want });
        assert_eq!(cpu.context().rip, want);
        assert_eq!(cpu.cflow_resolution_count(), 0);
    }
}

#[test]
fn chained_direct_branch_loop_never_reaches_the_resolver() {
    // dec rcx; jnz -5 (back to dec); jmp self
    let snippet = [0x48, 0xff, 0xc9, 0x75, 0xfb, 0xeb, 0xfe];
    let (mut cpu, mut mem, va) = setup_snippet(&snippet);
    cpu.context_mut().gpr[reg::RCX] = 1000;
    for _ in 0..999 {
        step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip: va });
    }
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 5 },
    );
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 5 },
    );
    assert_eq!(cpu.context().gpr[reg::RCX], 0);
    assert_eq!(cpu.cflow_resolution_count(), 0);
    assert_eq!(cpu.translation_count(), 2);
    // The loop's back edge is plain control flow: its successor is linked.
    assert!(
        cpu.linked_entry_count() >= 990,
        "{}",
        cpu.linked_entry_count()
    );
}

#[test]
fn branches_that_need_the_resolver_still_reach_it() {
    // jrcxz reads RCX, loop writes it, and an indirect call or jump reads a
    // register: one resolution each.
    // ZF is set throughout: loope takes its branch on it, loopne does not.
    for (snippet, rcx, want_off, want_rcx) in [
        (&[0xe3, 0x35][..], 0u64, 2 + 0x35u64, 0u64),
        (&[0xe3, 0x35][..], 0x1_0000_0000, 2, 0x1_0000_0000),
        (&[0xe2, 0x35][..], 2, 2 + 0x35, 1),
        (&[0xe2, 0x35][..], 1, 2, 0),
        (
            &[0xe1, 0x35][..],
            0x8000_0000_0000_0002,
            2 + 0x35,
            0x8000_0000_0000_0001,
        ),
        (&[0xe1, 0x35][..], 1, 2, 0),
        (
            &[0xe0, 0x35][..],
            0x8000_0000_0000_0002,
            2,
            0x8000_0000_0000_0001,
        ),
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(snippet);
        cpu.context_mut().gpr[reg::RCX] = rcx;
        cpu.context_mut().rflags = 2 | 0x40;
        step_ok(
            &mut cpu,
            &mut mem,
            SoftCpuExit::Continue {
                next_rip: va + want_off,
            },
        );
        assert_eq!(cpu.context().gpr[reg::RCX], want_rcx);
        assert_eq!(cpu.cflow_resolution_count(), 1);
    }
    // call rax: the destination is read from a register, the push is the
    // resolver's.
    let (mut cpu, mut mem, va) = setup_snippet(&[0xff, 0xd0]);
    let rsp = cpu.context().gpr[reg::RSP];
    cpu.context_mut().gpr[reg::RAX] = va + 0x35;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue {
            next_rip: va + 0x35,
        },
    );
    assert_eq!(cpu.context().gpr[reg::RSP], rsp - 8);
    assert_eq!(
        mem.read_direct(rsp - 8, 8).unwrap(),
        (va + 2).to_le_bytes().to_vec()
    );
    assert_eq!(cpu.cflow_resolution_count(), 1);
    // jmp rax
    let (mut cpu, mut mem, va) = setup_snippet(&[0xff, 0xe0]);
    cpu.context_mut().gpr[reg::RAX] = va + 0x77;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue {
            next_rip: va + 0x77,
        },
    );
    assert_eq!(cpu.cflow_resolution_count(), 1);
}

#[test]
fn direct_branch_to_a_non_canonical_target_faults_through_the_resolver() {
    // The last user page: a short branch from its end leaves the canonical
    // lower half. `#GP(0)` names the branch and nothing moves.
    let page = 0x0000_7fff_ffff_f000u64;
    for (offset, bytes, flags, bad_destination) in [
        (0xff0u64, &[0xeb, 0x7f][..], 2u64, 0x0000_8000_0000_0071u64), // jmp
        (0xff0, &[0x74, 0x7f][..], 2 | 0x40, 0x0000_8000_0000_0071),   // je, taken
        // jne, not taken: the fall-through is the first non-canonical address.
        (0xffe, &[0x75, 0xf0][..], 2 | 0x40, 0x0000_8000_0000_0000),
    ] {
        let va = page + offset;
        let mut mem = TestSoftMmuMemory::new();
        mem.map_range(page, 4096, PagePerms::USER_RX);
        mem.write_direct(va, bytes);
        let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
        cpu.context_mut().rip = va;
        cpu.context_mut().rflags = flags;
        let taken = (va + 2).wrapping_add(i64::from(bytes[1] as i8) as u64);
        assert!(bad_destination == taken || bad_destination == va + 2);
        step_ok(&mut cpu, &mut mem, gp(va));
        assert_eq!(cpu.context().rip, va);
        assert_eq!(cpu.cflow_resolution_count(), 1);
    }
}

/// A code page and a two-page stack high in the user half, so a return
/// address has bits above bit 32 and does not sign-extend from 32 bits.
const HIGH_CODE_VA: u64 = 0x0000_7abc_9eed_b000;
const HIGH_STACK_VA: u64 = 0x0000_7abc_a000_0000;

fn setup_high_snippet(code: &[u8]) -> (SoftCpu, TestSoftMmuMemory) {
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(HIGH_CODE_VA, 4096, PagePerms::USER_RX);
    mem.write_direct(HIGH_CODE_VA, code);
    mem.map_range(HIGH_STACK_VA, 8192, PagePerms::USER_RW);
    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().rip = HIGH_CODE_VA;
    (cpu, mem)
}

/// `CALL rel32` runs whole inside translated code (#3863): the return
/// address is stored through the block's soft-TLB probe, RSP moves after the
/// store, no guest register or flag changes, and neither the resolver nor
/// the complex-step helper is entered.
#[test]
fn direct_call_pushes_its_return_address_inside_translated_code() {
    const FLAGS: u64 = 2 | 0x8d5;
    const RAX: u64 = 0x8123_4567_89ab_cdef;
    const FILL: u8 = 0x5a;
    // An aligned stack (the warm TLB path after the first miss), and one
    // whose return-address slot straddles the two stack pages (the bounce
    // buffer path), twice each: the second call runs the cached block.
    for rsp in [HIGH_STACK_VA + 4096 + 0x800, HIGH_STACK_VA + 4096 + 3] {
        // call +0x12345 (a displacement that needs three bytes)
        let (mut cpu, mut mem) = setup_high_snippet(&[0xe8, 0x45, 0x23, 0x01, 0x00]);
        let (ret, target) = (HIGH_CODE_VA + 5, HIGH_CODE_VA + 5 + 0x0001_2345);
        assert_ne!(ret, ret as u32 as i32 as i64 as u64, "needs all 64 bits");
        for round in 0..2u64 {
            let rsp = rsp - 16 * round;
            mem.write_direct(rsp - 16, &[FILL; 24]);
            cpu.context_mut().rip = HIGH_CODE_VA;
            cpu.context_mut().gpr[reg::RSP] = rsp;
            cpu.context_mut().gpr[reg::RAX] = RAX;
            cpu.context_mut().rflags = FLAGS;
            step_ok(
                &mut cpu,
                &mut mem,
                SoftCpuExit::Continue { next_rip: target },
            );
            assert_eq!(cpu.context().rip, target);
            assert_eq!(cpu.context().gpr[reg::RSP], rsp - 8, "rsp={rsp:#x}");
            assert_eq!(cpu.context().gpr[reg::RAX], RAX, "RAX carried the push");
            assert_eq!(cpu.context().rflags & 0x8d5, FLAGS & 0x8d5);
            let mut want = vec![FILL; 24];
            want[8..16].copy_from_slice(&ret.to_le_bytes());
            assert_eq!(
                mem.read_direct(rsp - 16, 24).unwrap(),
                want,
                "exactly the eight bytes below RSP hold the return address (rsp={rsp:#x})"
            );
        }
        assert_eq!(cpu.translation_count(), 1);
        assert_eq!(
            cpu.cflow_resolution_count(),
            0,
            "the call left translated code for the resolver"
        );
        assert_eq!(cpu.complex_step_count(), 0);
    }
}

/// A call whose return-address slot straddles into an unmapped page faults
/// whole: `#PF` names the call, and RSP, RIP and the mapped half of the slot
/// are untouched.
#[test]
fn direct_call_with_a_half_mapped_return_slot_faults_before_anything_moves() {
    let (mut cpu, mut mem) = setup_high_snippet(&[0xe8, 0x45, 0x23, 0x01, 0x00]);
    // The slot's low three bytes are on the unmapped page below the stack.
    let rsp = HIGH_STACK_VA + 5;
    mem.write_direct(HIGH_STACK_VA, &[0x5a; 16]);
    cpu.context_mut().gpr[reg::RSP] = rsp;
    step_ok(
        &mut cpu,
        &mut mem,
        pf(HIGH_CODE_VA, PF_ERR_WRITE | PF_ERR_USER, rsp - 8),
    );
    assert_eq!(
        (cpu.context().rip, cpu.context().gpr[reg::RSP]),
        (HIGH_CODE_VA, rsp)
    );
    assert_eq!(mem.read_direct(HIGH_STACK_VA, 16).unwrap(), vec![0x5a; 16]);
}

/// A direct call to a non-canonical address is `#GP(0)` at the call, raised
/// before the push: the resolver's order, kept by leaving such a call to it.
#[test]
fn direct_call_to_a_non_canonical_target_faults_before_it_pushes() {
    let page = 0x0000_7fff_ffff_f000u64;
    let va = page + 0xff0;
    let mut mem = TestSoftMmuMemory::new();
    mem.map_range(page, 4096, PagePerms::USER_RX);
    // call +0x7f: past the last canonical user address.
    mem.write_direct(va, &[0xe8, 0x7f, 0, 0, 0]);
    mem.map_range(HIGH_STACK_VA, 8192, PagePerms::USER_RW);
    let rsp = HIGH_STACK_VA + 4096;
    mem.write_direct(rsp - 16, &[0x5a; 16]);
    let mut cpu = SoftCpu::new(mem.extents()).expect("SoftCpu");
    cpu.context_mut().rip = va;
    cpu.context_mut().gpr[reg::RSP] = rsp;
    assert_eq!(va + 5 + 0x7f, 0x0000_8000_0000_0074);
    step_ok(&mut cpu, &mut mem, gp(va));
    assert_eq!((cpu.context().rip, cpu.context().gpr[reg::RSP]), (va, rsp));
    assert_eq!(mem.read_direct(rsp - 16, 16).unwrap(), vec![0x5a; 16]);
    assert_eq!(cpu.cflow_resolution_count(), 1);
}

const STACK_OP_VALUES: [(usize, u64); 5] = [
    (reg::RAX, 0x8123_4567_89ab_cdef),
    (reg::RBP, 0xfedc_ba98_7654_3210),
    (reg::R12, 0x0f1e_2d3c_4b5a_6978),
    (reg::R14, 0xa5a5_0000_ffff_5a5a),
    (reg::R15, 0x7fff_ffff_8000_0001),
];

#[test]
fn push_pop_r64_run_inside_translated_code() {
    // push rax; push rbp; push r12; push r14; push r15;
    // pop rbx; pop rsi; pop r13; pop r14; pop r15; jmp self
    let snippet = [
        0x50, 0x55, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57, 0x5b, 0x5e, 0x41, 0x5d, 0x41, 0x5e, 0x41,
        0x5f, 0xeb, 0xfe,
    ];
    let (mut cpu, mut mem, va) = setup_snippet(&snippet);
    let rsp = cpu.context().gpr[reg::RSP];
    for (index, value) in STACK_OP_VALUES {
        cpu.context_mut().gpr[index] = value;
    }
    // PUSH and POP change no flag: CF, PF, AF, ZF, SF and OF all set going in.
    let flags = 2 | 0x8d5;
    cpu.context_mut().rflags = flags;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 16 },
    );
    let ctx = cpu.context();
    assert_eq!(ctx.gpr[reg::RSP], rsp, "five pushes and five pops");
    // Popped in reverse: rbx <- r15, rsi <- r14, r13 <- r12, r14 <- rbp, r15 <- rax.
    assert_eq!(ctx.gpr[reg::RBX], STACK_OP_VALUES[4].1);
    assert_eq!(ctx.gpr[reg::RSI], STACK_OP_VALUES[3].1);
    assert_eq!(ctx.gpr[reg::R13], STACK_OP_VALUES[2].1);
    assert_eq!(ctx.gpr[reg::R14], STACK_OP_VALUES[1].1);
    assert_eq!(ctx.gpr[reg::R15], STACK_OP_VALUES[0].1);
    assert_eq!(ctx.gpr[reg::RAX], STACK_OP_VALUES[0].1);
    assert_eq!(ctx.gpr[reg::RBP], STACK_OP_VALUES[1].1);
    assert_eq!(ctx.gpr[reg::R12], STACK_OP_VALUES[2].1);
    assert_eq!(ctx.rflags & 0x8d5, 0x8d5);
    // Each push stored its value 8 bytes below the one before.
    for (slot, (_, value)) in STACK_OP_VALUES.iter().enumerate() {
        assert_eq!(
            mem.read_direct(rsp - 8 * (slot as u64 + 1), 8).unwrap(),
            value.to_le_bytes().to_vec(),
            "push #{slot}"
        );
    }
    assert_eq!(
        cpu.complex_step_count(),
        0,
        "a push or pop left translated code for the helper"
    );
}

#[test]
fn push_pop_forms_kept_on_the_helper_still_reach_it() {
    // push rsp stores the old RSP; pop rsp loads without the increment;
    // push ax moves RSP by two. One helper step each.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x54, 0xeb, 0xfe]);
    let rsp = cpu.context().gpr[reg::RSP];
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 1 },
    );
    assert_eq!(cpu.context().gpr[reg::RSP], rsp - 8);
    assert_eq!(
        mem.read_direct(rsp - 8, 8).unwrap(),
        rsp.to_le_bytes().to_vec()
    );
    assert_eq!(cpu.complex_step_count(), 1);

    let (mut cpu, mut mem, va) = setup_snippet(&[0x5c, 0xeb, 0xfe]);
    let rsp = cpu.context().gpr[reg::RSP];
    let loaded = 0x0000_1234_8765_4320u64;
    mem.write_direct(rsp, &loaded.to_le_bytes());
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 1 },
    );
    assert_eq!(cpu.context().gpr[reg::RSP], loaded);
    assert_eq!(cpu.complex_step_count(), 1);

    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0x50, 0xeb, 0xfe]);
    let rsp = cpu.context().gpr[reg::RSP];
    cpu.context_mut().gpr[reg::RAX] = 0xffff_ffff_ffff_8a5b;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 2 },
    );
    assert_eq!(cpu.context().gpr[reg::RSP], rsp - 2);
    assert_eq!(mem.read_direct(rsp - 2, 2).unwrap(), vec![0x5b, 0x8a]);
    assert_eq!(cpu.complex_step_count(), 1);
}

#[test]
fn inline_push_pop_fault_before_moving_rsp_or_the_register() {
    let stack_va = 0x0080_0000u64;
    // push rax onto an unmapped page: #PF(write, user) at rsp - 8.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x50, 0xeb, 0xfe]);
    cpu.context_mut().gpr[reg::RSP] = stack_va;
    cpu.context_mut().gpr[reg::RAX] = STACK_OP_VALUES[0].1;
    step_ok(
        &mut cpu,
        &mut mem,
        pf(va, PF_ERR_WRITE | PF_ERR_USER, stack_va - 8),
    );
    assert_eq!(
        cpu.context().gpr[reg::RSP],
        stack_va,
        "RSP moved before the fault"
    );
    assert_eq!(cpu.context().rip, va);

    // pop rbx from an unmapped page: #PF(read, user) at rsp.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x5b, 0xeb, 0xfe]);
    let unmapped = stack_va + 8192;
    cpu.context_mut().gpr[reg::RSP] = unmapped;
    cpu.context_mut().gpr[reg::RBX] = STACK_OP_VALUES[1].1;
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, unmapped));
    assert_eq!(
        cpu.context().gpr[reg::RSP],
        unmapped,
        "RSP moved before the fault"
    );
    assert_eq!(cpu.context().gpr[reg::RBX], STACK_OP_VALUES[1].1);
    assert_eq!(cpu.complex_step_count(), 0);

    // A push whose eight bytes straddle two pages lands whole, and the pop
    // reads it back across the same boundary.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x50, 0x5b, 0xeb, 0xfe]);
    let rsp = stack_va + 4096 + 3;
    cpu.context_mut().gpr[reg::RSP] = rsp;
    cpu.context_mut().gpr[reg::RAX] = STACK_OP_VALUES[0].1;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 2 },
    );
    assert_eq!(
        mem.read_direct(rsp - 8, 8).unwrap(),
        STACK_OP_VALUES[0].1.to_le_bytes().to_vec()
    );
    assert_eq!(cpu.context().gpr[reg::RBX], STACK_OP_VALUES[0].1);
    assert_eq!(cpu.context().gpr[reg::RSP], rsp);
    assert_eq!(cpu.complex_step_count(), 0);
}

#[expect(deprecated, reason = "assembly would do no more")]
fn host_mxcsr() -> u32 {
    // SAFETY: SSE is mandatory on x86_64 and `_mm_getcsr` reads MXCSR directly.
    unsafe { core::arch::x86_64::_mm_getcsr() }
}

#[test]
fn simd_block_switches_every_xmm_and_mxcsr_and_leaves_x87_alone() {
    // paddq xmm_i, xmm_i for all sixteen registers, a helper round trip in
    // the middle (push rsp), the sixteen again, then jmp self.
    let mut snippet = Vec::new();
    let all_paddq = |out: &mut Vec<u8>| {
        for xmm in 0u8..16 {
            out.push(0x66);
            if xmm >= 8 {
                out.push(0x45);
            }
            out.extend_from_slice(&[0x0f, 0xd4, 0xc0 | ((xmm & 7) << 3) | (xmm & 7)]);
        }
    };
    all_paddq(&mut snippet);
    snippet.push(0x54);
    all_paddq(&mut snippet);
    let end = snippet.len() as u64;
    snippet.extend_from_slice(&[0xeb, 0xfe]);

    let (mut cpu, mut mem, va) = setup_snippet(&snippet);
    let lanes = |xmm: u64| {
        [
            0x8123_4567_89ab_cd01u64.wrapping_mul(2 * xmm + 1),
            0x7edc_ba98_7654_32f1u64.wrapping_mul(2 * xmm + 3),
        ]
    };
    // A guest MXCSR that differs from the host's: round up, all masked.
    const GUEST_MXCSR: u32 = 0x5f80;
    // A host MXCSR that is neither the guest's nor the power-on default, so
    // a gateway that reloads a stale or default value is caught.
    let host_default = host_mxcsr();
    let host_before = host_default | 0x40;
    assert_ne!(host_before, host_default);
    assert_ne!(host_before, GUEST_MXCSR);
    let x87_pattern: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
    {
        let image = &mut cpu.context_mut().fxsave.0;
        image[24..28].copy_from_slice(&GUEST_MXCSR.to_le_bytes());
        image[32..160].copy_from_slice(&x87_pattern);
        for xmm in 0..16usize {
            let [lo, hi] = lanes(xmm as u64);
            image[160 + xmm * 16..168 + xmm * 16].copy_from_slice(&lo.to_le_bytes());
            image[168 + xmm * 16..176 + xmm * 16].copy_from_slice(&hi.to_le_bytes());
        }
    }
    let fcw_before = cpu.context().fxsave.0[..2].to_vec();
    // SAFETY: SSE is mandatory on x86_64; the value sets only DAZ over the
    // thread's own MXCSR, and the default is put back before any assertion.
    #[expect(deprecated, reason = "assembly would do no more")]
    let (exit, host_after) = unsafe {
        core::arch::x86_64::_mm_setcsr(host_before);
        let exit = cpu.step_block(&mut mem);
        let host_after = host_mxcsr();
        core::arch::x86_64::_mm_setcsr(host_default);
        (exit, host_after)
    };
    assert_eq!(exit.unwrap(), SoftCpuExit::Continue { next_rip: va + end });
    assert_eq!(
        cpu.complex_step_count(),
        1,
        "only push rsp leaves the block"
    );
    let image = &cpu.context().fxsave.0;
    for xmm in 0..16usize {
        let [lo, hi] = lanes(xmm as u64);
        assert_eq!(
            image[160 + xmm * 16..176 + xmm * 16],
            [
                lo.wrapping_mul(4).to_le_bytes(),
                hi.wrapping_mul(4).to_le_bytes()
            ]
            .concat(),
            "xmm{xmm} after two native doublings around a helper call"
        );
    }
    assert_eq!(image[24..28], GUEST_MXCSR.to_le_bytes(), "guest MXCSR");
    assert_eq!(image[32..160], x87_pattern[..], "emulated x87 image");
    assert_eq!(image[..2], fcw_before[..]);
    assert_eq!(host_after, host_before, "the host MXCSR did not survive");
}

/// #3935: every instruction the complex-step helper runs lands in the CPU's
/// shared slow-path census under its class and guest site, and the census
/// total is the helper's step count. Driven through `SoftCpu::step_block`,
/// the production block entry.
/// #3935 budget row: 64-bit `LEAVE` runs inside translated code, through the
/// block's own soft-TLB probe, so a frame epilogue costs no complex step.
/// On main every `LEAVE` was a complex step (the hottest helper class on
/// CPython after AVX in #3935's census).
#[test]
fn leave_runs_inside_translated_code_with_no_complex_step() {
    const SAVED_RBP: u64 = 0x8000_7fff_0123_4567;
    // push rbp; mov rbp, rsp; lea rsp, [rsp - 0x20]; mov [rbp], rax (a
    // distinct saved RBP); leave; jmp self. None of these writes the flags.
    let snippet = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x64, 0x24, 0xe0, 0x48, 0x89, 0x45, 0x00, 0xc9, 0xeb,
        0xfe,
    ];
    let (mut cpu, mut mem, va) = setup_snippet(&snippet);
    let rsp = cpu.context().gpr[reg::RSP];
    let flags = cpu.context().rflags | 0x8d5;
    cpu.context_mut().rflags = flags;
    cpu.context_mut().gpr[reg::RBP] = 0x1111_2222_3333_4444;
    cpu.context_mut().gpr[reg::RAX] = SAVED_RBP;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 14 },
    );
    let ctx = cpu.context();
    assert_eq!(ctx.gpr[reg::RSP], rsp, "LEAVE pops the frame RBP named");
    assert_eq!(ctx.gpr[reg::RBP], SAVED_RBP, "LEAVE loads RBP from [RBP]");
    assert_eq!(ctx.gpr[reg::RAX], SAVED_RBP);
    assert_eq!(ctx.rflags & 0x8d5, flags & 0x8d5, "LEAVE keeps the flags");
    assert_eq!(cpu.complex_step_count(), 0, "LEAVE left translated code");
}

/// A `LEAVE` whose `[RBP]` is unmapped faults whole: `#PF` names it, and RSP
/// and RBP keep their values (SDM Vol. 2A LEAVE), so it restarts cleanly.
#[test]
fn inline_leave_faults_before_moving_rsp_or_rbp() {
    let stack_va = 0x0080_0000u64;
    let (mut cpu, mut mem, va) = setup_snippet(&[0xc9, 0xeb, 0xfe]);
    let unmapped = stack_va + 8192 + 0x40;
    let rsp = stack_va + 0x800;
    cpu.context_mut().gpr[reg::RSP] = rsp;
    cpu.context_mut().gpr[reg::RBP] = unmapped;
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_USER, unmapped));
    assert_eq!(
        (
            cpu.context().rip,
            cpu.context().gpr[reg::RSP],
            cpu.context().gpr[reg::RBP]
        ),
        (va, rsp, unmapped),
        "LEAVE moved RSP or RBP before its load faulted"
    );
    assert_eq!(cpu.complex_step_count(), 0);
}

/// A saved RBP that straddles two pages loads whole through the slow path,
/// and the 16-bit `LEAVE` (`66 C9`) stays with the helper.
#[test]
fn inline_leave_reads_a_straddling_slot_and_leaves_leavew_to_the_helper() {
    const SAVED_RBP: u64 = 0xfedc_0000_89ab_0001;
    let stack_va = 0x0080_0000u64;
    let (mut cpu, mut mem, va) = setup_snippet(&[0xc9, 0xeb, 0xfe]);
    let rbp = stack_va + 4096 - 3;
    mem.write_direct(rbp, &SAVED_RBP.to_le_bytes());
    cpu.context_mut().gpr[reg::RBP] = rbp;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 1 },
    );
    assert_eq!(cpu.context().gpr[reg::RSP], rbp + 8);
    assert_eq!(cpu.context().gpr[reg::RBP], SAVED_RBP);
    assert_eq!(cpu.complex_step_count(), 0);

    // Only where it runs is checked here. `real_cpu` compares what it does.
    let (mut cpu, mut mem, va) = setup_snippet(&[0x66, 0xc9, 0xeb, 0xfe]);
    let rbp = stack_va + 0x100;
    cpu.context_mut().gpr[reg::RBP] = rbp;
    step_ok(
        &mut cpu,
        &mut mem,
        SoftCpuExit::Continue { next_rip: va + 2 },
    );
    assert_eq!(cpu.complex_step_count(), 1, "LEAVEW stays with the helper");
}

/// `ENTER` stores nothing below the frame that it makes, but it faults if nobody could. Then no register has moved.
#[test]
fn enter_faults_if_the_new_top_cannot_be_written() {
    let stack_va = 0x0080_0000u64;
    let (mut cpu, mut mem, va) = setup_snippet(&[0xc8, 0x00, 0x10, 0, 0x0f, 0x05]);
    let rsp = stack_va + 0x800;
    cpu.context_mut().gpr[reg::RSP] = rsp;
    cpu.context_mut().gpr[reg::RBP] = 0x1234;
    let top = rsp - 8 - 0x1000;
    step_ok(&mut cpu, &mut mem, pf(va, PF_ERR_WRITE | PF_ERR_USER, top));
    let ctx = cpu.context();
    assert_eq!((ctx.gpr[reg::RSP], ctx.gpr[reg::RBP]), (rsp, 0x1234));
}

/// No instruction is longer than 15 bytes, whatever stands in front of it.
#[test]
fn sixteen_bytes_are_no_instruction() {
    // As many times `66`, and then this.
    let cases: [(usize, &[u8], _); 8] = [
        (14, &[0x90], None),
        (15, &[0x90], Some(gp as fn(u64) -> _)),
        (20, &[0x90], Some(gp)),
        // `PUSH ES` was an instruction once.
        (14, &[0x06], Some(ud)),
        (15, &[0x06], Some(gp)),
        // `add qword ptr [rax + rcx*4 + 1], 1`, with prefixes that all differ. Each may be there once.
        (
            1,
            &[0x2e, 0x48, 0x81, 0x84, 0x88, 1, 0, 0, 0, 1, 0, 0, 0],
            None,
        ),
        (
            1,
            &[
                0x2e, 0x67, 0xf0, 0x48, 0x81, 0x84, 0x88, 1, 0, 0, 0, 1, 0, 0, 0,
            ],
            Some(gp),
        ),
        (
            1,
            &[
                0xf2, 0x67, 0xf3, 0x48, 0x81, 0x84, 0x88, 1, 0, 0, 0, 1, 0, 0, 0,
            ],
            Some(gp),
        ),
    ];
    for (prefixes, rest, expected) in cases {
        let code = [&vec![0x66; prefixes], rest, &[0x0f, 0x05]].concat();
        let (mut cpu, mut mem, va) = setup_snippet(&code);
        cpu.context_mut().gpr[reg::RAX] = 0x0080_0000;
        cpu.context_mut().gpr[reg::RCX] = 0;
        let end = va + (prefixes + rest.len()) as u64;
        let done = SoftCpuExit::Syscall {
            rip: end,
            next_rip: end + 2,
        };
        step_ok(&mut cpu, &mut mem, expected.map_or(done, |fault| fault(va)));
    }
}

/// What is no instruction has a length as well, and with a sixteenth byte it is `#GP`. So it is on a Ryzen 9 7950X3D.
#[test]
fn what_is_no_instruction_can_be_too_long_as_well() {
    let cases: [&[u8]; 6] = [
        // `BLENDPS XMM0, XMM1, 1` and `PSRLDQ XMM1, 1`, without the `66` that they need.
        &[0x0f, 0x3a, 0x0c, 0xc1, 1],
        &[0x0f, 0x73, 0xd9, 1],
        &[0x48, 0x0f, 0x3a, 0x0c, 0xc1, 1],
        // There is nothing with these opcodes, but the length of all their neighbours is the same.
        &[0x0f, 0x3a, 0x00, 0xc1, 1],
        &[0x0f, 0x3a, 0x00, 0x84, 0x88, 1, 0, 0, 0, 1],
        &[0x0f, 0x38, 0x0c, 0x44, 0x88, 1],
    ];
    for rest in cases {
        for (len, fault) in [
            (rest.len(), ud as fn(u64) -> _),
            (15, ud),
            (16, gp),
            (17, gp),
        ] {
            let code = [&vec![0x2e; len - rest.len()], rest].concat();
            let (mut cpu, mut mem, va) = setup_snippet(&code);
            let exit = cpu.step_block(&mut mem).unwrap();
            assert_eq!(exit, fault(va), "{code:02x?}");
        }
    }
}

/// With `LOCK`, a control or debug register is `#UD`. But the length comes first: a sixteenth byte is `#GP`, as on a Ryzen 9
/// 7950X3D. Where that takes `LOCK MOV CR0` for `CR8`, this CPU is one of Intel's.
#[test]
fn a_locked_control_register_can_be_too_long_as_well() {
    for op in [
        [0x0f, 0x20, 0xc0],
        [0x0f, 0x22, 0xc0],
        [0x0f, 0x20, 0xd8],
        [0x0f, 0x22, 0xd8],
        [0x0f, 0x20, 0xc8],
        [0x0f, 0x21, 0xc0],
        [0x0f, 0x23, 0xc0],
    ] {
        for others in [0xf0, 0x66, 0x2e] {
            for (prefixes, fault) in [(1, ud as fn(u64) -> _), (12, ud), (13, gp), (17, gp)] {
                let mut code = vec![others; prefixes];
                code[0] = 0xf0;
                code.extend(op);
                let (mut cpu, mut mem, va) = setup_snippet(&code);
                let exit = cpu.step_block(&mut mem).unwrap();
                assert_eq!(exit, fault(va), "{code:02x?}");
            }
        }
    }
}

/// A `REX` counts only right in front of the opcode. Before another prefix it does nothing, but it's one of the 15 bytes.
#[test]
fn a_rex_that_does_nothing_makes_it_longer() {
    let cases: [(&[u8], usize, &[u8], _); 9] = [
        (&[0x48], 13, &[0x89, 0xc0], None),
        (&[0x48], 14, &[0x89, 0xc0], Some(gp as fn(u64) -> _)),
        (&[0x48, 0x2e], 6, &[0x48, 0x89, 0xc0], None),
        (&[0x48, 0x2e], 7, &[0x89, 0xc0], Some(gp)),
        (&[0x2e, 0x48], 7, &[0x89, 0xc0], Some(gp)),
        // `PUSH ES`.
        (&[0x40], 14, &[0x06], Some(ud)),
        (&[0x40], 15, &[0x06], Some(gp)),
        (&[0x40, 0x2e], 7, &[0x06], Some(ud)),
        (&[0x2e, 0x40], 8, &[0x06], Some(gp)),
    ];
    for (prefixes, times, rest, expected) in cases {
        let code = [&prefixes.repeat(times), rest].concat();
        let (mut cpu, mut mem, va) = setup_snippet(&[&code[..], &[0x0f, 0x05]].concat());
        let rip = va + code.len() as u64;
        let done = SoftCpuExit::Syscall {
            rip,
            next_rip: rip + 2,
        };
        let exit = cpu.step_block(&mut mem).unwrap();
        assert_eq!(
            exit,
            expected.map_or(done, |fault| fault(va)),
            "{code:02x?}"
        );
    }
}

/// `PUSH ES` was an instruction once. In 64-bit mode the CPU knows from this one byte that it isn't any more. So it doesn't
/// look at the next page, which isn't there.
#[test]
fn an_opcode_that_is_gone_needs_no_second_byte() {
    let mut code = vec![0x90; 4096];
    code[4095] = 0x06;
    let (mut cpu, mut mem, va) = setup_snippet(&code);
    cpu.context_mut().rip = va + 4095;
    step_ok(&mut cpu, &mut mem, ud(va + 4095));
}

/// A block keeps more than its code: for each instruction that a helper runs, what the helper must know. Whoever asks what a
/// cache weighs must see that. All other instructions are only code once they are translated, and weigh nothing beside it.
#[test]
fn the_census_sees_more_than_the_code() {
    const NOP: &[u8] = &[0x90];
    const POPCNT: &[u8] = &[0xf3, 0x0f, 0xb8, 0xc0]; // popcnt eax, eax
    let weight = |insn: &[u8], times: usize| {
        let mut code = insn.repeat(times);
        let end = code.len() as u64;
        code.extend([0x0f, 0x05]);
        let (mut cpu, mut mem, va) = setup_snippet(&code);
        let done = SoftCpuExit::Syscall {
            rip: va + end,
            next_rip: va + end + 2,
        };
        step_ok(&mut cpu, &mut mem, done);
        let census = cpu.code_residency();
        assert_eq!((census.blocks, census.peak_beside), (1, census.beside));
        census.beside
    };
    assert_eq!(weight(NOP, 60), weight(NOP, 1));
    let each = size_of::<iced_x86::Instruction>();
    assert!(weight(POPCNT, 60) >= weight(POPCNT, 1) + 59 * each);
}

/// Translated code needs R14 and R15 for itself, and RSP is the host's own. So another register stands in for each of them, and
/// here that is about its lowest byte.
#[test]
fn a_byte_of_a_register_that_the_engine_needs() {
    for (name, code, to, from) in [
        ("ADD SPL, AL", [0x40, 0x00, 0xc4], reg::RSP, reg::RAX),
        ("ADD R14B, AL", [0x41, 0x00, 0xc6], 14, reg::RAX),
        ("ADD R15B, AL", [0x41, 0x00, 0xc7], 15, reg::RAX),
        ("ADD AL, SPL", [0x40, 0x00, 0xe0], reg::RAX, reg::RSP),
        ("ADD AL, R14B", [0x44, 0x00, 0xf0], reg::RAX, 14),
        ("ADD R15B, R14B", [0x45, 0x00, 0xf7], 15, 14),
    ] {
        let (mut cpu, mut mem, va) = setup_snippet(&code);
        cpu.max_block_insns = 1;
        let ctx = cpu.context_mut();
        // Each has a byte of its own, eight times.
        ctx.gpr = std::array::from_fn(|i| 0x0101_0101_0101_0101 * (0xf0 - 7 * i as u64));
        let mut wanted = ctx.gpr;
        let sum = (wanted[to] & 0xff) + (wanted[from] & 0xff);
        wanted[to] = wanted[to] & !0xff | sum & 0xff;
        let next_rip = va + code.len() as u64;
        step_ok(&mut cpu, &mut mem, SoftCpuExit::Continue { next_rip });
        let ctx = cpu.context();
        assert_eq!(ctx.gpr, wanted, "it isn't what the CPU does: {name}");
        assert_eq!(
            ctx.rflags & 1,
            sum >> 8,
            "it isn't what the CPU does: {name}, carry"
        );
    }
}
