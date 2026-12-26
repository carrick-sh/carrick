//! VM-free SDM privileged-instruction and CPL0 `SoftMachine` boot witnesses (`carrick-sh/carrick#668`).

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![expect(
    clippy::disallowed_methods,
    clippy::little_endian_bytes,
    reason = "imported from main at 0dca8939e7: 1.7c"
)]

use std::sync::atomic::{AtomicU64, Ordering};

use carrick_soft_x86::{
    CpuidAuthority, CpuidRegs, DEFAULT_IA32_APIC_BASE, DEFAULT_IA32_PAT, DescriptorTablePtr,
    EFER_LMA, EFER_LME, EFER_NXE, EFER_SCE, ExtentRecord, ExtentTable, FrameGpa, GuestCpuidView,
    LinearPlacement, MSR_IA32_APIC_BASE, MSR_IA32_CSTAR, MSR_IA32_EFER, MSR_IA32_FMASK,
    MSR_IA32_FS_BASE, MSR_IA32_GS_BASE, MSR_IA32_KERNEL_GS_BASE, MSR_IA32_LSTAR,
    MSR_IA32_MISC_ENABLE, MSR_IA32_PAT, MSR_IA32_STAR, MSR_IA32_TSC, MSR_IA32_TSC_DEADLINE,
    MmioHoles, MsrCapabilities, MsrError, MsrFile, MsrIndex, OwnerGeneration, RootGpa,
    SOFT_TLB_OFFSET_MASK, SOFT_TLB_PAGE_MASK, SOFT_TLB_PAGE_SIZE, Selector, SoftAccessKind,
    SoftCpu, SoftCpuContext, SoftCpuExit, SoftMachine, SoftMachineExit, SoftMmuMemory, SoftSegment,
    X86Exception, reg, translate_va,
};

const fn regs(eax: u32, ebx: u32, ecx: u32, edx: u32) -> CpuidRegs {
    CpuidRegs { eax, ebx, ecx, edx }
}

/// No segment, the kernel's code and data, a program's data and code: 64-bit, flat, and accessed already.
const GDT: [u64; 5] = [
    0,
    0x0020_9b00_0000_0000,
    0x0000_9300_0000_0000,
    0x0000_f300_0000_0000,
    0x0020_fb00_0000_0000,
];
/// SYSCALL takes selectors 8 and 16 from it, and SYSRET 0x1b and 0x23.
const STAR: u64 = 0x0013_0008_0000_0000;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_NX: u64 = 1 << 63;
const PTE_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const NON_CANON: u64 = 0x0000_8000_0000_0000;
const CODE_VA: u64 = 0xffff_8000_0010_0000;
const USER_CODE_VA: u64 = 0x0000_0000_0040_0000;
const DATA_VA: u64 = 0xffff_8000_0020_0000;
const STACK_VA: u64 = 0xffff_8000_0030_0000;

#[derive(Clone, Copy)]
struct Perms(u8);
impl Perms {
    const fn new(r: bool, w: bool, x: bool, u: bool) -> Self {
        Self((r as u8) | ((w as u8) << 1) | ((x as u8) << 2) | ((u as u8) << 3))
    }
    const USER_RW: Self = Self::new(true, true, false, true);
    const USER_RX: Self = Self::new(true, false, true, true);
    const KERNEL_RW: Self = Self::new(true, true, false, false);
    const KERNEL_RX: Self = Self::new(true, false, true, false);
}

struct Cpl0TestMemory {
    _backing: Vec<AtomicU64>,
    placement: LinearPlacement,
    extents: ExtentTable,
    next_gpa: u64,
}

impl Cpl0TestMemory {
    const POOL_BYTES: u64 = 32 * 1024 * 1024;
    const GEN: OwnerGeneration = OwnerGeneration::FIRST;
    const ROOT_GPA: u64 = 0;

    fn new() -> Self {
        let words = ((Self::POOL_BYTES + SOFT_TLB_PAGE_SIZE) as usize) / 8;
        let mut backing = Vec::with_capacity(words);
        backing.resize_with(words, || AtomicU64::new(0));
        let aligned = (backing.as_ptr() as usize + (SOFT_TLB_OFFSET_MASK as usize))
            & !(SOFT_TLB_OFFSET_MASK as usize);
        // SAFETY: `backing` owns `POOL_BYTES` initialized bytes starting at `aligned`
        // without resizing while each test runs a single vCPU serially.
        let placement =
            unsafe { LinearPlacement::new(aligned, Self::POOL_BYTES, MmioHoles::empty()) }.unwrap();
        let mut extents = ExtentTable::new();
        let rec = ExtentRecord::new(FrameGpa::new(0), Self::POOL_BYTES, Self::GEN);
        assert!(extents.install(rec));
        let root = RootGpa::page_aligned(FrameGpa::new(Self::ROOT_GPA)).unwrap();
        extents.set_root_generation(root, Self::GEN);
        Self {
            _backing: backing,
            placement,
            extents,
            next_gpa: SOFT_TLB_PAGE_SIZE,
        }
    }

    fn register_root(&mut self, root_gpa: u64) {
        let root = RootGpa::page_aligned(FrameGpa::new(root_gpa)).unwrap();
        self.extents.set_root_generation(root, Self::GEN);
    }

    fn alloc_frame(&mut self) -> FrameGpa {
        let gpa = self.next_gpa;
        self.next_gpa += SOFT_TLB_PAGE_SIZE;
        assert!(self.next_gpa <= Self::POOL_BYTES, "test pool exhausted");
        FrameGpa::new(gpa)
    }

    fn word_ref(&self, gpa: u64) -> &AtomicU64 {
        let addr = self.placement.base_host_addr() + (gpa as usize);
        // SAFETY: `gpa` is 8-byte aligned inside `[0, POOL_BYTES)`.
        unsafe { &*(addr as *const AtomicU64) }
    }

    fn write_gpa(&mut self, gpa: u64, src: &[u8]) {
        // Both CPUs are parked, so it doesn't matter that this comes before the bytes.
        let last = gpa + (src.len() as u64).max(1) - 1;
        for page in (gpa & SOFT_TLB_PAGE_MASK..=last).step_by(4096) {
            let _ = (self.extents).invalidate_host_written_page(FrameGpa::new(page), Self::GEN);
        }
        assert!((gpa as usize) + src.len() <= Self::POOL_BYTES as usize);
        let dst = (self.placement.base_host_addr() + gpa as usize) as *mut u8;
        // SAFETY: `[gpa, gpa + src.len())` lies inside `[0, POOL_BYTES)`.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    }

    fn read_gpa(&self, gpa: u64, len: usize) -> Vec<u8> {
        assert!((gpa as usize) + len <= Self::POOL_BYTES as usize);
        let src = (self.placement.base_host_addr() + gpa as usize) as *const u8;
        let mut out = vec![0u8; len];
        // SAFETY: `[gpa, gpa + len)` lies inside `[0, POOL_BYTES)`.
        unsafe { std::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), len) };
        out
    }

    fn read_u64(&self, gpa: u64) -> u64 {
        u64::from_le_bytes(self.read_gpa(gpa, 8).try_into().unwrap())
    }

    fn ensure_child_in_root(&mut self, table_gpa: u64, idx: usize) -> u64 {
        let slot = table_gpa + (idx as u64) * 8;
        let cur = self.word_ref(slot).load(Ordering::Relaxed);
        if (cur & PTE_PRESENT) != 0 {
            return cur & PTE_ADDR_MASK;
        }
        let child = self.alloc_frame().raw();
        self.word_ref(slot).store(
            child | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
            Ordering::Relaxed,
        );
        child
    }

    fn map_at_root(&mut self, root_gpa: u64, va: u64, frame: FrameGpa, p: Perms) {
        let va_page = va & SOFT_TLB_PAGE_MASK;
        let mut tbl = root_gpa;
        for shift in [39, 30, 21] {
            tbl = self.ensure_child_in_root(tbl, ((va_page >> shift) & 0x1ff) as usize);
        }
        let w = if (p.0 & 2) != 0 { PTE_WRITABLE } else { 0 };
        let u = if (p.0 & 8) != 0 { PTE_USER } else { 0 };
        let nx = if (p.0 & 4) == 0 { PTE_NX } else { 0 };
        let pte = (frame.raw() & PTE_ADDR_MASK) | PTE_PRESENT | w | u | nx;
        self.word_ref(tbl + ((va_page >> 12) & 0x1ff) * 8)
            .store(pte, Ordering::Relaxed);
    }

    fn map_page(&mut self, va: u64, p: Perms) -> FrameGpa {
        let f = self.alloc_frame();
        self.map_at_root(Self::ROOT_GPA, va, f, p);
        f
    }
}

// SAFETY: `Cpl0TestMemory` pairs `placement` with its single private `extents` domain.
unsafe impl SoftMmuMemory for Cpl0TestMemory {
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

fn gp(rip: u64, code: u32) -> X86Exception {
    X86Exception::general_protection(rip, code)
}
fn ud(rip: u64) -> X86Exception {
    X86Exception::invalid_opcode(rip)
}
fn ss(rip: u64, code: u32) -> X86Exception {
    X86Exception::stack_segment_fault(rip, code)
}
fn np(rip: u64, code: u32) -> X86Exception {
    X86Exception::segment_not_present(rip, code)
}
fn pf(rip: u64, code: u32, cr2: u64) -> X86Exception {
    X86Exception::page_fault(rip, code, cr2)
}

fn setup_cpl0_cpu(
    code: &[u8],
    cpuid: Box<dyn CpuidAuthority>,
) -> (SoftCpu, Cpl0TestMemory, FrameGpa) {
    let mut mem = Cpl0TestMemory::new();
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    mem.write_gpa(code_frame.raw(), code);
    let data_frame = mem.map_page(DATA_VA, Perms::KERNEL_RW);
    let _stack = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    let mut cpu = SoftCpu::with_cpuid_view(mem.extents(), cpuid).unwrap();
    enter_cpl0(cpu.context_mut(), CODE_VA);
    cpu.context_mut().gpr[reg::RSP] = STACK_VA + 0x800;
    (cpu, mem, data_frame)
}

fn enter_cpl0(ctx: &mut SoftCpuContext, rip: u64) {
    ctx.halted = false;
    ctx.set_cpl(0);
    ctx.cs = SoftSegment::kernel_code64(0x08);
    ctx.ss = SoftSegment::kernel_data(0x10);
    ctx.rip = rip;
}

fn enter_cpl3(ctx: &mut SoftCpuContext, rip: u64) {
    ctx.halted = false;
    ctx.set_cpl(3);
    ctx.cs = SoftSegment::user_code64(0x23);
    ctx.ss = SoftSegment::user_data(0x1b);
    ctx.rip = rip;
}

fn step_ok(cpu: &mut SoftCpu, mem: &mut Cpl0TestMemory, next_rip: u64) {
    let exit = cpu.step_block(mem).unwrap();
    assert_eq!(exit, SoftCpuExit::Continue { next_rip });
}

fn step_exc(cpu: &mut SoftCpu, mem: &mut Cpl0TestMemory, exc: X86Exception) {
    assert_eq!(cpu.step_block(mem).unwrap(), SoftCpuExit::Exception(exc));
}

fn step_rax_gp(cpu: &mut SoftCpu, mem: &mut Cpl0TestMemory, rip: u64, rax: u64, err: u32) {
    cpu.context_mut().rip = rip;
    cpu.context_mut().gpr[reg::RAX] = rax;
    step_exc(cpu, mem, gp(rip, err));
}

fn read_ok(cpu: &mut SoftCpu, mem: &mut Cpl0TestMemory, va: u64) {
    let _ = translate_va(cpu.context_mut(), mem, va, SoftAccessKind::Read).unwrap();
}

fn assert_cpl3_exc(insn: &[u8], rcx: u64, exc: X86Exception) {
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(insn, Box::new(GuestCpuidView::default()));
    let user_code = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user_code.raw(), insn);
    enter_cpl3(cpu.context_mut(), USER_CODE_VA);
    cpu.context_mut().gpr[reg::RCX] = rcx;
    step_exc(&mut cpu, &mut mem, exc);
}

#[test]
fn msr_file_and_rdmsr_wrmsr_enforce_sdm_semantics_and_gp_ud_paths() {
    let (mut msrs, caps, cr0_pg) = (MsrFile::new(), MsrCapabilities::default(), 0x8005_0033u64);
    let (rd_gp, wr_gp) = (
        Err(MsrError::GeneralProtection),
        Err(MsrError::GeneralProtection),
    );

    assert_eq!(
        msrs.read(MSR_IA32_APIC_BASE, caps),
        Ok(DEFAULT_IA32_APIC_BASE)
    );
    assert_eq!(msrs.read(MSR_IA32_PAT, caps), Ok(DEFAULT_IA32_PAT));
    assert_eq!(msrs.read(MSR_IA32_TSC_DEADLINE, caps), rd_gp);
    assert_eq!(msrs.read(MsrIndex::new(0xdead_beef), caps), rd_gp);

    let bad_msrs = [
        (MSR_IA32_LSTAR, NON_CANON),
        (MSR_IA32_CSTAR, NON_CANON),
        (MSR_IA32_FS_BASE, NON_CANON),
        (MSR_IA32_GS_BASE, NON_CANON),
        (MSR_IA32_KERNEL_GS_BASE, NON_CANON),
        (MSR_IA32_FMASK, 1u64 << 32),
        (MSR_IA32_PAT, 0x0007_0406_0007_0402),
        (MSR_IA32_PAT, 0x0007_0406_0007_0408),
        (MSR_IA32_APIC_BASE, DEFAULT_IA32_APIC_BASE | 1),
        (MSR_IA32_APIC_BASE, DEFAULT_IA32_APIC_BASE | (1 << 9)),
        (MSR_IA32_APIC_BASE, DEFAULT_IA32_APIC_BASE | (1 << 10)),
        (MSR_IA32_APIC_BASE, (1u64 << 48) | 0x900),
        (MSR_IA32_MISC_ENABLE, 1u64 << 39),
        (MSR_IA32_EFER, EFER_SCE | EFER_NXE),
        (MSR_IA32_EFER, 1u64 << 63),
        (MsrIndex::new(0x9999), 0),
    ];
    for (idx, bad) in bad_msrs {
        let before = msrs.clone();
        assert_eq!(msrs.write(idx, bad, cr0_pg, caps), wr_gp);
        assert_eq!(msrs, before);
    }

    let eff = msrs
        .write(MSR_IA32_EFER, EFER_SCE | EFER_LME, cr0_pg, caps)
        .unwrap();
    assert!(eff.flush_tlb && msrs.efer() == (EFER_SCE | EFER_LME | EFER_LMA));
    assert!(
        msrs.write(MSR_IA32_PAT, 0x0000_0104_0506_0700, cr0_pg, caps)
            .unwrap()
            .flush_tlb
    );

    for insn in [b"\xf0\x0f\x30".as_slice(), b"\xf0\x0f\x32"] {
        assert_cpl3_exc(insn, 0, ud(USER_CODE_VA));
    }
    for insn in [b"\x0f\x30".as_slice(), b"\x0f\x32"] {
        assert_cpl3_exc(insn, u64::from(MSR_IA32_STAR.raw()), gp(USER_CODE_VA, 0));
    }

    let (mut cpu, mut mem, _) =
        setup_cpl0_cpu(b"\x0f\x30\x0f\x32", Box::new(GuestCpuidView::default()));
    let set_gp = Err(MsrError::GeneralProtection);
    assert_eq!(cpu.context_mut().set_fs_base(NON_CANON), set_gp);
    assert_eq!(cpu.context_mut().set_gs_base(NON_CANON), set_gp);
    assert_eq!(cpu.context_mut().set_kernel_gs_base(NON_CANON), set_gp);
    assert_eq!(
        cpu.context_mut().set_efer(EFER_SCE | EFER_NXE, caps),
        set_gp
    );
    read_ok(&mut cpu, &mut mem, DATA_VA);
    read_ok(&mut cpu, &mut mem, DATA_VA);
    assert_eq!(cpu.context().tlb_stats().hits, 1);

    let ctx = cpu.context_mut();
    ctx.gpr[reg::RCX] = u64::from(MSR_IA32_TSC_DEADLINE.raw());
    step_ok(&mut cpu, &mut mem, CODE_VA + 2);
    step_ok(&mut cpu, &mut mem, CODE_VA + 4);

    let ctx = cpu.context_mut();
    ctx.rip = CODE_VA;
    ctx.gpr[reg::RCX] = 0xffff_ffff_0000_0000 | u64::from(MSR_IA32_STAR.raw());
    ctx.gpr[reg::RAX] = 0xaaaa_bbbb_89ab_cdef;
    ctx.gpr[reg::RDX] = 0xcccc_dddd_0123_4567;
    step_ok(&mut cpu, &mut mem, CODE_VA + 2);
    cpu.context_mut().gpr[reg::RAX] = u64::MAX;
    cpu.context_mut().gpr[reg::RDX] = u64::MAX;
    step_ok(&mut cpu, &mut mem, CODE_VA + 4);
    assert_eq!(
        (cpu.context().gpr[reg::RAX], cpu.context().gpr[reg::RDX]),
        (0x89ab_cdef, 0x0123_4567)
    );

    let (mut dl_cpu, mut dl_mem, _) =
        setup_cpl0_cpu(b"\x0f\x30\x0f\x32", Box::new(GuestCpuidView::default()));
    dl_cpu.context_mut().lapic_mmio_write(
        carrick_soft_x86::LAPIC_LVT_TIMER_OFFSET,
        &(carrick_soft_x86::LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    dl_cpu.context_mut().gpr[reg::RCX] = u64::from(MSR_IA32_TSC_DEADLINE.raw());
    dl_cpu.context_mut().gpr[reg::RAX] = 0xdead_beef;
    dl_cpu.context_mut().gpr[reg::RDX] = 0x0000_0012;
    step_ok(&mut dl_cpu, &mut dl_mem, CODE_VA + 2);
    step_ok(&mut dl_cpu, &mut dl_mem, CODE_VA + 4);
    assert_eq!(
        (
            dl_cpu.context().gpr[reg::RAX],
            dl_cpu.context().gpr[reg::RDX]
        ),
        (0xdead_beef, 0x0000_0012)
    );

    cpu.context_mut().gpr[reg::RCX] = u64::from(MSR_IA32_LSTAR.raw());
    cpu.context_mut().gpr[reg::RDX] = 0x0000_8000;
    step_rax_gp(&mut cpu, &mut mem, CODE_VA, 0, 0);
    assert_eq!(cpu.context().msrs().lstar(), 0);

    let ctx = cpu.context_mut();
    (ctx.rip, ctx.gpr[reg::RCX]) = (CODE_VA, u64::from(MSR_IA32_PAT.raw()));
    (ctx.gpr[reg::RAX], ctx.gpr[reg::RDX]) = (0x0007_0400, 0x0007_0406);
    step_ok(&mut cpu, &mut mem, CODE_VA + 2);
    cpu.context_mut().reset_tlb_stats();
    read_ok(&mut cpu, &mut mem, DATA_VA);
    assert_eq!(cpu.context().tlb_stats().misses, 1);
}

#[test]
fn mov_cr_and_mov_dr_enforce_sdm_semantics_tlb_flushes_and_fault_ordering() {
    let ud_ops: [&[u8]; 8] = [
        b"\x0f\x20\xc8",
        b"\x0f\x22\xe8",
        b"\x0f\x20\xf0",
        b"\x0f\x22\xf8",
        b"\x44\x0f\x20\xc8",
        b"\xf0\x0f\x20\xc0",
        b"\x44\x0f\x21\xc0",
        b"\xf0\x0f\x23\xc0",
    ];
    for bytes in ud_ops {
        assert_cpl3_exc(bytes, 0, ud(USER_CODE_VA));
    }
    for bytes in [
        b"\x0f\x20\xc0".as_slice(),
        b"\x0f\x22\xd0",
        b"\x0f\x20\xd8",
        b"\x0f\x22\xe0",
        b"\x44\x0f\x20\xc0",
    ] {
        assert_cpl3_exc(bytes, 0, gp(USER_CODE_VA, 0));
    }

    let (mut cpu, mut mem, _) = setup_cpl0_cpu(
        &[0x0F, 0x22, 0xC0, 0x0F, 0x20, 0xC0],
        Box::new(GuestCpuidView::default().with_apic_id(0)),
    );
    for bad_cr0 in [
        0x8005_0033 | (1u64 << 32),
        0x8005_0032,
        0x8005_0033 | (1u64 << 29),
        0x0005_0033,
    ] {
        step_rax_gp(&mut cpu, &mut mem, CODE_VA, bad_cr0, 0);
    }
    cpu.context_mut().rip = CODE_VA;
    cpu.context_mut().gpr[reg::RAX] = (0x8001_0033 & !(1 << 4)) | (1 << 6);
    step_ok(&mut cpu, &mut mem, CODE_VA + 3);
    cpu.context_mut().gpr[reg::RAX] = 0;
    step_ok(&mut cpu, &mut mem, CODE_VA + 6);
    assert_eq!(cpu.context().gpr[reg::RAX], 0x8001_0033);

    let view = GuestCpuidView::default().with_max_phy_addr(40);
    let code = [
        0x0F, 0x22, 0xD0, 0x0F, 0x20, 0xD0, 0x44, 0x0F, 0x22, 0xC0, 0x44, 0x0F, 0x20, 0xC0, 0x0F,
        0x22, 0xE0, 0x0F, 0x22, 0xD8, 0x0F, 0x20, 0xD8, 0x0F, 0x31,
    ];
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(&code, Box::new(view));
    cpu.context_mut().gpr[reg::RAX] = 0xdead_beef_cafe_babe;
    step_ok(&mut cpu, &mut mem, CODE_VA + 3);
    cpu.context_mut().gpr[reg::RAX] = 0;
    step_ok(&mut cpu, &mut mem, CODE_VA + 6);
    assert_eq!(cpu.context().gpr[reg::RAX], 0xdead_beef_cafe_babe);

    step_rax_gp(&mut cpu, &mut mem, CODE_VA + 6, 16, 0);
    cpu.context_mut().gpr[reg::RAX] = 12;
    step_ok(&mut cpu, &mut mem, CODE_VA + 10);
    cpu.context_mut().gpr[reg::RAX] = 0;
    step_ok(&mut cpu, &mut mem, CODE_VA + 14);
    assert_eq!(cpu.context().gpr[reg::RAX], 12);

    for bad_cr4 in [
        0x0034_06f0u64 | 1,
        0x0034_06f0u64 | 2,
        0x0034_06d0u64,
        0x0034_16f0u64,
        1u64 << 22,
    ] {
        step_rax_gp(&mut cpu, &mut mem, CODE_VA + 14, bad_cr4, 0);
    }
    cpu.context_mut().cr3 = 1;
    step_rax_gp(&mut cpu, &mut mem, CODE_VA + 14, 0x0036_06f0, 0);
    cpu.context_mut().cr3 = 0;
    cpu.context_mut().rip = CODE_VA + 14;
    step_rax_gp(&mut cpu, &mut mem, CODE_VA + 14, 0x0036_06f4, 0); // PCID is absent
    cpu.context_mut().rip = CODE_VA + 14;
    cpu.context_mut().gpr[reg::RAX] = 0x0034_06f4;
    step_ok(&mut cpu, &mut mem, CODE_VA + 17);

    step_rax_gp(&mut cpu, &mut mem, CODE_VA + 17, 1u64 << 40, 0);
    read_ok(&mut cpu, &mut mem, DATA_VA);
    cpu.context_mut().rip = CODE_VA + 17;
    step_rax_gp(&mut cpu, &mut mem, CODE_VA + 17, (1u64 << 63) | 0x0007, 0);
    cpu.context_mut().rip = CODE_VA + 17;
    cpu.context_mut().gpr[reg::RAX] = 0;
    step_ok(&mut cpu, &mut mem, CODE_VA + 20);
    step_ok(&mut cpu, &mut mem, CODE_VA + 23);
    assert_eq!(cpu.context().gpr[reg::RAX], 0);
    cpu.context_mut().reset_tlb_stats();
    read_ok(&mut cpu, &mut mem, DATA_VA);
    assert_eq!(cpu.context().tlb_stats().misses, 1);

    step_ok(&mut cpu, &mut mem, CODE_VA + 25);
    let user_rdtsc = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user_rdtsc.raw(), &[0x0F, 0x31]);
    enter_cpl3(cpu.context_mut(), USER_CODE_VA);
    step_exc(&mut cpu, &mut mem, gp(USER_CODE_VA, 0));

    let dr_code = [
        0x0F, 0x23, 0xE0, 0x0F, 0x21, 0xF0, 0x0F, 0x23, 0xF8, 0x0F, 0x23, 0xC0,
    ];
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(&dr_code, Box::new(GuestCpuidView::default()));
    let user_dr4 = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user_dr4.raw(), &[0x0F, 0x21, 0xE0]);
    cpu.context_mut().cr4 |= 1 << 3;
    enter_cpl3(cpu.context_mut(), USER_CODE_VA);
    step_exc(&mut cpu, &mut mem, ud(USER_CODE_VA));
    cpu.context_mut().cr4 &= !(1 << 3);
    cpu.context_mut().rip = USER_CODE_VA;
    step_exc(&mut cpu, &mut mem, gp(USER_CODE_VA, 0));

    enter_cpl0(cpu.context_mut(), CODE_VA);
    step_rax_gp(&mut cpu, &mut mem, CODE_VA, 1u64 << 32, 0);
    cpu.context_mut().rip = CODE_VA;
    cpu.context_mut().gpr[reg::RAX] = 0x0000_0005;
    step_ok(&mut cpu, &mut mem, CODE_VA + 3);
    step_ok(&mut cpu, &mut mem, CODE_VA + 6);
    assert_eq!(cpu.context().gpr[reg::RAX], 0xffff_0ff5);

    cpu.context_mut().gpr[reg::RAX] = 1 << 13;
    step_ok(&mut cpu, &mut mem, CODE_VA + 9);
    cpu.context_mut().gpr[reg::RAX] = 0x1234_5678;
    step_exc(&mut cpu, &mut mem, X86Exception::debug(CODE_VA + 9));
    assert_ne!(cpu.context().dr[6] & (1 << 13), 0);
    assert_eq!(cpu.context().dr[7] & (1 << 13), 0);
    assert_eq!(cpu.context().dr[0], 0);
}

fn tss64(base: u64, limit: u32, typ: u8, s: bool, p: bool, rsvd: u8) -> [u8; 16] {
    let low = u64::from(limit & 0xffff)
        | ((base & 0xffff) << 16)
        | (((base >> 16) & 0xff) << 32)
        | (u64::from(typ & 0xf) << 40)
        | (u64::from(s) << 44)
        | (u64::from(p) << 47)
        | (u64::from((limit >> 16) & 0xf) << 48)
        | (((base >> 24) & 0xff) << 56);
    let high = (base >> 32) | (u64::from(rsvd) << 40);
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&low.to_le_bytes());
    out[8..16].copy_from_slice(&high.to_le_bytes());
    out
}

fn write_dt_ptr(mem: &mut Cpl0TestMemory, gpa: u64, limit: u16, base: u64) {
    let mut ptr = [0u8; 10];
    ptr[0..2].copy_from_slice(&limit.to_le_bytes());
    ptr[2..10].copy_from_slice(&base.to_le_bytes());
    mem.write_gpa(gpa, &ptr);
}

#[test]
fn lgdt_lidt_ltr_and_swapgs_enforce_descriptor_and_gs_semantics() {
    let code = [
        0x66, 0x0F, 0x01, 0x17, 0x0F, 0x01, 0x1F, 0x0F, 0x00, 0xD8, 0x48, 0x0F, 0x00, 0xC8, 0x0F,
        0x01, 0xF8, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00,
    ];
    let (mut cpu, mut mem, data_frame) = setup_cpl0_cpu(&code, Box::new(GuestCpuidView::default()));

    write_dt_ptr(&mut mem, data_frame.raw(), 0x3f, NON_CANON);
    cpu.context_mut().gpr[reg::RDI] = DATA_VA;
    step_exc(&mut cpu, &mut mem, gp(CODE_VA, 0));
    assert_eq!(cpu.context().gdtr, DescriptorTablePtr::new(0, 0));

    cpu.context_mut().rip = CODE_VA + 4;
    cpu.context_mut().gpr[reg::RDI] = 0x1234_5000;
    step_exc(&mut cpu, &mut mem, pf(CODE_VA + 4, 0, 0x1234_5000));

    let (gdt_va, idt_va) = (DATA_VA + 0x100, DATA_VA + 0x200);
    write_dt_ptr(&mut mem, data_frame.raw(), 0x37, gdt_va);
    write_dt_ptr(&mut mem, data_frame.raw() + 0x20, 0x0fff, idt_va);
    cpu.context_mut().rip = CODE_VA;
    cpu.context_mut().gpr[reg::RDI] = DATA_VA;
    step_ok(&mut cpu, &mut mem, CODE_VA + 4);
    assert_eq!(cpu.context().gdtr, DescriptorTablePtr::new(0x37, gdt_va));
    cpu.context_mut().gpr[reg::RDI] = DATA_VA + 0x20;
    step_ok(&mut cpu, &mut mem, CODE_VA + 7);
    assert_eq!(cpu.context().idtr, DescriptorTablePtr::new(0x0fff, idt_va));

    for (sel, err) in [(0u16, 0u32), (3, 0), (4, 4), (0x1c, 0x1c), (0x30, 0x30)] {
        step_rax_gp(&mut cpu, &mut mem, CODE_VA + 7, u64::from(sel), err);
    }

    let (desc_off, tss_base, gp28) = (0x128u64, DATA_VA + 0x400, gp(CODE_VA + 7, 0x28));
    let bad_tss_cases = [
        (tss64(tss_base, 0x67, 0x9, true, true, 0), gp28),
        (tss64(tss_base, 0x67, 0xb, false, true, 0), gp28),
        (tss64(tss_base, 0x67, 0x9, false, true, 1), gp28),
        (tss64(NON_CANON, 0x67, 0x9, false, true, 0), gp28),
        (tss64(tss_base, 0x66, 0x9, false, true, 0), gp28),
        (
            tss64(tss_base, 0x67, 0x9, false, false, 0),
            np(CODE_VA + 7, 0x28),
        ),
    ];
    for (desc, exc) in bad_tss_cases {
        mem.write_gpa(data_frame.raw() + desc_off, &desc);
        cpu.context_mut().rip = CODE_VA + 7;
        cpu.context_mut().gpr[reg::RAX] = 0x28;
        step_exc(&mut cpu, &mut mem, exc);
        assert_eq!(mem.read_gpa(data_frame.raw() + desc_off, 16), desc);
    }

    let valid_tss = tss64(tss_base, 0x67, 0x9, false, true, 0);
    mem.write_gpa(data_frame.raw() + desc_off, &valid_tss);
    cpu.context_mut().rip = CODE_VA + 7;
    cpu.context_mut().gpr[reg::RAX] = 0x28;
    step_ok(&mut cpu, &mut mem, CODE_VA + 10);
    assert_eq!(
        cpu.context().tr,
        SoftSegment::tss64_busy(0x28, tss_base, 0x67)
    );
    let updated = mem.read_u64(data_frame.raw() + desc_off);
    assert_eq!((updated >> 40) & 0xf, 0xb);

    step_ok(&mut cpu, &mut mem, CODE_VA + 14);
    assert_eq!(cpu.context().gpr[reg::RAX], 0x28);
    step_rax_gp(&mut cpu, &mut mem, CODE_VA + 7, 0x28, 0x28);

    let (gs_user_va, gs_kern_va) = (DATA_VA + 0x500, DATA_VA + 0x600);
    mem.write_gpa(
        data_frame.raw() + 0x500,
        &0x1111_2222_3333_4444u64.to_le_bytes(),
    );
    mem.write_gpa(
        data_frame.raw() + 0x600,
        &0xaaaa_bbbb_cccc_ddddu64.to_le_bytes(),
    );
    cpu.context_mut().set_gs_base(gs_user_va).unwrap();
    cpu.context_mut().set_kernel_gs_base(gs_kern_va).unwrap();
    cpu.context_mut().rip = CODE_VA + 14;
    step_ok(&mut cpu, &mut mem, CODE_VA + 17);
    assert_eq!(cpu.context().gs_base(), gs_kern_va);
    assert_eq!(cpu.context().kernel_gs_base(), gs_user_va);
    cpu.max_block_insns = 1;
    step_ok(&mut cpu, &mut mem, CODE_VA + 26);
    assert_eq!(cpu.context().gpr[reg::RAX], 0xaaaa_bbbb_cccc_dddd);
}

#[test]
fn sysret_and_iretq_enforce_privilege_transitions_and_fault_paths() {
    let code = [0x48, 0x0F, 0x07, 0x0F, 0x07, 0x48, 0xCF];
    let (mut cpu, mut mem, data_frame) = setup_cpl0_cpu(&code, Box::new(GuestCpuidView::default()));
    let user_page = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user_page.raw(), &[0x90, 0x48, 0xCF]);

    let mut gdt_words = GDT.to_vec();
    gdt_words.extend_from_slice(&[
        0x0000_9b00_0000_0000,
        0x0020_1b00_0000_0000,
        0x0000_7300_0000_0000,
    ]);
    let gdt_bytes: Vec<u8> = gdt_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.write_gpa(data_frame.raw(), &gdt_bytes);
    let caps = MsrCapabilities::default();
    cpu.context_mut().gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA);
    cpu.context_mut()
        .write_msr(MSR_IA32_STAR, STAR, caps)
        .unwrap();

    let base_efer = cpu.context().efer();
    cpu.context_mut()
        .set_efer(base_efer & !EFER_SCE, caps)
        .unwrap();
    enter_cpl3(cpu.context_mut(), USER_CODE_VA + 1);
    mem.write_gpa(user_page.raw() + 1, &[0x48, 0x0F, 0x07]);
    step_exc(&mut cpu, &mut mem, ud(USER_CODE_VA + 1));
    cpu.context_mut()
        .set_efer(base_efer | EFER_SCE, caps)
        .unwrap();
    cpu.context_mut().rip = USER_CODE_VA + 1;
    step_exc(&mut cpu, &mut mem, gp(USER_CODE_VA + 1, 0));
    mem.write_gpa(user_page.raw(), &[0x90, 0x48, 0xCF]);

    enter_cpl0(cpu.context_mut(), CODE_VA);
    cpu.context_mut().gpr[reg::RCX] = NON_CANON;
    step_exc(&mut cpu, &mut mem, gp(CODE_VA, 0));
    assert_eq!(cpu.context().cpl, 0);
    cpu.context_mut().rip = CODE_VA + 3;
    cpu.context_mut().gpr[reg::RCX] = USER_CODE_VA;
    step_exc(&mut cpu, &mut mem, gp(CODE_VA + 3, 0));

    cpu.context_mut().rip = CODE_VA;
    cpu.context_mut().gpr[reg::RCX] = USER_CODE_VA;
    cpu.context_mut().gpr[reg::R11] = 0x202 | (1 << 16) | (1 << 17);
    step_ok(&mut cpu, &mut mem, USER_CODE_VA);
    assert_eq!(cpu.context().cpl, 3);
    assert_eq!(
        (
            cpu.context().cs.selector.bits(),
            cpu.context().ss.selector.bits()
        ),
        (0x23, 0x1b)
    );
    assert_eq!(cpu.context().rflags, 0x202);

    let user_stack_va = 0x0000_0000_0050_0000;
    let user_stack_frame = mem.map_page(user_stack_va, Perms::USER_RW);
    let put_frame = |m: &mut Cpl0TestMemory, gpa: u64, words: [u64; 5]| {
        let bytes: Vec<u8> = words.into_iter().flat_map(u64::to_le_bytes).collect();
        m.write_gpa(gpa, &bytes);
    };
    let esc_frame = [CODE_VA, 0x08, 0x202, STACK_VA + 0x800, 0x10];
    put_frame(&mut mem, user_stack_frame.raw() + 0x100, esc_frame);
    cpu.context_mut().gpr[reg::RSP] = user_stack_va + 0x100;
    cpu.context_mut().rip = USER_CODE_VA + 1;
    step_exc(&mut cpu, &mut mem, gp(USER_CODE_VA + 1, 0x08));

    enter_cpl0(cpu.context_mut(), CODE_VA + 5);
    cpu.context_mut().rflags = 0x202 | (1 << 14);
    cpu.context_mut().gpr[reg::RSP] = NON_CANON;
    step_exc(&mut cpu, &mut mem, gp(CODE_VA + 5, 0));
    cpu.context_mut().rflags = 0x202;
    cpu.context_mut().rip = CODE_VA + 5;
    step_exc(&mut cpu, &mut mem, ss(CODE_VA + 5, 0));

    let (iret_frame_va, ustk, ip) = (DATA_VA + 0x800, user_stack_va + 0x200, CODE_VA + 5);
    let iret_faults = [
        ([USER_CODE_VA, 0, 0x202, ustk, 0x1b], gp(ip, 0)),
        ([CODE_VA, 0x28, 0x202, STACK_VA + 0x400, 0x10], gp(ip, 0x28)),
        ([CODE_VA, 0x30, 0x202, STACK_VA + 0x400, 0x10], np(ip, 0x30)),
        ([NON_CANON, 0x23, 0x202, ustk, 0x1b], gp(ip, 0)),
        ([USER_CODE_VA, 0x23, 0x202, ustk, 0], gp(ip, 0)),
        ([USER_CODE_VA, 0x23, 0x202, ustk, 0x3b], ss(ip, 0x38)),
    ];
    for (words, exc) in iret_faults {
        put_frame(&mut mem, data_frame.raw() + 0x800, words);
        cpu.context_mut().gpr[reg::RSP] = iret_frame_va;
        cpu.context_mut().rip = ip;
        step_exc(&mut cpu, &mut mem, exc);
    }

    // A program can put anything into RSP, and that is no fault of the kernel's return.
    put_frame(
        &mut mem,
        data_frame.raw() + 0x800,
        [USER_CODE_VA, 0x23, 0x202, NON_CANON, 0x1b],
    );
    cpu.context_mut().gpr[reg::RSP] = iret_frame_va;
    cpu.context_mut().rip = ip;
    step_ok(&mut cpu, &mut mem, USER_CODE_VA);
    let ctx = cpu.context_mut();
    assert_eq!((ctx.cpl, ctx.gpr[reg::RSP]), (3, NON_CANON));
    enter_cpl0(ctx, ip);

    let k_frame = [ip, 0x08, 0x202, DATA_VA + 0x840, 0];
    let u_frame = [USER_CODE_VA, 0x23, 0x246, user_stack_va + 0x300, 0x1b];
    put_frame(&mut mem, data_frame.raw() + 0x800, k_frame);
    put_frame(&mut mem, data_frame.raw() + 0x840, u_frame);
    cpu.context_mut().ds = SoftSegment::kernel_data(0x10);
    cpu.context_mut().es = SoftSegment::kernel_data(0x10);
    cpu.context_mut().gpr[reg::RSP] = iret_frame_va;
    cpu.context_mut().rip = ip;
    step_ok(&mut cpu, &mut mem, ip);
    assert_eq!(cpu.context().cpl, 0);
    assert!(cpu.context().ss.is_unusable());

    step_ok(&mut cpu, &mut mem, USER_CODE_VA);
    assert_eq!(cpu.context().cpl, 3);
    assert!(cpu.context().ds.is_unusable() && cpu.context().es.is_unusable());
}

#[test]
fn shared_cpuid_authority_drives_softcpu_cpuid_and_osxsave() {
    let view = GuestCpuidView::default().with_apic_id(7);
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(b"\x0f\xa2", Box::new(view));
    for osxsave in [false, true] {
        if osxsave {
            cpu.context_mut().cr4 |= 1 << 18;
        } else {
            cpu.context_mut().cr4 &= !(1 << 18);
        }
        for leaf in [0, 1, 7, 0x15, 0x8000_0001, 0x8000_0008] {
            let ctx = cpu.context_mut();
            ctx.rip = CODE_VA;
            ctx.gpr[reg::RAX] = u64::from(leaf);
            ctx.gpr[reg::RCX] = 0;
            step_ok(&mut cpu, &mut mem, CODE_VA + 2);
            let g = &cpu.context().gpr;
            let got = regs(
                g[reg::RAX] as u32,
                g[reg::RBX] as u32,
                g[reg::RCX] as u32,
                g[reg::RDX] as u32,
            );
            let mut want = view.cpuid(leaf, 0);
            if leaf == 1 && !osxsave {
                want.ecx &= !(1 << 27);
            }
            assert_eq!(got, want);
        }
    }
}

struct CustomCpuidView;
impl CpuidAuthority for CustomCpuidView {
    fn mirrors_osxsave(&self) -> bool {
        false
    }
    fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidRegs {
        regs(
            0xaa00_0000 | leaf,
            0xbb00_0000 | subleaf,
            0xcc00_1234,
            0xdd00_5678,
        )
    }
}

#[test]
fn hlt_invlpg_and_cpuid_view_enforce_sdm_contracts() {
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(b"\x0f\xa2", Box::new(CustomCpuidView));
    let user_cpuid = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user_cpuid.raw(), b"\x0f\xa2\xf4\x0f\x01\x3f");
    for (cpl, start_rip) in [(3u8, USER_CODE_VA), (0u8, CODE_VA)] {
        if cpl == 0 {
            enter_cpl0(cpu.context_mut(), start_rip);
        } else {
            enter_cpl3(cpu.context_mut(), start_rip);
        }
        let ctx = cpu.context_mut();
        (ctx.gpr[reg::RAX], ctx.gpr[reg::RBX]) = (0xffff_ffff_0000_0007, u64::MAX);
        (ctx.gpr[reg::RCX], ctx.gpr[reg::RDX]) = (0xffff_ffff_0000_0002, u64::MAX);
        step_ok(&mut cpu, &mut mem, start_rip + 2);
        let g = &cpu.context().gpr;
        assert_eq!(
            (g[reg::RAX], g[reg::RBX], g[reg::RCX], g[reg::RDX]),
            (0xaa00_0007, 0xbb00_0002, 0xcc00_1234, 0xdd00_5678)
        );
    }

    enter_cpl3(cpu.context_mut(), USER_CODE_VA + 2);
    step_exc(&mut cpu, &mut mem, gp(USER_CODE_VA + 2, 0));
    assert!(!cpu.context().halted);
    cpu.context_mut().rip = USER_CODE_VA + 3;
    step_exc(&mut cpu, &mut mem, gp(USER_CODE_VA + 3, 0));

    let code = b"\x0f\x22\xe0\x0f\xa2\x0f\x01\x3f\x48\x8b\x07\xf4";
    let (mut cpu, mut mem, data_frame) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
    for bad in [
        b"\xf0\xf4".as_slice(),
        b"\xf0\x0f\x01\x3f",
        b"\xf0\x0f\xa2",
        b"\x0f\x01\xfa",
    ] {
        let f = mem.map_page(DATA_VA + 0x3000, Perms::KERNEL_RX);
        mem.write_gpa(f.raw(), bad);
        cpu.context_mut().flush_tlb();
        cpu.context_mut().rip = DATA_VA + 0x3000;
        step_exc(&mut cpu, &mut mem, ud(DATA_VA + 0x3000));
    }

    for (cr4, expect_osxsave) in [(0x0030_06f0u64, false), (0x0034_06f0u64, true)] {
        let ctx = cpu.context_mut();
        (ctx.rip, ctx.gpr[reg::RAX], ctx.gpr[reg::RCX]) = (CODE_VA, cr4, 0);
        step_ok(&mut cpu, &mut mem, CODE_VA + 3);
        cpu.context_mut().gpr[reg::RAX] = 1;
        step_ok(&mut cpu, &mut mem, CODE_VA + 5);
        assert_eq!(
            (cpu.context().gpr[reg::RCX] & (1 << 27)) != 0,
            expect_osxsave
        );
    }

    for addr in [NON_CANON, 0x7777_0000] {
        (cpu.context_mut().rip, cpu.context_mut().gpr[reg::RDI]) = (CODE_VA + 5, addr);
        step_ok(&mut cpu, &mut mem, CODE_VA + 8);
    }

    let sibling_va = DATA_VA + 0x1000;
    let sibling_frame = mem.map_page(sibling_va, Perms::KERNEL_RW);
    mem.write_gpa(data_frame.raw(), &0x1111_1111_1111_1111u64.to_le_bytes());
    mem.write_gpa(sibling_frame.raw(), &0x2222_2222_2222_2222u64.to_le_bytes());
    read_ok(&mut cpu, &mut mem, DATA_VA);
    read_ok(&mut cpu, &mut mem, sibling_va);

    let replacement = mem.alloc_frame();
    mem.write_gpa(replacement.raw(), &0x9999_8888_7777_6666u64.to_le_bytes());
    mem.map_at_root(
        Cpl0TestMemory::ROOT_GPA,
        DATA_VA,
        replacement,
        Perms::KERNEL_RW,
    );

    let mut machine = SoftMachine::from_parts(cpu, mem);
    (
        machine.context_mut().rip,
        machine.context_mut().gpr[reg::RDI],
    ) = (CODE_VA + 5, DATA_VA);
    let expected_hlt = SoftMachineExit::Hlt {
        rip: CODE_VA + 11,
        next_rip: CODE_VA + 12,
    };
    assert_eq!(machine.run(8).unwrap(), expected_hlt);
    assert!(machine.context().halted);
    assert_eq!(machine.context().gpr[reg::RAX], 0x9999_8888_7777_6666);
    machine.context_mut().reset_tlb_stats();
    let (mut cpu, mut mem) = machine.into_parts();
    read_ok(&mut cpu, &mut mem, sibling_va);
    assert_eq!(cpu.context().tlb_stats().hits, 1);
}

// Proves PCID rejection and two-root isolation under the shared view.
// Keep the gated name until ci-receipt resolves macro-generated tests (#2438).
#[test]
fn mov_cr3_pcide_noflush_isolates_two_roots() {
    let code = [
        0x0F, 0x22, 0xE0, // mov cr4, rax
        0x48, 0x8B, 0x1F, // mov rbx, [rdi]
        0x0F, 0x22, 0xD9, // mov cr3, rcx
        0x48, 0x8B, 0x0F, // mov rcx, [rdi]
        0xF4, // hlt
    ];
    let mut mem = Cpl0TestMemory::new();
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    mem.write_gpa(code_frame.raw(), &code);
    let frame_a = mem.map_page(DATA_VA, Perms::KERNEL_RW);
    mem.write_gpa(frame_a.raw(), &0x1111_2222_3333_4444u64.to_le_bytes());

    let root_b = mem.alloc_frame();
    mem.register_root(root_b.raw());
    mem.map_at_root(root_b.raw(), CODE_VA, code_frame, Perms::KERNEL_RX);
    let frame_b = mem.alloc_frame();
    mem.write_gpa(frame_b.raw(), &0xaaaa_bbbb_cccc_ddddu64.to_le_bytes());
    mem.map_at_root(root_b.raw(), DATA_VA, frame_b, Perms::KERNEL_RW);

    let mut machine = SoftMachine::new(mem, Box::new(GuestCpuidView::default())).unwrap();
    let ctx = machine.context_mut();
    enter_cpl0(ctx, CODE_VA);
    ctx.gpr[reg::RAX] = 0x0036_06f0; // CR4.PCIDE is not advertised
    ctx.gpr[reg::RDI] = DATA_VA;
    ctx.gpr[reg::RCX] = root_b.raw();
    let (mut cpu, mut mem) = machine.into_parts();
    step_exc(&mut cpu, &mut mem, gp(CODE_VA, 0));
    cpu.context_mut().rip = CODE_VA;
    cpu.context_mut().gpr[reg::RAX] = 0x0034_06f0;
    let mut machine = SoftMachine::from_parts(cpu, mem);

    assert_eq!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt {
            rip: CODE_VA + 12,
            next_rip: CODE_VA + 13,
        }
    );
    assert_eq!(machine.context().gpr[reg::RBX], 0x1111_2222_3333_4444);
    assert_eq!(machine.context().gpr[reg::RCX], 0xaaaa_bbbb_cccc_dddd);
}

fn idt_gate64(handler: u64, cs: u16, ist: u8, dpl: u8, present: bool) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[0..2].copy_from_slice(&(handler as u16).to_le_bytes());
    g[2..4].copy_from_slice(&cs.to_le_bytes());
    g[4] = ist & 0x7;
    g[5] = 0x0e | ((dpl & 3) << 5) | (u8::from(present) << 7);
    g[6..8].copy_from_slice(&((handler >> 16) as u16).to_le_bytes());
    g[8..12].copy_from_slice(&((handler >> 32) as u32).to_le_bytes());
    g
}

#[test]
fn idt_delivery_enforces_sdm_double_fault_classes() {
    let (mut cpu, mut mem, data_frame) =
        setup_cpl0_cpu(&[0x0F, 0x0B], Box::new(GuestCpuidView::default()));
    let code_gpa = translate_va(cpu.context_mut(), &mut mem, CODE_VA, SoftAccessKind::Read).unwrap()
        as usize
        - mem.with_placement(|p| p.base_host_addr());
    let stack_gpa = translate_va(cpu.context_mut(), &mut mem, STACK_VA, SoftAccessKind::Read)
        .unwrap() as usize
        - mem.with_placement(|p| p.base_host_addr());
    let (gp_h, np_h, pf_h, df_h) = (
        CODE_VA + 0x100,
        CODE_VA + 0x110,
        CODE_VA + 0x120,
        CODE_VA + 0x130,
    );
    for off in [0x100u64, 0x110, 0x120, 0x130, 0x200] {
        mem.write_gpa(code_gpa as u64 + off, &[0xF4]);
    }
    mem.write_gpa(code_gpa as u64 + 0x20, &[0x0F, 0x32]); // rdmsr
    mem.write_gpa(code_gpa as u64 + 0x30, &[0x48, 0x8B, 0x00]); // mov rax, [rax]

    let user_code = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user_code.raw(), &[0xCC]); // int3
    let user_stack_va = 0x0000_0000_0050_0000u64;
    let _user_stack = mem.map_page(user_stack_va, Perms::USER_RW);

    let mut gdt_bytes: Vec<u8> = GDT.iter().flat_map(|w| w.to_le_bytes()).collect();
    let tss_va = DATA_VA + 0x400;
    gdt_bytes.extend_from_slice(&tss64(tss_va, 0x67, 0xb, false, true, 0));
    mem.write_gpa(data_frame.raw(), &gdt_bytes);
    mem.write_gpa(
        data_frame.raw() + 0x400 + 4,
        &(STACK_VA + 0x800).to_le_bytes(),
    ); // RSP0
    mem.write_gpa(
        data_frame.raw() + 0x400 + 36,
        &(STACK_VA + 0xc00).to_le_bytes(),
    ); // IST1

    let idt_va = DATA_VA + 0x800;
    let idt_gpa = data_frame.raw() + 0x800;
    mem.write_gpa(
        idt_gpa + 3 * 16,
        &idt_gate64(CODE_VA + 0x200, 0x08, 0, 0, true),
    );
    mem.write_gpa(
        idt_gpa + 6 * 16,
        &idt_gate64(CODE_VA + 0x200, 0x08, 0, 0, false),
    );
    mem.write_gpa(idt_gpa + 8 * 16, &idt_gate64(df_h, 0x08, 1, 0, true));
    mem.write_gpa(idt_gpa + 11 * 16, &idt_gate64(np_h, 0x08, 0, 0, true));
    mem.write_gpa(idt_gpa + 13 * 16, &idt_gate64(gp_h, 0x08, 0, 0, true));
    mem.write_gpa(idt_gpa + 14 * 16, &idt_gate64(pf_h, 0x08, 1, 0, true));

    let ctx = cpu.context_mut();
    ctx.gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA);
    ctx.idtr = DescriptorTablePtr::new(0x0fff, idt_va);
    ctx.tr = SoftSegment::tss64_busy(0x28, tss_va, 0x67);
    let mut machine = SoftMachine::from_parts(cpu, mem);

    // 1. Benign #BP (`int3` at CPL3) through DPL0 gate 3 -> serial #GP((3*8)+2), fault RIP = int3 VA.
    enter_cpl3(machine.context_mut(), USER_CODE_VA);
    machine.context_mut().gpr[reg::RSP] = user_stack_va + 0x800;
    assert_eq!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt {
            rip: gp_h,
            next_rip: gp_h + 1
        }
    );
    let rsp_off = (machine.context().gpr[reg::RSP] - STACK_VA) + stack_gpa as u64;
    assert_eq!(machine.mem().read_u64(rsp_off), 3 * 8 + 2);
    assert_eq!(machine.mem().read_u64(rsp_off + 8), USER_CODE_VA);

    // 2. Benign #UD with gate 6 not present -> serial #NP((6*8)+2+1).
    enter_cpl0(machine.context_mut(), CODE_VA);
    machine.context_mut().gpr[reg::RSP] = STACK_VA + 0x800;
    assert_eq!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt {
            rip: np_h,
            next_rip: np_h + 1
        }
    );
    let rsp_off = (machine.context().gpr[reg::RSP] - STACK_VA) + stack_gpa as u64;
    assert_eq!(machine.mem().read_u64(rsp_off), 6 * 8 + 2 + 1);
    assert_eq!(machine.mem().read_u64(rsp_off + 8), CODE_VA);

    // 3. Contributory #GP followed by #PF (unmapped CPL0 stack) -> serial #PF on IST1, not #DF.
    enter_cpl0(machine.context_mut(), CODE_VA + 0x20);
    machine.context_mut().gpr[reg::RCX] = 0xdead_beef;
    machine.context_mut().gpr[reg::RSP] = 0x0000_0000_7777_0800;
    assert_eq!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt {
            rip: pf_h,
            next_rip: pf_h + 1
        }
    );
    assert_eq!(machine.context().cr2, 0x0000_0000_7777_0800 - 48);

    // 4. Contributory #GP during #GP delivery (gate 13 null CS) -> #DF.
    machine
        .mem_mut()
        .write_gpa(idt_gpa + 13 * 16, &idt_gate64(gp_h, 0, 0, 0, true));
    enter_cpl0(machine.context_mut(), CODE_VA + 0x20);
    machine.context_mut().gpr[reg::RCX] = 0xdead_beef;
    machine.context_mut().gpr[reg::RSP] = STACK_VA + 0x800;
    assert_eq!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt {
            rip: df_h,
            next_rip: df_h + 1
        }
    );
    let rsp_off = (machine.context().gpr[reg::RSP] - STACK_VA) + stack_gpa as u64;
    assert_eq!(machine.mem().read_u64(rsp_off), 0);
    assert_eq!(machine.mem().read_u64(rsp_off + 8), CODE_VA + 0x20);

    // 5. #PF followed by contributory #NP (gate 14 not present) -> #DF; then #DF fault -> TripleFault.
    machine
        .mem_mut()
        .write_gpa(idt_gpa + 14 * 16, &idt_gate64(pf_h, 0x08, 1, 0, false));
    enter_cpl0(machine.context_mut(), CODE_VA + 0x30);
    machine.context_mut().gpr[reg::RAX] = 0x0000_0000_7777_0000;
    machine.context_mut().gpr[reg::RSP] = STACK_VA + 0x800;
    assert_eq!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt {
            rip: df_h,
            next_rip: df_h + 1
        }
    );

    machine
        .mem_mut()
        .write_gpa(idt_gpa + 8 * 16, &idt_gate64(df_h, 0x08, 1, 0, false));
    enter_cpl0(machine.context_mut(), CODE_VA + 0x30);
    machine.context_mut().gpr[reg::RAX] = 0x0000_0000_7777_0000;
    machine.context_mut().gpr[reg::RSP] = STACK_VA + 0x800;
    assert_eq!(
        machine.run(8).unwrap(),
        SoftMachineExit::TripleFault {
            last_exception: np(CODE_VA + 0x30, 8 * 8 + 2 + 1),
        }
    );
}

#[test]
fn faulting_iretq_and_idt_preserve_gdt_accessed_bit_and_cpuid_tsc_are_consistent() {
    let cpl0_view = GuestCpuidView::default();
    let leaf1 = cpl0_view.cpuid(1, 0);
    assert_eq!(
        leaf1.edx & ((1 << 9) | (1 << 11)),
        1 << 9,
        "shared view advertises APIC and excludes SEP"
    );
    assert_ne!(
        leaf1.ecx & (1 << 24),
        0,
        "shared view advertises TSC deadline"
    );

    // WRMSR(IA32_TSC) -> RDTSC -> RDMSR(IA32_TSC) share one consistent TSC source.
    let tsc_code = [0x0F, 0x30, 0x0F, 0x31, 0x49, 0x89, 0xC0, 0x0F, 0x32];
    let (mut tcpu, mut tmem, _) = setup_cpl0_cpu(&tsc_code, Box::new(cpl0_view));
    let base_tsc = 0x0000_0010_0000_0000u64;
    let ctx = tcpu.context_mut();
    ctx.gpr[reg::RCX] = u64::from(MSR_IA32_TSC.raw());
    ctx.gpr[reg::RAX] = base_tsc & 0xffff_ffff;
    ctx.gpr[reg::RDX] = base_tsc >> 32;
    step_ok(&mut tcpu, &mut tmem, CODE_VA + 2); // wrmsr
    step_ok(&mut tcpu, &mut tmem, CODE_VA + 4); // rdtsc
    let rdtsc_val = (tcpu.context().gpr[reg::RDX] << 32) | tcpu.context().gpr[reg::RAX];
    tcpu.context_mut().rip = CODE_VA + 7;
    tcpu.context_mut().gpr[reg::RCX] = u64::from(MSR_IA32_TSC.raw());
    step_ok(&mut tcpu, &mut tmem, CODE_VA + 9); // rdmsr
    let rdmsr_val = (tcpu.context().gpr[reg::RDX] << 32) | tcpu.context().gpr[reg::RAX];
    assert!(
        (base_tsc..base_tsc + 2_000_000_000).contains(&rdtsc_val) && rdmsr_val >= rdtsc_val,
        "RDTSC ({rdtsc_val:#x}) and RDMSR(IA32_TSC) ({rdmsr_val:#x}) must track guest TSC base ({base_tsc:#x})"
    );

    // Unaccessed (A=0) GDT descriptors: 0x08=kcode(A=0), 0x10=kdata(A=0), 0x18=udata(A=0), 0x20=ucode(A=0).
    let (mut cpu, mut mem, data_frame) = setup_cpl0_cpu(
        &[0x48, 0xCF, 0x0F, 0x0B],
        Box::new(GuestCpuidView::default()),
    );
    let user_page = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user_page.raw(), &[0x90]);
    let user_stack_va = 0x0000_0000_0050_0000u64;
    let _user_stack = mem.map_page(user_stack_va, Perms::USER_RW);

    let gdt_unaccessed = [
        0u64,
        0x00af_9a00_0000_ffff, // 0x08: 64-bit DPL0 code, A=0
        0x00cf_9200_0000_ffff, // 0x10: DPL0 writable data, A=0
        0x00cf_f200_0000_ffff, // 0x18: DPL3 writable data, A=0
        0x00af_fa00_0000_ffff, // 0x20: 64-bit DPL3 code, A=0
        0x00cf_7200_0000_ffff, // 0x28: DPL3 data, P=0, A=0
    ];
    let gdt_bytes: Vec<u8> = gdt_unaccessed
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    mem.write_gpa(data_frame.raw(), &gdt_bytes);
    cpu.context_mut().gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA);

    let frame_va = DATA_VA + 0x200;
    let put_iret = |m: &mut Cpl0TestMemory, words: [u64; 5]| {
        let b: Vec<u8> = words.into_iter().flat_map(u64::to_le_bytes).collect();
        m.write_gpa(data_frame.raw() + 0x200, &b);
    };
    let ustk = user_stack_va + 0x400;
    for (words, exc) in [
        ([NON_CANON, 0x23, 0x202, ustk, 0x1b], gp(CODE_VA, 0)),
        ([USER_CODE_VA, 0x23, 0x202, ustk, 0], gp(CODE_VA, 0)),
        ([USER_CODE_VA, 0x23, 0x202, ustk, 0x2b], ss(CODE_VA, 0x28)),
    ] {
        put_iret(&mut mem, words);
        enter_cpl0(cpu.context_mut(), CODE_VA);
        cpu.context_mut().gpr[reg::RSP] = frame_va;
        step_exc(&mut cpu, &mut mem, exc);
        assert_eq!(mem.read_u64(data_frame.raw() + 0x18) & (1 << 40), 0);
        assert_eq!(mem.read_u64(data_frame.raw() + 0x20) & (1 << 40), 0);
    }

    // Valid IRETQ commits Accessed=1 on both CS (0x20) and SS (0x18).
    put_iret(&mut mem, [USER_CODE_VA, 0x23, 0x202, ustk, 0x1b]);
    enter_cpl0(cpu.context_mut(), CODE_VA);
    cpu.context_mut().gpr[reg::RSP] = frame_va;
    step_ok(&mut cpu, &mut mem, USER_CODE_VA);
    assert_ne!(mem.read_u64(data_frame.raw() + 0x18) & (1 << 40), 0);
    assert_ne!(mem.read_u64(data_frame.raw() + 0x20) & (1 << 40), 0);

    // Faulting IDT delivery (target CS=0x08 has A=0, inter-privilege TSS unusable -> #TS) preserves A=0.
    let idt_va = DATA_VA + 0x400;
    mem.write_gpa(
        data_frame.raw() + 0x400 + 6 * 16,
        &idt_gate64(CODE_VA, 0x08, 0, 0, true),
    );
    mem.write_gpa(
        data_frame.raw() + 0x400 + 8 * 16,
        &idt_gate64(CODE_VA, 0x08, 0, 0, false),
    );
    cpu.context_mut().idtr = DescriptorTablePtr::new(0x0fff, idt_va);
    cpu.context_mut().tr = SoftSegment::unusable();
    mem.write_gpa(user_page.raw(), &[0x0F, 0x0B]); // CPL3 ud2
    enter_cpl3(cpu.context_mut(), USER_CODE_VA);
    let mut machine = SoftMachine::from_parts(cpu, mem);
    let _ = machine.step().unwrap();
    assert_eq!(
        machine.mem().read_u64(data_frame.raw() + 0x08) & (1 << 40),
        0,
        "faulting IDT delivery must not set CS Accessed bit"
    );
}

#[test]
fn softmachine_vcpus_execute_the_shared_cpuid_contract() {
    for apic_id in [0, 1, 7] {
        let hz = 1_000_000_000;
        let expected = GuestCpuidView::default()
            .with_apic_id(apic_id)
            .with_tsc_hz(hz);
        let (_, mem, _) = setup_cpl0_cpu(
            &[0x0f, 0xa2],
            Box::new(
                GuestCpuidView::default()
                    .with_apic_id(apic_id)
                    .with_tsc_hz(hz),
            ),
        );
        let mut machine = SoftMachine::new(
            mem,
            Box::new(
                GuestCpuidView::default()
                    .with_apic_id(apic_id)
                    .with_tsc_hz(hz),
            ),
        )
        .unwrap();
        enter_cpl0(machine.context_mut(), CODE_VA);
        machine.context_mut().cr4 |= 1 << 18;
        machine.context_mut().xcr0 = 7;
        for (leaf, subleaf) in [
            (1, 0),
            (7, 0),
            (0xd, 0),
            (0xd, 1),
            (0xd, 2),
            (0xb, 0),
            (0xb, 1),
            (0xb, 2),
            (0x15, 0),
        ] {
            let ctx = machine.context_mut();
            ctx.rip = CODE_VA;
            ctx.gpr[reg::RAX] = leaf as u64;
            ctx.gpr[reg::RCX] = subleaf as u64;
            machine.run(1).unwrap();
            let ctx = machine.context();
            let got = regs(
                ctx.gpr[reg::RAX] as u32,
                ctx.gpr[reg::RBX] as u32,
                ctx.gpr[reg::RCX] as u32,
                ctx.gpr[reg::RDX] as u32,
            );
            assert_eq!(
                got,
                expected.cpuid(leaf, subleaf),
                "vcpu {apic_id} leaf {leaf:#x}/{subleaf}"
            );
        }
    }
}

#[test]
fn shared_view_refuses_unadvertised_xsave_extensions_before_memory() {
    for bytes in [&[0x0f, 0xae, 0x37][..], &[0x0f, 0xc7, 0x27]] {
        let (mut cpu, mut mem, _) = setup_cpl0_cpu(bytes, Box::new(GuestCpuidView::default()));
        cpu.context_mut().cr4 |= 1 << 18;
        cpu.context_mut().gpr[reg::RDI] = 0xdead0000;
        step_exc(&mut cpu, &mut mem, ud(CODE_VA));
    }
}

// Intel SDM Vol. 3B §18.2.4: R/W and LEN select breakpoint conditions.
#[test]
fn issue1272_dr7_unsupported_conditions_fail_closed() {
    for slot in 0..4 {
        for condition in 1u64..16 {
            let (mut cpu, mut mem, _) =
                setup_cpl0_cpu(&[0x0f, 0x23, 0xf8], Box::new(GuestCpuidView::default()));
            let before = cpu.context().dr[7];
            step_rax_gp(
                &mut cpu,
                &mut mem,
                CODE_VA,
                (condition << (16 + slot * 4)) | (1 << (slot * 2)),
                0,
            );
            assert_eq!(cpu.context().dr[7], before);
        }
    }
}

/// DR0 to DR3 have an address each, and two bits each in DR7 that switch them on. DR6 says which of them it was. (SDM volume
/// 3B, 18.2.) This is every setting of the eight bits.
#[test]
fn each_breakpoint_has_its_own_two_bits() {
    // Each at its number times 4: mov dr0, rax; mov dr1, rax; mov dr2, rax; mov dr3, rax; mov dr7, rax. Then four places to stop.
    let code = b"\x0f\x23\xc0\xf4\x0f\x23\xc8\xf4\x0f\x23\xd0\xf4\x0f\x23\xd8\xf4\x0f\x23\xf8\xf4\x90\x90\x90\x90\xf4";
    const DR7: u64 = CODE_VA + 16;
    let places = [20, 21, 22, 23].map(|at| CODE_VA + at);
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
    for (how, addresses) in [
        ("each at a place of its own", places),
        ("all at the first place", [places[0]; 4]),
    ] {
        step_ok_at(&mut cpu, &mut mem, DR7, 0, 3);
        for (mov, address) in (CODE_VA..).step_by(4).zip(addresses) {
            step_ok_at(&mut cpu, &mut mem, mov, address, 3);
        }
        for bits in 0..256u64 {
            step_ok_at(&mut cpu, &mut mem, DR7, bits, 3);
            for place in places {
                let on = |n: usize| {
                    addresses[n] == place && [1, 2].iter().any(|bit| bits & bit << (2 * n) != 0)
                };
                let wanted = (0..4).filter(|&n| on(n)).fold(0, |all, n| all | 1 << n);
                cpu.context_mut().rip = place;
                cpu.context_mut().dr[6] = 0;
                let exit = cpu.step_block(&mut mem).unwrap();
                let stopped = exit == SoftCpuExit::Exception(X86Exception::debug(place));
                let which = cpu.context().dr[6] & 0xf;
                assert_eq!(
                    (stopped, which),
                    (wanted != 0, wanted),
                    "it stops for another breakpoint: DR7 is {bits:#04x}, {how}, at {place:#x}"
                );
            }
        }
    }
}

// Intel SDM Vol. 3B §18.3.1: INT1 has no DR6 status bit.
#[test]
fn issue1272_icebp_preserves_dr6_status() {
    for status in [0xffff_0ff0, 0xffff_6ff5] {
        let (mut cpu, mut mem, _) = setup_cpl0_cpu(&[0xf1], Box::new(GuestCpuidView::default()));
        cpu.context_mut().dr[6] = status;
        step_exc(&mut cpu, &mut mem, X86Exception::debug(CODE_VA + 1));
        assert_eq!(cpu.context().dr[6], status);
    }
}

// Intel SDM Vol. 2B PUSHF/POPF: RF/VM cleared in image; IF follows old IOPL.
#[test]
fn issue1272_pushfq_clears_rf_in_image() {
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(
        &[0x9c, 0x58, 0x0f, 0x23, 0xc3],
        Box::new(GuestCpuidView::default()),
    );
    cpu.context_mut().rflags = 0x10002;
    // Native POP consumes the guest PUSHF image; MOV DR0 ends the block.
    step_ok(&mut cpu, &mut mem, CODE_VA + 1);
    step_ok(&mut cpu, &mut mem, CODE_VA + 5);
    assert_eq!(cpu.context().gpr[reg::RAX], 2);
}

#[test]
fn issue1272_popf_updates_if_at_permitted_iopl() {
    for bytes in [&[0x9d][..], &[0x66, 0x9d][..]] {
        for iopl in 0..=3u64 {
            for old_if in [0, 1 << 9] {
                let (mut cpu, mut mem, _) =
                    setup_cpl0_cpu(&[], Box::new(GuestCpuidView::default()));
                let code = mem.map_page(USER_CODE_VA, Perms::USER_RX);
                mem.write_gpa(code.raw(), bytes);
                let stack = mem.map_page(0x0080_0000, Perms::USER_RW);
                mem.write_gpa(
                    stack.raw(),
                    &(0x3002u64 | (old_if ^ (1 << 9))).to_le_bytes(),
                );
                enter_cpl3(cpu.context_mut(), USER_CODE_VA);
                cpu.context_mut().gpr[reg::RSP] = 0x0080_0000;
                cpu.context_mut().rflags = 2 | (iopl << 12) | old_if;
                step_ok(&mut cpu, &mut mem, USER_CODE_VA + bytes.len() as u64);
                assert_eq!(
                    cpu.context().rflags & (1 << 9),
                    if iopl == 3 { old_if ^ (1 << 9) } else { old_if }
                );
                assert_eq!((cpu.context().rflags >> 12) & 3, iopl);
            }
        }
    }
}

#[test]
fn issue1272_pushf_16_and_64_clear_rf_and_vm_in_image() {
    // The production decoder supports long mode only: PUSHFD has no encoding.
    for (bytes, width) in [(&[0x66, 0x9c][..], 2u64), (&[0x9c][..], 8)] {
        let (mut cpu, mut mem, _) = setup_cpl0_cpu(bytes, Box::new(GuestCpuidView::default()));
        cpu.context_mut().rflags = 2 | (1 << 16) | (1 << 17) | (1 << 9);
        step_ok(&mut cpu, &mut mem, CODE_VA + bytes.len() as u64);
        assert_eq!(cpu.context().gpr[reg::RSP], STACK_VA + 0x800 - width);
        let stack = translate_va(
            cpu.context_mut(),
            &mut mem,
            STACK_VA + 0x800 - width,
            SoftAccessKind::Read,
        )
        .unwrap();
        let image = mem.read_gpa(
            (stack as usize - mem.with_placement(|p| p.base_host_addr())) as u64,
            width as usize,
        );
        let mut value = [0u8; 8];
        value[..width as usize].copy_from_slice(&image);
        assert_eq!(u64::from_le_bytes(value), 0x202);
    }
}

/// Intel SDM Vol. 2B PUSHF/PUSHFQ: 64-bit image clears only RF (bit 16) and VM (bit 17),
/// preserving VIF (bit 19) and VIP (bit 20) alongside ID, AC, NT, IOPL, and status flags.
#[test]
fn pushfq_keeps_vif_and_vip_and_clears_rf_and_vm() {
    const ALL_NON_TF: u64 = 0x003f_7ed7; // ID|VIP|VIF|AC|VM|RF|NT|IOPL=3|OF|DF|IF|SF|ZF|AF|PF|1|CF
    const EXPECTED_64: u64 = 0x003c_7ed7; // same with RF and VM cleared
    for cpl in [0u8, 3] {
        for (bytes, width, expected) in [
            (&[0x9cu8][..], 8u64, EXPECTED_64),
            (&[0x66u8, 0x9c][..], 2u64, EXPECTED_64 & 0xffff),
        ] {
            let (mut cpu, mut mem, _) = setup_cpl0_cpu(&[], Box::new(GuestCpuidView::default()));
            let (code_va, rsp) = if cpl == 3 {
                let code = mem.map_page(USER_CODE_VA, Perms::USER_RX);
                mem.write_gpa(code.raw(), bytes);
                let _stack = mem.map_page(0x0080_0000, Perms::USER_RW);
                enter_cpl3(cpu.context_mut(), USER_CODE_VA);
                (USER_CODE_VA, 0x0080_0800)
            } else {
                let code = mem.map_page(CODE_VA + 0x2000, Perms::KERNEL_RX);
                mem.write_gpa(code.raw(), bytes);
                (CODE_VA + 0x2000, STACK_VA + 0x800)
            };
            cpu.context_mut().rip = code_va;
            cpu.context_mut().gpr[reg::RSP] = rsp;
            cpu.context_mut().rflags = ALL_NON_TF;
            step_ok(&mut cpu, &mut mem, code_va + bytes.len() as u64);
            assert_eq!(cpu.context().gpr[reg::RSP], rsp - width);
            let stack = translate_va(
                cpu.context_mut(),
                &mut mem,
                rsp - width,
                SoftAccessKind::Read,
            )
            .unwrap();
            let image = mem.read_gpa(
                (stack as usize - mem.with_placement(|p| p.base_host_addr())) as u64,
                width as usize,
            );
            let mut value = [0u8; 8];
            value[..width as usize].copy_from_slice(&image);
            assert_eq!(
                u64::from_le_bytes(value),
                expected,
                "pushed flags image at CPL {cpl} (width {width}) dropped VIF or VIP"
            );
        }
    }
}

/// Intel SDM Vol. 2A IRET / Vol. 2B SYSRET: verify the remaining flag masks at CPL 3 beside POPF/PUSHF.
#[test]
fn iret_at_cpl3_and_sysret_preserve_flag_masks() {
    let (mut cpu, mut mem, data_frame) =
        setup_cpl0_cpu(&[0x48, 0x0f, 0x07], Box::new(GuestCpuidView::default()));
    let gdt_bytes: Vec<u8> = GDT.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.write_gpa(data_frame.raw(), &gdt_bytes);
    cpu.context_mut().gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA);
    let user_code = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    // iretq (48 cf), iretd (cf), iret (66 cf), nop (90)
    mem.write_gpa(user_code.raw(), &[0x48, 0xcf, 0xcf, 0x66, 0xcf, 0x90]);
    let user_stack_va = 0x0080_0000u64;
    let user_stack = mem.map_page(user_stack_va, Perms::USER_RW);
    let caps = MsrCapabilities::default();
    cpu.context_mut()
        .write_msr(MSR_IA32_STAR, STAR, caps)
        .unwrap();

    // SYSRETQ from CPL 0 to CPL 3: keeps NT, VIF, VIP, ID, AC, IOPL, IF and clears RF/VM.
    cpu.context_mut().rip = CODE_VA;
    cpu.context_mut().gpr[reg::RCX] = USER_CODE_VA + 5;
    cpu.context_mut().gpr[reg::R11] = 0x003f_7ed7; // all flags except TF
    step_ok(&mut cpu, &mut mem, USER_CODE_VA + 5);
    assert_eq!(cpu.context().cpl, 3);
    assert_eq!(cpu.context().rflags, 0x003c_7ed7);

    // CPL 3 -> CPL 3 IRETQ / IRETD / IRET: updates NT (and RF/AC/ID for 32/64-bit, IF iff IOPL==3),
    // never changes IOPL, VIF, or VIP.
    let target_va = USER_CODE_VA + 5;
    let target_rsp = user_stack_va + 0x400;
    for (offset, slot) in [(0u64, 8usize), (2, 4), (3, 2)] {
        for iopl in [0u64, 3] {
            let start_flags = 0x0018_0202 | (iopl << 12); // VIF|VIP|IF, NT=0, AC=0, ID=0
            let frame_flags = 0x0025_7cd7u64; // ID|AC|RF|NT|IOPL=3|OF|DF|SF|ZF|AF|PF|1|CF (IF=0, VIF=0, VIP=0)
            let frame = [target_va, 0x23, frame_flags, target_rsp, 0x1b];
            let mut bytes = Vec::with_capacity(slot * 5);
            for word in frame {
                bytes.extend_from_slice(&word.to_le_bytes()[..slot]);
            }
            mem.write_gpa(user_stack.raw() + 0x100, &bytes);
            enter_cpl3(cpu.context_mut(), USER_CODE_VA + offset);
            cpu.context_mut().gpr[reg::RSP] = user_stack_va + 0x100;
            cpu.context_mut().rflags = start_flags;
            let expected_rip = match slot {
                8 => target_va,
                4 => target_va & 0xffff_ffff,
                _ => target_va & 0xffff,
            };
            // For 16-bit IRET, target_va must fit in 16 bits; skip RIP check mismatch by using low target.
            if slot == 2 {
                let low_va = 0x4000u64;
                let low_page = mem.map_page(low_va, Perms::USER_RX);
                mem.write_gpa(low_page.raw(), &[0x90]);
                let low_frame = [low_va, 0x23, frame_flags, 0x0800, 0x1b];
                let mut low_bytes = Vec::with_capacity(10);
                for word in low_frame {
                    low_bytes.extend_from_slice(&word.to_le_bytes()[..2]);
                }
                mem.write_gpa(user_stack.raw() + 0x100, &low_bytes);
                step_ok(&mut cpu, &mut mem, low_va);
            } else {
                step_ok(&mut cpu, &mut mem, expected_rip);
            }
            let mut expected = 0x0018_4cd7 | (iopl << 12); // VIF|VIP kept, IOPL kept, NT+status loaded
            if slot >= 4 {
                expected |= 0x0025_0000; // ID|AC|RF loaded
            }
            if iopl < 3 {
                expected |= 1 << 9; // IF unchanged when CPL > old IOPL
            }
            assert_eq!(
                cpu.context().rflags,
                expected,
                "CPL 3 IRET (slot {slot}, iopl {iopl}) RFLAGS mismatch"
            );
        }
    }
}

/// Intel SDM Vol. 3A §13.1.4 / Table 13-1: legacy SSE instructions (reg-reg, loads, stores, FP
/// arithmetic, MASKMOVDQU, LDMXCSR/STMXCSR) must raise #UD when CR4.OSFXSR == 0 (taking priority
/// over CR0.TS #NM, memory faults, and TF #DB), while MOVNTI, PAUSE, fences, prefetches, CLFLUSH,
/// FXSAVE/FXRSTOR, string MOVSD, x87, MMX, CRC32, and POPCNT keep working.
#[test]
fn old_sse_instructions_raise_ud_without_osfxsr() {
    const CR4_OSFXSR: u64 = 1 << 9;
    const CR0_TS: u64 = 1 << 3;
    const UNMAPPED_VA: u64 = 0x0000_0000_0090_0000;

    // Every legacy SSE/SSE2 instruction that touches XMM or MXCSR must raise #UD when OSFXSR == 0.
    let sse_cases: &[(&str, &[u8], bool)] = &[
        ("movaps reg", &[0x0f, 0x28, 0xc1], false),
        ("pxor reg", &[0x66, 0x0f, 0xef, 0xc1], false),
        ("movq xmm, rax", &[0x66, 0x48, 0x0f, 0x6e, 0xc0], false),
        ("movups load", &[0x0f, 0x10, 0x03], false),
        ("movups store", &[0x0f, 0x11, 0x03], false),
        ("movaps unaligned store", &[0x0f, 0x29, 0x43, 0x01], false),
        (
            "movups unmapped load",
            &[0x41, 0x0f, 0x10, 0x04, 0x24],
            false,
        ),
        (
            "movups unmapped store",
            &[0x41, 0x0f, 0x11, 0x04, 0x24],
            false,
        ),
        ("movsd xmm load", &[0xf2, 0x0f, 0x10, 0x03], false),
        ("movsd xmm store", &[0xf2, 0x0f, 0x11, 0x03], false),
        ("movss store", &[0xf3, 0x0f, 0x11, 0x03], false),
        ("addss reg", &[0xf3, 0x0f, 0x58, 0xc1], false),
        ("addps mem", &[0x0f, 0x58, 0x03], false),
        ("maskmovdqu", &[0x66, 0x0f, 0xf7, 0xc1], false),
        ("shufps", &[0x0f, 0xc6, 0xc1, 0x00], false),
        ("movntdq store", &[0x66, 0x0f, 0xe7, 0x03], false),
        ("ldmxcsr", &[0x0f, 0xae, 0x13], true),
        ("stmxcsr", &[0x0f, 0xae, 0x1b], true),
        ("ldmxcsr unmapped", &[0x41, 0x0f, 0xae, 0x14, 0x24], true),
        ("stmxcsr unmapped", &[0x41, 0x0f, 0xae, 0x1c, 0x24], true),
    ];

    for &(name, bytes, is_mxcsr) in sse_cases {
        for ts in [0u64, CR0_TS] {
            for tf in [0u64, 1 << 8] {
                let mut code = Vec::from(bytes);
                code.push(0xf4); // hlt
                let (mut cpu, mut mem, data) =
                    setup_cpl0_cpu(&code, Box::new(GuestCpuidView::default()));
                mem.write_gpa(data.raw(), &0x1f80u32.to_le_bytes());
                let sentinel = [0xaau8; 16];
                mem.write_gpa(data.raw() + 0x100, &sentinel);
                {
                    let ctx = cpu.context_mut();
                    ctx.cr4 &= !CR4_OSFXSR;
                    ctx.cr0 = (ctx.cr0 & !CR0_TS) | ts;
                    ctx.rflags = 0x2 | tf;
                    ctx.gpr[reg::RBX] = DATA_VA;
                    ctx.gpr[reg::RDI] = DATA_VA + 0x100;
                    ctx.gpr[reg::R12] = UNMAPPED_VA;
                    ctx.write_xmm(0, 0x1111_2222_3333_4444_5555_6666_7777_8888);
                    ctx.write_xmm(1, 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff);
                }
                let exit = cpu.step_block(&mut mem).unwrap();
                let label = if is_mxcsr {
                    "LDMXCSR/STMXCSR ran while CR4.OSFXSR was 0"
                } else {
                    "old SSE instruction ran while CR4.OSFXSR was 0"
                };
                assert_eq!(
                    exit,
                    SoftCpuExit::Exception(ud(CODE_VA)),
                    "{label}: {name} (ts={ts:#x}, tf={tf:#x}) got {exit:?}"
                );
                assert_eq!(
                    mem.read_gpa(data.raw() + 0x100, 16),
                    sentinel,
                    "{name} mutated memory before #UD"
                );
            }
        }
    }

    // Single step (TF=1) across `nop; movaps xmm0, xmm1`: `nop` raises #DB at movaps, then
    // `movaps` raises #UD (not #DB) at its own RIP.
    {
        let (mut cpu, mut mem, _) = setup_cpl0_cpu(
            &[0x90, 0x0f, 0x28, 0xc1, 0xf4],
            Box::new(GuestCpuidView::default()),
        );
        cpu.context_mut().cr4 &= !CR4_OSFXSR;
        cpu.context_mut().rflags = 0x2 | (1 << 8);
        cpu.context_mut().write_xmm(0, 0x1234);
        cpu.context_mut().write_xmm(1, 0x5678);
        step_exc(&mut cpu, &mut mem, X86Exception::debug(CODE_VA + 1));
        let exit = cpu.step_block(&mut mem).unwrap();
        assert_eq!(
            exit,
            SoftCpuExit::Exception(ud(CODE_VA + 1)),
            "old SSE instruction ran while CR4.OSFXSR was 0 under TF=1: {exit:?}"
        );
        assert_eq!(cpu.context().read_xmm(0), 0x1234);
    }

    // Instructions that must keep working while CR4.OSFXSR == 0 (including VEX forms).
    const CR0_EM: u64 = 1 << 2;
    const CR4_OSXSAVE: u64 = 1 << 18;
    let allowed: &[(&str, &[u8])] = &[
        ("movnti", &[0x48, 0x0f, 0xc3, 0x03]),
        ("pause", &[0xf3, 0x90]),
        ("lfence", &[0x0f, 0xae, 0xe8]),
        ("sfence", &[0x0f, 0xae, 0xf8]),
        ("mfence", &[0x0f, 0xae, 0xf0]),
        ("prefetcht0", &[0x0f, 0x18, 0x0b]),
        ("prefetchnta", &[0x0f, 0x18, 0x03]),
        ("clflush", &[0x0f, 0xae, 0x3b]),
        ("fxsave", &[0x0f, 0xae, 0x83, 0x00, 0x02, 0x00, 0x00]),
        ("fxrstor", &[0x0f, 0xae, 0x8b, 0x00, 0x02, 0x00, 0x00]),
        ("string movsd", &[0xa5]),
        ("x87 fnop", &[0xd9, 0xd0]),
        ("mmx movq", &[0x0f, 0x6f, 0x03]),
        ("mmx emms", &[0x0f, 0x77]),
        ("crc32", &[0xf2, 0x0f, 0x38, 0xf1, 0xc2]),
        ("popcnt", &[0xf3, 0x48, 0x0f, 0xb8, 0xc2]),
        ("vmaskmovdqu", &[0xc5, 0xf9, 0xf7, 0xc1]),
    ];

    let mut code = Vec::new();
    let mut offsets = Vec::new();
    for &(name, bytes) in allowed {
        offsets.push((name, code.len() as u64, bytes.len() as u64));
        code.extend_from_slice(bytes);
    }
    code.push(0xf4); // hlt

    let (mut cpu, mut mem, data) = setup_cpl0_cpu(&code, Box::new(GuestCpuidView::default()));
    mem.write_gpa(data.raw() + 0x40, &0xdead_beefu32.to_le_bytes());
    {
        let ctx = cpu.context_mut();
        ctx.cr4 = (ctx.cr4 | CR4_OSXSAVE) & !CR4_OSFXSR;
        ctx.xcr0 = 7;
        ctx.gpr[reg::RAX] = 0x1122_3344_5566_7788;
        ctx.gpr[reg::RBX] = DATA_VA;
        ctx.gpr[reg::RDX] = 0x00ff_00ff;
        ctx.gpr[reg::RSI] = DATA_VA + 0x40;
        ctx.gpr[reg::RDI] = DATA_VA + 0x80;
        ctx.write_xmm(0, 0x42);
        ctx.write_xmm(1, 0x80);
    }
    for (name, off, len) in offsets {
        let expected_next = CODE_VA + off + len;
        let exit = cpu.step_block(&mut mem).unwrap();
        assert_eq!(
            exit,
            SoftCpuExit::Continue {
                next_rip: expected_next
            },
            "{name} must keep working while CR4.OSFXSR == 0, got {exit:?}"
        );
    }
    assert_eq!(mem.read_u64(data.raw()), 0x1122_3344_5566_7788, "MOVNTI");
    assert_eq!(
        mem.read_u64(data.raw() + 0x80) as u32,
        0xdead_beef,
        "string MOVSD"
    );
    assert_eq!(mem.read_gpa(data.raw() + 0x84, 1)[0], 0x42, "VMASKMOVDQU");

    // VEX forms are gated by CR4.OSXSAVE/XCR0 (and CR0.TS), not by CR4.OSFXSR or CR0.EM.
    let vex_cases: &[(&str, &[u8])] = &[
        ("vmaskmovdqu", &[0xc5, 0xf9, 0xf7, 0xc1]),
        ("vmovdqu store", &[0xc5, 0xfa, 0x7f, 0x03]),
        ("vpxor", &[0xc5, 0xf1, 0xef, 0xc1]),
        ("vldmxcsr", &[0xc5, 0xf8, 0xae, 0x13]),
        ("vstmxcsr", &[0xc5, 0xf8, 0xae, 0x1b]),
    ];
    for &(name, bytes) in vex_cases {
        for &(mode, osfxsr, em) in &[
            ("usual controls", true, false),
            ("OSFXSR=0", false, false),
            ("EM=1", true, true),
            ("OSFXSR=0 and EM=1", false, true),
        ] {
            let mut vex_code = Vec::from(bytes);
            vex_code.push(0xf4);
            let (mut cpu, mut mem, data) =
                setup_cpl0_cpu(&vex_code, Box::new(GuestCpuidView::default()));
            mem.write_gpa(data.raw(), &0x1f80u32.to_le_bytes());
            {
                let ctx = cpu.context_mut();
                ctx.cr4 = (ctx.cr4 | CR4_OSXSAVE) & !CR4_OSFXSR;
                if osfxsr {
                    ctx.cr4 |= CR4_OSFXSR;
                }
                ctx.cr0 = (ctx.cr0 & !CR0_EM) | if em { CR0_EM } else { 0 };
                ctx.xcr0 = 7;
                ctx.gpr[reg::RBX] = DATA_VA;
                ctx.gpr[reg::RDI] = DATA_VA + 0x100;
                ctx.write_xmm(0, 0x55);
                ctx.write_xmm(1, 0x80);
            }
            let hlt_rip = CODE_VA + bytes.len() as u64;
            let mut exit = cpu.step_block(&mut mem).unwrap();
            if exit == (SoftCpuExit::Continue { next_rip: hlt_rip }) {
                exit = cpu.step_block(&mut mem).unwrap();
            }
            assert_eq!(
                exit,
                SoftCpuExit::Hlt {
                    rip: hlt_rip,
                    next_rip: hlt_rip + 1,
                },
                "{name} must run under {mode}, got {exit:?}"
            );
            if name == "vmaskmovdqu" {
                assert_eq!(
                    mem.read_gpa(data.raw() + 0x100, 1)[0],
                    0x55,
                    "vmaskmovdqu under {mode}"
                );
            }
        }
    }
}

/// Old SSE in the middle of a block (both cold and previously warmed/chained with OSFXSR=1 before
/// MOV CR4 clears OSFXSR) must fault at the SSE instruction's RIP; ordinary blocks with OSFXSR=1
/// stay multi-instruction and chained without stepping overhead.
#[test]
fn mid_block_sse_faults_without_osfxsr_and_chains_when_enabled() {
    const CR4_OSFXSR: u64 = 1 << 9;

    // 1. Cold mid-block old SSE (reg-reg, load, store, step_fp, MASKMOVDQU) with CR4.OSFXSR == 0.
    let mid_cases: &[(&str, &[u8])] = &[
        ("movaps", &[0x90, 0x0f, 0x28, 0xc1, 0xf4]),
        ("movups store", &[0x90, 0x0f, 0x11, 0x03, 0xf4]),
        ("movups load", &[0x90, 0x0f, 0x10, 0x03, 0xf4]),
        ("addss", &[0x90, 0xf3, 0x0f, 0x58, 0xc1, 0xf4]),
        ("maskmovdqu", &[0x90, 0x66, 0x0f, 0xf7, 0xc1, 0xf4]),
    ];
    for &(name, code) in mid_cases {
        let (mut cpu, mut mem, data) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
        let sentinel = [0x5au8; 16];
        mem.write_gpa(data.raw(), &sentinel);
        {
            let ctx = cpu.context_mut();
            ctx.cr4 &= !CR4_OSFXSR;
            ctx.gpr[reg::RBX] = DATA_VA;
            ctx.gpr[reg::RDI] = DATA_VA;
            ctx.write_xmm(0, 0x0102_0304);
            ctx.write_xmm(1, 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff);
        }
        let first = cpu.step_block(&mut mem).unwrap();
        assert_eq!(
            first,
            SoftCpuExit::Continue {
                next_rip: CODE_VA + 1
            },
            "mid-block old SSE ran after CR4.OSFXSR was cleared ({name} first step): {first:?}"
        );
        let second = cpu.step_block(&mut mem).unwrap();
        assert_eq!(
            second,
            SoftCpuExit::Exception(ud(CODE_VA + 1)),
            "mid-block old SSE ran after CR4.OSFXSR was cleared ({name} second step): {second:?}"
        );
        assert_eq!(mem.read_gpa(data.raw(), 16), sentinel);
        assert_eq!(cpu.context().read_xmm(0), 0x0102_0304);
    }

    // 2. Warmed multi-instruction loop + block C (`inc r11; movaps xmm0, xmm1; hlt`) on SoftMachine:
    //    Pass 0 warms and chains with OSFXSR=1 (zero stepping launches, high chaining).
    //    Pass 1 executes `mov cr4, rax` clearing OSFXSR right before entering already-cached C.
    //    Pass 2 restores OSFXSR=1 and verifies chaining resumes with zero new stepping launches.
    let mut code = vec![
        // A (loop, 15 bytes): inc rcx; movaps xmm0, xmm1; movups [rbx], xmm0; cmp rcx, 20; jb A
        0x48, 0xff, 0xc1, // inc rcx (3)
        0x0f, 0x28, 0xc1, // movaps xmm0, xmm1 (3)
        0x0f, 0x11, 0x03, // movups [rbx], xmm0 (3)
        0x48, 0x83, 0xf9, 0x14, // cmp rcx, 20 (4)
        0x72, 0xf1, // jb -15 (2)
    ];
    // B: mov cr4, rax (3 bytes)
    code.extend_from_slice(&[0x0f, 0x22, 0xe0]);
    let c_va = CODE_VA + code.len() as u64;
    // C: inc r11 (3); movaps xmm0, xmm1 (3); hlt (1)
    code.extend_from_slice(&[0x49, 0xff, 0xc3, 0x0f, 0x28, 0xc1, 0xf4]);
    let hlt_va = c_va + 6;
    let ud_handler_off = 0x100usize;
    let ud_handler_va = CODE_VA + ud_handler_off as u64;
    code.resize(ud_handler_off, 0x90);
    // #UD ISR: mov r13, [rsp]; hlt
    code.extend_from_slice(&[0x4c, 0x8b, 0x2c, 0x24, 0xf4]);
    let ud_hlt_va = ud_handler_va + 4;

    let (_, mut mem, data_frame) = setup_cpl0_cpu(&code, Box::new(GuestCpuidView::default()));
    let gdt_bytes: Vec<u8> = GDT.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.write_gpa(data_frame.raw() + 0x200, &gdt_bytes);
    mem.write_gpa(
        data_frame.raw() + 0x400 + 6 * 16,
        &idt_gate64(ud_handler_va, 0x08, 0, 0, true),
    );
    let mut machine = SoftMachine::new(mem, Box::new(GuestCpuidView::default())).unwrap();
    {
        let ctx = machine.context_mut();
        enter_cpl0(ctx, CODE_VA);
        ctx.gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA + 0x200);
        ctx.idtr = DescriptorTablePtr::new(0x0fff, DATA_VA + 0x400);
    }
    let cr4_on = machine.context().cr4 | CR4_OSFXSR;
    let cr4_off = cr4_on & !CR4_OSFXSR;

    let run_chained = |machine: &mut SoftMachine<Cpl0TestMemory>| -> SoftMachineExit {
        let mut session = machine.running();
        for _ in 0..100 {
            if let Some(exit) = session.run_chain(64, &|| false, |_, _| {}).unwrap().exit {
                return exit;
            }
        }
        panic!("chain budget exhausted");
    };

    // Pass 0: OSFXSR stays 1; warms A (chained) and C (multi-instruction with mid-block movaps).
    {
        let ctx = machine.context_mut();
        ctx.cr4 = cr4_on;
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R11] = 0;
        ctx.gpr[reg::R13] = 0;
        ctx.gpr[reg::RAX] = cr4_on;
        ctx.gpr[reg::RBX] = DATA_VA;
        ctx.write_xmm(1, 0x1234_5678);
    }
    let exit0 = run_chained(&mut machine);
    assert_eq!(
        exit0,
        SoftMachineExit::Hlt {
            rip: hlt_va,
            next_rip: hlt_va + 1,
        }
    );
    assert_eq!(machine.context().gpr[reg::R11], 1);
    assert_eq!(
        machine.cpu().stepping_launch_count(),
        0,
        "ordinary blocks with CR4.OSFXSR=1 must not enter stepping mode"
    );
    assert!(
        machine.cpu().chained_block_count() >= 10,
        "ordinary blocks with old SSE must keep chaining (chained={})",
        machine.cpu().chained_block_count()
    );

    // Pass 1: A chains with OSFXSR=1, then B clears OSFXSR=0 right before already-cached C.
    {
        let ctx = machine.context_mut();
        ctx.halted = false;
        ctx.cr4 = cr4_on;
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R11] = 0;
        ctx.gpr[reg::R13] = 0;
        ctx.gpr[reg::RAX] = cr4_off;
        ctx.write_xmm(0, 0xaaaa);
        ctx.write_xmm(1, 0xbbbb);
    }
    let exit1 = run_chained(&mut machine);
    assert_eq!(
        exit1,
        SoftMachineExit::Hlt {
            rip: ud_hlt_va,
            next_rip: ud_hlt_va + 1,
        },
        "mid-block old SSE ran after CR4.OSFXSR was cleared: got {exit1:?}"
    );
    assert_eq!(
        machine.context().gpr[reg::R13],
        c_va + 3,
        "mid-block old SSE ran after CR4.OSFXSR was cleared (wrong #UD RIP)"
    );
    assert_eq!(
        machine.context().gpr[reg::R11],
        1,
        "inc r11 before movaps must run"
    );

    // Pass 2: restore OSFXSR=1; chaining resumes with zero new stepping launches.
    let step_before = machine.cpu().stepping_launch_count();
    let chained_before = machine.cpu().chained_block_count();
    {
        let ctx = machine.context_mut();
        ctx.halted = false;
        ctx.cr4 = cr4_on;
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R11] = 0;
        ctx.gpr[reg::R13] = 0;
        ctx.gpr[reg::RAX] = cr4_on;
    }
    let exit2 = run_chained(&mut machine);
    assert_eq!(
        exit2,
        SoftMachineExit::Hlt {
            rip: hlt_va,
            next_rip: hlt_va + 1,
        }
    );
    assert_eq!(
        machine.cpu().stepping_launch_count(),
        step_before,
        "restoring CR4.OSFXSR=1 must leave stepping mode"
    );
    assert!(
        machine.cpu().chained_block_count() >= chained_before + 10,
        "restoring CR4.OSFXSR=1 must resume chaining"
    );
}

impl Cpl0TestMemory {
    fn extents(&self) -> &ExtentTable {
        &self.extents
    }
}

/// Compilers set "denormals are zero" when a program starts, for `-ffast-math`.
#[test]
fn a_program_may_take_small_numbers_for_zero() {
    const DAZ: u32 = 1 << 6;
    // ldmxcsr [rbx]; stmxcsr [rbx + 4]; fxsave [rbx + 0x200]; fxrstor [rbx + 0x200]
    let code = b"\x0f\xae\x13\x0f\xae\x5b\x04\x0f\xae\x83\0\x02\0\0\x0f\xae\x8b\0\x02\0\0";
    let (mut cpu, mut mem, data) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
    cpu.context_mut().cr4 |= 1 << 9;
    cpu.context_mut().gpr[reg::RBX] = DATA_VA;
    let word = |mem: &Cpl0TestMemory, at: u64| mem.read_u64(data.raw() + at) as u32;
    mem.write_gpa(data.raw(), &(0x1f80 | DAZ).to_le_bytes());
    for next in [3, 7, 14, 21] {
        step_ok(&mut cpu, &mut mem, CODE_VA + next);
    }
    assert_eq!(word(&mem, 4), 0x1f80 | DAZ, "STMXCSR");
    assert_eq!(word(&mem, 0x200 + 24), 0x1f80 | DAZ, "FXSAVE");
    assert_eq!(word(&mem, 0x200 + 28), 0xffff, "the bits that there are");
    // Bit 16 isn't there.
    mem.write_gpa(data.raw(), &0x1_1f80u32.to_le_bytes());
    cpu.context_mut().rip = CODE_VA;
    step_exc(&mut cpu, &mut mem, gp(CODE_VA, 0));
}

const FSGSBASE: u64 = 1 << 16;
const UNUSABLE: u32 = SoftSegment::UNUSABLE_BIT;

/// Runs one instruction at `rip`, in the kernel or in a program. The code page is the same.
fn step_at(cpu: &mut SoftCpu, mem: &mut Cpl0TestMemory, cpl: u8, rip: u64) -> SoftCpuExit {
    let ctx = cpu.context_mut();
    if cpl == 0 {
        enter_cpl0(ctx, rip);
    } else {
        enter_cpl3(ctx, rip);
    }
    cpu.step_block(mem).unwrap()
}

/// Our kernel finds its own CPU with `RDGSBASE`, and a program keeps its thread in FS.
#[test]
fn fs_and_gs_have_bases_that_instructions_read_and_write() {
    let code = [
        b"\xf3\x48\x0f\xae\xd8".as_slice(), // 0: wrgsbase rax
        b"\x65\x48\x8b\x0c\x25\0\0\0\0",    // 5: mov rcx, gs:[0]
        b"\xf3\x48\x0f\xae\xca",            // 14: rdgsbase rdx
        b"\xf3\x0f\xae\xce",                // 19: rdgsbase esi
        b"\xf3\x0f\xae\xd0",                // 23: wrfsbase eax
        b"\xf3\x48\x0f\xae\xc3",            // 27: rdfsbase rbx
        b"\xf3\x49\x0f\xae\xd1",            // 32: wrfsbase r9
        b"\xf3\x41\x0f\xae\xc2",            // 37: rdfsbase r10d
        b"\xf4",                            // 42: hlt
    ]
    .concat();
    let (mut cpu, mut mem, data) = setup_cpl0_cpu(&code, Box::new(GuestCpuidView::default()));
    let user = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user.raw(), &code);
    mem.write_gpa(data.raw(), &0x1122_3344_5566_7788u64.to_le_bytes());
    // The kernel must allow it.
    for (cpl, at) in [(0, CODE_VA), (3, USER_CODE_VA)] {
        for off in [0, 14, 19, 23, 27, 32, 37] {
            let exit = step_at(&mut cpu, &mut mem, cpl, at + off);
            assert_eq!(exit, SoftCpuExit::Exception(ud(at + off)), "without CR4");
        }
    }
    cpu.context_mut().cr4 |= FSGSBASE;
    let ctx = cpu.context_mut();
    ctx.gpr[reg::RAX] = DATA_VA;
    ctx.gpr[reg::R9] = u64::MAX;
    (ctx.gpr[reg::RSI], ctx.gpr[reg::R10]) = (u64::MAX, u64::MAX);
    ctx.rflags = 0x8d7;
    // One block, so the load finds the base that the instruction before it has written.
    let exit = step_at(&mut cpu, &mut mem, 0, CODE_VA);
    let hlt = CODE_VA + 42;
    assert_eq!(
        exit,
        SoftCpuExit::Hlt {
            rip: hlt,
            next_rip: hlt + 1
        }
    );
    let ctx = cpu.context();
    assert_eq!(ctx.gpr[reg::RCX], 0x1122_3344_5566_7788, "gs:[0]");
    assert_eq!(ctx.gpr[reg::RDX], DATA_VA, "RDGSBASE");
    assert_eq!(
        ctx.gpr[reg::RSI],
        DATA_VA & 0xffff_ffff,
        "RDGSBASE, 32 bits"
    );
    assert_eq!(
        ctx.gpr[reg::RBX],
        DATA_VA & 0xffff_ffff,
        "WRFSBASE, 32 bits"
    );
    assert_eq!(ctx.gpr[reg::R10], 0xffff_ffff, "WRFSBASE, 64 bits");
    assert_eq!((ctx.fs_base(), ctx.fs.base), (u64::MAX, u64::MAX));
    assert_eq!((ctx.gs_base(), ctx.gs.base), (DATA_VA, DATA_VA));
    assert_eq!(ctx.rflags, 0x8d7, "no flag changes");
    // A program may do the same, and an address that can't be one changes nothing.
    cpu.context_mut().gpr[reg::RAX] = NON_CANON;
    for (cpl, at) in [(0, CODE_VA), (3, USER_CODE_VA)] {
        let exit = step_at(&mut cpu, &mut mem, cpl, at);
        assert_eq!(exit, SoftCpuExit::Exception(gp(at, 0)));
        assert_eq!(cpu.context().gs_base(), DATA_VA);
    }
}

/// An LDT has a descriptor in the GDT, and it has segments of its own.
#[test]
fn lldt_loads_what_the_gdt_says_of_an_ldt() {
    // lldt ax; lldt [rbx]; mov ds, ecx
    let code = b"\x0f\x00\xd0\x0f\x00\x13\x8e\xd9";
    let (mut cpu, mut mem, data) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
    cpu.context_mut().gdtr = DescriptorTablePtr::new(0x37, DATA_VA + 0x100);
    cpu.context_mut().gpr[reg::RBX] = DATA_VA;
    let (entry, table) = (data.raw() + 0x100 + 0x28, DATA_VA + 0x400);
    // A selector that isn't in the GDT, or behind its end.
    for sel in [0x2cu16, 0x30, 0x38, 0x3b] {
        step_rax_gp(&mut cpu, &mut mem, CODE_VA, sel.into(), u32::from(sel & !3));
    }
    let gp28 = gp(CODE_VA, 0x28);
    for (desc, exc) in [
        (tss64(table, 0xf, 0x9, false, true, 0), gp28), // a TSS
        (tss64(table, 0xf, 0x2, true, true, 0), gp28),  // a data segment
        (tss64(table, 0xf, 0x2, false, true, 1), gp28), // the upper half says that it has a type, too
        (tss64(NON_CANON, 0xf, 0x2, false, true, 0), gp28),
        (tss64(table, 0xf, 0x2, false, false, 0), np(CODE_VA, 0x28)),
    ] {
        mem.write_gpa(entry, &desc);
        cpu.context_mut().rip = CODE_VA;
        cpu.context_mut().gpr[reg::RAX] = 0x28;
        step_exc(&mut cpu, &mut mem, exc);
    }
    // Entry 0 of an LDT is as good as any.
    let segment = 0x00cf_f200_0000_ffffu64;
    mem.write_gpa(data.raw() + 0x400, &segment.to_le_bytes());
    let ldt = tss64(table, 0xf, 0x2, false, true, 0);
    mem.write_gpa(entry, &ldt);
    mem.write_gpa(data.raw(), &0x28u16.to_le_bytes());
    cpu.context_mut().rip = CODE_VA + 3;
    step_ok(&mut cpu, &mut mem, CODE_VA + 6);
    let ldtr = cpu.context().ldtr;
    assert_eq!(
        (ldtr.selector.bits(), ldtr.base, ldtr.limit),
        (0x28, table, 0xf)
    );
    assert_eq!(mem.read_gpa(entry, 16), ldt, "nobody marks an LDT as busy");
    cpu.context_mut().gpr[reg::RCX] = 7;
    step_ok(&mut cpu, &mut mem, CODE_VA + 8);
    let ds = cpu.context().ds;
    assert_eq!(
        (ds.selector.bits(), ds.limit, ds.ar),
        (7, 0xffff_ffff, 0xc0f3)
    );
    assert_eq!(
        mem.read_u64(data.raw() + 0x400),
        segment | 1 << 40,
        "accessed"
    );
    // With a null selector there is no LDT any more. Its bits 0 and 1 don't matter.
    for null in [0, 3] {
        step_ok_at(&mut cpu, &mut mem, CODE_VA, null, 3);
        assert_ne!(cpu.context().ldtr.ar & UNUSABLE, 0);
        cpu.context_mut().rip = CODE_VA + 6;
        step_exc(&mut cpu, &mut mem, gp(CODE_VA + 6, 4));
    }
    assert_cpl3_exc(b"\x0f\x00\xd0", 0, gp(USER_CODE_VA, 0));
}

/// As [`step_rax_gp`], for what goes well and is `len` bytes long.
fn step_ok_at(cpu: &mut SoftCpu, mem: &mut Cpl0TestMemory, rip: u64, rax: u64, len: u64) {
    cpu.context_mut().rip = rip;
    cpu.context_mut().gpr[reg::RAX] = rax;
    step_ok(cpu, mem, rip + len);
}

/// The kernel's entry loads every segment register. A program may as well, and before this it could stop the machine with
/// two bytes.
#[test]
fn a_segment_register_takes_what_its_descriptor_allows() {
    // Each at its number times 4: mov ss, eax; mov ds, eax; mov es, eax; mov fs, eax; mov gs, eax; mov cs, eax
    let code = b"\x8e\xd0\xf4\xf4\x8e\xd8\xf4\xf4\x8e\xc0\xf4\xf4\x8e\xe0\xf4\xf4\x8e\xe8\xf4\xf4\x8e\xc8\xf4\xf4";
    const SS: u64 = 0;
    const FS: u64 = 12;
    const GS: u64 = 16;
    const CS: u64 = 20;
    let (mut cpu, mut mem, data) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
    let user = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user.raw(), code);
    // Base 0x12345678, limit 0xabcde, 32 bits. Behind the first five: as each name says.
    let segment = |access: u64| 0x1250_0034_5678_bcdeu64 | 0xa << 48 | access << 40;
    let table = [
        GDT[0],
        GDT[1],
        GDT[2],
        GDT[3],
        GDT[4],
        segment(0xf2), // 0x28: a program's, writable, never used
        segment(0x72), // 0x30: the same, but not present
        segment(0xf0), // 0x38: a program's, only to read
        segment(0xf8), // 0x40: a program's code that nobody may read
        segment(0xfa), // 0x48: a program's code, readable
        segment(0x9e), // 0x50: the kernel's code, readable and conforming
        segment(0x92), // 0x58: the kernel's, writable
        segment(0x82), // 0x60: an LDT
        segment(0x12), // 0x68: the kernel's, writable, but not present
    ];
    let bytes: Vec<u8> = table.iter().flat_map(|w| w.to_le_bytes()).collect();
    let limit = (bytes.len() - 1) as u16;
    cpu.context_mut().gdtr = DescriptorTablePtr::new(limit, DATA_VA);
    let gp_ = |err| Some((13, err));
    let (np_, ss_) = (|err| Some((11, err)), |err| Some((12, err)));
    let all = [4, 8, FS, GS];
    /// Which instructions, at which CPL, with which selector, and the fault.
    type Load<'a> = (&'a [u64], u8, u16, Option<(u8, u32)>);
    let cases: &[Load] = &[
        (&all, 0, 0, None),
        (&all, 3, 0, None),
        (&all, 3, 3, None),
        (&all, 3, 0x2b, None),
        (&all, 0, 0x2b, None),
        (&all, 0, 0x28, None),
        (&all, 3, 0x33, np_(0x30)),
        (&all, 3, 0x3b, None),
        (&all, 3, 0x43, gp_(0x40)),
        (&all, 3, 0x4b, None),
        // Everybody may read conforming code.
        (&all, 3, 0x53, None),
        (&all, 3, 0x58, gp_(0x58)),
        (&all, 0, 0x5b, gp_(0x58)),
        (&all, 0, 0x58, None),
        (&all, 0, 0x60, gp_(0x60)),
        (&all, 0, 0x70, gp_(0x70)),
        (&all, 0, 0x2c, gp_(0x2c)), // there is no LDT
        (&[SS], 0, 0, None),
        (&[SS], 0, 3, gp_(0)),
        (&[SS], 3, 3, gp_(0)),
        (&[SS], 3, 0x2b, None),
        (&[SS], 3, 0x28, gp_(0x28)),
        (&[SS], 0, 0x28, gp_(0x28)),
        (&[SS], 3, 0x3b, gp_(0x38)),
        (&[SS], 3, 0x4b, gp_(0x48)),
        (&[SS], 3, 0x33, ss_(0x30)),
        (&[SS], 0, 0x58, None),
        (&[SS], 0, 0x68, ss_(0x68)),
    ];
    for &(registers, cpl, sel, wrong) in cases {
        for &which in registers {
            let what = format!("{which} from {sel:#x}, CPL {cpl}");
            mem.write_gpa(data.raw(), &bytes);
            let at = if cpl == 0 { CODE_VA } else { USER_CODE_VA } + which;
            let ctx = cpu.context_mut();
            for base in [MSR_IA32_FS_BASE, MSR_IA32_GS_BASE] {
                ctx.write_msr(base, DATA_VA, MsrCapabilities::default())
                    .unwrap();
            }
            // Only 16 bits of the register count.
            ctx.gpr[reg::RAX] = 0xffff_ffff_ffff_0000 | u64::from(sel);
            ctx.interrupt_shadow = false;
            let exit = step_at(&mut cpu, &mut mem, cpl, at);
            let ctx = cpu.context();
            let entry = u64::from(sel & !7);
            let now = (entry < bytes.len() as u64).then(|| mem.read_u64(data.raw() + entry));
            let before = table.get(usize::from(sel >> 3)).copied();
            if let Some((vector, err)) = wrong {
                let SoftCpuExit::Exception(e) = exit else {
                    panic!("{what}: {exit:?}");
                };
                assert_eq!(
                    (e.vector as u8, e.error_code, e.rip),
                    (vector, Some(err), at),
                    "{what}"
                );
                assert_eq!(now, before, "{what}: a fault marks nothing");
                assert_eq!(ctx.fs_base(), DATA_VA, "{what}");
                continue;
            }
            assert_eq!(exit, SoftCpuExit::Continue { next_rip: at + 2 }, "{what}");
            let got = [ctx.ss, ctx.ds, ctx.es, ctx.fs, ctx.gs][which as usize / 4];
            assert_eq!(got.selector.bits(), sel, "{what}");
            // No interrupt comes between this and the next instruction, which loads RSP.
            assert_eq!(ctx.interrupt_shadow, which == SS, "{what}");
            let base = if sel & !3 == 0 { 0 } else { 0x1234_5678 };
            if sel & !3 == 0 {
                assert_ne!(got.ar & UNUSABLE, 0, "{what}");
            } else {
                assert_eq!((got.base, got.limit), (base, 0xa_bcde), "{what}");
                assert_eq!(
                    now,
                    before.map(|d| d | 1 << 40),
                    "{what}: it's marked as used"
                );
            }
            let bases = [(FS, ctx.fs_base()), (GS, ctx.gs_base())];
            for (register, is) in bases {
                assert_eq!(is, if which == register { base } else { DATA_VA }, "{what}");
            }
        }
    }
    assert_eq!(
        step_at(&mut cpu, &mut mem, 0, CODE_VA + CS),
        SoftCpuExit::Exception(ud(CODE_VA + CS)),
        "nobody loads CS like this"
    );
}

/// `MOV` from a segment register writes 16 bits into memory, and a whole register of 32 or 64 bits.
#[test]
fn a_program_may_read_segment_registers() {
    // mov [rbx], cs; mov eax, ds; mov rcx, ss; mov dx, fs; mov [rbx + 2], gs; mov r9d, es
    let code = b"\x8c\x0b\x8c\xd8\x48\x8c\xd1\x66\x8c\xe2\x8c\x6b\x02\x41\x8c\xc1";
    let (mut cpu, mut mem, _) = setup_cpl0_cpu(b"\xf4", Box::new(GuestCpuidView::default()));
    let user = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user.raw(), code);
    let data = mem.map_page(USER_CODE_VA + 0x1000, Perms::USER_RW);
    let all = u64::MAX;
    mem.write_gpa(data.raw(), &all.to_le_bytes());
    let ctx = cpu.context_mut();
    enter_cpl3(ctx, USER_CODE_VA);
    ctx.gpr = [all; 16];
    ctx.gpr[reg::RBX] = USER_CODE_VA + 0x1000;
    (ctx.ds.selector, ctx.es.selector) = (Selector::new(0x11), Selector::new(0x22));
    (ctx.fs.selector, ctx.gs.selector) = (Selector::new(0x33), Selector::new(0x44));
    let mut at = USER_CODE_VA;
    for len in [2, 2, 3, 3, 3, 3] {
        at += len;
        step_ok(&mut cpu, &mut mem, at);
    }
    let gpr = &cpu.context().gpr;
    assert_eq!(gpr[reg::RAX], 0x11);
    assert_eq!(gpr[reg::RCX], 0x1b);
    assert_eq!(gpr[reg::RDX], all << 16 | 0x33);
    assert_eq!(gpr[reg::R9], 0x22);
    assert_eq!(mem.read_u64(data.raw()), all << 32 | 0x44 << 16 | 0x23);
}

/// What `LAR`, `LSL`, `VERR` and `VERW` say of a segment, and nothing if ZF is 0. The tables were measured on a Ryzen 9
/// 7950X3D: with `modify_ldt` for the segments of a program, for limits in bytes and in pages.
#[test]
fn a_program_may_ask_what_it_can_do_with_a_segment() {
    // lar eax, edx; lsl ecx, edx; verr dx; verw dx
    let code = b"\x0f\x02\xc2\x0f\x03\xca\x0f\x00\xe2\x0f\x00\xea";
    let (mut cpu, mut mem, data) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
    let user = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user.raw(), code);
    // The LDT: base 0x12345000, limit 0xabcde, and the other bits from `LAR`.
    let measured: [(u32, u32, [bool; 2]); 24] = [
        (0x5af300, 0x000a_bcde, [true, true]),
        (0x5a7300, 0x000a_bcde, [true, true]),
        (0xdaf300, 0xabcd_efff, [true, true]),
        (0xda7300, 0xabcd_efff, [true, true]),
        (0x5af100, 0x000a_bcde, [true, false]),
        (0x5a7100, 0x000a_bcde, [true, false]),
        (0xdaf100, 0xabcd_efff, [true, false]),
        (0xda7100, 0xabcd_efff, [true, false]),
        (0x5af700, 0x000a_bcde, [true, true]),
        (0x5a7700, 0x000a_bcde, [true, true]),
        (0xdaf700, 0xabcd_efff, [true, true]),
        (0xda7700, 0xabcd_efff, [true, true]),
        (0x5af500, 0x000a_bcde, [true, false]),
        (0xda7500, 0xabcd_efff, [true, false]),
        (0x5afb00, 0x000a_bcde, [true, false]),
        (0x5a7b00, 0x000a_bcde, [true, false]),
        (0xdafb00, 0xabcd_efff, [true, false]),
        (0xda7b00, 0xabcd_efff, [true, false]),
        (0x5af900, 0x000a_bcde, [false, false]),
        (0xda7900, 0xabcd_efff, [false, false]),
        (0x5a7f00, 0x000a_bcde, [true, false]),
        (0xda7f00, 0xabcd_efff, [true, false]),
        (0x5a7d00, 0x000a_bcde, [false, false]),
        (0xda7d00, 0xabcd_efff, [false, false]),
    ];
    for (i, (lar, ..)) in measured.iter().enumerate() {
        let desc = 0x1200_0034_5000_bcdeu64 | u64::from(*lar) << 32;
        mem.write_gpa(data.raw() + 0x400 + 8 * i as u64, &desc.to_le_bytes());
    }
    let mut ask = |cpl: u8, sel: u16| {
        let at = if cpl == 0 { CODE_VA } else { USER_CODE_VA };
        cpu.context_mut().gdtr = DescriptorTablePtr::new(0x7f, DATA_VA);
        cpu.context_mut().ldtr = SoftSegment {
            selector: Selector::new(0x50),
            base: DATA_VA + 0x400,
            limit: 8 * 24 - 1,
            ar: 0x82,
        };
        let mut said = [0; 4];
        for (i, said) in said.iter_mut().enumerate() {
            let ctx = cpu.context_mut();
            (ctx.gpr[reg::RAX], ctx.gpr[reg::RCX]) = (u64::MAX, u64::MAX);
            ctx.gpr[reg::RDX] = 0xffff_0000 | u64::from(sel);
            // Every other flag stays, and ZF is whatever it isn't.
            ctx.rflags = 0x897 | u64::from(cpl == 0) << 6;
            let next = at + 3 * i as u64;
            let exit = step_at(&mut cpu, &mut mem, cpl, next);
            assert_eq!(exit, SoftCpuExit::Continue { next_rip: next + 3 });
            let ctx = cpu.context();
            assert_eq!(ctx.rflags & !0x40, 0x897, "only ZF changes");
            let yes = ctx.rflags & 0x40 != 0;
            let value = [ctx.gpr[reg::RAX], ctx.gpr[reg::RCX], u64::MAX, u64::MAX][i];
            if !yes || i > 1 {
                assert_eq!(value, u64::MAX, "it has no answer, and it left one");
            }
            *said = match (yes, i) {
                (false, _) => 0,
                (true, 0 | 1) => value,
                (true, _) => 1,
            };
        }
        said
    };
    for (i, &(lar, lsl, [read, write])) in measured.iter().enumerate() {
        for (cpl, rpl) in [(3, 3), (3, 0), (0, 3), (0, 0)] {
            let want = [lar.into(), lsl.into(), read.into(), write.into()];
            assert_eq!(ask(cpl, (i << 3) as u16 | 4 | rpl), want, "entry {i}");
        }
    }
    // The GDT: what the manual says, since only a kernel could ask a CPU.
    let gdt = [
        GDT[0],
        0x00af_9b00_0000_ffff, // 0x08: the kernel's code, 4 GiB
        0x00cf_9300_0000_ffff, // 0x10: the kernel's data
        0x00cf_9f00_0000_ffff, // 0x18: the kernel's code, conforming
        0x0000_8200_0000_0067, // 0x20: an LDT
        0,
        0x0000_8900_0000_0067, // 0x30: a TSS
        0,
        0x0000_8b00_0000_0067, // 0x40: a busy one
        0,
        0x0000_8c00_0008_0067, // 0x50: a call gate
        0,
        0x0000_8e00_0008_0067, // 0x60: an interrupt gate, which never lies here
        0x0000_8f00_0008_0067, // 0x68: a trap gate
        0x0000_8200_0000_0067, // 0x70: an LDT whose upper half has a type
        0x0000_0100_0000_0000,
    ];
    let bytes: Vec<u8> = gdt.iter().flat_map(|w| u64::to_le_bytes(*w)).collect();
    mem.write_gpa(data.raw(), &bytes);
    let mut ask = |cpl: u8, sel: u16| {
        let at = if cpl == 0 { CODE_VA } else { USER_CODE_VA };
        cpu.context_mut().gdtr = DescriptorTablePtr::new(0x7f, DATA_VA);
        [0, 1, 2, 3].map(|i| {
            let ctx = cpu.context_mut();
            (ctx.gpr[reg::RAX], ctx.gpr[reg::RCX]) = (1, 1);
            ctx.gpr[reg::RDX] = sel.into();
            let exit = step_at(&mut cpu, &mut mem, cpl, at + 3 * i);
            assert_eq!(
                exit,
                SoftCpuExit::Continue {
                    next_rip: at + 3 * i + 3
                }
            );
            let ctx = cpu.context();
            let yes = ctx.rflags & 0x40 != 0;
            let value = [ctx.gpr[reg::RAX], ctx.gpr[reg::RCX], 1, 1][i as usize];
            if yes { value } else { 0 }
        })
    };
    let (all, none) = (0xffff_ffff, [0; 4]);
    for (sel, kernel) in [
        (0u16, none),
        (0x08, [0xaf_9b00, all, 1, 0]),
        (0x10, [0xcf_9300, all, 1, 1]),
        (0x18, [0xcf_9f00, all, 1, 0]),
        (0x20, [0x8200, 0x67, 0, 0]),
        (0x28, none),
        (0x30, [0x8900, 0x67, 0, 0]),
        (0x40, [0x8b00, 0x67, 0, 0]),
        (0x50, [0x8c00, 0, 0, 0]),
        (0x60, none),
        (0x68, none),
        (0x70, [0x8200, 0, 0, 0]),
        (0x80, none), // behind the end
        (0xfff8, none),
    ] {
        assert_eq!(ask(0, sel), kernel, "{sel:#x} for the kernel");
        // Whatever is the kernel's, a program can't see, but for conforming code. Nor can the kernel for a program.
        let program = if sel == 0x18 { kernel } else { none };
        assert_eq!(ask(3, sel | 3), program, "{sel:#x} for a program");
        assert_eq!(
            ask(0, sel | 3),
            program,
            "{sel:#x} for a program, by the kernel"
        );
    }
}

/// The selector may lie in memory, and then its page may be missing.
#[test]
fn a_selector_in_memory_is_two_bytes() {
    // lar eax, [rbx]; lar cx, dx; lsl rsi, [rbx]; verr [rbx]; mov ds, [rbx]
    let code = b"\x0f\x02\x03\x66\x0f\x02\xca\x48\x0f\x03\x33\x0f\x00\x23\x8e\x1b";
    let (mut cpu, mut mem, data) = setup_cpl0_cpu(code, Box::new(GuestCpuidView::default()));
    let bytes: Vec<u8> = GDT.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.write_gpa(data.raw() + 0x100, &bytes);
    cpu.context_mut().gdtr = DescriptorTablePtr::new(0x27, DATA_VA + 0x100);
    // The page ends behind it.
    mem.write_gpa(data.raw() + 0xffe, &0x10u16.to_le_bytes());
    let ctx = cpu.context_mut();
    ctx.gpr[reg::RBX] = DATA_VA + 0xffe;
    ctx.gpr[reg::RCX] = u64::MAX;
    ctx.gpr[reg::RSI] = u64::MAX;
    ctx.gpr[reg::RDX] = 8;
    for next in [3, 7, 11, 14, 16] {
        step_ok(&mut cpu, &mut mem, CODE_VA + next);
        assert!(next == 16 || cpu.context().rflags & 0x40 != 0);
    }
    let gpr = &cpu.context().gpr;
    assert_eq!(gpr[reg::RAX], 0x9300);
    assert_eq!(gpr[reg::RCX], 0xffff_ffff_ffff_9b00);
    assert_eq!(gpr[reg::RSI], 0);
    assert_eq!(cpu.context().ds.selector.bits(), 0x10);
    for at in [0, 7, 11, 14] {
        cpu.context_mut().gpr[reg::RBX] = DATA_VA + 0xfff;
        cpu.context_mut().rip = CODE_VA + at;
        step_exc(&mut cpu, &mut mem, pf(CODE_VA + at, 0, DATA_VA + 0x1000));
        cpu.context_mut().gpr[reg::RBX] = NON_CANON;
        cpu.context_mut().rip = CODE_VA + at;
        step_exc(&mut cpu, &mut mem, gp(CODE_VA + at, 0));
    }
}

/// Who steps through a program never stops between a new stack segment and the RSP that belongs to it. A real CPU, an AMD
/// Ryzen 9 7950X3D, stopped at the same places.
#[test]
fn a_debugger_doesnt_stop_behind_a_new_stack_segment() {
    // nop; mov ss, eax; nop; nop; mov ds, eax; nop
    let code = b"\x90\x8e\xd0\x90\x90\x8e\xd8\x90";
    let (mut cpu, mut mem, data) = setup_cpl0_cpu(b"\xf4", Box::new(GuestCpuidView::default()));
    let user = mem.map_page(USER_CODE_VA, Perms::USER_RX);
    mem.write_gpa(user.raw(), code);
    let gdt: Vec<u8> = GDT.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.write_gpa(data.raw(), &gdt);
    let ctx = cpu.context_mut();
    ctx.gdtr = DescriptorTablePtr::new(0x27, DATA_VA);
    enter_cpl3(ctx, USER_CODE_VA);
    ctx.gpr[reg::RAX] = 0x1b;
    ctx.rflags |= 1 << 8;
    let mut stops = Vec::new();
    while cpu.context().rip < USER_CODE_VA + 8 {
        match cpu.step_block(&mut mem).unwrap() {
            SoftCpuExit::Continue { .. } => {}
            SoftCpuExit::Exception(e) => {
                assert_eq!(e, X86Exception::debug(e.rip));
                stops.push(e.rip - USER_CODE_VA);
            }
            other @ (SoftCpuExit::Hlt { .. }
            | SoftCpuExit::Sensitive { .. }
            | SoftCpuExit::Syscall { .. }
            | SoftCpuExit::SoftwareInterrupt { .. }) => panic!("{other:?}"),
        }
    }
    assert_eq!(stops, [1, 4, 5, 7, 8]);
}
