//! Local xAPIC (`ID`, `TPR`/`CR8`, `PPR`, `EOI`, `SVR`, `IRR`/`ISR`, `ESR`, `ICR`, `LVT` timer),
//! `IA32_TSC_DEADLINE` timer, and two-vCPU wake/IPI equivalence tests (`carrick-sh/carrick#670`).

#![cfg(target_arch = "x86_64")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::NonZeroU64;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use carrick_softcpu_x86::{
    ApicCluster, DescriptorTablePtr, ExtentRecord, ExtentTable, FrameGpa, GuestCpuidView,
    LAPIC_DEFAULT_PHYS_BASE, LAPIC_DFR_OFFSET, LAPIC_ESR_ILLEGAL_REG_ADDRESS, LAPIC_ESR_OFFSET,
    LAPIC_ESR_RECEIVE_ILLEGAL_VECTOR, LAPIC_ESR_SEND_ILLEGAL_VECTOR, LAPIC_ICR_DELIVERY_FIXED,
    LAPIC_ICR_DEST_MODE_LOGICAL, LAPIC_ICR_HIGH_OFFSET, LAPIC_ICR_LEVEL_ASSERT,
    LAPIC_ICR_LOW_OFFSET, LAPIC_ICR_SHORTHAND_ALL_EXCLUDING_SELF,
    LAPIC_ICR_SHORTHAND_ALL_INCLUDING_SELF, LAPIC_ICR_SHORTHAND_NONE, LAPIC_ICR_SHORTHAND_SELF,
    LAPIC_LDR_OFFSET, LAPIC_LVT_MASKED, LAPIC_LVT_TIMER_MODE_ONESHOT,
    LAPIC_LVT_TIMER_MODE_PERIODIC, LAPIC_LVT_TIMER_MODE_TSC_DEADLINE, LAPIC_LVT_TIMER_OFFSET,
    LAPIC_MMIO_SIZE, LAPIC_SVR_ENABLE, LAPIC_SVR_OFFSET, LAPIC_TIMER_CCR_OFFSET,
    LAPIC_TIMER_DCR_OFFSET, LAPIC_TIMER_ICR_OFFSET, LAPIC_TPR_OFFSET, LAPIC_VERSION_DEFAULT,
    LinearPlacement, LocalApic, MSR_IA32_APIC_BASE, MSR_IA32_TSC, MSR_IA32_TSC_DEADLINE,
    ManualTscClock, MmioHoles, OwnerGeneration, PF_ERR_INSTR, PF_ERR_WRITE, RootGpa,
    SOFT_TLB_PAGE_MASK, SOFT_TLB_PAGE_SIZE, SoftCpuContext, SoftMachine, SoftMachineExit,
    SoftMmuMemory, SoftSegment, X86Exception, reg,
};

const GEN: OwnerGeneration = OwnerGeneration::FIRST;
const PML4_GPA: u64 = 0x1000;
const PDPT_LOW_GPA: u64 = 0x2000;
const PD_LOW_GPA: u64 = 0x3000;
const PT_LOW_GPA: u64 = 0x4000;
const PDPT_HIGH_GPA: u64 = 0x5000;
const PD_HIGH_GPA: u64 = 0x6000;
const PT_HIGH_GPA: u64 = 0x7000;
const PD_MMIO_GPA: u64 = 0x8000;
const PT_MMIO_GPA: u64 = 0x9000;
const FIRST_FREE_GPA: u64 = 0x1_0000;

const CODE_VA: u64 = 0xffff_8000_0001_0000;
const DATA_VA: u64 = 0xffff_8000_0002_0000;
const STACK_VA: u64 = 0xffff_8000_0003_0000;
const ISR_VA: u64 = 0xffff_8000_0004_0000;

const PTE_P: u64 = 1 << 0;
const PTE_W: u64 = 1 << 1;
const PTE_U: u64 = 1 << 2;
const PTE_NX: u64 = 1 << 63;

#[derive(Clone, Copy)]
struct Perms {
    writable: bool,
    executable: bool,
    user: bool,
}

impl Perms {
    const KERNEL_RX: Self = Self {
        writable: false,
        executable: true,
        user: false,
    };
    const KERNEL_RW: Self = Self {
        writable: true,
        executable: false,
        user: false,
    };
}

enum Backing {
    Vec(#[allow(dead_code)] Vec<std::sync::atomic::AtomicU64>),
    Mmap { ptr: *mut libc::c_void, len: usize },
}

// SAFETY: `Backing::Mmap` owns an exclusive anonymous mapping whose memory is
// only accessed via `AtomicU64` words or under `&mut ApicTestMemory`.
unsafe impl Send for Backing {}
// SAFETY: shared references only read through `LinearPlacement` / `AtomicU64`.
unsafe impl Sync for Backing {}

impl Drop for Backing {
    fn drop(&mut self) {
        if let Self::Mmap { ptr, len } = *self {
            // SAFETY: `ptr` and `len` were returned by a successful `libc::mmap`
            // call in `ApicTestMemory::with_sparse_len`.
            unsafe {
                let _ = libc::munmap(ptr, len);
            }
        }
    }
}

struct ApicTestMemory {
    _backing: Backing,
    placement: LinearPlacement,
    extents: ExtentTable,
    code_frames: Vec<carrick_softcpu_x86::AuthenticatedGpa>,
    mmio: MmioHoles,
    next_gpa: u64,
}

impl ApicTestMemory {
    fn new() -> Self {
        Self::with_extent_table(ExtentTable::new().unwrap())
    }

    fn with_extent_table(extents: ExtentTable) -> Self {
        Self::with_extent_table_and_len(extents, 512 * 4096)
    }

    fn with_len(len: usize) -> Self {
        Self::with_extent_table_and_len(ExtentTable::new().unwrap(), len)
    }

    fn with_sparse_len(len: usize) -> Self {
        let extents = ExtentTable::new().unwrap();
        let flags = {
            #[cfg(target_os = "linux")]
            {
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE
            }
            #[cfg(not(target_os = "linux"))]
            {
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS
            }
        };
        // SAFETY: anonymous private mapping for sparse multi-GiB guest physical
        // test fixtures; released by `Backing::drop`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED, "sparse mmap failed for len={len}");
        let base = ptr as usize;
        assert_eq!(base & 4095, 0, "mmap base must be 4 KiB aligned");
        Self::init_with_backing(extents, Backing::Mmap { ptr, len }, base, len)
    }

    fn with_extent_table_and_len(extents: ExtentTable, len: usize) -> Self {
        let backing: Vec<std::sync::atomic::AtomicU64> = (0..(len + 4096) / 8)
            .map(|_| std::sync::atomic::AtomicU64::new(0))
            .collect();
        let base = (backing.as_ptr() as usize + 4095) & !4095;
        Self::init_with_backing(extents, Backing::Vec(backing), base, len)
    }

    fn init_with_backing(
        mut extents: ExtentTable,
        backing: Backing,
        base: usize,
        len: usize,
    ) -> Self {
        assert!(extents.install(ExtentRecord::new(FrameGpa::new(0), len as u64, GEN)));
        extents.set_root_generation(RootGpa::page_aligned(FrameGpa::new(PML4_GPA)).unwrap(), GEN);
        let mmio = MmioHoles::x86_default();
        // SAFETY: aligned, initialized backing allocation remains owned by this fixture.
        let placement = unsafe { LinearPlacement::new(base, len as u64, mmio) }.unwrap();
        let mut mem = Self {
            _backing: backing,
            placement,
            extents,
            code_frames: Vec::new(),
            mmio,
            next_gpa: FIRST_FREE_GPA,
        };
        let branch = PTE_P | PTE_W | PTE_U;
        mem.write_u64(PML4_GPA, PDPT_LOW_GPA | branch);
        mem.write_u64(PDPT_LOW_GPA, PD_LOW_GPA | branch);
        mem.write_u64(PD_LOW_GPA, PT_LOW_GPA | branch);
        mem.write_u64(PML4_GPA + 256 * 8, PDPT_HIGH_GPA | branch);
        mem.write_u64(PDPT_HIGH_GPA, PD_HIGH_GPA | branch);
        mem.write_u64(PD_HIGH_GPA, PT_HIGH_GPA | branch);

        // Map PDPT_LOW entry 3 (`0xc000_0000..0x1_0000_0000`) -> PD_MMIO -> PT_MMIO so
        // identity-mapped local xAPIC MMIO (`0xfee0_0000`) and relocated pages (`0xfee0_4000`)
        // walk cleanly through the 4-level page tables.
        mem.write_u64(PDPT_LOW_GPA + 3 * 8, PD_MMIO_GPA | branch);
        let pd_idx = ((LAPIC_DEFAULT_PHYS_BASE >> 21) & 0x1ff) * 8;
        mem.write_u64(PD_MMIO_GPA + pd_idx, PT_MMIO_GPA | branch);
        mem.map_mmio_identity_page(LAPIC_DEFAULT_PHYS_BASE);
        mem
    }

    fn map_mmio_identity_page(&mut self, phys_page: u64) {
        self.mmio = self.mmio.with_hole(phys_page, LAPIC_MMIO_SIZE).unwrap();
        // SAFETY: same live allocation and bounds, with one additional excluded MMIO page.
        self.placement = unsafe {
            LinearPlacement::new(
                self.placement.base_host_addr(),
                self.placement.span_bytes(),
                self.mmio,
            )
        }
        .unwrap();
        let pt_idx = ((phys_page >> 12) & 0x1ff) * 8;
        self.write_u64(
            PT_MMIO_GPA + pt_idx,
            (phys_page & SOFT_TLB_PAGE_MASK) | PTE_P | PTE_W | PTE_NX,
        );
    }

    fn alloc_frame(&mut self) -> FrameGpa {
        let gpa = self.next_gpa;
        self.next_gpa += SOFT_TLB_PAGE_SIZE;
        FrameGpa::new(gpa)
    }

    fn map_page(&mut self, va: u64, perms: Perms) -> FrameGpa {
        let frame = self.alloc_frame();
        self.map_va_to_frame(va, frame, perms);
        frame
    }

    fn map_va_to_frame(&mut self, va: u64, frame: FrameGpa, perms: Perms) {
        let idx = ((va >> 12) & 0x1ff) * 8;
        let mut pte = (frame.raw() & SOFT_TLB_PAGE_MASK) | PTE_P;
        if perms.writable {
            pte |= PTE_W;
        }
        if perms.user {
            pte |= PTE_U;
        }
        if !perms.executable {
            pte |= PTE_NX;
        }
        let pt_base = if (va >> 47) == 0 {
            PT_LOW_GPA
        } else {
            PT_HIGH_GPA
        };
        self.write_u64(pt_base + idx, pte);
    }

    fn write_u64(&mut self, gpa: u64, val: u64) {
        assert_eq!(gpa % 8, 0);
        // SAFETY: aligned initialized word in the fixture's private allocation.
        let word = unsafe {
            &*((self.placement.base_host_addr() + gpa as usize)
                as *const std::sync::atomic::AtomicU64)
        };
        word.store(val.to_le(), std::sync::atomic::Ordering::Relaxed);
    }
    fn read_u64(&self, gpa: u64) -> u64 {
        u64::from_le_bytes(self.read_bytes(gpa, 8).try_into().unwrap())
    }
    fn read_u32(&self, gpa: u64) -> u32 {
        u32::from_le_bytes(self.read_bytes(gpa, 4).try_into().unwrap())
    }
    fn read_bytes(&self, gpa: u64, len: usize) -> &[u8] {
        assert!(gpa as usize + len <= self.placement.span_bytes() as usize);
        // SAFETY: CPU is parked and the fixture exclusively owns the allocation.
        unsafe {
            std::slice::from_raw_parts(
                (self.placement.base_host_addr() + gpa as usize) as *const u8,
                len,
            )
        }
    }
    fn write_gpa(&mut self, gpa: u64, bytes: &[u8]) {
        // Host fixture writes participate in the same frame-generation protocol
        // as guest writes; direct backing mutation cannot retain translations.
        for &frame in &self.code_frames {
            self.extents.on_code_page_write(frame, &mut []).unwrap();
        }

        assert!(gpa as usize + bytes.len() <= self.placement.span_bytes() as usize);
        // SAFETY: CPU is parked and the fixture exclusively owns the allocation.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (self.placement.base_host_addr() + gpa as usize) as *mut u8,
                bytes.len(),
            );
        }
    }
}

// SAFETY: placement points into the stable owned allocation; descriptor words are aligned atomics.
unsafe impl SoftMmuMemory for ApicTestMemory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        f(&self.placement)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.extents)
    }
    fn mark_code_page_for(
        &mut self,
        frame: carrick_softcpu_x86::AuthenticatedGpa,
        requester: Option<carrick_softmmu::SoftRequester<'_>>,
        tlbs: &mut [&mut carrick_softcpu_x86::SoftTlb],
    ) -> u64 {
        if !self.code_frames.contains(&frame) {
            self.code_frames.push(frame);
        }
        let (code_gen, pending) = self.extents.start_code_page(frame, requester, tlbs);
        if let Some(mut pending) = pending {
            loop {
                match pending.try_complete() {
                    Ok(_) => break,
                    Err(next) => pending = next,
                }
            }
        }
        code_gen
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.extents)
    }
}

use apic_fixture::idt_gate64;

fn enter_cpl0(ctx: &mut SoftCpuContext, rip: u64) {
    ctx.halted = false;
    ctx.set_cpl(0);
    ctx.cs = SoftSegment::kernel_code64(0x08);
    ctx.ss = SoftSegment::kernel_data(0x10);
    ctx.rip = rip;
}

fn setup_apic_machine(
    apic_id: u8,
    code: &[u8],
) -> (SoftMachine<ApicTestMemory>, FrameGpa, FrameGpa) {
    let mut mem = ApicTestMemory::new();
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    mem.write_gpa(code_frame.raw(), code);
    let data_frame = mem.map_page(DATA_VA, Perms::KERNEL_RW);
    let _stack_frame = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    let isr_frame = mem.map_page(ISR_VA, Perms::KERNEL_RX);

    // GDT at DATA_VA: 0x00 null, 0x08 64-bit DPL0 code, 0x10 DPL0 data.
    let gdt = [0u64, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
    let gdt_bytes: Vec<u8> = gdt.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.write_gpa(data_frame.raw(), &gdt_bytes);

    let cpuid = Box::new(
        GuestCpuidView::default()
            .with_apic_id(apic_id)
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000u64)),
    );
    let mut machine = SoftMachine::new(mem, cpuid).expect("SoftMachine::new");
    let ctx = machine.context_mut();
    ctx.cr3 = PML4_GPA;
    ctx.gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA);
    ctx.idtr = DescriptorTablePtr::new(0x0fff, DATA_VA + 0x100);
    ctx.gpr[reg::RSP] = STACK_VA + 0x800;
    enter_cpl0(ctx, CODE_VA);
    (machine, data_frame, isr_frame)
}

#[test]
fn local_apic_registers_tpr_cr8_ppr_eoi_esr_and_apic_base_relocation() {
    // Guest CPL0 sequence:
    // 1. Read LAPIC_ID ([rsi + 0x20]) -> r8d, LAPIC_VERSION ([rsi + 0x30]) -> r9d.
    // 2. Write SVR = 0x1ff ([rsi + 0xf0]).
    // 3. mov rax, 9; mov cr8, rax; read LAPIC_TPR ([rsi + 0x80]) -> r10d; read LAPIC_PPR ([rsi + 0xa0]) -> r11d.
    // 4. Write LAPIC_TPR = 0x5a ([rsi + 0x80]); mov r12, cr8.
    // 5. Read unimplemented LAPIC offset [rsi + 0x40] -> triggers ESR_ILLEGAL_REG_ADDRESS;
    // 6. HLT.
    let code = [
        0x44, 0x8B, 0x46, 0x20, // mov r8d, [rsi + 0x20]
        0x44, 0x8B, 0x4E, 0x30, // mov r9d, [rsi + 0x30]
        0xC7, 0x86, 0xF0, 0x00, 0x00, 0x00, 0xFF, 0x01, 0x00,
        0x00, // mov dword ptr [rsi + 0xf0], 0x1ff
        0xB8, 0x09, 0x00, 0x00, 0x00, // mov eax, 9
        0x44, 0x0F, 0x22, 0xC0, // mov cr8, rax
        0x44, 0x8B, 0x96, 0x80, 0x00, 0x00, 0x00, // mov r10d, [rsi + 0x80]
        0x44, 0x8B, 0x9E, 0xA0, 0x00, 0x00, 0x00, // mov r11d, [rsi + 0xa0]
        0xC7, 0x86, 0x80, 0x00, 0x00, 0x00, 0x5A, 0x00, 0x00,
        0x00, // mov dword ptr [rsi + 0x80], 0x5a
        0x45, 0x0F, 0x20, 0xC4, // mov r12, cr8
        0x8B, 0x46, 0x40, // mov eax, [rsi + 0x40] (illegal register offset)
        0xC7, 0x86, 0x80, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov dword ptr [rsi + 0x280], 0
        0x44, 0x8B, 0xAE, 0x80, 0x02, 0x00, 0x00, // mov r13d, [rsi + 0x280]
        0xF4, // hlt
    ];
    let (mut machine, _, _) = setup_apic_machine(3, &code);
    machine.context_mut().gpr[reg::RSI] = LAPIC_DEFAULT_PHYS_BASE;

    let exit = machine.run(16).unwrap();
    assert!(matches!(exit, SoftMachineExit::Hlt { .. }));
    let ctx = machine.context();
    assert_eq!(
        ctx.gpr[reg::R8] as u32,
        3 << 24,
        "LAPIC_ID must report 3 << 24"
    );
    assert_eq!(ctx.gpr[reg::R9] as u32, LAPIC_VERSION_DEFAULT);
    assert_eq!(
        ctx.gpr[reg::R10] as u32,
        0x90,
        "MOV CR8=9 must set TPR=0x90"
    );
    assert_eq!(ctx.gpr[reg::R11] as u32, 0x90, "PPR must reflect TPR=0x90");
    assert_eq!(
        ctx.gpr[reg::R12],
        0x05,
        "MMIO write TPR=0x5a must update CR8 to 5"
    );
    assert_eq!(
        ctx.lapic().tpr(),
        0x5a,
        "TPR sub-priority bits [3:0] must be preserved"
    );
    assert_eq!(
        ctx.gpr[reg::R13] as u32,
        LAPIC_ESR_ILLEGAL_REG_ADDRESS,
        "illegal register read followed by ESR write must latch ESR[7]"
    );

    // Sending an IPI with vector < 16 sets LAPIC_ESR_SEND_ILLEGAL_VECTOR; injecting < 16 sets RECEIVE_ILLEGAL_VECTOR.
    let lapic = machine.context_mut().lapic_mut();
    let mut dummy_deadline = 0u64;
    lapic.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_SHORTHAND_SELF | LAPIC_ICR_DELIVERY_FIXED | 0x0f,
        0,
        &mut dummy_deadline,
    );
    lapic.inject_interrupt(0x07);
    lapic.write_reg32(LAPIC_ESR_OFFSET, 0, 0, &mut dummy_deadline);
    assert_eq!(
        lapic.read_reg32(LAPIC_ESR_OFFSET, 0),
        LAPIC_ESR_SEND_ILLEGAL_VECTOR | LAPIC_ESR_RECEIVE_ILLEGAL_VECTOR
    );

    // Relocate IA32_APIC_BASE to 0xfee0_4000 and verify MMIO moves to the new base.
    let relocated_base = 0xfee0_4000u64;
    machine.mem_mut().map_mmio_identity_page(relocated_base);
    let relocate_code = [
        0x0F, 0x30, // wrmsr (IA32_APIC_BASE = 0xfee0_4900)
        0x44, 0x8B, 0x46, 0x20, // mov r8d, [rsi + 0x20] (at relocated base)
        0xF4, // hlt
    ];
    let code_gpa = Pml4Lookup::code_gpa(&machine);
    machine.mem_mut().write_gpa(code_gpa, &relocate_code);
    let ctx = machine.context_mut();
    enter_cpl0(ctx, CODE_VA);
    ctx.gpr[reg::RCX] = u64::from(MSR_IA32_APIC_BASE.raw());
    let new_apic_base = relocated_base | 0x900;
    ctx.gpr[reg::RAX] = new_apic_base & 0xffff_ffff;
    ctx.gpr[reg::RDX] = new_apic_base >> 32;
    ctx.gpr[reg::RSI] = relocated_base;
    ctx.gpr[reg::R8] = 0;
    assert!(matches!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt { .. }
    ));
    assert_eq!(machine.context().gpr[reg::R8] as u32, 3 << 24);

    // Clearing IA32_APIC_BASE.EN (bit 11 = 0) disables local APIC MMIO interception, so writing to
    // the unbacked MMIO hole raises #PF(PF_ERR_WRITE).
    let disable_code = [
        0x0F, 0x30, // wrmsr (IA32_APIC_BASE with EN=0)
        0xC7, 0x86, 0x80, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
        0x00, // mov dword ptr [rsi + 0x80], 0x10 -> #PF
        0xF4,
    ];
    machine.mem_mut().write_gpa(code_gpa, &disable_code);
    let ctx = machine.context_mut();
    enter_cpl0(ctx, CODE_VA);
    ctx.gpr[reg::RCX] = u64::from(MSR_IA32_APIC_BASE.raw());
    ctx.gpr[reg::RAX] = relocated_base | 0x100; // BSP=1, EN=0
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::RSI] = relocated_base;
    let (mut cpu, mut mem) = machine.into_parts();
    let _ = cpu.step_block(&mut mem).unwrap(); // wrmsr
    let pf_exit = cpu.step_block(&mut mem).unwrap();
    assert_eq!(
        pf_exit,
        carrick_softcpu_x86::SoftCpuExit::Exception(X86Exception::page_fault(
            CODE_VA + 2,
            PF_ERR_WRITE,
            relocated_base + u64::from(LAPIC_TPR_OFFSET),
        ))
    );
}

struct Pml4Lookup;
impl Pml4Lookup {
    fn code_gpa(machine: &SoftMachine<ApicTestMemory>) -> u64 {
        let idx = ((CODE_VA >> 12) & 0x1ff) * 8;
        machine.mem().read_u64(PT_HIGH_GPA + idx) & SOFT_TLB_PAGE_MASK
    }
}

#[test]
fn interrupt_priority_sti_shadow_and_nested_preemption_with_eoi() {
    // Main code at CODE_VA:
    let main_code = [
        0xFA, // cli
        0xC7, 0x86, 0xF0, 0x00, 0x00, 0x00, 0xFF, 0x01, 0x00,
        0x00, // mov dword ptr [rsi + 0xf0], 0x1ff
        0xFB, // sti
        0x49, 0xC7, 0xC4, 0x11, 0x11, 0x00, 0x00, // mov r12, 0x1111
        0x49, 0xC7, 0xC5, 0x22, 0x22, 0x00, 0x00, // mov r13, 0x2222
        0xF4, // hlt
    ];

    // ISR for vector 0x40 at ISR_VA + 0x00:
    let isr_40 = [
        0x4C, 0x89, 0x27, // mov [rdi], r12
        0x4C, 0x89, 0x6F, 0x08, // mov [rdi + 8], r13
        0x8B, 0x86, 0xA0, 0x00, 0x00, 0x00, // mov eax, [rsi + 0xa0] (PPR)
        0x89, 0x47, 0x10, // mov [rdi + 16], eax
        0xFB, // sti
        0x90, // nop (shadowed by sti)
        0x90, // nop (preemption window for vector 0x60)
        0xC7, 0x86, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov dword ptr [rsi + 0xb0], 0 (EOI)
        0xFF, 0x47, 0x18, // inc dword ptr [rdi + 24]
        0x48, 0xCF, // iretq
    ];

    // ISR for vector 0x60 (higher priority) at ISR_VA + 0x100:
    let isr_60 = [
        0x8B, 0x86, 0xA0, 0x00, 0x00, 0x00, // mov eax, [rsi + 0xa0]
        0x89, 0x47, 0x20, // mov [rdi + 32], eax
        0xC7, 0x86, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov dword ptr [rsi + 0xb0], 0 (EOI)
        0xFF, 0x47, 0x24, // inc dword ptr [rdi + 36]
        0x48, 0xCF, // iretq
    ];

    // ISR for vector 0x30 (lower priority) at ISR_VA + 0x200:
    let isr_30 = [
        0x8B, 0x86, 0xA0, 0x00, 0x00, 0x00, // mov eax, [rsi + 0xa0]
        0x89, 0x47, 0x28, // mov [rdi + 40], eax
        0xC7, 0x86, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov dword ptr [rsi + 0xb0], 0 (EOI)
        0xFF, 0x47, 0x2C, // inc dword ptr [rdi + 44]
        0x48, 0xCF, // iretq
    ];

    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &main_code);
    machine.mem_mut().write_gpa(isr_frame.raw(), &isr_40);
    machine
        .mem_mut()
        .write_gpa(isr_frame.raw() + 0x100, &isr_60);
    machine
        .mem_mut()
        .write_gpa(isr_frame.raw() + 0x200, &isr_30);

    let idt_gpa = data_frame.raw() + 0x100;
    machine.mem_mut().write_gpa(
        idt_gpa + 0x30 * 16,
        &idt_gate64(ISR_VA + 0x200, 0x08, 0, 0, true, false),
    );
    machine.mem_mut().write_gpa(
        idt_gpa + 0x40 * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    machine.mem_mut().write_gpa(
        idt_gpa + 0x60 * 16,
        &idt_gate64(ISR_VA + 0x100, 0x08, 0, 0, true, false),
    );

    let scratch_va = DATA_VA + 0x800;
    let scratch_gpa = data_frame.raw() + 0x800;
    let ctx = machine.context_mut();
    ctx.gpr[reg::RSI] = LAPIC_DEFAULT_PHYS_BASE;
    ctx.gpr[reg::RDI] = scratch_va;
    ctx.gpr[reg::R12] = 0;
    ctx.gpr[reg::R13] = 0;

    // Queue both 0x30 and 0x40 before execution begins, and set CR8=4 initially to verify TPR masking.
    machine.context_mut().set_cr8(4);

    // Step 1: `cli`
    assert_eq!(machine.step().unwrap(), None);
    // Step 2: `mov [SVR], 0x1ff` + `sti` (ends at `sti`, arming 1-instruction shadow)
    assert_eq!(machine.step().unwrap(), None);
    assert!(machine.context().interrupt_shadow);
    machine.inject_interrupt(0x30);
    machine.inject_interrupt(0x40);
    // Because CR8 == 4 (TPR == 0x40), neither 0x40 nor 0x30 is deliverable!
    assert!(!machine.context().has_deliverable_apic_interrupt());

    // Lower CR8 to 2 (`TPR = 0x20`) while still inside the 1-instruction `STI` shadow:
    machine.context_mut().set_cr8(2);
    assert!(machine.context().has_deliverable_apic_interrupt());

    // Step 3: Because `interrupt_shadow` is active, `mov r12, 0x1111` (and ONLY `mov r12, 0x1111`)
    // executes before any interrupt is delivered!
    assert_eq!(machine.step().unwrap(), None);
    assert_eq!(machine.context().gpr[reg::R12], 0x1111);
    assert_eq!(machine.context().gpr[reg::R13], 0);
    assert!(!machine.context().interrupt_shadow);

    // Step 4: Now `0x40` (higher priority than `0x30`) is delivered into `isr_40`!
    // It executes up to `sti` inside `isr_40`.
    assert_eq!(machine.step().unwrap(), None);
    // Verify `isr_40` observed R12 == 0x1111, R13 == 0, and PPR == 0x40!
    assert_eq!(machine.mem().read_u64(scratch_gpa), 0x1111);
    assert_eq!(machine.mem().read_u64(scratch_gpa + 8), 0);
    assert_eq!(machine.mem().read_u32(scratch_gpa + 16), 0x40);
    // And `0x30` is still pending in IRR because PPR == 0x40 > 0x30!
    assert!(machine.context().lapic().irr_bit(0x30));
    assert!(machine.context().lapic().isr_bit(0x40));

    // Step 5: Executes the single shadowed `nop` after `sti` inside `isr_40`.
    // `0x30` still cannot preempt `0x40`.
    assert_eq!(machine.step().unwrap(), None);
    assert_eq!(machine.context().rip, ISR_VA + 18);

    // Now inject higher-priority vector `0x60` while `isr_40` is running with `IF == 1`!
    machine.inject_interrupt(0x60);

    // Run to completion: `0x60` preempts `0x40`, runs `isr_60` (PPR == 0x60, EOI, IRETQ),
    // returns to `isr_40` which finishes (EOI, IRETQ), then `0x30` is delivered (`isr_30`:
    // PPR == 0x30, EOI, IRETQ), and finally `mov r13, 0x2222; hlt` runs!
    let exit = machine.run(32).unwrap();
    assert!(matches!(exit, SoftMachineExit::Hlt { .. }));

    assert_eq!(machine.context().gpr[reg::R13], 0x2222);
    assert_eq!(
        machine.mem().read_u32(scratch_gpa + 32),
        0x60,
        "isr_60 must see PPR == 0x60"
    );
    assert_eq!(
        machine.mem().read_u32(scratch_gpa + 36),
        1,
        "isr_60 must run once"
    );
    assert_eq!(
        machine.mem().read_u32(scratch_gpa + 24),
        1,
        "isr_40 must complete once"
    );
    assert_eq!(
        machine.mem().read_u32(scratch_gpa + 40),
        0x30,
        "isr_30 must see PPR == 0x30"
    );
    assert_eq!(
        machine.mem().read_u32(scratch_gpa + 44),
        1,
        "isr_30 must run once"
    );
    assert_eq!(
        machine.context().lapic().ppr(),
        0x20,
        "after all EOIs, PPR must return to TPR (0x20)"
    );
}

#[test]
fn tsc_deadline_and_initial_count_timers_with_injectable_clock_and_bounded_hlt() {
    // Guest code at CODE_VA:
    let code = [
        0xC7, 0x86, 0xF0, 0x00, 0x00, 0x00, 0xFF, 0x01, 0x00,
        0x00, // mov dword ptr [rsi + 0xf0], 0x1ff
        0xC7, 0x86, 0x20, 0x03, 0x00, 0x00, 0xEF, 0x00, 0x04,
        0x00, // mov dword ptr [rsi + 0x320], 0x400ef
        0xB9, 0xE0, 0x06, 0x00, 0x00, // mov ecx, 0x6e0
        0xB8, 0x10, 0x27, 0x00, 0x00, // mov eax, 10_000
        0x31, 0xD2, // xor edx, edx
        0x0F, 0x30, // wrmsr
        0xFB, // sti
        0xF4, // hlt (woken by TSC-deadline timer!)
        0x49, 0xC7, 0xC6, 0xEF, 0xBE, 0xAD, 0xDE, // mov r14, 0xffffffffdeadbeef
        0xF4, // final hlt
    ];

    // Timer ISR for vector 0xef at ISR_VA:
    let timer_isr = [
        0xB9, 0xE0, 0x06, 0x00, 0x00, // mov ecx, 0x6e0
        0x0F, 0x32, // rdmsr
        0x48, 0xC1, 0xE2, 0x20, // shl rdx, 32
        0x48, 0x09, 0xD0, // or rax, rdx
        0x48, 0x89, 0x07, // mov [rdi], rax
        0xFF, 0x47, 0x08, // inc dword ptr [rdi + 8]
        0xC7, 0x86, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov dword ptr [rsi + 0xb0], 0
        0x48, 0xCF, // iretq
    ];

    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &code);
    machine.mem_mut().write_gpa(isr_frame.raw(), &timer_isr);
    let idt_gpa = data_frame.raw() + 0x100;
    machine.mem_mut().write_gpa(
        idt_gpa + 0xef * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );

    let clock = Arc::new(ManualTscClock::new(1_000));
    machine.set_clock(Arc::clone(&clock) as Arc<dyn carrick_softcpu_x86::TscClock>);
    machine.set_hlt_wait_timeout(Some(Duration::from_millis(500)));

    let scratch_va = DATA_VA + 0x800;
    let scratch_gpa = data_frame.raw() + 0x800;
    machine
        .mem_mut()
        .write_u64(scratch_gpa, 0xffff_ffff_ffff_ffff);
    machine.context_mut().gpr[reg::RSI] = LAPIC_DEFAULT_PHYS_BASE;
    machine.context_mut().gpr[reg::RDI] = scratch_va;

    // Unit-check disarming semantics before running the full HLT wakeup:
    {
        let ctx = machine.context_mut();
        ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &(LAPIC_SVR_ENABLE | 0xff).to_le_bytes());
        ctx.lapic_mmio_write(
            LAPIC_LVT_TIMER_OFFSET,
            &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | LAPIC_LVT_MASKED | 0xef).to_le_bytes(),
        );
        let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
            &GuestCpuidView::default()
                .with_apic_id(0)
                .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000u64)),
        );
        ctx.write_msr(MSR_IA32_TSC_DEADLINE, 4_000, caps).unwrap();
        assert_eq!(ctx.msrs().read(MSR_IA32_TSC_DEADLINE, caps).unwrap(), 4_000);
        // Advancing to 3_999 does not expire:
        clock.set(3_999);
        assert!(!ctx.poll_apic_timer());
        assert_eq!(ctx.msrs().read(MSR_IA32_TSC_DEADLINE, caps).unwrap(), 4_000);
        // Advancing to 4_000 while LVT_TIMER is masked expires and disarms MSR to 0 without setting IRR:
        clock.set(4_000);
        assert!(ctx.poll_apic_timer());
        assert_eq!(ctx.msrs().read(MSR_IA32_TSC_DEADLINE, caps).unwrap(), 0);
        assert!(!ctx.lapic().irr_bit(0xef));
        // Switching LVT_TIMER mode away from TSC_DEADLINE disarms IA32_TSC_DEADLINE:
        ctx.write_msr(MSR_IA32_TSC_DEADLINE, 8_000, caps).unwrap();
        ctx.lapic_mmio_write(
            LAPIC_LVT_TIMER_OFFSET,
            &(LAPIC_LVT_TIMER_MODE_ONESHOT | 0xef).to_le_bytes(),
        );
        assert_eq!(ctx.msrs().read(MSR_IA32_TSC_DEADLINE, caps).unwrap(), 0);
    }

    // Now test bounded HLT wakeup driven by advancing ManualTscClock from a peer thread:
    clock.set(2_000);
    let clock_clone = Arc::clone(&clock);
    let advancer = thread::spawn(move || {
        assert!(clock_clone.wait_for_enrolments(1, Duration::from_secs(5)));
        clock_clone.set(10_000);
    });

    // The first `hlt` wakes when `clock_clone.set(10_000)` fires the TSC-deadline timer, runs
    // `timer_isr`, IRETQs to `mov r14, 0xffffffffdeadbeef`, and stops at the second `hlt`
    // (where we clear `hlt_wait_timeout` after the first wake or let the second `hlt` time out).
    machine.set_hlt_wait_timeout(Some(Duration::from_millis(250)));
    let exit = machine.run(32).unwrap();
    advancer.join().unwrap();

    assert!(matches!(exit, SoftMachineExit::Hlt { .. }));
    assert_eq!(
        machine.mem().read_u64(scratch_gpa),
        0,
        "IA32_TSC_DEADLINE must be disarmed (0) when read inside the timer ISR"
    );
    assert_eq!(
        machine.mem().read_u32(scratch_gpa + 8),
        1,
        "TSC-deadline timer ISR must fire exactly once"
    );
    assert_eq!(
        machine.context().gpr[reg::R14],
        0xffff_ffff_dead_beef,
        "IRETQ from timer ISR must resume at the instruction following HLT"
    );

    // Also verify OneShot and Periodic initial-count timer modes on LocalApic:
    let mut lapic = LocalApic::new(0);
    let mut deadline_msr = 0u64;
    lapic.write_reg32(
        LAPIC_SVR_OFFSET,
        LAPIC_SVR_ENABLE | 0xff,
        1_000,
        &mut deadline_msr,
    );
    // Divide by 16 (`DCR = 0b0011`), OneShot vector `0x55`, initial count `100` -> 1600 TSC ticks.
    lapic.write_reg32(LAPIC_TIMER_DCR_OFFSET, 0b0011, 1_000, &mut deadline_msr);
    lapic.write_reg32(
        LAPIC_LVT_TIMER_OFFSET,
        LAPIC_LVT_TIMER_MODE_ONESHOT | 0x55,
        1_000,
        &mut deadline_msr,
    );
    lapic.write_reg32(LAPIC_TIMER_ICR_OFFSET, 100, 1_000, &mut deadline_msr);
    assert_eq!(lapic.read_reg32(LAPIC_TIMER_CCR_OFFSET, 1_800), 50);
    assert!(!lapic.poll_timer(true, 2_599, &mut deadline_msr));
    assert!(lapic.poll_timer(true, 2_600, &mut deadline_msr));
    assert_eq!(lapic.read_reg32(LAPIC_TIMER_CCR_OFFSET, 2_600), 0);
    assert_eq!(lapic.accept_interrupt(true), Some(0x55));
    lapic.eoi();
    // OneShot does not re-fire:
    assert!(!lapic.poll_timer(true, 5_000, &mut deadline_msr));

    // Periodic mode reloads automatically every `100 * 16 = 1600` TSC ticks:
    lapic.write_reg32(
        LAPIC_LVT_TIMER_OFFSET,
        LAPIC_LVT_TIMER_MODE_PERIODIC | 0x56,
        5_000,
        &mut deadline_msr,
    );
    lapic.write_reg32(LAPIC_TIMER_ICR_OFFSET, 100, 5_000, &mut deadline_msr);
    assert!(lapic.poll_timer(true, 6_600, &mut deadline_msr));
    assert_eq!(lapic.accept_interrupt(true), Some(0x56));
    lapic.eoi();
    assert!(!lapic.poll_timer(true, 8_199, &mut deadline_msr));
    assert!(lapic.poll_timer(true, 8_200, &mut deadline_msr));
    assert_eq!(lapic.accept_interrupt(true), Some(0x56));
    lapic.eoi();
}

#[test]
fn icr_ipi_modes_self_broadcast_physical_and_logical_across_apic_cluster() {
    let cluster = Arc::new(ApicCluster::new());
    let mut apic0 = LocalApic::new(0);
    let mut apic1 = LocalApic::new(1);
    let mut apic2 = LocalApic::new(2);
    apic0.attach_cluster(Arc::clone(&cluster));
    apic1.attach_cluster(Arc::clone(&cluster));
    apic2.attach_cluster(Arc::clone(&cluster));

    let mut d = 0u64;
    for apic in [&mut apic0, &mut apic1, &mut apic2] {
        apic.write_reg32(LAPIC_SVR_OFFSET, LAPIC_SVR_ENABLE | 0xff, 0, &mut d);
    }

    // 1. Self IPI (`0x31`) from APIC 0:
    apic0.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_SHORTHAND_SELF | LAPIC_ICR_DELIVERY_FIXED | 0x31,
        0,
        &mut d,
    );
    assert!(apic0.irr_bit(0x31));
    assert!(!apic1.irr_bit(0x31));
    assert!(!apic2.irr_bit(0x31));
    assert_eq!(apic0.accept_interrupt(true), Some(0x31));
    apic0.eoi();

    // 2. Broadcast excluding self (`0x32`) from APIC 0:
    apic0.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_SHORTHAND_ALL_EXCLUDING_SELF | LAPIC_ICR_DELIVERY_FIXED | 0x32,
        0,
        &mut d,
    );
    assert!(!apic0.irr_bit(0x32));
    assert_eq!(apic1.accept_interrupt(true), Some(0x32));
    assert_eq!(apic2.accept_interrupt(true), Some(0x32));
    apic1.eoi();
    apic2.eoi();

    // 3. Broadcast including self (`0x33`) from APIC 1:
    apic1.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_SHORTHAND_ALL_INCLUDING_SELF | LAPIC_ICR_DELIVERY_FIXED | 0x33,
        0,
        &mut d,
    );
    for apic in [&mut apic0, &mut apic1, &mut apic2] {
        assert_eq!(apic.accept_interrupt(true), Some(0x33));
        apic.eoi();
    }

    // 4. Physical destination (`APIC ID 2`, vector `0x34`) from APIC 0:
    apic0.write_reg32(LAPIC_ICR_HIGH_OFFSET, 2 << 24, 0, &mut d);
    apic0.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_SHORTHAND_NONE | LAPIC_ICR_DELIVERY_FIXED | LAPIC_ICR_LEVEL_ASSERT | 0x34,
        0,
        &mut d,
    );
    assert!(!apic0.irr_bit(0x34));
    assert!(!apic1.irr_bit(0x34));
    assert_eq!(apic2.accept_interrupt(true), Some(0x34));
    apic2.eoi();

    // 5. Logical flat mode (`DFR = 0xffff_ffff`, `LDR = (1 << id) << 24`):
    for (id, apic) in [&mut apic0, &mut apic1, &mut apic2].into_iter().enumerate() {
        apic.write_reg32(LAPIC_DFR_OFFSET, 0xffff_ffff, 0, &mut d);
        apic.write_reg32(LAPIC_LDR_OFFSET, (1u32 << id) << 24, 0, &mut d);
    }
    apic0.write_reg32(LAPIC_ICR_HIGH_OFFSET, 0b0110 << 24, 0, &mut d);
    apic0.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_DEST_MODE_LOGICAL | LAPIC_ICR_DELIVERY_FIXED | 0x35,
        0,
        &mut d,
    );
    assert!(!apic0.irr_bit(0x35));
    assert_eq!(apic1.accept_interrupt(true), Some(0x35));
    assert_eq!(apic2.accept_interrupt(true), Some(0x35));
    apic1.eoi();
    apic2.eoi();

    // 6. Logical cluster mode (`DFR = 0x0fff_ffff`, `LDR[31:28] = cluster`, `LDR[27:24] = mask`):
    apic1.write_reg32(LAPIC_DFR_OFFSET, 0x0fff_ffff, 0, &mut d);
    apic2.write_reg32(LAPIC_DFR_OFFSET, 0x0fff_ffff, 0, &mut d);
    apic1.write_reg32(LAPIC_LDR_OFFSET, 0x11 << 24, 0, &mut d); // cluster 1, member 0b0001
    apic2.write_reg32(LAPIC_LDR_OFFSET, 0x22 << 24, 0, &mut d); // cluster 2, member 0b0010
    apic0.write_reg32(LAPIC_ICR_HIGH_OFFSET, 0x22 << 24, 0, &mut d);
    apic0.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_DEST_MODE_LOGICAL | LAPIC_ICR_DELIVERY_FIXED | 0x36,
        0,
        &mut d,
    );
    assert!(!apic1.irr_bit(0x36));
    assert_eq!(apic2.accept_interrupt(true), Some(0x36));
    apic2.eoi();
}

// ============================================================================
// Two-vCPU wake/IPI fixture: SoftMachine vs /dev/kvm equivalence
// ============================================================================

#[path = "support/apic_fixture.rs"]
mod apic_fixture;

#[test]
fn two_vcpu_wake_and_ipi_fixture_on_softmachine() {
    assert_eq!(
        apic_fixture::run_two_vcpu_fixture_on_softmachine(),
        apic_fixture::expected_outcome()
    );
}

#[test]
fn hlt_deadline_wait_uses_clock_domain_after_guest_tsc_write() {
    #[derive(Debug)]
    struct RecordingClock(std::sync::Mutex<Option<u64>>);
    impl carrick_softcpu_x86::TscClock for RecordingClock {
        fn now_tsc(&self, _hz: u64) -> u64 {
            1_000
        }
        fn wait_until(
            &self,
            deadline: Option<u64>,
            _hz: u64,
            _node: &carrick_softcpu_x86::ApicNode,
            _bound: Duration,
            _ready: &dyn Fn() -> bool,
        ) -> bool {
            *self.0.lock().unwrap() = deadline;
            false
        }
    }
    let (mut machine, _, _) = setup_apic_machine(0, &[0xf4]);
    let clock = Arc::new(RecordingClock(std::sync::Mutex::new(None)));
    machine.set_clock(clock.clone());
    machine.set_hlt_wait_timeout(Some(Duration::from_millis(1)));
    let ctx = machine.context_mut();
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
        &GuestCpuidView::default()
            .with_apic_id(0)
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000)),
    );
    ctx.write_msr(MSR_IA32_TSC, 5_000, caps).unwrap();
    ctx.write_msr(MSR_IA32_TSC_DEADLINE, 6_000, caps).unwrap();
    assert!(matches!(
        machine.run(1).unwrap(),
        SoftMachineExit::Hlt { .. }
    ));
    assert_eq!(*clock.0.lock().unwrap(), Some(2_000));
}

#[test]
fn block_tsc_clock_counts_guest_work_and_wakes_hlt_at_the_deadline() {
    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &[0xe6, 0x80, 0xfb, 0xf4]); // out 0x80, al; sti; hlt
    machine.mem_mut().write_gpa(isr_frame.raw(), &[0xe6, 0x81]); // out 0x81, al
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + 0xef * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    // Make the block floor observable and put the deadline beyond it even
    // after STI and HLT have both retired.
    let ticks_per_block = 50_000_000;
    machine.set_block_tsc_clock(NonZeroU64::new(ticks_per_block).unwrap());
    let ctx = machine.context_mut();
    ctx.rflags &= !(1 << 9);
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
        &GuestCpuidView::default()
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000u64)),
    );
    let start = std::time::Instant::now();
    let deadline = 300_000_000;
    ctx.write_msr(MSR_IA32_TSC_DEADLINE, deadline, caps)
        .unwrap();

    assert!(matches!(
        machine.step().unwrap(),
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert!(machine.context().now_tsc() >= ticks_per_block);
    assert_eq!(machine.context().lapic().timer_fire_count(), 0);
    assert_eq!(machine.step().unwrap(), None); // STI; the shadow covers HLT.
    assert!(machine.context().now_tsc() >= 2 * ticks_per_block);
    // A host kick can return from HLT without delivering the timer.
    assert!(matches!(
        machine.step_with_kick(&|| true).unwrap(),
        Some(SoftMachineExit::Hlt { .. })
    ));
    assert_eq!(machine.context().lapic().timer_fire_count(), 0);
    assert_eq!(machine.step().unwrap(), None); // HLT waits for the timer event.
    assert!(start.elapsed() >= Duration::from_millis(280));
    assert!(machine.context().now_tsc() >= deadline);
    assert_eq!(machine.context().rip, ISR_VA);
    assert_eq!(machine.context().lapic().timer_fire_count(), 1);
    assert!(matches!(
        machine.step().unwrap(),
        Some(SoftMachineExit::IoOut { port: 0x81, .. })
    ));
}

#[test]
fn periodic_timer_coalesces_missed_periods_without_catchup_deliveries() {
    for missed in [1u64, 1_000, 1_000_000_000] {
        let mut apic = LocalApic::new(0);
        let mut deadline = 0;
        apic.write_reg32(LAPIC_SVR_OFFSET, 0x1ff, 0, &mut deadline);
        apic.write_reg32(LAPIC_TIMER_DCR_OFFSET, 0b1011, 0, &mut deadline);
        apic.write_reg32(
            LAPIC_LVT_TIMER_OFFSET,
            LAPIC_LVT_TIMER_MODE_PERIODIC | 0x55,
            0,
            &mut deadline,
        );
        apic.write_reg32(LAPIC_TIMER_ICR_OFFSET, 10, 0, &mut deadline);
        let now = 10 * missed + 3;
        assert!(apic.poll_timer(true, now, &mut deadline));
        assert_eq!(apic.timer_fire_count(), 1);
        assert_eq!(apic.accept_interrupt(true), Some(0x55));
        apic.eoi();
        assert_eq!(apic.accept_interrupt(true), None);
        assert!(!apic.poll_timer(true, now, &mut deadline));
        assert_eq!(
            apic.next_timer_deadline_tsc(true, deadline),
            Some((missed + 1) * 10)
        );
    }
}

#[test]
fn repeated_hlt_steps_stay_parked_until_an_interrupt_is_delivered() {
    let (mut machine, _, _) = setup_apic_machine(0, &[0x66, 0xf4, 0x49, 0xff, 0xc4, 0xf4]);
    assert!(
        machine.context().msrs().clock().is_some(),
        "default HLT and RDTSC share a clock"
    );
    assert_eq!(
        machine.run(1).unwrap(),
        SoftMachineExit::Hlt {
            rip: CODE_VA,
            next_rip: CODE_VA + 2,
        }
    );
    assert_eq!(
        machine.run(1).unwrap(),
        SoftMachineExit::Hlt {
            rip: CODE_VA,
            next_rip: CODE_VA + 2,
        }
    );
    assert_eq!(
        machine.context().gpr[reg::R12],
        0,
        "HLT must not retire its successor without a wake"
    );
}

#[test]
fn hlt_with_if_clear_does_not_resume_for_a_maskable_ipi() {
    let (mut machine, _, _) = setup_apic_machine(0, &[0xfa, 0xf4, 0x49, 0xff, 0xc4, 0xf4]);
    machine
        .context_mut()
        .lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    assert_eq!(machine.step().unwrap(), None); // CLI retires before the IPI arrives.
    machine.inject_interrupt(0x41);
    assert!(matches!(
        machine.run(8).unwrap(),
        SoftMachineExit::Hlt { .. }
    ));
    assert_eq!(machine.context().gpr[reg::R12], 0);
    assert!(machine.context().lapic().irr_bit(0x41));
}

#[test]
fn lowest_priority_ipi_selects_one_enabled_destination() {
    let cluster = Arc::new(ApicCluster::new());
    let mut first = LocalApic::new(0);
    let mut second = LocalApic::new(1);
    first.attach_cluster(cluster.clone());
    second.attach_cluster(cluster);
    let mut deadline = 0;
    for apic in [&mut first, &mut second] {
        apic.write_reg32(LAPIC_SVR_OFFSET, 0x1ff, 0, &mut deadline);
    }
    first.set_tpr(0x80);
    second.set_tpr(0x20);
    first.write_reg32(
        LAPIC_ICR_LOW_OFFSET,
        LAPIC_ICR_SHORTHAND_ALL_INCLUDING_SELF
            | carrick_softcpu_x86::LAPIC_ICR_DELIVERY_LOWEST_PRIORITY
            | 0x51,
        0,
        &mut deadline,
    );
    assert!(
        !first.irr_bit(0x51),
        "lowest-priority delivery must not broadcast"
    );
    assert!(second.irr_bit(0x51));
}

fn assert_wide_apic_gp(code: &[u8]) {
    assert_wide_apic_gp_at(code, LAPIC_DEFAULT_PHYS_BASE);
}

fn assert_wide_apic_gp_at(code: &[u8], address: u64) {
    let (mut machine, _, _) = setup_apic_machine(0, code);
    machine.context_mut().gpr[reg::RSI] = address;
    machine.context_mut().cr4 |= 1 << 9; // OSFXSR for SSE/FXRSTOR.
    let (mut cpu, mut mem) = machine.into_parts();
    assert_eq!(
        cpu.step_block(&mut mem).unwrap(),
        carrick_softcpu_x86::SoftCpuExit::Exception(X86Exception::general_protection(CODE_VA, 0)),
    );
}

#[test]
fn wide_apic_lidt_is_gp() {
    assert_wide_apic_gp(&[0x0f, 0x01, 0x1e]);
}

#[test]
fn wide_apic_fxrstor_is_gp() {
    assert_wide_apic_gp(&[0x0f, 0xae, 0x0e]);
}

#[test]
fn wide_apic_frstor_is_gp() {
    assert_wide_apic_gp(&[0xdd, 0x26]);
}

#[test]
fn wide_apic_sse_load_is_gp() {
    assert_wide_apic_gp(&[0x0f, 0x10, 0x06]); // movups xmm0, [rsi]
}

#[test]
fn wide_apic_fp_operand_is_gp() {
    assert_wide_apic_gp(&[0x0f, 0x58, 0x06]); // addps xmm0, [rsi]
}

#[test]
fn wide_apic_idt_gate_is_gp() {
    let (mut machine, _, _) = setup_apic_machine(0, &[0xcd, 0x20]);
    machine.context_mut().idtr = DescriptorTablePtr::new(0xfff, LAPIC_DEFAULT_PHYS_BASE);
    // All three deliveries encounter the APIC page: INT, #GP, then #DF.
    assert_eq!(
        machine.run(1).unwrap(),
        SoftMachineExit::TripleFault {
            last_exception: X86Exception::general_protection(CODE_VA, 0),
        },
    );
}

#[test]
fn deadline_written_at_reset_is_ignored() {
    let (mut machine, _, _) = setup_apic_machine(0, &[0x0f, 0x30]); // wrmsr
    let clock = Arc::new(ManualTscClock::new(1_000));
    machine.set_clock(clock.clone());
    let ctx = machine.context_mut();
    ctx.gpr[reg::RCX] = u64::from(MSR_IA32_TSC_DEADLINE.raw());
    ctx.gpr[reg::RAX] = 2_000;
    let (mut cpu, mut mem) = machine.into_parts();
    cpu.step_block(&mut mem).unwrap();
    let ctx = cpu.context_mut();
    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
        &GuestCpuidView::default()
            .with_apic_id(0)
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000)),
    );
    assert_eq!(ctx.msrs().read(MSR_IA32_TSC_DEADLINE, caps).unwrap(), 0);
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    clock.set(3_000);
    assert!(!ctx.poll_apic_timer());
    assert!(!ctx.lapic().irr_bit(0xef));
}

#[test]
fn deadline_passed_before_enrolment_returns_without_parking() {
    use carrick_softcpu_x86::TscClock;
    let clock = ManualTscClock::new(10_000);
    let lapic = LocalApic::new(0);
    assert!(clock.wait_until(
        Some(10_000),
        1_000_000_000,
        &lapic.node(),
        Duration::from_secs(1),
        &|| false,
    ));
    assert!(!clock.wait_for_enrolments(1, Duration::ZERO));
}

#[test]
fn wide_apic_sse_page_crossing_is_gp() {
    assert_wide_apic_gp_at(&[0x0f, 0x10, 0x06], LAPIC_DEFAULT_PHYS_BASE + 0xff8);
}

#[test]
fn icr_non_fixed_modes_never_latch_vectors() {
    for clustered in [false, true] {
        for mode in [0x200, 0x300, 0x400, 0x500, 0x600, 0x700] {
            let mut apic = LocalApic::new(0);
            if clustered {
                apic.attach_cluster(Arc::new(ApicCluster::new()));
            }
            let mut d = 0;
            apic.write_reg32(LAPIC_SVR_OFFSET, 0x1ff, 0, &mut d);
            apic.write_reg32(
                LAPIC_ICR_LOW_OFFSET,
                mode | LAPIC_ICR_SHORTHAND_SELF | 0x9a,
                0,
                &mut d,
            );
            assert!(!apic.irr_bit(0x9a), "mode {mode:#x}, clustered={clustered}");
            apic.write_reg32(
                LAPIC_ICR_LOW_OFFSET,
                mode | LAPIC_ICR_SHORTHAND_SELF | 2,
                0,
                &mut d,
            );
            assert_eq!(apic.read_reg32(LAPIC_ESR_OFFSET, 0), 0);
        }
    }
}

#[test]
fn icr_broadcast_reaches_flat_cluster_and_standalone_destinations() {
    for clustered in [true, false] {
        for logical in [true, false] {
            for dfr in [0x0fff_ffff, 0xffff_ffff] {
                let cluster = Arc::new(ApicCluster::new());
                let mut apics = [LocalApic::new(0), LocalApic::new(1)];
                let mut d = 0;
                for (id, apic) in apics.iter_mut().enumerate() {
                    if clustered {
                        apic.attach_cluster(cluster.clone());
                    }
                    apic.write_reg32(LAPIC_SVR_OFFSET, 0x1ff, 0, &mut d);
                    apic.write_reg32(LAPIC_DFR_OFFSET, dfr, 0, &mut d);
                    apic.write_reg32(LAPIC_LDR_OFFSET, ((id as u32 + 1) * 0x11) << 24, 0, &mut d);
                }
                apics[0].write_reg32(LAPIC_ICR_HIGH_OFFSET, 0xff00_0000, 0, &mut d);
                apics[0].write_reg32(
                    LAPIC_ICR_LOW_OFFSET,
                    0x51 | if logical {
                        LAPIC_ICR_DEST_MODE_LOGICAL
                    } else {
                        0
                    },
                    0,
                    &mut d,
                );
                assert!(
                    apics[0].irr_bit(0x51),
                    "clustered={clustered}, logical={logical}, dfr={dfr:#x}"
                );
                assert_eq!(apics[1].irr_bit(0x51), clustered);
            }
        }
    }
}

#[test]
fn hlt_blocked_interrupts_park_without_host_exit_spin() {
    for case in ["illegal", "tpr", "ppr", "if"] {
        let clock = Arc::new(ManualTscClock::new(0));
        let worker_clock = clock.clone();
        let (node_tx, node_rx) = std::sync::mpsc::channel();
        let (exit_tx, exit_rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let (mut machine, _, _) = setup_apic_machine(0, &[0xf4]);
            machine.set_clock(worker_clock);
            machine.set_hlt_wait_timeout(Some(Duration::from_secs(5)));
            let ctx = machine.context_mut();
            ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
            ctx.rflags |= 1 << 9;
            if case == "if" {
                ctx.rflags &= !(1 << 9);
            }
            if case == "tpr" {
                ctx.lapic_mmio_write(LAPIC_TPR_OFFSET, &0xf0u32.to_le_bytes());
            }
            if case == "ppr" {
                ctx.lapic_mut().inject_interrupt(0xe1);
                assert_eq!(ctx.lapic_mut().accept_interrupt(true), Some(0xe1));
            }
            machine.inject_interrupt(if case == "illegal" { 2 } else { 0x51 });
            node_tx.send(machine.apic_node()).unwrap();
            // A blocked request must park on every HLT, rather than exhaust this budget.
            for exits in 1..=3 {
                assert!(matches!(
                    machine.run(1).unwrap(),
                    SoftMachineExit::Hlt { .. }
                ));
                exit_tx.send(exits).unwrap();
            }
        });
        let node = node_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let parked = clock.wait_for_enrolments(1, Duration::from_secs(5));
        assert!(parked, "{case}: exhausted HLT exit budget before parking");
        for expected in 1..=3 {
            assert!(
                matches!(
                    exit_rx.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ),
                "{case}: host exits while parked must be zero"
            );
            node.notify_clock_advance();
            assert_eq!(
                exit_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                expected
            );
            if expected < 3 {
                assert!(clock.wait_for_enrolments(expected + 1, Duration::from_secs(5)));
            }
        }
        worker.join().unwrap();
    }
}

#[derive(Debug)]
struct CountingTscClock {
    ticks: std::sync::atomic::AtomicU64,
    reads: std::sync::atomic::AtomicU64,
}

impl CountingTscClock {
    fn new(initial: u64) -> Self {
        Self {
            ticks: std::sync::atomic::AtomicU64::new(initial),
            reads: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn reads(&self) -> u64 {
        self.reads.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl carrick_softcpu_x86::TscClock for CountingTscClock {
    fn now_tsc(&self, _tsc_hz: u64) -> u64 {
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.ticks.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn wait_until(
        &self,
        _deadline_tsc: Option<u64>,
        _tsc_hz: u64,
        _node: &carrick_softcpu_x86::ApicNode,
        _max_wait: Duration,
        ready: &dyn Fn() -> bool,
    ) -> bool {
        ready()
    }
}

#[test]
fn hotpath_cached_block_reuses_prepared_instructions_and_keeps_seat_entered() {
    // 500-iteration loop with push/pop (exercises softcpu_step_complex + translate_for_mem):
    //   50        push rax
    //   58        pop rax
    //   48 ff c9  dec rcx
    //   75 f9     jnz -7
    //   f4        hlt
    let code: &[u8] = &[0x50, 0x58, 0x48, 0xff, 0xc9, 0x75, 0xf9, 0xf4];
    let (mut machine, _, _) = setup_apic_machine(0, code);
    machine.context_mut().gpr[reg::RCX] = 500;
    let exit = machine.run(2000).unwrap();
    assert!(matches!(exit, SoftMachineExit::Hlt { .. }));
    assert_eq!(machine.context().gpr[reg::RCX], 0);
    assert!(
        machine.cpu().preparation_count() <= machine.cpu().translation_count(),
        "cached blocks must not re-run prepare_block on hits: preparations={} translations={}",
        machine.cpu().preparation_count(),
        machine.cpu().translation_count(),
    );
    assert!(
        machine.cpu().seat_enter_count() <= 2,
        "SoftMachine::run must keep SoftVcpuSeat entered across blocks: enters={}",
        machine.cpu().seat_enter_count(),
    );
}

#[test]
fn hotpath_disarmed_apic_timer_skips_clock_read_and_armed_polls_once_per_block() {
    // 200-iteration loop:
    //   48 ff c9  dec rcx
    //   75 fb     jnz -5
    //   f4        hlt
    let code: &[u8] = &[0x48, 0xff, 0xc9, 0x75, 0xfb, 0xf4];

    // Case 1: disarmed APIC timer must not call TscClock::now_tsc() per block.
    let clock = Arc::new(CountingTscClock::new(1_000));
    let (mut machine, _, _) = setup_apic_machine(0, code);
    machine.set_clock(clock.clone());
    machine.context_mut().gpr[reg::RCX] = 200;
    let exit = machine.run(1000).unwrap();
    assert!(matches!(exit, SoftMachineExit::Hlt { .. }));
    assert_eq!(
        clock.reads(),
        0,
        "disarmed APIC timer should not poll TscClock::now_tsc() on every block"
    );

    // Case 2: armed future one-shot APIC timer polls at most once per block (not twice).
    let clock2 = Arc::new(CountingTscClock::new(1_000));
    let (mut machine2, _, _) = setup_apic_machine(0, code);
    machine2.set_clock(clock2.clone());
    machine2
        .context_mut()
        .lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    machine2.context_mut().lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(0x50u32 | LAPIC_LVT_TIMER_MODE_ONESHOT).to_le_bytes(),
    );
    machine2
        .context_mut()
        .lapic_mmio_write(LAPIC_TIMER_ICR_OFFSET, &0x0fff_ffffu32.to_le_bytes());
    let reads_before = clock2.reads();
    machine2.context_mut().gpr[reg::RCX] = 200;
    let exit2 = machine2.run(1000).unwrap();
    assert!(matches!(exit2, SoftMachineExit::Hlt { .. }));
    let reads_during = clock2.reads() - reads_before;
    assert!(
        reads_during <= 220,
        "armed APIC timer should poll once per block, not twice: reads={reads_during}"
    );
}

struct CountingExtentsMemory {
    inner: ApicTestMemory,
    domain: carrick_softmmu::SoftDomainHandle,
    extents_reads: std::sync::atomic::AtomicU64,
}

unsafe impl SoftMmuMemory for CountingExtentsMemory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        self.inner.with_placement(f)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        self.extents_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.with_extents(f)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        self.inner.with_extents_mut(f)
    }
    fn is_seat_member(&self, seat: &carrick_softcpu_x86::SoftVcpuSeat) -> bool {
        self.domain.is_member(seat)
    }
}

#[test]
fn hotpath_cached_block_and_complex_mem_skip_extent_lock_when_code_epoch_unchanged() {
    // 500-iteration loop with push/pop (complex mem) on cached block:
    //   50        push rax
    //   58        pop rax
    //   48 ff c9  dec rcx
    //   75 f9     jnz -7
    //   f4        hlt
    let code: &[u8] = &[0x50, 0x58, 0x48, 0xff, 0xc9, 0x75, 0xf9, 0xf4];
    let (machine, _, _) = setup_apic_machine(0, code);
    let (cpu, inner) = machine.into_parts();
    let domain = inner.with_extents(ExtentTable::domain_handle);
    let mem = CountingExtentsMemory {
        inner,
        domain,
        extents_reads: std::sync::atomic::AtomicU64::new(0),
    };
    let mut machine = SoftMachine::from_parts(cpu, mem);
    // Warm up translations, write-plane debt from initial code-page activation, and TLB.
    for _ in 0..2 {
        machine.context_mut().rip = CODE_VA;
        machine.context_mut().halted = false;
        machine.context_mut().gpr[reg::RCX] = 50;
        let exit = machine.run(200).unwrap();
        assert!(matches!(exit, SoftMachineExit::Hlt { .. }));
        assert_eq!(machine.context().gpr[reg::RCX], 0);
    }
    let reads_after_warmup = machine
        .mem()
        .extents_reads
        .load(std::sync::atomic::Ordering::Relaxed);

    // Re-run 500 iterations on the warm cache & TLB: must take zero with_extents calls.
    machine.context_mut().rip = CODE_VA;
    machine.context_mut().halted = false;
    machine.context_mut().gpr[reg::RCX] = 500;
    let exit2 = machine.run(2000).unwrap();
    assert!(matches!(exit2, SoftMachineExit::Hlt { .. }));
    assert_eq!(machine.context().gpr[reg::RCX], 0);
    let reads_during_hot_loop = machine
        .mem()
        .extents_reads
        .load(std::sync::atomic::Ordering::Relaxed)
        - reads_after_warmup;
    assert_eq!(
        reads_during_hot_loop, 0,
        "cached blocks + TLB-hit complex mem must take zero with_extents calls when code_epoch is unchanged"
    );
}

#[test]
fn hotpath_integer_block_skips_simd_while_sse_block_preserves_xmm() {
    // Integer loop followed by SSE paddq xmm0, xmm1 and hlt:
    //   48 ff c9        dec rcx
    //   75 fb           jnz -5
    //   66 0f d4 c1     paddq xmm0, xmm1
    //   f4              hlt
    let code: &[u8] = &[0x48, 0xff, 0xc9, 0x75, 0xfb, 0x66, 0x0f, 0xd4, 0xc1, 0xf4];
    let (mut machine, _, _) = setup_apic_machine(0, code);
    machine.context_mut().gpr[reg::RCX] = 50;
    // Seed guest XMM0 = (0x1122334455667788, 0x0102030405060708), XMM1 = (1, 2).
    let xmm0_lo: u64 = 0x1122_3344_5566_7788;
    let xmm0_hi: u64 = 0x0102_0304_0506_0708;
    let xmm1_lo: u64 = 1;
    let xmm1_hi: u64 = 2;
    machine.context_mut().fxsave.0[160..168].copy_from_slice(&xmm0_lo.to_le_bytes());
    machine.context_mut().fxsave.0[168..176].copy_from_slice(&xmm0_hi.to_le_bytes());
    machine.context_mut().fxsave.0[176..184].copy_from_slice(&xmm1_lo.to_le_bytes());
    machine.context_mut().fxsave.0[184..192].copy_from_slice(&xmm1_hi.to_le_bytes());
    let exit = machine.run(500).unwrap();
    assert!(matches!(exit, SoftMachineExit::Hlt { .. }));
    assert_eq!(machine.context().gpr[reg::RCX], 0);
    let got_lo = u64::from_le_bytes(machine.context().fxsave.0[160..168].try_into().unwrap());
    let got_hi = u64::from_le_bytes(machine.context().fxsave.0[168..176].try_into().unwrap());
    assert_eq!(got_lo, xmm0_lo + xmm1_lo);
    assert_eq!(got_hi, xmm0_hi + xmm1_hi);
}

/// The calling thread's host MXCSR.
#[allow(deprecated)]
fn host_mxcsr() -> u32 {
    // SAFETY: SSE is mandatory on x86_64 and `_mm_getcsr` reads MXCSR directly.
    unsafe { core::arch::x86_64::_mm_getcsr() }
}

/// Sets the calling thread's host MXCSR and restores the default on drop.
struct HostMxcsr;

impl HostMxcsr {
    const DEFAULT: u32 = 0x1f80;
    /// Round-to-nearest plus denormals-are-zero.
    const DAZ: u32 = Self::DEFAULT | 0x0040;
    /// Round-to-nearest plus flush-to-zero.
    const FTZ: u32 = Self::DEFAULT | 0x8000;
    /// Control bits only: the six sticky exception flags are not compared.
    const CONTROL: u32 = 0xffc0;

    #[allow(deprecated)]
    fn set(value: u32) -> Self {
        // SAFETY: every value used here masks all SSE exceptions; the test
        // body between `set` and drop performs no host float arithmetic.
        unsafe { core::arch::x86_64::_mm_setcsr(value) };
        Self
    }
}

impl Drop for HostMxcsr {
    #[allow(deprecated)]
    fn drop(&mut self) {
        // SAFETY: restores the ABI default control word.
        unsafe { core::arch::x86_64::_mm_setcsr(Self::DEFAULT) };
    }
}

/// Guest MXCSR: all exceptions masked, round toward zero.
const GUEST_MXCSR_RZ: u32 = 0x1f80 | 0x6000;

fn guest_xmm(machine: &SoftMachine<ApicTestMemory>, index: usize) -> (u64, u64) {
    let at = 160 + index * 16;
    let image = &machine.context().fxsave.0;
    (
        u64::from_le_bytes(image[at..at + 8].try_into().unwrap()),
        u64::from_le_bytes(image[at + 8..at + 16].try_into().unwrap()),
    )
}

fn set_guest_xmm(machine: &mut SoftMachine<ApicTestMemory>, index: usize, lo: u64, hi: u64) {
    let at = 160 + index * 16;
    let image = &mut machine.context_mut().fxsave.0;
    image[at..at + 8].copy_from_slice(&lo.to_le_bytes());
    image[at + 8..at + 16].copy_from_slice(&hi.to_le_bytes());
}

fn guest_mxcsr(machine: &SoftMachine<ApicTestMemory>) -> u32 {
    u32::from_le_bytes(machine.context().fxsave.0[24..28].try_into().unwrap())
}

/// A distinct, asymmetric, high-bit pattern per XMM register half.
fn xmm_pattern(index: usize) -> (u64, u64) {
    let i = index as u64;
    (
        0x8123_4567_89ab_cd00 | i,
        0xf0e1_d2c3_b4a5_9600 | (i << 4) | 0xf,
    )
}

fn run_from(machine: &mut SoftMachine<ApicTestMemory>, rip: u64) {
    machine.context_mut().rip = rip;
    machine.context_mut().halted = false;
    let exit = machine.run(2000).unwrap();
    assert!(matches!(exit, SoftMachineExit::Hlt { .. }), "{exit:?}");
}

/// An integer-only block crosses the gateway (entry, a complex helper round
/// trip, exit) without touching any FP state: the host's FP control state,
/// the guest FXSAVE image the carrier reads at signal, fork, switch and
/// XSAVE boundaries, and the gateway's saved host image all stay exactly as
/// the last SIMD block left them. Each is distinct, so a gateway site that
/// saves or restores unconditionally moves one of them.
#[test]
fn hotpath_integer_block_leaves_host_fp_guest_image_and_saved_host_image_untouched() {
    // 0x00: integer loop with a complex helper per iteration.
    //   50        push rax
    //   58        pop rax
    //   48 ff c9  dec rcx
    //   75 f9     jnz -7
    //   f4        hlt
    // 0x40: one SIMD block.
    //   66 0f d4 c1  paddq xmm0, xmm1
    //   f4           hlt
    let mut code = [0x90u8; 0x48];
    code[..8].copy_from_slice(&[0x50, 0x58, 0x48, 0xff, 0xc9, 0x75, 0xf9, 0xf4]);
    code[0x40..0x45].copy_from_slice(&[0x66, 0x0f, 0xd4, 0xc1, 0xf4]);
    let (mut machine, _, _) = setup_apic_machine(0, &code);
    for index in 0..16 {
        let (lo, hi) = xmm_pattern(index);
        set_guest_xmm(&mut machine, index, lo, hi);
    }
    machine.context_mut().fxsave.0[24..28].copy_from_slice(&GUEST_MXCSR_RZ.to_le_bytes());

    // A SIMD block saves the host image (DAZ) and updates the guest image.
    let host = HostMxcsr::set(HostMxcsr::DAZ);
    run_from(&mut machine, CODE_VA + 0x40);
    let host_after_simd = host_mxcsr();
    drop(host);
    assert_eq!(host_after_simd & HostMxcsr::CONTROL, HostMxcsr::DAZ);
    assert_eq!(
        machine.context().gateway_saved_host_mxcsr() & HostMxcsr::CONTROL,
        HostMxcsr::DAZ,
        "the SIMD block saved the host FP image"
    );
    let mut expected: Vec<(u64, u64)> = (0..16).map(xmm_pattern).collect();
    expected[0] = (
        expected[0].0.wrapping_add(expected[1].0),
        expected[0].1.wrapping_add(expected[1].1),
    );
    assert_eq!(guest_xmm(&machine, 0), expected[0]);

    // The integer loop runs under a third, distinct host MXCSR (FTZ).
    machine.context_mut().gpr[reg::RCX] = 50;
    let host = HostMxcsr::set(HostMxcsr::FTZ);
    run_from(&mut machine, CODE_VA);
    let host_after_integer = host_mxcsr();
    drop(host);
    assert_eq!(machine.context().gpr[reg::RCX], 0);
    assert_eq!(
        host_after_integer & HostMxcsr::CONTROL,
        HostMxcsr::FTZ,
        "an integer block loaded guest or stale FP state into the host"
    );
    assert_eq!(
        guest_mxcsr(&machine) & HostMxcsr::CONTROL,
        GUEST_MXCSR_RZ,
        "an integer block stored host MXCSR into the guest image"
    );
    for (index, want) in expected.iter().enumerate() {
        assert_eq!(
            guest_xmm(&machine, index),
            *want,
            "an integer block stored host XMM{index} into the guest image"
        );
    }
    assert_eq!(
        machine.context().gateway_saved_host_mxcsr() & HostMxcsr::CONTROL,
        HostMxcsr::DAZ,
        "an integer block re-saved the host FP image"
    );
}

/// A SIMD block swaps FP state at every gateway crossing: guest state is
/// loaded on entry and again after a complex helper returns, the guest image
/// is stored before the helper and on exit, and the host's FP control state
/// is saved on entry and restored before the helper and on exit.
#[test]
fn hotpath_simd_block_swaps_guest_and_host_fp_at_every_gateway_crossing() {
    //   66 0f d4 d3     paddq xmm2, xmm3
    //   50              push rax             ; complex helper mid-block
    //   58              pop rax
    //   66 0f d4 e5     paddq xmm4, xmm5     ; guest state reloaded after the helper
    //   66 0f d4 d3     paddq xmm2, xmm3
    //   0f ae 1e        stmxcsr [rsi]        ; guest MXCSR, from the image
    //   f4              hlt
    let code: &[u8] = &[
        0x66, 0x0f, 0xd4, 0xd3, 0x50, 0x58, 0x66, 0x0f, 0xd4, 0xe5, 0x66, 0x0f, 0xd4, 0xd3, 0x0f,
        0xae, 0x1e, 0xf4,
    ];
    let (mut machine, data_frame, _) = setup_apic_machine(0, code);
    for index in 0..16 {
        let (lo, hi) = xmm_pattern(index);
        set_guest_xmm(&mut machine, index, lo, hi);
    }
    machine.context_mut().fxsave.0[24..28].copy_from_slice(&GUEST_MXCSR_RZ.to_le_bytes());
    machine.context_mut().gpr[reg::RSI] = DATA_VA + 0x800;

    let host = HostMxcsr::set(HostMxcsr::FTZ);
    run_from(&mut machine, CODE_VA);
    let host_after = host_mxcsr();
    drop(host);

    let add = |a: (u64, u64), b: (u64, u64)| (a.0.wrapping_add(b.0), a.1.wrapping_add(b.1));
    let mut expected: Vec<(u64, u64)> = (0..16).map(xmm_pattern).collect();
    expected[2] = add(add(expected[2], expected[3]), expected[3]);
    expected[4] = add(expected[4], expected[5]);
    for (index, want) in expected.iter().enumerate() {
        assert_eq!(
            guest_xmm(&machine, index),
            *want,
            "guest XMM{index} was not live in the block or was lost at a gateway crossing"
        );
    }
    assert_eq!(guest_mxcsr(&machine) & HostMxcsr::CONTROL, GUEST_MXCSR_RZ);
    assert_eq!(
        machine.mem().read_u32(data_frame.raw() + 0x800) & HostMxcsr::CONTROL,
        GUEST_MXCSR_RZ,
        "STMXCSR stored something other than the guest MXCSR"
    );
    assert_eq!(
        host_after & HostMxcsr::CONTROL,
        HostMxcsr::FTZ,
        "the host FP control state was not restored after a SIMD block"
    );
    assert_eq!(
        machine.context().gateway_saved_host_mxcsr() & HostMxcsr::CONTROL,
        HostMxcsr::FTZ,
        "the SIMD block did not save the host FP image on entry"
    );
}

// ---- Direct block chaining (#3644): `RunningMachine::run_chain` ----

use carrick_softmmu::block_cache::CHAIN_QUANTUM;

/// [`spinning_machine`] with every block edge on the dispatcher (#3863): for
/// the witnesses that observe the dispatcher's own successor links, or that
/// act between two blocks through the launch's per-block callbacks.
fn dispatcher_spinning_machine() -> SoftMachine<ApicTestMemory> {
    let mut machine = spinning_machine();
    machine.cpu_mut().set_jit_chaining(false);
    machine
}

/// `inc rcx; jmp $-3`: one block that is its own successor.
const SPIN: [u8; 5] = [0x48, 0xff, 0xc1, 0xeb, 0xfb];
const CHAIN_VECTOR: u8 = 0x41;

/// A spinning CPL0 machine whose `CHAIN_VECTOR` handler at `ISR_VA` is
/// `out 0x81, al`, with interrupts enabled.
fn spinning_machine() -> SoftMachine<ApicTestMemory> {
    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &SPIN);
    machine.mem_mut().write_gpa(isr_frame.raw(), &[0xe6, 0x81]);
    for vector in [CHAIN_VECTOR, 0xef] {
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + u64::from(vector) * 16,
            &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
        );
    }
    let ctx = machine.context_mut();
    ctx.rflags |= 1 << 9;
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &(LAPIC_SVR_ENABLE | 0xff).to_le_bytes());
    machine
}

/// A chained loop follows its successor link: after the first two entries
/// (one keyed, one that records the link) every entry is linked, and the
/// launch spends exactly its budget. With links off every entry is keyed.
#[test]
fn a_chained_loop_runs_its_budget_through_successor_links() {
    for links in [true, false] {
        let mut machine = dispatcher_spinning_machine();
        machine.cpu_mut().set_chain_links(links);
        let mut followed = Vec::new();
        let launch = machine
            .running()
            .run_chain(64, &|| false, |from, to| followed.push((from, to)))
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (64, None));
        assert_eq!(launch.last_rip, CODE_VA);
        assert_eq!(machine.context().gpr[reg::RCX], 64);
        assert_eq!(followed, vec![(CODE_VA, CODE_VA); 63]);
        assert_eq!(
            machine.cpu().linked_entry_count(),
            if links { 62 } else { 0 },
            "links={links}"
        );
        // Each block was still translated once and validated on every entry.
        assert_eq!(machine.cpu().translation_count(), 1);
    }
}

/// Negative witness for the kick bound: a kick raised while the guest spins
/// in a chained loop ends the launch at the next block boundary, not at the
/// budget. The predicate reports the kick on its fifth evaluation.
#[test]
fn a_host_kick_ends_a_chained_loop_at_the_next_block() {
    let mut machine = dispatcher_spinning_machine();
    let calls = std::cell::Cell::new(0u64);
    let kicked = || {
        calls.set(calls.get() + 1);
        calls.get() >= 5
    };
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &kicked, |_, _| {})
        .unwrap();
    assert_eq!((launch.blocks, launch.exit), (5, None));
    assert_eq!(machine.context().gpr[reg::RCX], 5);
    assert_eq!(machine.context().rip, CODE_VA);
}

/// Negative witness for interrupts: a vector latched into `IRR` while the
/// guest spins in a chained loop ends the launch at the next block boundary,
/// and the next launch delivers it. The predicate injects on its seventh
/// evaluation, after the seventh block; the eighth block's boundary sees it.
#[test]
fn an_injected_interrupt_ends_a_chained_loop_and_is_delivered_next() {
    let mut machine = dispatcher_spinning_machine();
    let node = machine.apic_node();
    let calls = std::cell::Cell::new(0u64);
    let inject = || {
        calls.set(calls.get() + 1);
        if calls.get() == 7 {
            assert!(node.inject_interrupt(CHAIN_VECTOR));
        }
        false
    };
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &inject, |_, _| {})
        .unwrap();
    assert_eq!((launch.blocks, launch.exit), (8, None));
    assert_eq!(machine.context().gpr[reg::RCX], 8);
    assert!(machine.context().lapic().irr_bit(CHAIN_VECTOR));
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(
        matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x81, .. })),
        "the handler runs next: {launch:?}"
    );
    assert_eq!(machine.context().gpr[reg::RCX], 8);
}

/// Negative witness for the timer bound: nothing a chained loop reads per
/// block sees a deadline pass, so the launch must stop at its budget. The
/// deadline passes at the third block; the launch runs exactly
/// `CHAIN_QUANTUM` blocks and the next launch fires and delivers the timer.
/// The predicate's failsafe turns a launch that ignores its budget into a
/// wrong count instead of a hang.
#[test]
fn a_chained_loop_stops_at_its_budget_and_then_takes_the_timer() {
    let mut machine = spinning_machine();
    let clock = Arc::new(ManualTscClock::new(1_000));
    machine.set_clock(Arc::clone(&clock) as Arc<dyn carrick_softcpu_x86::TscClock>);
    let ctx = machine.context_mut();
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
        &GuestCpuidView::default()
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000u64)),
    );
    ctx.write_msr(MSR_IA32_TSC_DEADLINE, 5_000, caps).unwrap();
    let calls = std::cell::Cell::new(0u64);
    let advance = || {
        calls.set(calls.get() + 1);
        if calls.get() == 3 {
            clock.set(6_000);
        }
        calls.get() > 4 * CHAIN_QUANTUM
    };
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &advance, |_, _| {})
        .unwrap();
    assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
    assert_eq!(machine.context().lapic().timer_fire_count(), 0);
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert_eq!(machine.context().lapic().timer_fire_count(), 1);
    assert!(
        matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x81, .. })),
        "the timer handler runs next: {launch:?}"
    );
    assert_eq!(machine.context().gpr[reg::RCX], CHAIN_QUANTUM);
}

/// #3828: a request the CPU cannot take yet does not end a chained loop.
/// With `IF` clear, a vector held in `IRR` is not recognizable until an
/// instruction sets `IF`, and every such instruction ends its block; so the
/// launch runs its whole budget. Before the fix each such launch ran one
/// block: a soft CPL0 path running with `IF` clear behind a pending request
/// paid a launch per block, which put a due SIGALRM tens of ms late.
///
/// The deadline-notice bound holds across it: a timer due at the third
/// block fires at the next launch's start, one budget later, and the held
/// vector and the timer are both delivered once `IF` is set.
#[test]
fn a_request_held_back_by_if_does_not_end_a_chained_loop() {
    let mut machine = spinning_machine();
    let clock = Arc::new(ManualTscClock::new(1_000));
    machine.set_clock(Arc::clone(&clock) as Arc<dyn carrick_softcpu_x86::TscClock>);
    let ctx = machine.context_mut();
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
        &GuestCpuidView::default()
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000u64)),
    );
    ctx.write_msr(MSR_IA32_TSC_DEADLINE, 5_000, caps).unwrap();
    ctx.rflags &= !(1 << 9);
    assert!(machine.apic_node().inject_interrupt(CHAIN_VECTOR));
    let calls = std::cell::Cell::new(0u64);
    let advance = || {
        calls.set(calls.get() + 1);
        if calls.get() == 3 {
            clock.set(6_000);
        }
        calls.get() > 4 * CHAIN_QUANTUM
    };
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &advance, |_, _| {})
        .unwrap();
    assert_eq!(
        (launch.blocks, launch.exit),
        (CHAIN_QUANTUM, None),
        "a request held back by IF=0 ended the chain"
    );
    assert!(machine.context().lapic().irr_bit(CHAIN_VECTOR));
    assert_eq!(machine.context().lapic().timer_fire_count(), 0);

    // The next launch notices the deadline at its start and, with IF still
    // clear, runs its budget again with both requests held.
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
    assert_eq!(machine.context().lapic().timer_fire_count(), 1);
    assert!(machine.context().lapic().irr_bit(0xef));
    assert_eq!(machine.context().gpr[reg::RCX], 2 * CHAIN_QUANTUM);

    // Setting IF makes them recognizable: the next launch delivers the timer
    // (the higher vector) before running a block.
    machine.context_mut().rflags |= 1 << 9;
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(
        matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x81, .. })),
        "the timer handler runs once IF is set: {launch:?}"
    );
    assert_eq!(machine.context().gpr[reg::RCX], 2 * CHAIN_QUANTUM);
}

/// #3828: a request that `PPR` holds back does not end a chained loop, with
/// `IF` set. `TPR = 0xf0` masks `CHAIN_VECTOR` (`0x41`). Lowering `TPR`
/// makes it recognizable, and the next launch delivers it.
#[test]
fn a_request_held_back_by_tpr_does_not_end_a_chained_loop() {
    let mut machine = spinning_machine();
    machine
        .context_mut()
        .lapic_mmio_write(LAPIC_TPR_OFFSET, &0xf0u32.to_le_bytes());
    assert!(machine.apic_node().inject_interrupt(CHAIN_VECTOR));
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert_eq!(
        (launch.blocks, launch.exit),
        (CHAIN_QUANTUM, None),
        "a request held back by PPR ended the chain"
    );
    assert!(machine.context().lapic().irr_bit(CHAIN_VECTOR));
    machine
        .context_mut()
        .lapic_mmio_write(LAPIC_TPR_OFFSET, &0u32.to_le_bytes());
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(
        matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x81, .. })),
        "the handler runs once TPR is lowered: {launch:?}"
    );
    assert_eq!(machine.context().gpr[reg::RCX], CHAIN_QUANTUM);
}

/// Negative witness for "only plain control flow is followed": a block that
/// ends in a sensitive instruction (`cli`) ends its launch, so whatever the
/// instruction changed is polled before the next block. `inc rcx; cli` is
/// one block and `jmp` back the next.
#[test]
fn a_sensitive_instruction_ends_the_chain() {
    let (mut machine, _, _) = setup_apic_machine(0, &[0x48, 0xff, 0xc1, 0xfa, 0xeb, 0xfa]);
    let mut blocks = Vec::new();
    for _ in 0..3 {
        let launch = machine
            .running()
            .run_chain(64, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(launch.exit, None);
        blocks.push((launch.blocks, launch.last_rip));
    }
    // [inc; cli] alone, then [jmp] followed into [inc; cli], twice.
    assert_eq!(blocks, [(1, CODE_VA), (2, CODE_VA), (2, CODE_VA)]);
    assert_eq!(machine.context().gpr[reg::RCX], 3);
}

/// Negative witness for invalidation: code rewritten after its block was
/// chained runs as rewritten. Block `B` adds an immediate to `rdx`; it lives
/// on its own writable page and is reached from the `jmp B` block by a
/// successor link. At iteration `r9` the guest patches `B`'s immediate and
/// returns to `A`. Nothing on the first page changed, so `A` and `jmp B`
/// keep their links, and the next `B` is entered through the link that was
/// made for the old bytes.
#[test]
fn code_rewritten_after_chaining_runs_the_new_code() {
    const SMC_VA: u64 = 0xffff_8000_0005_0000;
    const PATCHED_VA: u64 = SMC_VA + 0x1000;
    const OLD: u64 = 0x1111_1111;
    const NEW: u64 = 0x2222_2222;
    #[rustfmt::skip]
    let stable = [
        // A:
        0x48, 0xff, 0xc1,                   // inc rcx
        0x4c, 0x39, 0xc9,                   // cmp rcx, r9
        0x74, 0x05,                         // je W
        0xe9, 0xf3, 0x0f, 0x00, 0x00,       // jmp B (next page)
        // W (offset 13):
        0x41, 0xc7, 0x02, 0x22, 0x22, 0x22, 0x22, // mov dword ptr [r10], NEW
        0xeb, 0xea,                         // jmp A
    ];
    #[rustfmt::skip]
    let patched = [
        // B:
        0xbb, 0x11, 0x11, 0x11, 0x11,       // mov ebx, OLD
        0x48, 0x01, 0xda,                   // add rdx, rbx
        0x4c, 0x39, 0xc1,                   // cmp rcx, r8
        0x0f, 0x85, 0xef, 0xef, 0xff, 0xff, // jne A (previous page)
        0xe6, 0x80,                         // out 0x80, al
    ];
    let (mut machine, _, _) = setup_apic_machine(0, &SPIN);
    let frame = machine.mem_mut().map_page(SMC_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame.raw(), &stable);
    let frame = machine.mem_mut().map_page(
        PATCHED_VA,
        Perms {
            writable: true,
            executable: true,
            user: false,
        },
    );
    machine.mem_mut().write_gpa(frame.raw(), &patched);
    let ctx = machine.context_mut();
    ctx.rip = SMC_VA;
    ctx.gpr[reg::RCX] = 0;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::R9] = 100;
    ctx.gpr[reg::R8] = 200;
    ctx.gpr[reg::R10] = PATCHED_VA + 1;
    let mut blocks = 0;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    // 99 passes through the old `B`, the patch, then 100 through the new.
    assert_eq!(machine.context().gpr[reg::RDX], 99 * OLD + 100 * NEW);
    assert_eq!(machine.context().gpr[reg::RCX], 200);
    // `A`, `jmp B`, `W`, the old and the new `B`, and the final `out`: the
    // first page's blocks were never translated again, so their links
    // survived the patch.
    assert_eq!(machine.cpu().translation_count(), 6);
    // The loop really was chained: nearly every entry followed a link.
    assert!(
        machine.cpu().linked_entry_count() + machine.cpu().chained_block_count() + 16 >= blocks,
        "{} linked of {blocks}",
        machine.cpu().linked_entry_count() + machine.cpu().chained_block_count()
    );
}

/// Negative witness for execute-TLB validation on a linked entry (#3644 P0-1):
/// block `A` on page 1 chains through `jmp B` to block `B` on page 2 inside
/// `run_chain`. Neither page's backing bytes change (so code-page generations
/// stay fresh and `extents_ok` remains true). At iteration `r9` the guest
/// clears `B`'s PTE and executes `invlpg [B]`, then jumps back `A -> B`.
/// `code_page_tlb_matches_running` (`tlb_ok`) must reject the stale link and
/// deliver `#PF` with `CR2 == B`'s VA.
#[test]
fn unmapping_a_linked_target_with_invlpg_faults_at_its_va() {
    const PAGE_A_VA: u64 = 0xffff_8000_0005_0000;
    const PAGE_B_VA: u64 = PAGE_A_VA + 0x1000;
    const PT_ALIAS_VA: u64 = 0xffff_8000_0006_0000;
    #[rustfmt::skip]
    let page_a = [
        // A:
        0x48, 0xff, 0xc1,                   // inc rcx
        0x4c, 0x39, 0xc9,                   // cmp rcx, r9
        0x74, 0x05,                         // je U
        // J:
        0xe9, 0xf3, 0x0f, 0x00, 0x00,       // jmp B (next page)
        // U (offset 13):
        0x49, 0xc7, 0x02, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [r10], 0
        0x41, 0x0f, 0x01, 0x3b,             // invlpg [r11]
        0xeb, 0xe6,                         // jmp A
    ];
    #[rustfmt::skip]
    let page_b = [
        // B:
        0x48, 0xff, 0xc2,                   // inc rdx
        0x4c, 0x39, 0xc1,                   // cmp rcx, r8
        0x0f, 0x85, 0xf4, 0xef, 0xff, 0xff, // jne A (previous page)
        0xe6, 0x80,                         // out 0x80, al (must not be reached)
    ];
    // #PF handler at ISR_VA: pop error code -> r12, faulting RIP -> r13, exit port 0x81.
    let pf_isr = [0x41, 0x5c, 0x41, 0x5d, 0xe6, 0x81];

    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &SPIN);
    machine.mem_mut().write_gpa(isr_frame.raw(), &pf_isr);
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + 14 * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    let frame_a = machine.mem_mut().map_page(PAGE_A_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame_a.raw(), &page_a);
    let frame_b = machine.mem_mut().map_page(PAGE_B_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame_b.raw(), &page_b);
    machine
        .mem_mut()
        .map_va_to_frame(PT_ALIAS_VA, FrameGpa::new(PT_HIGH_GPA), Perms::KERNEL_RW);

    let b_pte_va = PT_ALIAS_VA + ((PAGE_B_VA >> 12) & 0x1ff) * 8;
    let ctx = machine.context_mut();
    ctx.rip = PAGE_A_VA;
    ctx.gpr[reg::RCX] = 0;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::R9] = 50;
    ctx.gpr[reg::R8] = 100;
    ctx.gpr[reg::R10] = b_pte_va;
    ctx.gpr[reg::R11] = PAGE_B_VA;

    let mut blocks = 0;
    let exit_port = loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never faulted or exited"),
            Some(SoftMachineExit::IoOut { port, .. }) => break port,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    };
    assert_eq!(
        exit_port, 0x81,
        "stale linked block kept running after unmap (port {exit_port:#x})"
    );
    assert_eq!(machine.context().cr2, PAGE_B_VA, "#PF CR2 must be B's VA");
    assert_eq!(
        machine.context().gpr[reg::R12],
        u64::from(PF_ERR_INSTR),
        "#PF error code must report a non-present supervisor instruction fetch"
    );
    assert_eq!(
        machine.context().gpr[reg::R13],
        PAGE_B_VA,
        "#PF saved RIP must be B's VA"
    );
    assert_eq!(
        machine.context().gpr[reg::RDX],
        49,
        "B must run 49 times before unmap and never after"
    );
    assert_eq!(machine.context().gpr[reg::RCX], 51);
    assert!(
        machine.cpu().linked_entry_count() + machine.cpu().chained_block_count() >= 100,
        "expected chained loop to follow successor links before unmap, got {} linked entries",
        machine.cpu().linked_entry_count()
    );
}

/// CR3-switch variant of the execute-TLB negative witness (#3644 P0-1):
/// block `A` chains to block `B` inside `run_chain`. At iteration `r9` the
/// guest loads a second page-table root (`mov cr3, r10`) where `A` remains
/// mapped identically (keeping its cached block and successor link to `B`)
/// while `B` is unmapped, then jumps back `A -> B`. `tlb_ok` must reject the
/// stale link under the new CR3 and deliver `#PF` with `CR2 == B`'s VA.
#[test]
fn switching_cr3_past_a_linked_target_faults_at_its_va() {
    const PAGE_A_VA: u64 = 0xffff_8000_0005_0000;
    const PAGE_B_VA: u64 = PAGE_A_VA + 0x1000;
    #[rustfmt::skip]
    let page_a = [
        // A:
        0x48, 0xff, 0xc1,                   // inc rcx
        0x4c, 0x39, 0xc9,                   // cmp rcx, r9
        0x74, 0x05,                         // je U
        // J:
        0xe9, 0xf3, 0x0f, 0x00, 0x00,       // jmp B (next page)
        // U (offset 13):
        0x41, 0x0f, 0x22, 0xda,             // mov cr3, r10
        0xeb, 0xed,                         // jmp A
    ];
    #[rustfmt::skip]
    let page_b = [
        // B:
        0x48, 0xff, 0xc2,                   // inc rdx
        0x4c, 0x39, 0xc1,                   // cmp rcx, r8
        0x0f, 0x85, 0xf4, 0xef, 0xff, 0xff, // jne A (previous page)
        0xe6, 0x80,                         // out 0x80, al (must not be reached)
    ];
    let pf_isr = [0x41, 0x5c, 0x41, 0x5d, 0xe6, 0x81];

    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &SPIN);
    machine.mem_mut().write_gpa(isr_frame.raw(), &pf_isr);
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + 14 * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    let frame_a = machine.mem_mut().map_page(PAGE_A_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame_a.raw(), &page_a);
    let frame_b = machine.mem_mut().map_page(PAGE_B_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame_b.raw(), &page_b);

    // Build a second page-table root identical to PML4_GPA except B's PTE is 0.
    let pml4_2 = machine.mem_mut().alloc_frame();
    let pdpt_high_2 = machine.mem_mut().alloc_frame();
    let pd_high_2 = machine.mem_mut().alloc_frame();
    let pt_high_2 = machine.mem_mut().alloc_frame();
    let mut pt_copy = machine.mem().read_bytes(PT_HIGH_GPA, 4096).to_vec();
    let b_slot = (((PAGE_B_VA >> 12) & 0x1ff) * 8) as usize;
    pt_copy[b_slot..b_slot + 8].fill(0);
    machine.mem_mut().write_gpa(pt_high_2.raw(), &pt_copy);
    let branch = PTE_P | PTE_W | PTE_U;
    let pml4_low_entry = machine.mem().read_u64(PML4_GPA);
    machine.mem_mut().write_u64(pml4_2.raw(), pml4_low_entry);
    machine
        .mem_mut()
        .write_u64(pml4_2.raw() + 256 * 8, pdpt_high_2.raw() | branch);
    machine
        .mem_mut()
        .write_u64(pdpt_high_2.raw(), pd_high_2.raw() | branch);
    machine
        .mem_mut()
        .write_u64(pd_high_2.raw(), pt_high_2.raw() | branch);
    machine
        .mem_mut()
        .extents
        .set_root_generation(RootGpa::page_aligned(pml4_2).unwrap(), GEN);

    let ctx = machine.context_mut();
    ctx.rip = PAGE_A_VA;
    ctx.gpr[reg::RCX] = 0;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::R9] = 50;
    ctx.gpr[reg::R8] = 100;
    ctx.gpr[reg::R10] = pml4_2.raw();

    let mut blocks = 0;
    let exit_port = loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never faulted or exited"),
            Some(SoftMachineExit::IoOut { port, .. }) => break port,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    };
    assert_eq!(
        exit_port, 0x81,
        "stale linked block kept running after CR3 switch (port {exit_port:#x})"
    );
    assert_eq!(machine.context().cr3, pml4_2.raw());
    assert_eq!(machine.context().cr2, PAGE_B_VA, "#PF CR2 must be B's VA");
    assert_eq!(
        machine.context().gpr[reg::R12],
        u64::from(PF_ERR_INSTR),
        "#PF error code must report a non-present supervisor instruction fetch"
    );
    assert_eq!(machine.context().gpr[reg::R13], PAGE_B_VA);
    assert_eq!(machine.context().gpr[reg::RDX], 49);
    assert_eq!(machine.context().gpr[reg::RCX], 51);
    assert!(
        machine.cpu().linked_entry_count() + machine.cpu().chained_block_count() >= 100,
        "expected chained loop to follow successor links before CR3 switch, got {} linked entries",
        machine.cpu().linked_entry_count()
    );
}

// ---------------------------------------------------------------------------
// #3703: batched per-vCPU block accounting on the shared block-floor TSC.
// ---------------------------------------------------------------------------

/// A floor step so large the host clock never reaches it during a test, so
/// every counter value below is the block floor's alone.
const FLOOR_TICKS_PER_BLOCK: u64 = 1 << 40;

const BLOCK_CLOCK_CONTRACT: &str = "x86.softcpu.block-clock";

fn block_clock_registry() -> carrick_conformance_contract::ContractRegistry {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    carrick_conformance_contract::ContractRegistry::load(&root)
        .expect("the conformance contract registry loads")
}

/// The contract's upper bound for `metric`, read from the registry: the
/// witnesses below hold the block clock to these, not to local constants.
fn block_clock_budget(metric: carrick_conformance_contract::WorkMetric) -> u64 {
    block_clock_registry()
        .require(BLOCK_CLOCK_CONTRACT)
        .expect("contract x86.softcpu.block-clock")
        .structural_budgets
        .iter()
        .find_map(|budget| match budget.budget {
            carrick_conformance_contract::Budget::UpperBound { metric: m, maximum }
                if m == metric =>
            {
                Some(maximum)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no upper_bound budget for {metric:?}"))
}

/// Registry budget: the most retired blocks a running vCPU holds back from
/// the shared floor (the per-sibling skew budget, in blocks).
fn held_blocks_budget() -> u64 {
    block_clock_budget(carrick_conformance_contract::WorkMetric::SoftcpuBlockClockHeldBlocks)
}

/// Registry budget: the most shared-floor writes one full chain quantum makes.
fn quantum_writes_budget() -> u64 {
    block_clock_budget(
        carrick_conformance_contract::WorkMetric::SoftcpuBlockClockSharedWritesPerQuantum,
    )
}

/// Evaluate one block-clock observation against the registry's budgets.
fn evaluate_block_clock(scale: u64, held_blocks: u64, quantum_writes: u64) {
    use carrick_conformance_contract::{
        Completeness, ContractId, ContractObservation, ExecutionLayer, SemanticAssertion,
        WorkMetric, WorkSnapshot, evaluate,
    };
    let mut work = WorkSnapshot::new();
    work.insert(WorkMetric::SoftcpuBlockClockHeldBlocks, held_blocks)
        .unwrap();
    work.insert(
        WorkMetric::SoftcpuBlockClockSharedWritesPerQuantum,
        quantum_writes,
    )
    .unwrap();
    let registry = block_clock_registry();
    let contract = registry.require(BLOCK_CLOCK_CONTRACT).unwrap();
    evaluate(
        contract,
        &[ContractObservation {
            contract_id: ContractId::new(BLOCK_CLOCK_CONTRACT).unwrap(),
            layer: ExecutionLayer::VmFree,
            implementation_revision: "softcpu-block-clock-flush-before-read".into(),
            fixture_identity: contract.fixture.clone(),
            scale,
            semantic_assertions: vec![SemanticAssertion::pass(
                "shared_floor_never_ahead_of_retired_blocks",
            )],
            work: Some(work),
            timing: None,
            completeness: Completeness::Complete,
        }],
    )
    .unwrap_or_else(|failure| {
        panic!(
            "block clock outside its registry budget: {failure:?} \
             (held {held_blocks} blocks, {quantum_writes} shared writes in a quantum)"
        )
    });
}

fn shared_floor_clock() -> Arc<carrick_softcpu_x86::MonotonicTscClock> {
    Arc::new(carrick_softcpu_x86::MonotonicTscClock::with_block_floor(
        0,
        FLOOR_TICKS_PER_BLOCK,
    ))
}

fn published_tsc(clock: &carrick_softcpu_x86::MonotonicTscClock) -> u64 {
    use carrick_softcpu_x86::TscClock as _;
    clock.now_tsc(1_000_000_000)
}

/// `spin` one-jump blocks, then `rdtsc; out 0x80, al` and back to the top.
fn spin_then_rdtsc_loop(spin: usize) -> Vec<u8> {
    let mut code = Vec::new();
    for _ in 0..spin {
        code.extend_from_slice(&[0xeb, 0x00]); // jmp +0: one block
    }
    code.extend_from_slice(&[0x0f, 0x31, 0xe6, 0x80]); // rdtsc; out 0x80, al
    let back = -(i32::try_from(code.len()).unwrap() + 5);
    code.push(0xe9); // jmp top
    code.extend_from_slice(&back.to_le_bytes());
    code
}

/// Run `session` in chained launches of the production quantum, as
/// `SoftRunner::run` does, to its next `out 0x80`. Returns the guest's `RDTSC`
/// value and the blocks the launches spent.
fn guest_rdtsc_counted(
    session: &mut carrick_softcpu_x86::RunningMachine<'_, ApicTestMemory>,
) -> (u64, u64) {
    let mut blocks = 0;
    loop {
        let launch = session
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => {}
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    let ctx = session.context();
    (
        (ctx.gpr[reg::RDX] << 32) | (ctx.gpr[reg::RAX] & 0xffff_ffff),
        blocks,
    )
}

fn guest_rdtsc(session: &mut carrick_softcpu_x86::RunningMachine<'_, ApicTestMemory>) -> u64 {
    guest_rdtsc_counted(session).0
}

fn step_blocks(session: &mut carrick_softcpu_x86::RunningMachine<'_, ApicTestMemory>, blocks: u64) {
    for _ in 0..blocks {
        assert_eq!(session.step_with_kick(&|| false).unwrap(), None);
    }
}

/// The cost half of #3703: a running vCPU does not write the shared floor per
/// block. It publishes nothing for 63 blocks and all 64 at the 64th, and
/// leaving the block loop publishes the remainder: no tick is lost.
#[test]
fn running_vcpu_folds_block_ticks_into_the_shared_floor_in_batches() {
    let clock = shared_floor_clock();
    // The registry's held-blocks budget is one short of a batch.
    let held = held_blocks_budget();
    let fold_blocks = held + 1;
    assert!(150 > 2 * fold_blocks && 150 < 3 * fold_blocks);
    let (mut machine, _, _) = setup_apic_machine(0, &[0xeb, 0xfe]); // jmp self
    machine.set_shared_block_tsc_clock(Arc::clone(&clock));
    {
        let mut session = machine.running();
        step_blocks(&mut session, held);
        assert!(
            published_tsc(&clock) < FLOOR_TICKS_PER_BLOCK,
            "a running vCPU wrote the shared floor inside its batch: {:#x}",
            published_tsc(&clock)
        );
        step_blocks(&mut session, 1);
        assert_eq!(published_tsc(&clock), fold_blocks * FLOOR_TICKS_PER_BLOCK);
        step_blocks(&mut session, 150 - fold_blocks);
        assert_eq!(
            published_tsc(&clock),
            2 * fold_blocks * FLOOR_TICKS_PER_BLOCK,
            "150 blocks are two whole batches while the vCPU still runs"
        );
    }
    assert_eq!(
        published_tsc(&clock),
        150 * FLOOR_TICKS_PER_BLOCK,
        "leaving the block loop must publish the blocks still held"
    );
}

/// The contract's monotonic half, in a fixed order: two live vCPUs take turns
/// reading the counter in chained launches. One retires 21 blocks before each
/// read and the other 2, so a read that returned blocks the reader had not
/// published would be ahead of its sibling's next read.
#[test]
fn a_counter_read_is_never_below_a_siblings_earlier_read() {
    let clock = shared_floor_clock();
    let (mut slow, _, _) = setup_apic_machine(0, &spin_then_rdtsc_loop(21));
    slow.set_shared_block_tsc_clock(Arc::clone(&clock));
    let (mut fast, _, _) = setup_apic_machine(1, &spin_then_rdtsc_loop(2));
    fast.set_shared_block_tsc_clock(Arc::clone(&clock));
    let mut slow = slow.running();
    let mut fast = fast.running();
    let mut last = 0u64;
    for round in 0..12 {
        for (name, session) in [("21-block", &mut slow), ("2-block", &mut fast)] {
            let now = guest_rdtsc(session);
            assert!(
                now >= last,
                "round {round}: the {name} vCPU read {now:#x} after its sibling read {last:#x}"
            );
            last = now;
        }
    }
    assert!(last >= 12 * 23 * FLOOR_TICKS_PER_BLOCK);
}

/// The contract's monotonic half, from two live vCPUs on two host threads:
/// a guest `RDTSC` on either vCPU is never below one the other vCPU already
/// returned. The threads hand the turn to each other after every read, so
/// each of the 800 reads follows a read on the other vCPU's thread.
#[test]
fn guest_tsc_reads_stay_monotonic_across_two_running_vcpus() {
    let clock = shared_floor_clock();
    // (last value read, whose turn it is) and the hand-over between threads.
    let turns = Arc::new((
        std::sync::Mutex::new((0u64, 0usize)),
        std::sync::Condvar::new(),
    ));
    let handles: Vec<_> = [(0u8, 21usize), (1u8, 2usize)]
        .into_iter()
        .map(|(apic_id, spin)| {
            let clock = Arc::clone(&clock);
            let turns = Arc::clone(&turns);
            thread::spawn(move || {
                let (mut machine, _, _) = setup_apic_machine(apic_id, &spin_then_rdtsc_loop(spin));
                machine.set_shared_block_tsc_clock(clock);
                let mut session = machine.running();
                let me = usize::from(apic_id);
                let (state, handed) = &*turns;
                for read in 0..400 {
                    let mut state = handed
                        .wait_while(state.lock().unwrap(), |state| state.1 != me)
                        .unwrap();
                    // One real guest RDTSC on this thread's running vCPU.
                    let now = guest_rdtsc(&mut session);
                    let last = state.0;
                    *state = (now.max(last), 1 - me);
                    handed.notify_all();
                    // Checked under the lock: a failure poisons it, so the
                    // other thread stops too instead of waiting for a turn.
                    assert!(
                        now >= last,
                        "vCPU {me} read {now:#x} after vCPU {} read {last:#x} (read {read})",
                        1 - me
                    );
                    drop(state);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    assert!(turns.0.lock().unwrap().0 >= 400 * 23 * FLOOR_TICKS_PER_BLOCK);
}

/// The cost and skew bounds on the chained production launch, held to the
/// registry's structural budgets (`x86.softcpu.block-clock`). A vCPU runs
/// three full chain quanta, as `SoftRunner::run` launches it; the shared
/// floor is sampled after every block the chain retires. One quantum writes
/// the shared floor at most `softcpu_block_clock_shared_writes_per_quantum`
/// times, and the floor never trails the vCPU's retired blocks by more than
/// `softcpu_block_clock_held_blocks`, nor runs ahead of them.
#[test]
fn chained_launch_keeps_the_shared_floor_inside_the_registry_budgets() {
    let clock = shared_floor_clock();
    let mut machine = dispatcher_spinning_machine();
    machine.set_shared_block_tsc_clock(Arc::clone(&clock));
    let mut session = machine.running();

    let mut retired = 0u64;
    let mut floor = 0u64;
    let mut max_held = 0u64;
    let mut max_writes = 0u64;
    for launch_idx in 1..=3u64 {
        let mut writes = 0u64;
        let mut sample = |retired: u64| {
            // Host time is far below one floor step, so this is the floor.
            let published = published_tsc(&clock) / FLOOR_TICKS_PER_BLOCK;
            assert!(
                published <= retired,
                "the shared floor ({published} blocks) is ahead of the {retired} retired"
            );
            writes += u64::from(published != floor);
            floor = published;
            max_held = max_held.max(retired - published);
        };
        let mut mid = retired;
        let launch = session
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {
                mid += 1;
                sample(mid);
            })
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
        retired += launch.blocks;
        // The launch's last block has no successor callback.
        sample(retired);
        assert!(
            writes >= 1,
            "launch {launch_idx} of {CHAIN_QUANTUM} blocks never reached the shared floor"
        );
        max_writes = max_writes.max(writes);
    }
    println!(
        "block-clock chained launch: held at most {max_held} blocks, \
         {max_writes} shared writes in a quantum"
    );
    evaluate_block_clock(CHAIN_QUANTUM, max_held, max_writes);
    // The evaluator and the directly read budgets agree, and the lane's
    // published skew budget is the registry's.
    assert!(max_held <= held_blocks_budget());
    assert!(max_writes <= quantum_writes_budget());
    assert_eq!(
        clock.block_skew_budget_ticks(),
        held_blocks_budget() * FLOOR_TICKS_PER_BLOCK
    );
}

/// A counter read inside a chain includes every block the chain retired
/// before it. The guest reads `RDTSC`, spins `spin` plain blocks, and reads
/// again, in chained launches of the production quantum: 40 blocks stay inside
/// one chain, 300 cross a quantum boundary. The second read is at least
/// `spin` blocks past the first and never ahead of the blocks retired.
#[test]
fn counter_read_inside_a_chain_includes_the_blocks_the_chain_retired() {
    for spin in [40u32, 300] {
        //   rdtsc; shl rdx, 32; or rax, rdx; mov r8, rax
        //   mov ecx, spin; 1: dec ecx; jnz 1b
        //   rdtsc; shl rdx, 32; or rax, rdx; mov r9, rax
        //   out 0x80, al
        #[rustfmt::skip]
        let mut code = vec![
            0x0f, 0x31,                         // rdtsc
            0x48, 0xc1, 0xe2, 0x20,             // shl rdx, 32
            0x48, 0x09, 0xd0,                   // or rax, rdx
            0x49, 0x89, 0xc0,                   // mov r8, rax
            0xb9,                               // mov ecx, spin
        ];
        code.extend_from_slice(&spin.to_le_bytes());
        #[rustfmt::skip]
        code.extend_from_slice(&[
            0xff, 0xc9,                         // 1: dec ecx
            0x75, 0xfc,                         // jnz 1b
            0x0f, 0x31,                         // rdtsc
            0x48, 0xc1, 0xe2, 0x20,             // shl rdx, 32
            0x48, 0x09, 0xd0,                   // or rax, rdx
            0x49, 0x89, 0xc1,                   // mov r9, rax
            0xe6, 0x80,                         // out 0x80, al
        ]);
        let clock = shared_floor_clock();
        let (mut machine, _, _) = setup_apic_machine(0, &code);
        machine.set_shared_block_tsc_clock(Arc::clone(&clock));
        let mut session = machine.running();
        let mut total = 0u64;
        let mut launches = 0u64;
        loop {
            let launch = session
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            total += launch.blocks;
            launches += 1;
            match launch.exit {
                None => assert!(total < 2_000, "the loop did not exit"),
                Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
                Some(other) => panic!("unexpected exit {other:?}"),
            }
        }
        assert!(
            launches < total / 8,
            "the {total} blocks did not chain ({launches} launches)"
        );
        let t1 = session.context().gpr[reg::R8];
        let t2 = session.context().gpr[reg::R9];
        let spin = u64::from(spin);
        assert!(
            t2 >= t1 + spin * FLOOR_TICKS_PER_BLOCK,
            "spin {spin}: the second read {t2:#x} misses blocks its own chain retired \
             after the first read {t1:#x}"
        );
        assert!(
            t2 <= total * FLOOR_TICKS_PER_BLOCK,
            "spin {spin}: the read {t2:#x} is ahead of the {total} blocks retired"
        );
    }
}

/// The contract's skew half, with the sibling in the middle of a chain: a
/// read on one vCPU includes a running sibling's retired blocks less at most
/// the registry's `softcpu_block_clock_held_blocks`, and all of its own. The
/// runner is inside one chained launch of the production quantum; after every
/// block it retires, the reader (its own live vCPU, also launched in chains)
/// reads the counter.
#[test]
fn sibling_read_trails_a_vcpu_mid_chain_by_at_most_the_skew_budget() {
    let clock = shared_floor_clock();
    let budget = held_blocks_budget();
    let mut runner = dispatcher_spinning_machine();
    runner.set_shared_block_tsc_clock(Arc::clone(&clock));
    let (mut reader, _, _) = setup_apic_machine(1, &spin_then_rdtsc_loop(3));
    reader.set_shared_block_tsc_clock(Arc::clone(&clock));

    let mut running = runner.running();
    let mut reading = reader.running();
    let mut retired = 0u64;
    let mut own = 0u64;
    let mut max_trail = 0u64;
    for _ in 0..2 {
        let launched_at = retired;
        let launch = running
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {
                retired += 1;
                let (read, spent) = guest_rdtsc_counted(&mut reading);
                // The reader's launches end on the `out` after the `RDTSC`:
                // all but those two blocks retired before the read.
                let own_before = own + spent - 2;
                own += spent;
                let all = (retired + own) * FLOOR_TICKS_PER_BLOCK;
                assert!(
                    read <= all,
                    "read {read:#x} is ahead of every retired block ({all:#x})"
                );
                assert!(
                    read >= own_before * FLOOR_TICKS_PER_BLOCK,
                    "the read {read:#x} lost the vCPU's own {own_before} blocks"
                );
                let floor = (retired + own_before) * FLOOR_TICKS_PER_BLOCK;
                assert!(
                    read + budget * FLOOR_TICKS_PER_BLOCK >= floor,
                    "after {retired} sibling blocks the read {read:#x} trails {floor:#x} by more than the budget"
                );
                max_trail = max_trail.max(floor.saturating_sub(read) / FLOOR_TICKS_PER_BLOCK);
            })
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
        // The launch's last block has no successor callback.
        retired = launched_at + launch.blocks;
    }
    // The bound is reached, so the witness would see one block more.
    assert_eq!(
        max_trail, budget,
        "the sibling never held its whole budget back mid-chain"
    );
    evaluate_block_clock(CHAIN_QUANTUM, max_trail, quantum_writes_budget());
}

/// A vCPU's own timer runs on every block it retired, published or not: a
/// deadline ten blocks out fires at the tenth block, inside one batch. The
/// firing publishes that progress, so no sibling reads below a fired timer.
#[test]
fn timer_fires_on_unpublished_blocks_and_publishes_the_deadline() {
    let clock = shared_floor_clock();
    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &[0xeb, 0xfe]); // jmp self
    machine.mem_mut().write_gpa(isr_frame.raw(), &[0xe6, 0x81]); // out 0x81, al
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + 0xef * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    machine.set_shared_block_tsc_clock(Arc::clone(&clock));
    let ctx = machine.context_mut();
    ctx.rflags |= 1 << 9;
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
        &GuestCpuidView::default()
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000u64)),
    );
    let deadline = 10 * FLOOR_TICKS_PER_BLOCK;
    ctx.write_msr(MSR_IA32_TSC_DEADLINE, deadline, caps)
        .unwrap();

    let mut session = machine.running();
    step_blocks(&mut session, 9);
    assert_eq!(session.context().lapic().timer_fire_count(), 0);
    assert!(
        published_tsc(&clock) < FLOOR_TICKS_PER_BLOCK,
        "polling an unexpired timer published the batch"
    );
    // The tenth block retires; the next step's poll sees the deadline and the
    // handler's first block runs.
    step_blocks(&mut session, 1);
    assert_eq!(session.context().lapic().timer_fire_count(), 0);
    assert!(matches!(
        session.step_with_kick(&|| false).unwrap(),
        Some(SoftMachineExit::IoOut { port: 0x81, .. })
    ));
    assert_eq!(session.context().lapic().timer_fire_count(), 1);
    assert!(
        published_tsc(&clock) >= deadline,
        "the timer fired at {deadline:#x} but a sibling still reads {:#x}",
        published_tsc(&clock)
    );
}

/// A vCPU that halts holds no blocks back: the five jump blocks and the `HLT`
/// block are in the shared floor while the vCPU is still in its block loop,
/// whether it parks for a bounded wait (as the production carrier sets it) or
/// reports the `HLT` without waiting.
#[test]
fn parking_in_hlt_publishes_the_blocks_the_vcpu_holds() {
    for wait in [Some(Duration::from_millis(1)), None] {
        let clock = shared_floor_clock();
        let code = [
            0xeb, 0x00, 0xeb, 0x00, 0xeb, 0x00, 0xeb, 0x00, 0xeb, 0x00, 0xf4,
        ];
        let (mut machine, _, _) = setup_apic_machine(0, &code); // 5 x jmp +0; hlt
        machine.set_shared_block_tsc_clock(Arc::clone(&clock));
        machine.set_hlt_wait_timeout(wait);
        let mut session = machine.running();
        // One chained launch of the production quantum runs the five jumps
        // into the `HLT` block and halts there.
        let mut followed = 0u64;
        let launch = session
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {
                followed += 1;
                assert!(
                    published_tsc(&clock) < FLOOR_TICKS_PER_BLOCK,
                    "a block before the park wrote the shared floor"
                );
            })
            .unwrap();
        assert_eq!((launch.blocks, followed), (6, 5));
        assert!(matches!(launch.exit, Some(SoftMachineExit::Hlt { .. })));
        let parked = if wait.is_some() { "parked" } else { "unparked" };
        assert_eq!(
            published_tsc(&clock),
            6 * FLOOR_TICKS_PER_BLOCK,
            "the {parked} halted vCPU still holds blocks its siblings cannot see"
        );
    }
}

/// `rdmsr(IA32_TSC)` into `r8` (`first`) or `r9`.
fn rdmsr_tsc_into(first: bool) -> Vec<u8> {
    #[rustfmt::skip]
    let mut code = vec![
        0xb9, 0x10, 0x00, 0x00, 0x00,       // mov ecx, 0x10 (IA32_TSC)
        0x0f, 0x32,                         // rdmsr
        0x48, 0xc1, 0xe2, 0x20,             // shl rdx, 32
        0x48, 0x09, 0xd0,                   // or rax, rdx
    ];
    code.extend_from_slice(if first {
        &[0x49, 0x89, 0xc0] // mov r8, rax
    } else {
        &[0x49, 0x89, 0xc1] // mov r9, rax
    });
    code
}

/// Guest code: `first`, then `spin` plain one-jump-back blocks, then `second`,
/// then `out 0x80, al`.
fn read_spin_read_code(first: &[u8], spin: u32, second: &[u8]) -> Vec<u8> {
    let mut code = first.to_vec();
    code.push(0xb9); // mov ecx, spin
    code.extend_from_slice(&spin.to_le_bytes());
    code.extend_from_slice(&[0xff, 0xc9, 0x75, 0xfc]); // 1: dec ecx; jnz 1b
    code.extend_from_slice(second);
    code.extend_from_slice(&[0xe6, 0x80]); // out 0x80, al
    code
}

/// Run [`read_spin_read_code`] in chained launches of the production quantum.
/// Returns `(r8, r9, blocks retired)`.
fn run_read_spin_read(machine: &mut SoftMachine<ApicTestMemory>) -> (u64, u64, u64) {
    let mut session = machine.running();
    let mut total = 0u64;
    let mut launches = 0u64;
    loop {
        let launch = session
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        total += launch.blocks;
        launches += 1;
        match launch.exit {
            None => assert!(total < 2_000, "the loop did not exit"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert!(
        launches < total / 8,
        "the {total} blocks did not chain ({launches} launches)"
    );
    let ctx = session.context();
    (ctx.gpr[reg::R8], ctx.gpr[reg::R9], total)
}

/// The `IA32_TSC` MSR read path of the same claim: a `RDMSR(IA32_TSC)` in a
/// later block of a chain includes every block the chain retired before it.
#[test]
fn ia32_tsc_msr_read_inside_a_chain_includes_the_blocks_the_chain_retired() {
    for spin in [40u32, 300] {
        let clock = shared_floor_clock();
        let code = read_spin_read_code(&rdmsr_tsc_into(true), spin, &rdmsr_tsc_into(false));
        let (mut machine, _, _) = setup_apic_machine(0, &code);
        machine.set_shared_block_tsc_clock(Arc::clone(&clock));
        let (t1, t2, total) = run_read_spin_read(&mut machine);
        let spin = u64::from(spin);
        assert!(
            t2 >= t1 + spin * FLOOR_TICKS_PER_BLOCK,
            "spin {spin}: the second IA32_TSC read {t2:#x} misses blocks its own chain \
             retired after the first read {t1:#x}"
        );
        assert!(
            t2 <= total * FLOOR_TICKS_PER_BLOCK,
            "spin {spin}: the IA32_TSC read {t2:#x} is ahead of the {total} blocks retired"
        );
    }
}

/// A floor step the local APIC timer can count: with the divider at 128, one
/// block is `1 << 25` timer counts, so a 32-bit count spans 127 blocks. Host
/// time stays far below one step for the length of a test.
const LAPIC_FLOOR_TICKS_PER_BLOCK: u64 = 1 << 32;
const LAPIC_COUNTS_PER_BLOCK: u64 = LAPIC_FLOOR_TICKS_PER_BLOCK / 128;
const LAPIC_DCR_DIVIDE_BY_128: u32 = 0b1010;

fn lapic_floor_machine(code: &[u8]) -> SoftMachine<ApicTestMemory> {
    let clock = Arc::new(carrick_softcpu_x86::MonotonicTscClock::with_block_floor(
        0,
        LAPIC_FLOOR_TICKS_PER_BLOCK,
    ));
    let (mut machine, _, _) = setup_apic_machine(0, code);
    machine.set_shared_block_tsc_clock(clock);
    let ctx = machine.context_mut();
    // Interrupts off: a fired timer latches and the witness reads its count.
    ctx.rflags &= !(1 << 9);
    ctx.gpr[reg::RSI] = LAPIC_DEFAULT_PHYS_BASE;
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_ONESHOT | 0xef).to_le_bytes(),
    );
    ctx.lapic_mmio_write(
        LAPIC_TIMER_DCR_OFFSET,
        &LAPIC_DCR_DIVIDE_BY_128.to_le_bytes(),
    );
    machine
}

/// The local APIC register read path of the same claim: the timer's current
/// count, read through the xAPIC page in a later block of a chain, has counted
/// down by every block the chain retired since the earlier read.
#[test]
fn lapic_timer_count_read_inside_a_chain_includes_the_blocks_the_chain_retired() {
    let ccr = LAPIC_TIMER_CCR_OFFSET.to_le_bytes();
    let spin = 40u32;
    let mut machine = lapic_floor_machine(&read_spin_read_code(
        &[0x44, 0x8b, 0x86, ccr[0], ccr[1], 0x00, 0x00], // mov r8d, [rsi + CCR]
        spin,
        &[0x44, 0x8b, 0x8e, ccr[0], ccr[1], 0x00, 0x00], // mov r9d, [rsi + CCR]
    ));
    // 120 blocks of count: it does not expire inside the witness.
    let initial = u32::try_from(120 * LAPIC_COUNTS_PER_BLOCK).unwrap();
    machine
        .context_mut()
        .lapic_mmio_write(LAPIC_TIMER_ICR_OFFSET, &initial.to_le_bytes());
    let (c1, c2, total) = run_read_spin_read(&mut machine);
    assert!(c1 <= u64::from(initial) && c2 != 0, "the timer expired");
    let counted = c1 - c2;
    // The first read is host time, which is below one block.
    let least = u64::from(spin - 1) * LAPIC_COUNTS_PER_BLOCK;
    assert!(
        counted >= least,
        "the timer count fell {counted:#x} between the reads: it misses blocks the \
         chain retired ({} blocks are {least:#x})",
        spin - 1
    );
    assert!(
        u64::from(initial) - c2 <= total * LAPIC_COUNTS_PER_BLOCK,
        "the timer count {c2:#x} is ahead of the {total} blocks retired"
    );
}

/// A timer's deadline is computed from a counter that includes the blocks the
/// vCPU holds. The guest retires 40 blocks (fewer than a batch, so all are
/// unpublished), then arms a one-shot timer 100 blocks out through the xAPIC
/// page. The timer fires 100 blocks after the write, not 100 blocks after the
/// last publication. The launches are unchained so the poll sees every block.
#[test]
fn timer_armed_on_unpublished_blocks_expires_a_full_count_later() {
    const ARMED_AFTER: u32 = 40;
    const COUNT_BLOCKS: u64 = 100;
    let count = u32::try_from(COUNT_BLOCKS * LAPIC_COUNTS_PER_BLOCK).unwrap();
    let icr = LAPIC_TIMER_ICR_OFFSET.to_le_bytes();
    let mut code = vec![0xb9]; // mov ecx, ARMED_AFTER
    code.extend_from_slice(&ARMED_AFTER.to_le_bytes());
    code.extend_from_slice(&[0xff, 0xc9, 0x75, 0xfc]); // 1: dec ecx; jnz 1b
    code.extend_from_slice(&[0xc7, 0x86, icr[0], icr[1], 0x00, 0x00]); // mov dword [rsi + ICR], count
    code.extend_from_slice(&count.to_le_bytes());
    code.extend_from_slice(&[0xeb, 0xfe]); // jmp self
    let mut machine = lapic_floor_machine(&code);
    let mut session = machine.running();
    let mut retired = 0u64;
    while session.context().lapic().timer_fire_count() == 0 {
        assert!(retired < 400, "the timer never fired");
        assert_eq!(session.step_with_kick(&|| false).unwrap(), None);
        retired += 1;
    }
    let armed_after = u64::from(ARMED_AFTER);
    assert!(
        retired >= armed_after + COUNT_BLOCKS,
        "the timer fired {retired} blocks in: armed after {armed_after} blocks for \
         {COUNT_BLOCKS} more, its deadline was computed without the blocks the vCPU held"
    );
    assert!(
        retired <= armed_after + COUNT_BLOCKS + 4,
        "the timer fired late, {retired} blocks in"
    );
}

/// A guest write to `IA32_TSC` sets the counter from that instruction on: the
/// blocks the vCPU retired before the write and had not published are not
/// added to the written value afterwards. The guest retires 40 blocks, writes
/// the counter, and reads it back two blocks later, in one chain.
#[test]
fn ia32_tsc_write_does_not_gain_the_blocks_retired_before_it() {
    // Asymmetric in every byte, with the top bit of the low half set.
    const WRITTEN: u64 = 0x0123_4567_89ab_cdef;
    #[rustfmt::skip]
    let code = [
        0xb9, 0x28, 0x00, 0x00, 0x00,       // mov ecx, 40
        0xff, 0xc9,                         // 1: dec ecx
        0x75, 0xfc,                         // jnz 1b
        0xb9, 0x10, 0x00, 0x00, 0x00,       // mov ecx, 0x10 (IA32_TSC)
        0xb8, 0xef, 0xcd, 0xab, 0x89,       // mov eax, 0x89abcdef
        0xba, 0x67, 0x45, 0x23, 0x01,       // mov edx, 0x01234567
        0x0f, 0x30,                         // wrmsr
        0x0f, 0x31,                         // rdtsc
        0x48, 0xc1, 0xe2, 0x20,             // shl rdx, 32
        0x48, 0x09, 0xd0,                   // or rax, rdx
        0x49, 0x89, 0xc1,                   // mov r9, rax
        0xe6, 0x80,                         // out 0x80, al
    ];
    let clock = shared_floor_clock();
    let (mut machine, _, _) = setup_apic_machine(0, &code);
    machine.set_shared_block_tsc_clock(Arc::clone(&clock));
    let mut session = machine.running();
    loop {
        let launch = session
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        match launch.exit {
            None => {}
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    let read = session.context().gpr[reg::R9];
    let gained = read.wrapping_sub(WRITTEN) / FLOOR_TICKS_PER_BLOCK;
    assert!(
        read >= WRITTEN && gained <= 2,
        "the counter was written {WRITTEN:#x} and read {read:#x} two blocks later: it \
         gained {gained} blocks, those the vCPU retired before the write"
    );
}

/// A clock that only counts whole blocks and cannot answer a poll for blocks
/// it has not been given ([`carrick_softcpu_x86::TscClock::peek_tsc`]'s default).
#[derive(Debug, Default)]
struct BlockStepClock(std::sync::atomic::AtomicU64);

impl BlockStepClock {
    const TICKS_PER_BLOCK: u64 = 1_000;
}

impl carrick_softcpu_x86::TscClock for BlockStepClock {
    fn now_tsc(&self, _tsc_hz: u64) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn account_block(&self) {
        self.0
            .fetch_add(Self::TICKS_PER_BLOCK, std::sync::atomic::Ordering::Relaxed);
    }

    fn wait_until(
        &self,
        _deadline_tsc: Option<u64>,
        _tsc_hz: u64,
        _node: &carrick_softcpu_x86::ApicNode,
        _max_wait: Duration,
        ready: &dyn Fn() -> bool,
    ) -> bool {
        ready()
    }
}

/// A vCPU's timer is exact on any clock: one that cannot answer a poll for
/// unpublished blocks is given them before the poll reads it. A deadline ten
/// blocks out fires at the poll after the tenth block.
#[test]
fn timer_poll_publishes_to_a_clock_that_cannot_count_unpublished_blocks() {
    let clock = Arc::new(BlockStepClock::default());
    let (mut machine, _, _) = setup_apic_machine(0, &[0xeb, 0xfe]); // jmp self
    machine.set_clock(Arc::clone(&clock) as Arc<dyn carrick_softcpu_x86::TscClock>);
    let ctx = machine.context_mut();
    // Interrupts off: the fired timer latches and the witness reads its count.
    ctx.rflags &= !(1 << 9);
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
    ctx.lapic_mmio_write(
        LAPIC_LVT_TIMER_OFFSET,
        &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
    );
    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
        &GuestCpuidView::default()
            .with_tsc(carrick_x86::TscCrystalRatio::from_hz(1_000_000_000u64)),
    );
    ctx.write_msr(
        MSR_IA32_TSC_DEADLINE,
        10 * BlockStepClock::TICKS_PER_BLOCK,
        caps,
    )
    .unwrap();
    let mut session = machine.running();
    // The poll at the head of a launch sees the blocks retired before it.
    step_blocks(&mut session, 10);
    assert_eq!(session.context().lapic().timer_fire_count(), 0);
    step_blocks(&mut session, 1);
    assert_eq!(
        session.context().lapic().timer_fire_count(),
        1,
        "the timer did not fire at its tenth block: the poll read a clock that \
         had not been given the vCPU's blocks"
    );
}

/// #3703 measurement: blocks per second on one shared block-floor clock.
/// `CARRICK_BLOCK_CLOCK_BENCH="<vcpus> <millis> [<launch budget>]"`; every vCPU spins one-jump
/// blocks with a TSC-deadline timer armed far out, as the production tick is.
#[test]
#[ignore = "measurement: prints blocks per second"]
fn block_clock_throughput_report() {
    let spec = std::env::var("CARRICK_BLOCK_CLOCK_BENCH").unwrap_or_else(|_| "1 1000".into());
    let mut parts = spec.split_whitespace().map(|p| p.parse::<u64>().unwrap());
    let (vcpus, millis) = (parts.next().unwrap(), parts.next().unwrap());
    // Blocks per launch: the production quantum unless a third field says
    // otherwise (1 is the unchained launch a step observer gets).
    let budget = parts.next().unwrap_or(CHAIN_QUANTUM);
    // Keep the historical 100 ns floor so throughput remains comparable with
    // the #3703 measurements; production now uses one tick per block.
    let clock = Arc::new(carrick_softcpu_x86::MonotonicTscClock::with_block_floor(
        0, 200,
    ));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let start = Arc::new(std::sync::Barrier::new(usize::try_from(vcpus).unwrap() + 1));
    let handles: Vec<_> = (0..vcpus)
        .map(|id| {
            let (clock, stop, start) = (Arc::clone(&clock), Arc::clone(&stop), Arc::clone(&start));
            thread::spawn(move || {
                let (mut machine, _, _) =
                    setup_apic_machine(u8::try_from(id).unwrap(), &[0xeb, 0xfe]);
                machine.set_shared_block_tsc_clock(clock);
                let ctx = machine.context_mut();
                ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &0x1ffu32.to_le_bytes());
                ctx.lapic_mmio_write(
                    LAPIC_LVT_TIMER_OFFSET,
                    &(LAPIC_LVT_TIMER_MODE_TSC_DEADLINE | 0xef).to_le_bytes(),
                );
                let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(
                    &GuestCpuidView::default()
                        .with_tsc(carrick_x86::TscCrystalRatio::from_hz(2_000_000_000u64)),
                );
                ctx.write_msr(MSR_IA32_TSC_DEADLINE, u64::MAX / 2, caps)
                    .unwrap();
                let mut session = machine.running();
                start.wait();
                let mut blocks = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let mut left = 1024u64;
                    while left != 0 {
                        let launch = session
                            .run_chain(budget.min(left), &|| false, |_, _| {})
                            .unwrap();
                        assert_eq!(launch.exit, None);
                        left -= launch.blocks;
                    }
                    blocks += 1024;
                }
                blocks
            })
        })
        .collect();
    start.wait();
    let began = std::time::Instant::now();
    thread::sleep(Duration::from_millis(millis));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let per_vcpu: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let secs = began.elapsed().as_secs_f64();
    let total: u64 = per_vcpu.iter().sum();
    println!(
        "block-clock-bench vcpus={vcpus} budget={budget} blocks_per_sec_per_vcpu={:.0} ns_per_block={:.1} total_blocks={total}",
        total as f64 / secs / vcpus as f64,
        secs * 1e9 * vcpus as f64 / total as f64,
    );
}

// ---- Chaining inside translated code (#3863) ----

/// A hot loop runs inside translated code: one launch of the production
/// quantum enters through the dispatcher a handful of times (the first
/// entry, the entry that links the loop's exit to its own entry, and one per
/// TSC fold), and every other block is reached through a link word. With
/// in-JIT chaining off, every block is a dispatcher entry.
#[test]
fn a_hot_loop_chains_inside_translated_code() {
    for jit in [true, false] {
        let mut machine = spinning_machine();
        machine.cpu_mut().set_jit_chaining(jit);
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
        assert_eq!(launch.last_rip, CODE_VA);
        assert_eq!(machine.context().gpr[reg::RCX], CHAIN_QUANTUM);
        assert_eq!(machine.context().rip, CODE_VA);
        let cpu = machine.cpu();
        assert_eq!(cpu.translation_count(), 1);
        if jit {
            assert!(
                cpu.dispatch_count()
                    <= 2 + CHAIN_QUANTUM / carrick_softcpu_x86::BLOCK_TSC_FOLD_BLOCKS,
                "{} dispatcher entries for {CHAIN_QUANTUM} blocks",
                cpu.dispatch_count()
            );
            assert_eq!(cpu.chain_link_count(), 1);
        } else {
            assert_eq!(cpu.dispatch_count(), CHAIN_QUANTUM);
            assert_eq!(cpu.chain_link_count(), 0);
        }
        assert_eq!(
            cpu.dispatch_count() + cpu.chained_block_count(),
            CHAIN_QUANTUM,
            "every block is a dispatcher entry or a chained one"
        );
    }
}

/// `call next; pop rdx; inc rcx; jmp start`: a direct call and the block it
/// calls, in a loop that leaves the stack where it was and keeps the return
/// address the call pushed.
const CALL_LOOP: [u8; 11] = [
    0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
    0x5a, // pop rdx
    0x48, 0xff, 0xc1, // inc rcx
    0xeb, 0xf5, // jmp start
];

/// A direct `CALL` is a chained edge (#3863): the call block's exit is
/// linked to its callee, so a loop of calls stays inside translated code
/// and never reaches the resolver. With in-JIT chaining off the call still
/// runs in translated code, one dispatcher entry a block.
#[test]
fn a_direct_call_chains_to_its_callee_inside_translated_code() {
    for jit in [true, false] {
        let (mut machine, _, _) = setup_apic_machine(0, &CALL_LOOP);
        machine.cpu_mut().set_jit_chaining(jit);
        let rsp = machine.context().gpr[reg::RSP];
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
        // Two blocks a round: the call, and the rest.
        assert_eq!(machine.context().gpr[reg::RCX], CHAIN_QUANTUM / 2);
        assert_eq!(machine.context().gpr[reg::RSP], rsp);
        assert_eq!(
            machine.context().gpr[reg::RDX],
            CODE_VA + 5,
            "all 64 bits of a kernel-half return address"
        );
        let cpu = machine.cpu();
        assert_eq!(cpu.translation_count(), 2);
        assert_eq!(cpu.cflow_resolution_count(), 0, "jit={jit}");
        if jit {
            assert!(
                cpu.dispatch_count()
                    <= 3 + CHAIN_QUANTUM / carrick_softcpu_x86::BLOCK_TSC_FOLD_BLOCKS,
                "{} dispatcher entries for {CHAIN_QUANTUM} blocks",
                cpu.dispatch_count()
            );
            assert_eq!(cpu.chain_link_count(), 2, "the call edge and the jump back");
        } else {
            assert_eq!(cpu.dispatch_count(), CHAIN_QUANTUM);
            assert_eq!(cpu.chain_link_count(), 0);
        }
        assert_eq!(
            cpu.dispatch_count() + cpu.chained_block_count(),
            CHAIN_QUANTUM,
            "every block is a dispatcher entry or a chained one"
        );
    }
}

/// How many blocks a warmed spinning machine runs inside translated code
/// before its launch first looks for asynchronous work: the launch whose
/// predicate reports a kick on its first evaluation.
fn warmed_spinning_machine() -> (SoftMachine<ApicTestMemory>, u64) {
    let warm = |machine: &mut SoftMachine<ApicTestMemory>| {
        let launch = machine
            .running()
            .run_chain(8, &|| false, |_, _| {})
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (8, None));
    };
    let mut control = spinning_machine();
    warm(&mut control);
    let stride = control
        .running()
        .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
        .unwrap()
        .blocks;
    assert!(
        stride > 8 && stride < CHAIN_QUANTUM,
        "the control launch must chain inside translated code: {stride}"
    );
    let mut machine = spinning_machine();
    warm(&mut machine);
    (machine, stride)
}

/// A kick that arrives after the dispatcher looked ends the chain at the
/// very next edge, not at the fuel bound. The predicate raises the kick
/// during its first evaluation, which reports the state before it: exactly
/// the window between the dispatcher's look and the next block. The launch
/// then runs one more block (whose edge sees the attention word) and ends.
#[test]
fn a_kick_after_the_look_ends_the_chain_at_the_next_edge() {
    let (mut machine, stride) = warmed_spinning_machine();
    let node = machine.apic_node();
    let kicked = std::cell::Cell::new(false);
    let kick = || {
        let was = kicked.get();
        if !was {
            kicked.set(true);
            node.kick();
        }
        was
    };
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &kick, |_, _| {})
        .unwrap();
    assert_eq!((launch.blocks, launch.exit), (stride + 1, None));
    assert_eq!(machine.context().gpr[reg::RCX], 8 + stride + 1);
    // The kick was taken, so the attention word is clear again: the next
    // launch chains as before instead of leaving on every edge.
    let before = machine.cpu().dispatch_count();
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
    assert!(
        machine.cpu().dispatch_count() - before
            <= 2 + CHAIN_QUANTUM / carrick_softcpu_x86::BLOCK_TSC_FOLD_BLOCKS,
        "{} dispatcher entries after the kick was taken",
        machine.cpu().dispatch_count() - before
    );
}

/// The same window for an interrupt: a vector latched after the dispatcher
/// looked is recognized after one more block, and the next launch delivers
/// it. `IRR` is untouched by the chain.
#[test]
fn an_interrupt_latched_after_the_look_is_taken_after_one_block() {
    let (mut machine, stride) = warmed_spinning_machine();
    let node = machine.apic_node();
    let injected = std::cell::Cell::new(false);
    let inject = || {
        if !injected.replace(true) {
            assert!(node.inject_interrupt(CHAIN_VECTOR));
        }
        false
    };
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &inject, |_, _| {})
        .unwrap();
    assert_eq!((launch.blocks, launch.exit), (stride + 1, None));
    assert!(machine.context().lapic().irr_bit(CHAIN_VECTOR));
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(
        matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x81, .. })),
        "the handler runs next: {launch:?}"
    );
    assert_eq!(machine.context().gpr[reg::RCX], 8 + stride + 1);
}

/// An interrupt latched by another thread reaches a hot chained loop whose
/// launch has a budget it would never spend (2^40 blocks). The loop is
/// already running inside translated code when the vector is latched; the
/// launch ends with the vector still in `IRR`, long before its budget, and
/// the next launch runs the handler. The guard predicate only bounds a
/// failing run: it reports a host kick after ten seconds, which a passing
/// run never reaches (the launch must end with the guard still clear).
#[test]
fn an_interrupt_from_another_thread_ends_a_hot_chained_launch() {
    const BUDGET: u64 = 1 << 40;
    let (mut machine, _) = warmed_spinning_machine();
    let node = machine.apic_node();
    let injector = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        assert!(node.inject_interrupt(CHAIN_VECTOR));
    });
    let started = std::time::Instant::now();
    let guard_fired = std::cell::Cell::new(false);
    let guard = || {
        let fired = started.elapsed() > Duration::from_secs(10);
        if fired {
            guard_fired.set(true);
        }
        fired
    };
    let launch = machine
        .running()
        .run_chain(BUDGET, &guard, |_, _| {})
        .unwrap();
    injector.join().unwrap();
    assert!(
        !guard_fired.get(),
        "the chain ran until the guard, not until the interrupt: {launch:?}"
    );
    assert_eq!(launch.exit, None);
    assert!(launch.blocks < BUDGET);
    assert!(machine.context().lapic().irr_bit(CHAIN_VECTOR));
    // The loop was running chained, not waiting at the dispatcher.
    assert!(
        machine.cpu().chained_block_count() * 2 > launch.blocks,
        "{} chained of {} blocks",
        machine.cpu().chained_block_count(),
        launch.blocks
    );
    let rcx = machine.context().gpr[reg::RCX];
    assert_eq!(rcx, 8 + launch.blocks);
    let launch = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(
        matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x81, .. })),
        "the handler runs next: {launch:?}"
    );
    assert_eq!(machine.context().gpr[reg::RCX], rcx);
}

/// Translated code never holds more retired blocks back from the shared
/// clock than one fold: its fuel ends at the next publication. The floor is
/// sampled every time the launch returns to the dispatcher; it never runs
/// ahead of the blocks retired, and never moves by more than one fold.
#[test]
fn translated_chains_publish_their_blocks_every_fold() {
    let clock = shared_floor_clock();
    let mut machine = spinning_machine();
    machine.set_shared_block_tsc_clock(Arc::clone(&clock));
    let mut session = machine.running();
    let (mut floor, mut max_step, mut retired) = (0u64, 0u64, 0u64);
    for _ in 0..3 {
        let mut sample = || {
            let published = published_tsc(&clock) / FLOOR_TICKS_PER_BLOCK;
            max_step = max_step.max(published - floor);
            floor = published;
        };
        let launch = session
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| sample())
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (CHAIN_QUANTUM, None));
        retired += launch.blocks;
        sample();
        assert!(
            floor <= retired,
            "the floor ({floor}) is ahead of {retired}"
        );
        assert!(
            retired - floor < carrick_softcpu_x86::BLOCK_TSC_FOLD_BLOCKS,
            "{} blocks held after a launch",
            retired - floor
        );
    }
    drop(session);
    assert!(
        (1..=carrick_softcpu_x86::BLOCK_TSC_FOLD_BLOCKS).contains(&max_step),
        "the floor moved {max_step} blocks at once"
    );
    assert!(machine.cpu().chained_block_count() > 3 * CHAIN_QUANTUM - 32);
}

/// A block that dies takes the links to it with it. Ring `A` (nine
/// sixteenths of the residency budget in five-byte blocks,
/// `inc rdx; jmp next`) runs twice, so its second pass is chained inside
/// translated code; then ring `B` (as many blocks of `inc rbx; jmp next`) is
/// translated. Together they exceed the residency budget, so translating `B`
/// evicts blocks of `A` whose predecessors stay
/// resident and linked to them, and the evicted code is given back and
/// reused. Three rounds: every block still runs exactly when the guest's
/// control flow reaches it.
#[test]
fn an_evicted_block_is_unlinked_from_its_predecessors() {
    const RING_VA: u64 = 0xffff_8000_0010_0000;
    const BLOCKS: u64 = carrick_softcpu_x86::X86_RESIDENCY.blocks.get() as u64 * 9 / 16;
    const ROUNDS: u64 = 3;
    let mut code = Vec::new();
    for _ in 0..BLOCKS {
        code.extend_from_slice(&[0x48, 0xff, 0xc2, 0xeb, 0x00]); // inc rdx; jmp +0
    }
    // inc rcx; test cl, 1; jnz A: `A` runs twice a round.
    code.extend_from_slice(&[0x48, 0xff, 0xc1, 0xf6, 0xc1, 0x01, 0x0f, 0x85]);
    let back = -(code.len() as i32 + 4);
    code.extend_from_slice(&back.to_le_bytes());
    for _ in 0..BLOCKS {
        code.extend_from_slice(&[0x48, 0xff, 0xc3, 0xeb, 0x00]); // inc rbx; jmp +0
    }
    // inc rsi; cmp rsi, r8; jne A; out 0x80, al
    code.extend_from_slice(&[0x48, 0xff, 0xc6, 0x4c, 0x39, 0xc6, 0x0f, 0x85]);
    let back = -(code.len() as i32 + 4);
    code.extend_from_slice(&back.to_le_bytes());
    code.extend_from_slice(&[0xe6, 0x80]);
    let (mut machine, _, _) = setup_apic_machine(0, &SPIN);
    for (page, chunk) in code.chunks(4096).enumerate() {
        let frame = machine
            .mem_mut()
            .map_page(RING_VA + page as u64 * 4096, Perms::KERNEL_RX);
        machine.mem_mut().write_gpa(frame.raw(), chunk);
    }
    let ctx = machine.context_mut();
    ctx.rip = RING_VA;
    for register in [reg::RCX, reg::RDX, reg::RBX, reg::RSI] {
        ctx.gpr[register] = 0;
    }
    ctx.gpr[reg::R8] = ROUNDS;
    let round = 3 * BLOCKS + 3;
    let mut blocks = 0u64;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks <= ROUNDS * round, "the rings never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    let ctx = machine.context();
    assert_eq!(
        (ctx.gpr[reg::RDX], ctx.gpr[reg::RBX]),
        (2 * ROUNDS * BLOCKS, ROUNDS * BLOCKS)
    );
    assert_eq!((ctx.gpr[reg::RCX], ctx.gpr[reg::RSI]), (2 * ROUNDS, ROUNDS));
    // Every round runs `A` and its tail twice and `B` and its tail once; the
    // last falls into `out`.
    assert_eq!(blocks, ROUNDS * round + 1);
    let cpu = machine.cpu();
    assert!(
        cpu.translation_count() > 2 * BLOCKS + 3,
        "no block was evicted and translated again: {}",
        cpu.translation_count()
    );
    assert!(
        cpu.chained_block_count() > ROUNDS * BLOCKS / 2,
        "the rings were not chained: {} of {blocks}",
        cpu.chained_block_count()
    );
}

/// A link is never made between a block that runs on native vector state
/// and one that does not: the gateway loads and saves guest XMM once per
/// launch, for the block it enters. `A` (`inc rcx; jmp B`) is integer-only;
/// `B` moves RCX into XMM0. If `A` chained into `B`, the store would land in
/// a host register the gateway never saves.
#[test]
fn an_integer_block_does_not_chain_into_a_vector_block() {
    const MIX_VA: u64 = 0xffff_8000_0005_0000;
    #[rustfmt::skip]
    let code = [
        // A:
        0x48, 0xff, 0xc1,                   // inc rcx
        0xeb, 0x00,                         // jmp B
        // B (offset 5):
        0x66, 0x48, 0x0f, 0x6e, 0xc1,       // movq xmm0, rcx
        0x4c, 0x39, 0xc1,                   // cmp rcx, r8
        0x75, 0xf1,                         // jne A
        0xe6, 0x80,                         // out 0x80, al
    ];
    let (mut machine, _, _) = setup_apic_machine(0, &SPIN);
    let frame = machine.mem_mut().map_page(MIX_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame.raw(), &code);
    let ctx = machine.context_mut();
    ctx.rip = MIX_VA;
    ctx.gpr[reg::RCX] = 0;
    ctx.gpr[reg::R8] = 0x8000_0000_0000_0123;
    ctx.gpr[reg::RCX] = 0x8000_0000_0000_0000;
    let mut blocks = 0u64;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert_eq!(machine.context().gpr[reg::RCX], 0x8000_0000_0000_0123);
    assert_eq!(
        machine.context().read_xmm(0),
        0x8000_0000_0000_0123,
        "the last MOVQ never reached the guest's XMM0"
    );
    // `B -> A` is not linked either; nothing here chains.
    assert_eq!(machine.cpu().chained_block_count(), 0);
}

/// A launch whose last block reads the counter still ends in that block.
/// `A` (`inc rcx; jmp B`) chains into `B`, which reads the local APIC ID
/// (an xAPIC access folds the launch's chained blocks into the retired
/// count before the read) and then executes `out 0x80, al`; `C` jumps back.
/// From the second pass on `B` is reached through a link word, and its
/// `out` must still be the launch's exit, with every block counted.
///
/// Red before the fix: the fold left the launch with no chained block still
/// to count, the dispatcher took that for "no link was followed" and
/// resolved the exit against `A`. The `out` was never emulated (in the
/// guest kernel: the `WRMSR IA32_TSC_DEADLINE` after the LVT write, so an
/// armed `ITIMER_REAL` never fired).
#[test]
fn a_chained_block_that_folds_the_counter_keeps_its_own_exit() {
    #[rustfmt::skip]
    let code = [
        // A:
        0x48, 0xff, 0xc1,   // inc rcx
        0xeb, 0x00,         // jmp B
        // B (offset 5):
        0x8b, 0x46, 0x20,   // mov eax, [rsi + 0x20] (LAPIC ID)
        0xe6, 0x80,         // out 0x80, al
        // C (offset 10):
        0xeb, 0xf4,         // jmp A
    ];
    for jit in [true, false] {
        let (mut machine, _, _) = setup_apic_machine(5, &code);
        machine.cpu_mut().set_jit_chaining(jit);
        machine.context_mut().gpr[reg::RSI] = LAPIC_DEFAULT_PHYS_BASE;
        let mut retired = 0u64;
        for pass in 1..=4u64 {
            machine.context_mut().gpr[reg::RAX] = 0xffff_ffff_0000_0000 | pass;
            let launch = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            assert!(
                matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })),
                "jit={jit} pass {pass}: the launch must end in `out`: {launch:?}"
            );
            // `[A, B]` the first time, `[C, A, B]` after.
            assert_eq!(
                launch.blocks,
                if pass == 1 { 2 } else { 3 },
                "jit={jit} pass {pass}"
            );
            assert_eq!(launch.last_rip, CODE_VA + 5, "jit={jit} pass {pass}");
            retired += launch.blocks;
            let ctx = machine.context();
            assert_eq!(ctx.gpr[reg::RCX], pass, "jit={jit} pass {pass}");
            assert_eq!(ctx.gpr[reg::RAX], 5 << 24, "jit={jit} pass {pass}");
            assert_eq!(ctx.rip, CODE_VA + 10, "jit={jit} pass {pass}");
        }
        let cpu = machine.cpu();
        assert_eq!(cpu.dispatch_count() + cpu.chained_block_count(), retired);
        if jit {
            // Pass 2 reaches `B` through `A -> B`; passes 3 and 4 also `A`
            // through `C -> A`.
            assert_eq!(cpu.chained_block_count(), 1 + 2 + 2);
        } else {
            assert_eq!(cpu.chained_block_count(), 0);
        }
    }
}

/// A write to code from inside a chained loop ends the chain at the next
/// edge. `A` (`inc rcx`, load a pointer from a table, store an immediate
/// through it, `jmp B`) and `B` (add an immediate to `rdx`, loop) run 200
/// iterations as one chained loop: every edge is a link word. The table
/// points at scratch memory except at iteration 100, where it points at
/// `B`'s immediate. `B` must add the new immediate from that very iteration
/// on: without leaving the chain, `A` would jump through its link into the
/// old translation of `B` for the rest of the launch's fuel.
#[test]
fn a_code_write_inside_a_chained_loop_ends_the_chain_before_the_written_block() {
    const LOOP_VA: u64 = 0xffff_8000_0005_0000;
    const PATCHED_VA: u64 = LOOP_VA + 0x1000;
    const TABLE_VA: u64 = 0xffff_8000_0007_0000;
    const OLD: u64 = 0x1111_1111;
    const NEW: u64 = 0x2222_2222;
    const PATCH_AT: u64 = 100;
    const ITERATIONS: u64 = 200;
    #[rustfmt::skip]
    let stable = [
        // A:
        0x48, 0xff, 0xc1,                         // inc rcx
        0x4d, 0x8b, 0x14, 0xcc,                   // mov r10, [r12 + rcx*8]
        0x41, 0xc7, 0x02, 0x22, 0x22, 0x22, 0x22, // mov dword ptr [r10], NEW
        0xe9, 0xed, 0x0f, 0x00, 0x00,             // jmp B (next page)
    ];
    #[rustfmt::skip]
    let patched = [
        // B:
        0xbb, 0x11, 0x11, 0x11, 0x11,       // mov ebx, OLD
        0x48, 0x01, 0xda,                   // add rdx, rbx
        0x4c, 0x39, 0xc1,                   // cmp rcx, r8
        0x0f, 0x85, 0xef, 0xef, 0xff, 0xff, // jne A (previous page)
        0xe6, 0x80,                         // out 0x80, al
    ];
    let (mut machine, _, _) = setup_apic_machine(0, &SPIN);
    let frame = machine.mem_mut().map_page(LOOP_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame.raw(), &stable);
    let frame = machine.mem_mut().map_page(
        PATCHED_VA,
        Perms {
            writable: true,
            executable: true,
            user: false,
        },
    );
    machine.mem_mut().write_gpa(frame.raw(), &patched);
    let table = machine.mem_mut().map_page(TABLE_VA, Perms::KERNEL_RW);
    let scratch = TABLE_VA + 0xff0;
    let entries: Vec<u8> = (0..=ITERATIONS)
        .flat_map(|i| {
            if i == PATCH_AT {
                PATCHED_VA + 1
            } else {
                scratch
            }
            .to_le_bytes()
        })
        .collect();
    machine.mem_mut().write_gpa(table.raw(), &entries);
    let ctx = machine.context_mut();
    ctx.rip = LOOP_VA;
    ctx.gpr[reg::RCX] = 0;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::R8] = ITERATIONS;
    ctx.gpr[reg::R12] = TABLE_VA;
    let mut blocks = 0;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert_eq!(machine.context().gpr[reg::RCX], ITERATIONS);
    assert_eq!(
        machine.context().gpr[reg::RDX],
        (PATCH_AT - 1) * OLD + (ITERATIONS - PATCH_AT + 1) * NEW,
        "iteration {PATCH_AT} and every later one adds the new immediate"
    );
    // The loop was running inside translated code when it wrote: nearly
    // every block was reached through a link word.
    assert!(
        machine.cpu().chained_block_count() + 32 >= blocks,
        "{} chained of {blocks}",
        machine.cpu().chained_block_count()
    );
}

/// A helper-mediated write has the same code-generation and chain-cut
/// authority as an inline store. `A` and `B` form a hot chained loop. On
/// iteration 100, `REP MOVSQ` crosses three independently activated code
/// pages and replaces `B`'s asymmetric immediate on the third. Publishing
/// each completed page is necessary because the helper's pending-frame array
/// deliberately holds only the two pages of one inline store. `B` must be
/// retranslated before that iteration reaches it; otherwise the live link
/// enters the stale translation for the rest of the launch.
#[test]
fn a_rep_movsq_code_write_inside_a_chained_loop_runs_the_new_block() {
    const LOOP_VA: u64 = 0xffff_8000_0005_0000;
    const DESTINATION_VA: u64 = LOOP_VA + 0x1000;
    const SOURCE_VA: u64 = 0xffff_8000_0007_0000;
    const OLD: u64 = 0x1122_3344;
    const NEW: u64 = 0xa1b2_c3d4;
    const PATCH_AT: u64 = 100;
    const ITERATIONS: u64 = 200;
    #[rustfmt::skip]
    let stable = [
        // A:
        0x49, 0xff, 0xc1,                         // inc r9
        0x49, 0x83, 0xf9, 0x64,                   // cmp r9, PATCH_AT
        0x75, 0x08,                               // jne skip
        0xb9, 0x01, 0x04, 0x00, 0x00,             // mov ecx, 1025
        0xf3, 0x48, 0xa5,                         // rep movsq
        // skip:
        0xe9, 0xea, 0x2f, 0x00, 0x00,             // jmp B (third destination page)
    ];
    #[rustfmt::skip]
    let patched = [
        // B:
        0xbb, 0x44, 0x33, 0x22, 0x11,             // mov ebx, OLD
        0x48, 0x01, 0xda,                         // add rdx, rbx
        0x49, 0x81, 0xf9, 0xc8, 0x00, 0x00, 0x00, // cmp r9, ITERATIONS
        0x0f, 0x85, 0xeb, 0xcf, 0xff, 0xff,       // jne A (three pages back)
        0xe6, 0x80,                               // out 0x80, al
    ];
    let (mut machine, _, _) = setup_apic_machine(0, &SPIN);
    let frame = machine.mem_mut().map_page(LOOP_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame.raw(), &stable);
    let code_rw = Perms {
        writable: true,
        executable: true,
        user: false,
    };
    let mut destination_frames = Vec::new();
    let mut source_frames = Vec::new();
    for page in 0..3 {
        destination_frames.push(
            machine
                .mem_mut()
                .map_page(DESTINATION_VA + page * 4096, code_rw),
        );
        source_frames.push(
            machine
                .mem_mut()
                .map_page(SOURCE_VA + page * 4096, Perms::KERNEL_RW),
        );
    }
    machine
        .mem_mut()
        .write_gpa(destination_frames[2].raw(), &patched);
    let mut replacement = vec![0u8; 3 * 4096];
    replacement[2 * 4096..2 * 4096 + patched.len()].copy_from_slice(&patched);
    replacement[2 * 4096 + 1..2 * 4096 + 5].copy_from_slice(&(NEW as u32).to_le_bytes());
    for (page, frame) in source_frames.iter().enumerate() {
        machine
            .mem_mut()
            .write_gpa(frame.raw(), &replacement[page * 4096..(page + 1) * 4096]);
    }
    // Activate all three destination frames through the production JIT. The
    // first two blocks are never reached by the loop, but their generations
    // must still consume the helper's first two pending-frame slots.
    for (page, frame) in destination_frames.iter().take(2).enumerate() {
        machine.mem_mut().write_gpa(frame.raw(), &[0xe6, 0x80]);
        machine.context_mut().rip = DESTINATION_VA + page as u64 * 4096;
        assert!(matches!(
            machine
                .running()
                .run_chain(1, &|| false, |_, _| {})
                .unwrap()
                .exit,
            Some(SoftMachineExit::IoOut { port: 0x80, .. })
        ));
    }
    let ctx = machine.context_mut();
    ctx.rip = LOOP_VA;
    ctx.gpr[reg::RCX] = 0;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::RSI] = SOURCE_VA;
    ctx.gpr[reg::RDI] = DESTINATION_VA;
    ctx.gpr[reg::R9] = 0;
    let mut blocks = 0;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert_eq!(machine.context().gpr[reg::R9], ITERATIONS);
    assert_eq!(
        machine.context().gpr[reg::RDX],
        (PATCH_AT - 1) * OLD + (ITERATIONS - PATCH_AT + 1) * NEW,
        "the helper store did not retire B's stale translation before entry"
    );
    assert!(
        machine.cpu().chained_block_count() + 32 >= blocks,
        "{} chained of {blocks}",
        machine.cpu().chained_block_count()
    );
}

/// A helper that faults after it has already stored still publishes that
/// store. `A` and `B` form a hot chained loop. On iteration 100, `A` points
/// `RSP` just past `B` and runs `ENTER 0, 2`: the push of `RBP` overwrites
/// `B`'s first eight bytes with an asymmetric new immediate, then the level-1
/// frame-pointer copy reads through the non-canonical `RBP` and raises
/// `#GP(0)`. The handler skips `ENTER` and `A` jumps into `B`. The partial
/// code write must retire `B`'s cached translation and its incoming link even
/// though the helper returned an exception, or every remaining iteration runs
/// the stale immediate.
#[test]
fn a_faulting_enter_that_partly_wrote_a_chained_code_page_runs_the_new_block() {
    const LOOP_VA: u64 = 0xffff_8000_0005_0000;
    const FRAME_VA: u64 = LOOP_VA + 0x1000;
    const PATCHED_VA: u64 = LOOP_VA + 0x2000;
    const OLD: u64 = 0x1122_3344;
    const NEW: u64 = 0xa1b2_c3d4;
    const PATCH_AT: u64 = 100;
    const ITERATIONS: u64 = 200;
    #[rustfmt::skip]
    let patched = [
        // B:
        0xbb, 0x44, 0x33, 0x22, 0x11,             // mov ebx, OLD
        0x48, 0x01, 0xda,                         // add rdx, rbx
        0x49, 0x81, 0xf9, 0xc8, 0x00, 0x00, 0x00, // cmp r9, ITERATIONS
        0x0f, 0x85, 0xeb, 0xdf, 0xff, 0xff,       // jne A (two pages back)
        0xe6, 0x80,                               // out 0x80, al
    ];
    // ENTER's push stores exactly these bytes over B's `mov ebx; add rdx`.
    let mut new_head = [0u8; 8];
    new_head.copy_from_slice(&patched[..8]);
    new_head[1..5].copy_from_slice(&(NEW as u32).to_le_bytes());
    let new_qword = u64::from_le_bytes(new_head);
    assert!(
        (new_qword as i64) >> 47 != 0 && (new_qword as i64) >> 47 != -1,
        "RBP must be non-canonical so the frame copy faults"
    );
    let mut stable = vec![
        // A:
        0x49, 0xff, 0xc1, // inc r9
        0x49, 0x83, 0xf9, 0x64, // cmp r9, PATCH_AT
        0x75, 0x1e, // jne skip
        0x49, 0x89, 0xe2, // mov r10, rsp
        0x48, 0xbc, // mov rsp, PATCHED_VA + 8
    ];
    stable.extend_from_slice(&(PATCHED_VA + 8).to_le_bytes());
    stable.extend_from_slice(&[0x48, 0xbd]); // mov rbp, new_qword
    stable.extend_from_slice(&new_qword.to_le_bytes());
    stable.extend_from_slice(&[
        0xc8, 0x00, 0x00, 0x02, // enter 0, 2
        0x4c, 0x89, 0xd4, // mov rsp, r10
        // skip:
        0xe9, // jmp B
    ]);
    let after_jmp = stable.len() as u64 + 4;
    stable.extend_from_slice(&((PATCHED_VA - (LOOP_VA + after_jmp)) as u32).to_le_bytes());
    assert_eq!(after_jmp, 9 + 0x1e + 5);
    #[rustfmt::skip]
    let gp_handler = [
        0x48, 0x83, 0xc4, 0x08,       // add rsp, 8 (error code)
        0x48, 0x83, 0x04, 0x24, 0x04, // add qword [rsp], 4 (skip ENTER)
        0x48, 0xcf,                   // iretq
    ];
    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &SPIN);
    machine.mem_mut().write_gpa(isr_frame.raw(), &gp_handler);
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + 13 * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    let frame = machine.mem_mut().map_page(LOOP_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame.raw(), &stable);
    // The #GP frame lands on an ordinary data page below B, so only ENTER's
    // own store touches code.
    machine.mem_mut().map_page(FRAME_VA, Perms::KERNEL_RW);
    let code_rw = Perms {
        writable: true,
        executable: true,
        user: false,
    };
    let patched_frame = machine.mem_mut().map_page(PATCHED_VA, code_rw);
    machine.mem_mut().write_gpa(patched_frame.raw(), &patched);
    let ctx = machine.context_mut();
    ctx.rip = LOOP_VA;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::R9] = 0;
    let mut blocks = 0;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert_eq!(
        machine.mem_mut().read_bytes(patched_frame.raw(), 8),
        new_head,
        "ENTER's push did not reach B"
    );
    assert_eq!(machine.context().gpr[reg::R9], ITERATIONS);
    assert_eq!(
        machine.context().gpr[reg::RDX],
        (PATCH_AT - 1) * OLD + (ITERATIONS - PATCH_AT + 1) * NEW,
        "the faulting helper's store did not retire B's stale translation"
    );
    assert!(
        machine.cpu().chained_block_count() + 32 >= blocks,
        "{} chained of {blocks}",
        machine.cpu().chained_block_count()
    );
}

/// A helper store that returns normally must cut the chain at once: the
/// execute guard's exit publication comes too late for a block that keeps
/// running through its links. `A` and `B` form a hot chained loop. Every
/// iteration `A` runs `PUSH imm32` (a complex-helper store) with `RSP` taken
/// from a table: a scratch stack slot, except on iteration 100, where it
/// points past `B` so the sign-extended value replaces `B`'s
/// `MOV RBX, imm64`. `A` is already linked to `B`, so it enters `B` inside
/// translated code, which must run the new immediate.
#[test]
fn a_helper_push_into_a_chained_code_page_cuts_the_chain_before_the_written_block() {
    const LOOP_VA: u64 = 0xffff_8000_0005_0000;
    const PATCHED_VA: u64 = LOOP_VA + 0x1000;
    const TABLE_VA: u64 = LOOP_VA + 0x3000;
    const OLD: u64 = 0x1122_3344;
    const NEW: u64 = 0x51b2_c3d4;
    const PATCH_AT: u64 = 100;
    const ITERATIONS: u64 = 200;
    let mut patched = vec![0x48, 0xbb]; // B: mov rbx, OLD
    patched.extend_from_slice(&OLD.to_le_bytes());
    #[rustfmt::skip]
    patched.extend_from_slice(&[
        0x48, 0x01, 0xda,                         // add rdx, rbx
        0x49, 0x81, 0xf9, 0xc8, 0x00, 0x00, 0x00, // cmp r9, ITERATIONS
        0x0f, 0x85, 0xe6, 0xef, 0xff, 0xff,       // jne A (one page back)
        0xe6, 0x80,                               // out 0x80, al
    ]);
    #[rustfmt::skip]
    let mut stable = vec![
        // A:
        0x49, 0xff, 0xc1,       // inc r9
        0x49, 0x89, 0xe2,       // mov r10, rsp
        0x4b, 0x8b, 0x24, 0xcc, // mov rsp, [r12 + r9*8]
        0x68,                   // push NEW (sign-extended over the imm64)
    ];
    stable.extend_from_slice(&(NEW as u32).to_le_bytes());
    stable.extend_from_slice(&[
        0x4c, 0x89, 0xd4, // mov rsp, r10
        0xe9, // jmp B
    ]);
    let after_jmp = stable.len() as u64 + 4;
    stable.extend_from_slice(&((PATCHED_VA - (LOOP_VA + after_jmp)) as u32).to_le_bytes());
    assert_eq!(after_jmp, 23);
    let (mut machine, _, _) = setup_apic_machine(0, &SPIN);
    let frame = machine.mem_mut().map_page(LOOP_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame.raw(), &stable);
    let code_rw = Perms {
        writable: true,
        executable: true,
        user: false,
    };
    let patched_frame = machine.mem_mut().map_page(PATCHED_VA, code_rw);
    machine.mem_mut().write_gpa(patched_frame.raw(), &patched);
    let table = machine.mem_mut().map_page(TABLE_VA, Perms::KERNEL_RW);
    let entries: Vec<u8> = (0..=ITERATIONS)
        .flat_map(|i| {
            if i == PATCH_AT {
                PATCHED_VA + 10
            } else {
                STACK_VA + 0x400
            }
            .to_le_bytes()
        })
        .collect();
    machine.mem_mut().write_gpa(table.raw(), &entries);
    let ctx = machine.context_mut();
    ctx.rip = LOOP_VA;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::R9] = 0;
    ctx.gpr[reg::R12] = TABLE_VA;
    let mut blocks = 0;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert_eq!(
        machine.mem_mut().read_bytes(patched_frame.raw() + 2, 8),
        NEW.to_le_bytes(),
        "PUSH did not reach B"
    );
    assert_eq!(machine.context().gpr[reg::R9], ITERATIONS);
    assert_eq!(
        machine.context().gpr[reg::RDX],
        (PATCH_AT - 1) * OLD + (ITERATIONS - PATCH_AT + 1) * NEW,
        "the helper's store did not cut the chain before B's stale translation"
    );
    assert!(
        machine.cpu().chained_block_count() + 32 >= blocks,
        "{} chained of {blocks}",
        machine.cpu().chained_block_count()
    );
}

/// An inline `CALL rel32` whose return-address push lands on an active,
/// chained code page must publish the code write and cut the chain before
/// entering the callee (#3863). `A` and `B` form a hot chained loop. Every
/// iteration `A` loads `RSP` from a table and runs `CALL B`: a scratch stack
/// slot on every iteration except `PATCH_AT`, where `RSP` points past `B`'s
/// `MOV RBX, imm64` immediate so the pushed return address overwrites it.
/// Because `A` is already linked to `B`, following the stale chain link would
/// keep loading the old immediate.
#[test]
fn a_direct_call_push_into_a_chained_code_page_cuts_the_chain_before_the_written_block() {
    const LOOP_VA: u64 = 0xffff_8000_0005_0000;
    const PATCHED_VA: u64 = LOOP_VA + 0x1000;
    const TABLE_VA: u64 = LOOP_VA + 0x3000;
    const OLD: u64 = 0x1122_3344_5566_7788;
    const PATCH_AT: u64 = 100;
    const ITERATIONS: u64 = 200;
    #[rustfmt::skip]
    let mut stable = vec![
        // A:
        0x49, 0xff, 0xc1,       // inc r9
        0x49, 0x89, 0xe2,       // mov r10, rsp
        0x4b, 0x8b, 0x24, 0xcc, // mov rsp, [r12 + r9*8]
        0xe8,                   // call B
    ];
    let after_call = stable.len() as u64 + 4;
    let return_va = LOOP_VA + after_call;
    stable.extend_from_slice(&(PATCHED_VA.wrapping_sub(return_va) as u32).to_le_bytes());
    assert_eq!(after_call, 15);

    let mut patched = vec![0x48, 0xbb]; // B: mov rbx, OLD
    patched.extend_from_slice(&OLD.to_le_bytes());
    #[rustfmt::skip]
    patched.extend_from_slice(&[
        0x4c, 0x89, 0xd4,                         // mov rsp, r10
        0x48, 0x01, 0xda,                         // add rdx, rbx
        0x49, 0x81, 0xf9, 0xc8, 0x00, 0x00, 0x00, // cmp r9, ITERATIONS
        0x0f, 0x85,                               // jne A
    ]);
    let after_jne = patched.len() as u64 + 4;
    patched.extend_from_slice(&(LOOP_VA.wrapping_sub(PATCHED_VA + after_jne) as u32).to_le_bytes());
    patched.extend_from_slice(&[0xe6, 0x80]); // out 0x80, al

    let (mut machine, _, _) = setup_apic_machine(0, &SPIN);
    let frame = machine.mem_mut().map_page(LOOP_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(frame.raw(), &stable);
    let code_rw = Perms {
        writable: true,
        executable: true,
        user: false,
    };
    let patched_frame = machine.mem_mut().map_page(PATCHED_VA, code_rw);
    machine.mem_mut().write_gpa(patched_frame.raw(), &patched);
    let table = machine.mem_mut().map_page(TABLE_VA, Perms::KERNEL_RW);
    let entries: Vec<u8> = (0..=ITERATIONS)
        .flat_map(|i| {
            if i == PATCH_AT {
                PATCHED_VA + 10
            } else {
                STACK_VA + 0x400
            }
            .to_le_bytes()
        })
        .collect();
    machine.mem_mut().write_gpa(table.raw(), &entries);
    let ctx = machine.context_mut();
    ctx.rip = LOOP_VA;
    ctx.gpr[reg::RDX] = 0;
    ctx.gpr[reg::R9] = 0;
    ctx.gpr[reg::R12] = TABLE_VA;
    let mut blocks = 0;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 10_000, "the loop never left"),
            Some(SoftMachineExit::IoOut { port: 0x80, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert_eq!(
        machine.mem_mut().read_bytes(patched_frame.raw() + 2, 8),
        return_va.to_le_bytes(),
        "inline CALL push did not reach B"
    );
    assert_eq!(machine.context().gpr[reg::R9], ITERATIONS);
    assert_eq!(machine.cpu().cflow_resolution_count(), 0);
    let want_rdx = (PATCH_AT - 1)
        .wrapping_mul(OLD)
        .wrapping_add((ITERATIONS - PATCH_AT + 1).wrapping_mul(return_va));
    assert_eq!(
        machine.context().gpr[reg::RDX],
        want_rdx,
        "the inline CALL push did not cut the chain before B's stale translation"
    );
    assert!(
        machine.cpu().chained_block_count() + 32 >= blocks,
        "{} chained of {blocks}",
        machine.cpu().chained_block_count()
    );
}

/// CPUID-view replacement invalidates both cached blocks and the chain state
/// that names their owned link slots. `A` leaves through a slot, then the
/// view change drops `A`. Translating `B` may reuse that slot for `B -> C`;
/// the stale `A -> B` site must not relink the reused slot back to `B`.
#[test]
fn a_cpuid_view_change_cannot_relink_a_reused_chain_slot_to_itself() {
    #[rustfmt::skip]
    let code = [
        0xeb, 0x00,             // A: jmp B
        0x48, 0xff, 0xc1,       // B: inc rcx
        0xeb, 0x00,             //    jmp C
        0xe6, 0x80,             // C: out 0x80, al
    ];
    let (mut machine, _, _) = setup_apic_machine(0, &code);

    let first = machine
        .running()
        .run_chain(1, &|| false, |_, _| {})
        .unwrap();
    assert_eq!(
        (first.blocks, first.exit, first.last_rip),
        (1, None, CODE_VA)
    );
    assert_eq!(machine.context().rip, CODE_VA + 2);

    machine
        .cpu_mut()
        .set_cpuid_view(Box::new(GuestCpuidView::default()))
        .unwrap();

    let after = machine
        .running()
        .run_chain(8, &|| false, |_, _| {})
        .unwrap();
    assert_eq!(after.blocks, 2, "B's reused exit slot linked back into B");
    assert!(matches!(
        after.exit,
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert_eq!(machine.context().gpr[reg::RCX], 1);
}

/// A local APIC read in a block reached through link words includes the
/// blocks the launch chained before it. `A` (`inc rcx; jmp B`), `B` (read
/// the timer's current count, `out 0x80`) and `C` (`jmp A`) run as
/// `[A, B]`, then `[C, A, B]` three times; from the second pass on `B` is
/// entered through a link. With a block floor far above host time, the
/// count read in `B` falls by exactly three blocks' worth a pass.
#[test]
fn lapic_count_read_in_a_linked_block_includes_the_chained_blocks_before_it() {
    let ccr = LAPIC_TIMER_CCR_OFFSET.to_le_bytes();
    #[rustfmt::skip]
    let code = [
        // A:
        0x48, 0xff, 0xc1,                           // inc rcx
        0xeb, 0x00,                                 // jmp B
        // B (offset 5):
        0x8b, 0x86, ccr[0], ccr[1], 0x00, 0x00,     // mov eax, [rsi + CCR]
        0xe6, 0x80,                                 // out 0x80, al
        // C (offset 13):
        0xeb, 0xf1,                                 // jmp A
    ];
    let mut machine = lapic_floor_machine(&code);
    let initial = u32::try_from(120 * LAPIC_COUNTS_PER_BLOCK).unwrap();
    machine
        .context_mut()
        .lapic_mmio_write(LAPIC_TIMER_ICR_OFFSET, &initial.to_le_bytes());
    let mut counts = Vec::new();
    for pass in 1..=4u64 {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert!(
            matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })),
            "pass {pass}: {launch:?}"
        );
        counts.push(machine.context().gpr[reg::RAX]);
    }
    assert_eq!(machine.cpu().chained_block_count(), 1 + 2 + 2);
    for (pass, pair) in counts.windows(2).enumerate() {
        assert_eq!(
            pair[0] - pair[1],
            3 * LAPIC_COUNTS_PER_BLOCK,
            "between passes {} and {}: the count {:#x} then {:#x} must fall by the three \
             blocks retired between the reads",
            pass + 1,
            pass + 2,
            pair[0],
            pair[1]
        );
    }
}

/// An xAPIC write that makes a latched interrupt deliverable ends the chain
/// at that block's edge. The loop (`inc rcx`, load a value from a table,
/// store it to TPR, `jmp`) keeps TPR at 0x50, which holds vector 0x41 back,
/// until iteration 37 stores zero. The handler must run before iteration
/// 38: with the write not ending the chain, the loop would keep running
/// inside translated code until its fuel ran out.
#[test]
fn a_tpr_write_inside_a_chained_loop_is_followed_by_the_interrupt_it_unmasks() {
    const TABLE_VA: u64 = 0xffff_8000_0007_0000;
    const UNMASK_AT: u64 = 37;
    #[rustfmt::skip]
    let code = [
        0x48, 0xff, 0xc1,                   // inc rcx
        0x41, 0x8b, 0x04, 0x8c,             // mov eax, [r12 + rcx*4]
        0x89, 0x86, 0x80, 0x00, 0x00, 0x00, // mov [rsi + 0x80], eax (TPR)
        0xeb, 0xf1,                         // jmp to the top
    ];
    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &code);
    machine.mem_mut().write_gpa(isr_frame.raw(), &[0xe6, 0x81]);
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + u64::from(CHAIN_VECTOR) * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    let table = machine.mem_mut().map_page(TABLE_VA, Perms::KERNEL_RW);
    let entries: Vec<u8> = (0..256u64)
        .flat_map(|i| if i == UNMASK_AT { 0u32 } else { 0x50 }.to_le_bytes())
        .collect();
    machine.mem_mut().write_gpa(table.raw(), &entries);
    let ctx = machine.context_mut();
    ctx.rflags |= 1 << 9;
    ctx.gpr[reg::RSI] = LAPIC_DEFAULT_PHYS_BASE;
    ctx.gpr[reg::R12] = TABLE_VA;
    ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &(LAPIC_SVR_ENABLE | 0xff).to_le_bytes());
    ctx.lapic_mmio_write(LAPIC_TPR_OFFSET, &0x50u32.to_le_bytes());
    assert!(machine.apic_node().inject_interrupt(CHAIN_VECTOR));
    let mut blocks = 0;
    loop {
        let launch = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        blocks += launch.blocks;
        match launch.exit {
            None => assert!(blocks < 200, "the interrupt was never taken"),
            Some(SoftMachineExit::IoOut { port: 0x81, .. }) => break,
            Some(other) => panic!("unexpected exit {other:?}"),
        }
    }
    assert_eq!(
        machine.context().gpr[reg::RCX],
        UNMASK_AT,
        "the handler runs right after the block that lowered TPR"
    );
}

/// #3863 slice 1: resolver exits split by kind (`cflow_returns`,
/// `cflow_indirect_jumps`, `cflow_indirect_calls`) with distinct counts
/// through the production `SoftMachine` / `SoftCpu` dispatcher.
#[test]
fn cflow_resolution_counters_split_returns_indirect_jumps_and_indirect_calls() {
    // Program layout at CODE_VA:
    //   0x00: call r8          (ff d0)          -> 2 indirect calls -> 0x20
    //   0x02: call r8          (ff d0)
    //   0x04: jmp r9           (41 ff e1)       -> 1 indirect jump -> 0x30
    //   ...
    //   0x20: inc rcx; ret     (48 ff c1 c3)    -> 2 returns
    //   0x30: call +0; ret     -> 3rd return (direct call is not an indirect call)
    //         actually: call 0x40 (e8 0b 00 00 00); out 0x80, al (e6 80)
    //   0x40: inc rdx; ret     (48 ff c2 c3)
    let mut code = vec![0x90u8; 0x50];
    // 0x00: call r8; call r8; jmp r9
    code[0x00..0x09].copy_from_slice(&[
        0x41, 0xff, 0xd0, // call r8
        0x41, 0xff, 0xd0, // call r8
        0x41, 0xff, 0xe1, // jmp r9
    ]);
    // 0x20: inc rcx; ret
    code[0x20..0x24].copy_from_slice(&[0x48, 0xff, 0xc1, 0xc3]);
    // 0x30: call 0x40 (rel32 = 0x40 - 0x35 = 0x0b); out 0x80, al
    code[0x30..0x37].copy_from_slice(&[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xe6, 0x80]);
    // 0x40: inc rdx; ret
    code[0x40..0x44].copy_from_slice(&[0x48, 0xff, 0xc2, 0xc3]);

    let (mut machine, _, _) = setup_apic_machine(0, &code);
    machine.context_mut().gpr[reg::R8] = CODE_VA + 0x20;
    machine.context_mut().gpr[reg::R9] = CODE_VA + 0x30;
    let launch = machine
        .running()
        .run_chain(64, &|| false, |_, _| {})
        .unwrap();
    assert!(
        matches!(launch.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })),
        "{launch:?}"
    );
    assert_eq!(machine.context().gpr[reg::RCX], 2);
    assert_eq!(machine.context().gpr[reg::RDX], 1);
    let cpu = machine.cpu();
    assert_eq!(cpu.cflow_indirect_call_count(), 2);
    assert_eq!(cpu.cflow_indirect_jump_count(), 1);
    assert_eq!(cpu.cflow_return_count(), 3);
    assert_eq!(cpu.cflow_resolution_count(), 6);
    let work: std::collections::BTreeMap<_, _> = cpu.census_work().into_iter().collect();
    assert_eq!(work["cflow_indirect_calls"], 2);
    assert_eq!(work["cflow_indirect_jumps"], 1);
    assert_eq!(work["cflow_returns"], 3);
    assert_eq!(work["cflow_resolutions"], 6);
}

/// #3863 slices 1 and 3: `links_written`, `stepping_launches`, and single-cause
/// `link_drops` attribution (`tlb`, `limits`, `code`, `identity`, `off`, and
/// multi-cause unattributed) through the production `SoftMachine` entry, while
/// mode changes and stepping launches drop nothing.
#[test]
fn chain_work_counters_attribute_links_written_drops_by_cause_and_stepping() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    let warm = |machine: &mut SoftMachine<ApicTestMemory>| {
        let before = machine.cpu().links_written_count();
        let launch = machine
            .running()
            .run_chain(8, &|| false, |_, _| {})
            .unwrap();
        assert_eq!((launch.blocks, launch.exit), (8, None));
        assert!(machine.cpu().chain_link_count() >= 1);
        assert!(
            machine.cpu().links_written_count() > before,
            "re-warming must write at least one link"
        );
    };

    let mut machine = spinning_machine();
    warm(&mut machine);
    assert_eq!(machine.cpu().links_written_count(), 1);
    assert_eq!(machine.cpu().chain_unlink_count(), 0);
    assert_eq!(machine.cpu().stepping_launch_count(), 0);

    // 1. TLB-only drop: flush TLB, re-warm.
    machine.context_mut().flush_tlb();
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 1);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb),
        1
    );
    assert_eq!(machine.cpu().links_written_count(), 2);

    // 2. Limits-only drop: change max_block_insns, re-warm.
    machine.cpu_mut().max_block_insns = 32;
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 2);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Limits),
        1
    );
    assert_eq!(machine.cpu().links_written_count(), 3);

    // 3. Mode change (AC flip with SMAP enabled) drops NOTHING in slice 3:
    // the new mode key gets its own block and link while the old link survives.
    machine.context_mut().set_smap_enabled(true);
    machine.context_mut().rflags ^= 1 << 18;
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 2);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Mode),
        0
    );

    // 4. Stepping launch (RF=1) increments stepping_launches and drops NOTHING.
    let links_before_rf = machine.cpu().links_written_count();
    machine.context_mut().rflags |= 1 << 16;
    let stepped = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
        .unwrap();
    assert_eq!(stepped.blocks, 1);
    assert_eq!(machine.cpu().stepping_launch_count(), 1);
    assert_eq!(machine.cpu().chain_unlink_count(), 2);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Step),
        0
    );
    assert_eq!(machine.cpu().links_written_count(), links_before_rf);

    // 5. Multi-cause drop (TLB + Limits simultaneously): increments total
    // link_drops, but neither TLB nor Limits alone.
    machine.context_mut().flush_tlb();
    machine.cpu_mut().max_block_insns = 16;
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 3);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb),
        1,
        "multi-cause drop must not attribute to TLB alone"
    );
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Limits),
        1,
        "multi-cause drop must not attribute to Limits alone"
    );

    // 6. Code-only drop: commit a write to the code page, re-warm.
    let code_gpa = Pml4Lookup::code_gpa(&machine);
    machine
        .mem_mut()
        .write_gpa(code_gpa, &[0x48, 0xff, 0xc1, 0xeb, 0xfb]);
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 4);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Code),
        1
    );

    // 7. Off drop: disable chaining while a link is live -> next dispatcher
    // entry transitions Bound -> Unbound with link_drops{off} == 1; later
    // entries while off do not double-count.
    machine.cpu_mut().set_jit_chaining(false);
    let off_launch = machine
        .running()
        .run_chain(4, &|| false, |_, _| {})
        .unwrap();
    assert_eq!(off_launch.blocks, 4);
    assert_eq!(machine.cpu().chain_unlink_count(), 5);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Off),
        1
    );
    let off_launch2 = machine
        .running()
        .run_chain(4, &|| false, |_, _| {})
        .unwrap();
    assert_eq!(off_launch2.blocks, 4);
    assert_eq!(machine.cpu().chain_unlink_count(), 5);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Off),
        1
    );
}

// ---- #3863 Slice 3: Context generation, mode-keyed blocks, and stepping launches ----

const USER_CODE_VA: u64 = 0x0000_0000_0001_0000;
const USER_STACK_VA: u64 = 0x0000_0000_0002_0000;
const USER_DATA_VA: u64 = 0x0000_0000_0003_0000;

impl Perms {
    const USER_RX: Self = Self {
        writable: false,
        executable: true,
        user: true,
    };
    const USER_RW: Self = Self {
        writable: true,
        executable: false,
        user: true,
    };
}

/// Extend `setup_apic_machine` with CPL3 GDT descriptors (0x18 user data,
/// 0x20 user code64), a 64-bit TSS with `RSP0 = STACK_VA + 0x800`, user
/// code/stack/data pages, and `SYSCALL` MSRs (`STAR`, `LSTAR`, `FMASK`, `EFER.SCE`).
fn setup_user_and_kernel_machine(
    user_code: &[u8],
    kernel_lstar_code: &[u8],
    isr_code: &[u8],
) -> (SoftMachine<ApicTestMemory>, FrameGpa, FrameGpa, FrameGpa) {
    let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, kernel_lstar_code);
    // GDT: 0x00 null, 0x08 DPL0 code64, 0x10 DPL0 data, 0x18 DPL3 data, 0x20 DPL3 code64.
    let gdt = [
        0u64,
        0x00af_9b00_0000_ffff,
        0x00cf_9300_0000_ffff,
        0x00cf_f300_0000_ffff,
        0x00af_fb00_0000_ffff,
    ];
    let gdt_bytes: Vec<u8> = gdt.iter().flat_map(|w| w.to_le_bytes()).collect();
    machine.mem_mut().write_gpa(data_frame.raw(), &gdt_bytes);

    // 64-bit TSS at DATA_VA + 0xe00 (clear of IDT entries 0..0x80 at 0x100..0x910)
    // with RSP0 = STACK_VA + 0x800 at offset 4.
    let tss_offset = 0xe00u64;
    let rsp0 = STACK_VA + 0x800;
    machine
        .mem_mut()
        .write_gpa(data_frame.raw() + tss_offset + 4, &rsp0.to_le_bytes());

    let user_code_frame = machine.mem_mut().map_page(USER_CODE_VA, Perms::USER_RX);
    machine
        .mem_mut()
        .write_gpa(user_code_frame.raw(), user_code);
    let _user_stack = machine.mem_mut().map_page(USER_STACK_VA, Perms::USER_RW);
    let user_data_frame = machine.mem_mut().map_page(USER_DATA_VA, Perms::USER_RW);
    machine.mem_mut().write_gpa(isr_frame.raw(), isr_code);

    let caps = carrick_softcpu_x86::MsrCapabilities::from_cpuid(&GuestCpuidView::default());
    let ctx = machine.context_mut();
    ctx.gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA);
    ctx.tr = SoftSegment {
        selector: 0x28,
        base: DATA_VA + tss_offset,
        limit: 0x67,
        ar: 0x008b,
    };
    let efer = ctx.msrs().efer() | carrick_softcpu_x86::EFER_SCE;
    ctx.write_msr(carrick_softcpu_x86::MSR_IA32_EFER, efer, caps)
        .unwrap();
    // STAR[47:32] = 0x0008 (SYSCALL CS=0x08, SS=0x10),
    // STAR[63:48] = 0x0013 (SYSRETQ SS=0x1b, CS=0x23).
    let star = (0x0013u64 << 48) | (0x0008u64 << 32);
    ctx.write_msr(carrick_softcpu_x86::MSR_IA32_STAR, star, caps)
        .unwrap();
    ctx.write_msr(carrick_softcpu_x86::MSR_IA32_LSTAR, CODE_VA, caps)
        .unwrap();
    ctx.write_msr(carrick_softcpu_x86::MSR_IA32_FMASK, 1 << 9, caps)
        .unwrap();
    ctx.cs = SoftSegment::user_code64(0x23);
    ctx.ss = SoftSegment::user_data(0x1b);
    ctx.set_cpl(3);
    ctx.gpr[reg::RSP] = USER_STACK_VA + 0x800;
    ctx.rip = USER_CODE_VA;
    (machine, data_frame, isr_frame, user_data_frame)
}

/// Install a second 4-level page table root (`PML4_B`) in the same
/// `ApicTestMemory` domain that shares `P` at `CODE_VA` (same physical frame!)
/// and maps `S` (`CODE_VA + 0x1000`) to `alt_s_frame` instead of the primary
/// root's `S` frame.
fn install_alt_root_sharing_code_va(
    mem: &mut ApicTestMemory,
    shared_p_frame: FrameGpa,
    alt_s_frame: FrameGpa,
) -> FrameGpa {
    let pml4_b = mem.alloc_frame();
    let pdpt_b = mem.alloc_frame();
    let pd_b = mem.alloc_frame();
    let pt_b = mem.alloc_frame();
    mem.extents
        .set_root_generation(RootGpa::page_aligned(pml4_b).unwrap(), GEN);
    let branch = PTE_P | PTE_W | PTE_U;
    mem.write_u64(pml4_b.raw() + 256 * 8, pdpt_b.raw() | branch);
    mem.write_u64(pdpt_b.raw(), pd_b.raw() | branch);
    mem.write_u64(pd_b.raw(), pt_b.raw() | branch);

    let p_idx = ((CODE_VA >> 12) & 0x1ff) * 8;
    let s_idx = (((CODE_VA + 0x1000) >> 12) & 0x1ff) * 8;
    let data_idx = ((DATA_VA >> 12) & 0x1ff) * 8;
    let stack_idx = ((STACK_VA >> 12) & 0x1ff) * 8;
    mem.write_u64(pt_b.raw() + p_idx, shared_p_frame.raw() | PTE_P);
    mem.write_u64(pt_b.raw() + s_idx, alt_s_frame.raw() | PTE_P);
    let data_pte = mem.read_u64(PT_HIGH_GPA + data_idx);
    let stack_pte = mem.read_u64(PT_HIGH_GPA + stack_idx);
    mem.write_u64(pt_b.raw() + data_idx, data_pte);
    mem.write_u64(pt_b.raw() + stack_idx, stack_pte);
    pml4_b
}

/// #3863 slice 3: replacing a parked `SoftCpuContext` with a fresh context of
/// the same domain whose `code_epoch`, `tlb.flush_generation()`, and block
/// limits are numerically equal to the old one still drops every link via
/// context identity (`link_drops{identity} == 1`) and executes the new root's
/// code at `S` even though `P` shares the same physical frame.
#[test]
fn context_replacement_with_equal_counters_drops_links_by_identity() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    const S_VA: u64 = CODE_VA + 0x1000;
    const OLD_VAL: u64 = 0x1111_2222_3333_4444;
    const NEW_VAL: u64 = 0x9988_7766_5544_3322;

    // P at CODE_VA: inc rcx; jmp S (S_VA = CODE_VA + 0x1000)
    let mut p_code = vec![0x48, 0xff, 0xc1, 0xe9];
    let rel = (S_VA - (CODE_VA + 8)) as u32;
    p_code.extend_from_slice(&rel.to_le_bytes());

    // S_old: mov rax, OLD_VAL; inc rdx; cmp rdx, r8; jne P; out 0x80, al
    let make_s = |val: u64| {
        let mut s = vec![0x48, 0xb8];
        s.extend_from_slice(&val.to_le_bytes());
        s.extend_from_slice(&[0x48, 0xff, 0xc2, 0x4c, 0x39, 0xc2, 0x0f, 0x85]);
        let back = (CODE_VA.wrapping_sub(S_VA + s.len() as u64 + 4)) as u32;
        s.extend_from_slice(&back.to_le_bytes());
        s.extend_from_slice(&[0xe6, 0x80]);
        s
    };

    for jit in [true, false] {
        let (mut machine, _, _) = setup_apic_machine(0, &p_code);
        machine.cpu_mut().set_jit_chaining(jit);
        let p_frame = FrameGpa::new(Pml4Lookup::code_gpa(&machine));
        let s_old_frame = machine.mem_mut().map_page(S_VA, Perms::KERNEL_RX);
        machine
            .mem_mut()
            .write_gpa(s_old_frame.raw(), &make_s(OLD_VAL));
        let s_new_frame = machine.mem_mut().alloc_frame();
        machine
            .mem_mut()
            .write_gpa(s_new_frame.raw(), &make_s(NEW_VAL));
        let pml4_b = install_alt_root_sharing_code_va(machine.mem_mut(), p_frame, s_new_frame);

        // Warm P -> S_old under CR3 = PML4_GPA.
        machine.context_mut().gpr[reg::R8] = 4;
        let warm = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert!(matches!(
            warm.exit,
            Some(SoftMachineExit::IoOut { port: 0x80, .. })
        ));
        assert_eq!(machine.context().gpr[reg::RAX], OLD_VAL);
        assert_eq!(machine.context().gpr[reg::RCX], 4);
        assert_eq!(machine.cpu().chain_unlink_count(), 0);
        if jit {
            assert!(machine.cpu().chain_link_count() >= 2);
        }

        // Build a fresh context seated in the SAME domain (same code_epoch,
        // same TLB flush_generation, same block limits), pointing at PML4_B.
        let mut fresh = machine.mem().with_extents(SoftCpuContext::new).unwrap();
        fresh.cr3 = pml4_b.raw();
        fresh.gdtr = machine.context().gdtr;
        fresh.idtr = machine.context().idtr;
        fresh.gpr[reg::RSP] = STACK_VA + 0x800;
        fresh.gpr[reg::R8] = 2;
        enter_cpl0(&mut fresh, CODE_VA);

        assert_eq!(
            (
                fresh.code_epoch(),
                fresh.tlb_flush_generation(),
                fresh.tlb_stats().full_flushes,
                fresh.tlb_stats().va_evictions,
            ),
            (
                machine.context().code_epoch(),
                machine.context().tlb_flush_generation(),
                machine.context().tlb_stats().full_flushes,
                machine.context().tlb_stats().va_evictions,
            ),
            "fresh context must match old code_epoch and tlb_flush_generation numerically"
        );

        // Park and swap in the fresh context.
        std::mem::swap(machine.context_mut(), &mut fresh);
        let after = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert!(matches!(
            after.exit,
            Some(SoftMachineExit::IoOut { port: 0x80, .. })
        ));
        assert_eq!(
            machine.context().gpr[reg::RAX],
            NEW_VAL,
            "jit={jit}: replaced context must run S_new, not follow stale P -> S_old link"
        );
        assert_eq!(machine.context().gpr[reg::RCX], 2);
        assert_eq!(after.blocks, 5);
        if jit {
            assert_eq!(
                machine.cpu().chain_unlink_count(),
                1,
                "context replacement must drop links once"
            );
            assert_eq!(
                machine
                    .cpu()
                    .chain_work()
                    .link_drops_for(LinkDropCause::Identity),
                1,
                "drop must be attributed solely to context identity"
            );
        }
    }
}

/// #3863 slice 3: an unchanged context keeps its links across park,
/// `context_mut` register edits, and swapping out and back in unchanged.
#[test]
fn unchanged_context_keeps_links_across_park_context_mut_and_roundtrip_swap() {
    let mut results = Vec::new();
    for jit in [true, false] {
        let mut machine = spinning_machine();
        machine.cpu_mut().set_jit_chaining(jit);

        let warm = machine
            .running()
            .run_chain(16, &|| false, |_, _| {})
            .unwrap();
        assert_eq!((warm.blocks, warm.exit), (16, None));
        let links_after_warm = machine.cpu().links_written_count();
        let chained_after_warm = machine.cpu().chained_block_count();
        if jit {
            assert_eq!(machine.cpu().chain_link_count(), 1);
            assert_eq!(machine.cpu().chain_unlink_count(), 0);
        }

        // Parked: mutate RIP/RSP/GPRs through context_mut (as delivery does).
        {
            let ctx = machine.context_mut();
            ctx.rip = CODE_VA + 0x1234;
            ctx.gpr[reg::RSP] = STACK_VA + 0x700;
            ctx.gpr[reg::R10] = 0xfeed_face_cafe_babe;
            ctx.rip = CODE_VA;
        }

        // Swap the parked context out into a temporary and straight back in unchanged.
        let mut tmp = machine.mem().with_extents(SoftCpuContext::new).unwrap();
        std::mem::swap(machine.context_mut(), &mut tmp);
        std::mem::swap(machine.context_mut(), &mut tmp);

        let resumed = machine
            .running()
            .run_chain(32, &|| false, |_, _| {})
            .unwrap();
        assert_eq!((resumed.blocks, resumed.exit), (32, None));
        assert_eq!(machine.context().gpr[reg::RCX], 48);
        assert_eq!(machine.context().gpr[reg::R10], 0xfeed_face_cafe_babe);
        assert_eq!(machine.context().gpr[reg::RSP], STACK_VA + 0x700);
        assert_eq!(
            machine.cpu().chain_unlink_count(),
            0,
            "jit={jit}: park, context_mut, and unchanged roundtrip swap must drop nothing"
        );
        if jit {
            assert_eq!(
                machine.cpu().links_written_count(),
                links_after_warm,
                "no relink after unchanged context roundtrip"
            );
            assert!(
                machine.cpu().chained_block_count() > chained_after_warm + 20,
                "warmed links must continue chaining immediately"
            );
        }
        results.push((
            machine.context().gpr[reg::RCX],
            machine.context().gpr[reg::R10],
            machine.context().rip,
            resumed.blocks,
        ));
    }
    assert_eq!(results[0], results[1]);
}

/// #3863 slice 3: warmed direct links survive CPL3 <-> CPL0 `SYSCALL`/`SYSRET`,
/// accepted APIC timer interrupts with `IRETQ`, and `#UD` exceptions resumed
/// with `IRETQ` carrying `RF=1`, without dropping or relinking after warm-up.
#[test]
fn warmed_direct_links_survive_syscall_timer_and_rf_exception() {
    // Sub-run A: SYSCALL/SYSRET loop at CPL3 around a 2-block direct chain.
    // Note: SYSCALL clobbers RCX (saved RIP) and R11 (saved RFLAGS), so use
    // RBX as the user loop counter.
    // User code at USER_CODE_VA:
    //   A (0x00): inc rbx; jmp B (+0)
    //   B (0x05): inc rdx; syscall
    //   C (0x0a): cmp rbx, r8; jne A; int 0x80 (handled by CPL0 out 0x80)
    let syscall_user = [
        0x48, 0xff, 0xc3, // inc rbx
        0xeb, 0x00, // jmp +0 (B)
        0x48, 0xff, 0xc2, // inc rdx
        0x0f, 0x05, // syscall
        0x4c, 0x39, 0xc3, // cmp rbx, r8
        0x75, 0xf1, // jne A
        0xcd, 0x80, // int 0x80 (exit marker)
    ];
    // LSTAR at CODE_VA: inc r12; sysretq
    let lstar_code = [0x49, 0xff, 0xc4, 0x48, 0x0f, 0x07];
    // int 0x80 ISR at ISR_VA: out 0x80, al
    let exit_isr = [0xe6, 0x80];

    let mut syscall_arch = Vec::new();
    for jit in [true, false] {
        let (mut machine, data_frame, _, _) =
            setup_user_and_kernel_machine(&syscall_user, &lstar_code, &exit_isr);
        machine.cpu_mut().set_jit_chaining(jit);
        // DPL=3 gate (ist=0, dpl=3) for int 0x80.
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + 0x80 * 16,
            &idt_gate64(ISR_VA, 0x08, 0, 3, true, false),
        );
        machine.context_mut().gpr[reg::R8] = 20;

        // Warm 3 iterations.
        let mut total_blocks = 0u64;
        while machine.context().gpr[reg::R12] < 3 {
            let l = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(l.exit, None);
            total_blocks += l.blocks;
        }
        let unlinks_after_warm = machine.cpu().chain_unlink_count();
        let links_written_after_warm = machine.cpu().links_written_count();
        let mut prev_chained = machine.cpu().chained_block_count();

        // Run remaining 17 iterations; verify every iteration advances chained
        // blocks and never drops or relinks.
        for iter in 4..=20u64 {
            while machine.context().gpr[reg::R12] < iter {
                let l = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                assert_eq!(l.exit, None);
                total_blocks += l.blocks;
            }
            if jit {
                assert!(
                    machine.cpu().chained_block_count() > prev_chained,
                    "syscall iter {iter}: warmed direct chain did not advance"
                );
                prev_chained = machine.cpu().chained_block_count();
                assert_eq!(
                    machine.cpu().chain_unlink_count(),
                    unlinks_after_warm,
                    "syscall iter {iter}: link_drops moved"
                );
                assert_eq!(
                    machine.cpu().links_written_count(),
                    links_written_after_warm,
                    "syscall iter {iter}: links_written moved"
                );
            }
        }
        let mut finish_exit = None;
        for _ in 0..8 {
            let finish = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            total_blocks += finish.blocks;
            if let Some(exit) = finish.exit {
                finish_exit = Some(exit);
                break;
            }
        }
        assert!(
            matches!(finish_exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })),
            "jit={jit}: finish_exit={finish_exit:?} rip={:#x} rcx={} r12={} cpl={}",
            machine.context().rip,
            machine.context().gpr[reg::RCX],
            machine.context().gpr[reg::R12],
            machine.context().cpl,
        );
        syscall_arch.push((
            machine.context().gpr[reg::RBX],
            machine.context().gpr[reg::RDX],
            machine.context().gpr[reg::R12],
            total_blocks,
        ));
    }
    assert_eq!(syscall_arch[0], syscall_arch[1]);

    // Sub-run B: APIC timer interrupt + IRETQ interrupting a warmed CPL3 2-block loop.
    let timer_user = [
        0x48, 0xff, 0xc1, // A: inc rcx
        0xeb, 0x00, //    jmp B
        0x48, 0xff, 0xc2, // B: inc rdx
        0xeb, 0xf6, //    jmp A
    ];
    // Timer ISR at ISR_VA: inc r12; mov dword [r15 + 0xb0], 0 (EOI); iretq
    let timer_isr = [
        0x49, 0xff, 0xc4, // inc r12
        0x41, 0xc7, 0x87, 0xb0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov dword [r15+0xb0], 0
        0x48, 0xcf, // iretq
    ];
    for jit in [true, false] {
        let (mut machine, data_frame, _, _) =
            setup_user_and_kernel_machine(&timer_user, &lstar_code, &timer_isr);
        machine.cpu_mut().set_jit_chaining(jit);
        let clock = Arc::new(ManualTscClock::new(0));
        machine.set_clock(Arc::clone(&clock) as Arc<dyn carrick_softcpu_x86::TscClock>);
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + u64::from(CHAIN_VECTOR) * 16,
            &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
        );
        let ctx = machine.context_mut();
        ctx.rflags |= 1 << 9; // IF=1
        ctx.gpr[reg::R15] = LAPIC_DEFAULT_PHYS_BASE;
        ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &(LAPIC_SVR_ENABLE | 0xff).to_le_bytes());
        ctx.lapic_mmio_write(
            LAPIC_LVT_TIMER_OFFSET,
            &(LAPIC_LVT_TIMER_MODE_PERIODIC | u32::from(CHAIN_VECTOR)).to_le_bytes(),
        );
        ctx.lapic_mmio_write(LAPIC_TIMER_DCR_OFFSET, &0xbu32.to_le_bytes());
        ctx.lapic_mmio_write(LAPIC_TIMER_ICR_OFFSET, &1000u32.to_le_bytes());

        // Warm through first 2 timer interrupts (each cycle runs a 32-block
        // CPL3 chain, then advances ManualTscClock past the periodic deadline
        // so the timer fires and delivers ISR_VA -> IRETQ deterministically).
        for target_irqs in 1..=2u64 {
            let l = machine
                .running()
                .run_chain(32, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(l.exit, None);
            clock.advance(1000);
            while machine.context().gpr[reg::R12] < target_irqs {
                let l = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                assert_eq!(l.exit, None);
            }
        }
        let unlinks_after_warm = machine.cpu().chain_unlink_count();
        let links_written_after_warm = machine.cpu().links_written_count();
        let mut prev_chained = machine.cpu().chained_block_count();
        for target_irqs in 3..=10u64 {
            let l = machine
                .running()
                .run_chain(32, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(l.exit, None);
            clock.advance(1000);
            while machine.context().gpr[reg::R12] < target_irqs {
                let l = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                assert_eq!(l.exit, None);
            }
            if jit {
                assert!(
                    machine.cpu().chained_block_count() > prev_chained + 20,
                    "timer irq {target_irqs}: warmed chain did not advance"
                );
                prev_chained = machine.cpu().chained_block_count();
                assert_eq!(
                    machine.cpu().chain_unlink_count(),
                    unlinks_after_warm,
                    "timer irq {target_irqs}: link_drops moved"
                );
                assert_eq!(
                    machine.cpu().links_written_count(),
                    links_written_after_warm,
                    "timer irq {target_irqs}: links_written moved"
                );
            }
        }
        assert_eq!(machine.context().gpr[reg::R12], 10);
    }

    // Sub-run C: #UD exception resumed with IRETQ carrying RF=1.
    // User code at USER_CODE_VA:
    //   A (0x00): inc rcx; jmp B (+0)
    //   B (0x05): inc rdx; ud2
    //   C (0x0a): inc r9; cmp rcx, r8; jne A; int 0x80
    let ud_user = [
        0x48, 0xff, 0xc1, // inc rcx
        0xeb, 0x00, // jmp B
        0x48, 0xff, 0xc2, // inc rdx
        0x0f, 0x0b, // ud2
        0x49, 0xff, 0xc1, // inc r9 (resumed with RF=1!)
        0x4c, 0x39, 0xc1, // cmp rcx, r8
        0x75, 0xee, // jne A
        0xcd, 0x80, // int 0x80
    ];
    // #UD handler at ISR_VA:
    //   mov r14, [rsp + 16]       ; read stacked RFLAGS
    //   or r13, r14               ; record RF bit (1 << 16)
    //   and r15, r14              ; assert EVERY frame had RF=1
    //   inc r12
    //   add qword [rsp], 2        ; advance RIP past ud2
    //   iretq
    let ud_isr = [
        0x4c, 0x8b, 0x74, 0x24, 0x10, // mov r14, [rsp + 16]
        0x4d, 0x09, 0xf5, // or r13, r14
        0x4d, 0x21, 0xf7, // and r15, r14
        0x49, 0xff, 0xc4, // inc r12
        0x48, 0x83, 0x04, 0x24, 0x02, // add qword [rsp], 2
        0x48, 0xcf, // iretq
    ];
    let mut ud_arch = Vec::new();
    for jit in [true, false] {
        let (mut machine, data_frame, _, _) =
            setup_user_and_kernel_machine(&ud_user, &lstar_code, &ud_isr);
        machine.cpu_mut().set_jit_chaining(jit);
        let exit_page = machine
            .mem_mut()
            .map_page(ISR_VA + 0x1000, Perms::KERNEL_RX);
        machine.mem_mut().write_gpa(exit_page.raw(), &[0xe6, 0x80]);
        // Vector 6 (#UD) -> ISR_VA; vector 0x80 (DPL3) -> ISR_VA + 0x1000.
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + 6 * 16,
            &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
        );
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + 0x80 * 16,
            &idt_gate64(ISR_VA + 0x1000, 0x08, 0, 3, true, false),
        );
        let ctx = machine.context_mut();
        ctx.gpr[reg::R8] = 10;
        ctx.gpr[reg::R15] = 1 << 16;

        let mut total_blocks = 0u64;
        while machine.context().gpr[reg::R12] < 3 {
            let l = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(l.exit, None);
            total_blocks += l.blocks;
        }
        let unlinks_after_warm = machine.cpu().chain_unlink_count();
        let links_written_after_warm = machine.cpu().links_written_count();
        let mut prev_chained = machine.cpu().chained_block_count();

        for iter in 4..=10u64 {
            while machine.context().gpr[reg::R12] < iter {
                let l = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                assert_eq!(l.exit, None);
                total_blocks += l.blocks;
            }
            if jit {
                assert!(
                    machine.cpu().chained_block_count() > prev_chained,
                    "#UD iter {iter}: warmed direct chain did not advance"
                );
                prev_chained = machine.cpu().chained_block_count();
                assert_eq!(
                    machine.cpu().chain_unlink_count(),
                    unlinks_after_warm,
                    "#UD iter {iter}: RF=1 IRETQ dropped links"
                );
                assert_eq!(
                    machine.cpu().links_written_count(),
                    links_written_after_warm,
                    "#UD iter {iter}: RF=1 IRETQ caused relinks"
                );
            }
        }
        let mut finish_exit = None;
        for _ in 0..8 {
            let finish = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            total_blocks += finish.blocks;
            if let Some(exit) = finish.exit {
                finish_exit = Some(exit);
                break;
            }
        }
        assert!(matches!(
            finish_exit,
            Some(SoftMachineExit::IoOut { port: 0x80, .. })
        ));
        assert_eq!(
            machine.context().gpr[reg::R13] & (1 << 16),
            1 << 16,
            "every #UD fault frame must carry RF=1"
        );
        assert_eq!(
            machine.context().gpr[reg::R15] & (1 << 16),
            1 << 16,
            "every #UD fault frame must carry RF=1"
        );
        assert!(
            machine.cpu().stepping_launch_count() >= 10,
            "each RF=1 resume must take a stepping launch"
        );
        ud_arch.push((
            machine.context().gpr[reg::RCX],
            machine.context().gpr[reg::RDX],
            machine.context().gpr[reg::R9],
            machine.context().gpr[reg::R12],
            total_blocks,
        ));
    }
    assert_eq!(ud_arch[0], ud_arch[1]);
}

/// #3863 slice 3: a stepping launch (RF=1 via IRETQ mid-block, `STI; NOP`,
/// `STI; HLT` woken by APIC timer, TF via `POPF`, armed DR7, `CR0.TS`) drops
/// nothing, links nothing, follows nothing, retires exactly one instruction
/// per stepped launch, and leaves warmed links intact afterward.
#[test]
fn stepping_launches_drop_link_and_follow_nothing_across_all_five_inputs() {
    // 2-block loop with multiple body instructions in block A so mid-block
    // stepping proves single-instruction retirement:
    //   A (0x00): inc rcx (3B); inc rdx (3B); jmp B (2B) -> offset 8
    //   B (0x08): inc r9  (3B); jmp A (2B)               -> offset 13
    let loop_code = [
        0x48, 0xff, 0xc1, // inc rcx
        0x48, 0xff, 0xc2, // inc rdx
        0xeb, 0x00, // jmp B
        0x49, 0xff, 0xc1, // inc r9
        0xeb, 0xf3, // jmp A
    ];

    // (a) RF=1 via IRETQ onto the middle of warmed block A (CODE_VA + 3 = `inc rdx`).
    // Put a helper block at CODE_VA + 0x100: push ss(0x10); push rsp; push rflags|RF; push cs(0x08); push CODE_VA+3; iretq
    let mut rf_arch = Vec::new();
    for jit in [true, false] {
        let (mut machine, _, _) = setup_apic_machine(0, &loop_code);
        machine.cpu_mut().set_jit_chaining(jit);
        // Build an IRETQ frame on the stack BEFORE warming (so write_gpa does
        // not touch code_epoch after warm-up) that resumes at CODE_VA + 3
        // (`inc rdx`, mid-block A) with RF=1.
        let iret_page = machine
            .mem_mut()
            .map_page(CODE_VA + 0x1000, Perms::KERNEL_RX);
        machine.mem_mut().write_gpa(iret_page.raw(), &[0x48, 0xcf]); // iretq
        let frame_rsp = STACK_VA + 0x600;
        let target_rip = CODE_VA + 3;
        let frame_words = [target_rip, 0x08u64, 0x2 | (1 << 16), STACK_VA + 0x800, 0x10];
        let frame_bytes: Vec<u8> = frame_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        // Second IRETQ frame targeting `jmp B` (CODE_VA + 6 -> already-chained B at CODE_VA + 8).
        let jmp_frame_rsp = STACK_VA + 0x580;
        let jmp_target_rip = CODE_VA + 6;
        let jmp_frame_words = [
            jmp_target_rip,
            0x08u64,
            0x2 | (1 << 16),
            STACK_VA + 0x800,
            0x10,
        ];
        let jmp_frame_bytes: Vec<u8> = jmp_frame_words
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let stack_gpa = {
            let pte = machine
                .mem()
                .read_u64(PT_HIGH_GPA + ((STACK_VA >> 12) & 0x1ff) * 8);
            pte & 0x000f_ffff_ffff_f000
        };
        machine.mem_mut().write_gpa(stack_gpa + 0x600, &frame_bytes);
        machine
            .mem_mut()
            .write_gpa(stack_gpa + 0x580, &jmp_frame_bytes);

        let warm = machine
            .running()
            .run_chain(10, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(warm.blocks, 10);
        let warmed_links = machine.cpu().chain_link_count();
        let unlinks_before = machine.cpu().chain_unlink_count();
        let written_before = machine.cpu().links_written_count();
        if jit {
            assert_eq!(warmed_links, 2);
        }
        let step_before = machine.cpu().stepping_launch_count();
        let rdx_before = machine.context().gpr[reg::RDX];
        let r9_before = machine.context().gpr[reg::R9];

        machine.context_mut().gpr[reg::RSP] = frame_rsp;
        machine.context_mut().rip = CODE_VA + 0x1000;
        // 1 block: iretq loads RF=1 and sets RIP = CODE_VA + 3.
        let iret_step = machine
            .running()
            .run_chain(1, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(iret_step.blocks, 1);
        assert_eq!(machine.context().rip, target_rip);
        assert_ne!(machine.context().rflags & (1 << 16), 0);

        // Next launch: RF=1 stepping launch must retire ONLY `inc rdx` (1 insn,
        // NOT `inc rdx; jmp B`), leaving RIP at CODE_VA + 6 (`jmp B`). Pass
        // full CHAIN_QUANTUM budget with `&|| true` so `step_block_in_run_polled`
        // gets full fuel and we inspect exactly one dispatcher launch.
        let rf_step = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
            .unwrap();
        assert_eq!(rf_step.blocks, 1, "stepping launch must not chain");
        assert_eq!(machine.context().rip, CODE_VA + 6, "only `inc rdx` retired");
        assert_eq!(machine.context().gpr[reg::RDX], rdx_before + 1);
        assert_eq!(machine.context().gpr[reg::R9], r9_before);
        assert_eq!(
            machine.context().rflags & (1 << 16),
            0,
            "RF cleared after step"
        );
        assert_eq!(machine.cpu().stepping_launch_count(), step_before + 1);
        assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
        assert_eq!(machine.cpu().links_written_count(), written_before);
        if jit {
            assert_eq!(machine.cpu().chain_link_count(), warmed_links);
        }

        // Next, step `jmp B` (CODE_VA + 6) with RF=1, then continue NATURALLY
        // into already-chained B (CODE_VA + 8) with RF=0. The stepping block
        // must not have allocated/published a pending chain slot into B, and
        // a second RF=1 step at `jmp B` with full fuel must still retire only
        // that 1 instruction.
        machine.context_mut().gpr[reg::RSP] = jmp_frame_rsp;
        machine.context_mut().rip = CODE_VA + 0x1000;
        let iret_jmp = machine
            .running()
            .run_chain(1, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(iret_jmp.blocks, 1);
        assert_eq!(machine.context().rip, jmp_target_rip);
        let rf_jmp_step = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
            .unwrap();
        assert_eq!(rf_jmp_step.blocks, 1);
        assert_eq!(machine.context().rip, CODE_VA + 8);
        assert_eq!(machine.context().rflags & (1 << 16), 0);

        // Continue naturally at B (CODE_VA + 8): warmed links still hit with
        // zero relinking and zero new link written from the stepping block!
        let chained_before = machine.cpu().chained_block_count();
        let resume = machine
            .running()
            .run_chain(20, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(resume.blocks, 20);
        assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
        assert_eq!(machine.cpu().links_written_count(), written_before);
        if jit {
            assert_eq!(machine.cpu().chain_link_count(), warmed_links);
            assert!(machine.cpu().chained_block_count() > chained_before + 10);
        }

        // Repeat RF=1 step on `jmp B` with full CHAIN_QUANTUM fuel: must still
        // execute 1 block and stop at B (never chain out of a stepping block).
        machine.context_mut().gpr[reg::RSP] = jmp_frame_rsp;
        machine.context_mut().rip = CODE_VA + 0x1000;
        let iret_jmp2 = machine
            .running()
            .run_chain(1, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(iret_jmp2.blocks, 1);
        let rf_jmp_step2 = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
            .unwrap();
        assert_eq!(
            rf_jmp_step2.blocks, 1,
            "second RF=1 launch on jmp B must not follow any link"
        );
        assert_eq!(machine.context().rip, CODE_VA + 8);
        assert_eq!(machine.cpu().stepping_launch_count(), step_before + 3);
        assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
        assert_eq!(machine.cpu().links_written_count(), written_before);
        rf_arch.push((
            machine.context().gpr[reg::RCX],
            machine.context().gpr[reg::RDX],
            machine.context().gpr[reg::R9],
            machine.context().rip,
        ));
    }
    assert_eq!(rf_arch[0], rf_arch[1]);

    // (b1) STI from IF=0 followed by NOP, with pending interrupt in IRR:
    // interrupt must fire strictly AFTER NOP (shadow stepping launch), with
    // zero link drops or relinks.
    for is_hlt in [false, true] {
        let mut sti_arch = Vec::new();
        for jit in [true, false] {
            let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &loop_code);
            machine.cpu_mut().set_jit_chaining(jit);
            // ISR: inc r12; mov dword [r15+0xb0], 0; out 0x81, al
            let isr = [
                0x49, 0xff, 0xc4, 0x41, 0xc7, 0x87, 0xb0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0xe6, 0x81,
            ];
            machine.mem_mut().write_gpa(isr_frame.raw(), &isr);
            machine.mem_mut().write_gpa(
                data_frame.raw() + 0x100 + u64::from(CHAIN_VECTOR) * 16,
                &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
            );
            let sti_page = machine
                .mem_mut()
                .map_page(CODE_VA + 0x1000, Perms::KERNEL_RX);
            // `sti; inc r11; nop; out 0x80, al` OR `sti; hlt; cli; out 0x80, al`
            let seq: &[u8] = if is_hlt {
                &[0xfb, 0xf4, 0xfa, 0xe6, 0x80]
            } else {
                &[0xfb, 0x49, 0xff, 0xc3, 0x90, 0xe6, 0x80]
            };
            machine.mem_mut().write_gpa(sti_page.raw(), seq);
            machine.context_mut().gpr[reg::R15] = LAPIC_DEFAULT_PHYS_BASE;
            machine
                .context_mut()
                .lapic_mmio_write(LAPIC_SVR_OFFSET, &(LAPIC_SVR_ENABLE | 0xff).to_le_bytes());

            // Warm loop links.
            let warm = machine
                .running()
                .run_chain(10, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(warm.blocks, 10);
            let warmed_links = machine.cpu().chain_link_count();
            let unlinks_before = machine.cpu().chain_unlink_count();
            let written_before = machine.cpu().links_written_count();
            let step_before = machine.cpu().stepping_launch_count();

            // Inject interrupt while IF=0, then run STI sequence.
            machine.context_mut().rflags &= !(1 << 9);
            assert!(machine.apic_node().inject_interrupt(CHAIN_VECTOR));
            machine.context_mut().rip = CODE_VA + 0x1000;

            // Launch 1: STI enables IF and arms interrupt_shadow.
            let l1 = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(l1.exit, None);
            assert!(machine.context().interrupt_shadow);
            assert_eq!(machine.context().gpr[reg::R12], 0);

            // Launch 2: single-instruction stepping launch under interrupt_shadow.
            // For `sti; inc r11; ...`, `inc r11` retires BEFORE interrupt delivery;
            // for `sti; hlt; ...`, `hlt` wakes immediately on the pending interrupt
            // and delivers ISR_VA.
            let l2 = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(machine.cpu().stepping_launch_count(), step_before + 1);
            if !is_hlt {
                assert_eq!(l2.blocks, 1);
                assert_eq!(machine.context().gpr[reg::R11], 1);
                assert_eq!(machine.context().rip, CODE_VA + 0x1004);
                assert_eq!(
                    machine.context().gpr[reg::R12],
                    0,
                    "interrupt deferred past shadow insn"
                );
                // Launch 3 delivers the pending interrupt before `nop`!
                let l3 = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                assert!(matches!(
                    l3.exit,
                    Some(SoftMachineExit::IoOut { port: 0x81, .. })
                ));
            } else {
                // HLT accepted the pending interrupt and switched RIP to ISR_VA;
                // next launch runs ISR_VA to `out 0x81`.
                let l3 = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                assert!(matches!(
                    l3.exit,
                    Some(SoftMachineExit::IoOut { port: 0x81, .. })
                ));
            }
            assert_eq!(machine.context().gpr[reg::R12], 1);
            assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
            assert_eq!(machine.cpu().links_written_count(), written_before);
            if jit {
                assert_eq!(machine.cpu().chain_link_count(), warmed_links);
            }
            // Return to loop: warmed links still hit with zero relink.
            machine.context_mut().rflags &= !(1 << 9);
            machine.context_mut().rip = CODE_VA;
            let chained_before = machine.cpu().chained_block_count();
            let resume = machine
                .running()
                .run_chain(20, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(resume.blocks, 20);
            assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
            assert_eq!(machine.cpu().links_written_count(), written_before);
            if jit {
                assert!(machine.cpu().chained_block_count() > chained_before + 10);
            }
            sti_arch.push((
                machine.context().gpr[reg::RCX],
                machine.context().gpr[reg::R11],
                machine.context().gpr[reg::R12],
            ));
        }
        assert_eq!(sti_arch[0], sti_arch[1]);
    }

    // (c) TF set by POPF for 3 instructions: #DB fires after each of 3 insns,
    // handler clears TF on the 3rd #DB; warmed links survive intact.
    let mut tf_arch = Vec::new();
    for jit in [true, false] {
        let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &loop_code);
        machine.cpu_mut().set_jit_chaining(jit);
        // Branchless #DB handler (zero new link words written inside ISR):
        //   inc r12
        //   mov rax, -0x101 (~0x100)
        //   mov rbx, -1
        //   cmp r12, 3
        //   cmove rbx, rax
        //   and qword [rsp + 16], rbx
        //   iretq
        let db_isr = [
            0x49, 0xff, 0xc4, // inc r12
            0x48, 0xc7, 0xc0, 0xff, 0xfe, 0xff, 0xff, // mov rax, ~0x100
            0x48, 0xc7, 0xc3, 0xff, 0xff, 0xff, 0xff, // mov rbx, -1
            0x49, 0x83, 0xfc, 0x03, // cmp r12, 3
            0x48, 0x0f, 0x44, 0xd8, // cmove rbx, rax
            0x48, 0x21, 0x5c, 0x24, 0x10, // and [rsp + 16], rbx
            0x48, 0xcf, // iretq
        ];
        machine.mem_mut().write_gpa(isr_frame.raw(), &db_isr);
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + 16,
            &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
        );
        // Helper block at CODE_VA + 0x1000: push r11; popfq; jmp CODE_VA (note: POPF ends block, jmp runs with TF=1!)
        let popf_page = machine
            .mem_mut()
            .map_page(CODE_VA + 0x1000, Perms::KERNEL_RX);
        let mut popf_code = vec![0x41, 0x53, 0x9d, 0xe9]; // push r11; popfq; jmp CODE_VA
        let rel = (CODE_VA.wrapping_sub(CODE_VA + 0x1000 + 8)) as u32;
        popf_code.extend_from_slice(&rel.to_le_bytes());
        machine.mem_mut().write_gpa(popf_page.raw(), &popf_code);

        let warm = machine
            .running()
            .run_chain(10, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(warm.blocks, 10);
        let warmed_links = machine.cpu().chain_link_count();
        let unlinks_before = machine.cpu().chain_unlink_count();
        let written_before = machine.cpu().links_written_count();
        let step_before = machine.cpu().stepping_launch_count();

        machine.context_mut().gpr[reg::R11] = 0x2 | (1 << 8); // TF=1
        machine.context_mut().rip = CODE_VA + 0x1000;
        // Run until 3 #DB traps have fired and returned (r12 == 3 and TF cleared).
        let mut guard = 0;
        while machine.context().gpr[reg::R12] < 3 || (machine.context().rflags & (1 << 8)) != 0 {
            let l = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(l.exit, None);
            guard += 1;
            assert!(guard < 32, "TF loop did not finish");
        }
        assert_eq!(machine.context().gpr[reg::R12], 3);
        assert_eq!(
            machine.cpu().stepping_launch_count(),
            step_before + 3,
            "exactly 3 TF stepping launches (jmp, inc rcx, inc rdx)"
        );
        assert_eq!(
            machine.context().rip,
            CODE_VA + 6,
            "3rd #DB after `inc rdx`"
        );
        assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
        assert_eq!(machine.cpu().links_written_count(), written_before);
        if jit {
            assert_eq!(machine.cpu().chain_link_count(), warmed_links);
        }
        // Resume loop without relinking.
        machine.context_mut().rip = CODE_VA;
        let chained_before = machine.cpu().chained_block_count();
        let resume = machine
            .running()
            .run_chain(20, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(resume.blocks, 20);
        assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
        assert_eq!(machine.cpu().links_written_count(), written_before);
        if jit {
            assert!(machine.cpu().chained_block_count() > chained_before + 10);
        }
        tf_arch.push((
            machine.context().gpr[reg::RCX],
            machine.context().gpr[reg::RDX],
            machine.context().gpr[reg::R12],
        ));
    }
    assert_eq!(tf_arch[0], tf_arch[1]);

    // (d) DR7 armed on an unreached address, and (e) CR0.TS set.
    for arm_ts in [false, true] {
        let mut arch = Vec::new();
        for jit in [true, false] {
            let (mut machine, _, _) = setup_apic_machine(0, &loop_code);
            machine.cpu_mut().set_jit_chaining(jit);
            let warm = machine
                .running()
                .run_chain(10, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(warm.blocks, 10);
            let warmed_links = machine.cpu().chain_link_count();
            let unlinks_before = machine.cpu().chain_unlink_count();
            let written_before = machine.cpu().links_written_count();
            let step_before = machine.cpu().stepping_launch_count();

            if arm_ts {
                machine.context_mut().cr0 |= 1 << 3;
            } else {
                machine.context_mut().dr[0] = DATA_VA; // never reached
                machine.context_mut().dr[7] = 0x1;
            }
            // Step 3 instructions one launch at a time with full CHAIN_QUANTUM
            // fuel (`&|| true` stops run_chain after one dispatcher launch):
            // each launch must retire 1 insn (`inc rcx`, `inc rdx`, `jmp B`)
            // and never chain.
            machine.context_mut().rip = CODE_VA;
            let s1 = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
                .unwrap();
            assert_eq!((s1.blocks, machine.context().rip), (1, CODE_VA + 3));
            let s2 = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
                .unwrap();
            assert_eq!((s2.blocks, machine.context().rip), (1, CODE_VA + 6));
            let s3 = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
                .unwrap();
            assert_eq!((s3.blocks, machine.context().rip), (1, CODE_VA + 8));

            assert_eq!(machine.cpu().stepping_launch_count(), step_before + 3);
            assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
            assert_eq!(machine.cpu().links_written_count(), written_before);
            if jit {
                assert_eq!(machine.cpu().chain_link_count(), warmed_links);
            }

            // Disarm and continue naturally from B (CODE_VA + 8): hits resume
            // without relinking and without linking the stepping `jmp B` into B.
            if arm_ts {
                machine.context_mut().cr0 &= !(1 << 3);
            } else {
                machine.context_mut().dr[7] = 0;
            }
            let chained_before = machine.cpu().chained_block_count();
            let resume = machine
                .running()
                .run_chain(20, &|| false, |_, _| {})
                .unwrap();
            assert_eq!(resume.blocks, 20);
            assert_eq!(machine.cpu().chain_unlink_count(), unlinks_before);
            assert_eq!(machine.cpu().links_written_count(), written_before);
            if jit {
                assert!(machine.cpu().chained_block_count() > chained_before + 10);
            }
            arch.push((
                machine.context().gpr[reg::RCX],
                machine.context().gpr[reg::RDX],
                machine.context().gpr[reg::R9],
            ));
        }
        assert_eq!(arch[0], arch[1]);
    }
}

/// #3863 slice 3: a generation move (code write at `S`) observed by a stepping
/// launch (both RF=1 resume and the instruction after `STI`) still drops every
/// link (`link_drops{code} == 1`), so running `P` executes the new code.
#[test]
fn generation_move_seen_by_stepping_launch_still_drops() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    const S_VA: u64 = CODE_VA + 0x1000;
    const OLD_VAL: u64 = 0x1234_5678_9abc_def0;
    const NEW_VAL: u64 = 0xfeed_dead_beef_cafe;

    let mut p_code = vec![0x48, 0xff, 0xc1, 0xe9]; // inc rcx; jmp S
    p_code.extend_from_slice(&((S_VA - (CODE_VA + 8)) as u32).to_le_bytes());

    let make_s = |val: u64| {
        let mut s = vec![0x48, 0xb8];
        s.extend_from_slice(&val.to_le_bytes());
        s.extend_from_slice(&[0xe6, 0x80]); // out 0x80, al
        s
    };

    for use_sti_shadow in [false, true] {
        let (mut machine, _, _) = setup_apic_machine(0, &p_code);
        let s_frame = machine.mem_mut().map_page(S_VA, Perms::KERNEL_RX);
        machine.mem_mut().write_gpa(s_frame.raw(), &make_s(OLD_VAL));
        let nop_page = machine
            .mem_mut()
            .map_page(CODE_VA + 0x2000, Perms::KERNEL_RX);
        machine.mem_mut().write_gpa(nop_page.raw(), &[0x90, 0x90]); // nop; nop

        // Warm P -> S_old.
        let warm1 = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert!(matches!(
            warm1.exit,
            Some(SoftMachineExit::IoOut { port: 0x80, .. })
        ));
        assert_eq!(machine.context().gpr[reg::RAX], OLD_VAL);
        assert_eq!(machine.cpu().chain_link_count(), 1);
        assert_eq!(machine.cpu().chain_unlink_count(), 0);

        // Overwrite S with S_new (bumps code_epoch).
        machine.mem_mut().write_gpa(s_frame.raw(), &make_s(NEW_VAL));

        // Arrange that the VERY NEXT dispatcher entry is a stepping launch.
        machine.context_mut().rip = CODE_VA + 0x2000;
        if use_sti_shadow {
            machine.context_mut().interrupt_shadow = true;
        } else {
            machine.context_mut().rflags |= 1 << 16; // RF=1
        }
        let stepped = machine
            .running()
            .run_chain(1, &|| false, |_, _| {})
            .unwrap();
        assert_eq!(stepped.blocks, 1);
        assert_eq!(
            machine.cpu().chain_unlink_count(),
            1,
            "stepping launch must not suppress generation-move drop"
        );
        assert_eq!(
            machine
                .cpu()
                .chain_work()
                .link_drops_for(LinkDropCause::Code),
            1
        );
        assert_eq!(machine.cpu().chain_link_count(), 0);

        // Now run P: must reach S_new, not stale S_old.
        machine.context_mut().rip = CODE_VA;
        let after = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert!(matches!(
            after.exit,
            Some(SoftMachineExit::IoOut { port: 0x80, .. })
        ));
        assert_eq!(machine.context().gpr[reg::RAX], NEW_VAL);
    }
}

/// #3863 slice 3: mode key isolates direct links across CPL0 and CPL3.
/// With SMEP off, `P` is user-executable and `S` is supervisor-only; warming
/// `P -> S` at CPL0 must not let CPL3 follow that link into `S` (it takes an
/// exact fetch `#PF` at `S`, matching `set_jit_chaining(false)`), and the mode
/// switch itself drops zero links.
#[test]
fn mode_key_isolates_direct_links_across_cpl0_and_cpl3() {
    const S_VA: u64 = USER_CODE_VA + 0x1000;

    // P at USER_CODE_VA: inc rcx; jmp S_VA
    let mut p_code = vec![0x48, 0xff, 0xc1, 0xe9];
    p_code.extend_from_slice(&((S_VA - (USER_CODE_VA + 8)) as u32).to_le_bytes());
    // S at S_VA (supervisor-only!): mov rax, 0xdead_beef_cafe_babe; out 0x80, al
    let mut s_code = vec![0x48, 0xb8];
    s_code.extend_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
    s_code.extend_from_slice(&[0xe6, 0x80]);

    // #PF handler at ISR_VA: read error code [rsp], saved rip [rsp+8], cr2 in r14, out 0x82, al
    let pf_isr = [
        0x4c, 0x8b, 0x24, 0x24, // mov r12, [rsp] (error code)
        0x4c, 0x8b, 0x6c, 0x24, 0x08, // mov r13, [rsp + 8] (saved rip)
        0x0f, 0x20, 0xd0, // mov rax, cr2
        0x49, 0x89, 0xc6, // mov r14, rax
        0xe6, 0x82, // out 0x82, al
    ];

    let mut results = Vec::new();
    for jit in [true, false] {
        let (mut machine, data_frame, _, _) =
            setup_user_and_kernel_machine(&p_code, &[0x90], &pf_isr);
        machine.cpu_mut().set_jit_chaining(jit);
        // S_VA mapped supervisor-only (Perms::KERNEL_RX).
        let s_frame = machine.mem_mut().map_page(S_VA, Perms::KERNEL_RX);
        machine.mem_mut().write_gpa(s_frame.raw(), &s_code);
        // Vector 14 (#PF) -> ISR_VA.
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + 14 * 16,
            &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
        );

        // Warm P -> S at CPL0 (SMEP is off).
        {
            let ctx = machine.context_mut();
            ctx.cr4 &= !(1 << 20); // SMEP off
            enter_cpl0(ctx, USER_CODE_VA);
            ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        }
        let cpl0 = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        assert!(matches!(
            cpl0.exit,
            Some(SoftMachineExit::IoOut { port: 0x80, .. })
        ));
        assert_eq!(machine.context().gpr[reg::RAX], 0xdead_beef_cafe_babe);
        if jit {
            assert_eq!(machine.cpu().chain_link_count(), 1);
        }

        // Now switch to CPL3 at P without flushing TLB or dropping links.
        {
            let ctx = machine.context_mut();
            ctx.cs = SoftSegment::user_code64(0x23);
            ctx.ss = SoftSegment::user_data(0x1b);
            ctx.set_cpl(3);
            ctx.gpr[reg::RSP] = USER_STACK_VA + 0x800;
            ctx.gpr[reg::RAX] = 0;
            ctx.rip = USER_CODE_VA;
        }
        let mut cpl3_exit = None;
        for _ in 0..8 {
            let l = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            if let Some(exit) = l.exit {
                cpl3_exit = Some(exit);
                break;
            }
        }
        assert!(
            matches!(cpl3_exit, Some(SoftMachineExit::IoOut { port: 0x82, .. })),
            "jit={jit}: CPL3 must take fetch #PF at supervisor S, got {cpl3_exit:?}"
        );
        let expected_err = u64::from(
            carrick_softcpu_x86::PF_ERR_PRESENT
                | carrick_softcpu_x86::PF_ERR_USER
                | carrick_softcpu_x86::PF_ERR_INSTR,
        );
        assert_eq!(machine.context().gpr[reg::R12], expected_err);
        assert_eq!(machine.context().gpr[reg::R13], S_VA);
        assert_eq!(machine.context().gpr[reg::R14], S_VA);
        assert_eq!(
            machine.cpu().chain_unlink_count(),
            0,
            "mode change drops nothing"
        );
        results.push((
            machine.context().gpr[reg::R12],
            machine.context().gpr[reg::R13],
            machine.context().gpr[reg::R14],
            machine.context().gpr[reg::RCX],
        ));
    }
    assert_eq!(results[0], results[1]);
}

/// #3863 slice 3: a pending `chain_site` carries its launch mode key and is
/// refused if an interrupt delivers a CPL0 handler at the exact RIP the CPL3
/// block flowed to.
#[test]
fn pending_chain_site_is_bound_to_its_mode() {
    const X_VA: u64 = USER_CODE_VA + 0x1000;
    const S_VA: u64 = USER_CODE_VA + 0x2000;

    // P at USER_CODE_VA: inc rcx; jmp X_VA
    let mut p_code = vec![0x48, 0xff, 0xc1, 0xe9];
    p_code.extend_from_slice(&((X_VA - (USER_CODE_VA + 8)) as u32).to_le_bytes());

    // X at X_VA (user-executable, also used as CPL0 interrupt handler!):
    // inc rdx; jmp S_VA
    let mut x_code = vec![0x48, 0xff, 0xc2, 0xe9];
    x_code.extend_from_slice(&((S_VA - (X_VA + 8)) as u32).to_le_bytes());

    // S at S_VA (supervisor-only!): mov rax, 0x55aa_55aa_55aa_55aa; out 0x80, al
    let mut s_code = vec![0x48, 0xb8];
    s_code.extend_from_slice(&0x55aa_55aa_55aa_55aau64.to_le_bytes());
    s_code.extend_from_slice(&[0xe6, 0x80]);

    // #PF handler at ISR_VA: mov r12, [rsp]; mov r13, [rsp+8]; out 0x82, al
    let pf_isr = [
        0x4c, 0x8b, 0x24, 0x24, 0x4c, 0x8b, 0x6c, 0x24, 0x08, 0xe6, 0x82,
    ];

    let (mut machine, data_frame, _, _) = setup_user_and_kernel_machine(&p_code, &[0x90], &pf_isr);
    let x_frame = machine.mem_mut().map_page(X_VA, Perms::USER_RX);
    machine.mem_mut().write_gpa(x_frame.raw(), &x_code);
    let s_frame = machine.mem_mut().map_page(S_VA, Perms::KERNEL_RX);
    machine.mem_mut().write_gpa(s_frame.raw(), &s_code);
    // IDT vector CHAIN_VECTOR points directly at X_VA (the exact RIP P flows to!),
    // and vector 14 (#PF) points at ISR_VA.
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + u64::from(CHAIN_VECTOR) * 16,
        &idt_gate64(X_VA, 0x08, 0, 0, true, false),
    );
    machine.mem_mut().write_gpa(
        data_frame.raw() + 0x100 + 14 * 16,
        &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
    );
    {
        let ctx = machine.context_mut();
        ctx.cr4 &= !(1 << 20); // SMEP off so CPL0 can run X_VA
        ctx.rflags |= 1 << 9; // IF=1
        ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &(LAPIC_SVR_ENABLE | 0xff).to_le_bytes());
    }

    // Step 1: run P at CPL3 for 1 block so P exits plainly toward X_VA and
    // leaves a pending CPL3 chain_site with chain_next_rip == X_VA.
    let step_p = machine
        .running()
        .run_chain(1, &|| false, |_, _| {})
        .unwrap();
    assert_eq!((step_p.blocks, step_p.exit), (1, None));
    assert_eq!(machine.context().rip, X_VA);
    assert_eq!(machine.cpu().links_written_count(), 0);

    // Step 2: deliver interrupt CHAIN_VECTOR whose handler is at X_VA (CPL0!).
    assert!(machine.apic_node().inject_interrupt(CHAIN_VECTOR));
    // Run 1 block at X_VA (CPL0): must NOT link P's CPL3 word to X_cpl0!
    let step_x_cpl0 = machine
        .running()
        .run_chain(1, &|| false, |_, _| {})
        .unwrap();
    assert_eq!((step_x_cpl0.blocks, step_x_cpl0.exit), (1, None));
    assert_eq!(machine.context().cpl, 0);
    assert_eq!(
        machine.cpu().links_written_count(),
        0,
        "CPL0 launch at X must not link CPL3 block P's pending chain_site"
    );
    assert_eq!(machine.cpu().chain_link_count(), 0);

    // Let CPL0 finish X -> S so (X, CPL0) -> (S, CPL0) IS linked!
    let step_s_cpl0 = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(matches!(
        step_s_cpl0.exit,
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert_eq!(
        machine.cpu().links_written_count(),
        1,
        "only X_cpl0 -> S_cpl0"
    );

    // Step 3: return to CPL3 and run P again: must reach (X, CPL3) and fault
    // at supervisor S_VA (not follow P -> X_cpl0 -> S_cpl0).
    {
        let ctx = machine.context_mut();
        ctx.cs = SoftSegment::user_code64(0x23);
        ctx.ss = SoftSegment::user_data(0x1b);
        ctx.set_cpl(3);
        ctx.gpr[reg::RSP] = USER_STACK_VA + 0x800;
        ctx.gpr[reg::RAX] = 0;
        ctx.rip = USER_CODE_VA;
    }
    let mut after_exit = None;
    for _ in 0..8 {
        let l = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        if let Some(exit) = l.exit {
            after_exit = Some(exit);
            break;
        }
    }
    assert!(
        matches!(after_exit, Some(SoftMachineExit::IoOut { port: 0x82, .. })),
        "CPL3 P -> X must fault at S, got {after_exit:?}"
    );
    assert_eq!(machine.context().gpr[reg::R13], S_VA);
}

/// #3863 slice 3: when chained block `B` ends in `POPFQ` flipping AC under
/// SMAP, `last_key` is looked up under the launch's captured mode (not live
/// `ctx.tlb_tag_bits`), concluding cleanly with `B`'s exit; the next launch
/// runs under the new mode.
#[test]
fn chained_exit_owner_uses_launch_captured_mode_across_popfq_ac_flip() {
    // A (0x00): inc rcx; jmp B (+0)
    // B (0x05): push r11; popfq (flips AC 0 -> 1, ends block!)
    // C (0x08): mov rax, [rsi]; out 0x80, al (reads user page under AC=1!)
    let code = [
        0x48, 0xff, 0xc1, // inc rcx
        0xeb, 0x00, // jmp B
        0x41, 0x53, // push r11
        0x9d, // popfq
        0x48, 0x8b, 0x06, // mov rax, [rsi]
        0xe6, 0x80, // out 0x80, al
    ];
    let (mut machine, _, _) = setup_apic_machine(0, &code);
    let user_data = machine.mem_mut().map_page(USER_DATA_VA, Perms::USER_RW);
    machine
        .mem_mut()
        .write_gpa(user_data.raw(), &0x1234_5678_9abc_def0u64.to_le_bytes());
    {
        let ctx = machine.context_mut();
        ctx.set_smap_enabled(true);
        ctx.rflags = 0x2; // AC=0
        ctx.gpr[reg::R11] = 0x2 | (1 << 18); // AC=1
        ctx.gpr[reg::RSI] = USER_DATA_VA;
    }

    // Pass 1: warms A -> B (first launch enters A, exits to B, links A -> B on pass 1's second entry).
    let l1 = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(matches!(
        l1.exit,
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert_eq!(machine.context().gpr[reg::RAX], 0x1234_5678_9abc_def0);
    assert_eq!(machine.cpu().chain_link_count(), 1, "A -> B is linked");

    // Pass 2: reset AC=0 and start at A with full fuel so A chains directly
    // into B (`chained == 1`), and B's POPFQ flips AC=1 inside the launch!
    {
        let ctx = machine.context_mut();
        ctx.rflags = 0x2; // AC=0
        ctx.sync_tlb_tag_bits();
        ctx.gpr[reg::RAX] = 0;
        ctx.rip = CODE_VA;
    }
    let chained_before = machine.cpu().chained_block_count();
    let pass2 = machine
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(
        matches!(pass2.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })),
        "pass 2 must conclude B and run C cleanly: {pass2:?}"
    );
    assert_eq!(pass2.blocks, 3, "A -> B (chained) + C (new launch)");
    assert_eq!(
        machine.cpu().chained_block_count(),
        chained_before + 1,
        "A must chain directly into B on pass 2"
    );
    assert_eq!(machine.context().gpr[reg::RAX], 0x1234_5678_9abc_def0);
    assert_ne!(machine.context().rflags & (1 << 18), 0);
}

/// #3863 slice 3 (Invariant M): `STAC`, `CLAC`, `POPFQ` (AC flip), and
/// `MOV CR4` (SMAP toggle) inside a warmed chain with fuel left always end
/// the launch before the successor runs under the new mode key.
#[test]
fn invariant_m_mode_key_cannot_change_inside_a_chained_launch() {
    #[derive(Clone, Copy)]
    enum ModeOp {
        Stac,
        Clac,
        PopfqSetAc,
        PopfqClearAc,
        MovCr4ClearSmap,
        MovCr4SetSmap,
    }
    let cases = [
        (ModeOp::Stac, false, true, true),
        (ModeOp::Clac, true, true, false),
        (ModeOp::PopfqSetAc, false, true, true),
        (ModeOp::PopfqClearAc, true, true, false),
        (ModeOp::MovCr4ClearSmap, false, true, true),
        (ModeOp::MovCr4SetSmap, false, false, false),
    ];
    let pf_isr = [
        0x4c, 0x8b, 0x24, 0x24, // mov r12, [rsp] (err)
        0x4c, 0x8b, 0x6c, 0x24, 0x08, // mov r13, [rsp+8] (rip)
        0xe6, 0x82, // out 0x82, al
    ];

    for (op, init_ac, init_smap, expect_read_ok) in cases {
        // Pre (A): inc rcx; cmp rcx, 4; jb A  (warms and chains 4x before entering B with fuel left!)
        // B: <mode-changing op>
        // C: mov rdx, [rsi]; out 0x80, al
        let mut code = vec![
            0x48, 0xff, 0xc1, // inc rcx
            0x48, 0x83, 0xf9, 0x04, // cmp rcx, 4
            0x72, 0xf7, // jb A (-9)
        ];
        match op {
            ModeOp::Stac => code.extend_from_slice(&[0x0f, 0x01, 0xcb]),
            ModeOp::Clac => code.extend_from_slice(&[0x0f, 0x01, 0xca]),
            ModeOp::PopfqSetAc | ModeOp::PopfqClearAc => {
                code.extend_from_slice(&[0x41, 0x53, 0x9d])
            }
            ModeOp::MovCr4ClearSmap | ModeOp::MovCr4SetSmap => {
                code.extend_from_slice(&[0x0f, 0x22, 0xe0]); // mov cr4, rax
            }
        }
        let c_va = CODE_VA + code.len() as u64;
        // C: test r10, r10; jz skip (+3); read_va: mov rdx, [rsi]; skip: out 0x80, al
        // On pass 0 for POPFQ cases, r10=0 and r11 keeps the SAME AC so B -> C
        // runs cleanly under the unchanged mode (would link B -> C if `!ends_in_popf`
        // were removed); on pass 1, r10=1 and r11 flips AC!
        code.extend_from_slice(&[
            0x4d, 0x85, 0xd2, // test r10, r10
            0x74, 0x03, // jz +3 (skip mov rdx, [rsi])
        ]);
        let read_va = CODE_VA + code.len() as u64;
        code.extend_from_slice(&[
            0x48, 0x8b, 0x16, // mov rdx, [rsi]
            0xe6, 0x80, // out 0x80, al
        ]);

        let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &code);
        machine.mem_mut().write_gpa(isr_frame.raw(), &pf_isr);
        machine.mem_mut().write_gpa(
            data_frame.raw() + 0x100 + 14 * 16,
            &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
        );
        let user_data = machine.mem_mut().map_page(USER_DATA_VA, Perms::USER_RW);
        machine
            .mem_mut()
            .write_gpa(user_data.raw(), &0x0123_4567_89ab_cdefu64.to_le_bytes());

        // Run twice: pass 0 warms A->A and A->B (for POPFQ and MOV CR4, pass 0
        // writes the unchanged AC / CR4 value with r10=0 so no TLB flush drops
        // the warmed A->A / A->B links and any illegal chain tail would link
        // B->C under the original mode); pass 1 runs A chained with fuel left
        // straight into B and flips mode!
        let is_popfq = matches!(op, ModeOp::PopfqSetAc | ModeOp::PopfqClearAc);
        let is_mov_cr4 = matches!(op, ModeOp::MovCr4ClearSmap | ModeOp::MovCr4SetSmap);
        for pass in 0..2 {
            let warm_same_mode = pass == 0 && (is_popfq || is_mov_cr4);
            let ctx = machine.context_mut();
            ctx.set_smap_enabled(init_smap);
            ctx.rflags = if init_ac { 0x2 | (1 << 18) } else { 0x2 };
            ctx.sync_tlb_tag_bits();
            ctx.gpr[reg::RCX] = 0;
            ctx.gpr[reg::RSI] = USER_DATA_VA;
            ctx.gpr[reg::RDX] = 0;
            ctx.gpr[reg::R10] = u64::from(!warm_same_mode);
            ctx.gpr[reg::R11] = if warm_same_mode {
                ctx.rflags
            } else {
                match op {
                    ModeOp::PopfqSetAc => 0x2 | (1 << 18),
                    ModeOp::PopfqClearAc => 0x2,
                    _ => 0,
                }
            };
            ctx.gpr[reg::RAX] = if warm_same_mode && is_mov_cr4 {
                ctx.cr4
            } else {
                match op {
                    ModeOp::MovCr4ClearSmap => ctx.cr4 & !(1 << 21),
                    ModeOp::MovCr4SetSmap => ctx.cr4 | (1 << 21),
                    _ => 0,
                }
            };
            ctx.rip = CODE_VA;
            ctx.gpr[reg::RSP] = STACK_VA + 0x800;

            let dispatches_before = machine.cpu().dispatch_count();
            let chained_before = machine.cpu().chained_block_count();
            let tlb_gen_before = machine.context().tlb_flush_generation();
            let mut final_exit = None;
            if pass == 1 {
                // Single dispatcher launch with full fuel: A chains A->A (3x)->B
                // (5 blocks total: 1 entry + 4 chained) and MUST stop at `c_va`
                // before C runs — including when B is `MOV CR4`!
                let first = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
                    .unwrap();
                assert_eq!(
                    first.blocks, 5,
                    "pass 1 first launch must stop after A (4x) + mode-changing B, before C"
                );
                assert_eq!(first.exit, None);
                assert_eq!(
                    machine.context().rip,
                    c_va,
                    "RIP must stop at C so C runs in a fresh launch under the new mode"
                );
                assert_eq!(
                    machine.cpu().dispatch_count(),
                    dispatches_before + 1,
                    "pass 1 first launch must reach B through the warmed chain in one dispatch"
                );
                assert_eq!(
                    machine.cpu().chained_block_count(),
                    chained_before + 4,
                    "pass 1 first launch must follow 3x A->A plus A->B (4 chained edges)"
                );
                assert_eq!(
                    machine.context().gpr[reg::RDX],
                    0,
                    "C's user read must not execute inside the chained launch"
                );
                if is_mov_cr4 {
                    assert_eq!(
                        (machine.context().cr4 & (1 << 21)) != 0,
                        matches!(op, ModeOp::MovCr4SetSmap),
                        "chained MOV CR4 must toggle CR4.SMAP before returning to dispatcher"
                    );
                    assert_eq!(
                        machine.context().tlb_flush_generation(),
                        tlb_gen_before + 1,
                        "chained MOV CR4 SMAP toggle must flush the TLB"
                    );
                }
            }
            for _ in 0..8 {
                let launch = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                if let Some(exit) = launch.exit {
                    final_exit = Some(exit);
                    break;
                }
            }
            if warm_same_mode {
                assert!(matches!(
                    final_exit,
                    Some(SoftMachineExit::IoOut { port: 0x80, .. })
                ));
                if is_mov_cr4 {
                    assert_eq!(
                        machine.context().tlb_flush_generation(),
                        tlb_gen_before,
                        "pass 0 unchanged MOV CR4 must not flush the TLB before pass 1"
                    );
                }
            } else if expect_read_ok {
                assert!(
                    matches!(final_exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })),
                    "pass {pass}: expected user read success, got {final_exit:?}"
                );
                assert_eq!(machine.context().gpr[reg::RDX], 0x0123_4567_89ab_cdef);
            } else {
                assert!(
                    matches!(final_exit, Some(SoftMachineExit::IoOut { port: 0x82, .. })),
                    "pass {pass}: expected SMAP #PF, got {final_exit:?}"
                );
                assert_eq!(machine.context().gpr[reg::R13], read_va);
            }
            if pass == 1 {
                assert!(
                    machine.cpu().chained_block_count() >= chained_before + 4,
                    "pass 2 must run inside a warmed chain before entering B"
                );
                assert!(
                    machine.cpu().dispatch_count() >= dispatches_before + 2,
                    "C must run in a new launch after mode-changing B"
                );
            }
        }
    }
}

/// #3863 slice 3 (Invariant S): `STI` (IF was 0), `POPFQ` setting TF,
/// `MOV DR7` arming a breakpoint on the next instruction, and `MOV CR0`
/// setting TS, each inside a warmed chain with fuel left, always end the
/// launch so the next instruction runs in a new stepping launch. `LMSW` is
/// unemulated in `SoftMachine` (`UnhandledSensitive`, stopped by the carrier
/// with `SoftStop::Unsupported`), so its case witnesses the real production
/// exit boundary reached through a warmed chain: exact `UnhandledSensitive`
/// exit, exact RIP, untouched CR0, and untouched successor.
#[test]
fn invariant_s_step_bit_cannot_turn_on_inside_a_chained_launch() {
    #[derive(Clone, Copy)]
    enum StepOp {
        Sti,
        PopfqTf,
        MovDr7,
        MovCr0Ts,
        LmswTs,
    }
    let db_or_nm_isr = [
        0x4c, 0x8b, 0x2c, 0x24, // mov r13, [rsp] (saved rip)
        0xe6, 0x82, // out 0x82, al
    ];

    for op in [
        StepOp::Sti,
        StepOp::PopfqTf,
        StepOp::MovDr7,
        StepOp::MovCr0Ts,
        StepOp::LmswTs,
    ] {
        // A: inc rcx; cmp rcx, 4; jb A (warms and chains inside translated code
        //    with fuel left before falling into B!)
        // B: <step-enabling op>
        // C: next instruction (tested for exact trap/interrupt/step boundary,
        //    or untouched state for unemulated LMSW)
        let mut code = vec![
            0x48, 0xff, 0xc1, // inc rcx
            0x48, 0x83, 0xf9, 0x04, // cmp rcx, 4
            0x72, 0xf7, // jb A (-9)
        ];
        let b_va = CODE_VA + code.len() as u64;
        match op {
            StepOp::Sti => code.push(0xfb),
            StepOp::PopfqTf => code.extend_from_slice(&[0x41, 0x53, 0x9d]),
            StepOp::MovDr7 => code.extend_from_slice(&[0x0f, 0x23, 0xf8]), // mov dr7, rax
            StepOp::MovCr0Ts => code.extend_from_slice(&[0x0f, 0x22, 0xc0]), // mov cr0, rax
            StepOp::LmswTs => code.extend_from_slice(&[0x0f, 0x01, 0xf0]), // lmsw ax
        }
        let c_va = CODE_VA + code.len() as u64;
        match op {
            StepOp::Sti => {
                // C: inc r11 (3B, runs under shadow); nop (1B, interrupt delivered BEFORE this); out 0x80
                code.extend_from_slice(&[0x49, 0xff, 0xc3, 0x90, 0xe6, 0x80]);
            }
            StepOp::PopfqTf | StepOp::MovDr7 => {
                // C: inc r11 (3B); inc r12 (3B); out 0x80
                code.extend_from_slice(&[0x49, 0xff, 0xc3, 0x49, 0xff, 0xc4, 0xe6, 0x80]);
            }
            StepOp::MovCr0Ts => {
                // C: movq xmm0, rax (5B -> must raise #NM at c_va); out 0x80
                code.extend_from_slice(&[0x66, 0x48, 0x0f, 0x6e, 0xc0, 0xe6, 0x80]);
            }
            StepOp::LmswTs => {
                // C: inc r11 (3B); movq xmm0, rax (5B); out 0x80 — must remain
                // completely untouched when LMSW stops at UnhandledSensitive.
                code.extend_from_slice(&[
                    0x49, 0xff, 0xc3, 0x66, 0x48, 0x0f, 0x6e, 0xc0, 0xe6, 0x80,
                ]);
            }
        }

        let (mut machine, data_frame, isr_frame) = setup_apic_machine(0, &code);
        machine.mem_mut().write_gpa(isr_frame.raw(), &db_or_nm_isr);
        for vec in [1u64, 7, u64::from(CHAIN_VECTOR)] {
            machine.mem_mut().write_gpa(
                data_frame.raw() + 0x100 + vec * 16,
                &idt_gate64(ISR_VA, 0x08, 0, 0, true, false),
            );
        }

        // Pass 0 warms A->A and A->B (for PopfqTf, pass 0 runs with TF=0 so an
        // illegal POPFQ chain tail would link B->C while non-stepping); Pass 1
        // enters A chained directly into B with full fuel!
        for pass in 0..2 {
            let warm_no_tf = pass == 0 && matches!(op, StepOp::PopfqTf);
            let ctx = machine.context_mut();
            ctx.rflags = 0x2; // IF=0, TF=0
            ctx.interrupt_shadow = false;
            ctx.cr0 &= !(1 << 3);
            let cr0_before = ctx.cr0;
            ctx.dr[0] = c_va;
            ctx.dr[7] = 0;
            ctx.gpr[reg::RCX] = 0;
            ctx.gpr[reg::R11] = 0;
            ctx.gpr[reg::R12] = 0;
            ctx.gpr[reg::R13] = 0;
            ctx.gpr[reg::RSP] = STACK_VA + 0x800;
            ctx.rip = CODE_VA;
            ctx.gpr[reg::R11] = match op {
                StepOp::PopfqTf if warm_no_tf => 0x2,
                StepOp::PopfqTf => 0x2 | (1 << 8),
                _ => 0,
            };
            ctx.gpr[reg::RAX] = match op {
                StepOp::MovDr7 => 0x1,
                StepOp::MovCr0Ts | StepOp::LmswTs => ctx.cr0 | (1 << 3),
                _ => 0,
            };
            if matches!(op, StepOp::Sti) {
                ctx.lapic_mmio_write(LAPIC_SVR_OFFSET, &(LAPIC_SVR_ENABLE | 0xff).to_le_bytes());
                // Clear any ISR bit left by pass 0 before injecting again on pass 1.
                ctx.lapic_mmio_write(carrick_softcpu_x86::LAPIC_EOI_OFFSET, &0u32.to_le_bytes());
                assert!(machine.apic_node().inject_interrupt(CHAIN_VECTOR));
                if pass == 1 {
                    // `inject_interrupt` sets the APIC attention word, which forces
                    // the very next edge to exit once and clear attention while
                    // `IRR[CHAIN_VECTOR]` stays pending (IF=0). Clear that one-shot
                    // attention edge with a 1-block launch, then reset `rcx`/`rip`
                    // so the pass 1 launch chains A(4x) -> B(STI) in one dispatch.
                    let drain = machine.running().run_chain(1, &|| true, |_, _| {}).unwrap();
                    assert_eq!(drain.exit, None);
                    let ctx = machine.context_mut();
                    ctx.gpr[reg::RCX] = 0;
                    ctx.rip = CODE_VA;
                }
            }

            let step_before = machine.cpu().stepping_launch_count();
            let dispatches_before = machine.cpu().dispatch_count();
            let chained_before = machine.cpu().chained_block_count();
            if matches!(op, StepOp::LmswTs) {
                let exit = if pass == 1 {
                    let first = machine
                        .running()
                        .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
                        .unwrap();
                    assert_eq!(
                        first.blocks, 5,
                        "LMSW pass 1 must reach LMSW after A (4x) + B in one chained launch"
                    );
                    assert_eq!(
                        machine.cpu().dispatch_count(),
                        dispatches_before + 1,
                        "LMSW pass 1 must enter B through the warmed chain in one dispatch"
                    );
                    assert_eq!(
                        machine.cpu().chained_block_count(),
                        chained_before + 4,
                        "LMSW pass 1 must follow 3x A->A plus A->B (4 chained edges)"
                    );
                    first.exit
                } else {
                    let mut exit = None;
                    for _ in 0..8 {
                        let launch = machine
                            .running()
                            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                            .unwrap();
                        if launch.exit.is_some() {
                            exit = launch.exit;
                            break;
                        }
                    }
                    exit
                };
                assert_eq!(
                    exit,
                    Some(SoftMachineExit::UnhandledSensitive {
                        rip: b_va,
                        next_rip: c_va,
                        op: carrick_softcpu_x86::SensitiveOp::Lmsw,
                    }),
                    "pass {pass}: LMSW must end the launch at the real UnhandledSensitive exit"
                );
                assert_eq!(
                    machine.context().rip,
                    b_va,
                    "pass {pass}: LMSW exit must leave RIP at the LMSW instruction"
                );
                assert_eq!(
                    machine.context().cr0,
                    cr0_before,
                    "pass {pass}: unemulated LMSW must leave CR0 untouched"
                );
                assert_eq!(machine.context().gpr[reg::RCX], 4);
                assert_eq!(
                    machine.context().gpr[reg::R11],
                    0,
                    "pass {pass}: successor C must remain untouched after LMSW exit"
                );
                assert_eq!(machine.context().gpr[reg::R12], 0);
                assert_eq!(machine.context().gpr[reg::R13], 0);
                assert_eq!(machine.cpu().stepping_launch_count(), step_before);
                continue;
            }
            if pass == 1 {
                let first = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
                    .unwrap();
                assert_eq!(
                    first.blocks, 5,
                    "pass 1 first launch must stop after A (4x) + step-enabling B, before C"
                );
                assert_eq!(first.exit, None);
                assert_eq!(
                    machine.context().rip,
                    c_va,
                    "RIP must stop at C so C runs in a fresh stepping launch"
                );
                assert_eq!(
                    machine.cpu().dispatch_count(),
                    dispatches_before + 1,
                    "pass 1 first launch must reach B through the warmed chain in one dispatch"
                );
                assert_eq!(
                    machine.cpu().chained_block_count(),
                    chained_before + 4,
                    "pass 1 first launch must follow 3x A->A plus A->B (4 chained edges)"
                );
            }
            let mut final_exit = None;
            for _ in 0..8 {
                let launch = machine
                    .running()
                    .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                    .unwrap();
                if let Some(exit) = launch.exit {
                    final_exit = Some(exit);
                    break;
                }
            }
            if warm_no_tf {
                assert!(matches!(
                    final_exit,
                    Some(SoftMachineExit::IoOut { port: 0x80, .. })
                ));
                continue;
            }
            assert!(
                matches!(final_exit, Some(SoftMachineExit::IoOut { port: 0x82, .. })),
                "pass {pass}: expected handler exit 0x82, got {final_exit:?}"
            );
            match op {
                StepOp::Sti => {
                    assert_eq!(machine.context().gpr[reg::R11], 1, "shadow insn ran");
                    assert_eq!(
                        machine.context().gpr[reg::R13],
                        c_va + 3,
                        "irq right after shadow insn"
                    );
                    assert_eq!(machine.cpu().stepping_launch_count(), step_before + 1);
                }
                StepOp::PopfqTf => {
                    assert_eq!(machine.context().gpr[reg::R11], (0x2 | (1 << 8)) + 1);
                    assert_eq!(
                        machine.context().gpr[reg::R12],
                        0,
                        "#DB fired before second insn"
                    );
                    assert_eq!(machine.context().gpr[reg::R13], c_va + 3);
                    assert_eq!(machine.cpu().stepping_launch_count(), step_before + 1);
                }
                StepOp::MovDr7 => {
                    assert_eq!(machine.context().gpr[reg::R11], 0, "pre-fetch #DB before C");
                    assert_eq!(machine.context().gpr[reg::R13], c_va);
                }
                StepOp::MovCr0Ts => {
                    assert_eq!(
                        machine.context().gpr[reg::R13],
                        c_va,
                        "#NM at exact SSE insn"
                    );
                    // 1 stepping launch for `movq xmm0, rax` (#NM) + 2 single-insn
                    // launches inside the #NM ISR while CR0.TS remains set.
                    assert_eq!(machine.cpu().stepping_launch_count(), step_before + 3);
                }
                StepOp::LmswTs => unreachable!(),
            }
            if pass == 1 {
                assert!(
                    machine.cpu().chained_block_count() >= chained_before + 4,
                    "pass 2 must run inside a warmed chain before entering B"
                );
                assert!(
                    machine.cpu().dispatch_count() >= dispatches_before + 2,
                    "C must run in a new launch after B"
                );
            }
        }
    }
}

/// #3863 slice 3: changing `max_block_insns` or `max_block_span` between
/// launches drops links with `LinkDropCause::Limits` and preserves exact output.
#[test]
fn limits_change_drops_links_and_attributes_limits_cause() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    let mut machine = spinning_machine();
    let warm = |m: &mut SoftMachine<ApicTestMemory>| {
        let l = m.running().run_chain(10, &|| false, |_, _| {}).unwrap();
        assert_eq!((l.blocks, l.exit), (10, None));
        assert_eq!(m.cpu().chain_link_count(), 1);
    };
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 0);

    machine.cpu_mut().max_block_insns = 16;
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 1);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Limits),
        1
    );

    machine.cpu_mut().max_block_span = 1024;
    warm(&mut machine);
    assert_eq!(machine.cpu().chain_unlink_count(), 2);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Limits),
        2
    );
    assert_eq!(machine.context().gpr[reg::RCX], 30);
}

/// #3863 slice 3: chaining-off drops once (`link_drops{off} == 1`) and stays
/// off for both `set_jit_chaining(false)` and a domain whose code epoch
/// saturates to `0` through two real guest code writes from the sealed
/// `ExtentTable::new_near_code_epoch_saturation()` boundary.
#[test]
fn chaining_off_drops_once_and_stays_off_for_toggle_and_epoch_saturation() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    // Part A: `set_jit_chaining(false)` between launches.
    let mut machine = spinning_machine();
    let warm = machine
        .running()
        .run_chain(16, &|| false, |_, _| {})
        .unwrap();
    assert_eq!((warm.blocks, warm.exit), (16, None));
    assert_eq!(machine.cpu().chain_link_count(), 1);
    assert_eq!(machine.cpu().chain_unlink_count(), 0);
    let written_after_warm = machine.cpu().links_written_count();

    machine.cpu_mut().set_jit_chaining(false);
    // Next entry drops once (`Bound -> Unbound`), runs unchained, writes no link.
    let chained_before_off = machine.cpu().chained_block_count();
    let off1 = machine
        .running()
        .run_chain(10, &|| false, |_, _| {})
        .unwrap();
    assert_eq!((off1.blocks, off1.exit), (10, None));
    assert_eq!(machine.cpu().chain_link_count(), 0);
    assert_eq!(machine.cpu().chain_unlink_count(), 1);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Off),
        1
    );
    assert_eq!(machine.cpu().links_written_count(), written_after_warm);
    assert_eq!(machine.cpu().chained_block_count(), chained_before_off);

    // Later entries while off drop nothing, write no link, and stay exact.
    for _ in 0..3 {
        let off_n = machine
            .running()
            .run_chain(8, &|| false, |_, _| {})
            .unwrap();
        assert_eq!((off_n.blocks, off_n.exit), (8, None));
        assert_eq!(machine.cpu().chain_unlink_count(), 1);
        assert_eq!(
            machine
                .cpu()
                .chain_work()
                .link_drops_for(LinkDropCause::Off),
            1
        );
        assert_eq!(machine.cpu().links_written_count(), written_after_warm);
        assert_eq!(machine.cpu().chained_block_count(), chained_before_off);
    }
    assert_eq!(machine.context().gpr[reg::RCX], 16 + 10 + 24);

    // Re-enable chaining: links are rewritten and chaining resumes.
    machine.cpu_mut().set_jit_chaining(true);
    let resumed = machine
        .running()
        .run_chain(16, &|| false, |_, _| {})
        .unwrap();
    assert_eq!((resumed.blocks, resumed.exit), (16, None));
    assert_eq!(machine.cpu().chain_link_count(), 1);
    assert!(machine.cpu().links_written_count() > written_after_warm);
    assert!(machine.cpu().chained_block_count() > chained_before_off + 10);
    assert_eq!(machine.context().gpr[reg::RCX], 16 + 10 + 24 + 16);

    // Part B: code-epoch saturation via real guest code writes.
    // Start a fresh domain two bumps below saturation (`u64::MAX - 1`).
    const S_VA: u64 = CODE_VA + 0x1000;
    const VAL_0: u32 = 0x1111_2222;
    const VAL_1: u32 = 0x3333_4444;
    const VAL_2: u32 = 0x5555_6666;
    const VAL_3: u32 = 0x7777_8888;

    // P at CODE_VA (single block, no internal branch):
    //   mov dword [r11], r12d; jmp S_VA
    // When r11 points to scratch data (DATA_VA + 0x500), no code page is
    // touched; when r11 == S_VA + 1, a real guest store instruction writes
    // into S's `mov eax, imm32` through the production commit_guest_write path.
    let mut p_code = vec![
        0x45, 0x89, 0x23, // mov dword [r11], r12d
        0xe9, // jmp S_VA
    ];
    let rel = (S_VA - (CODE_VA + p_code.len() as u64 + 4)) as u32;
    p_code.extend_from_slice(&rel.to_le_bytes());

    // S at S_VA (writable + executable):
    //   mov eax, VAL_0; inc rcx; cmp rcx, r8; jne P; out 0x80, al
    let mut s_code = vec![0xb8];
    s_code.extend_from_slice(&VAL_0.to_le_bytes());
    s_code.extend_from_slice(&[0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85]);
    let back = (CODE_VA.wrapping_sub(S_VA + s_code.len() as u64 + 4)) as u32;
    s_code.extend_from_slice(&back.to_le_bytes());
    s_code.extend_from_slice(&[0xe6, 0x80]);

    let mut mem =
        ApicTestMemory::with_extent_table(ExtentTable::new_near_code_epoch_saturation().unwrap());
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    mem.write_gpa(code_frame.raw(), &p_code);
    let data_frame = mem.map_page(DATA_VA, Perms::KERNEL_RW);
    let _stack_frame = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    let s_frame = mem.map_page(
        S_VA,
        Perms {
            writable: true,
            executable: true,
            user: false,
        },
    );
    mem.write_gpa(s_frame.raw(), &s_code);
    let gdt = [0u64, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
    let gdt_bytes: Vec<u8> = gdt.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.write_gpa(data_frame.raw(), &gdt_bytes);

    let cpuid = Box::new(GuestCpuidView::default());
    let mut sat = SoftMachine::new(mem, cpuid).unwrap();
    {
        let ctx = sat.context_mut();
        ctx.cr3 = PML4_GPA;
        ctx.gdtr = DescriptorTablePtr::new((gdt_bytes.len() - 1) as u16, DATA_VA);
        ctx.idtr = DescriptorTablePtr::new(0x0fff, DATA_VA + 0x100);
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::R11] = DATA_VA + 0x500; // scratch data slot
        enter_cpl0(ctx, CODE_VA);
    }
    assert_eq!(sat.context().code_epoch(), u64::MAX - 1);

    // Warm links at epoch u64::MAX - 1 (r11 -> scratch data: no code write).
    sat.context_mut().gpr[reg::R8] = 4;
    let l0 = sat
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(matches!(
        l0.exit,
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert_eq!(sat.context().gpr[reg::RAX], u64::from(VAL_0));
    assert!(sat.cpu().chain_link_count() >= 2);
    assert_eq!(sat.cpu().chain_unlink_count(), 0);

    // Real guest code write #1: carries epoch u64::MAX - 1 -> u64::MAX (code drop),
    // and re-warms links under u64::MAX.
    {
        let ctx = sat.context_mut();
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
        ctx.gpr[reg::R11] = S_VA + 1;
        ctx.gpr[reg::R12] = u64::from(VAL_1);
    }
    let w1_p = sat.running().run_chain(1, &|| false, |_, _| {}).unwrap();
    assert_eq!(w1_p.blocks, 1);
    assert_eq!(sat.context().code_epoch(), u64::MAX);
    sat.context_mut().gpr[reg::R11] = DATA_VA + 0x500;
    let l1 = sat
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(matches!(
        l1.exit,
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert_eq!(sat.context().gpr[reg::RAX], u64::from(VAL_1));
    assert_eq!(
        sat.cpu().chain_work().link_drops_for(LinkDropCause::Code),
        1
    );
    assert_eq!(sat.cpu().chain_work().link_drops_for(LinkDropCause::Off), 0);
    assert!(
        sat.cpu().chain_link_count() >= 2,
        "links re-warmed at u64::MAX"
    );

    // Real guest code write #2: carries epoch u64::MAX -> 0 (SATURATED!).
    {
        let ctx = sat.context_mut();
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
        ctx.gpr[reg::R11] = S_VA + 1;
        ctx.gpr[reg::R12] = u64::from(VAL_2);
    }
    let w2_p = sat.running().run_chain(1, &|| false, |_, _| {}).unwrap();
    assert_eq!(w2_p.blocks, 1);
    assert_eq!(sat.context().code_epoch(), 0, "epoch saturated to 0");
    sat.context_mut().gpr[reg::R11] = DATA_VA + 0x500;
    let written_at_sat = sat.cpu().links_written_count();
    let chained_at_sat = sat.cpu().chained_block_count();
    let l2 = sat
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(matches!(
        l2.exit,
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert_eq!(sat.context().gpr[reg::RAX], u64::from(VAL_2));
    assert_eq!(sat.cpu().chain_link_count(), 0);
    assert_eq!(
        sat.cpu().chain_work().link_drops_for(LinkDropCause::Off),
        1,
        "saturation drops once as LinkDropCause::Off"
    );
    assert_eq!(sat.cpu().links_written_count(), written_at_sat);
    assert_eq!(sat.cpu().chained_block_count(), chained_at_sat);

    // Later entries while saturated drop nothing, write no link, and still
    // observe a 3rd real guest code write cleanly.
    {
        let ctx = sat.context_mut();
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
        ctx.gpr[reg::R11] = S_VA + 1;
        ctx.gpr[reg::R12] = u64::from(VAL_3);
    }
    let w3_p = sat.running().run_chain(1, &|| false, |_, _| {}).unwrap();
    assert_eq!(w3_p.blocks, 1);
    sat.context_mut().gpr[reg::R11] = DATA_VA + 0x500;
    let l3 = sat
        .running()
        .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
        .unwrap();
    assert!(matches!(
        l3.exit,
        Some(SoftMachineExit::IoOut { port: 0x80, .. })
    ));
    assert_eq!(sat.context().gpr[reg::RAX], u64::from(VAL_3));
    assert_eq!(
        sat.cpu().chain_work().link_drops_for(LinkDropCause::Off),
        1,
        "later entries while saturated must not re-count Off drop"
    );
    assert_eq!(sat.cpu().links_written_count(), written_at_sat);
    assert_eq!(sat.cpu().chained_block_count(), chained_at_sat);
}

/// CPUID wrapper that advertises `PCID` (`CPUID.01H:ECX[17] = 1`) so production
/// `MOV CR4` admits `CR4.PCIDE = 1` per Intel SDM Vol. 3A §4.10.1.
struct PcidCpuid(GuestCpuidView);

impl carrick_softcpu_x86::CpuidAuthority for PcidCpuid {
    fn cpuid(&self, leaf: u32, subleaf: u32) -> carrick_softcpu_x86::CpuidRegs {
        let mut out = self.0.cpuid(leaf, subleaf);
        if leaf == 1 {
            out.ecx |= 1 << 17;
        }
        out
    }

    fn max_phy_addr(&self) -> u8 {
        self.0.max_phy_addr()
    }
}

/// #4036 (narrow `INVLPG` on x86 soft CPU): executing `INVLPG` on a data-only
/// VA must drop ZERO chained code links (`link_drops{tlb} == 0`) while still
/// evicting that data page from `SoftTlb` so remapped data bytes are observed;
/// conversely, `INVLPG` on a remapped 4 KiB code page MUST invalidate chained
/// links (`link_drops{tlb} >= 1`) and execute the new code.
#[test]
fn invlpg_data_page_drops_zero_links_while_code_page_invalidates() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    const TARGET_VA: u64 = CODE_VA + 0x1000;
    const VAL_OLD: u64 = 0x1122_3344_5566_7788;
    const VAL_NEW: u64 = 0x99aa_bbcc_ddee_ff00;

    // Loop at CODE_VA:
    //   +0x00: invlpg [rdi]           ; 0f 01 3f (3B)
    //   +0x03: mov rax, [rdi]         ; 48 8b 07 (3B)
    //   +0x06: jmp TARGET_VA          ; e9 <rel32> (5B) -> next rip = CODE_VA + 11
    let mut code_a = vec![0x0f, 0x01, 0x3f, 0x48, 0x8b, 0x07, 0xe9];
    let rel_to_target = (TARGET_VA.wrapping_sub(CODE_VA + 11)) as u32;
    code_a.extend_from_slice(&rel_to_target.to_le_bytes());

    // Helper building TARGET_VA body:
    //   mov rbx, imm64                ; 48 bb <imm64> (10B)
    //   inc rcx                       ; 48 ff c1 (3B)
    //   cmp rcx, r8                   ; 4c 39 c1 (3B)
    //   jne CODE_VA                   ; 0f 85 <rel32> (6B)
    //   out 0x80, al                  ; e6 80 (2B)
    let make_target = |tag: u64| {
        let mut body = vec![0x48, 0xbb];
        body.extend_from_slice(&tag.to_le_bytes());
        body.extend_from_slice(&[0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85]);
        let back = (CODE_VA.wrapping_sub(TARGET_VA + body.len() as u64 + 4)) as u32;
        body.extend_from_slice(&back.to_le_bytes());
        body.extend_from_slice(&[0xe6, 0x80]);
        body
    };

    let (mut machine, data_frame_1, _) = setup_apic_machine(0, &code_a);
    let target_frame_1 = machine.mem_mut().map_page(TARGET_VA, Perms::KERNEL_RX);
    machine
        .mem_mut()
        .write_gpa(target_frame_1.raw(), &make_target(VAL_OLD));
    let target_frame_2 = machine.mem_mut().alloc_frame();
    machine
        .mem_mut()
        .write_gpa(target_frame_2.raw(), &make_target(VAL_NEW));
    let data_frame_2 = machine.mem_mut().alloc_frame();
    machine.mem_mut().write_u64(data_frame_1.raw(), 0xdead_0001);
    machine.mem_mut().write_u64(data_frame_2.raw(), 0xbeef_0002);

    // Phase 1: warm chain + run 20 iterations with `invlpg [DATA_VA]`.
    {
        let ctx = machine.context_mut();
        ctx.gpr[reg::RDI] = DATA_VA;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 20;
    }
    for _ in 0..64 {
        let step = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
            break;
        }
    }
    assert_eq!(machine.context().gpr[reg::RCX], 20);
    assert_eq!(machine.context().gpr[reg::RAX], 0xdead_0001);
    assert_eq!(machine.context().gpr[reg::RBX], VAL_OLD);
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb),
        0,
        "#4036: data-page INVLPG must drop zero code chain links"
    );

    // Phase 2: remap DATA_VA -> data_frame_2, run again (guest executes `invlpg [DATA_VA]`).
    // Must observe fresh data without dropping any code links.
    machine
        .mem_mut()
        .map_va_to_frame(DATA_VA, data_frame_2, Perms::KERNEL_RW);
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
    }
    for _ in 0..32 {
        let step = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
            break;
        }
    }
    assert_eq!(
        machine.context().gpr[reg::RAX],
        0xbeef_0002,
        "data-page INVLPG must still evict the remapped data page from SoftTlb"
    );
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb),
        0,
        "#4036: remapped data-page INVLPG must still drop zero code chain links"
    );

    // Phase 3 (negative): remap executable TARGET_VA -> target_frame_2 and issue
    // `invlpg [TARGET_VA]` from guest code (`rdi = TARGET_VA`). Must drop links
    // (`link_drops{tlb} >= 1`) and execute VAL_NEW, never stale VAL_OLD!
    machine
        .mem_mut()
        .map_va_to_frame(TARGET_VA, target_frame_2, Perms::KERNEL_RX);
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RDI] = TARGET_VA;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 2;
    }
    for _ in 0..16 {
        let step = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
            break;
        }
    }
    assert_eq!(
        machine.context().gpr[reg::RBX],
        VAL_NEW,
        "code-page INVLPG must invalidate chained block and execute new target"
    );
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb)
            >= 1,
        "code-page INVLPG must attribute at least one TLB link drop"
    );
}

/// #4038 (multi-regime PCID `SoftTlb` + `RegimeChainState` on x86 soft CPU):
/// with `CR4.PCIDE = 1`, toggling `MOV CR3` (`NOFLUSH = 1`, bit 63) between
/// PCID 1 and PCID 2 must drop ZERO links (`link_drops{tlb} == 0`,
/// `link_drops{identity} == 0`) while keeping same-VA translations strictly
/// isolated across PCIDs; `MOV CR3` with `NOFLUSH = 0` must flush the target
/// PCID without disturbing the other PCID.
#[test]
fn pcid_noflush_cr3_switches_drop_zero_links_and_isolate_same_va() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    const WORK_VA: u64 = CODE_VA + 0x1000;
    const CR4_PCIDE: u64 = 1 << 17;
    const CR3_NOFLUSH: u64 = 1 << 63;
    const TAG_A: u64 = 0xaaaa_1111_0000_0001;
    const TAG_B: u64 = 0xbbbb_2222_0000_0002;
    const TAG_A2: u64 = 0xaaaa_9999_0000_0003;

    // Trampoline at CODE_VA (shared across both roots):
    //   +0x00: mov cr3, r9       ; 41 0f 22 d9 (4B) -> switch to PCID 1
    //   +0x04: call WORK_VA      ; e8 <rel32>  (5B) -> next rip = CODE_VA + 9
    //   +0x09: mov r11, rax      ; 49 89 c3    (3B) -> save PCID 1 code tag
    //   +0x0c: mov r12, [rsi]    ; 4c 8b 26    (3B) -> read PCID 1 DATA_VA
    //   +0x0f: mov cr3, r10      ; 41 0f 22 da (4B) -> switch to PCID 2
    //   +0x13: call WORK_VA      ; e8 <rel32>  (5B) -> next rip = CODE_VA + 24
    //   +0x18: mov r13, rax      ; 49 89 c5    (3B) -> save PCID 2 code tag
    //   +0x1b: mov r14, [rsi]    ; 4c 8b 36    (3B) -> read PCID 2 DATA_VA
    //   +0x1e: inc rcx           ; 48 ff c1    (3B)
    //   +0x21: cmp rcx, r8       ; 4c 39 c1    (3B)
    //   +0x24: jne CODE_VA       ; 0f 85 <rel32> (6B)
    //   +0x2a: out 0x80, al      ; e6 80       (2B)
    let mut tramp = Vec::new();
    tramp.extend_from_slice(&[0x41, 0x0f, 0x22, 0xd9]); // mov cr3, r9
    tramp.push(0xe8);
    tramp.extend_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 9)) as u32).to_le_bytes());
    tramp.extend_from_slice(&[0x49, 0x89, 0xc3, 0x4c, 0x8b, 0x26]);
    tramp.extend_from_slice(&[0x41, 0x0f, 0x22, 0xda]); // mov cr3, r10
    tramp.push(0xe8);
    tramp.extend_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 24)) as u32).to_le_bytes());
    tramp.extend_from_slice(&[0x49, 0x89, 0xc5, 0x4c, 0x8b, 0x36]);
    tramp.extend_from_slice(&[0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85]);
    let back = (CODE_VA.wrapping_sub(CODE_VA + tramp.len() as u64 + 4)) as u32;
    tramp.extend_from_slice(&back.to_le_bytes());
    tramp.extend_from_slice(&[0xe6, 0x80]);

    // WORK_VA routine: `mov rax, tag; jmp .+2; ret` (has an internal chain edge!)
    let make_work = |tag: u64| {
        let mut w = vec![0x48, 0xb8];
        w.extend_from_slice(&tag.to_le_bytes());
        w.extend_from_slice(&[0xeb, 0x00, 0xc3]); // jmp +0; ret
        w
    };

    let mut mem = ApicTestMemory::new();
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    let data_a = mem.map_page(DATA_VA, Perms::KERNEL_RW);
    let _stack = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    let work_a = mem.map_page(WORK_VA, Perms::KERNEL_RX);
    let work_a2 = mem.alloc_frame();
    mem.write_gpa(code_frame.raw(), &tramp);
    mem.write_gpa(work_a.raw(), &make_work(TAG_A));
    mem.write_gpa(work_a2.raw(), &make_work(TAG_A2));
    mem.write_u64(data_a.raw(), 0x1111_0000_aaaa_0001);

    // Alternate root B (PCID 2): same trampoline & stack, distinct WORK_VA and DATA_VA!
    let work_b = mem.alloc_frame();
    mem.write_gpa(work_b.raw(), &make_work(TAG_B));
    let data_b = mem.alloc_frame();
    mem.write_u64(data_b.raw(), 0x2222_0000_bbbb_0002);
    let pml4_b = install_alt_root_sharing_code_va(&mut mem, code_frame, work_b);
    // Point pml4_b's DATA_VA PTE to data_b.
    let pdpt_b = mem.read_u64(pml4_b.raw() + 256 * 8) & SOFT_TLB_PAGE_MASK;
    let pd_b = mem.read_u64(pdpt_b) & SOFT_TLB_PAGE_MASK;
    let pt_b = mem.read_u64(pd_b) & SOFT_TLB_PAGE_MASK;
    let data_idx = ((DATA_VA >> 12) & 0x1ff) * 8;
    mem.write_u64(pt_b + data_idx, data_b.raw() | PTE_P | PTE_W | PTE_NX);

    let mut machine =
        SoftMachine::new(mem, Box::new(PcidCpuid(GuestCpuidView::default()))).unwrap();
    {
        let ctx = machine.context_mut();
        ctx.cr3 = PML4_GPA; // PCID 0 initially so CR4.PCIDE 0->1 is legal per SDM §4.10.1
        ctx.cr4 |= CR4_PCIDE;
        enter_cpl0(ctx, CODE_VA);
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RSI] = DATA_VA;
        ctx.gpr[reg::R9] = CR3_NOFLUSH | PML4_GPA | 1; // PCID 1, NOFLUSH=1
        ctx.gpr[reg::R10] = CR3_NOFLUSH | pml4_b.raw() | 2; // PCID 2, NOFLUSH=1
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 30;
    }

    for _ in 0..256 {
        let step = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
            break;
        }
    }
    assert_eq!(machine.context().gpr[reg::RCX], 30);
    assert_eq!(
        machine.context().gpr[reg::R11],
        TAG_A,
        "PCID 1 must execute root A's WORK_VA"
    );
    assert_eq!(
        machine.context().gpr[reg::R12],
        0x1111_0000_aaaa_0001,
        "PCID 1 must read root A's DATA_VA"
    );
    assert_eq!(
        machine.context().gpr[reg::R13],
        TAG_B,
        "PCID 2 must execute root B's WORK_VA without aliasing PCID 1"
    );
    assert_eq!(
        machine.context().gpr[reg::R14],
        0x2222_0000_bbbb_0002,
        "PCID 2 must read root B's DATA_VA without aliasing PCID 1"
    );
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb),
        0,
        "#4038: CR4.PCIDE=1 NOFLUSH=1 CR3 switches must drop zero TLB links"
    );
    assert_eq!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Identity),
        0,
        "#4038: pooled PCID 1 <-> PCID 2 switches must drop zero identity links"
    );

    // Negative check: remap PCID 1's WORK_VA -> pre-populated work_a2 (without
    // touching code_epoch!) and switch with NOFLUSH=0 for PCID 1 (keeping
    // NOFLUSH=1 for PCID 2). PCID 1 must observe TAG_A2 and drop with
    // LinkDropCause::Tlb, while PCID 2 keeps TAG_B cleanly.
    let code_epoch_before = machine.context().code_epoch();
    machine
        .mem_mut()
        .map_va_to_frame(WORK_VA, work_a2, Perms::KERNEL_RX);
    assert_eq!(
        machine.context().code_epoch(),
        code_epoch_before,
        "PTE remap alone must not bump code_epoch so NOFLUSH=0 is solely responsible"
    );
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA;
        ctx.gpr[reg::R9] = PML4_GPA | 1; // NOFLUSH=0 -> flushes PCID 1!
        ctx.gpr[reg::R10] = CR3_NOFLUSH | pml4_b.raw() | 2;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 1;
    }
    for _ in 0..32 {
        let step = machine
            .running()
            .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
            .unwrap();
        if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
            break;
        }
    }
    assert_eq!(
        machine.context().gpr[reg::R11],
        TAG_A2,
        "NOFLUSH=0 CR3 load for PCID 1 must invalidate PCID 1's old WORK_VA"
    );
    assert_eq!(
        machine.context().gpr[reg::R13],
        TAG_B,
        "PCID 2 must remain isolated and intact"
    );
    assert!(
        machine.cpu().chained_block_count() > 0,
        "Phase 1 must actually execute chained blocks across PCID switches: work={:?} links={}",
        machine.cpu().chain_work(),
        machine.cpu().chain_link_count()
    );
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb)
            >= 1,
        "NOFLUSH=0 CR3 load must drop PCID 1's links: work={:?} links={} chained={}",
        machine.cpu().chain_work(),
        machine.cpu().chain_link_count(),
        machine.cpu().chained_block_count()
    );
}

/// #4036 + #4038 production-entry witness on x86 soft CPU:
/// 1. Self-modifying code through a pre-warmed aliased RW mapping
///    (`ALIAS_RW_VA != WORK_VA`, same physical frame) mapped RX in BOTH PCID 1
///    and PCID 2 must invalidate translated code and chain links in BOTH PCID 1
///    and PCID 2 (switched with `NOFLUSH=1`), executing `TAG_SMC` in both.
/// 2. Narrow `INVLPG WORK_VA` issued from PCID 1 ONLY on a shared code page
///    mapped in both PCID 1 and PCID 2 must invalidate BOTH PCID 1 and PCID 2
///    so neither runs stale code.
#[test]
fn smc_aliased_mapping_and_shared_code_invlpg_invalidate_across_pcids() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    struct PcidCpuid(GuestCpuidView);
    impl carrick_softcpu_x86::CpuidAuthority for PcidCpuid {
        fn cpuid(&self, leaf: u32, subleaf: u32) -> carrick_softcpu_x86::CpuidRegs {
            let mut out = self.0.cpuid(leaf, subleaf);
            if leaf == 1 {
                out.ecx |= 1 << 17;
            }
            out
        }
        fn max_phy_addr(&self) -> u8 {
            self.0.max_phy_addr()
        }
        fn tsc_hz(&self) -> u64 {
            self.0.tsc_hz()
        }
        fn apic_id(&self) -> u8 {
            self.0.apic_id()
        }
    }

    const CR4_PCIDE: u64 = 1 << 17;
    const CR3_NOFLUSH: u64 = 1 << 63;
    const WORK_VA: u64 = CODE_VA + 0x1000;
    const ALIAS_RW_VA: u64 = 0xffff_8000_0006_0000;
    const TAG_OLD: u64 = 0x1122_3344_5566_7788;
    const TAG_SMC: u64 = 0x99aa_bbcc_ddee_ff01;
    const TAG_REMAPPED: u64 = 0xfeed_face_cafe_beef;

    let make_work = |tag: u64| {
        let mut w = vec![0x48, 0xb8]; // mov rax, imm64
        w.extend_from_slice(&tag.to_le_bytes());
        w.extend_from_slice(&[0xeb, 0x00, 0xc3]); // jmp +0; ret
        w
    };

    // Phase 1 trampoline at CODE_VA:
    //   +0x00: mov [rdi + 0x100], rdx ; 48 89 97 00 01 00 00 (7B) pre-warm ALIAS_RW_VA in SoftTlb.write!
    //   +0x07: mov cr3, r9            ; 41 0f 22 d9 (4B) -> PCID 1 (NOFLUSH=1)
    //   +0x0b: call WORK_VA           ; e8 <rel32>  (5B) -> next = +0x10
    //   +0x10: mov r11, rax           ; 49 89 c3    (3B)
    //   +0x13: mov cr3, r10           ; 41 0f 22 da (4B) -> PCID 2 (NOFLUSH=1)
    //   +0x17: call WORK_VA           ; e8 <rel32>  (5B) -> next = +0x1c
    //   +0x1c: mov r12, rax           ; 49 89 c4    (3B)
    //   +0x1f: inc rcx                ; 48 ff c1    (3B)
    //   +0x22: cmp rcx, r8            ; 4c 39 c1    (3B)
    //   +0x25: jne +0x07              ; 0f 85 <rel32> (6B) -> loop PCID switches without re-writing alias
    //   +0x2b: out 0x80, al           ; e6 80       (2B)
    //
    // Phase 2 (SMC via aliased RW mapping at CODE_VA + 0x40):
    //   +0x40: mov cr3, r9            ; 41 0f 22 d9 (4B) -> PCID 1 (NOFLUSH=1)
    //   +0x44: mov [rdi + 2], rsi     ; 48 89 77 02 (4B) -> patch TAG_SMC into shared code frame via ALIAS_RW_VA!
    //   +0x48: call WORK_VA           ; e8 <rel32>  (5B) -> next = +0x4d
    //   +0x4d: mov r11, rax           ; 49 89 c3    (3B)
    //   +0x50: mov cr3, r10           ; 41 0f 22 da (4B) -> PCID 2 (NOFLUSH=1)
    //   +0x54: call WORK_VA           ; e8 <rel32>  (5B) -> next = +0x59
    //   +0x59: mov r12, rax           ; 49 89 c4    (3B)
    //   +0x5c: out 0x80, al           ; e6 80       (2B)
    //
    // Phase 3 (narrow INVLPG on shared WORK_VA in PCID 1 ONLY at CODE_VA + 0x80):
    //   +0x80: mov cr3, r9            ; 41 0f 22 d9 (4B) -> PCID 1 (NOFLUSH=1)
    //   +0x84: invlpg [rdi]           ; 0f 01 3f    (3B) -> narrow INVLPG WORK_VA in PCID 1
    //   +0x87: call WORK_VA           ; e8 <rel32>  (5B) -> next = +0x8c
    //   +0x8c: mov r11, rax           ; 49 89 c3    (3B)
    //   +0x8f: mov cr3, r10           ; 41 0f 22 da (4B) -> PCID 2 (NOFLUSH=1)
    //   +0x93: call WORK_VA           ; e8 <rel32>  (5B) -> next = +0x98
    //   +0x98: mov r12, rax           ; 49 89 c4    (3B)
    //   +0x9b: out 0x80, al           ; e6 80       (2B)
    let mut code = vec![0x90u8; 0xc0];
    // Phase 1
    let mut p = 0usize;
    // +0x00: mov cr3, r9 (4B, enter PCID 1 first)
    // +0x04: mov [rdi + 0x100], rdx (7B, pre-warm ALIAS_RW_VA in PCID 1's SoftTlb.write!)
    // +0x0b: mov cr3, r9 (4B, loop start); call WORK_VA (5B -> next +0x14)
    let p1 = [
        0x41u8, 0x0f, 0x22, 0xd9, 0x48, 0x89, 0x97, 0x00, 0x01, 0x00, 0x00, 0x41, 0x0f, 0x22, 0xd9,
        0xe8,
    ];
    code[p..p + p1.len()].copy_from_slice(&p1);
    p += p1.len();
    code[p..p + 4].copy_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 0x14)) as u32).to_le_bytes());
    p += 4;
    let p1b = [0x49u8, 0x89, 0xc3, 0x41, 0x0f, 0x22, 0xda, 0xe8];
    code[p..p + p1b.len()].copy_from_slice(&p1b);
    p += p1b.len();
    code[p..p + 4].copy_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 0x20)) as u32).to_le_bytes());
    p += 4;
    let p1c = [
        0x49u8, 0x89, 0xc4, 0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85,
    ];
    code[p..p + p1c.len()].copy_from_slice(&p1c);
    p += p1c.len();
    code[p..p + 4]
        .copy_from_slice(&(((CODE_VA + 0x0b).wrapping_sub(CODE_VA + 0x2f)) as u32).to_le_bytes());
    p += 4;
    code[p..p + 2].copy_from_slice(&[0xe6, 0x80]);

    // Phase 2 at +0x40
    let mut p = 0x40usize;
    let p2a = [0x41u8, 0x0f, 0x22, 0xd9, 0x48, 0x89, 0x77, 0x02, 0xe8];
    code[p..p + p2a.len()].copy_from_slice(&p2a);
    p += p2a.len();
    code[p..p + 4].copy_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 0x4d)) as u32).to_le_bytes());
    p += 4;
    let p2b = [0x49u8, 0x89, 0xc3, 0x41, 0x0f, 0x22, 0xda, 0xe8];
    code[p..p + p2b.len()].copy_from_slice(&p2b);
    p += p2b.len();
    code[p..p + 4].copy_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 0x59)) as u32).to_le_bytes());
    p += 4;
    code[p..p + 5].copy_from_slice(&[0x49, 0x89, 0xc4, 0xe6, 0x80]);

    // Phase 3 at +0x80
    let mut p = 0x80usize;
    let p3a = [0x41u8, 0x0f, 0x22, 0xd9, 0x0f, 0x01, 0x3f, 0xe8];
    code[p..p + p3a.len()].copy_from_slice(&p3a);
    p += p3a.len();
    code[p..p + 4].copy_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 0x8c)) as u32).to_le_bytes());
    p += 4;
    let p3b = [0x49u8, 0x89, 0xc3, 0x41, 0x0f, 0x22, 0xda, 0xe8];
    code[p..p + p3b.len()].copy_from_slice(&p3b);
    p += p3b.len();
    code[p..p + 4].copy_from_slice(&((WORK_VA.wrapping_sub(CODE_VA + 0x98)) as u32).to_le_bytes());
    p += 4;
    code[p..p + 5].copy_from_slice(&[0x49, 0x89, 0xc4, 0xe6, 0x80]);

    let mut mem = ApicTestMemory::new();
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    let _stack = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    let work_shared = mem.map_page(WORK_VA, Perms::KERNEL_RX);
    let work_remapped = mem.alloc_frame();
    // Alias RW mapping pointing to the EXACT SAME physical frame `work_shared`!
    mem.map_va_to_frame(ALIAS_RW_VA, work_shared, Perms::KERNEL_RW);
    mem.write_gpa(code_frame.raw(), &code);
    mem.write_gpa(work_shared.raw(), &make_work(TAG_OLD));
    mem.write_gpa(work_remapped.raw(), &make_work(TAG_REMAPPED));

    // Root B (PCID 2) shares the EXACT SAME `work_shared` frame at `WORK_VA`.
    let pml4_b = install_alt_root_sharing_code_va(&mut mem, code_frame, work_shared);
    let pdpt_b = mem.read_u64(pml4_b.raw() + 256 * 8) & SOFT_TLB_PAGE_MASK;
    let pd_b = mem.read_u64(pdpt_b) & SOFT_TLB_PAGE_MASK;
    let pt_b = mem.read_u64(pd_b) & SOFT_TLB_PAGE_MASK;

    let mut machine =
        SoftMachine::new(mem, Box::new(PcidCpuid(GuestCpuidView::default()))).unwrap();
    let run_until_out = |machine: &mut SoftMachine<ApicTestMemory>| {
        for _ in 0..256 {
            let step = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
                return;
            }
            if let Some(exit) = step.exit {
                panic!(
                    "unexpected exit={exit:?} rip={:#x} cr2={:#x} cr3={:#x}",
                    machine.context().rip,
                    machine.context().cr2,
                    machine.context().cr3
                );
            }
        }
        panic!(
            "guest did not reach out 0x80 sentinel: rip={:#x} cr2={:#x} cr3={:#x}",
            machine.context().rip,
            machine.context().cr2,
            machine.context().cr3
        );
    };

    // Phase 1: pre-warm ALIAS_RW_VA in SoftTlb.write, then warm & chain WORK_VA in both PCID 1 and PCID 2.
    {
        let ctx = machine.context_mut();
        ctx.cr3 = PML4_GPA;
        ctx.cr4 |= CR4_PCIDE;
        enter_cpl0(ctx, CODE_VA);
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RDI] = ALIAS_RW_VA;
        ctx.gpr[reg::RDX] = 0xdead_beef_cafe_0001;
        ctx.gpr[reg::R9] = CR3_NOFLUSH | PML4_GPA | 1;
        ctx.gpr[reg::R10] = CR3_NOFLUSH | pml4_b.raw() | 2;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 8;
    }
    run_until_out(&mut machine);
    assert_eq!(machine.context().gpr[reg::R11], TAG_OLD);
    assert_eq!(machine.context().gpr[reg::R12], TAG_OLD);
    assert!(machine.cpu().chained_block_count() > 0);
    assert_eq!(machine.cpu().chain_work().link_drops(), 0);

    // Phase 2: self-modifying code through pre-warmed ALIAS_RW_VA in PCID 1 ->
    // MUST invalidate BOTH PCID 1 and PCID 2 (switched with NOFLUSH=1)!
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA + 0x40;
        ctx.gpr[reg::RDI] = ALIAS_RW_VA;
        ctx.gpr[reg::RSI] = TAG_SMC;
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R11],
        TAG_SMC,
        "PCID 1 must observe SMC written through pre-warmed aliased RW mapping"
    );
    assert_eq!(
        machine.context().gpr[reg::R12],
        TAG_SMC,
        "PCID 2 (NOFLUSH=1) must ALSO observe SMC written through aliased mapping in PCID 1"
    );
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Code)
            >= 1,
        "aliased SMC write must drop chains with LinkDropCause::Code"
    );

    // Re-warm BOTH PCID 1 and PCID 2 at TAG_SMC so both pooled slots hold live links to WORK_VA.
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA + 0x0b;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
    }
    run_until_out(&mut machine);
    assert_eq!(machine.context().gpr[reg::R11], TAG_SMC);
    assert_eq!(machine.context().gpr[reg::R12], TAG_SMC);

    // Phase 3: remap WORK_VA -> pre-populated work_remapped in BOTH roots (without
    // bumping code_epoch) and execute narrow INVLPG WORK_VA in PCID 1 ONLY.
    // BOTH PCID 1 and PCID 2 must invalidate WORK_VA and execute TAG_REMAPPED!
    let code_epoch_before = machine.context().code_epoch();
    let tlb_drops_before = machine
        .cpu()
        .chain_work()
        .link_drops_for(LinkDropCause::Tlb);
    machine
        .mem_mut()
        .map_va_to_frame(WORK_VA, work_remapped, Perms::KERNEL_RX);
    let work_idx = ((WORK_VA >> 12) & 0x1ff) * 8;
    machine
        .mem_mut()
        .write_u64(pt_b + work_idx, work_remapped.raw() | PTE_P);
    assert_eq!(machine.context().code_epoch(), code_epoch_before);
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA + 0x80;
        ctx.gpr[reg::RDI] = WORK_VA;
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R11],
        TAG_REMAPPED,
        "PCID 1 must observe remapped WORK_VA after narrow INVLPG"
    );
    assert_eq!(
        machine.context().gpr[reg::R12],
        TAG_REMAPPED,
        "PCID 2 (NOFLUSH=1) must ALSO invalidate shared WORK_VA after narrow INVLPG in PCID 1"
    );
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb)
            > tlb_drops_before,
        "narrow INVLPG on shared code page must drop links with LinkDropCause::Tlb"
    );
}

/// #4036 + #4038 edge-case witness on x86 soft CPU:
/// 1. 2 MiB large code leaf remapped + narrow `INVLPG` on a DIFFERENT 4 KiB
///    subpage (`+0x5000`) invalidates and executes new code.
/// 2. Multi-page block straddling `page0 -> page1` + narrow `INVLPG page1`
///    invalidates and executes new code.
/// 3. 5-PCID LRU rotation across 4 pooled slots drops cleanly with
///    `LinkDropCause::Identity` and preserves strict isolation across all 5 PCIDs.
#[test]
fn narrow_invlpg_handles_2mib_code_leaf_multipage_block_and_lru_pcid_eviction() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    struct PcidCpuid(GuestCpuidView);
    impl carrick_softcpu_x86::CpuidAuthority for PcidCpuid {
        fn cpuid(&self, leaf: u32, subleaf: u32) -> carrick_softcpu_x86::CpuidRegs {
            let mut out = self.0.cpuid(leaf, subleaf);
            if leaf == 1 {
                out.ecx |= 1 << 17;
            }
            out
        }
        fn max_phy_addr(&self) -> u8 {
            self.0.max_phy_addr()
        }
        fn tsc_hz(&self) -> u64 {
            self.0.tsc_hz()
        }
        fn apic_id(&self) -> u8 {
            self.0.apic_id()
        }
    }

    const CR4_PCIDE: u64 = 1 << 17;
    const CR3_NOFLUSH: u64 = 1 << 63;
    const PTE_PS: u64 = 1 << 7;
    const LARGE_VA: u64 = 0x0000_0000_0020_0000;
    const LARGE_CODE_VA: u64 = LARGE_VA + 0x1000;
    const LARGE_SUBPAGE_VA: u64 = LARGE_VA + 0x5000;
    const LARGE_PA_OLD: u64 = 0x0020_0000;
    const LARGE_PA_NEW: u64 = 0x0040_0000;
    const MP_PAGE0_VA: u64 = 0xffff_8000_0007_0000;
    const MP_PAGE1_VA: u64 = 0xffff_8000_0007_1000;
    const MP_ENTRY_VA: u64 = MP_PAGE0_VA + 0xffa;
    const LRU_WORK_VA: u64 = CODE_VA + 0x1000;
    const TAG_2M_OLD: u64 = 0x2200_0000_0000_0001;
    const TAG_2M_NEW: u64 = 0x2200_0000_0000_0002;
    const TAG_MP_OLD: u64 = 0x3300_0000_1111_2222;
    const TAG_MP_NEW: u64 = 0x4455_6677_1111_2222; // lower 32 bits match page0; upper 32 bits on page1!

    let make_work = |tag: u64| {
        let mut w = vec![0x48, 0xb8];
        w.extend_from_slice(&tag.to_le_bytes());
        w.extend_from_slice(&[0xeb, 0x00, 0xc3]);
        w
    };

    // Harness routines in CODE_VA (note: call targets use `call rbx` or direct `call rel32`):
    // +0x00: call rbx; mov r11, rax; invlpg [rdi]; call rbx; mov r12, rax; out 0x80, al
    // Wait: use DIRECT `call` (chained exit!) so links are genuinely tested!
    // +0x00: call LARGE_CODE_VA (5B); mov r11, rax (3B); inc rcx (3B); cmp rcx, r8 (3B); jne +0x00 (6B); out 0x80, al (2B)
    // +0x20: invlpg [rdi] (3B); call LARGE_CODE_VA (5B); mov r12, rax (3B); out 0x80, al (2B)
    // +0x40: call MP_ENTRY_VA (5B); mov r11, rax (3B); inc rcx (3B); cmp rcx, r8 (3B); jne +0x40 (6B); out 0x80, al (2B)
    // +0x60: invlpg [rdi] (3B); call MP_ENTRY_VA (5B); mov r12, rax (3B); out 0x80, al (2B)
    // +0x80: mov cr3, r9 (4B); call LRU_WORK_VA (5B); mov r11, rax (3B); inc rcx (3B); cmp rcx, r8 (3B); jne +0x80 (6B); out 0x80, al (2B)
    // Note: CODE_VA is in low canonical half for LARGE_CODE_VA rel32 reachability!
    const LOW_CODE_VA: u64 = 0x0000_0000_0001_0000;
    const LOW_STACK_VA: u64 = 0x0000_0000_0002_0000;

    let mut code = vec![0x90u8; 0xc0];
    // +0x00: call LARGE_CODE_VA loop
    code[0x00] = 0xe8;
    code[0x01..0x05]
        .copy_from_slice(&((LARGE_CODE_VA.wrapping_sub(LOW_CODE_VA + 0x05)) as u32).to_le_bytes());
    code[0x05..0x10].copy_from_slice(&[
        0x49, 0x89, 0xc3, 0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85,
    ]);
    code[0x10..0x14]
        .copy_from_slice(&((LOW_CODE_VA.wrapping_sub(LOW_CODE_VA + 0x14)) as u32).to_le_bytes());
    code[0x14..0x16].copy_from_slice(&[0xe6, 0x80]);

    // +0x20: invlpg [rdi]; call LARGE_CODE_VA
    code[0x20..0x24].copy_from_slice(&[0x0f, 0x01, 0x3f, 0xe8]);
    code[0x24..0x28]
        .copy_from_slice(&((LARGE_CODE_VA.wrapping_sub(LOW_CODE_VA + 0x28)) as u32).to_le_bytes());
    code[0x28..0x2d].copy_from_slice(&[0x49, 0x89, 0xc4, 0xe6, 0x80]);

    // +0x40 (at high CODE_VA!): call MP_ENTRY_VA loop, +0x60: invlpg [rdi]; call MP_ENTRY_VA,
    // +0x80: mov cr3, r9; call LRU_WORK_VA loop
    let mut hi_code = vec![0x90u8; 0xc0];
    hi_code[0x00] = 0xe8;
    hi_code[0x01..0x05]
        .copy_from_slice(&((MP_ENTRY_VA.wrapping_sub(CODE_VA + 0x05)) as u32).to_le_bytes());
    hi_code[0x05..0x10].copy_from_slice(&[
        0x49, 0x89, 0xc3, 0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85,
    ]);
    hi_code[0x10..0x14]
        .copy_from_slice(&((CODE_VA.wrapping_sub(CODE_VA + 0x14)) as u32).to_le_bytes());
    hi_code[0x14..0x16].copy_from_slice(&[0xe6, 0x80]);

    hi_code[0x20..0x24].copy_from_slice(&[0x0f, 0x01, 0x3f, 0xe8]);
    hi_code[0x24..0x28]
        .copy_from_slice(&((MP_ENTRY_VA.wrapping_sub(CODE_VA + 0x28)) as u32).to_le_bytes());
    hi_code[0x28..0x2d].copy_from_slice(&[0x49, 0x89, 0xc4, 0xe6, 0x80]);

    // +0x40: mov cr3, r9; call LRU_WORK_VA; mov r11, rax; inc rcx; cmp rcx, r8; jne +0x44; out 0x80, al
    hi_code[0x40..0x45].copy_from_slice(&[0x41, 0x0f, 0x22, 0xd9, 0xe8]);
    hi_code[0x45..0x49]
        .copy_from_slice(&((LRU_WORK_VA.wrapping_sub(CODE_VA + 0x49)) as u32).to_le_bytes());
    hi_code[0x49..0x54].copy_from_slice(&[
        0x49, 0x89, 0xc3, 0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85,
    ]);
    hi_code[0x54..0x58]
        .copy_from_slice(&(((CODE_VA + 0x44).wrapping_sub(CODE_VA + 0x58)) as u32).to_le_bytes());
    hi_code[0x58..0x5a].copy_from_slice(&[0xe6, 0x80]);

    let mut mem = ApicTestMemory::with_len(6 * 1024 * 1024);
    let low_code_frame = mem.map_page(LOW_CODE_VA, Perms::KERNEL_RX);
    let _low_stack = mem.map_page(LOW_STACK_VA, Perms::KERNEL_RW);
    let hi_code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    let _hi_stack = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    let mp_p0 = mem.map_page(MP_PAGE0_VA, Perms::KERNEL_RX);
    let mp_p1_old = mem.map_page(MP_PAGE1_VA, Perms::KERNEL_RX);
    let mp_p1_new = mem.alloc_frame();

    // Populate low & high harnesses, 2 MiB code leaves, and straddling multi-page block.
    mem.write_gpa(low_code_frame.raw(), &code);
    mem.write_gpa(hi_code_frame.raw(), &hi_code);
    mem.write_gpa(LARGE_PA_OLD + 0x1000, &make_work(TAG_2M_OLD));
    mem.write_gpa(LARGE_PA_NEW + 0x1000, &make_work(TAG_2M_NEW));
    let mp_old_bytes = make_work(TAG_MP_OLD);
    let mp_new_bytes = make_work(TAG_MP_NEW);
    assert_eq!(&mp_old_bytes[..6], &mp_new_bytes[..6]); // first 6 bytes sit at MP_PAGE0 + 0xffa..0x1000
    mem.write_gpa(mp_p0.raw() + 0xffa, &mp_old_bytes[..6]);
    mem.write_gpa(mp_p1_old.raw(), &mp_old_bytes[6..]);
    mem.write_gpa(mp_p1_new.raw(), &mp_new_bytes[6..]);
    // Map PD_LOW entry 1 (`0x20_0000..0x40_0000`) as a 2 MiB executable leaf -> LARGE_PA_OLD.
    mem.write_u64(PD_LOW_GPA + 8, LARGE_PA_OLD | PTE_P | PTE_PS);

    // Prepare 5 distinct roots (PCIDs 1..=5) for LRU eviction testing.
    let mut pcid_roots = Vec::new();
    for i in 1u64..=5 {
        let wf = mem.alloc_frame();
        mem.write_gpa(wf.raw(), &make_work(0x5500_0000_0000_0000 | i));
        let root = install_alt_root_sharing_code_va(&mut mem, hi_code_frame, wf);
        pcid_roots.push((root.raw(), i as u16, 0x5500_0000_0000_0000 | i));
    }

    let mut machine =
        SoftMachine::new(mem, Box::new(PcidCpuid(GuestCpuidView::default()))).unwrap();
    let run_until_out = |machine: &mut SoftMachine<ApicTestMemory>| {
        for _ in 0..128 {
            let step = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
                return;
            }
            if let Some(exit) = step.exit {
                panic!(
                    "unexpected exit={exit:?} rip={:#x} cr2={:#x} cr3={:#x}",
                    machine.context().rip,
                    machine.context().cr2,
                    machine.context().cr3
                );
            }
        }
        panic!(
            "guest did not reach out 0x80: rip={:#x} cr2={:#x} cr3={:#x}",
            machine.context().rip,
            machine.context().cr2,
            machine.context().cr3
        );
    };

    // 1. 2 MiB large code leaf: warm & chain at 0x20_1000, remap PDE -> LARGE_PA_NEW,
    //    and execute INVLPG on DIFFERENT subpage 0x20_5000!
    {
        let ctx = machine.context_mut();
        ctx.cr3 = PML4_GPA;
        enter_cpl0(ctx, LOW_CODE_VA);
        ctx.gpr[reg::RSP] = LOW_STACK_VA + 0x800;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
    }
    run_until_out(&mut machine);
    assert_eq!(machine.context().gpr[reg::R11], TAG_2M_OLD);
    let tlb_drops_2m = machine
        .cpu()
        .chain_work()
        .link_drops_for(LinkDropCause::Tlb);
    machine
        .mem_mut()
        .write_u64(PD_LOW_GPA + 8, LARGE_PA_NEW | PTE_P | PTE_PS);
    {
        let ctx = machine.context_mut();
        ctx.rip = LOW_CODE_VA + 0x20;
        ctx.gpr[reg::RDI] = LARGE_SUBPAGE_VA; // different 4 KiB subpage inside the 2 MiB leaf!
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R12],
        TAG_2M_NEW,
        "narrow INVLPG on sibling 4 KiB subpage of 2 MiB code leaf must invalidate and run new code"
    );
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb)
            > tlb_drops_2m,
        "2 MiB code-leaf subpage INVLPG must record LinkDropCause::Tlb"
    );

    // 2. Multi-page block straddling MP_PAGE0 -> MP_PAGE1: warm & chain, remap ONLY
    //    MP_PAGE1 -> mp_p1_new, and execute INVLPG MP_PAGE1!
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA;
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
    }
    run_until_out(&mut machine);
    assert_eq!(machine.context().gpr[reg::R11], TAG_MP_OLD);
    let tlb_drops_mp = machine
        .cpu()
        .chain_work()
        .link_drops_for(LinkDropCause::Tlb);
    machine
        .mem_mut()
        .map_va_to_frame(MP_PAGE1_VA, mp_p1_new, Perms::KERNEL_RX);
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA + 0x20;
        ctx.gpr[reg::RDI] = MP_PAGE1_VA;
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R12],
        TAG_MP_NEW,
        "narrow INVLPG on second page of a multi-page block must invalidate and run new code"
    );
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb)
            > tlb_drops_mp,
        "multi-page block second-page INVLPG must record LinkDropCause::Tlb"
    );

    // 3. 5-PCID LRU rotation across 4 pooled slots: first 4 PCIDs bind with 0 identity
    //    drops; 5th PCID LRU-evicts oldest slot cleanly with LinkDropCause::Identity,
    //    and all 5 PCIDs remain strictly isolated at the exact same LRU_WORK_VA.
    machine.context_mut().cr4 |= CR4_PCIDE;
    machine.context_mut().flush_tlb();
    let id_drops_before = machine
        .cpu()
        .chain_work()
        .link_drops_for(LinkDropCause::Identity);
    for (idx, &(root_gpa, pcid, expected_tag)) in pcid_roots.iter().enumerate() {
        {
            let ctx = machine.context_mut();
            ctx.rip = CODE_VA + 0x40;
            ctx.gpr[reg::R9] = CR3_NOFLUSH | root_gpa | u64::from(pcid);
            ctx.gpr[reg::RCX] = 0;
            ctx.gpr[reg::R8] = 3;
        }
        run_until_out(&mut machine);
        assert_eq!(
            machine.context().gpr[reg::R11],
            expected_tag,
            "PCID {pcid} must execute its own LRU_WORK_VA"
        );
        if idx < 3 {
            // Note: slot 0 had initial PCID 0? No, flush_tlb() cleared all slots and PCID 1
            // takes slot 0 on its first CR3 switch!
            assert_eq!(
                machine
                    .cpu()
                    .chain_work()
                    .link_drops_for(LinkDropCause::Identity),
                id_drops_before,
                "first 3 new PCIDs must fit without LRU eviction"
            );
        }
    }
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Identity)
            > id_drops_before,
        "5th distinct PCID over 4 pooled slots must LRU-evict with LinkDropCause::Identity"
    );
    // Returning to LRU-evicted PCID 1 must still execute PCID 1's exact code (zero aliasing).
    {
        let (root_gpa, pcid, expected_tag) = pcid_roots[0];
        {
            let ctx = machine.context_mut();
            ctx.rip = CODE_VA + 0x40;
            ctx.gpr[reg::R9] = CR3_NOFLUSH | root_gpa | u64::from(pcid);
            ctx.gpr[reg::RCX] = 0;
            ctx.gpr[reg::R8] = 2;
        }
        run_until_out(&mut machine);
        assert_eq!(machine.context().gpr[reg::R11], expected_tag);
    }
}

/// Production-entry x86 soft-CPU witness for 1 GiB PDPT leaf invalidation
/// (`mmu::leaf_shift_from_bytes(1 << 30) == 30`):
/// warms chained code at `0x4000_1000` inside a 1 GiB PDPT leaf covering
/// `[0x4000_0000, 0x8000_0000)`, remaps the PDPT entry to `0x8000_0000`, and
/// executes `INVLPG` on a distant subpage `+0x40_5000` (> 2 MiB away!) so even
/// a wrong 2 MiB (`21`) shift fails to invalidate.
#[test]
fn narrow_invlpg_invalidates_1gib_pdpt_code_leaf_from_distant_subpage() {
    use carrick_softcpu_x86::slow_path::LinkDropCause;

    const PTE_PS: u64 = 1 << 7;
    const LOW_CODE_VA: u64 = 0x0000_0000_0001_0000;
    const LOW_STACK_VA: u64 = 0x0000_0000_0002_0000;
    const GIB_VA: u64 = 0x0000_0000_4000_0000; // PDPT_LOW entry 1 (1 GiB)
    const GIB_CODE_VA: u64 = GIB_VA + 0x1000;
    // +4 MiB + 20 KiB from GIB_CODE_VA: same 1 GiB leaf, DIFFERENT 2 MiB block!
    const GIB_DISTANT_SUBPAGE_VA: u64 = GIB_VA + 0x40_5000;
    const GIB_PA_OLD: u64 = 0x4000_0000;
    const GIB_PA_NEW: u64 = 0x8000_0000;
    const TAG_1G_OLD: u64 = 0x1600_0000_0000_0001;
    const TAG_1G_NEW: u64 = 0x1600_0000_0000_0002;

    let make_work = |tag: u64| {
        let mut w = vec![0x48, 0xb8];
        w.extend_from_slice(&tag.to_le_bytes());
        w.extend_from_slice(&[0xeb, 0x00, 0xc3]);
        w
    };

    let mut code = vec![0x90u8; 0x40];
    // +0x00: call GIB_CODE_VA; mov r11, rax; inc rcx; cmp rcx, r8; jne +0x00; out 0x80, al
    code[0x00] = 0xe8;
    code[0x01..0x05]
        .copy_from_slice(&((GIB_CODE_VA.wrapping_sub(LOW_CODE_VA + 0x05)) as u32).to_le_bytes());
    code[0x05..0x10].copy_from_slice(&[
        0x49, 0x89, 0xc3, 0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85,
    ]);
    code[0x10..0x14]
        .copy_from_slice(&((LOW_CODE_VA.wrapping_sub(LOW_CODE_VA + 0x14)) as u32).to_le_bytes());
    code[0x14..0x16].copy_from_slice(&[0xe6, 0x80]);

    // +0x20: invlpg [rdi]; call GIB_CODE_VA; mov r12, rax; out 0x80, al
    code[0x20..0x24].copy_from_slice(&[0x0f, 0x01, 0x3f, 0xe8]);
    code[0x24..0x28]
        .copy_from_slice(&((GIB_CODE_VA.wrapping_sub(LOW_CODE_VA + 0x28)) as u32).to_le_bytes());
    code[0x28..0x2d].copy_from_slice(&[0x49, 0x89, 0xc4, 0xe6, 0x80]);

    let mut mem = ApicTestMemory::with_sparse_len(3 * 1024 * 1024 * 1024);
    let low_code_frame = mem.map_page(LOW_CODE_VA, Perms::KERNEL_RX);
    let _low_stack = mem.map_page(LOW_STACK_VA, Perms::KERNEL_RW);
    mem.write_gpa(low_code_frame.raw(), &code);
    mem.write_gpa(GIB_PA_OLD + 0x1000, &make_work(TAG_1G_OLD));
    mem.write_gpa(GIB_PA_NEW + 0x1000, &make_work(TAG_1G_NEW));
    // PDPT_LOW entry 1 (`0x4000_0000..0x8000_0000`) -> 1 GiB executable leaf.
    mem.write_u64(PDPT_LOW_GPA + 8, GIB_PA_OLD | PTE_P | PTE_PS);

    let mut machine = SoftMachine::new(mem, Box::new(GuestCpuidView::default())).unwrap();
    let run_until_out = |machine: &mut SoftMachine<ApicTestMemory>| {
        for _ in 0..128 {
            let step = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
                return;
            }
            if let Some(exit) = step.exit {
                panic!(
                    "unexpected exit={exit:?} rip={:#x} cr2={:#x} cr3={:#x}",
                    machine.context().rip,
                    machine.context().cr2,
                    machine.context().cr3
                );
            }
        }
        panic!("guest did not reach out 0x80 sentinel");
    };

    // 1. Warm and chain GIB_CODE_VA (TAG_1G_OLD).
    {
        let ctx = machine.context_mut();
        ctx.cr3 = PML4_GPA;
        enter_cpl0(ctx, LOW_CODE_VA);
        ctx.gpr[reg::RSP] = LOW_STACK_VA + 0x800;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
    }
    run_until_out(&mut machine);
    assert_eq!(machine.context().gpr[reg::R11], TAG_1G_OLD);
    assert!(machine.cpu().chained_block_count() > 0);

    // 2. Remap PDPT 1 GiB leaf -> GIB_PA_NEW without bumping code_epoch, and
    //    execute INVLPG on distant subpage +0x40_5000 (> 2 MiB away!).
    let code_epoch_before = machine.context().code_epoch();
    let tlb_drops_before = machine
        .cpu()
        .chain_work()
        .link_drops_for(LinkDropCause::Tlb);
    machine
        .mem_mut()
        .write_u64(PDPT_LOW_GPA + 8, GIB_PA_NEW | PTE_P | PTE_PS);
    assert_eq!(machine.context().code_epoch(), code_epoch_before);
    {
        let ctx = machine.context_mut();
        ctx.rip = LOW_CODE_VA + 0x20;
        ctx.gpr[reg::RDI] = GIB_DISTANT_SUBPAGE_VA;
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R12],
        TAG_1G_NEW,
        "narrow INVLPG on distant (+4 MiB) subpage of 1 GiB PDPT leaf must invalidate and execute new code"
    );
    assert!(
        machine
            .cpu()
            .chain_work()
            .link_drops_for(LinkDropCause::Tlb)
            > tlb_drops_before,
        "1 GiB PDPT leaf distant-subpage INVLPG must record LinkDropCause::Tlb"
    );
}

/// Production-entry x86 soft-CPU witness for `MOV CR3` with `CR4.PCIDE == 0 &&
/// CR4.PGE == 1` (`privileged.rs`): flushes non-global data and code entries
/// while preserving global (`PTE_G == 1`) translations until explicit `INVLPG`.
#[test]
fn cr3_load_with_pcide0_pge1_flushes_non_global_while_preserving_global() {
    const CR4_PGE: u64 = 1 << 7;
    const CR4_PCIDE: u64 = 1 << 17;
    const PTE_G: u64 = 1 << 8;
    const NG_WORK_VA: u64 = CODE_VA + 0x1000;
    const GLOBAL_DATA_VA: u64 = CODE_VA + 0x5000;
    const NG_DATA_VA: u64 = CODE_VA + 0x6000;
    const GLOBAL_OLD: u64 = 0x1111_2222_3333_4444;
    const GLOBAL_NEW: u64 = 0x9999_8888_7777_6666;
    const NG_OLD: u64 = 0xaaaa_0000_0000_0001;
    const NG_NEW: u64 = 0xbbbb_0000_0000_0002;
    const WORK_OLD: u64 = 0xcccc_0000_0000_0001;
    const WORK_NEW: u64 = 0xdddd_0000_0000_0002;

    let make_work = |tag: u64| {
        let mut w = vec![0x48, 0xb8];
        w.extend_from_slice(&tag.to_le_bytes());
        w.extend_from_slice(&[0xeb, 0x00, 0xc3]);
        w
    };

    let mut code = vec![0x90u8; 0xa0];
    // +0x00: mov r11, [rsi]; mov r12, [rdx]; call NG_WORK_VA; mov r13, rax; inc rcx; cmp rcx, r8; jne +0x00; out 0x80, al
    code[0x00..0x07].copy_from_slice(&[0x4c, 0x8b, 0x1e, 0x4c, 0x8b, 0x22, 0xe8]);
    code[0x07..0x0b]
        .copy_from_slice(&((NG_WORK_VA.wrapping_sub(CODE_VA + 0x0b)) as u32).to_le_bytes());
    code[0x0b..0x16].copy_from_slice(&[
        0x49, 0x89, 0xc5, 0x48, 0xff, 0xc1, 0x4c, 0x39, 0xc1, 0x0f, 0x85,
    ]);
    code[0x16..0x1a]
        .copy_from_slice(&((CODE_VA.wrapping_sub(CODE_VA + 0x1a)) as u32).to_le_bytes());
    code[0x1a..0x1c].copy_from_slice(&[0xe6, 0x80]);

    // +0x40: mov cr3, r9; mov r11, [rsi]; mov r12, [rdx]; call NG_WORK_VA; mov r13, rax; out 0x80, al
    code[0x40..0x4b].copy_from_slice(&[
        0x41, 0x0f, 0x22, 0xd9, 0x4c, 0x8b, 0x1e, 0x4c, 0x8b, 0x22, 0xe8,
    ]);
    code[0x4b..0x4f]
        .copy_from_slice(&((NG_WORK_VA.wrapping_sub(CODE_VA + 0x4f)) as u32).to_le_bytes());
    code[0x4f..0x54].copy_from_slice(&[0x49, 0x89, 0xc5, 0xe6, 0x80]);

    // +0x80: invlpg [rsi]; mov r11, [rsi]; out 0x80, al
    code[0x80..0x88].copy_from_slice(&[0x0f, 0x01, 0x3e, 0x4c, 0x8b, 0x1e, 0xe6, 0x80]);

    let mut mem = ApicTestMemory::new();
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    let _stack = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    let ng_work_old = mem.map_page(NG_WORK_VA, Perms::KERNEL_RX);
    let ng_work_new = mem.alloc_frame();
    let global_old = mem.alloc_frame();
    let global_new = mem.alloc_frame();
    let ng_data_old = mem.map_page(NG_DATA_VA, Perms::KERNEL_RW);
    let ng_data_new = mem.alloc_frame();

    // Map GLOBAL_DATA_VA with PTE_G (bit 8) set!
    let global_idx = ((GLOBAL_DATA_VA >> 12) & 0x1ff) * 8;
    mem.write_u64(
        PT_HIGH_GPA + global_idx,
        global_old.raw() | PTE_P | PTE_W | PTE_NX | PTE_G,
    );
    mem.write_gpa(code_frame.raw(), &code);
    mem.write_gpa(ng_work_old.raw(), &make_work(WORK_OLD));
    mem.write_gpa(ng_work_new.raw(), &make_work(WORK_NEW));
    mem.write_u64(global_old.raw(), GLOBAL_OLD);
    mem.write_u64(global_new.raw(), GLOBAL_NEW);
    mem.write_u64(ng_data_old.raw(), NG_OLD);
    mem.write_u64(ng_data_new.raw(), NG_NEW);

    let mut machine = SoftMachine::new(mem, Box::new(GuestCpuidView::default())).unwrap();
    let run_until_out = |machine: &mut SoftMachine<ApicTestMemory>| {
        for _ in 0..128 {
            let step = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
                return;
            }
            if let Some(exit) = step.exit {
                panic!("unexpected exit={exit:?} rip={:#x}", machine.context().rip);
            }
        }
        panic!("guest did not reach out 0x80 sentinel");
    };

    // 1. Warm GLOBAL_DATA_VA, NG_DATA_VA, and NG_WORK_VA under CR4.PCIDE=0, CR4.PGE=1.
    {
        let ctx = machine.context_mut();
        ctx.cr3 = PML4_GPA;
        ctx.cr4 = (ctx.cr4 & !CR4_PCIDE) | CR4_PGE;
        enter_cpl0(ctx, CODE_VA);
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RSI] = GLOBAL_DATA_VA;
        ctx.gpr[reg::RDX] = NG_DATA_VA;
        ctx.gpr[reg::RCX] = 0;
        ctx.gpr[reg::R8] = 4;
    }
    run_until_out(&mut machine);
    assert_eq!(machine.context().gpr[reg::R11], GLOBAL_OLD);
    assert_eq!(machine.context().gpr[reg::R12], NG_OLD);
    assert_eq!(machine.context().gpr[reg::R13], WORK_OLD);

    // 2. Remap ALL THREE PTEs (global data, non-global data, non-global code) without
    //    bumping code_epoch, then execute guest `MOV CR3, r9` (PCIDE=0, PGE=1).
    let code_epoch_before = machine.context().code_epoch();
    machine.mem_mut().write_u64(
        PT_HIGH_GPA + global_idx,
        global_new.raw() | PTE_P | PTE_W | PTE_NX | PTE_G,
    );
    machine
        .mem_mut()
        .map_va_to_frame(NG_DATA_VA, ng_data_new, Perms::KERNEL_RW);
    machine
        .mem_mut()
        .map_va_to_frame(NG_WORK_VA, ng_work_new, Perms::KERNEL_RX);
    assert_eq!(machine.context().code_epoch(), code_epoch_before);

    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA + 0x40;
        ctx.gpr[reg::R9] = PML4_GPA;
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R11],
        GLOBAL_OLD,
        "MOV CR3 with PCIDE=0, PGE=1 must preserve global (PTE_G=1) translations in SoftTlb"
    );
    assert_eq!(
        machine.context().gpr[reg::R12],
        NG_NEW,
        "MOV CR3 with PCIDE=0, PGE=1 must flush non-global data translations"
    );
    assert_eq!(
        machine.context().gpr[reg::R13],
        WORK_NEW,
        "MOV CR3 with PCIDE=0, PGE=1 must flush non-global code translations and links"
    );

    // 3. Explicit `INVLPG [GLOBAL_DATA_VA]` evicts the preserved global entry.
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA + 0x80;
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R11],
        GLOBAL_NEW,
        "INVLPG must evict the previously preserved global translation"
    );
}

/// Production-entry x86 soft-CPU witness for `SoftTlb::alloc_regime_tag` 6-bit
/// tag wraparound (`flush_planes_only()`): populates distinct direct-mapped
/// data slots under boot tag 0 and PCIDs 1..=3, cycles guest `MOV CR3`
/// (`PCIDE=1, NOFLUSH=1`) across PCIDs 4..=62, and verifies that PCID 63
/// (assigned recycled tag 3 after wraparound) reads its own fresh mapping
/// rather than aliasing PCID 3's stale TLB entry.
#[test]
fn pcid_6bit_tag_wraparound_flushes_planes_and_prevents_recycled_tag_aliasing() {
    struct PcidCpuid(GuestCpuidView);
    impl carrick_softcpu_x86::CpuidAuthority for PcidCpuid {
        fn cpuid(&self, leaf: u32, subleaf: u32) -> carrick_softcpu_x86::CpuidRegs {
            let mut out = self.0.cpuid(leaf, subleaf);
            if leaf == 1 {
                out.ecx |= 1 << 17; // PCID
            }
            out
        }
        fn max_phy_addr(&self) -> u8 {
            self.0.max_phy_addr()
        }
        fn tsc_hz(&self) -> u64 {
            self.0.tsc_hz()
        }
        fn apic_id(&self) -> u8 {
            self.0.apic_id()
        }
    }

    const CR4_PCIDE: u64 = 1 << 17;
    const CR3_NOFLUSH: u64 = 1 << 63;
    const VAS: [u64; 4] = [
        0xffff_8000_0005_0000,
        0xffff_8000_0006_0000,
        0xffff_8000_0007_0000,
        0xffff_8000_0008_0000,
    ];
    const STALE_VALS: [u64; 4] = [
        0x1000_0000_dead_0000,
        0x2000_0000_dead_0001,
        0x3000_0000_dead_0002,
        0x4000_0000_dead_0003,
    ];
    const FRESH_63_VAL: u64 = 0x6363_6363_cafe_babe;

    let mut code = vec![0x90u8; 0x30];
    // +0x00: mov r11, [rsi]; out 0x80, al
    code[0x00..0x05].copy_from_slice(&[0x4c, 0x8b, 0x1e, 0xe6, 0x80]);
    // +0x10: mov cr3, r9; mov r11, [rsi]; out 0x80, al
    code[0x10..0x19].copy_from_slice(&[0x41, 0x0f, 0x22, 0xd9, 0x4c, 0x8b, 0x1e, 0xe6, 0x80]);
    // +0x20: mov cr3, r9; out 0x80, al
    code[0x20..0x26].copy_from_slice(&[0x41, 0x0f, 0x22, 0xd9, 0xe6, 0x80]);

    let mut mem = ApicTestMemory::new();
    let code_frame = mem.map_page(CODE_VA, Perms::KERNEL_RX);
    let _stack = mem.map_page(STACK_VA, Perms::KERNEL_RW);
    mem.write_gpa(code_frame.raw(), &code);
    for (i, &va) in VAS.iter().enumerate() {
        let f = mem.map_page(va, Perms::KERNEL_RW);
        mem.write_u64(f.raw(), STALE_VALS[i]);
    }
    let fresh_frame_63 = mem.alloc_frame();
    mem.write_u64(fresh_frame_63.raw(), FRESH_63_VAL);

    // Alternate root for PCID 63 sharing CODE_VA but mapping VAS[3] -> fresh_frame_63.
    let dummy_work = mem.alloc_frame();
    let pml4_63 = install_alt_root_sharing_code_va(&mut mem, code_frame, dummy_work);
    let pdpt_63 = mem.read_u64(pml4_63.raw() + 256 * 8) & SOFT_TLB_PAGE_MASK;
    let pd_63 = mem.read_u64(pdpt_63) & SOFT_TLB_PAGE_MASK;
    let pt_63 = mem.read_u64(pd_63) & SOFT_TLB_PAGE_MASK;
    let va3_idx = ((VAS[3] >> 12) & 0x1ff) * 8;
    mem.write_u64(
        pt_63 + va3_idx,
        fresh_frame_63.raw() | PTE_P | PTE_W | PTE_NX,
    );

    let mut machine =
        SoftMachine::new(mem, Box::new(PcidCpuid(GuestCpuidView::default()))).unwrap();
    let run_until_out = |machine: &mut SoftMachine<ApicTestMemory>| {
        for _ in 0..64 {
            let step = machine
                .running()
                .run_chain(CHAIN_QUANTUM, &|| false, |_, _| {})
                .unwrap();
            if matches!(step.exit, Some(SoftMachineExit::IoOut { port: 0x80, .. })) {
                return;
            }
            if let Some(exit) = step.exit {
                panic!("unexpected exit={exit:?} rip={:#x}", machine.context().rip);
            }
        }
        panic!("guest did not reach out 0x80 sentinel");
    };

    // 1. Populate boot tag 0 (VAS[0]) and tags 1..=3 (VAS[1..=3]).
    {
        let ctx = machine.context_mut();
        ctx.cr3 = PML4_GPA;
        ctx.cr4 |= CR4_PCIDE;
        enter_cpl0(ctx, CODE_VA);
        ctx.gpr[reg::RSP] = STACK_VA + 0x800;
        ctx.gpr[reg::RSI] = VAS[0];
    }
    run_until_out(&mut machine);
    assert_eq!(machine.context().gpr[reg::R11], STALE_VALS[0]);

    for pcid in 1usize..=3 {
        {
            let ctx = machine.context_mut();
            ctx.rip = CODE_VA + 0x10;
            ctx.gpr[reg::R9] = CR3_NOFLUSH | PML4_GPA | (pcid as u64);
            ctx.gpr[reg::RSI] = VAS[pcid];
        }
        run_until_out(&mut machine);
        assert_eq!(machine.context().gpr[reg::R11], STALE_VALS[pcid]);
    }

    // 2. Cycle guest MOV CR3 (NOFLUSH=1) through PCIDs 4..=62 without touching VAS[0..=3].
    for pcid in 4u64..=62 {
        {
            let ctx = machine.context_mut();
            ctx.rip = CODE_VA + 0x20;
            ctx.gpr[reg::R9] = CR3_NOFLUSH | PML4_GPA | pcid;
        }
        run_until_out(&mut machine);
    }

    // 3. Switch to PCID 63 (triggers 6-bit tag wraparound, repacks PCIDs 60..=62 to
    //    tags 0..=2, assigns recycled tag 3 to PCID 63) and read VAS[3].
    {
        let ctx = machine.context_mut();
        ctx.rip = CODE_VA + 0x10;
        ctx.gpr[reg::R9] = CR3_NOFLUSH | pml4_63.raw() | 63;
        ctx.gpr[reg::RSI] = VAS[3];
    }
    run_until_out(&mut machine);
    assert_eq!(
        machine.context().gpr[reg::R11],
        FRESH_63_VAL,
        "PCID 63 (recycled tag 3 after 6-bit wraparound) must read fresh mapping, never alias stale PCID 3 entry"
    );
}
