//! `carrick-x86` — the shared x86_64 VMM-backend engine scaffold (Axis 2).
//!
//! This crate sits ABOVE `carrick-hal`/`carrick-mem`/`carrick-guest-mem` and
//! BELOW the per-VMM backend crates (`carrick-vmm-bhyve`, `carrick-vmm-kvm`'s KVM
//! lane, `carrick-vmm-nvmm`). Its job is to own — ONCE — everything the x86 VMM
//! backends currently re-implement by copy: the trap loop, the register walk,
//! the long-mode bring-up, the snapshot/restore triple, and the run-elf service
//! loop, all parameterized over the thin [`X86Vmm`] + [`X86Vcpu`] trait pair.
//!
//! ## Status
//!
//! This is no longer a compile-only scaffold. The shared [`X86EngineCore`] and
//! bring-up helpers are consumed by the x86_64 KVM, bhyve, and NVMM backend
//! lanes. Backend crates still own the raw VMM operations and host glue, but
//! the long-mode setup, register/snapshot model, fault tables, and service loop
//! live here so those lanes do not reimplement the same x86 mechanics by copy.

pub mod arch_context;
pub mod bringup;
pub mod bringup_fns;
pub mod cpl0_entry;
pub mod cpl0_scheduler;
pub mod cpuid;
pub mod engine;
pub mod fault;
pub mod interrupts;
pub mod vdso;
pub mod vmm;

pub use cpuid::{
    CPUID_FLAG_SIGNIFICANT_INDEX, CpuidLeafEntry, CpuidQualificationError, CpuidRegisterName,
    CpuidRegs, DEFAULT_GUEST_MAX_PHY_ADDR, DEFAULT_TSC_HZ, GuestCpuidView, MIN_GUEST_MAX_PHY_ADDR,
    PINNED_CPUID_ENTRY_COUNT, TscCrystalRatio, XCR0_X86_64_V3_MASK,
};

pub use bringup::{MsrInitBlob, fp_stub_bytes, msr_init_blob, run_fp_stub};
pub use bringup_fns::{
    BringupLayout, LongModeSegmentState, X86VcpuSnapshot, build_pml4, load_x86_elf_image,
    long_mode_segment_state, plan_windows, program_longmode_entry, program_user_segments, restore,
    run_elf_service_loop, seed_entry, snapshot, write_bringup_images,
};
pub use carrick_guest_arch::LeafRead;
pub use engine::X86EngineCore;
pub use fault::{
    FAULT_DOORBELL_PORT, FP_STUB_DOORBELL_PORT, FaultDoorbellRecord, FaultMemoryRecord,
    X86_FAULT_MEMORY_RECORD_BYTES, X86_FAULT_RECORD_U32_WORDS, X86_FAULT_SLOTS, add_fault_windows,
    fault_exit_from_record, fault_idt_base, fault_record_base, fault_slot_gpa, fault_stack_base,
    fault_stub_base, fault_tss_base, program_fault_segments, write_fault_tables,
    write_fault_tables_with, write_memory_record_fault_tables,
    write_memory_record_fault_tables_with,
};
pub use vmm::{
    ForkRamStrategy, MsrInstall, WindowPlan, WindowRegion, X86_PML4_CAPACITY, X86Exit,
    X86FaultKind, X86Reg, X86Seg, X86Vcpu, X86Vmm, XSAVE_AVX_OFFSET, XSAVE_LEN, fxsave_to_xsave,
};
pub use vmm::{PANIC_REPORT_REGS, fatal_port_panic_report};
pub use vmm::{SettledX86Leaf, load_live_descriptor_word, read_live_stable_leaf};

pub mod cpl0_lifecycle;

pub mod segments;
pub use segments::{
    GuestSegment, LongModeSegments, VmxGuestStateRule, VmxGuestStateViolation,
    check_vmx_guest_segments,
};

pub use segments::{SegmentDescriptor, SegmentDpl, UnrepresentableSegmentLimit};
