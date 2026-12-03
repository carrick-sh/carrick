//! `carrick-aarch64` — the shared aarch64 (HVF/KVM) engine scaffold (Axis 1).
//!
//! This crate sits ABOVE `carrick-hal`/`carrick-mem`/`carrick-guest-mem` and
//! BELOW the per-VMM backend crates (`carrick-vmm-hvf`, `carrick-vmm-kvm`'s
//! aarch64 lane). Its job is to own — ONCE — everything the two aarch64 VMM
//! backends currently re-implement by copy: the trap loop, the register/sysreg
//! walk, the stage-1 page-table edits, the snapshot/restore pair, and the
//! threaded lifecycle, all parameterized over the thin
//! [`Aarch64Vmm`] + [`Aarch64Vcpu`] trait
//! pair. It mirrors the PROVEN `carrick-x86` crate, but on the aarch64 axis.
//!
//! ## Status — Stage 2 (KVM aarch64 lane migrated)
//!
//! The trait pair, the exit/snapshot value types, and the
//! [`Aarch64EngineCore`] now carry the FULL shared
//! aarch64 trap engine: the `carrick-hal` engine traits (`SyscallTrap` /
//! `RegAccess` / `GuestMemory` / `ThreadedEngine`) are implemented ONCE over the
//! thin [`Aarch64Vmm`] / [`Aarch64Vcpu`] pair.
//! The KVM aarch64 backend (`carrick-vmm-kvm`'s `kvm_aarch64_engine`) is wired:
//! `KvmTrapEngine` is now a type alias to `Aarch64EngineCore<KvmAarch64Vmm>`. The
//! HVF backend migration onto this engine is a later stage.

// The aarch64 EL0-fault exit naturally carries the full architectural state both
// backends build `el0_fault()` from (syndrome/elr/far/x16/x17/x29/x30/sp/...);
// the same wide-argument shape appears on the sibling/builder seams.
#![allow(clippy::too_many_arguments)]

pub mod alias_registry;
pub mod carrier_custody;
pub mod code_content;
pub mod descriptor_drain;
pub mod engine;
pub mod esr;
pub mod foreign_mm;
pub mod fork;
pub mod frame_inventory;
#[cfg(test)]
mod guest_alias_writer_tests;
pub mod icache;
pub mod mailbox;
pub mod memory_protection;
pub mod owed_kick;
pub mod owner_fork;
pub mod persistent;
pub mod process_plan;
pub mod resume_invalidation;
pub mod sparse_materialization;
pub mod stage1_authority;
pub mod stage2;
pub mod staged_cpu;
pub mod stopped_abi;
pub mod task_only;
pub mod user_transfer;
pub mod vmm;

pub use engine::{
    Aarch64EngineCore, Aarch64ResidentTaskMetadata, Aarch64TaskEngineState,
    Aarch64TaskRuntimeProjection,
};
pub use stage1_authority::{ShareState, Stage1Authority, Stage1Editor, Stage1ImagePool};
pub use vmm::{
    AARCH64_DEFAULT_IMPLEMENTED_POLICIES, Aarch64Exit, Aarch64Vcpu, Aarch64VcpuSnapshot,
    Aarch64Vmm, ForkRamStrategy, OwedStage1Maintenance, Stage1Maintenance,
    admit_carrier_capabilities, el1_carrier_capabilities, stamp_el1_carrier_capabilities,
};
