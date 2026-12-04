//! The thin per-VMM backend trait pair (`Aarch64Vmm` + `Aarch64Vcpu`) and the
//! small value types they trade in (`Aarch64Exit`, `Aarch64VcpuSnapshot`,
//! `ForkRamStrategy`).
//!
//! This is the Axis-1 (aarch64 host/VMM) seam, mirroring `carrick-x86`'s
//! [`crate`]-level `X86Vmm`/`X86Vcpu` pair. Everything that is *genuinely*
//! per-VMM on aarch64 (HVF's `applevisor` trap surface vs KVM's MMIO-sentinel
//! trap surface) is named here, and `carrick-aarch64`'s engine scaffold is
//! written ONCE over this pair (Stage 2+). The trait surface is reverse-
//! engineered from the HVF ∩ KVM intersection: the genuinely-irreducible body is
//! [`Aarch64Vcpu::run`] (each backend decodes its native trap surface into
//! [`Aarch64Exit`]); the genuinely-per-VMM divergence is on [`Aarch64Vmm`]
//! (fork VM rebuild, execve remap, sibling spawn, stage-2 mapping, the HVF-only
//! lazy-alias re-map as the [`Aarch64Vmm::handle_memory_exit`] hook).
//!
//! Stage 1 defines this surface only — NOTHING implements it yet (no backend is
//! migrated). It must compile standalone.

use std::sync::Arc;

pub use crate::descriptor_drain::GuestPublishError;
use carrick_guest_mem::{Aarch64SyscallFrame, Gpa, MemoryError, SharedFutexLocation};
use carrick_guest_mem::{LegacyProtectionRead, UserMemoryAuthority};
use carrick_hal::{
    GuestEntryRegs, GuestVmBackend, HostAliasBacking, MemPerms, ProcessForkRequest, Reg, SysReg,
    TrapError, VcpuKick, VcpuRegistry,
};
use carrick_mem::memory::AddressSpace;
use carrick_mmu_core::aarch64::PageTableManager;

/// A backend's vCPU handle as recorded by carrier custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierVcpuId(u64);

impl CarrierVcpuId {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// A backend's refusal code for a vCPU destroy.
#[derive(Debug)]
pub struct VcpuDestroyError(u32);

impl VcpuDestroyError {
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl core::fmt::LowerHex for VcpuDestroyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::LowerHex::fmt(&self.0, f)
    }
}

/// Stage-1 ownership installed by a completed exec image replacement.
pub enum ExecStage1Replacement {
    /// The backend owns the new MM authority and retains the old MM until
    /// detached cleanup. Adopt this exact authority without editing the old one.
    Authority(crate::stage1_authority::Stage1Authority),
    /// The engine owns table retirement for this backend's rebuilt image.
    Image(Option<Box<PageTableManager>>),
}

/// COW-inherit vs eager full-RAM copy at `fork(2)`. Re-exported from
/// [`carrick_hal`] (the single canonical definition, shared with the x86 lane) so
/// existing `crate::vmm::ForkRamStrategy` references keep resolving.
pub use carrick_hal::ForkRamStrategy;

/// Stamp the one immutable carrier-wide `CarrierCapabilities` record and its
/// matching carrier CPU topology into a stopped carrier's retained EL1 zone
/// before any guest boot instruction runs. Shared by HVF, KVM ARM, and the soft
/// AArch64 carrier so every ARM backend enforces the same once-only,
/// conflict-refusing protocol and exposes `carrier_cpu_count()` to EL1's
/// affinity venue (`sched_getaffinity` / `sched_setaffinity`).
///
/// The stamp is admitted against `V::PROFILE` first: a record
/// that advertises a policy the backend does not implement never boots.
pub fn stamp_el1_carrier_capabilities<V: Aarch64Vmm>(
    zone: &carrick_el1_abi::ZoneTables,
    capabilities: carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
) -> Result<(), TrapError> {
    admit_carrier_capabilities::<V>(capabilities)?;
    let cpu_count = usize::from(capabilities.cpu_count().get().get());
    match zone.carrier_capabilities() {
        None if zone.publish_carrier_capabilities(capabilities) => {
            zone.publish_carrier_cpu_count(cpu_count);
            Ok(())
        }
        Some(existing) if existing == capabilities => {
            zone.publish_carrier_cpu_count(cpu_count);
            Ok(())
        }
        Some(_) => Err(TrapError::Hypervisor(
            "carrier capabilities conflict at EL1 boot".into(),
        )),
        None => Err(TrapError::Hypervisor(
            "carrier capabilities publication raced at EL1 boot".into(),
        )),
    }
}

/// Build backend `V`'s carrier record from its facts and
/// `V::PROFILE`: the policy rows a backend stamps are the
/// constant its code branches on, never a second list.
pub const fn el1_carrier_capabilities<V: Aarch64Vmm>(
    executors: carrick_guest_arch::carrier_capabilities::ThreadExecutors,
    cpu_count: carrick_guest_arch::carrier_capabilities::CpuCount,
    vcpu_budget: carrick_guest_arch::carrier_capabilities::VcpuBudget,
    counter_frequency: carrick_guest_arch::CounterFrequency,
) -> carrick_guest_arch::carrier_capabilities::CarrierCapabilities {
    carrick_guest_arch::carrier_capabilities::CarrierCapabilities::from_implemented(
        executors,
        cpu_count,
        vcpu_budget,
        counter_frequency,
        V::PROFILE.policies,
    )
}

/// Admit a carrier record against what backend `V` really implements.
pub fn admit_carrier_capabilities<V: Aarch64Vmm>(
    capabilities: carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
) -> Result<(), TrapError> {
    capabilities.admit(V::PROFILE.policies).map_err(|row| {
        TrapError::Hypervisor(format!(
            "carrier capabilities advertise {row:?} beyond the backend's implementation"
        ))
    })
}

/// The policies of an AArch64 backend that declares none: every row at its
/// refusing value. It is also exactly what the trait defaults implement:
/// [`Aarch64Vmm::prepare_exec_address_space`] refuses exact exec
/// replacement, [`Aarch64Vmm::frame_cow_authority`] supplies no guest COW
/// grant and [`Aarch64Vmm::private_file_view_granule`] no owner grant.
pub const AARCH64_DEFAULT_PROFILE: carrick_hal::carrier::CarrierProfile = {
    use carrick_guest_arch::carrier_capabilities::{
        CowSupply, ExecVenue, ImplementedPolicies, JobControl, PrivateFileVenue, ProcessFork,
        SignalDelivery, ThreadExecutors, TimerDelivery,
    };
    carrick_hal::carrier::CarrierProfile {
        executors: ThreadExecutors::RootOnly,
        policies: ImplementedPolicies {
            process_fork: ProcessFork::Refused,
            exec_venue: ExecVenue::Refused,
            signal_delivery: SignalDelivery::DefaultActionOnly,
            timer_delivery: TimerDelivery::Refused,
            job_control: JobControl::Refused,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            // The ARM EL1 venue settles owed work only by re-entering the
            // original call (`Forward`); it has no continuation boundary.
        },
    }
};

/// The shared exit shape. Lifted from HVF's `applevisor` `ExitReason`+`ESR.EC`
/// decode ∪ KVM's `VcpuExit::MmioWrite{gpa}`/`Kicked`/`Halt`. Backends decode
/// their native exit into THIS.
///
/// `resume_pc` rides [`Aarch64Exit::Syscall`] so the ENGINE owns the
/// pending-syscall state (the §2.1 contract). On aarch64 it is the post-`svc`
/// `ELR_EL1` the EL1 vector's `eret` consumes — so `complete_syscall` sets X0
/// only and never re-advances PC.
#[derive(Debug, Clone)]
pub enum Aarch64Exit {
    /// Authenticated terminal completion from the in-ring process owner.
    /// `binding` is the authenticated exiting execution (task, thread
    /// generation and MM): on an idle-entry vCPU, which has no host task
    /// loaded, it is the only name for the exiting thread and process.
    NativeRootExit {
        status: carrick_sched_core::process::TerminationStatus,
        binding: carrick_core_abi::ExecutionBinding,
    },
    /// A guest EL0 `svc #0`. `frame` carries x0..x5 + x8 (already read via the
    /// shared `read_aarch64_syscall_frame`); `resume_pc` is `ELR_EL1` (= svc+4).
    /// HVF: surfaced when the EL1-vector vehicle is an EXCEPTION with
    /// EC==SVC/HVC-syscall. KVM: `MmioWrite{gpa == SENTINEL_GPA}`.
    Syscall {
        frame: Aarch64SyscallFrame,
        resume_pc: u64,
        /// Exact SP captured with this syscall, if supplied by the transport.
        current_guest_sp: Option<u64>,
    },

    /// An EL0 SYNCHRONOUS fault (data/instruction abort, alignment, undef, debug)
    /// the engine lowers to `TrapError::EL0Fault` then to `GuestFault`. Carries
    /// the raw architectural state both backends already build `el0_fault()`
    /// from. `from_el0_direct` is the ONE trap-surface bit: HVF gets a DIRECT
    /// EXCEPTION exit (authoritative PC=ELR, VA=FAR) => `true`; KVM steers the
    /// abort to the guest VBAR and catches it at the fault sentinel, latching
    /// `ELR_EL1`/`FAR_EL1` => `false`. (Matches
    /// `carrick_hal::TrapError::EL0Fault::from_el0_direct`.)
    EL0Fault {
        /// `ESR_EL1`.
        syndrome: u64,
        /// `ELR_EL1` (or authoritative exit PC).
        elr: u64,
        /// `FAR_EL1` (or authoritative exit VA).
        far: u64,
        x16: u64,
        x17: u64,
        x29: u64,
        x30: u64,
        sp: u64,
        from_el0_direct: bool,
    },

    /// A write-permission abort taken while Carrick's EL1 vector was copying
    /// state to a fork-COW user frame. The backend has restored the interrupted
    /// EL1 PC/PSTATE so resolving the frame and re-entering retries exactly the
    /// faulting vector instruction.
    Stage1CowFault { syndrome: u64, far: u64 },

    /// An EL0 `MRS` of an emulated ID/timer/cache register that trapped (Rosetta
    /// x86-on-arm + HVF). The engine's shared `emulate_el0_sys64_read` services
    /// it and re-enters; backends whose config never traps `MRS` never surface
    /// this (cf. x86's `FpDoorbell` / `Memory` defaults).
    Sys64Read {
        /// `ESR_EL1` (op0/op1/CRn/CRm/op2 decode).
        esr: u64,
    },

    /// The EL1 stage-1 TLBI maintenance trampoline finished
    /// (`run_el1_maintenance`). HVF: `hvc #1`. KVM:
    /// `MmioWrite{gpa == MAINT_SENTINEL_GPA}`. The shared maintenance loop
    /// matches on THIS instead of each backend matching its native vehicle.
    MaintenanceDone,

    /// WFI/halt with no syscall pending: the engine returns `Ok(None)`, the loop
    /// runs signal delivery and resumes.
    Halt,

    /// Cross-thread kick (HVF `hv_vcpus_exit` -> `ExitReason::CANCELED`; KVM
    /// signal -> `KVM_RUN` EINTR). The shared loop checks: if PC is in the
    /// carrick EL1 vector, swallow + re-enter; else report `Ok(None)`.
    Kicked,

    /// A backend memory exit a sparse/alias backend can resolve and retry. HVF
    /// uses this for the lazy high-VA alias re-map on a forked child's missing
    /// stage-2 entry; KVM never surfaces it (siblings share one VM). Mirrors
    /// `X86Exit::Memory{gpa}` + [`Aarch64Vmm::handle_memory_exit`] (default
    /// `Ok(false)`).
    Memory { gpa: u64, va: u64 },
}

/// Snapshot of a vCPU's full architectural register file (GPRs + stage-1 MMU
/// sysregs + V-regs + FP control), taken on the parent before `fork(2)`/`clone`/
/// `execve` and restored onto the child's rebuilt vCPU.
///
/// Promoted from `carrick-vmm-kvm/src/fork.rs::VcpuSnapshot` so HVF and KVM share
/// ONE snapshot format; the only per-VMM marshalling is
/// [`Aarch64Vcpu::snapshot`]/[`Aarch64Vcpu::restore`]. This is the FP-carrying
/// shape — `vregs`/`fpsr`/`fpcr` are real fields (a zero-stubbed FP form silently
/// corrupts a guest's NEON/FP state across fork/clone/execve and signal
/// save/restore). `.fpsr` holds FPSR and `.fpcr` holds FPCR (do NOT swap).
#[derive(Debug, Clone)]
pub struct Aarch64VcpuSnapshot {
    /// X0..X30 (the general-purpose register file).
    pub gprs: [u64; 31],
    pub pc: u64,
    pub pstate: u64,
    /// `user_pt_regs.sp` == SP_EL0 (the EL0/user stack pointer).
    pub sp_el0: u64,
    pub sp_el1: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub ttbr0: u64,
    pub ttbr1: u64,
    pub tcr: u64,
    pub sctlr: u64,
    pub mair: u64,
    pub vbar: u64,
    pub cpacr: u64,
    pub cntkctl_el1: u64,
    /// TPIDR_EL0 — the EL0 thread pointer (libc TLS base).
    pub tpidr_el0: u64,
    /// TPIDRRO_EL0 — the read-only EL0 thread pointer. `hv_vcpu_create` zeroes it
    /// and the guest can only READ it (EL1 writes it), so a fork/clone/reclaim must
    /// restore it — vDSO cpu-id / rseq read it. KVM does not use it (left 0).
    pub tpidrro_el0: u64,
    /// TPIDR_EL1 — carrick's per-vCPU scratch. HVF's syscall shim uses it only
    /// transiently to preserve x16 while checking ESR_EL1. (On KVM TPIDR_EL1
    /// backs the syscall-frame `saved_x9` stash; the snapshot carries it so a
    /// reclaim/fork round-trips that too.)
    pub tpidr_el1: u64,
    /// Architectural CONTEXTIDR_EL1, retained across CPU migration. Linux
    /// identity is published through the typed lifecycle control slot.
    pub contextidr_el1: u64,
    /// ACTLR_EL1 — incl. EnTSO (Rosetta `prctl(PR_SET_MEM_MODEL, TSO)`). Restored
    /// across fork/clone/reclaim so a rebuilt vCPU keeps hardware x86 TSO. KVM has
    /// no such bit (left 0).
    pub actlr_el1: u64,
    /// V0..V31 (the full 128-bit NEON/FP register file).
    pub vregs: [u128; 32],
    /// FPSR.
    pub fpsr: u32,
    /// FPCR.
    pub fpcr: u32,
}

/// Why a guest-lane host alias publication
/// ([`Aarch64Vmm::publish_guest_host_alias`]) did not complete, typed by what
/// the backend has already undone, so the caller's rollback cannot repeat or
/// skip a step.
#[derive(Debug)]
pub enum GuestAliasRefusal {
    /// Refused before the kernel inventory authority saw the alias. The
    /// staged alias inventory is still armed and no descriptor was submitted:
    /// the caller discards the staging and retires the VA span, exactly as
    /// the host lane does after a refused `map_aliased`.
    BeforeInventory(TrapError),
    /// The inventory was applied and publication then refused. The backend
    /// has retired every leaf of the VA span through EL1, then rolled the
    /// kernel grant and its own staged extents back, in that order, so no
    /// leaf ever names a mapping the authority no longer knows. Nothing
    /// remains staged; the caller only unregisters the alias.
    RolledBack(TrapError),
}

impl GuestAliasRefusal {
    #[must_use]
    pub fn into_error(self) -> TrapError {
        match self {
            Self::BeforeInventory(error) | Self::RolledBack(error) => error,
        }
    }
}

/// The driving vCPU's maintenance and guest publication venue. Backing
/// transactions retain their owners while invoking these synchronous steps.
pub trait Stage1Services {
    fn flush(&mut self) -> Result<(), TrapError>;
    fn guest_publication_available(&self) -> bool {
        false
    }
    /// Publish one owned transaction through EL1. The error says whether
    /// EL1 provably left nothing live ([`GuestPublishError::NotApplied`]).
    fn publish(
        &mut self,
        _txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    ) -> Result<
        carrick_mmu_core::aarch64::descriptor_txn::VerifiedDescriptorReceipt,
        GuestPublishError,
    > {
        Err(GuestPublishError::Unsettled(TrapError::Hypervisor(
            "guest descriptor publication has no driving vCPU".to_owned(),
        )))
    }
}
impl<F: FnMut() -> Result<(), TrapError>> Stage1Services for F {
    fn flush(&mut self) -> Result<(), TrapError> {
        self()
    }
}

/// Per-vCPU register/run surface. The ONLY thing genuinely per-VMM on the vCPU
/// side. HVF wraps `applevisor::Vcpu`; KVM wraps its `KvmVcpu` (which already
/// provides every method body). Supersedes the bare
/// [`carrick_hal::HvVcpu`] — it adds snapshot/restore, V-regs, FP control, and
/// fault-register reads. The genuinely-per-VMM marshalling lives here and
/// NOWHERE in the shared engine.
pub trait Aarch64Vcpu {
    /// Latch a mandatory host boundary while stopped inside Carrick transport
    /// code. Returns whether an owned clock transaction was normalized; a
    /// guest jumping into the EL0 stub without ownership remains ordinary EL0.
    fn force_clock_host_boundary(&mut self) -> Result<bool, TrapError> {
        Ok(false)
    }

    /// Associated mailbox/vCPU slot for EL1 delegation, if available.
    fn mailbox_slot(&self) -> Option<usize> {
        None
    }

    /// Publish a kick the engine now owes to the EL0 boundary to Carrick's
    /// EL1 code on this vCPU, while the vCPU is stopped. Carrick's EL1 syscall
    /// hook consults it after its last write to SPSR_EL1: a kick absorbed
    /// before that check leaves through the host, and one absorbed after it
    /// keeps the owed IRQ unmask to `eret` (`crate::owed_kick`). A backend
    /// with no EL1-served syscall path keeps this no-op default.
    fn publish_owed_kick(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    /// Whether host work is published to this vCPU's EL1 slot, without
    /// consuming it: the doorbell a host kick (`el1_zone::kick_slot`) raises
    /// before it forces the vCPU out. A scheduler-only kick (a reschedule)
    /// raises none. A backend with no EL1 slot keeps this `false` default.
    fn host_work_pending(&self) -> Result<bool, TrapError> {
        Ok(false)
    }

    /// Whether this vCPU's slot owes the in-guest scheduler a reschedule
    /// SGI, without consuming it (`ZoneTables::reschedule_owed`): what the
    /// backend's run loop raises before the vCPU runs again. The `false`
    /// default makes every unexplained kick owed host work, which always
    /// reaches the host.
    fn resched_pending(&self) -> Result<bool, TrapError> {
        Ok(false)
    }

    /// Whether a kick that cancels this vCPU at EL0 under the idle entry can
    /// be owed to the in-guest scheduler's EL0 IRQ boundary: the backend
    /// delivers the owed kick and reschedule as interrupts that survive run
    /// returns and are taken at EL0 (HVF with its in-kernel GIC). A backend
    /// answering `false` (the default, and HVF's `CARRICK_HVF_GIC=0` hatch)
    /// keeps surfacing the kick to its executor.
    fn owes_el0_kicks_to_guest_scheduler(&self) -> bool {
        false
    }

    /// Whether the `Kicked` exit [`Self::run`] just returned was a raw
    /// cross-thread cancellation (HVF `CANCELED`), not Carrick's EL1 code
    /// asking for the host at an EL0 boundary (the `hvc` kick decode). The
    /// conservative `false` default never re-enters a requested boundary.
    fn kicked_by_cancellation(&self) -> bool {
        false
    }

    // ── GPR / sysreg access ──
    fn get_reg(&self, r: Reg) -> Result<u64, TrapError>;
    fn set_reg(&mut self, r: Reg, v: u64) -> Result<(), TrapError>;
    fn get_sys_reg(&self, r: SysReg) -> Result<u64, TrapError>;
    fn set_sys_reg(&mut self, r: SysReg, v: u64) -> Result<(), TrapError>;

    // ── V-regs + FP control (aarch64 V0..V31 are full 128b) ──
    fn get_vreg(&self, n: u32) -> Result<u128, TrapError>;
    fn set_vreg(&mut self, n: u32, v: u128) -> Result<(), TrapError>;
    fn get_fpcr(&self) -> Result<u64, TrapError>;
    fn set_fpcr(&mut self, v: u64) -> Result<(), TrapError>;
    fn get_fpsr(&self) -> Result<u64, TrapError>;
    fn set_fpsr(&mut self, v: u64) -> Result<(), TrapError>;
    // NOTE: the applevisor `set_simd_fp_reg_v` C-shim (the u128-by-value ABI-bug
    // workaround) lives in the HVF impl of `set_vreg` ONLY; KVM calls its native
    // setter. This is exactly x86's "the backend provides the fix (if any)".

    // ── fault-register reads (for Aarch64Exit::EL0Fault capture) ──
    fn get_esr_el1(&self) -> Result<u64, TrapError>;
    fn get_far_el1(&self) -> Result<u64, TrapError>;

    // ── snapshot / restore (the VALUE is ISA-neutral; the I/O is per-VMM) ──
    fn snapshot(&self) -> Result<Aarch64VcpuSnapshot, TrapError>;
    fn restore(&mut self, snap: &Aarch64VcpuSnapshot) -> Result<(), TrapError>;

    /// Restore `snap` onto a FRESHLY-CREATED sibling vCPU (a `clone(CLONE_THREAD)`
    /// thread). DEFAULT: a plain [`Self::restore`] (KVM — its restore sets PC/PSTATE
    /// directly and a fresh KVM vCPU enters EL0 via its own MMIO vehicle). HVF
    /// OVERRIDES: a brand-new HVF vCPU has never transitioned to EL0, so it must
    /// start at the EL0 trampoline (in EL1h) with `SPSR_EL1=EL0t` and
    /// `ELR_EL1=snap.pc`, so the trampoline's single `eret` drops it into EL0 at the
    /// post-clone instruction — distinct from a `restore` that just resumes.
    fn restore_thread_start(&mut self, snap: &Aarch64VcpuSnapshot) -> Result<(), TrapError> {
        self.restore(snap)
    }

    /// The guest's real x9 at the trapped `svc`, IFF this backend's trap vehicle
    /// clobbered it. The EL1 sentinel vector clobbers x9 (the sentinel-store
    /// scratch) after stashing the guest's live x9 in a scratch sysreg (KVM:
    /// `TPIDR_EL1`, free at EL0). The shared `complete_syscall` restores it on every
    /// syscall return. The Linux aarch64 syscall ABI preserves x1..x30, and musl
    /// holds a live x9 across `brk(2)` (`__expand_heap` → `str x10,[x9,#920]`), so
    /// without this the guest faults on the sentinel GPA.
    ///
    /// `Some(x9)` ⟹ the vehicle clobbered x9; `complete_syscall` writes it back.
    /// DEFAULT `Ok(None)` ⟹ the vehicle leaves x9 live in the register file
    /// (HVF's `hvc #2` clobbers NO GPR), so `complete_syscall` must NOT touch it —
    /// a blanket `set_reg(X9, 0)` here would DESTROY the guest's live x9 (musl's
    /// malloc-context pointer) and fault it on the next `str x10,[x9,#920]`.
    fn get_saved_x9(&self) -> Result<Option<u64>, TrapError> {
        Ok(None)
    }

    /// Complete one ordinary syscall through this backend's return transport.
    ///
    /// The default is the established register path used by KVM: write x0 and
    /// restore x9 only when the trap vehicle reports that it clobbered it. HVF
    /// overrides this in mailbox mode so ordinary completion performs no
    /// Hypervisor.framework register calls; its diagnostic legacy mode retains
    /// the same register behavior.
    fn complete_syscall_return(&mut self, return_value: i64) -> Result<(), TrapError> {
        self.set_reg(Reg::X(0), return_value as u64)?;
        if let Some(saved_x9) = self.get_saved_x9()? {
            self.set_reg(Reg::X(9), saved_x9)?;
        }
        Ok(())
    }

    /// Complete a forwarded syscall through the native EL1 signal checkpoint
    /// before restoring EL0. Register-return test backends retain their
    /// ordinary completion; the mailbox backend selects its checkpoint action.
    fn complete_native_signal_return(
        &mut self,
        return_value: i64,
        _restart_eligible: bool,
    ) -> Result<(), TrapError> {
        self.complete_syscall_return(return_value)
    }

    fn cancel_native_owner_wait(
        &mut self,
        _origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    ) -> Result<(), TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }

    fn cancel_native_fault_wait(&mut self) -> Result<(), TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }

    /// Return an ordinary syscall result still owned by a backend response
    /// mailbox. Register-return backends keep the default: x0 is already live.
    fn pending_syscall_return(&self) -> Result<Option<i64>, TrapError> {
        Ok(None)
    }

    /// Publish that the host has replaced the live register resume context.
    ///
    /// Most backends return directly through their register file and need no
    /// extra work. HVF mailbox mode overrides this so signal injection and
    /// sigreturn bypass a pending ordinary-return payload without treating
    /// unrelated internal EL1 maintenance as a syscall response.
    fn prepare_register_resume(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    /// Publish packed namespace-visible process/thread identity for the EL0
    /// vDSO when the backend supports it. EL1 identity belongs to the lifecycle
    /// venue, independently of this physical-vCPU register publication.
    fn stamp_guest_thread_id(&self, tid: u64) -> Result<(), TrapError> {
        let _ = tid;
        Ok(())
    }

    /// Run until the next exit, decoding the backend's native trap surface into
    /// [`Aarch64Exit`]. HVF: `hv_vcpu_run` + `get_exit_info()` => EXCEPTION+ESR.EC
    /// decode (svc / abort / sys64 MRS / maint-hvc) + CANCELED => `Kicked`. KVM:
    /// `KVM_RUN` => `MmioWrite{SENTINEL => Syscall, FAULT_SENTINEL => EL0Fault,
    /// MAINT_SENTINEL => MaintenanceDone}` + EINTR => `Kicked`. `resume_pc` filled
    /// at decode time; the ENGINE owns the pending-syscall state (§2.1).
    fn run(&mut self) -> Result<Aarch64Exit, TrapError>;

    /// Force this vCPU out of `run()` from another thread (HVF `hv_vcpus_exit`;
    /// KVM `pthread_kill(SIGRTMIN)`).
    fn kick(&self) -> Result<(), TrapError>;

    /// Assert or clear a pending virtual IRQ on this vCPU.
    fn set_pending_irq(&mut self, _pending: bool) -> Result<(), TrapError> {
        Ok(())
    }

    /// Whether [`Self::set_pending_irq`] really injects an IRQ that Carrick's
    /// lower-EL IRQ vector turns into a surfaced kick. A backend answering
    /// `false` keeps the no-op default above, so an owed kick must not unmask
    /// the guest's EL0 IRQ state on its behalf.
    fn injects_kick_irq(&self) -> bool {
        false
    }

    /// Set the hardware TSO (total-store-order) memory model. HVF sets
    /// `ACTLR_EL1.EnTSO` for Rosetta; KVM keeps the no-op default. Carried
    /// separately from [`Self::set_memory_model`] so a backend that needs both a
    /// guest-prctl entrypoint and a direct bring-up entrypoint has each.
    fn set_hardware_tso(&mut self, _tso: bool) -> Result<(), TrapError> {
        Ok(())
    }

    /// `prctl(PR_SET_MEM_MODEL, TSO)`: HVF sets `ACTLR_EL1.EnTSO` for Rosetta; KVM
    /// keeps the no-op default (matches `SyscallTrap::set_memory_model`).
    fn set_memory_model(&mut self, _tso: bool) -> Result<(), TrapError> {
        Ok(())
    }

    /// The translation roots (`TTBR0_EL1`, `TTBR1_EL1`) of the task loaded on
    /// this vCPU, when guest EL1 could install them itself on a vCPU running
    /// another process's thread (EL1 increment 2): one root shared by both
    /// halves and the default memory model, the state an EL1 switch leaves
    /// alone. `None` by default (no guest scheduler on this backend).
    fn el1_switchable_roots(&self) -> Option<(u64, u64)> {
        None
    }

    /// A staged vCPU holds a task's registers as data and has never run, so it
    /// cannot execute stage-1 maintenance. It records `maintenance` and returns
    /// `true`; the task's first live executor discharges the debt before the
    /// task's first instruction. A live vCPU returns `false` and runs it.
    fn defer_stage1_maintenance(&mut self, _maintenance: Stage1Maintenance) -> bool {
        false
    }

    /// Take the maintenance a staged vCPU recorded (see
    /// [`Self::defer_stage1_maintenance`]).
    fn take_deferred_stage1_maintenance(&mut self) -> OwedStage1Maintenance {
        OwedStage1Maintenance::default()
    }

    /// Whether this vCPU returns syscalls through a vector with the
    /// resume-invalidation entry (`carrick_mem::memory::MailboxResumeLayout`),
    /// so a required invalidation can be owed to the return
    /// ([`crate::resume_invalidation`]). `false` by default.
    fn returns_syscalls_through_resume_invalidation(&self) -> bool {
        false
    }

    /// If this vCPU is stopped at a forwarded syscall's `hvc` return, move it
    /// to the resume-invalidation entry, which issues `TLBI ASIDE1IS` for the
    /// ASID in `TTBR0_EL1` and then continues exactly where it stood. `false`
    /// (nothing changed) when it stands anywhere else, or by default.
    fn resume_through_invalidation(&mut self) -> Result<bool, TrapError> {
        Ok(false)
    }
}

/// One stage-1 TLB invalidation the engine asks a vCPU to run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage1Maintenance {
    /// `tlbi vmalle1is`: every EL1&0 entry of the VM.
    AllAsids,
    /// `tlbi aside1is` for one process ASID.
    Asid(u16),
}

/// Stage-1 maintenance owed by a task that has not yet run on a live vCPU.
/// Invalidating every ASID subsumes invalidating one, and two different ASIDs
/// escalate to every ASID.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OwedStage1Maintenance {
    all_asids: bool,
    asid: Option<u16>,
}

impl OwedStage1Maintenance {
    pub fn record(&mut self, maintenance: Stage1Maintenance) {
        match maintenance {
            Stage1Maintenance::AllAsids => self.all_asids = true,
            Stage1Maintenance::Asid(asid) => match self.asid {
                None => self.asid = Some(asid),
                Some(owed) if owed == asid => {}
                Some(_) => self.all_asids = true,
            },
        }
    }

    pub fn merge(&mut self, other: Self) {
        if other.all_asids {
            self.record(Stage1Maintenance::AllAsids);
        }
        if let Some(asid) = other.asid {
            self.record(Stage1Maintenance::Asid(asid));
        }
    }

    pub fn is_none(&self) -> bool {
        !self.all_asids && self.asid.is_none()
    }

    pub fn all_asids(&self) -> bool {
        self.all_asids
    }

    /// The single maintenance that discharges this debt, if any.
    pub fn discharge(&self) -> Option<Stage1Maintenance> {
        if self.all_asids {
            Some(Stage1Maintenance::AllAsids)
        } else {
            self.asid.map(Stage1Maintenance::Asid)
        }
    }
}

/// One live guest-private writable range that fork must share read-only until
/// a stage-1 permission fault gives the writer a new frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkCowRange {
    pub va: u64,
    pub len: usize,
    pub executable: bool,
    /// The leaf is Carrick-owned EL1 state (AP=00), not an EL0 mapping. Fork
    /// arming must use AP=10 and COW publication must restore AP=00; using the
    /// ordinary user AP bits makes PSTATE.PAN reject the EL1 syscall vector's
    /// mailbox stores.
    pub kernel_only: bool,
    /// How much of the armed range one write fault privatizes.
    pub granule: CowGranule,
}

impl ForkCowRange {
    /// Whether a guest-lane fork arm adopts this range's host-published
    /// leaves as EL1-private so EL1 resolves their COW itself: EL0 private
    /// ranges armed at compound granule (the granule EL1 privatizes per
    /// fault). Kernel-only state and page-granule private file views stay
    /// with the host.
    #[must_use]
    pub const fn el1_adoptable(&self) -> bool {
        !self.kernel_only && matches!(self.granule, CowGranule::Compound)
    }
}

/// How much of a host compound one stage-1 permission fault privatizes.
///
/// Fork arms a whole private anonymous frame: every 4 KiB page of a 16 KiB
/// host compound is the same private backing, so privatizing the compound at
/// once is exact. A `MAP_PRIVATE` file view is different: Linux tracks later
/// `write(2)`s per clean 4 KiB page, so dirtying one page must leave its
/// clean siblings on the page-cache view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CowGranule {
    /// One 16 KiB host compound.
    Compound,
    /// One 4 KiB Linux page.
    Page,
}

/// Why Carrick is about to modify a fork-COW-backed byte.
///
/// Guest-visible writes must respect the process's current VMA permission.
/// Backing maintenance (for example zeroing a freshly reallocated anonymous
/// page) runs before the new VMA permission is published, so it must split the
/// physical frame without granting the guest write access to the old mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameCowWriteIntent {
    GuestVisible,
    BackingMaintenance,
    PrivilegedInternal,
}

/// VM-level memory + lifecycle. One per guest process. This is where the
/// GENUINELY-backend-specific divergence lives: fork VM rebuild, execve remap,
/// sibling spawn, host memory windows + stage-2 mapping, and the HVF-only
/// lazy-alias re-map (as the optional [`Self::handle_memory_exit`] hook). Mirrors
/// `carrick-x86`'s `X86Vmm`.
pub trait Aarch64Vmm: Sized + GuestVmBackend {
    type Vcpu: Aarch64Vcpu;

    /// What this backend really implements, declared beside the overrides
    /// that implement it. Its carrier record is admitted against this before
    /// any guest instruction ([`stamp_el1_carrier_capabilities`]).
    const PROFILE: carrick_hal::carrier::CarrierProfile = AARCH64_DEFAULT_PROFILE;

    /// Physical counter rate the backend exposes to guest EL1. A carrier
    /// with an EL1 image must answer before its first guest run.
    fn carrier_counter_frequency(&self) -> Result<carrick_guest_arch::CounterFrequency, TrapError> {
        Err(TrapError::Hypervisor(
            "carrier counter frequency unavailable before ARM guest entry".into(),
        ))
    }

    /// The instruction-cache authority for an EL0-executable publication of
    /// guest physical `[output, output + len)`: make the frame's instruction
    /// cache coherent with its contents before the descriptor is stored
    /// (`HostArenaResolver::publish_user_executable`). A backend that tracks
    /// which frames are already clean may skip those; one that cannot must
    /// invalidate. An error refuses the publication.
    fn publish_user_executable(
        &self,
        output: u64,
        len: u64,
    ) -> Result<(), carrick_mmu_core::aarch64::PageTableError>;

    /// Prepared exact-MM backing retirement; dropping it makes no changes.
    type AnonymousDiscard;

    /// The per-backend vCPU-kick handle (`KvmKickHandle` / `HvfKickHandle`).
    type KickHandle: VcpuKick + 'static;

    /// The `Send` payload `build_sibling_builder` hands a freshly spawned host
    /// thread; `materialize_sibling` turns it into a fresh `(Self, Self::Vcpu)`
    /// pair on the SAME VM (`clone(CLONE_THREAD)`) without re-registering memory.
    type SiblingBuilder: Send;
    type ProcessBuilder: Send;

    fn birth_serial_source(
        &mut self,
    ) -> Result<Arc<dyn carrick_hal::birth_serial::BirthSerialSource>, carrick_hal::TrapError> {
        Err(carrick_hal::TrapError::Hypervisor(
            "carrier birth source unavailable on this lane".into(),
        ))
    }

    fn fd_ceiling_publisher(&self) -> Option<std::sync::Arc<dyn carrick_hal::FdCeilingPublisher>> {
        None
    }

    fn foreign_mm_endpoint(&self) -> Option<carrick_hal::ForeignMmEndpoint> {
        None
    }

    /// Number of existing stage-1 table arenas reserved for native fork stock.
    fn native_fork_table_arenas(&self) -> usize {
        0
    }

    /// Retain an exclusive runtime reservation before any native fork executes.
    fn install_native_fork_stock(
        &self,
        _reservation: carrick_hal::fork_stock::NativeForkStockResources,
    ) -> Result<(), carrick_hal::TrapError> {
        Err(carrick_hal::TrapError::Hypervisor(
            "native fork stock unavailable on this lane".into(),
        ))
    }

    /// Exact carrier ASID allocator for stage-1 address spaces.
    fn carrier_asid_allocator(&self) -> Option<carrick_hal::asid::AsidAllocator> {
        None
    }

    fn frame_cow_owner_inventory(
        &self,
    ) -> Option<std::sync::Arc<dyn carrick_hal::FrameCowOwnerInventory>> {
        None
    }

    fn frame_cow_authority(&self) -> Option<std::sync::Arc<dyn carrick_hal::FrameCowAuthority>> {
        None
    }

    fn audit_executor_boundary(&mut self, _vcpu: &mut Self::Vcpu) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "AArch64 VMM does not expose executor boundary audit authority".to_owned(),
        ))
    }

    fn restore_persistent_executor_invariants(
        &mut self,
        _vcpu: &mut Self::Vcpu,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "AArch64 VMM does not expose persistent executor invariant authority".to_owned(),
        ))
    }

    fn carrier_maintenance_root(
        &self,
    ) -> Result<carrick_mem::memory::CarrierMaintenanceRoot, TrapError> {
        Err(TrapError::Hypervisor(
            "AArch64 VMM does not expose a carrier maintenance root".to_owned(),
        ))
    }

    /// Retain the host VM across guest process lifecycle operations. HVF's
    /// hvpatch lane overrides this; ordinary VMM and non-HVF backends preserve
    /// their established rebuild behavior.
    fn set_persistent_vm_lifecycle(&mut self, _enabled: bool) {}

    fn prepare_exec_address_space(
        &mut self,
        _root_slot_base: u64,
        _root_slot_size: u64,
        _asid: u16,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "AArch64 VMM does not support exact exec MM replacement".to_owned(),
        ))
    }

    fn bind_exec_predecessor_identity(
        &mut self,
        _identity: carrick_hal::ExecPredecessorIdentity,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// See `carrick_hal::ThreadedEngine::mark_exec_predecessor_shared`.
    fn mark_exec_predecessor_shared(&mut self, _shared: bool) {}

    /// Whether this backend keeps the hidden mmap arena as invalid stage-1
    /// coverage and materializes only committed VMA backing. HVPatch overrides;
    /// mature HVF VMM and KVM preserve their eager mappings.
    fn bind_deferred_anonymous_state(
        &mut self,
        _state: std::sync::Arc<carrick_guest_mem::DeferredAnonymousState>,
    ) {
    }

    fn deferred_anonymous_state(
        &self,
    ) -> Option<std::sync::Arc<carrick_guest_mem::DeferredAnonymousState>> {
        None
    }

    fn sparse_mmap_arena_enabled(&self) -> bool {
        false
    }

    /// Whether this non-sparse backend materializes private anonymous backing
    /// for a high-VA (>= `LINUX_HIGH_VA_THRESHOLD`) root reservation on first
    /// accessible protection through its alias arena (`add_alias` / `on_unmap`).
    /// Only the soft AArch64 backend overrides this to `true`; HVF sparse uses
    /// `ensure_sparse_mmap_backing` and KVM/mature-HVF keep `false`.
    fn backs_high_va_first_touch(&self) -> bool {
        false
    }

    /// Host mapping granule whose low address bits must match the file offset
    /// for a deferred private file view. Backends without a direct immutable
    /// file-view mapping return `None` and never advertise this lazy lane.
    fn private_file_view_granule(&self) -> Option<u64> {
        None
    }

    /// Retire the generic loader's eager mmap-arena mapping after the HVPatch
    /// backend is selected and stage-1 has been made inaccessible.
    fn retire_initial_mmap_arena(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    /// Ensure a committed sparse mmap range has private per-mm physical
    /// backing before stage-1 makes it accessible. Default is a no-op for
    /// backends whose boot mapping already owns the full arena.
    fn ensure_sparse_mmap_backing(
        &mut self,
        _va: u64,
        _len: usize,
        _flush_stage1: &mut dyn Stage1Services,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Materialize a committed sparse mmap range as a `MAP_PRIVATE` file
    /// mapping whose clean pages read the file's live page cache (Linux:
    /// a later `write(2)` is visible through a never-written private page)
    /// and whose first guest store privatizes exactly one 4 KiB page.
    /// `Ok(false)` means the backend cannot take the lowering for this range
    /// and the caller MUST fall back to the eager snapshot; the default is
    /// every backend without page-granular frame COW.
    fn materialize_private_file_backing(
        &mut self,
        _va: u64,
        _len: usize,
        _fd: std::os::fd::BorrowedFd<'_>,
        _offset: u64,
        _source: carrick_guest_mem::PrivateFileSource,
        _flush_stage1: &mut dyn Stage1Services,
    ) -> Result<bool, TrapError> {
        Ok(false)
    }

    /// Bind the one stage-1 editor shared by the neutral engine and backend
    /// translation/physical-COW paths.  A backend retaining a second optional
    /// manager can otherwise publish through stale/absent authority immediately
    /// after fork.
    fn bind_stage1_page_tables(&mut self, _page_tables: crate::stage1_authority::Stage1Authority) {}

    /// Ensure any stage-1 extension table arenas in `manager` have real stage-2 backing
    /// before `sync_to_host` publishes descriptor stores to them.
    fn publish_stage1_extension_arenas(
        &mut self,
        _manager: &PageTableManager,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Retire and unmap stage-1 extension table arenas belonging to `manager`.
    fn retire_stage1_extension_arenas(
        &mut self,
        _manager: &mut PageTableManager,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Record the populated prefix (high-water mark in bytes) for a stage-1 table arena at `base`.
    fn record_stage1_populated_prefix(&mut self, _base: u64, _prefix: usize) {}

    // HVPatch-only K1 frame-inventory transaction seam. Defaults preserve the
    // mature HVF VMM and KVM lanes exactly: they report no inventory authority
    // and are never called by their runtime paths.
    fn frame_inventory_extent_count(&self) -> usize {
        0
    }

    fn inventory_initial_mappings(
        &mut self,
        reservation: carrick_hal::FrameInventoryReservation,
    ) -> Result<carrick_hal::FrameInventoryCommit<()>, TrapError> {
        drop(reservation);
        Err(TrapError::Hypervisor(
            "aarch64 backend has no initial frame inventory".to_owned(),
        ))
    }

    fn begin_alias_inventory(
        &mut self,
        reservation: carrick_hal::FrameInventoryReservation,
    ) -> Result<(), TrapError> {
        drop(reservation);
        Err(TrapError::Hypervisor(
            "aarch64 backend has no alias frame inventory".to_owned(),
        ))
    }

    fn take_alias_inventory(&mut self) -> Option<carrick_hal::FrameInventoryCommit<()>> {
        None
    }

    fn abandon_alias_inventory(&mut self) -> bool {
        false
    }

    fn frame_inventory_exec_extent_counts(&self, _new_image: &AddressSpace) -> (usize, usize) {
        (0, 0)
    }

    fn inject_next_begin_exec_inventory_failure(&mut self) {}

    fn begin_exec_inventory(
        &mut self,
        retired: Option<carrick_hal::FrameInventoryReservation>,
        replacement: carrick_hal::FrameInventoryReservation,
    ) -> Result<(), TrapError> {
        drop((retired, replacement));
        Err(TrapError::Hypervisor(
            "aarch64 backend has no exec frame inventory".to_owned(),
        ))
    }

    fn take_exec_inventory(&mut self) -> Option<carrick_hal::ExecInventoryCommits> {
        None
    }

    fn apply_exec_inventory(
        &mut self,
        _replacement_mm: u64,
        _apply: &mut dyn FnMut(
            carrick_hal::FrameInventoryCommit<()>,
        )
            -> Result<carrick_hal::FrameInventoryApplyReceipt, TrapError>,
    ) -> Result<bool, TrapError> {
        Ok(false)
    }

    fn activate_exec_inventory(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    fn begin_process_inventory(
        &mut self,
        reservation: carrick_hal::FrameInventoryReservation,
    ) -> Result<(), TrapError> {
        drop(reservation);
        Err(TrapError::Hypervisor(
            "aarch64 backend has no process frame inventory".to_owned(),
        ))
    }

    /// Cancel a child-inventory reservation that never reached the backend
    /// process builder. The kernel-side transaction remains owned by the
    /// runtime's abandon guard; this releases only the backend's operation slot.
    fn cancel_process_inventory(&mut self) -> bool {
        false
    }

    fn take_process_inventory(&mut self) -> Option<carrick_hal::FrameInventoryCommit<()>> {
        None
    }

    fn begin_retirement_inventory(
        &mut self,
        reservation: carrick_hal::FrameInventoryReservation,
    ) -> Result<(), TrapError> {
        drop(reservation);
        Err(TrapError::Hypervisor(
            "aarch64 backend has no retirement frame inventory".to_owned(),
        ))
    }

    fn take_retirement_inventory(&mut self) -> Option<carrick_hal::FrameInventoryCommit<()>> {
        None
    }

    // ── memory windows + stage-2 (the hv_vm_map / KVM-slot seam) ──
    //
    // NOTE: `host_ptr` / `host_ptr_mut` / `write_gpa` are inherited from the shared
    // [`GuestVmBackend`] supertrait (ISA-neutral, signature-identical with x86).

    /// Map host memory at a stage-2 IPA. The STAGE-1 path (page-table edit) is
    /// the shared engine's job; this is only the backend stage-2 op: HVF
    /// `hv_vm_map`; KVM `KVM_SET_USER_MEMORY_REGION`. Used by the shared
    /// `map_host_alias`.
    fn map_stage2(
        &mut self,
        ipa: u64,
        host: *mut u8,
        len: u64,
        perms: MemPerms,
    ) -> Result<(), TrapError>;

    /// Resolve a backend memory exit. HVF overrides for the lazy high-VA alias
    /// re-map (lookup_shared_alias + `hv_vm_map` on a forked child's missing
    /// stage-2 entry — the one HVF-only cluster). KVM keeps the default
    /// `Ok(false)`: siblings share one VM, fork relies on Linux COW, no analogue.
    /// Mirrors `X86Vmm::handle_memory_exit`.
    fn handle_memory_exit(&mut self, _gpa: u64, _va: u64) -> Result<bool, TrapError> {
        Ok(false)
    }

    /// Attach backend memory-route evidence to a vCPU run failure. The default
    /// preserves the original error; pointer-backed transports may override to
    /// distinguish a protocol failure from a stale stage-1/stage-2 route.
    fn enrich_vcpu_run_error(&self, _vcpu: &Self::Vcpu, error: TrapError) -> TrapError {
        error
    }

    // ── guest-memory access (the GuestMemory backing seam) ──
    //
    // The PROT_NONE EFAULT gate is keyed on the guest VA and lives in the engine's
    // default `read_bytes`/`write_bytes` (via [`Self::protections`]); the backend
    // hooks below do the BACKING access only, on the stage-1-TRANSLATED IPA, so a
    // `repoint_private` overlay / high-VA alias resolves to the page the guest's
    // OWN EL0 accesses hit rather than the stale shared aperture the VA still
    // covers. For an identity VA `ipa == va`. (HVF: discrete per-region windows;
    // KVM: `GuestRam::safe_access_translated_raw`.)

    /// Read live guest memory at guest-PHYSICAL `gpa` (no VA translation, no
    /// PROT_NONE gate). The shared run-elf / page-table seed paths read raw GPAs
    /// (e.g. the live stage-1 page-table region, an `execve` path string).
    fn read_gpa(&self, gpa: u64, len: usize) -> Result<Vec<u8>, TrapError>;

    /// The PROT_NONE set the engine's default `read_bytes`/`write_bytes` gate on
    /// (keyed on the guest VA). `Some(..)` so the gate fires; the backend owns the
    /// set (KVM in `GuestRam`, shared across siblings) so a sibling thread's
    /// `mprotect(PROT_NONE)` is observed here.
    fn protections(&self) -> Option<LegacyProtectionRead<'_>>;

    /// Exact private writable ranges owned by this mm. HVPatch consumes this
    /// before cloning the stage-1 graph; reference backends retain the empty
    /// default because their host VM mechanism supplies fork COW.
    fn fork_cow_ranges(&mut self) -> Vec<ForkCowRange> {
        Vec::new()
    }

    fn arm_frame_cow_ranges(&mut self, _ranges: &[ForkCowRange]) {}

    /// Fresh host anonymous mappings the most recent `build_process_builder`
    /// created for the child's per-mm backing (`0` when every backing came
    /// from a carrier pool). Backends without in-process fork report `0`.
    fn last_fork_host_mapping_allocations(&self) -> u64 {
        0
    }

    /// Mapping and alias rows visited by the most recent `fork_cow_ranges`
    /// (`0` when its cached projection was reused).
    fn last_fork_projection_rows_visited(&self) -> u64 {
        0
    }

    /// Exact pre-fork arm metadata. A failed fork must restore this vector,
    /// rather than subtracting the newly requested ranges (which destroys
    /// overlapping pre-existing arms).
    fn frame_cow_arm_snapshot(&self) -> Vec<ForkCowRange> {
        Vec::new()
    }

    fn restore_frame_cow_arm_snapshot(&mut self, _snapshot: Vec<ForkCowRange>) {}

    fn armed_frame_cow_ranges(&self, _va: u64, _len: usize) -> Vec<ForkCowRange> {
        Vec::new()
    }

    /// Sample why the MM `engine_authority` plans with is on the host lane at
    /// `site` (nothing when it is guest-owned), in the backend's
    /// carrier-scoped accounting. The backend also reports when its own lane
    /// authority is a different object than the engine's.
    fn record_host_lane_sample(
        &self,
        _site: crate::stage1_authority::GuestLaneSite,
        _engine_authority: &crate::stage1_authority::Stage1Authority,
    ) {
    }

    /// Record whether a lane selection made EL1 the owner of this MM's live
    /// descriptors, in the backend's carrier-scoped accounting.
    fn record_guest_descriptor_lane(
        &self,
        _outcome: Result<
            crate::stage1_authority::GuestLaneSelection,
            carrick_mmu_core::aarch64::GuestLaneRefusal,
        >,
    ) {
    }

    /// Bind the exact first-load authority to its already retained live
    /// backing before owner selection opens the address-space gate.
    fn prepare_first_load_owner_backing(
        &self,
        _authority: &crate::stage1_authority::Stage1Authority,
        _protections: &carrick_guest_mem::UserMemoryAuthority,
        _token: carrick_el1_abi::PortalClosedRootBind,
    ) -> Result<(), TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }

    fn bind_frame_cow(
        &mut self,
        _authority: std::sync::Arc<dyn carrick_hal::FrameCowAuthority>,
        _identity: carrick_hal::FrameCowIdentity,
    ) {
    }

    fn prepare_el1_frame_grant(
        &mut self,
        _request: carrick_hal::El1FrameGrantRequest,
    ) -> Result<Option<carrick_hal::threaded::PreparedEl1FrameGrant>, TrapError> {
        Ok(None)
    }

    /// Undo exactly what [`Self::prepare_el1_frame_grant`] published for a
    /// grant whose leaves were never exposed. `Ok(false)`: the span no
    /// longer holds that grant's backing; nothing changed.
    fn roll_back_el1_frame_grant(
        &mut self,
        _grant: carrick_hal::threaded::El1FrameGrantRollback,
    ) -> Result<bool, TrapError> {
        Err(TrapError::Hypervisor(
            "backend prepared no EL1 frame grant".to_owned(),
        ))
    }

    /// Finish what [`Self::prepare_el1_frame_grant`] deferred until EL1's
    /// verified receipt: retire a replaced predecessor, register the grant.
    fn complete_el1_frame_grant(
        &mut self,
        _grant: carrick_hal::threaded::El1FrameGrantRollback,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "backend prepared no EL1 frame grant".to_owned(),
        ))
    }

    /// Refresh fork-private process state after the child frame inventory and
    /// exact MM/COW authority are live, but before the child enters guest code.
    fn refresh_fork_process_state(
        &mut self,
        _flush_stage1: &mut dyn Stage1Services,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    fn resolve_frame_cow_fault(
        &mut self,
        _syndrome: u64,
        _far: u64,
        _ttbr0: u64,
        _flush_stage1: &mut dyn Stage1Services,
    ) -> Result<carrick_hal::CowFaultResolution, TrapError> {
        Ok(carrick_hal::CowFaultResolution::NotCow)
    }

    /// Refresh per-vCPU host pointers whose guest VA may have moved to a new
    /// physical backing during the just-completed stage-1 COW. Backends without
    /// host pointers into guest-owned mappings keep the no-op default.
    fn refresh_vcpu_after_frame_cow(&self, _vcpu: &mut Self::Vcpu) -> Result<(), TrapError> {
        Ok(())
    }

    fn ensure_frame_cow_write(
        &mut self,
        _va: u64,
        _len: usize,
        _intent: FrameCowWriteIntent,
        _flush_stage1: &mut dyn Stage1Services,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Authenticate the final stage-1 protection published after a backing-
    /// maintenance COW. HVPatch uses this to close the signed structural
    /// transaction; reference backends have no deferred COW receipt.
    fn observe_frame_cow_protection(
        &mut self,
        _va: u64,
        _len: usize,
        _prot: u64,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Publish an alias through EL1 and commit its ownership metadata while
    /// retaining exact-MM exclusion and all destination owner pins. Private
    /// content is seeded before publication; shared aliases never copy bytes.
    fn repoint_guest_alias(
        &mut self,
        _va: u64,
        _target_ipa: u64,
        _len: usize,
        _content: Option<&[u8]>,
        _access: carrick_mmu_core::aarch64::UserLeafAccess,
        _services: &mut dyn Stage1Services,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "backend cannot publish guest aliases".to_owned(),
        ))
    }

    /// Publish semantic VA ownership after `MAP_FIXED|MAP_PRIVATE` repoints a
    /// live stage-1 leaf into an existing private-overlay frame. The stage-2
    /// extent already exists; HVPatch records only the VA→global-frame edge so
    /// later fork arming and inventory use the translated owner.
    fn publish_private_repoint(
        &mut self,
        _va: u64,
        _overlay_ipa: u64,
        _len: usize,
        _access: carrick_mmu_core::aarch64::UserLeafAccess,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Publish semantic VA ownership after `MREMAP_FIXED` repoints a live
    /// stage-1 leaf into an existing shared extent. The stage-2 extent
    /// already exists; HVPatch records the alias and mapped region edge.
    fn publish_shared_repoint(
        &mut self,
        _va: u64,
        _target_ipa: u64,
        _len: usize,
        _access: carrick_mmu_core::aarch64::UserLeafAccess,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Backing READ of `[va, va+len)` whose stage-1 translation is `ipa`. The
    /// engine already ran the PROT_NONE gate (on `va`); this does the IPA-translated
    /// single-region backing copy. NULL-guard + single-window bounds live in the
    /// backend.
    fn translated_read(&self, va: u64, ipa: u64, len: usize) -> Result<Vec<u8>, MemoryError>;

    /// Backing read for core capture while the caller holds the exact MM's
    /// EL1-editor exclusion. The default is the ordinary translated read;
    /// owner-routed backends read the selected backing directly instead of
    /// re-entering the owner's transfer portal behind the held gate.
    fn translated_read_excluded(
        &self,
        _excluded: &carrick_sched_core::ExcludedEditor<'_>,
        va: u64,
        ipa: u64,
        len: usize,
    ) -> Result<Vec<u8>, MemoryError> {
        self.translated_read(va, ipa, len)
    }

    /// Backing WRITE of `bytes` to `[va, va+len)` whose stage-1 translation is
    /// `ipa`. Symmetric to [`Self::translated_read`].
    fn translated_write(&mut self, va: u64, ipa: u64, bytes: &[u8]) -> Result<(), MemoryError>;

    /// Record/clear a PROT_NONE range (the HOST-SIDE EFAULT bookkeeping). The
    /// COMPLEMENTARY guest-side enforcement (so the guest's OWN EL0 access faults)
    /// is the engine's stage-1 `protect_range`/`unmap_range` (page-table edit +
    /// TLBI). Keyed on the guest VA.
    fn set_no_access(&mut self, address: u64, len: usize, no_access: bool);

    /// Scrub the physical backing of `[address, address+len)`, BYPASSING the
    /// PROT_NONE check — clears a reused/`munmap`'d region whose stale bytes must
    /// never resurface after a later `mprotect` makes it readable.
    fn zero_backing(&mut self, address: u64, len: usize) -> Result<(), MemoryError>;

    /// Host wait address plus Linux-visible waiter-count key for a guest futex
    /// word IFF it lives in a `MAP_SHARED` region. `None` for private/COW words,
    /// which stay in-process via the parking-lot `FutexTable`.
    fn shared_futex_location(&self, _backing_gpa: Gpa) -> Option<SharedFutexLocation> {
        None
    }

    /// Back a dynamic mmap (`DispatchOutcome::MapHostAlias`): mmap the host
    /// file/anon backing described by `backing` and register a fresh stage-2
    /// alias slot, returning the `(gpa, writable)` the engine then threads into
    /// the SHARED stage-1 `map_aliased` edit. KVM derives the alias GPA from the
    /// VA inside its <1 TiB arena; HVF maps at a low alias IPA. The STAGE-1 path
    /// stays in the engine. A file backing transfers ownership of a dup: every
    /// backend closes it (by dropping it) on every return/unwind path. Until a
    /// returned error certifies zero mutation, the generic runtime fail-stops
    /// rather than resuming the guest after cleanup.
    fn add_alias(
        &mut self,
        va: u64,
        ipa: u64,
        len: u64,
        payload: &[u8],
        backing: HostAliasBacking,
    ) -> Result<(u64, bool), TrapError>;

    /// Guest-owned lane half of `map_host_alias`, after [`Self::add_alias`]
    /// staged the alias frame inventory. Applies that inventory to the kernel
    /// authority FIRST, so the EL1 `MapAlias` names the mapping's real
    /// inventory revision, then publishes the VA -> `gpa` leaves through the
    /// driving vCPU. A refusal reports how far it got; see
    /// [`GuestAliasRefusal`].
    fn publish_guest_host_alias(
        &mut self,
        _va: u64,
        _gpa: u64,
        _len: u64,
        _writable: bool,
        _services: &mut dyn Stage1Services,
    ) -> Result<(), GuestAliasRefusal> {
        Err(GuestAliasRefusal::BeforeInventory(TrapError::Hypervisor(
            "backend cannot publish guest host aliases".to_owned(),
        )))
    }

    /// Guest-owned lane `restore_shared_identity`: republish `[va, va+len)`
    /// of the shared aperture onto its own identity IPA through EL1, named by
    /// the aperture's live inventory extent. Like the host lane, this edits
    /// only stage-1; no alias or ownership metadata is recorded.
    fn restore_guest_shared_identity(
        &mut self,
        _va: u64,
        _len: usize,
        _services: &mut dyn Stage1Services,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "backend cannot restore guest shared identity".to_owned(),
        ))
    }

    /// Prepare private-anonymous backing retirement before any stage-1 edit.
    /// `None` refuses without mutation. The caller owns MM mutation exclusion.
    fn prepare_anonymous_discard(
        &self,
        _va: u64,
        _len: usize,
    ) -> Result<Option<Self::AnonymousDiscard>, TrapError> {
        Ok(None)
    }

    /// Commit after stage-1 removal and TLBI. Failures are indeterminate to the
    /// caller; a backend must preserve exact owner generations and fork peers.
    fn commit_anonymous_discard(
        &mut self,
        _prepared: Self::AnonymousDiscard,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "anonymous discard unsupported".into(),
        ))
    }

    /// Called by the engine's `unmap_range`/`unmap_alias_range` only AFTER the
    /// checked stage-1 edit and TLBI complete, so an edit failure leaves a
    /// backend's process-shared alias index (HVF's `alias_registry`) intact and
    /// consistent with its still-owned backing. KVM has no such index; default
    /// no-op.
    fn on_unmap(&mut self, _va: u64, _len: usize) -> Result<(), TrapError> {
        Ok(())
    }

    /// Whether the engine saves/restores guest FP/SIMD across signal delivery (the
    /// `InjectParams::fpsimd_enabled` flag for inject + restore). HVF gates this on
    /// `CARRICK_NO_FPSIMD` (differential measurement); KVM keeps the default `true`.
    fn fpsimd_enabled(&self) -> bool {
        true
    }

    /// Export task-owned syscall continuation independently of executor-local
    /// mailbox storage. Non-mailbox backends have no continuation payload.
    fn task_continuation(
        &self,
        _vcpu: &Self::Vcpu,
    ) -> Result<Option<carrick_hal::threaded::Aarch64SyscallContinuationV1>, TrapError> {
        Ok(None)
    }

    /// Remove task-owned mailbox continuation state at an executor switch
    /// without releasing or replacing the executor's live mailbox slot/vCPU.
    fn take_task_continuation_for_executor_switch(
        &mut self,
        _vcpu: &mut Self::Vcpu,
    ) -> Result<Option<carrick_hal::threaded::Aarch64SyscallContinuationV1>, TrapError> {
        Err(TrapError::Hypervisor(
            "aarch64 backend does not support persistent executor mailbox detach".to_owned(),
        ))
    }

    /// Install task-owned continuation state into the already-live executor
    /// mailbox. This must not allocate a slot or recreate the vCPU.
    fn install_task_continuation_for_executor_switch(
        &mut self,
        _vcpu: &mut Self::Vcpu,
        _continuation: Option<carrick_hal::threaded::Aarch64SyscallContinuationV1>,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "aarch64 backend does not support persistent executor mailbox attach".to_owned(),
        ))
    }

    /// Backing-only fixed-size READ into `dst` whose stage-1 translation is `ipa`,
    /// the no-alloc hot path (`read_u32`/`read_u64`/struct headers). Default:
    /// allocate via [`Self::translated_read`] + copy. HVF overrides to
    /// `volatile`-copy straight into `dst`.
    fn translated_read_into(&self, va: u64, ipa: u64, dst: &mut [u8]) -> Result<(), MemoryError> {
        let bytes = self.translated_read(va, ipa, dst.len())?;
        dst.copy_from_slice(&bytes);
        Ok(())
    }

    fn atomic_load_user_u32(&self, va: u64) -> Result<u32, MemoryError> {
        let _ = va;
        Err(MemoryError::Unsupported)
    }

    fn atomic_compare_exchange_user_u32(
        &mut self,
        va: u64,
        expected: u32,
        desired: u32,
    ) -> Result<u32, MemoryError> {
        let _ = (va, expected, desired);
        Err(MemoryError::Unsupported)
    }

    /// Backing WRITE that bypasses the guest-visible WRITE permission (a
    /// carrick-INTERNAL frame the guest must receive even into a guest-read-only
    /// mapping: vdso vvar, the signal frame, bootstrap). The host page is writable;
    /// only the guest-visible permission is bypassed. Default: the permission-checked
    /// [`Self::translated_write`] (KVM models no per-mapping write-permission split).
    /// HVF overrides to its unchecked writer.
    fn translated_write_unchecked(
        &mut self,
        va: u64,
        ipa: u64,
        bytes: &[u8],
    ) -> Result<(), MemoryError> {
        self.translated_write(va, ipa, bytes)
    }

    /// Whether every byte of `[va, va+len)` is currently guest-WRITABLE (signal
    /// delivery uses this to detect an unwritable SA_ONSTACK alt-stack → Linux
    /// `force_sigsegv`). Default `true` (KVM models no per-mapping write-permission
    /// flag); HVF checks its per-region `guest_writable` + PROT_NONE set.
    fn guest_range_is_writable(&self, _va: u64, _len: usize) -> bool {
        true
    }

    /// Zero-copy host access to a CONTIGUOUS guest range, valid IFF the whole
    /// `[va, va+len)` is one mapped region (and, for writes, guest-writable).
    /// A read source is returned as an admitted [`carrick_guest_mem::HostRead`]
    /// that retains its backing; a write destination is a request admitted by
    /// `begin_host_write`. `None` ⇒ the caller falls back to
    /// `read_bytes`/`write_bytes`. Default `None` (KVM uses the identity copy
    /// path); HVF resolves and retains its region.
    fn host_read(&self, _va: u64, _len: usize) -> Option<carrick_guest_mem::HostRead> {
        None
    }
    fn host_ptr_for_write(&mut self, _va: u64, _len: usize) -> Option<*mut u8> {
        None
    }

    /// See GuestMemory's raw-destination bracket. Backends with content
    /// dependencies retain exact backing and revoke before host writes start.
    fn begin_host_write(
        &mut self,
        _ranges: &[carrick_guest_mem::HostWriteRange],
    ) -> Result<(), MemoryError> {
        Ok(())
    }
    fn finish_host_write(&mut self, _ranges: &[carrick_guest_mem::HostWriteRange]) {}

    // ── vCPU lifecycle ──

    /// Create a fresh vCPU bound to this VM.
    fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError>;

    /// `execve(2)` image replacement. KVM remaps slots in place on the live VM;
    /// HVF rebuilds the VM. The shared `execve_into` calls this then reprograms
    /// sysregs (shared `program_sysregs`) + clears pending state.
    fn execve_rebuild(
        &mut self,
        vcpu: &mut Self::Vcpu,
        new_image: &AddressSpace,
    ) -> Result<(), TrapError>;

    fn exec_stage1_replacement(&self) -> ExecStage1Replacement {
        ExecStage1Replacement::Image(None)
    }

    /// Replacement PROT_NONE authority installed by the just-completed exec.
    /// Backends whose protection gate lives entirely behind `GuestVmBackend`
    /// keep the default; HVPatch returns the exact Arc owned by its new task
    /// projection so a persistent detach/reload cannot resurrect the
    /// predecessor's ranges.
    fn exec_protections(&self) -> Option<UserMemoryAuthority> {
        None
    }
    fn install_user_memory_authority(
        &mut self,
        authority: UserMemoryAuthority,
    ) -> Result<(), TrapError> {
        if authority.owner().is_some() {
            return Err(TrapError::Hypervisor(
                "backend lacks owner memory authority admission".into(),
            ));
        }
        Ok(())
    }

    // NOTE: `process_exit_cleanup` is inherited from the shared [`GuestVmBackend`]
    // supertrait (ISA-neutral hook, signature-identical with x86).

    // ── threaded sibling lifecycle (the generic ThreadedEngine drives these) ──

    /// A kick handle for the current vCPU thread (the engine's `kick_handle`).
    fn kick_handle(&self) -> Self::KickHandle;

    // NOTE: `wait_for_vcpu_slot` / `vcpu_budget` / `reclaims` are inherited from the
    // shared [`GuestVmBackend`] supertrait (ISA-neutral, signature-identical with
    // x86).

    /// Build the `Send` payload a `clone(CLONE_THREAD)` sibling needs to add its
    /// own vCPU on the SAME VM (shared VM handle + window descriptors + a
    /// live-vcpu ticket). KVM `build_sibling_spec` (ignores `vcpu`); HVF publishes
    /// its VM + clones the mapping list and needs `vcpu` to snapshot the parent.
    /// `entry` carries the new thread's `clone` deltas (return value / child stack /
    /// TLS).
    fn build_sibling_builder(
        &self,
        vcpu: &Self::Vcpu,
        entry: GuestEntryRegs,
    ) -> Result<Self::SiblingBuilder, TrapError>;

    /// On the sibling thread, turn the builder into a fresh `(VM, vCPU)` on the
    /// SAME VM. KVM `materialize_sibling`; the engine restores the seeded snapshot
    /// and SHARES the protections/page_tables Arc.
    fn materialize_sibling(builder: Self::SiblingBuilder) -> Result<(Self, Self::Vcpu), TrapError>;

    /// Retain physical backing for an exact owner-selected lazy file window.
    ///
    /// Every backend answers this itself. `Declined` refuses the fault, and
    /// the guest then gets the fault's original signal, so a backend that
    /// can't serve a valid lazy file page must fail loudly instead: a
    /// default here once turned such pages into a wrong `SIGSEGV` (#1236).
    fn prepare_owner_frame_grant(
        &self,
        target: crate::user_transfer::TransferTarget,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<crate::user_transfer::TransferPreparation, TrapError>;

    fn owner_transfer_custody(&self) -> Option<Box<crate::user_transfer::ErasedPhysicalCustody>> {
        None
    }

    /// Allocate physical child capacity without inspecting host VMA policy.
    fn prepare_owner_fork_builder(
        &self,
        _request: &mut ProcessForkRequest,
    ) -> Result<Box<dyn crate::fork::PhysicalForkBuilder<Self::ProcessBuilder>>, TrapError> {
        Err(TrapError::Hypervisor(
            "backend has no production owner fork adapter".into(),
        ))
    }

    fn build_process_builder(
        &self,
        _request: ProcessForkRequest,
        _page_tables: &mut PageTableManager,
        _cow_ranges: &[ForkCowRange],
    ) -> Result<Self::ProcessBuilder, TrapError> {
        Err(TrapError::Hypervisor(
            "aarch64 backend does not support in-process fork".to_owned(),
        ))
    }

    fn materialize_process(
        _builder: Self::ProcessBuilder,
    ) -> Result<(Self, Self::Vcpu), TrapError> {
        Err(TrapError::Hypervisor(
            "aarch64 backend does not support in-process fork".to_owned(),
        ))
    }

    /// Publish backend metadata that must not become globally visible until
    /// the fresh vCPU register file has been restored successfully.
    fn commit_process_materialization(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    /// Undo a backend process materialization whose fresh-vCPU restore failed.
    /// The default backend has no persistent stage-2/alias publication.
    fn abort_process_materialization(&mut self, vcpu: &mut Self::Vcpu) -> Result<(), TrapError> {
        self.destroy_vcpu_on_thread_exit(vcpu);
        Ok(())
    }

    /// Set SP_EL0 on a vfork child given an explicit `child_stack`, through
    /// `&self` (the shared loop holds only `&engine`).
    fn set_guest_sp(&self, vcpu: &Self::Vcpu, sp: u64) -> Result<(), TrapError>;

    /// A FRESH kick registry for the CHILD of a guest `fork(2)` (only the calling
    /// thread survived `libc::fork`). KVM `fresh_fork_kicker`.
    fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry>;

    // ── multithreaded-fork sibling lifecycle (HVF-only; KVM defaults no-op) ──
    //
    // A MULTITHREADED guest fork on HVF must quiesce sibling vCPUs, destroy them
    // so the forker can `hv_vm_destroy` before `libc::fork`, then republish the
    // rebuilt VM for them to recreate vCPUs in. KVM siblings share ONE VM and rely
    // on Linux COW, so none of this is needed (defaults).

    /// A guest thread is exiting: destroy its vCPU (freeing an HVF concurrent-vCPU
    /// slot). KVM no-op (vCPU drops with the engine).
    fn destroy_vcpu_on_thread_exit(&mut self, _vcpu: &mut Self::Vcpu) {}
}

/// Enter the existing fatal signal checkpoint from an exact EL0 frame.
/// The transport has selected NativeOwnerCancel in an Idle mailbox. No GPR,
/// user stack or syscall return is changed; PC is published last.
pub fn enter_native_owner_cancel_el0<C: Aarch64Vcpu>(
    vcpu: &mut C,
    mailbox: carrick_guest_mem::GuestVa,
) -> Result<(), TrapError> {
    let pc = vcpu.get_reg(Reg::Pc)?;
    let pstate = vcpu.get_reg(Reg::Pstate)?;
    if pstate & 0xf != 0 {
        return Err(TrapError::Hypervisor(
            "native owner cancellation requires an EL0 frame".into(),
        ));
    }
    enter_native_fatal_frame(vcpu, mailbox, pc, pstate)
}

/// Enter the native signal checkpoint from an exact EL0 frame.
pub fn enter_native_signal_checkpoint_el0<C: Aarch64Vcpu>(
    vcpu: &mut C,
    mailbox: carrick_guest_mem::GuestVa,
) -> Result<(), TrapError> {
    let pc = vcpu.get_reg(Reg::Pc)?;
    let pstate = vcpu.get_reg(Reg::Pstate)?;
    if pstate & 0xf != 0 {
        return Err(TrapError::Hypervisor(
            "native signal checkpoint requires an EL0 frame".into(),
        ));
    }
    enter_native_hook_frame(
        vcpu,
        mailbox,
        pc,
        pstate,
        carrick_mem::memory::el0_signal_hook_entry(),
    )
}

/// A fault may stop directly at EL0 or after the fault HVC restored every
/// user GPR and placed the user return frame in ELR_EL1/SPSR_EL1. Select that
/// frame before entering fatal custody; the HVC PC is never a user resume PC.
pub fn enter_native_fault_cancel<C: Aarch64Vcpu>(
    vcpu: &mut C,
    mailbox: carrick_guest_mem::GuestVa,
) -> Result<(), TrapError> {
    let stopped_pstate = vcpu.get_reg(Reg::Pstate)?;
    let (pc, pstate) = match stopped_pstate & 0xf {
        0 => (vcpu.get_reg(Reg::Pc)?, stopped_pstate),
        4 | 5 => (vcpu.get_reg(Reg::ElrEl1)?, vcpu.get_reg(Reg::SpsrEl1)?),
        _ => {
            return Err(TrapError::Hypervisor(
                "native fault cancellation has no user exception frame".into(),
            ));
        }
    };
    if pstate & 0xf != 0 {
        return Err(TrapError::Hypervisor(
            "native fault cancellation requires a saved EL0 frame".into(),
        ));
    }
    enter_native_fatal_frame(vcpu, mailbox, pc, pstate)
}

fn enter_native_fatal_frame<C: Aarch64Vcpu>(
    vcpu: &mut C,
    mailbox: carrick_guest_mem::GuestVa,
    pc: u64,
    pstate: u64,
) -> Result<(), TrapError> {
    enter_native_hook_frame(
        vcpu,
        mailbox,
        pc,
        pstate,
        carrick_mem::memory::native_owner_cancel_entry(),
    )
}

fn enter_native_hook_frame<C: Aarch64Vcpu>(
    vcpu: &mut C,
    mailbox: carrick_guest_mem::GuestVa,
    pc: u64,
    pstate: u64,
    entry_pc: u64,
) -> Result<(), TrapError> {
    const EL1H_DAIF_MASKED: u64 = 0x3c5;
    for (reg, value) in [
        (Reg::ElrEl1, pc),
        (Reg::SpsrEl1, pstate),
        (Reg::SpEl1, mailbox.raw()),
        (Reg::Pstate, EL1H_DAIF_MASKED),
        (Reg::Pc, entry_pc),
    ] {
        vcpu.set_reg(reg, value)?;
    }
    Ok(())
}

#[cfg(test)]
mod completion_tests {
    use super::*;

    struct RegisterCompletionVcpu {
        writes: Vec<(Reg, u64)>,
        saved_x9: Option<u64>,
        el0: Option<(u64, u64)>,
        saved_user: (u64, u64),
    }

    impl Aarch64Vcpu for RegisterCompletionVcpu {
        fn get_reg(&self, r: Reg) -> Result<u64, TrapError> {
            Ok(match (self.el0, r) {
                (Some((pc, _)), Reg::Pc) => pc,
                (Some((_, pstate)), Reg::Pstate) => pstate,
                (_, Reg::ElrEl1) => self.saved_user.0,
                (_, Reg::SpsrEl1) => self.saved_user.1,
                _ => 0,
            })
        }

        fn set_reg(&mut self, r: Reg, v: u64) -> Result<(), TrapError> {
            self.writes.push((r, v));
            Ok(())
        }

        fn get_sys_reg(&self, _r: SysReg) -> Result<u64, TrapError> {
            Ok(0)
        }

        fn set_sys_reg(&mut self, _r: SysReg, _v: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn get_vreg(&self, _n: u32) -> Result<u128, TrapError> {
            Ok(0)
        }

        fn set_vreg(&mut self, _n: u32, _v: u128) -> Result<(), TrapError> {
            Ok(())
        }

        fn get_fpcr(&self) -> Result<u64, TrapError> {
            Ok(0)
        }

        fn set_fpcr(&mut self, _v: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn get_fpsr(&self) -> Result<u64, TrapError> {
            Ok(0)
        }

        fn set_fpsr(&mut self, _v: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn get_esr_el1(&self) -> Result<u64, TrapError> {
            Ok(0)
        }

        fn get_far_el1(&self) -> Result<u64, TrapError> {
            Ok(0)
        }

        fn snapshot(&self) -> Result<Aarch64VcpuSnapshot, TrapError> {
            Err(TrapError::Hypervisor("unused test snapshot".into()))
        }

        fn restore(&mut self, _snap: &Aarch64VcpuSnapshot) -> Result<(), TrapError> {
            Ok(())
        }

        fn get_saved_x9(&self) -> Result<Option<u64>, TrapError> {
            Ok(self.saved_x9)
        }

        fn run(&mut self) -> Result<Aarch64Exit, TrapError> {
            Ok(Aarch64Exit::Halt)
        }

        fn kick(&self) -> Result<(), TrapError> {
            Ok(())
        }
    }

    #[test]
    fn native_owner_cancel_el0_enters_fatal_hook_without_user_register_writes() {
        let mut vcpu = RegisterCompletionVcpu {
            writes: Vec::new(),
            saved_x9: None,
            el0: Some((0x4000, 0x6000_0000)),
            saved_user: (0, 0),
        };
        enter_native_owner_cancel_el0(&mut vcpu, carrick_guest_mem::GuestVa::new(0x1000)).unwrap();
        assert_eq!(
            vcpu.writes,
            [
                (Reg::ElrEl1, 0x4000),
                (Reg::SpsrEl1, 0x6000_0000),
                (Reg::SpEl1, 0x1000),
                (Reg::Pstate, 0x3c5),
                (Reg::Pc, carrick_mem::memory::native_owner_cancel_entry()),
            ]
        );
        vcpu.writes.clear();
        vcpu.el0 = Some((0x4000, 0x3c5));
        assert!(
            enter_native_owner_cancel_el0(&mut vcpu, carrick_guest_mem::GuestVa::new(0x1000))
                .is_err()
        );
        assert!(vcpu.writes.is_empty());
    }

    #[test]
    fn native_fault_cancel_hvc_uses_saved_user_frame_without_syscall() {
        let mut vcpu = RegisterCompletionVcpu {
            writes: Vec::new(),
            saved_x9: None,
            el0: Some((0xffff_0000_1000, 0x3c5)),
            saved_user: (0x4020, 0x6000_0000),
        };
        enter_native_fault_cancel(&mut vcpu, carrick_guest_mem::GuestVa::new(0x1000)).unwrap();
        assert_eq!(
            vcpu.writes,
            [
                (Reg::ElrEl1, 0x4020),
                (Reg::SpsrEl1, 0x6000_0000),
                (Reg::SpEl1, 0x1000),
                (Reg::Pstate, 0x3c5),
                (Reg::Pc, carrick_mem::memory::native_owner_cancel_entry()),
            ]
        );
    }

    #[test]
    fn native_fault_cancel_direct_preserves_user_frame_and_rejects_kernel_fault() {
        let mut vcpu = RegisterCompletionVcpu {
            writes: Vec::new(),
            saved_x9: None,
            el0: Some((0x4040, 0xa000_0000)),
            saved_user: (0xdead, 0x3c5),
        };
        enter_native_fault_cancel(&mut vcpu, carrick_guest_mem::GuestVa::new(0x1000)).unwrap();
        assert_eq!(
            vcpu.writes,
            [
                (Reg::ElrEl1, 0x4040),
                (Reg::SpsrEl1, 0xa000_0000),
                (Reg::SpEl1, 0x1000),
                (Reg::Pstate, 0x3c5),
                (Reg::Pc, carrick_mem::memory::native_owner_cancel_entry()),
            ]
        );
        vcpu.writes.clear();
        vcpu.el0 = Some((0xffff_0000_1000, 0x3c5));
        assert!(
            enter_native_fault_cancel(&mut vcpu, carrick_guest_mem::GuestVa::new(0x1000)).is_err()
        );
        assert!(vcpu.writes.is_empty());
    }

    #[test]
    fn default_complete_syscall_return_preserves_register_transport() {
        let mut vcpu = RegisterCompletionVcpu {
            writes: Vec::new(),
            saved_x9: Some(0x9999),
            el0: None,
            saved_user: (0, 0),
        };
        vcpu.complete_syscall_return(-9).expect("completion");
        assert_eq!(
            vcpu.writes,
            vec![(Reg::X(0), (-9_i64) as u64), (Reg::X(9), 0x9999)]
        );
    }
}
