//! `carrick-hal` — the carrick Hardware Abstraction Layer.
//!
//! Traits-only leaf crate: zero OS / hypervisor dependencies. Holds the
//! runtime↔engine contract (`SyscallTrap`, `TrapError`),
//! the raw hypervisor traits (`HvVm`/`HvVcpu`/`VcpuExit`), the host-primitive
//! traits (`EventMultiplexer`, `CrossProcessFutex`),
//! errno translation, and shared types (`OsError`, `MemPerms`, `Reg`, `SysReg`).
//! Modules are added by the following tasks.
pub mod carrier;
pub use carrier::{
    ArmCell, ArmRefusal, ArmedEntry, ArmedKick, CarrierCpu, CarrierWatchdog, KickCustody,
    ReportingWatchdog,
};
pub mod container;
pub use container::ContainerId;
pub mod aarch64;
pub use aarch64::{
    AARCH64_EL0_VISIBLE_DAIF, AARCH64_HVC_EXCEPTION_CLASS, AARCH64_HVC_IDLE_IMM,
    AARCH64_HVC_KICK_IMM, AARCH64_HVC_METADATA_GRANT_IMM, AARCH64_HVC_SERVICE_IMM,
    AARCH64_SVC_EXCEPTION_CLASS, ExecLevel, aarch64_exception_class, el0_visible_pstate,
    is_aarch64_hvc_exception, is_aarch64_hvc_idle, is_aarch64_hvc_kick, is_aarch64_hvc_maintenance,
    is_aarch64_hvc_metadata_grant, is_aarch64_hvc_service, is_aarch64_svc_exception,
    is_aarch64_syscall_exception,
};
pub mod error;
pub use error::{MemPerms, OsError, Reg, SysReg};
pub mod fd_ceiling;
pub mod foreign_mm;
pub mod grant_ledger;
pub use fd_ceiling::FdCeilingPublisher;
pub use foreign_mm::{
    ForeignAsid, ForeignAsidGeneration, ForeignCowInvalidationGeneration, ForeignCowKernelProof,
    ForeignCowReceipt, ForeignExecutableRange, ForeignInstructionPublicationPlan, ForeignMmBinding,
    ForeignMmEndpoint, ForeignMmId, ForeignMmInvalidator, ForeignMmInvocation,
    ForeignMmLeaseEndpoint, ForeignMmLiveAuthority, ForeignMmPreparedWrite, ForeignMmReadLease,
    ForeignMmReadReceipt, ForeignMmReadWindow, ForeignMmSnapshot, ForeignMmTransport,
    ForeignMmTransportError, ForeignMmWriteReceipt, ForeignNativeDataSpan, ForeignOwnerGeneration,
    ForeignPtraceTextAuthority, ForeignPtraceTextCowPlan, ForeignReadableRange,
    ForeignStage1Identity,
};
pub mod asid;
pub mod birth_serial;
pub mod core_read;
pub mod el1_editor_exclusion;
pub mod exec_lock_order;
pub mod exec_owner;
pub mod fork_stock;
pub mod host_residency;
pub mod native_exec;
pub mod physical_grants;
pub mod retained_metadata;
pub mod return_settlement;
pub mod stage1_exclusive;
pub mod stage1_mm;

pub mod trap;
pub use trap::{
    ExecInventoryCommits, HostAliasBacking, HostAliasLeafAccess, HostAliasOwnedFd,
    HostAliasProtectionEdit, HostAliasSharing, NativeFaultSignalEntry, RawSyscall, SignalInjection,
    SyscallTrap, TrapError,
};
pub mod vm_backend;
pub use vm_backend::{ForkRamStrategy, GuestVmBackend};
pub mod hypervisor;
pub use hypervisor::{HvVcpu, HvVm, VcpuExit};
pub mod kernel;
pub use kernel::{
    ForeignBackendRevision, ForeignFrameInventoryRevision, ForeignVmaRevision, FrameEventCapacity,
    FrameId, FrameInventoryApplyReceipt, FrameInventoryBatch, FrameInventoryBatchError,
    FrameInventoryCommit, FrameInventoryEvent, FrameInventoryOrigin, FrameInventoryProvenance,
    FrameInventoryReceiptChallenge, FrameInventoryReceiptOwner, FrameInventoryReservation,
    FrameInventoryReservationError, FrameInventoryRetirementReceipt, FrameLength,
    KernelTransactionId, MAX_FRAME_INVENTORY_EVENTS_PER_BATCH, MappingGeneration, MappingId,
};
pub mod event;
pub use event::{EventMultiplexer, Interest, PollEvent, Readiness, TriggerMode, VnodeEvents};
pub mod futex;
pub use futex::{
    SHARED_FUTEX_MAX_SLICE_NS, SharedWaitStep, classify_wait_slice, shared_wait_sliced,
};
pub mod threaded;
pub mod vcpu_run;
pub use threaded::{
    Aarch64CoreRegisters, CowArmGeneration, CowFaultResolution, El1FrameGrantReady,
    El1FrameGrantRequest, ExecPredecessorIdentity, ForkLeafDisposition, ForkProjectionError,
    ForkProjectionPlan, ForkProjectionRange, FrameBackingAuthentication, FrameCowAuthority,
    FrameCowIdentity, FrameCowOwnerInventory, FrameCowOwnerLease, FrameCowQuiesce, FutexOutcome,
    GenericVcpuRegistry, GuestEntryRegs, GuestFrameOwner, GuestLeaveWake, GuestLeaveWatch,
    GuestWaitRegisters, HostVa, HvpatchChildKernelToken, HvpatchChildTokenIssuer,
    HvpatchChildTokenVerifier, HvpatchVerifiedChildKernelBinding, InGuestFlag, MmRetireBroken,
    OwnerFileFaultOutcome, PhysicalFrameInventory, PhysicalMappingRow, PlatformFutex,
    ProcessForkRequest, RegAccess, SharedFutexFileIdentity, SharedFutexKey, SharedFutexLocation,
    SignalPumpControl, ThreadId, ThreadedEngine, UnpublishedFrameInventoryApply, VcpuKick,
    VcpuKickDyn, VcpuLeaseChangeSubscription, VcpuLeaseDrainEnrollment, VcpuLeaseDrainGuard,
    VcpuLeaseDrainPoll, VcpuRegistrationEnrollment, VcpuRegistry, X86SignalXstate,
    X86XstateCapabilities, X86XstateComponent, aarch64_signal_pstate_source,
    lookup_fork_projection, read_aarch64_syscall_frame, validate_fork_projection,
    validate_total_fork_projection,
};
pub mod sigframe;
pub mod signal_arrival;
pub use signal_arrival::{GenericSignalArrival, SignalArrival};
/// The platform-neutral signal-pump controller, generic over the backend's
/// [`pump_fork_coord::HostSignalPump`] (self-pipe or kqueue).
pub mod pump_fork_coord;
pub use pump_fork_coord::{HostSignalPump, SignalPumpController};
/// The shared signal-pump controller for kick+futex backends (cfg-empty on macOS/HVF).
pub mod fork_coord;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
pub use fork_coord::GenericSignalPumpControl;
/// The shared async host-signal pump (kick+futex backends; cfg-empty on macOS/HVF).
pub mod signal_pump;
/// The pluggable M:N admission scheduler bounding guest threads onto N vCPU slots.
pub mod vcpu_sched;
pub use vcpu_sched::{SlotId, SlotLease, VcpuScheduler, Yield};
pub mod posix_signal_kick;
pub use posix_signal_kick::PosixSignalKick;
pub mod posix_timer;
/// The one interruptible per-carrier timer thread every armed guest timer is enrolled on.
pub mod timer_owner;
pub mod timer_delivery;
pub use timer_delivery::{
    FallbackTimerDelivery, PosixTimerSpec, TimerArm, TimerDelivery, TimerSpecNs,
};
/// The dispatcher's seam onto the backend's timer registry and firing mechanism.
pub mod guest_timer_bridge;
pub use guest_timer_bridge::{
    GuestTimerBridge, KickerGuestTimers, KickerTimerFiring, TimerCoreBridge, TimerFiring,
};
#[cfg(any(test, feature = "test-support"))]
pub use guest_timer_bridge::{NullGuestTimerBridge, NullTimerFiring};
/// The dispatcher's seam onto the backend's host-signal plumbing.
pub mod host_signal_bridge;
pub use host_signal_bridge::{
    GenericHostSignalBridge, HostSignalBridge, NO_PENDING_SIGNAL, PendingSignalEvent,
    PendingSignalOrigin, PendingSignalScope, PendingTimerInfo, WaitFd,
};
#[cfg(any(test, feature = "test-support"))]
pub use host_signal_bridge::{NullHostSignalBridge, NullHostSignalGlue};
pub mod guest_arch;
pub mod guest_arch_binding;
pub use guest_arch::{GuestArch, PageTableCodec, PtGranule, SyscallRemap, SyscallTable};
pub mod aarch64_arch;
pub use aarch64_arch::{Aarch64BootSysregs, Aarch64GuestArch, Aarch64Mmu, Aarch64SyscallTable};
pub mod x8664_arch;
pub use x8664_arch::{
    GDT_LEN, SYSCALL_DOORBELL_PORT, X8664BootSysregs, X8664GuestArch, X8664Mmu, X8664SyscallTable,
    entry_trampoline_bytes as x8664_entry_trampoline_bytes,
};
pub mod scheduler;
pub use scheduler::{
    BudgetError, ContentionContext, CpuAffinity, CpuLoad, CpuQueueView, DEFAULT_RUN_BUDGET,
    DispatchContext, GuestCpuCount, GuestCpuId, GuestCpuPolicy, MAX_GUEST_CPUS, MAX_RUN_BUDGET,
    MIN_RUN_BUDGET, PreemptionAction, RunBudget, SchedProcessId, SchedThreadId, SchedulingEvent,
    SchedulingEventKind, SchedulingPolicy, SchedulingStopReason, TaskPlacement,
};
pub mod vcpu_census;
pub use vcpu_census::{VcpuCensus, VcpuLiveGuard};

pub mod pre_admission;
pub use pre_admission::{PreAdmissionOwner, PreAdmissionPermit, PreAdmissionReceipt};

// Exact owner MM domain used by physical inventory bindings.
pub use carrick_guest_arch::MmGeneration;

pub mod diagnostic_capture;
