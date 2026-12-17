//! Typed Linux kernel-object vocabulary shared by all execution backends.
//!
//! K1 introduces identity and reservation contracts here; HVPatch binds each
//! mm to an ASID-owned stage-1 root over globally addressed frames.

pub mod address;
pub mod boot_launch;
#[cfg(any(test, feature = "test-support"))]
pub mod builder;
pub(crate) mod carrier_process;
pub mod clone_plan;
pub mod container;
pub mod continuation;
pub mod control;
pub mod core;
pub(crate) mod cpu_limit;
pub mod crash_capture;
pub mod debug;
pub mod exec;
pub mod exec_transaction;
pub mod fd_ceiling;
pub mod fd_exec;
pub mod frame_inventory;
pub mod identity_page;
pub mod ids;
pub mod mm_access;
pub mod mm_occupancy;
pub(crate) mod mm_proof;
pub mod mm_transaction;
pub mod netns;
pub mod objects;
pub mod operations;
pub mod process_lifecycle;
pub mod registry;
mod revision_capacity;
pub mod schedule;
pub mod scheduler;
pub mod snapshot;
mod socket_rpc;
pub mod thread_adoption;
pub mod thread_ledger;
mod thread_retirement;
pub mod tty;
pub mod wait_set;

#[cfg(test)]
mod tests;

pub use address::{
    Asid, MmBackend, MmBackendSnapshot, MmBackendStamp, MmBinding, MmMutationObservation,
    OwnedVmaSnapshot, SharedVmaSnapshotSource, SnapshotError, SnapshotTable, Stage1Root,
    Stage1RootError, Ttbr0, VmaAccess, VmaRevision, VmaSnapshotSource, VmaSummary,
};
#[cfg(any(test, feature = "test-support"))]
pub use builder::KernelBuilder;
pub use clone_plan::{
    CloneObjectMode, ClonePlan, ClonePlanError, CloneTaskMode, ForkParentMode, ForkPidfdMode,
    VforkMode,
};
pub use container::{
    AdjtimexState, CarrierScopeId, ClockDomain, Container, ContainerId, LaunchAuthorization,
    LaunchContext, RegistryContainerId, RingRealtimeWord, RunId, SignedDuration, TimeControl,
    TimeError,
};
pub use crash_capture::{
    CrashCaptureAuthority, CrashCaptureGeneration, CrashGenerationExhausted, CrashQuorum,
    CrashQuorumPoll, CrashRegisterFile, CrashRegisterVote,
};
pub use mm_access::MmAccessAuthority;
#[cfg(test)]
pub(crate) use mm_access::test_support::consumer_cow_fixture;
pub use mm_access::{
    CowBroken, CurrentMm, ForeignMm, ForeignWriteReceipt, InstructionRead, MmAccessError,
    MmReadRange, MmRelation, MmToken, MmWriteRange,
};
pub use mm_proof::KernelForeignCowProof;
pub use mm_transaction::{MmTransaction, StagedMmOp};

pub use carrier_process::CarrierProcess;
#[cfg(any(test, feature = "test-support"))]
pub use carrier_process::{
    TestCarrierProcess, TestMmBackend, TestStage1MmProjection, test_mm_binding,
};
pub use core::ReservationChangeSubscription;
pub use core::{
    Kernel, KernelContext, KernelError, KernelTaskBinding, RegistryInvariantError, RootBootstrap,
    TaskExitSubscriber, TaskRevision, VforkParentWait, VforkReleaseReason, WeakKernelTaskBinding,
};
pub use debug::{
    ClientError as KernelDebugClientError, DebugEndpoint,
    EndpointError as KernelDebugEndpointError, KernelDebugAuxProvider, KernelDebugDegraded,
    KernelDebugDtoError, KernelDebugRequest, KernelDebugServer, KernelDebugSnapshot,
    KernelDebugTable, ServerError as KernelDebugServerError, UnknownTable as UnknownKernelTable,
    fetch as kernel_debug_fetch, kernel_debug_abort,
};
pub use exec::{ExecError, ExecPrepareError, IssuedExecMm, PreparedExec};
pub use fd_ceiling::FdCeilingAuthority;
pub use frame_inventory::{
    ExactMappingRow, FrameInventoryAuthority, FrameInventoryError, FrameInventoryReserveError,
    FrameInventorySnapshot, FrameOwner, FrameRow, MappingRow,
};
pub use ids::{
    ChildExitSignal, CredentialsId, FileDescriptionId, FileSlotNumber, FileTableId, FsContextId,
    InvalidFileSlot, InvalidLinuxSignal, LinuxSignal, LinuxTid, MmId, ObjectIdError,
    ObjectIdRegistry, ProcessGroupId, SessionId, SighandId, TaskId, TaskSerial, ThreadSerial,
};
pub use mm_occupancy::{
    AddressSpacePublication, ExecutionSlot, ExitedSpaceRefusal, HostExecutionSlot, MmOccupancy,
    MmOccupancyError, ReservationLimits, RetiredHostReturns, SlotVacancyEnrollment,
    SlotVacancySubscription, UnpublishedInitialAddressSpace, ZoneSlotOccupant,
    execution_slot_for_current_thread, is_address_space_published, note_foreign_cow,
    publish_address_space_with_layout, publish_idle_root, retire_exited_zone_space,
    subscribe_slot_vacancy, zone_slot_occupant_in,
};
pub use netns::{NetNs, UtsNs};
pub use objects::{
    Credentials, CredentialsValues, DumpableMode, FileDescription, FileDescriptionBackingKind,
    FileDescriptionBackingSnapshot, FileSlot, FileTable, FsContext, HandlerFrameState,
    LinuxWaitStatus, Mm, ObjectGraphError, OpenDescriptionBackingSnapshot, PendingQueue,
    PendingSignal, PidfdTarget, ProcessGroup, RlimitSet, RunnerDirective, Session, Sighand,
    SignalAuthority, SignalDeliveryAction, SignalDequeue, SignalDisposition, SignalPendingOwner,
    SocketCork, SocketFlows, SocketPeerCred, Task, TaskKey, TaskLifecycle, TaskParticipantError,
    TaskPendingSignals, TaskRef, TaskRusage, TaskShared, TaskSharedCloneError, TaskWaker, Thread,
    ThreadKey, ThreadRef, ThreadResources, ThreadRunner, ThreadSignalState, UnixDgramCred,
    UnixFlow, UnixLedger, UnixStreamCred, Zombie, evaluate_signal_delivery_action,
    host_birth_identity, is_default_ignore_signal, is_default_stop_signal,
};
#[allow(unused_imports)]
pub(crate) use objects::{
    DescriptionCommon, FileDescriptionBacking, NO_READINESS_CONTEXT, NoReadinessContext,
    ReadinessContext, RingDescription,
};
#[allow(unused_imports)]
pub use objects::{
    JobControlStopInvalidationGeneration, close_system_charge_window,
    system_charge_window_is_closed,
};
pub use operations::{
    ChildStartOutcome, ChildStartWait, ChildWaitPrecheck, ForkReservation, KernelFailpoint,
    KernelOperationError, PreparedFork, PreparedTaskExit, PreparedThreadClone, ProcessIdentity,
    ProcessState, PublishedFork, PublishedThreadClone, ReservedPidfdSubscription, RetiredTaskExit,
    SignalTargetAuthorization, StartedFork, StartedThreadClone, TaskIdentity,
    TaskOperationReservation, ThreadCloneReservation, ThreadPublicationReservationAttempt,
    WaitChildClass, WaitMode, WaitOutcome,
};
pub(crate) use operations::{CloseRangeUnshare, TtyControlError};
pub use operations::{ExactSignalTargetAuthorization, ExactThreadSignalPost};
pub use process_lifecycle::ProcessThreadExit;
pub(crate) use process_lifecycle::RetiredThreadResources;
pub use process_lifecycle::{ChildExit, StopKind, WaitResult, identity_operation_errno};
pub use registry::Registry;
pub use registry::{
    IdError, IdRegistry, IdRegistryCounts, ProcessGroupClaim, SessionClaim, TaskClaim,
    TaskReservation, ThreadClaim, ThreadReservation,
};
pub use scheduler::HostWaitToken;
pub use scheduler::SubmissionAuthority;
pub use scheduler::{
    DeliveryOutcome, ExecutorBinding, ExecutorDeath, ExecutorDeathObserver, ExecutorKick,
    ExecutorKickToken, ExecutorRegistration, HostFairnessOwner, PreemptionDriverError,
    PreemptionReasons, PreemptionRequest, PreemptionWork, RunQueue, RunQueueError, RunnableThread,
    Scheduler, SchedulerError, SchedulerRetargetError, SettlementDisposition, WakeDisposition,
};
pub use snapshot::{
    CredentialsSnapshotRow, DegradedKernelSnapshot, DegradedMmCoordinatorRow, DegradedTaskRow,
    DegradedThreadRow, FileDescriptionSnapshotKind, FileDescriptionSnapshotRow,
    FileSlotSnapshotRow, FileTableSnapshotRow, ForensicSnapshot, FsContextSnapshotRow,
    KERNEL_SNAPSHOT_V1_SCHEMA, KernelSnapshotError, KernelSnapshotV1, MmSnapshotRow,
    ObjectSnapshotClass, ProcessGroupSnapshotRow, SessionSnapshotRow, SighandSnapshotRow,
    SnapshotFinding, TaskSharedObservationKey, TaskSharedSnapshotRow, TaskSignalSnapshotRow,
    TaskSnapshotRow, ThreadResourcesObservationKey, ThreadResourcesSnapshotRow,
    ThreadSignalSnapshotRow, ThreadSnapshotClass, ThreadSnapshotRow, VmaSnapshotRow,
    ZombieSnapshotRow,
};
pub use thread_ledger::{FirstEntryAdoption, ThreadLedger};
pub use wait_set::{WaitCallbackEnrollment, WaitEnrollment, WaitQueue, WaitSet, WaitSetOutcome};
