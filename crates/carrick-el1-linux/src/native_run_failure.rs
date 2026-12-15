//! Terminal native failures retain the exact execution incarnation.
use carrick_core_abi::{ExecutionBinding, NativeRunFailureCause, NativeRunFailureReason};

/// Recover the native-service error corresponding to a recorded run failure.
pub(crate) const fn native_process_error_from_run_failure(
    reason: NativeRunFailureReason,
) -> crate::native_process_runtime::NativeProcessError {
    use crate::native_process_runtime::{NativeProcessError as E, NativeServiceQuarantine as Q};
    use NativeRunFailureReason as R;
    use carrick_sched_core::object_wait::ObjectWaitError as ParkError;
    match reason {
        R::X86GroupExitCustody => E::GroupExitCustody,
        R::NativeInvalid => E::Invalid,
        R::NativeStale => E::Stale,
        R::NativeExhausted => E::Exhausted,
        R::NativeNoMemory => E::NoMemory,
        R::NativeFault => E::Fault,
        R::NativeUnsupported => E::Unsupported,
        R::NativeBusy => E::Busy,
        R::NativeQuarantined | R::BirthSettlement | R::ClaimRollback | R::BornEnqueueRefused => {
            E::Quarantined
        }
        R::NativeNoChild => E::NoChild,
        R::ServiceQuarantinedHandoffAuthentication => {
            E::ServiceQuarantined(Q::HandoffAuthentication)
        }
        R::ServiceQuarantinedMemberWaitInstalled => E::ServiceQuarantined(Q::MemberWaitInstalled),
        R::ServiceQuarantinedClaimOverflow => E::ServiceQuarantined(Q::ClaimOverflow),
        R::ServiceQuarantinedClosedGateNoExitRow => E::ServiceQuarantined(Q::ClosedGateNoExitRow),
        R::ServiceQuarantinedDuplicateNoticeQueue => E::ServiceQuarantined(Q::DuplicateNoticeQueue),
        R::ServiceQuarantinedDuplicateNoticeCleanup => {
            E::ServiceQuarantined(Q::DuplicateNoticeCleanup)
        }
        R::ServiceQuarantinedRetainedServiceMissing => {
            E::ServiceQuarantined(Q::RetainedServiceMissing)
        }
        R::ServiceQuarantinedRetainedServiceUnexpectedResume => {
            E::ServiceQuarantined(Q::RetainedServiceUnexpectedResume)
        }
        R::ServiceQuarantinedRetainedSignalWaitMissing => {
            E::ServiceQuarantined(Q::RetainedSignalWaitMissing)
        }
        R::ServiceQuarantinedRetainedLifecycleMissing => {
            E::ServiceQuarantined(Q::RetainedLifecycleMissing)
        }
        R::ServiceQuarantinedRetainedHostCustody => E::ServiceQuarantined(Q::RetainedHostCustody),
        R::ServiceQuarantinedRetainedLifecycleOutcome => {
            E::ServiceQuarantined(Q::RetainedLifecycleOutcome)
        }
        R::ServiceQuarantinedAdapterOperationTake => E::ServiceQuarantined(Q::AdapterOperationTake),
        R::ServiceQuarantinedAdapterOperationRestore => {
            E::ServiceQuarantined(Q::AdapterOperationRestore)
        }
        R::ServiceQuarantinedHostCompletionQueue => E::ServiceQuarantined(Q::HostCompletionQueue),
        R::ServiceQuarantinedServiceParkBusy => {
            E::ServiceQuarantined(Q::ServiceParkRefused(ParkError::Busy))
        }
        R::ServiceQuarantinedServiceParkStale => {
            E::ServiceQuarantined(Q::ServiceParkRefused(ParkError::Stale))
        }
        R::ServiceQuarantinedServiceParkChanged => {
            E::ServiceQuarantined(Q::ServiceParkRefused(ParkError::Changed))
        }
        R::ServiceQuarantinedServiceParkOccupied => {
            E::ServiceQuarantined(Q::ServiceParkRefused(ParkError::Occupied))
        }
        R::ServiceQuarantinedServiceParkExhausted => {
            E::ServiceQuarantined(Q::ServiceParkRefused(ParkError::Exhausted))
        }
        R::ServiceQuarantinedNoticeParkBusy => {
            E::ServiceQuarantined(Q::NoticeParkRefused(ParkError::Busy))
        }
        R::ServiceQuarantinedNoticeParkStale => {
            E::ServiceQuarantined(Q::NoticeParkRefused(ParkError::Stale))
        }
        R::ServiceQuarantinedNoticeParkChanged => {
            E::ServiceQuarantined(Q::NoticeParkRefused(ParkError::Changed))
        }
        R::ServiceQuarantinedNoticeParkOccupied => {
            E::ServiceQuarantined(Q::NoticeParkRefused(ParkError::Occupied))
        }
        R::ServiceQuarantinedNoticeParkExhausted => {
            E::ServiceQuarantined(Q::NoticeParkRefused(ParkError::Exhausted))
        }
        R::ServiceQuarantinedParkResultMissing => E::ServiceQuarantined(Q::ParkResultMissing),
        R::ServiceQuarantinedRetainOperation => E::ServiceQuarantined(Q::RetainOperation),
        R::ServiceQuarantinedRequeueRefused => E::ServiceQuarantined(Q::RequeueRefused),
        R::ServiceQuarantinedReleaseRefused => E::ServiceQuarantined(Q::ReleaseRefused),
        R::ServiceQuarantinedHandoffReceipt => E::ServiceQuarantined(Q::HandoffReceipt),
        R::ServiceQuarantinedExecPayloadOwnerWait => E::ServiceQuarantined(Q::ExecPayloadOwnerWait),
        R::ServiceQuarantinedHostFileOwnerWait => E::ServiceQuarantined(Q::HostFileOwnerWait),
        R::ServiceQuarantinedRetryExecStageOperation => {
            E::ServiceQuarantined(Q::RetryExecStageOperation)
        }
        R::ServiceQuarantinedMissingOperation => E::ServiceQuarantined(Q::MissingOperation),
        R::ServiceQuarantinedIpcOperationToken => E::ServiceQuarantined(Q::IpcOperationToken),
        R::ServiceQuarantinedIpcOperationBinding => E::ServiceQuarantined(Q::IpcOperationBinding),
        R::ServiceQuarantinedIpcOperationUnpin => E::ServiceQuarantined(Q::IpcOperationUnpin),
        R::ServiceQuarantinedIpcOperationRelease => E::ServiceQuarantined(Q::IpcOperationRelease),
        R::ServiceQuarantinedIpcProgressOverflow => E::ServiceQuarantined(Q::IpcProgressOverflow),
        R::ServiceQuarantinedClosingStatusMissing => E::ServiceQuarantined(Q::ClosingStatusMissing),
        R::ServiceQuarantinedClosingHostCustody => E::ServiceQuarantined(Q::ClosingHostCustody),
        R::ServiceQuarantinedClosingLifecycleOutcome => {
            E::ServiceQuarantined(Q::ClosingLifecycleOutcome)
        }
        R::ExecAdoptServiceParked => E::ServiceQuarantined(Q::ExecAdoptServiceParked),
        R::TerminalServiceParked => E::ServiceQuarantined(Q::TerminalServiceParked),
        R::ServiceQuarantinedServiceBindBusy => E::ServiceQuarantined(Q::ServiceBindBusy),
        R::ServiceQuarantinedServiceCancelBusy => E::ServiceQuarantined(Q::ServiceCancelBusy),
        R::ServiceQuarantinedServiceBirthReadBusy => E::ServiceQuarantined(Q::ServiceBirthReadBusy),
        R::ServiceQuarantinedServiceBirthProbeBusy => {
            E::ServiceQuarantined(Q::ServiceBirthProbeBusy)
        }
        R::ServiceQuarantinedOwnerWaitPublishBusy => E::ServiceQuarantined(Q::OwnerWaitPublishBusy),
        R::ServiceQuarantinedServicePublishBusy => E::ServiceQuarantined(Q::ServicePublishBusy),
        R::ServiceQuarantinedNoticePublishBusy => E::ServiceQuarantined(Q::NoticePublishBusy),
        R::ServiceQuarantinedNoticePublishDuplicate => {
            E::ServiceQuarantined(Q::NoticePublishDuplicate)
        }
        R::ServiceQuarantinedSignalWaitAdapter => E::ServiceQuarantined(Q::SignalWaitAdapter),
        R::ServiceQuarantinedRetainedServiceControl => {
            E::ServiceQuarantined(Q::RetainedServiceControl)
        }
        R::ServiceQuarantinedNoticeAbortBusy => E::ServiceQuarantined(Q::NoticeAbortBusy),
        R::ServiceQuarantinedNoticeConsumeBusy => E::ServiceQuarantined(Q::NoticeConsumeBusy),
        R::ServiceQuarantinedParkCancelBusy => E::ServiceQuarantined(Q::ParkCancelBusy),
        R::ServiceQuarantinedParkReadyBusy => E::ServiceQuarantined(Q::ParkReadyBusy),
        R::ServiceQuarantinedParkConsumeBusy => E::ServiceQuarantined(Q::ParkConsumeBusy),
        R::ServiceQuarantinedOwnerWaitFinishBusy => E::ServiceQuarantined(Q::OwnerWaitFinishBusy),
        R::ServiceQuarantinedWaitCompletionBusy => E::ServiceQuarantined(Q::WaitCompletionBusy),
        R::ServiceQuarantinedServiceRecordRebindBusy => {
            E::ServiceQuarantined(Q::ServiceRecordRebindBusy)
        }
        R::ServiceQuarantinedReturnWorkHandoff => E::ServiceQuarantined(Q::ReturnWorkHandoff),
        R::ServiceQuarantinedSignalReturnWork => E::ServiceQuarantined(Q::SignalReturnWork),
        R::ServiceQuarantinedSignalDeferralOutcome => {
            E::ServiceQuarantined(Q::SignalDeferralOutcome)
        }
        R::ServiceQuarantinedAdapterOperationIdentity => {
            E::ServiceQuarantined(Q::AdapterOperationIdentity)
        }
        R::ServiceQuarantinedServiceOutcome => E::ServiceQuarantined(Q::ServiceOutcome),
        R::ServiceQuarantinedOwnerWaitParkRefused => E::ServiceQuarantined(Q::OwnerWaitParkRefused),
        R::ServiceQuarantinedOwedForkAbortUnnamedContention => {
            E::ServiceQuarantined(Q::OwedForkAbortUnnamedContention)
        }
        R::ServiceQuarantinedExecAdoption => E::ServiceQuarantined(Q::ExecAdoption),
        R::ServiceQuarantinedWaitRecordMissing => E::ServiceQuarantined(Q::WaitRecordMissing),
        R::ServiceQuarantinedWaitHandoffStart => E::ServiceQuarantined(Q::WaitHandoffStart),
        R::ServiceQuarantinedWaitEnqueue => E::ServiceQuarantined(Q::WaitEnqueue),
        R::ServiceQuarantinedWaitHandoffReceipt => E::ServiceQuarantined(Q::WaitHandoffReceipt),
        R::ServiceQuarantinedAdapterResultOperationTake => {
            E::ServiceQuarantined(Q::AdapterResultOperationTake)
        }
        R::ServiceQuarantinedCompletionRequestMismatch => {
            E::ServiceQuarantined(Q::CompletionRequestMismatch)
        }
        R::ServiceQuarantinedFaultReplyCancellation => {
            E::ServiceQuarantined(Q::FaultReplyCancellation)
        }
        R::ServiceQuarantinedThreadStockReply => E::ServiceQuarantined(Q::ThreadStockReply),
        R::ServiceQuarantinedRelativeFutexReply => E::ServiceQuarantined(Q::RelativeFutexReply),
        R::ServiceQuarantinedClockReplyDecode => E::ServiceQuarantined(Q::ClockReplyDecode),
        R::ServiceQuarantinedClockReplyVariant => E::ServiceQuarantined(Q::ClockReplyVariant),
        R::ServiceQuarantinedClockOperationResult => E::ServiceQuarantined(Q::ClockOperationResult),
        R::ServiceQuarantinedUnexpectedWaitResult => E::ServiceQuarantined(Q::UnexpectedWaitResult),
        R::ServiceQuarantinedCarrierContinuation => E::ServiceQuarantined(Q::CarrierContinuation),
        R::ServiceQuarantinedCarrierWorkRefused => E::ServiceQuarantined(Q::CarrierWorkRefused),
        R::ServiceQuarantinedEntropyReplyMissing => E::ServiceQuarantined(Q::EntropyReplyMissing),
        R::ServiceQuarantinedUnexpectedBackingFault => {
            E::ServiceQuarantined(Q::UnexpectedBackingFault)
        }
        R::ServiceQuarantinedUnexpectedFailureResult => {
            E::ServiceQuarantined(Q::UnexpectedFailureResult)
        }
        R::ServiceQuarantinedCrossingSupplied => E::ServiceQuarantined(Q::CrossingSupplied),
        R::ServiceQuarantinedHostFileReplyMissing => E::ServiceQuarantined(Q::HostFileReplyMissing),
        R::ServiceQuarantinedExceptionSupplied => E::ServiceQuarantined(Q::ExceptionSupplied),
        R::ServiceQuarantinedExecSupplied => E::ServiceQuarantined(Q::ExecSupplied),
        R::ServiceQuarantinedExecPreparedConsumed => E::ServiceQuarantined(Q::ExecPreparedConsumed),
        R::ServiceQuarantinedUnexpectedExecPrepared => {
            E::ServiceQuarantined(Q::UnexpectedExecPrepared)
        }
        R::ServiceQuarantinedExecCancelled => E::ServiceQuarantined(Q::ExecCancelled),
        R::ServiceQuarantinedCompletionLifecycleOutcome => {
            E::ServiceQuarantined(Q::CompletionLifecycleOutcome)
        }
        R::ServiceQuarantinedUserWriteMmCore => E::ServiceQuarantined(Q::UserWriteMmCore),
        R::ServiceQuarantinedBirthControlResetUnclaim => {
            E::ServiceQuarantined(Q::BirthControlResetUnclaim)
        }
        R::ServiceQuarantinedBirthAffinityUnclaim => E::ServiceQuarantined(Q::BirthAffinityUnclaim),
        R::ServiceQuarantinedBirthVisibleTidUnclaim => {
            E::ServiceQuarantined(Q::BirthVisibleTidUnclaim)
        }
        R::ServiceQuarantinedBirthRecordUnclaim => E::ServiceQuarantined(Q::BirthRecordUnclaim),
        R::ServiceQuarantinedForkPublicationAbort => E::ServiceQuarantined(Q::ForkPublicationAbort),
        R::ServiceQuarantinedBirthReservationRelease => {
            E::ServiceQuarantined(Q::BirthReservationRelease)
        }
        R::ServiceQuarantinedBirthMmSettle => E::ServiceQuarantined(Q::BirthMmSettle),
        R::ServiceQuarantinedChildGraphLookup => E::ServiceQuarantined(Q::ChildGraphLookup),
        R::ServiceQuarantinedChildRegistryRegistration => {
            E::ServiceQuarantined(Q::ChildRegistryRegistration)
        }
        R::ServiceQuarantinedChildNativeOwnership => E::ServiceQuarantined(Q::ChildNativeOwnership),
        R::ServiceQuarantinedChildRequeue => E::ServiceQuarantined(Q::ChildRequeue),
        R::ServiceQuarantinedSignalCompletionRoute => {
            E::ServiceQuarantined(Q::SignalCompletionRoute)
        }
        R::ServiceQuarantinedForkLoanScrub => E::ServiceQuarantined(Q::ForkLoanScrub),
        R::ServiceQuarantinedForkLoanAbort => E::ServiceQuarantined(Q::ForkLoanAbort),
        R::ServiceQuarantinedExecPredecessorMm => E::ServiceQuarantined(Q::ExecPredecessorMm),
        R::ServiceQuarantinedExecSuccessorMm => E::ServiceQuarantined(Q::ExecSuccessorMm),
        R::ServiceQuarantinedExecPredecessorSpace => E::ServiceQuarantined(Q::ExecPredecessorSpace),
        R::ServiceQuarantinedExecSuccessorSpace => E::ServiceQuarantined(Q::ExecSuccessorSpace),
        R::ServiceQuarantinedExecPredecessorGrant => E::ServiceQuarantined(Q::ExecPredecessorGrant),
        R::ServiceQuarantinedExecIdleRoot => E::ServiceQuarantined(Q::ExecIdleRoot),
        R::ServiceQuarantinedExecSuccessorGrant => E::ServiceQuarantined(Q::ExecSuccessorGrant),
        R::ServiceQuarantinedExecPortal => E::ServiceQuarantined(Q::ExecPortal),
        R::ServiceQuarantinedExecRetiredSpaceDrain => {
            E::ServiceQuarantined(Q::ExecRetiredSpaceDrain)
        }
        R::ServiceQuarantinedForkPublishCore => E::ServiceQuarantined(Q::ForkPublishCore),
        R::ServiceQuarantinedForkInvalidRootAbort => E::ServiceQuarantined(Q::ForkInvalidRootAbort),
        R::ServiceQuarantinedForkReserveAbort => E::ServiceQuarantined(Q::ForkReserveAbort),
        R::ServiceQuarantinedForkAbortScrub => E::ServiceQuarantined(Q::ForkAbortScrub),
        R::ServiceQuarantinedForkAbortLoan => E::ServiceQuarantined(Q::ForkAbortLoan),
        R::ServiceQuarantinedForkSettleCustody => E::ServiceQuarantined(Q::ForkSettleCustody),
    }
}

/// VM-free witness of the production terminal completion boundary.
#[cfg(all(not(target_os = "none"), test))]
#[derive(Debug)]
pub struct NativeRunFailurePanic {
    pub binding: ExecutionBinding,
    pub reason: NativeRunFailureReason,
    /// The kernel site that raised the failure (#2853).
    pub site: carrick_core_abi::SourceSite,
}

/// A failed native operation cannot become an errno, forwarded call or return.
pub fn complete_native_run_failure(binding: ExecutionBinding, cause: NativeRunFailureCause) -> ! {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    carrick_el1::isa::aarch64::complete_native_run_failure(binding, cause);
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    carrick_el1::isa::x86::complete_native_run_failure(binding, cause);
    #[cfg(all(not(target_os = "none"), test))]
    {
        test_terminal_failure(binding, cause)
    }
    #[cfg(all(not(target_os = "none"), not(test)))]
    {
        let _ = binding;
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::PhysicalCustody(
            crate::dispatch::PhysicalCustodyInvariant::NativeRunFailure(cause.reason),
        ))
    }
}

#[cfg(all(not(target_os = "none"), test))]
#[allow(clippy::panic)]
fn test_terminal_failure(binding: ExecutionBinding, cause: NativeRunFailureCause) -> ! {
    std::panic::panic_any(NativeRunFailurePanic {
        binding,
        reason: cause.reason,
        site: cause.site(),
    })
}

#[cfg(all(not(target_os = "none"), test))]
mod tests {
    use super::*;
    use crate::native_process_runtime::{
        NativeFailure, NativeProcessError, NativeServiceQuarantine as Q,
    };
    use carrick_core_abi::{
        EntryMmKey, EntryTaskKey, EntryThreadGeneration, NativeRunFailure, SnapshotGeneration,
    };
    use carrick_sched_core::object_wait::ObjectWaitError as ParkError;

    const ALL_PARK_ERRORS: [ParkError; 5] = [
        ParkError::Busy,
        ParkError::Stale,
        ParkError::Changed,
        ParkError::Occupied,
        ParkError::Exhausted,
    ];

    fn expected_quarantine_text(quarantine: Q) -> &'static str {
        match quarantine {
            Q::HandoffAuthentication => "native process quarantined: HandoffAuthentication",
            Q::MemberWaitInstalled => "native process quarantined: MemberWaitInstalled",
            Q::ClaimOverflow => "native process quarantined: ClaimOverflow",
            Q::ClosedGateNoExitRow => "native process quarantined: ClosedGateNoExitRow",
            Q::DuplicateNoticeQueue => "native process quarantined: DuplicateNoticeQueue",
            Q::DuplicateNoticeCleanup => "native process quarantined: DuplicateNoticeCleanup",
            Q::RetainedServiceMissing => "native process quarantined: RetainedServiceMissing",
            Q::RetainedServiceUnexpectedResume => {
                "native process quarantined: RetainedServiceUnexpectedResume"
            }
            Q::RetainedSignalWaitMissing => "native process quarantined: RetainedSignalWaitMissing",
            Q::RetainedLifecycleMissing => "native process quarantined: RetainedLifecycleMissing",
            Q::RetainedHostCustody => "native process quarantined: RetainedHostCustody",
            Q::RetainedLifecycleOutcome => "native process quarantined: RetainedLifecycleOutcome",
            Q::AdapterOperationTake => "native process quarantined: AdapterOperationTake",
            Q::AdapterOperationRestore => "native process quarantined: AdapterOperationRestore",
            Q::HostCompletionQueue => "native process quarantined: HostCompletionQueue",
            Q::ServiceParkRefused(ParkError::Busy) => {
                "native process quarantined: ServiceParkRefused(Busy)"
            }
            Q::ServiceParkRefused(ParkError::Stale) => {
                "native process quarantined: ServiceParkRefused(Stale)"
            }
            Q::ServiceParkRefused(ParkError::Changed) => {
                "native process quarantined: ServiceParkRefused(Changed)"
            }
            Q::ServiceParkRefused(ParkError::Occupied) => {
                "native process quarantined: ServiceParkRefused(Occupied)"
            }
            Q::ServiceParkRefused(ParkError::Exhausted) => {
                "native process quarantined: ServiceParkRefused(Exhausted)"
            }
            Q::NoticeParkRefused(ParkError::Busy) => {
                "native process quarantined: NoticeParkRefused(Busy)"
            }
            Q::NoticeParkRefused(ParkError::Stale) => {
                "native process quarantined: NoticeParkRefused(Stale)"
            }
            Q::NoticeParkRefused(ParkError::Changed) => {
                "native process quarantined: NoticeParkRefused(Changed)"
            }
            Q::NoticeParkRefused(ParkError::Occupied) => {
                "native process quarantined: NoticeParkRefused(Occupied)"
            }
            Q::NoticeParkRefused(ParkError::Exhausted) => {
                "native process quarantined: NoticeParkRefused(Exhausted)"
            }
            Q::ParkResultMissing => "native process quarantined: ParkResultMissing",
            Q::RetainOperation => "native process quarantined: RetainOperation",
            Q::RequeueRefused => "native process quarantined: RequeueRefused",
            Q::ReleaseRefused => "native process quarantined: ReleaseRefused",
            Q::HandoffReceipt => "native process quarantined: HandoffReceipt",
            Q::ExecPayloadOwnerWait => "native process quarantined: ExecPayloadOwnerWait",
            Q::HostFileOwnerWait => "native process quarantined: HostFileOwnerWait",
            Q::RetryExecStageOperation => "native process quarantined: RetryExecStageOperation",
            Q::MissingOperation => "native process quarantined: MissingOperation",
            Q::IpcOperationToken => "native process quarantined: IpcOperationToken",
            Q::IpcOperationBinding => "native process quarantined: IpcOperationBinding",
            Q::IpcOperationUnpin => "native process quarantined: IpcOperationUnpin",
            Q::IpcOperationRelease => "native process quarantined: IpcOperationRelease",
            Q::IpcProgressOverflow => "native process quarantined: IpcProgressOverflow",
            Q::ClosingStatusMissing => "native process quarantined: ClosingStatusMissing",
            Q::ClosingHostCustody => "native process quarantined: ClosingHostCustody",
            Q::ClosingLifecycleOutcome => "native process quarantined: ClosingLifecycleOutcome",
            Q::ExecAdoptServiceParked => "native exec adopt under a service park",
            Q::TerminalServiceParked => "native terminal retire under a service park",
            Q::ServiceBindBusy => "native process quarantined: ServiceBindBusy",
            Q::ServiceCancelBusy => "native process quarantined: ServiceCancelBusy",
            Q::ServiceBirthReadBusy => "native process quarantined: ServiceBirthReadBusy",
            Q::ServiceBirthProbeBusy => "native process quarantined: ServiceBirthProbeBusy",
            Q::OwnerWaitPublishBusy => "native process quarantined: OwnerWaitPublishBusy",
            Q::ServicePublishBusy => "native process quarantined: ServicePublishBusy",
            Q::NoticePublishBusy => "native process quarantined: NoticePublishBusy",
            Q::NoticePublishDuplicate => "native process quarantined: NoticePublishDuplicate",
            Q::SignalWaitAdapter => "native process quarantined: SignalWaitAdapter",
            Q::RetainedServiceControl => "native process quarantined: RetainedServiceControl",
            Q::NoticeAbortBusy => "native process quarantined: NoticeAbortBusy",
            Q::NoticeConsumeBusy => "native process quarantined: NoticeConsumeBusy",
            Q::ParkCancelBusy => "native process quarantined: ParkCancelBusy",
            Q::ParkReadyBusy => "native process quarantined: ParkReadyBusy",
            Q::ParkConsumeBusy => "native process quarantined: ParkConsumeBusy",
            Q::OwnerWaitFinishBusy => "native process quarantined: OwnerWaitFinishBusy",
            Q::WaitCompletionBusy => "native process quarantined: WaitCompletionBusy",
            Q::ServiceRecordRebindBusy => "native process quarantined: ServiceRecordRebindBusy",
            Q::ReturnWorkHandoff => "native process quarantined: ReturnWorkHandoff",
            Q::SignalReturnWork => "native process quarantined: SignalReturnWork",
            Q::SignalDeferralOutcome => "native process quarantined: SignalDeferralOutcome",
            Q::AdapterOperationIdentity => "native process quarantined: AdapterOperationIdentity",
            Q::ServiceOutcome => "native process quarantined: ServiceOutcome",
            Q::OwnerWaitParkRefused => "native process quarantined: OwnerWaitParkRefused",
            Q::OwedForkAbortUnnamedContention => {
                "native process quarantined: OwedForkAbortUnnamedContention"
            }
            Q::ExecAdoption => "native process quarantined: ExecAdoption",
            Q::WaitRecordMissing => "native process quarantined: WaitRecordMissing",
            Q::WaitHandoffStart => "native process quarantined: WaitHandoffStart",
            Q::WaitEnqueue => "native process quarantined: WaitEnqueue",
            Q::WaitHandoffReceipt => "native process quarantined: WaitHandoffReceipt",
            Q::AdapterResultOperationTake => {
                "native process quarantined: AdapterResultOperationTake"
            }
            Q::CompletionRequestMismatch => "native process quarantined: CompletionRequestMismatch",
            Q::FaultReplyCancellation => "native process quarantined: FaultReplyCancellation",
            Q::ThreadStockReply => "native process quarantined: ThreadStockReply",
            Q::RelativeFutexReply => "native process quarantined: RelativeFutexReply",
            Q::ClockReplyDecode => "native process quarantined: ClockReplyDecode",
            Q::ClockReplyVariant => "native process quarantined: ClockReplyVariant",
            Q::ClockOperationResult => "native process quarantined: ClockOperationResult",
            Q::UnexpectedWaitResult => "native process quarantined: UnexpectedWaitResult",
            Q::CarrierContinuation => "native process quarantined: CarrierContinuation",
            Q::CarrierWorkRefused => "native process quarantined: CarrierWorkRefused",
            Q::EntropyReplyMissing => "native process quarantined: EntropyReplyMissing",
            Q::UnexpectedBackingFault => "native process quarantined: UnexpectedBackingFault",
            Q::UnexpectedFailureResult => "native process quarantined: UnexpectedFailureResult",
            Q::CrossingSupplied => "native process quarantined: CrossingSupplied",
            Q::HostFileReplyMissing => "native process quarantined: HostFileReplyMissing",
            Q::ExceptionSupplied => "native process quarantined: ExceptionSupplied",
            Q::ExecSupplied => "native process quarantined: ExecSupplied",
            Q::ExecPreparedConsumed => "native process quarantined: ExecPreparedConsumed",
            Q::UnexpectedExecPrepared => "native process quarantined: UnexpectedExecPrepared",
            Q::ExecCancelled => "native process quarantined: ExecCancelled",
            Q::CompletionLifecycleOutcome => {
                "native process quarantined: CompletionLifecycleOutcome"
            }
            Q::UserWriteMmCore => "native process quarantined: UserWriteMmCore",
            Q::BirthControlResetUnclaim => "native process quarantined: BirthControlResetUnclaim",
            Q::BirthAffinityUnclaim => "native process quarantined: BirthAffinityUnclaim",
            Q::BirthVisibleTidUnclaim => "native process quarantined: BirthVisibleTidUnclaim",
            Q::BirthRecordUnclaim => "native process quarantined: BirthRecordUnclaim",
            Q::ForkPublicationAbort => "native process quarantined: ForkPublicationAbort",
            Q::BirthReservationRelease => "native process quarantined: BirthReservationRelease",
            Q::BirthMmSettle => "native process quarantined: BirthMmSettle",
            Q::ChildGraphLookup => "native process quarantined: ChildGraphLookup",
            Q::ChildRegistryRegistration => "native process quarantined: ChildRegistryRegistration",
            Q::ChildNativeOwnership => "native process quarantined: ChildNativeOwnership",
            Q::ChildRequeue => "native process quarantined: ChildRequeue",
            Q::SignalCompletionRoute => "native process quarantined: SignalCompletionRoute",
            Q::ForkLoanScrub => "native process quarantined: ForkLoanScrub",
            Q::ForkLoanAbort => "native process quarantined: ForkLoanAbort",
            Q::ExecPredecessorMm => "native process quarantined: ExecPredecessorMm",
            Q::ExecSuccessorMm => "native process quarantined: ExecSuccessorMm",
            Q::ExecPredecessorSpace => "native process quarantined: ExecPredecessorSpace",
            Q::ExecSuccessorSpace => "native process quarantined: ExecSuccessorSpace",
            Q::ExecPredecessorGrant => "native process quarantined: ExecPredecessorGrant",
            Q::ExecIdleRoot => "native process quarantined: ExecIdleRoot",
            Q::ExecSuccessorGrant => "native process quarantined: ExecSuccessorGrant",
            Q::ExecPortal => "native process quarantined: ExecPortal",
            Q::ExecRetiredSpaceDrain => "native process quarantined: ExecRetiredSpaceDrain",
            Q::ForkPublishCore => "native process quarantined: ForkPublishCore",
            Q::ForkInvalidRootAbort => "native process quarantined: ForkInvalidRootAbort",
            Q::ForkReserveAbort => "native process quarantined: ForkReserveAbort",
            Q::ForkAbortScrub => "native process quarantined: ForkAbortScrub",
            Q::ForkAbortLoan => "native process quarantined: ForkAbortLoan",
            Q::ForkSettleCustody => "native process quarantined: ForkSettleCustody",
        }
    }

    fn all_service_quarantines() -> std::vec::Vec<Q> {
        let mut variants = std::vec![
            Q::HandoffAuthentication,
            Q::MemberWaitInstalled,
            Q::ClaimOverflow,
            Q::ClosedGateNoExitRow,
            Q::DuplicateNoticeQueue,
            Q::DuplicateNoticeCleanup,
            Q::RetainedServiceMissing,
            Q::RetainedServiceUnexpectedResume,
            Q::RetainedSignalWaitMissing,
            Q::RetainedLifecycleMissing,
            Q::RetainedHostCustody,
            Q::RetainedLifecycleOutcome,
            Q::AdapterOperationTake,
            Q::AdapterOperationRestore,
            Q::HostCompletionQueue,
            Q::ParkResultMissing,
            Q::RetainOperation,
            Q::RequeueRefused,
            Q::ReleaseRefused,
            Q::HandoffReceipt,
            Q::ExecPayloadOwnerWait,
            Q::HostFileOwnerWait,
            Q::RetryExecStageOperation,
            Q::MissingOperation,
            Q::IpcOperationToken,
            Q::IpcOperationBinding,
            Q::IpcOperationUnpin,
            Q::IpcOperationRelease,
            Q::IpcProgressOverflow,
            Q::ClosingStatusMissing,
            Q::ClosingHostCustody,
            Q::ClosingLifecycleOutcome,
            Q::ExecAdoptServiceParked,
            Q::TerminalServiceParked,
            Q::ServiceBindBusy,
            Q::ServiceCancelBusy,
            Q::ServiceBirthReadBusy,
            Q::ServiceBirthProbeBusy,
            Q::OwnerWaitPublishBusy,
            Q::ServicePublishBusy,
            Q::NoticePublishBusy,
            Q::NoticePublishDuplicate,
            Q::SignalWaitAdapter,
            Q::RetainedServiceControl,
            Q::NoticeAbortBusy,
            Q::NoticeConsumeBusy,
            Q::ParkCancelBusy,
            Q::ParkReadyBusy,
            Q::ParkConsumeBusy,
            Q::OwnerWaitFinishBusy,
            Q::WaitCompletionBusy,
            Q::ServiceRecordRebindBusy,
            Q::ReturnWorkHandoff,
            Q::SignalReturnWork,
            Q::SignalDeferralOutcome,
            Q::AdapterOperationIdentity,
            Q::ServiceOutcome,
            Q::OwnerWaitParkRefused,
            Q::OwedForkAbortUnnamedContention,
            Q::ExecAdoption,
            Q::WaitRecordMissing,
            Q::WaitHandoffStart,
            Q::WaitEnqueue,
            Q::WaitHandoffReceipt,
            Q::AdapterResultOperationTake,
            Q::CompletionRequestMismatch,
            Q::FaultReplyCancellation,
            Q::ThreadStockReply,
            Q::RelativeFutexReply,
            Q::ClockReplyDecode,
            Q::ClockReplyVariant,
            Q::ClockOperationResult,
            Q::UnexpectedWaitResult,
            Q::CarrierContinuation,
            Q::CarrierWorkRefused,
            Q::EntropyReplyMissing,
            Q::UnexpectedBackingFault,
            Q::UnexpectedFailureResult,
            Q::CrossingSupplied,
            Q::HostFileReplyMissing,
            Q::ExceptionSupplied,
            Q::ExecSupplied,
            Q::ExecPreparedConsumed,
            Q::UnexpectedExecPrepared,
            Q::ExecCancelled,
            Q::CompletionLifecycleOutcome,
            Q::UserWriteMmCore,
            Q::BirthControlResetUnclaim,
            Q::BirthAffinityUnclaim,
            Q::BirthVisibleTidUnclaim,
            Q::BirthRecordUnclaim,
            Q::ForkPublicationAbort,
            Q::BirthReservationRelease,
            Q::BirthMmSettle,
            Q::ChildGraphLookup,
            Q::ChildRegistryRegistration,
            Q::ChildNativeOwnership,
            Q::ChildRequeue,
            Q::SignalCompletionRoute,
            Q::ForkLoanScrub,
            Q::ForkLoanAbort,
            Q::ExecPredecessorMm,
            Q::ExecSuccessorMm,
            Q::ExecPredecessorSpace,
            Q::ExecSuccessorSpace,
            Q::ExecPredecessorGrant,
            Q::ExecIdleRoot,
            Q::ExecSuccessorGrant,
            Q::ExecPortal,
            Q::ExecRetiredSpaceDrain,
            Q::ForkPublishCore,
            Q::ForkInvalidRootAbort,
            Q::ForkReserveAbort,
            Q::ForkAbortScrub,
            Q::ForkAbortLoan,
            Q::ForkSettleCustody,
        ];
        for err in ALL_PARK_ERRORS {
            variants.push(Q::ServiceParkRefused(err));
            variants.push(Q::NoticeParkRefused(err));
        }
        variants
    }

    #[test]
    fn service_quarantine_run_failure_reason_names_each_variant_and_round_trips() {
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(41),
            generation: SnapshotGeneration::from_raw(11),
            mm: EntryMmKey::from_raw(301),
            thread_generation: EntryThreadGeneration::from_raw(101),
        };
        let mut seen_reasons = std::collections::BTreeSet::new();
        let mut seen_texts = std::collections::BTreeSet::new();

        // Bare Quarantined stays distinct from every ServiceQuarantined variant.
        let bare = NativeFailure::Quarantined.run_failure_reason();
        assert_eq!(bare, NativeRunFailureReason::NativeQuarantined);
        assert_eq!(bare.as_str(), "native process quarantined");
        assert_eq!(NativeFailure::Quarantined.errno(), -5);
        assert_eq!(
            native_process_error_from_run_failure(bare),
            NativeProcessError::Quarantined
        );
        seen_reasons.insert(bare as u64);
        seen_texts.insert(bare.as_str());

        for quarantine in all_service_quarantines() {
            let failure = NativeFailure::ServiceQuarantined(quarantine);
            let reason = failure.run_failure_reason();
            let expected = expected_quarantine_text(quarantine);
            assert_ne!(
                reason,
                NativeRunFailureReason::NativeQuarantined,
                "{quarantine:?} must not collapse into generic NativeQuarantined"
            );
            assert_eq!(
                reason.as_str(),
                expected,
                "{quarantine:?} display text mismatch"
            );
            assert!(
                seen_reasons.insert(reason as u64),
                "duplicate NativeRunFailureReason discriminant {} for {quarantine:?}",
                reason as u64
            );
            assert!(
                seen_texts.insert(reason.as_str()),
                "duplicate display text {:?} for {quarantine:?}",
                reason.as_str()
            );
            assert_eq!(
                failure.errno(),
                -5,
                "diagnostics split must not change errno for {quarantine:?}"
            );
            let cause = reason.at_caller();
            let record = NativeRunFailure::new(binding, cause);
            let mut consumer = carrick_core_abi::NativeRunFailureConsumer::default();
            let (decoded, crossings) = consumer
                .consume(&record, binding)
                .expect("encoded service quarantine reason must be admitted by consumer");
            assert_eq!(decoded, cause.report());
            assert_eq!(decoded.reason, reason);
            assert_eq!(crossings, 1);
            assert_eq!(consumer.crossings(), 1);
            assert_eq!(consumer.consume(&record, binding), None);
            let rendered = std::format!("{decoded}");
            let expected_prefix = std::format!("{expected} at ");
            assert!(
                rendered.starts_with(&expected_prefix),
                "wire report {rendered:?} must start with {expected_prefix:?}"
            );
            assert_eq!(
                native_process_error_from_run_failure(decoded.reason),
                NativeProcessError::ServiceQuarantined(quarantine),
                "reverse mapping must recover exact variant for {quarantine:?}"
            );
        }
        assert_eq!(seen_reasons.len(), 1 + 126);
        assert_eq!(seen_texts.len(), 1 + 126);
    }

    #[test]
    fn non_quarantine_run_failure_reasons_keep_their_existing_mapping_and_text() {
        for (failure, expected_reason, expected_text, expected_errno, expected_error) in [
            (
                NativeFailure::Invalid,
                NativeRunFailureReason::NativeInvalid,
                "native process invalid",
                -22,
                NativeProcessError::Invalid,
            ),
            (
                NativeFailure::Stale,
                NativeRunFailureReason::NativeStale,
                "native process stale",
                -22,
                NativeProcessError::Stale,
            ),
            (
                NativeFailure::Exhausted,
                NativeRunFailureReason::NativeExhausted,
                "native process exhausted",
                -11,
                NativeProcessError::Exhausted,
            ),
            (
                NativeFailure::NoMemory,
                NativeRunFailureReason::NativeNoMemory,
                "native process out of memory",
                -12,
                NativeProcessError::NoMemory,
            ),
            (
                NativeFailure::Fault,
                NativeRunFailureReason::NativeFault,
                "native process fault",
                -14,
                NativeProcessError::Fault,
            ),
            (
                NativeFailure::Unsupported,
                NativeRunFailureReason::NativeUnsupported,
                "native process unsupported",
                -38,
                NativeProcessError::Unsupported,
            ),
            (
                NativeFailure::NoChild,
                NativeRunFailureReason::NativeNoChild,
                "native process no child",
                -10,
                NativeProcessError::NoChild,
            ),
            (
                NativeFailure::GroupExitCustody,
                NativeRunFailureReason::X86GroupExitCustody,
                "x86 group exit custody",
                -38,
                NativeProcessError::GroupExitCustody,
            ),
        ] {
            let reason = failure.run_failure_reason();
            assert_eq!(reason, expected_reason);
            assert_eq!(reason.as_str(), expected_text);
            assert_eq!(failure.errno(), expected_errno);
            assert_eq!(
                native_process_error_from_run_failure(reason),
                expected_error
            );
        }
    }
}
