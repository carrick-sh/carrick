//! Authenticated native-run dependency failures, distinct from supervisor faults.
use crate::ExecutionBinding;

pub const NATIVE_RUN_FAILURE_PORT: u16 = 0xd5;
/// EL1 HVC #3 discriminator; distinct from architectural faults and panics.
pub const NATIVE_RUN_FAILURE_SENTINEL: u64 = 0x4352_5255_4e46_4149;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum NativeRunFailureReason {
    X86GroupExitCustody = 1,
    NativeInvalid = 2,
    NativeStale = 3,
    NativeExhausted = 4,
    NativeFault = 5,
    NativeUnsupported = 6,
    NativeBusy = 7,
    NativeQuarantined = 8,
    NativeNoChild = 9,
    BirthSettlement = 10,
    ClaimRollback = 11,
    /// A committed birth's record could not be queued (#1100).
    BornEnqueueRefused = 12,
    /// Kernel memory for the operation could not be allocated (`ENOMEM`).
    NativeNoMemory = 13,
    /// A lane reached its exec adoption with its own record still
    /// service-parked (#3368 P1, the 4.2 invariant successor-clean; fatal
    /// 184 on the service-completion path): a broken invariant.
    ExecAdoptServiceParked = 14,
    /// A lane reached a terminal retire or closing settle with its own record
    /// still service-parked (#3368 P1, the 4.2 invariant terminal-release;
    /// fatal 185 on the service-completion path): a broken invariant.
    TerminalServiceParked = 15,
    ServiceQuarantinedHandoffAuthentication = 16,
    ServiceQuarantinedMemberWaitInstalled = 17,
    ServiceQuarantinedClaimOverflow = 18,
    ServiceQuarantinedClosedGateNoExitRow = 19,
    ServiceQuarantinedDuplicateNoticeQueue = 20,
    ServiceQuarantinedDuplicateNoticeCleanup = 21,
    ServiceQuarantinedRetainedServiceMissing = 22,
    ServiceQuarantinedRetainedServiceUnexpectedResume = 23,
    ServiceQuarantinedRetainedSignalWaitMissing = 24,
    ServiceQuarantinedRetainedLifecycleMissing = 25,
    ServiceQuarantinedRetainedHostCustody = 26,
    ServiceQuarantinedRetainedLifecycleOutcome = 27,
    ServiceQuarantinedAdapterOperationTake = 28,
    ServiceQuarantinedAdapterOperationRestore = 29,
    ServiceQuarantinedHostCompletionQueue = 30,
    ServiceQuarantinedServiceParkBusy = 31,
    ServiceQuarantinedServiceParkStale = 32,
    ServiceQuarantinedServiceParkChanged = 33,
    ServiceQuarantinedServiceParkOccupied = 34,
    ServiceQuarantinedServiceParkExhausted = 35,
    ServiceQuarantinedNoticeParkBusy = 36,
    ServiceQuarantinedNoticeParkStale = 37,
    ServiceQuarantinedNoticeParkChanged = 38,
    ServiceQuarantinedNoticeParkOccupied = 39,
    ServiceQuarantinedNoticeParkExhausted = 40,
    ServiceQuarantinedParkResultMissing = 41,
    ServiceQuarantinedRetainOperation = 42,
    ServiceQuarantinedRequeueRefused = 43,
    ServiceQuarantinedReleaseRefused = 44,
    ServiceQuarantinedHandoffReceipt = 45,
    ServiceQuarantinedExecPayloadOwnerWait = 46,
    ServiceQuarantinedHostFileOwnerWait = 47,
    ServiceQuarantinedRetryExecStageOperation = 48,
    ServiceQuarantinedMissingOperation = 49,
    ServiceQuarantinedIpcOperationToken = 50,
    ServiceQuarantinedIpcOperationBinding = 51,
    ServiceQuarantinedIpcOperationUnpin = 52,
    ServiceQuarantinedIpcOperationRelease = 53,
    ServiceQuarantinedIpcProgressOverflow = 54,
    ServiceQuarantinedClosingStatusMissing = 55,
    ServiceQuarantinedClosingHostCustody = 56,
    ServiceQuarantinedClosingLifecycleOutcome = 57,
    ServiceQuarantinedServiceBindBusy = 58,
    ServiceQuarantinedServiceCancelBusy = 59,
    ServiceQuarantinedServiceBirthReadBusy = 60,
    ServiceQuarantinedServiceBirthProbeBusy = 61,
    ServiceQuarantinedOwnerWaitPublishBusy = 62,
    ServiceQuarantinedServicePublishBusy = 63,
    ServiceQuarantinedNoticePublishBusy = 64,
    ServiceQuarantinedNoticePublishDuplicate = 65,
    ServiceQuarantinedSignalWaitAdapter = 66,
    ServiceQuarantinedRetainedServiceControl = 67,
    ServiceQuarantinedNoticeAbortBusy = 68,
    ServiceQuarantinedNoticeConsumeBusy = 69,
    ServiceQuarantinedParkCancelBusy = 70,
    ServiceQuarantinedParkReadyBusy = 71,
    ServiceQuarantinedParkConsumeBusy = 72,
    ServiceQuarantinedOwnerWaitFinishBusy = 73,
    ServiceQuarantinedWaitCompletionBusy = 74,
    ServiceQuarantinedServiceRecordRebindBusy = 75,
    ServiceQuarantinedReturnWorkHandoff = 76,
    ServiceQuarantinedSignalReturnWork = 77,
    ServiceQuarantinedSignalDeferralOutcome = 78,
    ServiceQuarantinedAdapterOperationIdentity = 79,
    ServiceQuarantinedServiceOutcome = 80,
    ServiceQuarantinedOwnerWaitParkRefused = 81,
    ServiceQuarantinedOwedForkAbortUnnamedContention = 82,
    ServiceQuarantinedExecAdoption = 83,
    ServiceQuarantinedWaitRecordMissing = 84,
    ServiceQuarantinedWaitHandoffStart = 85,
    ServiceQuarantinedWaitEnqueue = 86,
    ServiceQuarantinedWaitHandoffReceipt = 87,
    ServiceQuarantinedAdapterResultOperationTake = 88,
    ServiceQuarantinedCompletionRequestMismatch = 89,
    ServiceQuarantinedFaultReplyCancellation = 90,
    ServiceQuarantinedThreadStockReply = 91,
    ServiceQuarantinedRelativeFutexReply = 92,
    ServiceQuarantinedClockReplyDecode = 93,
    ServiceQuarantinedClockReplyVariant = 94,
    ServiceQuarantinedClockOperationResult = 95,
    ServiceQuarantinedUnexpectedWaitResult = 96,
    ServiceQuarantinedCarrierContinuation = 97,
    ServiceQuarantinedCarrierWorkRefused = 98,
    ServiceQuarantinedEntropyReplyMissing = 99,
    ServiceQuarantinedUnexpectedBackingFault = 100,
    ServiceQuarantinedUnexpectedFailureResult = 101,
    ServiceQuarantinedCrossingSupplied = 102,
    ServiceQuarantinedHostFileReplyMissing = 103,
    ServiceQuarantinedExceptionSupplied = 104,
    ServiceQuarantinedExecSupplied = 105,
    ServiceQuarantinedExecPreparedConsumed = 106,
    ServiceQuarantinedUnexpectedExecPrepared = 107,
    ServiceQuarantinedExecCancelled = 108,
    ServiceQuarantinedCompletionLifecycleOutcome = 109,
    ServiceQuarantinedUserWriteMmCore = 110,
    ServiceQuarantinedBirthControlResetUnclaim = 111,
    ServiceQuarantinedBirthAffinityUnclaim = 112,
    ServiceQuarantinedBirthVisibleTidUnclaim = 113,
    ServiceQuarantinedBirthRecordUnclaim = 114,
    ServiceQuarantinedForkPublicationAbort = 115,
    ServiceQuarantinedBirthReservationRelease = 116,
    ServiceQuarantinedBirthMmSettle = 117,
    ServiceQuarantinedChildGraphLookup = 118,
    ServiceQuarantinedChildRegistryRegistration = 119,
    ServiceQuarantinedChildNativeOwnership = 120,
    ServiceQuarantinedChildRequeue = 121,
    ServiceQuarantinedSignalCompletionRoute = 122,
    ServiceQuarantinedForkLoanScrub = 123,
    ServiceQuarantinedForkLoanAbort = 124,
    ServiceQuarantinedExecPredecessorMm = 125,
    ServiceQuarantinedExecSuccessorMm = 126,
    ServiceQuarantinedExecPredecessorSpace = 127,
    ServiceQuarantinedExecSuccessorSpace = 128,
    ServiceQuarantinedExecPredecessorGrant = 129,
    ServiceQuarantinedExecIdleRoot = 130,
    ServiceQuarantinedExecSuccessorGrant = 131,
    ServiceQuarantinedExecPortal = 132,
    ServiceQuarantinedExecRetiredSpaceDrain = 133,
    ServiceQuarantinedForkPublishCore = 134,
    ServiceQuarantinedForkInvalidRootAbort = 135,
    ServiceQuarantinedForkReserveAbort = 136,
    ServiceQuarantinedForkAbortScrub = 137,
    ServiceQuarantinedForkAbortLoan = 138,
    ServiceQuarantinedForkSettleCustody = 139,
}
impl NativeRunFailureReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86GroupExitCustody => "x86 group exit custody",
            Self::NativeInvalid => "native process invalid",
            Self::NativeStale => "native process stale",
            Self::NativeExhausted => "native process exhausted",
            Self::NativeFault => "native process fault",
            Self::NativeUnsupported => "native process unsupported",
            Self::NativeBusy => "native process busy",
            Self::NativeQuarantined => "native process quarantined",
            Self::NativeNoChild => "native process no child",
            Self::BirthSettlement => "native birth settlement",
            Self::ClaimRollback => "native claim rollback",
            Self::BornEnqueueRefused => "native birth enqueue refused",
            Self::NativeNoMemory => "native process out of memory",
            Self::ExecAdoptServiceParked => "native exec adopt under a service park",
            Self::TerminalServiceParked => "native terminal retire under a service park",
            Self::ServiceQuarantinedHandoffAuthentication => {
                "native process quarantined: HandoffAuthentication"
            }
            Self::ServiceQuarantinedMemberWaitInstalled => {
                "native process quarantined: MemberWaitInstalled"
            }
            Self::ServiceQuarantinedClaimOverflow => "native process quarantined: ClaimOverflow",
            Self::ServiceQuarantinedClosedGateNoExitRow => {
                "native process quarantined: ClosedGateNoExitRow"
            }
            Self::ServiceQuarantinedDuplicateNoticeQueue => {
                "native process quarantined: DuplicateNoticeQueue"
            }
            Self::ServiceQuarantinedDuplicateNoticeCleanup => {
                "native process quarantined: DuplicateNoticeCleanup"
            }
            Self::ServiceQuarantinedRetainedServiceMissing => {
                "native process quarantined: RetainedServiceMissing"
            }
            Self::ServiceQuarantinedRetainedServiceUnexpectedResume => {
                "native process quarantined: RetainedServiceUnexpectedResume"
            }
            Self::ServiceQuarantinedRetainedSignalWaitMissing => {
                "native process quarantined: RetainedSignalWaitMissing"
            }
            Self::ServiceQuarantinedRetainedLifecycleMissing => {
                "native process quarantined: RetainedLifecycleMissing"
            }
            Self::ServiceQuarantinedRetainedHostCustody => {
                "native process quarantined: RetainedHostCustody"
            }
            Self::ServiceQuarantinedRetainedLifecycleOutcome => {
                "native process quarantined: RetainedLifecycleOutcome"
            }
            Self::ServiceQuarantinedAdapterOperationTake => {
                "native process quarantined: AdapterOperationTake"
            }
            Self::ServiceQuarantinedAdapterOperationRestore => {
                "native process quarantined: AdapterOperationRestore"
            }
            Self::ServiceQuarantinedHostCompletionQueue => {
                "native process quarantined: HostCompletionQueue"
            }
            Self::ServiceQuarantinedServiceParkBusy => {
                "native process quarantined: ServiceParkRefused(Busy)"
            }
            Self::ServiceQuarantinedServiceParkStale => {
                "native process quarantined: ServiceParkRefused(Stale)"
            }
            Self::ServiceQuarantinedServiceParkChanged => {
                "native process quarantined: ServiceParkRefused(Changed)"
            }
            Self::ServiceQuarantinedServiceParkOccupied => {
                "native process quarantined: ServiceParkRefused(Occupied)"
            }
            Self::ServiceQuarantinedServiceParkExhausted => {
                "native process quarantined: ServiceParkRefused(Exhausted)"
            }
            Self::ServiceQuarantinedNoticeParkBusy => {
                "native process quarantined: NoticeParkRefused(Busy)"
            }
            Self::ServiceQuarantinedNoticeParkStale => {
                "native process quarantined: NoticeParkRefused(Stale)"
            }
            Self::ServiceQuarantinedNoticeParkChanged => {
                "native process quarantined: NoticeParkRefused(Changed)"
            }
            Self::ServiceQuarantinedNoticeParkOccupied => {
                "native process quarantined: NoticeParkRefused(Occupied)"
            }
            Self::ServiceQuarantinedNoticeParkExhausted => {
                "native process quarantined: NoticeParkRefused(Exhausted)"
            }
            Self::ServiceQuarantinedParkResultMissing => {
                "native process quarantined: ParkResultMissing"
            }
            Self::ServiceQuarantinedRetainOperation => {
                "native process quarantined: RetainOperation"
            }
            Self::ServiceQuarantinedRequeueRefused => "native process quarantined: RequeueRefused",
            Self::ServiceQuarantinedReleaseRefused => "native process quarantined: ReleaseRefused",
            Self::ServiceQuarantinedHandoffReceipt => "native process quarantined: HandoffReceipt",
            Self::ServiceQuarantinedExecPayloadOwnerWait => {
                "native process quarantined: ExecPayloadOwnerWait"
            }
            Self::ServiceQuarantinedHostFileOwnerWait => {
                "native process quarantined: HostFileOwnerWait"
            }
            Self::ServiceQuarantinedRetryExecStageOperation => {
                "native process quarantined: RetryExecStageOperation"
            }
            Self::ServiceQuarantinedMissingOperation => {
                "native process quarantined: MissingOperation"
            }
            Self::ServiceQuarantinedIpcOperationToken => {
                "native process quarantined: IpcOperationToken"
            }
            Self::ServiceQuarantinedIpcOperationBinding => {
                "native process quarantined: IpcOperationBinding"
            }
            Self::ServiceQuarantinedIpcOperationUnpin => {
                "native process quarantined: IpcOperationUnpin"
            }
            Self::ServiceQuarantinedIpcOperationRelease => {
                "native process quarantined: IpcOperationRelease"
            }
            Self::ServiceQuarantinedIpcProgressOverflow => {
                "native process quarantined: IpcProgressOverflow"
            }
            Self::ServiceQuarantinedClosingStatusMissing => {
                "native process quarantined: ClosingStatusMissing"
            }
            Self::ServiceQuarantinedClosingHostCustody => {
                "native process quarantined: ClosingHostCustody"
            }
            Self::ServiceQuarantinedClosingLifecycleOutcome => {
                "native process quarantined: ClosingLifecycleOutcome"
            }
            Self::ServiceQuarantinedServiceBindBusy => {
                "native process quarantined: ServiceBindBusy"
            }
            Self::ServiceQuarantinedServiceCancelBusy => {
                "native process quarantined: ServiceCancelBusy"
            }
            Self::ServiceQuarantinedServiceBirthReadBusy => {
                "native process quarantined: ServiceBirthReadBusy"
            }
            Self::ServiceQuarantinedServiceBirthProbeBusy => {
                "native process quarantined: ServiceBirthProbeBusy"
            }
            Self::ServiceQuarantinedOwnerWaitPublishBusy => {
                "native process quarantined: OwnerWaitPublishBusy"
            }
            Self::ServiceQuarantinedServicePublishBusy => {
                "native process quarantined: ServicePublishBusy"
            }
            Self::ServiceQuarantinedNoticePublishBusy => {
                "native process quarantined: NoticePublishBusy"
            }
            Self::ServiceQuarantinedNoticePublishDuplicate => {
                "native process quarantined: NoticePublishDuplicate"
            }
            Self::ServiceQuarantinedSignalWaitAdapter => {
                "native process quarantined: SignalWaitAdapter"
            }
            Self::ServiceQuarantinedRetainedServiceControl => {
                "native process quarantined: RetainedServiceControl"
            }
            Self::ServiceQuarantinedNoticeAbortBusy => {
                "native process quarantined: NoticeAbortBusy"
            }
            Self::ServiceQuarantinedNoticeConsumeBusy => {
                "native process quarantined: NoticeConsumeBusy"
            }
            Self::ServiceQuarantinedParkCancelBusy => "native process quarantined: ParkCancelBusy",
            Self::ServiceQuarantinedParkReadyBusy => "native process quarantined: ParkReadyBusy",
            Self::ServiceQuarantinedParkConsumeBusy => {
                "native process quarantined: ParkConsumeBusy"
            }
            Self::ServiceQuarantinedOwnerWaitFinishBusy => {
                "native process quarantined: OwnerWaitFinishBusy"
            }
            Self::ServiceQuarantinedWaitCompletionBusy => {
                "native process quarantined: WaitCompletionBusy"
            }
            Self::ServiceQuarantinedServiceRecordRebindBusy => {
                "native process quarantined: ServiceRecordRebindBusy"
            }
            Self::ServiceQuarantinedReturnWorkHandoff => {
                "native process quarantined: ReturnWorkHandoff"
            }
            Self::ServiceQuarantinedSignalReturnWork => {
                "native process quarantined: SignalReturnWork"
            }
            Self::ServiceQuarantinedSignalDeferralOutcome => {
                "native process quarantined: SignalDeferralOutcome"
            }
            Self::ServiceQuarantinedAdapterOperationIdentity => {
                "native process quarantined: AdapterOperationIdentity"
            }
            Self::ServiceQuarantinedServiceOutcome => "native process quarantined: ServiceOutcome",
            Self::ServiceQuarantinedOwnerWaitParkRefused => {
                "native process quarantined: OwnerWaitParkRefused"
            }
            Self::ServiceQuarantinedOwedForkAbortUnnamedContention => {
                "native process quarantined: OwedForkAbortUnnamedContention"
            }
            Self::ServiceQuarantinedExecAdoption => "native process quarantined: ExecAdoption",
            Self::ServiceQuarantinedWaitRecordMissing => {
                "native process quarantined: WaitRecordMissing"
            }
            Self::ServiceQuarantinedWaitHandoffStart => {
                "native process quarantined: WaitHandoffStart"
            }
            Self::ServiceQuarantinedWaitEnqueue => "native process quarantined: WaitEnqueue",
            Self::ServiceQuarantinedWaitHandoffReceipt => {
                "native process quarantined: WaitHandoffReceipt"
            }
            Self::ServiceQuarantinedAdapterResultOperationTake => {
                "native process quarantined: AdapterResultOperationTake"
            }
            Self::ServiceQuarantinedCompletionRequestMismatch => {
                "native process quarantined: CompletionRequestMismatch"
            }
            Self::ServiceQuarantinedFaultReplyCancellation => {
                "native process quarantined: FaultReplyCancellation"
            }
            Self::ServiceQuarantinedThreadStockReply => {
                "native process quarantined: ThreadStockReply"
            }
            Self::ServiceQuarantinedRelativeFutexReply => {
                "native process quarantined: RelativeFutexReply"
            }
            Self::ServiceQuarantinedClockReplyDecode => {
                "native process quarantined: ClockReplyDecode"
            }
            Self::ServiceQuarantinedClockReplyVariant => {
                "native process quarantined: ClockReplyVariant"
            }
            Self::ServiceQuarantinedClockOperationResult => {
                "native process quarantined: ClockOperationResult"
            }
            Self::ServiceQuarantinedUnexpectedWaitResult => {
                "native process quarantined: UnexpectedWaitResult"
            }
            Self::ServiceQuarantinedCarrierContinuation => {
                "native process quarantined: CarrierContinuation"
            }
            Self::ServiceQuarantinedCarrierWorkRefused => {
                "native process quarantined: CarrierWorkRefused"
            }
            Self::ServiceQuarantinedEntropyReplyMissing => {
                "native process quarantined: EntropyReplyMissing"
            }
            Self::ServiceQuarantinedUnexpectedBackingFault => {
                "native process quarantined: UnexpectedBackingFault"
            }
            Self::ServiceQuarantinedUnexpectedFailureResult => {
                "native process quarantined: UnexpectedFailureResult"
            }
            Self::ServiceQuarantinedCrossingSupplied => {
                "native process quarantined: CrossingSupplied"
            }
            Self::ServiceQuarantinedHostFileReplyMissing => {
                "native process quarantined: HostFileReplyMissing"
            }
            Self::ServiceQuarantinedExceptionSupplied => {
                "native process quarantined: ExceptionSupplied"
            }
            Self::ServiceQuarantinedExecSupplied => "native process quarantined: ExecSupplied",
            Self::ServiceQuarantinedExecPreparedConsumed => {
                "native process quarantined: ExecPreparedConsumed"
            }
            Self::ServiceQuarantinedUnexpectedExecPrepared => {
                "native process quarantined: UnexpectedExecPrepared"
            }
            Self::ServiceQuarantinedExecCancelled => "native process quarantined: ExecCancelled",
            Self::ServiceQuarantinedCompletionLifecycleOutcome => {
                "native process quarantined: CompletionLifecycleOutcome"
            }
            Self::ServiceQuarantinedUserWriteMmCore => {
                "native process quarantined: UserWriteMmCore"
            }
            Self::ServiceQuarantinedBirthControlResetUnclaim => {
                "native process quarantined: BirthControlResetUnclaim"
            }
            Self::ServiceQuarantinedBirthAffinityUnclaim => {
                "native process quarantined: BirthAffinityUnclaim"
            }
            Self::ServiceQuarantinedBirthVisibleTidUnclaim => {
                "native process quarantined: BirthVisibleTidUnclaim"
            }
            Self::ServiceQuarantinedBirthRecordUnclaim => {
                "native process quarantined: BirthRecordUnclaim"
            }
            Self::ServiceQuarantinedForkPublicationAbort => {
                "native process quarantined: ForkPublicationAbort"
            }
            Self::ServiceQuarantinedBirthReservationRelease => {
                "native process quarantined: BirthReservationRelease"
            }
            Self::ServiceQuarantinedBirthMmSettle => "native process quarantined: BirthMmSettle",
            Self::ServiceQuarantinedChildGraphLookup => {
                "native process quarantined: ChildGraphLookup"
            }
            Self::ServiceQuarantinedChildRegistryRegistration => {
                "native process quarantined: ChildRegistryRegistration"
            }
            Self::ServiceQuarantinedChildNativeOwnership => {
                "native process quarantined: ChildNativeOwnership"
            }
            Self::ServiceQuarantinedChildRequeue => "native process quarantined: ChildRequeue",
            Self::ServiceQuarantinedSignalCompletionRoute => {
                "native process quarantined: SignalCompletionRoute"
            }
            Self::ServiceQuarantinedForkLoanScrub => "native process quarantined: ForkLoanScrub",
            Self::ServiceQuarantinedForkLoanAbort => "native process quarantined: ForkLoanAbort",
            Self::ServiceQuarantinedExecPredecessorMm => {
                "native process quarantined: ExecPredecessorMm"
            }
            Self::ServiceQuarantinedExecSuccessorMm => {
                "native process quarantined: ExecSuccessorMm"
            }
            Self::ServiceQuarantinedExecPredecessorSpace => {
                "native process quarantined: ExecPredecessorSpace"
            }
            Self::ServiceQuarantinedExecSuccessorSpace => {
                "native process quarantined: ExecSuccessorSpace"
            }
            Self::ServiceQuarantinedExecPredecessorGrant => {
                "native process quarantined: ExecPredecessorGrant"
            }
            Self::ServiceQuarantinedExecIdleRoot => "native process quarantined: ExecIdleRoot",
            Self::ServiceQuarantinedExecSuccessorGrant => {
                "native process quarantined: ExecSuccessorGrant"
            }
            Self::ServiceQuarantinedExecPortal => "native process quarantined: ExecPortal",
            Self::ServiceQuarantinedExecRetiredSpaceDrain => {
                "native process quarantined: ExecRetiredSpaceDrain"
            }
            Self::ServiceQuarantinedForkPublishCore => {
                "native process quarantined: ForkPublishCore"
            }
            Self::ServiceQuarantinedForkInvalidRootAbort => {
                "native process quarantined: ForkInvalidRootAbort"
            }
            Self::ServiceQuarantinedForkReserveAbort => {
                "native process quarantined: ForkReserveAbort"
            }
            Self::ServiceQuarantinedForkAbortScrub => "native process quarantined: ForkAbortScrub",
            Self::ServiceQuarantinedForkAbortLoan => "native process quarantined: ForkAbortLoan",
            Self::ServiceQuarantinedForkSettleCustody => {
                "native process quarantined: ForkSettleCustody"
            }
        }
    }
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::X86GroupExitCustody),
            2 => Some(Self::NativeInvalid),
            3 => Some(Self::NativeStale),
            4 => Some(Self::NativeExhausted),
            5 => Some(Self::NativeFault),
            6 => Some(Self::NativeUnsupported),
            7 => Some(Self::NativeBusy),
            8 => Some(Self::NativeQuarantined),
            9 => Some(Self::NativeNoChild),
            10 => Some(Self::BirthSettlement),
            11 => Some(Self::ClaimRollback),
            12 => Some(Self::BornEnqueueRefused),
            13 => Some(Self::NativeNoMemory),
            14 => Some(Self::ExecAdoptServiceParked),
            15 => Some(Self::TerminalServiceParked),
            16 => Some(Self::ServiceQuarantinedHandoffAuthentication),
            17 => Some(Self::ServiceQuarantinedMemberWaitInstalled),
            18 => Some(Self::ServiceQuarantinedClaimOverflow),
            19 => Some(Self::ServiceQuarantinedClosedGateNoExitRow),
            20 => Some(Self::ServiceQuarantinedDuplicateNoticeQueue),
            21 => Some(Self::ServiceQuarantinedDuplicateNoticeCleanup),
            22 => Some(Self::ServiceQuarantinedRetainedServiceMissing),
            23 => Some(Self::ServiceQuarantinedRetainedServiceUnexpectedResume),
            24 => Some(Self::ServiceQuarantinedRetainedSignalWaitMissing),
            25 => Some(Self::ServiceQuarantinedRetainedLifecycleMissing),
            26 => Some(Self::ServiceQuarantinedRetainedHostCustody),
            27 => Some(Self::ServiceQuarantinedRetainedLifecycleOutcome),
            28 => Some(Self::ServiceQuarantinedAdapterOperationTake),
            29 => Some(Self::ServiceQuarantinedAdapterOperationRestore),
            30 => Some(Self::ServiceQuarantinedHostCompletionQueue),
            31 => Some(Self::ServiceQuarantinedServiceParkBusy),
            32 => Some(Self::ServiceQuarantinedServiceParkStale),
            33 => Some(Self::ServiceQuarantinedServiceParkChanged),
            34 => Some(Self::ServiceQuarantinedServiceParkOccupied),
            35 => Some(Self::ServiceQuarantinedServiceParkExhausted),
            36 => Some(Self::ServiceQuarantinedNoticeParkBusy),
            37 => Some(Self::ServiceQuarantinedNoticeParkStale),
            38 => Some(Self::ServiceQuarantinedNoticeParkChanged),
            39 => Some(Self::ServiceQuarantinedNoticeParkOccupied),
            40 => Some(Self::ServiceQuarantinedNoticeParkExhausted),
            41 => Some(Self::ServiceQuarantinedParkResultMissing),
            42 => Some(Self::ServiceQuarantinedRetainOperation),
            43 => Some(Self::ServiceQuarantinedRequeueRefused),
            44 => Some(Self::ServiceQuarantinedReleaseRefused),
            45 => Some(Self::ServiceQuarantinedHandoffReceipt),
            46 => Some(Self::ServiceQuarantinedExecPayloadOwnerWait),
            47 => Some(Self::ServiceQuarantinedHostFileOwnerWait),
            48 => Some(Self::ServiceQuarantinedRetryExecStageOperation),
            49 => Some(Self::ServiceQuarantinedMissingOperation),
            50 => Some(Self::ServiceQuarantinedIpcOperationToken),
            51 => Some(Self::ServiceQuarantinedIpcOperationBinding),
            52 => Some(Self::ServiceQuarantinedIpcOperationUnpin),
            53 => Some(Self::ServiceQuarantinedIpcOperationRelease),
            54 => Some(Self::ServiceQuarantinedIpcProgressOverflow),
            55 => Some(Self::ServiceQuarantinedClosingStatusMissing),
            56 => Some(Self::ServiceQuarantinedClosingHostCustody),
            57 => Some(Self::ServiceQuarantinedClosingLifecycleOutcome),
            58 => Some(Self::ServiceQuarantinedServiceBindBusy),
            59 => Some(Self::ServiceQuarantinedServiceCancelBusy),
            60 => Some(Self::ServiceQuarantinedServiceBirthReadBusy),
            61 => Some(Self::ServiceQuarantinedServiceBirthProbeBusy),
            62 => Some(Self::ServiceQuarantinedOwnerWaitPublishBusy),
            63 => Some(Self::ServiceQuarantinedServicePublishBusy),
            64 => Some(Self::ServiceQuarantinedNoticePublishBusy),
            65 => Some(Self::ServiceQuarantinedNoticePublishDuplicate),
            66 => Some(Self::ServiceQuarantinedSignalWaitAdapter),
            67 => Some(Self::ServiceQuarantinedRetainedServiceControl),
            68 => Some(Self::ServiceQuarantinedNoticeAbortBusy),
            69 => Some(Self::ServiceQuarantinedNoticeConsumeBusy),
            70 => Some(Self::ServiceQuarantinedParkCancelBusy),
            71 => Some(Self::ServiceQuarantinedParkReadyBusy),
            72 => Some(Self::ServiceQuarantinedParkConsumeBusy),
            73 => Some(Self::ServiceQuarantinedOwnerWaitFinishBusy),
            74 => Some(Self::ServiceQuarantinedWaitCompletionBusy),
            75 => Some(Self::ServiceQuarantinedServiceRecordRebindBusy),
            76 => Some(Self::ServiceQuarantinedReturnWorkHandoff),
            77 => Some(Self::ServiceQuarantinedSignalReturnWork),
            78 => Some(Self::ServiceQuarantinedSignalDeferralOutcome),
            79 => Some(Self::ServiceQuarantinedAdapterOperationIdentity),
            80 => Some(Self::ServiceQuarantinedServiceOutcome),
            81 => Some(Self::ServiceQuarantinedOwnerWaitParkRefused),
            82 => Some(Self::ServiceQuarantinedOwedForkAbortUnnamedContention),
            83 => Some(Self::ServiceQuarantinedExecAdoption),
            84 => Some(Self::ServiceQuarantinedWaitRecordMissing),
            85 => Some(Self::ServiceQuarantinedWaitHandoffStart),
            86 => Some(Self::ServiceQuarantinedWaitEnqueue),
            87 => Some(Self::ServiceQuarantinedWaitHandoffReceipt),
            88 => Some(Self::ServiceQuarantinedAdapterResultOperationTake),
            89 => Some(Self::ServiceQuarantinedCompletionRequestMismatch),
            90 => Some(Self::ServiceQuarantinedFaultReplyCancellation),
            91 => Some(Self::ServiceQuarantinedThreadStockReply),
            92 => Some(Self::ServiceQuarantinedRelativeFutexReply),
            93 => Some(Self::ServiceQuarantinedClockReplyDecode),
            94 => Some(Self::ServiceQuarantinedClockReplyVariant),
            95 => Some(Self::ServiceQuarantinedClockOperationResult),
            96 => Some(Self::ServiceQuarantinedUnexpectedWaitResult),
            97 => Some(Self::ServiceQuarantinedCarrierContinuation),
            98 => Some(Self::ServiceQuarantinedCarrierWorkRefused),
            99 => Some(Self::ServiceQuarantinedEntropyReplyMissing),
            100 => Some(Self::ServiceQuarantinedUnexpectedBackingFault),
            101 => Some(Self::ServiceQuarantinedUnexpectedFailureResult),
            102 => Some(Self::ServiceQuarantinedCrossingSupplied),
            103 => Some(Self::ServiceQuarantinedHostFileReplyMissing),
            104 => Some(Self::ServiceQuarantinedExceptionSupplied),
            105 => Some(Self::ServiceQuarantinedExecSupplied),
            106 => Some(Self::ServiceQuarantinedExecPreparedConsumed),
            107 => Some(Self::ServiceQuarantinedUnexpectedExecPrepared),
            108 => Some(Self::ServiceQuarantinedExecCancelled),
            109 => Some(Self::ServiceQuarantinedCompletionLifecycleOutcome),
            110 => Some(Self::ServiceQuarantinedUserWriteMmCore),
            111 => Some(Self::ServiceQuarantinedBirthControlResetUnclaim),
            112 => Some(Self::ServiceQuarantinedBirthAffinityUnclaim),
            113 => Some(Self::ServiceQuarantinedBirthVisibleTidUnclaim),
            114 => Some(Self::ServiceQuarantinedBirthRecordUnclaim),
            115 => Some(Self::ServiceQuarantinedForkPublicationAbort),
            116 => Some(Self::ServiceQuarantinedBirthReservationRelease),
            117 => Some(Self::ServiceQuarantinedBirthMmSettle),
            118 => Some(Self::ServiceQuarantinedChildGraphLookup),
            119 => Some(Self::ServiceQuarantinedChildRegistryRegistration),
            120 => Some(Self::ServiceQuarantinedChildNativeOwnership),
            121 => Some(Self::ServiceQuarantinedChildRequeue),
            122 => Some(Self::ServiceQuarantinedSignalCompletionRoute),
            123 => Some(Self::ServiceQuarantinedForkLoanScrub),
            124 => Some(Self::ServiceQuarantinedForkLoanAbort),
            125 => Some(Self::ServiceQuarantinedExecPredecessorMm),
            126 => Some(Self::ServiceQuarantinedExecSuccessorMm),
            127 => Some(Self::ServiceQuarantinedExecPredecessorSpace),
            128 => Some(Self::ServiceQuarantinedExecSuccessorSpace),
            129 => Some(Self::ServiceQuarantinedExecPredecessorGrant),
            130 => Some(Self::ServiceQuarantinedExecIdleRoot),
            131 => Some(Self::ServiceQuarantinedExecSuccessorGrant),
            132 => Some(Self::ServiceQuarantinedExecPortal),
            133 => Some(Self::ServiceQuarantinedExecRetiredSpaceDrain),
            134 => Some(Self::ServiceQuarantinedForkPublishCore),
            135 => Some(Self::ServiceQuarantinedForkInvalidRootAbort),
            136 => Some(Self::ServiceQuarantinedForkReserveAbort),
            137 => Some(Self::ServiceQuarantinedForkAbortScrub),
            138 => Some(Self::ServiceQuarantinedForkAbortLoan),
            139 => Some(Self::ServiceQuarantinedForkSettleCustody),
            _ => None,
        }
    }
}

impl NativeRunFailureReason {
    /// This reason, raised at the caller's source site.
    #[track_caller]
    pub fn at_caller(self) -> NativeRunFailureCause {
        self.at(core::panic::Location::caller())
    }

    /// This reason, raised at `location`.
    pub const fn at(
        self,
        location: &'static core::panic::Location<'static>,
    ) -> NativeRunFailureCause {
        NativeRunFailureCause {
            reason: self,
            location,
        }
    }
}

/// A terminal native run failure: its reason and the kernel site that raised
/// it, so the host names the site without a per-site diagnostic build (#2853).
///
/// Two words: it rides the kernel's resume `Result` chains on the small EL1
/// and CPL0 stacks, so the site stays the compiler's `Location` until
/// [`NativeRunFailure::new`] packs it into wire words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeRunFailureCause {
    pub reason: NativeRunFailureReason,
    pub location: &'static core::panic::Location<'static>,
}

impl NativeRunFailureCause {
    /// The raising site as carried on the wire.
    pub fn site(&self) -> crate::SourceSite {
        crate::SourceSite::from_location(self.location)
    }

    /// What the host decodes from this cause's record.
    pub fn report(&self) -> NativeRunFailureReport {
        NativeRunFailureReport {
            reason: self.reason,
            site: self.site(),
        }
    }
}

impl core::fmt::Display for NativeRunFailureCause {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.report().fmt(f)
    }
}

/// A native run failure as the host decodes it from the wire record: its
/// reason and the kernel site that raised it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeRunFailureReport {
    pub reason: NativeRunFailureReason,
    pub site: crate::SourceSite,
}

impl core::fmt::Display for NativeRunFailureReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} at {}", self.reason.as_str(), self.site)
    }
}

/// Retained supervisor-stack record; the carrier authenticates the exact lane.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct NativeRunFailure {
    words: [u64; 16],
}
impl NativeRunFailure {
    const MAGIC: u64 = 0x4352_5255_4e46_4149;
    /// First word of the raising site's wire image.
    const SITE: usize = 6;
    /// First reserved word; every reserved word is zero.
    const RESERVED: usize = Self::SITE + crate::SOURCE_SITE_WORDS;
    pub fn new(binding: ExecutionBinding, cause: NativeRunFailureCause) -> Self {
        let mut words = [0; 16];
        words[..Self::SITE].copy_from_slice(&[
            Self::MAGIC,
            binding.task.raw(),
            binding.generation.raw(),
            binding.mm.raw(),
            binding.thread_generation.raw(),
            cause.reason as u64,
        ]);
        words[Self::SITE..Self::RESERVED].copy_from_slice(&cause.site().words());
        Self { words }
    }
    pub fn cause_for(&self, expected: ExecutionBinding) -> Option<NativeRunFailureReport> {
        if !expected.issued()
            || self.words[..5]
                != [
                    Self::MAGIC,
                    expected.task.raw(),
                    expected.generation.raw(),
                    expected.mm.raw(),
                    expected.thread_generation.raw(),
                ]
            || self.words[Self::RESERVED..].iter().any(|&word| word != 0)
        {
            return None;
        }
        let reason = NativeRunFailureReason::from_raw(self.words[5])?;
        let mut site = [0; crate::SOURCE_SITE_WORDS];
        site.copy_from_slice(&self.words[Self::SITE..Self::RESERVED]);
        Some(NativeRunFailureReport {
            reason,
            site: crate::SourceSite::from_words(site),
        })
    }
}
/// Carrier-owned terminal crossing ledger. A successful admission is one-shot;
/// foreign records and counter exhaustion never consume an execution lane.
#[derive(Debug, Default)]
pub struct NativeRunFailureConsumer {
    crossings: u64,
    consumed: bool,
}
impl NativeRunFailureConsumer {
    pub fn crossings(&self) -> u64 {
        self.crossings
    }
    pub fn consume(
        &mut self,
        record: &NativeRunFailure,
        expected: ExecutionBinding,
    ) -> Option<(NativeRunFailureReport, u64)> {
        if self.consumed {
            return None;
        }
        let cause = record.cause_for(expected)?;
        let crossings = self.crossings.checked_add(1)?;
        self.crossings = crossings;
        self.consumed = true;
        Some((cause, crossings))
    }
}

const _: () = {
    // The raising site's words end inside the record.
    assert!(NativeRunFailure::RESERVED <= 16);
    // The kernel-side cause stays two words on the EL1 and CPL0 stacks.
    assert!(core::mem::size_of::<NativeRunFailureCause>() == 16);
    assert!(core::mem::size_of::<NativeRunFailure>() == 128);
    assert!(core::mem::align_of::<NativeRunFailure>() == 64);
};

#[cfg(test)]
#[path = "native_run_failure_tests.rs"]
mod tests;
