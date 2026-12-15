#[test]
fn arm_terminal_native_failure_authenticates_once_and_counts_exactly() {
    let binding = crate::ExecutionBinding {
        task: crate::EntryTaskKey::from_raw(41),
        generation: crate::SnapshotGeneration::from_raw(11),
        mm: crate::EntryMmKey::from_raw(301),
        thread_generation: crate::EntryThreadGeneration::from_raw(101),
    };
    let reason = super::NativeRunFailureReason::X86GroupExitCustody.at_caller();
    let record = super::NativeRunFailure::new(binding, reason);
    let mut consumer = super::NativeRunFailureConsumer::default();
    let foreign = crate::ExecutionBinding {
        thread_generation: crate::EntryThreadGeneration::from_raw(102),
        ..binding
    };
    assert_eq!(consumer.consume(&record, foreign), None);
    assert_eq!(consumer.crossings(), 0);
    assert_eq!(
        consumer.consume(&record, binding),
        Some((reason.report(), 1))
    );
    assert_eq!(consumer.consume(&record, binding), None);
    assert_eq!(consumer.crossings(), 1);
    let mut exhausted = super::NativeRunFailureConsumer {
        crossings: u64::MAX,
        consumed: false,
    };
    assert_eq!(exhausted.consume(&record, binding), None);
    assert!(!exhausted.consumed);
}

#[test]
fn native_run_failure_is_bound_to_the_exact_thread_incarnation() {
    let binding = crate::ExecutionBinding {
        task: crate::EntryTaskKey::from_raw(41),
        generation: crate::SnapshotGeneration::from_raw(11),
        mm: crate::EntryMmKey::from_raw(301),
        thread_generation: crate::EntryThreadGeneration::from_raw(101),
    };
    let line = line!() + 1;
    let cause = super::NativeRunFailureReason::X86GroupExitCustody.at_caller();
    let mut record = super::NativeRunFailure::new(binding, cause);
    assert_eq!(record.cause_for(binding), Some(cause.report()));
    // The host names the raising site from the record alone (#2853).
    extern crate std;
    use std::string::ToString;
    let named = record.cause_for(binding).unwrap().to_string();
    assert!(
        named.starts_with("x86 group exit custody at ")
            && named.ends_with(&std::format!("_run_failure_tests.rs:{line}:68")),
        "{named}"
    );
    let foreign = crate::ExecutionBinding {
        thread_generation: crate::EntryThreadGeneration::from_raw(102),
        ..binding
    };
    assert_eq!(record.cause_for(foreign), None);
    record.words[15] = 1;
    assert_eq!(record.cause_for(binding), None);
    record.words[15] = 0;
    record.words[5] = u64::MAX;
    assert_eq!(record.cause_for(binding), None);
}

#[test]
fn every_native_run_failure_reason_round_trips_and_formats_exact_text() {
    extern crate std;
    use super::NativeRunFailureReason as R;
    use std::collections::BTreeSet;
    use std::string::ToString;

    let binding = crate::ExecutionBinding {
        task: crate::EntryTaskKey::from_raw(41),
        generation: crate::SnapshotGeneration::from_raw(11),
        mm: crate::EntryMmKey::from_raw(301),
        thread_generation: crate::EntryThreadGeneration::from_raw(101),
    };
    let cases: &[(u64, R, &str)] = &[
        (1, R::X86GroupExitCustody, "x86 group exit custody"),
        (2, R::NativeInvalid, "native process invalid"),
        (3, R::NativeStale, "native process stale"),
        (4, R::NativeExhausted, "native process exhausted"),
        (5, R::NativeFault, "native process fault"),
        (6, R::NativeUnsupported, "native process unsupported"),
        (7, R::NativeBusy, "native process busy"),
        (8, R::NativeQuarantined, "native process quarantined"),
        (9, R::NativeNoChild, "native process no child"),
        (10, R::BirthSettlement, "native birth settlement"),
        (11, R::ClaimRollback, "native claim rollback"),
        (12, R::BornEnqueueRefused, "native birth enqueue refused"),
        (13, R::NativeNoMemory, "native process out of memory"),
        (
            14,
            R::ExecAdoptServiceParked,
            "native exec adopt under a service park",
        ),
        (
            15,
            R::TerminalServiceParked,
            "native terminal retire under a service park",
        ),
        (
            16,
            R::ServiceQuarantinedHandoffAuthentication,
            "native process quarantined: HandoffAuthentication",
        ),
        (
            17,
            R::ServiceQuarantinedMemberWaitInstalled,
            "native process quarantined: MemberWaitInstalled",
        ),
        (
            18,
            R::ServiceQuarantinedClaimOverflow,
            "native process quarantined: ClaimOverflow",
        ),
        (
            19,
            R::ServiceQuarantinedClosedGateNoExitRow,
            "native process quarantined: ClosedGateNoExitRow",
        ),
        (
            20,
            R::ServiceQuarantinedDuplicateNoticeQueue,
            "native process quarantined: DuplicateNoticeQueue",
        ),
        (
            21,
            R::ServiceQuarantinedDuplicateNoticeCleanup,
            "native process quarantined: DuplicateNoticeCleanup",
        ),
        (
            22,
            R::ServiceQuarantinedRetainedServiceMissing,
            "native process quarantined: RetainedServiceMissing",
        ),
        (
            23,
            R::ServiceQuarantinedRetainedServiceUnexpectedResume,
            "native process quarantined: RetainedServiceUnexpectedResume",
        ),
        (
            24,
            R::ServiceQuarantinedRetainedSignalWaitMissing,
            "native process quarantined: RetainedSignalWaitMissing",
        ),
        (
            25,
            R::ServiceQuarantinedRetainedLifecycleMissing,
            "native process quarantined: RetainedLifecycleMissing",
        ),
        (
            26,
            R::ServiceQuarantinedRetainedHostCustody,
            "native process quarantined: RetainedHostCustody",
        ),
        (
            27,
            R::ServiceQuarantinedRetainedLifecycleOutcome,
            "native process quarantined: RetainedLifecycleOutcome",
        ),
        (
            28,
            R::ServiceQuarantinedAdapterOperationTake,
            "native process quarantined: AdapterOperationTake",
        ),
        (
            29,
            R::ServiceQuarantinedAdapterOperationRestore,
            "native process quarantined: AdapterOperationRestore",
        ),
        (
            30,
            R::ServiceQuarantinedHostCompletionQueue,
            "native process quarantined: HostCompletionQueue",
        ),
        (
            31,
            R::ServiceQuarantinedServiceParkBusy,
            "native process quarantined: ServiceParkRefused(Busy)",
        ),
        (
            32,
            R::ServiceQuarantinedServiceParkStale,
            "native process quarantined: ServiceParkRefused(Stale)",
        ),
        (
            33,
            R::ServiceQuarantinedServiceParkChanged,
            "native process quarantined: ServiceParkRefused(Changed)",
        ),
        (
            34,
            R::ServiceQuarantinedServiceParkOccupied,
            "native process quarantined: ServiceParkRefused(Occupied)",
        ),
        (
            35,
            R::ServiceQuarantinedServiceParkExhausted,
            "native process quarantined: ServiceParkRefused(Exhausted)",
        ),
        (
            36,
            R::ServiceQuarantinedNoticeParkBusy,
            "native process quarantined: NoticeParkRefused(Busy)",
        ),
        (
            37,
            R::ServiceQuarantinedNoticeParkStale,
            "native process quarantined: NoticeParkRefused(Stale)",
        ),
        (
            38,
            R::ServiceQuarantinedNoticeParkChanged,
            "native process quarantined: NoticeParkRefused(Changed)",
        ),
        (
            39,
            R::ServiceQuarantinedNoticeParkOccupied,
            "native process quarantined: NoticeParkRefused(Occupied)",
        ),
        (
            40,
            R::ServiceQuarantinedNoticeParkExhausted,
            "native process quarantined: NoticeParkRefused(Exhausted)",
        ),
        (
            41,
            R::ServiceQuarantinedParkResultMissing,
            "native process quarantined: ParkResultMissing",
        ),
        (
            42,
            R::ServiceQuarantinedRetainOperation,
            "native process quarantined: RetainOperation",
        ),
        (
            43,
            R::ServiceQuarantinedRequeueRefused,
            "native process quarantined: RequeueRefused",
        ),
        (
            44,
            R::ServiceQuarantinedReleaseRefused,
            "native process quarantined: ReleaseRefused",
        ),
        (
            45,
            R::ServiceQuarantinedHandoffReceipt,
            "native process quarantined: HandoffReceipt",
        ),
        (
            46,
            R::ServiceQuarantinedExecPayloadOwnerWait,
            "native process quarantined: ExecPayloadOwnerWait",
        ),
        (
            47,
            R::ServiceQuarantinedHostFileOwnerWait,
            "native process quarantined: HostFileOwnerWait",
        ),
        (
            48,
            R::ServiceQuarantinedRetryExecStageOperation,
            "native process quarantined: RetryExecStageOperation",
        ),
        (
            49,
            R::ServiceQuarantinedMissingOperation,
            "native process quarantined: MissingOperation",
        ),
        (
            50,
            R::ServiceQuarantinedIpcOperationToken,
            "native process quarantined: IpcOperationToken",
        ),
        (
            51,
            R::ServiceQuarantinedIpcOperationBinding,
            "native process quarantined: IpcOperationBinding",
        ),
        (
            52,
            R::ServiceQuarantinedIpcOperationUnpin,
            "native process quarantined: IpcOperationUnpin",
        ),
        (
            53,
            R::ServiceQuarantinedIpcOperationRelease,
            "native process quarantined: IpcOperationRelease",
        ),
        (
            54,
            R::ServiceQuarantinedIpcProgressOverflow,
            "native process quarantined: IpcProgressOverflow",
        ),
        (
            55,
            R::ServiceQuarantinedClosingStatusMissing,
            "native process quarantined: ClosingStatusMissing",
        ),
        (
            56,
            R::ServiceQuarantinedClosingHostCustody,
            "native process quarantined: ClosingHostCustody",
        ),
        (
            57,
            R::ServiceQuarantinedClosingLifecycleOutcome,
            "native process quarantined: ClosingLifecycleOutcome",
        ),
        (
            58,
            R::ServiceQuarantinedServiceBindBusy,
            "native process quarantined: ServiceBindBusy",
        ),
        (
            59,
            R::ServiceQuarantinedServiceCancelBusy,
            "native process quarantined: ServiceCancelBusy",
        ),
        (
            60,
            R::ServiceQuarantinedServiceBirthReadBusy,
            "native process quarantined: ServiceBirthReadBusy",
        ),
        (
            61,
            R::ServiceQuarantinedServiceBirthProbeBusy,
            "native process quarantined: ServiceBirthProbeBusy",
        ),
        (
            62,
            R::ServiceQuarantinedOwnerWaitPublishBusy,
            "native process quarantined: OwnerWaitPublishBusy",
        ),
        (
            63,
            R::ServiceQuarantinedServicePublishBusy,
            "native process quarantined: ServicePublishBusy",
        ),
        (
            64,
            R::ServiceQuarantinedNoticePublishBusy,
            "native process quarantined: NoticePublishBusy",
        ),
        (
            65,
            R::ServiceQuarantinedNoticePublishDuplicate,
            "native process quarantined: NoticePublishDuplicate",
        ),
        (
            66,
            R::ServiceQuarantinedSignalWaitAdapter,
            "native process quarantined: SignalWaitAdapter",
        ),
        (
            67,
            R::ServiceQuarantinedRetainedServiceControl,
            "native process quarantined: RetainedServiceControl",
        ),
        (
            68,
            R::ServiceQuarantinedNoticeAbortBusy,
            "native process quarantined: NoticeAbortBusy",
        ),
        (
            69,
            R::ServiceQuarantinedNoticeConsumeBusy,
            "native process quarantined: NoticeConsumeBusy",
        ),
        (
            70,
            R::ServiceQuarantinedParkCancelBusy,
            "native process quarantined: ParkCancelBusy",
        ),
        (
            71,
            R::ServiceQuarantinedParkReadyBusy,
            "native process quarantined: ParkReadyBusy",
        ),
        (
            72,
            R::ServiceQuarantinedParkConsumeBusy,
            "native process quarantined: ParkConsumeBusy",
        ),
        (
            73,
            R::ServiceQuarantinedOwnerWaitFinishBusy,
            "native process quarantined: OwnerWaitFinishBusy",
        ),
        (
            74,
            R::ServiceQuarantinedWaitCompletionBusy,
            "native process quarantined: WaitCompletionBusy",
        ),
        (
            75,
            R::ServiceQuarantinedServiceRecordRebindBusy,
            "native process quarantined: ServiceRecordRebindBusy",
        ),
        (
            76,
            R::ServiceQuarantinedReturnWorkHandoff,
            "native process quarantined: ReturnWorkHandoff",
        ),
        (
            77,
            R::ServiceQuarantinedSignalReturnWork,
            "native process quarantined: SignalReturnWork",
        ),
        (
            78,
            R::ServiceQuarantinedSignalDeferralOutcome,
            "native process quarantined: SignalDeferralOutcome",
        ),
        (
            79,
            R::ServiceQuarantinedAdapterOperationIdentity,
            "native process quarantined: AdapterOperationIdentity",
        ),
        (
            80,
            R::ServiceQuarantinedServiceOutcome,
            "native process quarantined: ServiceOutcome",
        ),
        (
            81,
            R::ServiceQuarantinedOwnerWaitParkRefused,
            "native process quarantined: OwnerWaitParkRefused",
        ),
        (
            82,
            R::ServiceQuarantinedOwedForkAbortUnnamedContention,
            "native process quarantined: OwedForkAbortUnnamedContention",
        ),
        (
            83,
            R::ServiceQuarantinedExecAdoption,
            "native process quarantined: ExecAdoption",
        ),
        (
            84,
            R::ServiceQuarantinedWaitRecordMissing,
            "native process quarantined: WaitRecordMissing",
        ),
        (
            85,
            R::ServiceQuarantinedWaitHandoffStart,
            "native process quarantined: WaitHandoffStart",
        ),
        (
            86,
            R::ServiceQuarantinedWaitEnqueue,
            "native process quarantined: WaitEnqueue",
        ),
        (
            87,
            R::ServiceQuarantinedWaitHandoffReceipt,
            "native process quarantined: WaitHandoffReceipt",
        ),
        (
            88,
            R::ServiceQuarantinedAdapterResultOperationTake,
            "native process quarantined: AdapterResultOperationTake",
        ),
        (
            89,
            R::ServiceQuarantinedCompletionRequestMismatch,
            "native process quarantined: CompletionRequestMismatch",
        ),
        (
            90,
            R::ServiceQuarantinedFaultReplyCancellation,
            "native process quarantined: FaultReplyCancellation",
        ),
        (
            91,
            R::ServiceQuarantinedThreadStockReply,
            "native process quarantined: ThreadStockReply",
        ),
        (
            92,
            R::ServiceQuarantinedRelativeFutexReply,
            "native process quarantined: RelativeFutexReply",
        ),
        (
            93,
            R::ServiceQuarantinedClockReplyDecode,
            "native process quarantined: ClockReplyDecode",
        ),
        (
            94,
            R::ServiceQuarantinedClockReplyVariant,
            "native process quarantined: ClockReplyVariant",
        ),
        (
            95,
            R::ServiceQuarantinedClockOperationResult,
            "native process quarantined: ClockOperationResult",
        ),
        (
            96,
            R::ServiceQuarantinedUnexpectedWaitResult,
            "native process quarantined: UnexpectedWaitResult",
        ),
        (
            97,
            R::ServiceQuarantinedCarrierContinuation,
            "native process quarantined: CarrierContinuation",
        ),
        (
            98,
            R::ServiceQuarantinedCarrierWorkRefused,
            "native process quarantined: CarrierWorkRefused",
        ),
        (
            99,
            R::ServiceQuarantinedEntropyReplyMissing,
            "native process quarantined: EntropyReplyMissing",
        ),
        (
            100,
            R::ServiceQuarantinedUnexpectedBackingFault,
            "native process quarantined: UnexpectedBackingFault",
        ),
        (
            101,
            R::ServiceQuarantinedUnexpectedFailureResult,
            "native process quarantined: UnexpectedFailureResult",
        ),
        (
            102,
            R::ServiceQuarantinedCrossingSupplied,
            "native process quarantined: CrossingSupplied",
        ),
        (
            103,
            R::ServiceQuarantinedHostFileReplyMissing,
            "native process quarantined: HostFileReplyMissing",
        ),
        (
            104,
            R::ServiceQuarantinedExceptionSupplied,
            "native process quarantined: ExceptionSupplied",
        ),
        (
            105,
            R::ServiceQuarantinedExecSupplied,
            "native process quarantined: ExecSupplied",
        ),
        (
            106,
            R::ServiceQuarantinedExecPreparedConsumed,
            "native process quarantined: ExecPreparedConsumed",
        ),
        (
            107,
            R::ServiceQuarantinedUnexpectedExecPrepared,
            "native process quarantined: UnexpectedExecPrepared",
        ),
        (
            108,
            R::ServiceQuarantinedExecCancelled,
            "native process quarantined: ExecCancelled",
        ),
        (
            109,
            R::ServiceQuarantinedCompletionLifecycleOutcome,
            "native process quarantined: CompletionLifecycleOutcome",
        ),
        (
            110,
            R::ServiceQuarantinedUserWriteMmCore,
            "native process quarantined: UserWriteMmCore",
        ),
        (
            111,
            R::ServiceQuarantinedBirthControlResetUnclaim,
            "native process quarantined: BirthControlResetUnclaim",
        ),
        (
            112,
            R::ServiceQuarantinedBirthAffinityUnclaim,
            "native process quarantined: BirthAffinityUnclaim",
        ),
        (
            113,
            R::ServiceQuarantinedBirthVisibleTidUnclaim,
            "native process quarantined: BirthVisibleTidUnclaim",
        ),
        (
            114,
            R::ServiceQuarantinedBirthRecordUnclaim,
            "native process quarantined: BirthRecordUnclaim",
        ),
        (
            115,
            R::ServiceQuarantinedForkPublicationAbort,
            "native process quarantined: ForkPublicationAbort",
        ),
        (
            116,
            R::ServiceQuarantinedBirthReservationRelease,
            "native process quarantined: BirthReservationRelease",
        ),
        (
            117,
            R::ServiceQuarantinedBirthMmSettle,
            "native process quarantined: BirthMmSettle",
        ),
        (
            118,
            R::ServiceQuarantinedChildGraphLookup,
            "native process quarantined: ChildGraphLookup",
        ),
        (
            119,
            R::ServiceQuarantinedChildRegistryRegistration,
            "native process quarantined: ChildRegistryRegistration",
        ),
        (
            120,
            R::ServiceQuarantinedChildNativeOwnership,
            "native process quarantined: ChildNativeOwnership",
        ),
        (
            121,
            R::ServiceQuarantinedChildRequeue,
            "native process quarantined: ChildRequeue",
        ),
        (
            122,
            R::ServiceQuarantinedSignalCompletionRoute,
            "native process quarantined: SignalCompletionRoute",
        ),
        (
            123,
            R::ServiceQuarantinedForkLoanScrub,
            "native process quarantined: ForkLoanScrub",
        ),
        (
            124,
            R::ServiceQuarantinedForkLoanAbort,
            "native process quarantined: ForkLoanAbort",
        ),
        (
            125,
            R::ServiceQuarantinedExecPredecessorMm,
            "native process quarantined: ExecPredecessorMm",
        ),
        (
            126,
            R::ServiceQuarantinedExecSuccessorMm,
            "native process quarantined: ExecSuccessorMm",
        ),
        (
            127,
            R::ServiceQuarantinedExecPredecessorSpace,
            "native process quarantined: ExecPredecessorSpace",
        ),
        (
            128,
            R::ServiceQuarantinedExecSuccessorSpace,
            "native process quarantined: ExecSuccessorSpace",
        ),
        (
            129,
            R::ServiceQuarantinedExecPredecessorGrant,
            "native process quarantined: ExecPredecessorGrant",
        ),
        (
            130,
            R::ServiceQuarantinedExecIdleRoot,
            "native process quarantined: ExecIdleRoot",
        ),
        (
            131,
            R::ServiceQuarantinedExecSuccessorGrant,
            "native process quarantined: ExecSuccessorGrant",
        ),
        (
            132,
            R::ServiceQuarantinedExecPortal,
            "native process quarantined: ExecPortal",
        ),
        (
            133,
            R::ServiceQuarantinedExecRetiredSpaceDrain,
            "native process quarantined: ExecRetiredSpaceDrain",
        ),
        (
            134,
            R::ServiceQuarantinedForkPublishCore,
            "native process quarantined: ForkPublishCore",
        ),
        (
            135,
            R::ServiceQuarantinedForkInvalidRootAbort,
            "native process quarantined: ForkInvalidRootAbort",
        ),
        (
            136,
            R::ServiceQuarantinedForkReserveAbort,
            "native process quarantined: ForkReserveAbort",
        ),
        (
            137,
            R::ServiceQuarantinedForkAbortScrub,
            "native process quarantined: ForkAbortScrub",
        ),
        (
            138,
            R::ServiceQuarantinedForkAbortLoan,
            "native process quarantined: ForkAbortLoan",
        ),
        (
            139,
            R::ServiceQuarantinedForkSettleCustody,
            "native process quarantined: ForkSettleCustody",
        ),
    ];
    let mut seen_raw = BTreeSet::new();
    let mut seen_text = BTreeSet::new();
    for &(raw, reason, expected_text) in cases {
        assert_eq!(reason as u64, raw, "{reason:?} discriminant");
        assert_eq!(R::from_raw(raw), Some(reason), "from_raw({raw})");
        assert_eq!(reason.as_str(), expected_text, "{reason:?} text");
        assert!(seen_raw.insert(raw), "duplicate raw discriminant {raw}");
        assert!(
            seen_text.insert(expected_text),
            "duplicate text {expected_text:?}"
        );
        let cause = reason.at_caller();
        let record = super::NativeRunFailure::new(binding, cause);
        let mut consumer = super::NativeRunFailureConsumer::default();
        let (report, crossings) = consumer
            .consume(&record, binding)
            .expect("encoded reason must be admitted by consumer");
        assert_eq!(report, cause.report());
        assert_eq!(report.reason, reason);
        assert_eq!(crossings, 1);
        assert_eq!(consumer.crossings(), 1);
        assert_eq!(
            consumer.consume(&record, binding),
            None,
            "consumer must be one-shot for {reason:?}"
        );
        assert_eq!(consumer.crossings(), 1);
        let formatted = report.to_string();
        let expected_prefix = std::format!("{expected_text} at ");
        assert!(
            formatted.starts_with(&expected_prefix),
            "{formatted:?} must start with {expected_prefix:?}"
        );
    }
    // Every raw code that `from_raw` decodes is covered above, and unknown
    // full-width codes (including high-bit-polluted variants of valid low 32-bit
    // discriminants) are refused without consuming the carrier's crossing.
    let decoded: BTreeSet<u64> = (0..=255u64)
        .filter(|&raw| R::from_raw(raw).is_some())
        .collect();
    assert_eq!(decoded, seen_raw);
    let bad_codes = [
        0u64,
        140,
        (1u64 << 32) | 16,
        (0x8000_0001u64 << 32) | 1,
        (1u64 << 63) | 139,
        u64::MAX,
    ];
    let mut invalid = super::NativeRunFailure::new(binding, R::NativeQuarantined.at_caller());
    let mut consumer = super::NativeRunFailureConsumer::default();
    for bad in bad_codes {
        assert_eq!(R::from_raw(bad), None, "from_raw({bad:#x}) must be refused");
        invalid.words[5] = bad;
        assert_eq!(
            invalid.cause_for(binding),
            None,
            "cause_for raw {bad:#x} must be refused"
        );
        assert_eq!(
            consumer.consume(&invalid, binding),
            None,
            "consumer must refuse raw {bad:#x}"
        );
        assert_eq!(
            consumer.crossings(),
            0,
            "refused raw {bad:#x} must not consume the crossing"
        );
    }
    // After refusing every malformed record, the consumer must remain available
    // to admit the next valid record exactly once.
    let valid_cause = R::ServiceQuarantinedHandoffAuthentication.at_caller();
    let valid_record = super::NativeRunFailure::new(binding, valid_cause);
    assert_eq!(
        consumer.consume(&valid_record, binding),
        Some((valid_cause.report(), 1)),
        "consumer must remain available after rejecting malformed records"
    );
    assert_eq!(consumer.crossings(), 1);
    assert_eq!(consumer.consume(&valid_record, binding), None);
}
