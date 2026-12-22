use std::sync::{Arc, Mutex};

use super::{
    DeferredForwardKind, DeferredSink, El1SyscallBoundary, ForwardAction, ForwardAuthority,
    ForwardAuthorityRefusal, ForwardBinding, ForwardDecision, ForwardDisposition, ForwardHost,
    ForwardRequest, ForwardSeat, ForwardStats, GuestDeathSignal, GuestExitStatus, GuestTerminal,
    HostAliasForward, HostAliasSplit, HostContextCrossing, MemberCrossing, NeutralOutcome,
    ResumeEffect, RetainedDeferred, RetainedForward, RetainedForwardSlot, RootBinding, SeatForward,
    SeatForwardHost, SeatForwardKind, SeatServed, SharedFutexForward, StoppedMemberIdentity,
    StoppedSubject, UnservedForwardOutcomeKind, block_bound_forward, lower_forwarded_outcome,
    refuse_host_file, refuse_unserved_deferred, resume_retained_forward, route_resume_effects,
    serve_member_forward, serve_neutral, serve_retained_neutral, settle_dispatched,
    settle_el1_syscall_boundary, settle_shared_futex_outcome,
};
use carrick_abi::SigSet;
use carrick_hal::TrapError;
use carrick_kernel::compat::CompatReporter;
use carrick_kernel::dispatch::{
    DispatchOutcome, StdioDispatched, SyscallDispatcher, SyscallRequest,
};
use carrick_kernel::dispatch::{FdWaitCompletion, WaitFds};
use carrick_kernel::kernel::continuation::test_support::bootstrap;
use carrick_kernel::kernel::continuation::{
    BlockedContinuationRequest, BlockingDispatchSplit, ContinuationResumeEffects, RestartDecision,
    split_blocking_dispatch_outcome,
};
use carrick_kernel::kernel::continuation::{ReservedSignal, RestartClass};

fn fd_wait() -> DispatchOutcome {
    DispatchOutcome::WaitOnFds {
        fds: WaitFds::host_readiness(Vec::new()),
        timeout: None,
        sig_mask: carrick_abi::WaitSigMask::NONE,
        completion: FdWaitCompletion::Fd { on_timeout: 0 },
    }
}

fn syscall_request() -> ForwardRequest<()> {
    ForwardRequest::Syscall(SyscallRequest::new(
        0x7_1234,
        carrick_kernel::compat::SyscallArgs::new([0x8000_0000_0000_0001, 2, 3, 4, 5, 6]),
    ))
}

/// A member's crossing of `outcome`, served by the neutral core first.
fn member(
    outcome: DispatchOutcome,
    native: u64,
) -> Result<MemberCrossing, ForwardAuthorityRefusal> {
    MemberCrossing::of(serve_neutral(outcome).expect("no broken invariant"), native)
}

/// [`settle_dispatched`] of an outcome that breaks no invariant.
fn settle(
    outcome: DispatchOutcome,
    host_context: HostContextCrossing,
    native: u64,
    request: ForwardRequest<()>,
) -> Result<ForwardDecision<()>, ForwardAuthorityRefusal> {
    settle_dispatched(outcome, host_context, native, request).expect("no broken invariant")
}

/// Predicate witness only: a behavioural host-fd refusal needs an
/// in-zone child that can own a host fd, tracked by #599 and #586.
#[test]
fn in_zone_child_host_fd_write_predicate_refuses_root_task_context() {
    assert_eq!(
        ForwardAuthority::Task.host_context_crossing(true),
        Some(HostContextCrossing::Owner { may_park: true })
    );
    assert_eq!(
        ForwardAuthority::InZoneChild.host_context_crossing(true),
        None
    );
    assert_eq!(
        ForwardAuthority::TaskMember.host_context_crossing(true),
        Some(HostContextCrossing::Member)
    );
    assert!(ForwardAuthority::TaskMember.holds_host_root_resources());
    assert!(!ForwardAuthority::InZoneChild.holds_host_root_resources());
}

/// A stopped task other than the bound one is an in-zone child whatever its
/// subject claims; the bound task is the owner or a member by its subject.
#[test]
fn authority_of_a_foreign_task_is_an_in_zone_child() {
    assert_eq!(
        ForwardAuthority::of(7_u64, 9, StoppedSubject::Leader),
        ForwardAuthority::InZoneChild
    );
    assert_eq!(
        ForwardAuthority::of(7_u64, 9, StoppedSubject::Member),
        ForwardAuthority::InZoneChild
    );
    assert_eq!(
        ForwardAuthority::of(9_u64, 9, StoppedSubject::Leader),
        ForwardAuthority::Task
    );
    assert_eq!(
        ForwardAuthority::of(9_u64, 9, StoppedSubject::Member),
        ForwardAuthority::TaskMember
    );
}

mod vfork_release {
    use carrick_kernel::dispatch::{DispatchOutcome, LinearMemory, SyscallDispatcher};
    use carrick_kernel::kernel::KernelContext;
    use carrick_kernel::kernel::continuation::test_support::bootstrap;
    use carrick_kernel::run_result::RuntimeError;

    use super::super::settle_vfork_release;
    use crate::memory::{LINUX_IDENTITY_PAGE_BASE, LINUX_IDENTITY_PAGE_SIZE};

    fn vfork_identity_page() -> LinearMemory {
        LinearMemory::new(
            LINUX_IDENTITY_PAGE_BASE,
            vec![0xa7; LINUX_IDENTITY_PAGE_SIZE as usize],
        )
    }

    #[test]
    fn vfork_release_preserves_thread_exit_code_and_identity_page() {
        let (_kernel, parent) = bootstrap(23_610);
        let dispatcher = SyscallDispatcher::new();
        let mut memory = vfork_identity_page();
        let before = memory.clone();
        let exit_code = i32::from_be_bytes([0x96, 0x31, 0xb7, 0x4d]);
        let outcome = settle_vfork_release(
            Some(DispatchOutcome::ThreadExit { code: exit_code }),
            23_611,
            &dispatcher,
            Some(&parent),
            &mut memory,
        );
        assert!(
            memory == before,
            "terminal vfork release changed the identity page"
        );
        assert!(
            matches!(&outcome, Ok(DispatchOutcome::ThreadExit { code }) if *code == exit_code),
            "terminal vfork release must preserve the full exit code, got {outcome:?}"
        );
    }

    fn assert_vfork_release_configuration_error(
        resumed: Option<DispatchOutcome>,
        parent: Option<&KernelContext>,
        expected: &str,
    ) {
        let dispatcher = SyscallDispatcher::new();
        let mut memory = vfork_identity_page();
        let before = memory.clone();
        let outcome = settle_vfork_release(resumed, 23_611, &dispatcher, parent, &mut memory);
        assert!(
            memory == before,
            "refused vfork release changed the identity page"
        );
        assert!(
            matches!(&outcome, Err(RuntimeError::Configuration(message)) if message == expected),
            "expected configuration error {expected:?}, got {outcome:?}"
        );
    }

    #[test]
    fn vfork_release_refuses_missing_completion() {
        let (_kernel, parent) = bootstrap(23_610);
        assert_vfork_release_configuration_error(
            None,
            Some(&parent),
            "vfork parent resumed without release completion",
        );
    }

    #[test]
    fn vfork_release_refuses_unrelated_completion() {
        let (_kernel, parent) = bootstrap(23_610);
        assert_vfork_release_configuration_error(
            Some(DispatchOutcome::errno(carrick_abi::LINUX_EINTR)),
            Some(&parent),
            "vfork parent resumed without release completion",
        );
    }

    #[test]
    fn vfork_release_refuses_return_without_parent_context() {
        assert_vfork_release_configuration_error(
            Some(DispatchOutcome::returned_i32(23_611)),
            None,
            "vfork parent identity restore lost Kernel context",
        );
    }
}

/// #2780: a member's finished call resumes it; a call that must wait
/// is a `Continuation` and fails closed; a process terminal is refused.
#[test]
fn member_crossing_splits_finished_from_waiting() {
    let finished = member(DispatchOutcome::Returned { value: 2 }, 1);
    assert!(matches!(finished, Ok(MemberCrossing::NonBlocking(2))));
    assert!(matches!(
        finished.and_then(MemberCrossing::settle::<()>),
        Ok(ForwardDecision::Immediate(ForwardDisposition::Return(2)))
    ));
    assert!(matches!(
        member(
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EBADF
            },
            1
        ),
        Ok(MemberCrossing::NonBlocking(v)) if v == carrick_abi::LINUX_EBADF.guest_retval()
    ));
    let waiting = member(fd_wait(), 0);
    assert!(matches!(waiting, Ok(MemberCrossing::Continuation)));
    assert!(matches!(
        waiting.and_then(MemberCrossing::settle::<()>),
        Err(ForwardAuthorityRefusal::BlockingWait)
    ));
    assert!(matches!(
        member(DispatchOutcome::Exit { code: 0 }, 231),
        Err(ForwardAuthorityRefusal::MemberTerminal { native: 231 })
    ));
}

/// The owner's outcome settles once, for every ISA: values and errnos
/// finish now, a terminal carries its exit code, and a wait parks only on
/// a lane that holds the owner's lease. A member is never parked.
#[test]
fn settle_dispatched_parks_only_the_owner_on_its_own_lease() {
    let owner = HostContextCrossing::Owner { may_park: true };
    let value = -0x7fff_fff3_i64;
    assert!(matches!(
        settle(
            DispatchOutcome::Returned { value },
            owner,
            1,
            syscall_request()
        ),
        Ok(ForwardDecision::Immediate(ForwardDisposition::Return(v))) if v == value
    ));
    assert!(matches!(
        settle(
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EBADF
            },
            owner,
            1,
            syscall_request()
        ),
        Ok(ForwardDecision::Immediate(ForwardDisposition::Refused(
            carrick_abi::LINUX_EBADF
        )))
    ));
    let Ok(ForwardDecision::Immediate(ForwardDisposition::Exit(status))) = settle(
        DispatchOutcome::Exit { code: 0x1_2d },
        owner,
        60,
        syscall_request(),
    ) else {
        panic!("an owner's process exit settles as Exit");
    };
    assert_eq!(status.code(), 0x2d);
    let Ok(ForwardDecision::Immediate(ForwardDisposition::ThreadExit(status))) = settle(
        DispatchOutcome::ThreadExit { code: 0x1_2d },
        owner,
        60,
        syscall_request(),
    ) else {
        panic!("an owner's non-last thread exit settles as ThreadExit, never process Exit");
    };
    assert_eq!(status.code(), 0x2d);
    let Ok(ForwardDecision::Blocked(ForwardRequest::Syscall(request), outcome)) =
        settle(fd_wait(), owner, 7, syscall_request())
    else {
        panic!("the owner's wait parks on its own lease");
    };
    assert_eq!(
        request.number.0, 0x7_1234,
        "the parked request is the dispatched one"
    );
    assert!(matches!(
        outcome.as_outcome(),
        DispatchOutcome::WaitOnFds { .. }
    ));
    assert!(matches!(
        settle(
            fd_wait(),
            HostContextCrossing::Owner { may_park: false },
            7,
            syscall_request()
        ),
        Err(ForwardAuthorityRefusal::BlockingWait)
    ));
    assert!(matches!(
        settle(fd_wait(), HostContextCrossing::Member, 7, syscall_request()),
        Err(ForwardAuthorityRefusal::BlockingWait)
    ));
    assert!(matches!(
        settle(
            DispatchOutcome::Exit { code: 0 },
            HostContextCrossing::Member,
            231,
            syscall_request()
        ),
        Err(ForwardAuthorityRefusal::MemberTerminal { native: 231 })
    ));
}

#[test]
fn host_readiness_capture_has_no_guest_syscall_number() {
    let request = ForwardRequest::HostReadiness(());
    assert!(request.syscall().is_none());
    assert_eq!(
        BlockedContinuationRequest::from(request).restart_class(),
        RestartClass::Never
    );
}

/// A task parks on one forward at a time: a second retain refuses and keeps
/// the first frame, and a take from an empty slot refuses.
#[test]
fn retained_forward_slot_refuses_a_second_frame_and_an_empty_take() {
    let slot = RetainedForwardSlot::<u64, ()>::default();
    assert!(slot.take().is_err(), "nothing retained yet");
    slot.retain(RetainedForward {
        frame: 0xa5a5_0000_0000_0001,
        request: ForwardRequest::HostReadiness(()),
    })
    .expect("first retain");
    assert!(
        slot.retain(RetainedForward {
            frame: 0x5a5a_0000_0000_0002,
            request: ForwardRequest::HostReadiness(()),
        })
        .is_err(),
        "a second forward is refused"
    );
    assert!(slot.is_retained().unwrap());
    assert_eq!(
        slot.take().expect("first frame").frame,
        0xa5a5_0000_0000_0001
    );
    assert!(!slot.is_retained().unwrap());
    assert!(slot.take().is_err(), "the slot is empty again");
}

/// Only the exact current root is replaced on exec: a stale predecessor
/// refuses before `rebind` runs, and the root is unchanged.
#[test]
fn root_binding_refuses_a_stale_exec_predecessor() {
    let root = Arc::new(1_u32);
    let binding = RootBinding::new(Arc::clone(&root));
    let stale = Arc::new(1_u32);
    let mut rebound = false;
    assert!(
        binding
            .replace_exec(&stale, Arc::new(2), || {
                rebound = true;
                Ok(())
            })
            .is_err()
    );
    assert!(!rebound, "a stale predecessor never rebinds");
    assert!(Arc::ptr_eq(&binding.current().unwrap(), &root));
    binding
        .replace_exec(&root, Arc::new(3), || Ok(()))
        .expect("the exact root is replaced");
    assert_eq!(*binding.current().unwrap(), 3);
}

#[test]
fn reserved_signal_refuses_guest_call_and_requeues_the_reservation() {
    let (_kernel, context) = bootstrap(162_911);
    let authority = context.signal_authority();
    let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(10).unwrap();
    authority.enqueue_thread_standard(signal, None);
    let dequeued = authority.take_lowest_in(SigSet::EMPTY.with(10)).unwrap();
    let (generation, action) = authority.action_with_generation(signal);
    let reserved = ReservedSignal::kernel(
        authority.clone(),
        dequeued,
        generation,
        action,
        SigSet::EMPTY,
    );
    let effects = ContinuationResumeEffects {
        restart: Some(RestartDecision::NoRestart),
        reserved_signal: Some(reserved),
    };
    assert_eq!(
        route_resume_effects(effects),
        ResumeEffect::Refuse(carrick_abi::LINUX_EINTR)
    );
    assert!(authority.take_lowest_in(SigSet::EMPTY.with(10)).is_some());
}

#[test]
fn restart_effect_stays_available_for_kvm_resume() {
    let effects = ContinuationResumeEffects {
        restart: Some(RestartDecision::Restart),
        reserved_signal: None,
    };
    assert_eq!(
        route_resume_effects(effects),
        ResumeEffect::Continue(Some(RestartDecision::Restart))
    );
}

/// The handback events `run` publishes for exactly the records in `watch`.
fn handbacks_of(
    watch: Vec<carrick_el1_abi::RecordRef>,
    run: impl FnOnce(),
) -> Vec<carrick_el1_abi::RecordRef> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let publisher: carrick_kernel::el1_zone::HandbackPublisher = Arc::new(move |event| {
        if let carrick_kernel::el1_zone::HandbackEvent::Ready(record) = event
            && watch.contains(&record)
        {
            sink.lock().unwrap().push(record);
        }
    });
    carrick_kernel::el1_zone::with_test_handback_publisher(publisher, run);
    Arc::try_unwrap(seen).unwrap().into_inner().unwrap()
}

fn woken_record(raw: u32, incarnation: u64) -> carrick_el1_abi::RecordRef {
    carrick_el1_abi::RecordRef {
        id: carrick_sched_core::RecordId::from_raw(raw).unwrap(),
        incarnation,
    }
}

/// #3631 L2b: a zone futex wake settles in the core for every carrier: its
/// woken waiters go back to their continuations, then the waker returns its
/// count. Before the move an owner's wake parked as a `Blocked` non-wait
/// (the run failed) and a member's was a `BlockingWait` refusal.
#[test]
fn neutral_zone_futex_wake_hands_back_its_waiters_then_returns_its_count() {
    let count = 0x7fff_0000_0000_0003_i64;
    let woken = vec![
        woken_record(0xbad, 0x8000_0000_0000_0011),
        woken_record(0x713, 0x1),
    ];
    let wake = || DispatchOutcome::ZoneFutexWoken {
        value: count,
        woken: woken.clone(),
    };
    for host_context in [
        HostContextCrossing::Owner { may_park: true },
        HostContextCrossing::Owner { may_park: false },
        HostContextCrossing::Member,
    ] {
        let mut decision = None;
        let seen = handbacks_of(woken.clone(), || {
            decision = Some(settle(wake(), host_context, 202, syscall_request()));
        });
        assert!(
            matches!(
                decision,
                Some(Ok(ForwardDecision::Immediate(ForwardDisposition::Return(v)))) if v == count
            ),
            "{host_context:?}: a zone futex wake returns its count"
        );
        assert_eq!(
            seen, woken,
            "{host_context:?}: every woken waiter is handed back, in order"
        );
    }
}

/// #3951 (#3948 §A.2): `sched_yield` is wire-in-ring on both ISAs and no
/// host crossing allowlist admits it, so a forward that dispatched it on the
/// host is a typed, counted invariant refusal on every authority, never a
/// host thread yield and never a guest result.
#[test]
fn neutral_scheduler_yield_is_a_typed_invariant_refusal_on_every_authority() {
    assert!(matches!(
        serve_neutral(DispatchOutcome::SchedulerYield),
        Ok(NeutralOutcome::Refused(
            ForwardAuthorityRefusal::HostSchedulerYield
        ))
    ));
    for host_context in [
        HostContextCrossing::Owner { may_park: true },
        HostContextCrossing::Owner { may_park: false },
        HostContextCrossing::Member,
    ] {
        assert!(
            matches!(
                settle(
                    DispatchOutcome::SchedulerYield,
                    host_context,
                    124,
                    syscall_request()
                ),
                Err(ForwardAuthorityRefusal::HostSchedulerYield)
            ),
            "{host_context:?}: sched_yield reaching a host forward is refused"
        );
    }
    assert_eq!(
        ForwardAuthorityRefusal::HostSchedulerYield.family(),
        "invariant_host_scheduler_yield"
    );
}

#[test]
fn retained_scheduler_yield_refusal_updates_run_census() {
    let stats = ForwardStats::default();
    let refusal = ForwardAuthorityRefusal::HostSchedulerYield;
    assert!(matches!(
        serve_retained_neutral(DispatchOutcome::SchedulerYield, &stats),
        Err(TrapError::Hypervisor(reason)) if reason == refusal.to_string()
    ));
    let (host, refusals) = stats.snapshot().unwrap();
    assert!(host.is_empty());
    assert_eq!(refusals, [("invariant_host_scheduler_yield", 1)].into());
    assert_eq!(stats.authority_refusals().unwrap(), [refusal]);
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = source.split_once(start).expect(start);
    let (body, _) = rest.split_once(end).expect(end);
    body
}

fn cpl0_trap_source() -> &'static str {
    between(
        include_str!("../../cpl0.rs"),
        "fn service_syscall_trap(",
        "impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> CarrierSeatFactory",
    )
}

#[test]
fn cpl0_forward_trap_routes_captured_host_file_to_run_census() {
    let host_file = between(
        cpl0_trap_source(),
        "let decision = match decision",
        "Cpl0ForwardDecision::Seat(",
    );
    let host_file: String = host_file.split_whitespace().collect();
    assert!(
        host_file.contains("settle_captured_host_file(lane.seat_mut(),task,&token,")
            && host_file.contains(concat!(
                "HostFileService{dispatcher:&dispatcher,authority,",
                "resources:&binding.host_root_resources,stats:&self.stats,},"
            )),
        "the live CPL0 host-file stop must settle its record under the run census"
    );
    // The one settlement the trap and the KVM asm harness share (#4029).
    let settle: String = between(
        include_str!("../../cpl0.rs"),
        "fn settle_captured_host_file<",
        "pub fn fixture_capture_forward_serving_host_file<",
    )
    .split_whitespace()
    .collect();
    assert!(
        settle.contains(concat!(
            "letsource=serve_captured_host_file(",
            "host.dispatcher,host.authority,host.resources,record,host.stats,)?;"
        )) && settle.contains("venue.complete_host_file(address,record,source,"),
        "the host-file settlement must serve and copy back the same record using the run census"
    );
    let fixture: String = between(
        include_str!("../../cpl0.rs"),
        "pub fn fixture_capture_forward_serving_host_file<",
        "/// Settle a captured record after the stopped seat",
    )
    .split_whitespace()
    .collect();
    assert!(
        fixture.contains("capture_host_file_crossing(venue,frame,&stats)?")
            && fixture.contains("settle_captured_host_file(seat,task,&token,"),
        "the KVM asm harness must decode and settle through the trap's own functions"
    );
}

#[test]
fn cpl0_immediate_forward_routes_disposition_lowering() {
    let immediate = between(
        cpl0_trap_source(),
        "drop(dispatcher);",
        "// A physical peer parked after HLT",
    );
    assert!(
        immediate.contains("match lower_forwarded_outcome(disposition)"),
        "CPL0 immediate settlement must use the shared disposition lowering"
    );
}

#[test]
fn retained_forward_routes_neutral_service_and_disposition_lowering() {
    let resume = between(
        include_str!("../forward.rs"),
        "fn resume_retained_forward",
        "enum ResumeEffect",
    );
    assert!(
        resume.contains("match serve_retained_neutral(outcome, host.stats)?"),
        "retained resume must settle the continuation outcome against the run census"
    );
    assert!(
        resume.contains("match lower_forwarded_outcome(disposition)"),
        "retained resume must use the shared disposition lowering"
    );
}

#[test]
fn soft_a64_immediate_forward_routes_disposition_lowering() {
    let immediate = between(
        include_str!("../soft_a64.rs"),
        "fn settle_immediate<X: PoolExecutor>(",
        "fn service_syscall<X: PoolExecutor>(",
    );
    assert!(
        immediate.contains("match lower_forwarded_outcome(disposition)"),
        "soft A64 immediate settlement must use the shared disposition lowering"
    );
}

/// #3951 (#3948 L1): the one lowering every carrier applies to a settled
/// forward. Each arm is pinned with asymmetric values, so a deleted or
/// swapped arm (a thread exit lowered as a process exit, a refusal as a
/// positive value, a signal as an exit) is caught.
#[test]
fn lower_forwarded_outcome_maps_each_disposition_to_one_action() {
    const SIGSYS: i32 = 31;
    let signal = GuestDeathSignal::from_linux(SIGSYS).unwrap();
    let cases = [
        (
            ForwardDisposition::Return(0x7fff_0000_0000_0123),
            ForwardAction::Complete(0x7fff_0000_0000_0123),
        ),
        (ForwardDisposition::Return(-1), ForwardAction::Complete(-1)),
        (
            ForwardDisposition::Refused(carrick_abi::LINUX_ENOSYS),
            ForwardAction::Complete(-38),
        ),
        (
            ForwardDisposition::Exit(GuestExitStatus::from_linux_code(0x1_05)),
            ForwardAction::EndProcess(GuestTerminal::Exited(GuestExitStatus::from_linux_code(5))),
        ),
        (
            ForwardDisposition::ThreadExit(GuestExitStatus::from_linux_code(5)),
            ForwardAction::RetireThread(GuestExitStatus::from_linux_code(5)),
        ),
        (
            ForwardDisposition::Signaled(signal),
            ForwardAction::EndProcess(GuestTerminal::Signaled(signal)),
        ),
    ];
    for (disposition, action) in cases {
        assert_eq!(
            lower_forwarded_outcome(disposition),
            action,
            "{disposition:?}"
        );
    }
}

/// #3951 (#3948 L1): a host-file record whose host serve refused carries
/// the ENOSYS reply the guest sees and is counted exactly once under the
/// `host_file_venue` refusal family, never answered silently.
#[test]
fn refused_host_file_record_replies_enosys_and_counts_once() {
    use carrick_core_abi::host_file::{self, HostFileHeader, HostFileOp};
    let header = HostFileHeader {
        op: HostFileOp::Fchdir,
        table: [1, 2, 3],
        fd: 4,
        flags: 0,
        args: [0; 4],
    };
    let mut record = std::vec![0_u8; host_file::record_len(0, 0).unwrap()];
    host_file::encode(&mut record, header, &[], 0).unwrap();
    assert!(
        host_file::reply(&record).is_none(),
        "the reply starts pending"
    );
    let stats = ForwardStats::default();
    refuse_host_file(&mut record, &stats).unwrap();
    let reply = host_file::reply(&record).expect("a written refusal reply");
    assert_eq!(reply.result, carrick_abi::LINUX_ENOSYS.guest_retval());
    assert!(reply.output.is_empty());
    let (host, refusal) = stats.snapshot().unwrap();
    assert!(host.is_empty());
    assert_eq!(
        refusal.into_iter().collect::<Vec<_>>(),
        std::vec![("host_file_venue", 1)]
    );
    // A malformed record is a broken invariant, not a reply.
    let mut garbage = std::vec![0_u8; 8];
    assert!(refuse_host_file(&mut garbage, &stats).is_err());
    assert_eq!(stats.snapshot().unwrap().1, [("host_file_venue", 1)].into());
}

/// #3631 L2b: a signal death ends the owner's process with that signal (a
/// waiting parent sees WIFSIGNALED); a member's is refused like its exit,
/// and a death naming no Linux signal is a broken invariant.
#[test]
fn neutral_signal_death_ends_the_owner_with_its_signal() {
    const SIGSYS: i32 = 31;
    let owner = HostContextCrossing::Owner { may_park: true };
    let Ok(ForwardDecision::Immediate(ForwardDisposition::Signaled(signal))) = settle(
        DispatchOutcome::SignalDeath { signum: SIGSYS },
        owner,
        59,
        syscall_request(),
    ) else {
        panic!("an owner's signal death settles as that signal");
    };
    assert_eq!(i32::from(signal.signum()), SIGSYS);
    assert_eq!(signal.shell_status(), 128 + SIGSYS);
    assert!(matches!(
        settle(
            DispatchOutcome::SignalDeath { signum: 9 },
            HostContextCrossing::Member,
            0x3b,
            syscall_request()
        ),
        Err(ForwardAuthorityRefusal::MemberTerminal { native: 0x3b })
    ));
    for signum in [0, 65, -9, 0x1_0009] {
        assert!(
            settle_dispatched(
                DispatchOutcome::SignalDeath { signum },
                owner,
                59,
                syscall_request()
            )
            .is_err(),
            "signal death {signum} names no Linux signal"
        );
    }
}

/// #3631 L2b: a memory-model outcome goes to the stopped CPU's seat, never
/// to a park: the seat decides it once the forward's venue is released.
#[test]
fn seat_outcomes_go_to_the_seat_never_a_park() {
    for tso in [true, false] {
        let Ok(ForwardDecision::Seat(forward)) = settle(
            DispatchOutcome::SetMemoryModel { tso },
            HostContextCrossing::Owner { may_park: true },
            167,
            syscall_request(),
        ) else {
            panic!("a memory-model outcome is the seat's");
        };
        assert!(matches!(forward, SeatForward::MemoryModel { tso: t } if t == tso));
        assert_eq!(forward.kind(), SeatForwardKind::MemoryModel);
    }
}

/// Shared lowering for `DispatchOutcome::MapHostAlias`: `HostAliasForward::split_outcome`
/// and `serve_neutral` -> `SeatForward::HostAlias` preserve all 9 fields
/// (`transaction`, `va`, `ipa`, `len`, `success_retval`, `payload`, `backing`,
/// `prot`, `prot_none`) across discriminating production outcomes:
/// 1. private file-backed high-VA `mmap` (non-empty `payload`, RW, `prot_none == false`,
///    owned `transaction` commits VMA),
/// 2. shared file-backed `PROT_NONE` `mmap` (`HostAliasBacking::File` shared, `prot == 0`,
///    `prot_none == true`, routed through `settle_dispatched -> serve_neutral -> SeatForward::HostAlias`),
/// 3. lazy-alias `mprotect` (`success_retval == 0 != va`, `prot == PROT_READ | PROT_EXEC`,
///    routed through `settle_dispatched -> serve_neutral -> SeatForward::HostAlias`).
///
/// Non-alias outcomes pass back unchanged.
#[test]
fn host_alias_forward_lowers_map_host_alias_through_seat_forward_and_preserves_other_outcomes() {
    use carrick_guest_mem::GuestMemory;

    let mut dispatcher = SyscallDispatcher::new();
    let context = dispatcher
        .capture_one_task_context()
        .expect("capture task context");
    let reporter = CompatReporter::default();
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x1000, vec![0u8; 0x2000]);

    // Seed a real memfd with distinctive bytes so file-backed mmaps produce
    // both a non-empty private payload and a shared PROT_NONE HostAliasBacking::File.
    let name_addr = 0x1000u64;
    memory
        .write_bytes(name_addr, b"alias-witness\0")
        .expect("seed memfd name");
    let DispatchOutcome::Returned { value: memfd_raw } = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MEMFD_CREATE.raw(),
                carrick_kernel::compat::SyscallArgs::new([name_addr, 0, 0, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("memfd_create dispatches")
    else {
        panic!("memfd_create must return an fd");
    };
    assert!(memfd_raw >= 0, "memfd_create failed: {memfd_raw}");
    let memfd = memfd_raw as u64;

    let marker = b"carrick-host-alias-payload-marker!\xde\xad\xbe\xef\xca\xfe\xba\xbe";
    let write_addr = 0x1100u64;
    memory
        .write_bytes(write_addr, marker)
        .expect("seed marker bytes");
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::WRITE.raw(),
                    carrick_kernel::compat::SyscallArgs::new([
                        memfd,
                        write_addr,
                        marker.len() as u64,
                        0,
                        0,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("write marker to memfd"),
        DispatchOutcome::Returned {
            value: marker.len() as i64
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::FTRUNCATE.raw(),
                    carrick_kernel::compat::SyscallArgs::new([memfd, 0x8000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("ftruncate memfd to 32 KiB"),
        DispatchOutcome::Returned { value: 0 }
    );

    // 1. Private file-backed high-VA mmap -> HostAliasForward::split_outcome directly.
    //    Discriminates va, ipa, len, success_retval, non-empty payload, private backing,
    //    prot, prot_none == false, and owned transaction commit.
    let private_va: u64 = 0x0000_0100_0000_0000;
    let private_prot = carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE;
    let private_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MMAP.raw(),
                carrick_kernel::compat::SyscallArgs::new([
                    private_va,
                    0x4000,
                    private_prot,
                    carrick_abi::LINUX_MAP_PRIVATE | carrick_abi::LINUX_MAP_FIXED,
                    memfd,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("private file-backed high-VA mmap produces MapHostAlias");
    let expected_private_ipa = match &private_outcome {
        DispatchOutcome::MapHostAlias { ipa, .. } => *ipa,
        other => panic!("expected MapHostAlias from private file-backed mmap, got {other:?}"),
    };
    assert_ne!(expected_private_ipa.raw(), 0);
    assert_ne!(expected_private_ipa.raw(), private_va);
    let HostAliasSplit::HostAlias(alias) = HostAliasForward::split_outcome(private_outcome) else {
        panic!("MapHostAlias must lower into HostAliasSplit::HostAlias");
    };
    assert_eq!(alias.va.raw(), private_va);
    assert_eq!(alias.ipa, expected_private_ipa);
    assert_eq!(alias.len, 0x4000);
    assert_eq!(alias.success_retval, private_va as i64);
    assert_eq!(alias.payload.len(), 0x4000);
    assert_eq!(
        &alias.payload[..marker.len()],
        marker,
        "non-empty file payload must survive HostAliasForward lowering verbatim"
    );
    assert!(
        matches!(
            alias.backing,
            carrick_kernel::dispatch::HostAliasBacking::Anonymous {
                sharing: carrick_kernel::dispatch::HostAliasSharing::Private
            }
        ),
        "expected private anonymous backing for snapshot file mmap"
    );
    assert!(!alias.backing.is_shared());
    assert_eq!(alias.prot, private_prot);
    assert!(!alias.prot_none);
    // Owned transaction must be live and commit the exact VMA into dispatcher.
    assert_eq!(
        alias
            .transaction
            .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install)),
        Some(Ok(())),
        "owned HostAliasTransaction must claim and commit after HostAliasForward lowering"
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::MMAP.raw(),
                    carrick_kernel::compat::SyscallArgs::new([
                        private_va,
                        0x4000,
                        carrick_abi::LINUX_PROT_READ,
                        carrick_abi::LINUX_MAP_PRIVATE
                            | carrick_abi::LINUX_MAP_ANONYMOUS
                            | carrick_abi::LINUX_MAP_FIXED_NOREPLACE,
                        u64::MAX,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("MAP_FIXED_NOREPLACE probe after commit"),
        DispatchOutcome::Errno {
            errno: carrick_abi::LINUX_EEXIST
        },
        "committed HostAliasTransaction must publish the VMA at private_va"
    );

    // 2. Shared file-backed PROT_NONE mmap -> settle_dispatched -> serve_neutral -> SeatForward::HostAlias.
    //    Discriminates prot_none == true, prot == 0, shared HostAliasBacking::File, and transaction commit.
    let shared_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MMAP.raw(),
                carrick_kernel::compat::SyscallArgs::new([
                    0,
                    0x8000,
                    carrick_abi::LinuxProtFlags::empty().bits(),
                    carrick_abi::LINUX_MAP_SHARED,
                    memfd,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("shared file-backed PROT_NONE mmap produces MapHostAlias");
    let (expected_shared_va, expected_shared_ipa) = match &shared_outcome {
        DispatchOutcome::MapHostAlias { va, ipa, .. } => (*va, *ipa),
        other => {
            panic!("expected MapHostAlias from shared file-backed PROT_NONE mmap, got {other:?}")
        }
    };
    assert_ne!(expected_shared_va.raw(), 0);
    assert_ne!(expected_shared_ipa.raw(), expected_shared_va.raw());
    let Ok(ForwardDecision::Seat(forward)) = settle(
        shared_outcome,
        HostContextCrossing::Owner { may_park: true },
        carrick_abi::syscall::nr::MMAP.raw(),
        syscall_request(),
    ) else {
        panic!("MapHostAlias must settle as ForwardDecision::Seat(SeatForward::HostAlias)");
    };
    assert_eq!(forward.kind(), SeatForwardKind::HostAlias);
    let SeatForward::HostAlias(shared_alias) = forward else {
        panic!("expected SeatForward::HostAlias");
    };
    assert_eq!(shared_alias.va, expected_shared_va);
    assert_eq!(shared_alias.ipa, expected_shared_ipa);
    assert_eq!(shared_alias.len, 0x8000);
    assert_eq!(shared_alias.success_retval, expected_shared_va.raw() as i64);
    assert!(shared_alias.payload.is_empty());
    assert!(
        matches!(
            shared_alias.backing,
            carrick_kernel::dispatch::HostAliasBacking::File {
                offset: 0,
                host_prot: 0,
                sharing: carrick_kernel::dispatch::HostAliasSharing::Shared,
                ..
            }
        ),
        "expected shared File backing with host_prot=0 for PROT_NONE shared file mmap"
    );
    assert!(shared_alias.backing.is_shared());
    assert_eq!(
        shared_alias.prot,
        carrick_abi::LinuxProtFlags::empty().bits()
    );
    assert!(
        shared_alias.prot_none,
        "PROT_NONE mapping must preserve prot_none == true through SeatForward::HostAlias"
    );
    assert_eq!(
        shared_alias
            .transaction
            .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install)),
        Some(Ok(())),
        "shared PROT_NONE HostAliasTransaction must claim and commit"
    );

    // 3. Lazy-alias mprotect -> settle_dispatched -> serve_neutral -> SeatForward::HostAlias.
    //    Discriminates success_retval == 0 != va, prot == PROT_READ | PROT_EXEC, and transaction commit.
    let lazy_va: u64 = 0x0000_0100_0004_0000;
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::MMAP.raw(),
                    carrick_kernel::compat::SyscallArgs::new([
                        lazy_va,
                        0x4000,
                        carrick_abi::LinuxProtFlags::empty().bits(),
                        carrick_abi::LINUX_MAP_PRIVATE
                            | carrick_abi::LINUX_MAP_ANONYMOUS
                            | carrick_abi::LINUX_MAP_FIXED,
                        u64::MAX,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("anonymous PROT_NONE high-VA mmap creates lazy alias reservation"),
        DispatchOutcome::Returned {
            value: lazy_va as i64
        }
    );
    let mprotect_prot = carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_EXEC;
    let mprotect_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MPROTECT.raw(),
                carrick_kernel::compat::SyscallArgs::new([lazy_va, 0x4000, mprotect_prot, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("mprotect on lazy high-VA reservation produces MapHostAlias");
    let expected_mprotect_ipa = match &mprotect_outcome {
        DispatchOutcome::MapHostAlias { ipa, .. } => *ipa,
        other => panic!("expected MapHostAlias from lazy-alias mprotect, got {other:?}"),
    };
    let Ok(ForwardDecision::Seat(mprotect_forward)) = settle(
        mprotect_outcome,
        HostContextCrossing::Owner { may_park: true },
        carrick_abi::syscall::nr::MPROTECT.raw(),
        syscall_request(),
    ) else {
        panic!("mprotect MapHostAlias must settle as SeatForward::HostAlias");
    };
    let SeatForward::HostAlias(mprotect_alias) = mprotect_forward else {
        panic!("expected SeatForward::HostAlias for mprotect");
    };
    assert_eq!(mprotect_alias.va.raw(), lazy_va);
    assert_eq!(mprotect_alias.ipa, expected_mprotect_ipa);
    assert_eq!(mprotect_alias.len, 0x4000);
    assert_eq!(
        mprotect_alias.success_retval, 0,
        "mprotect MapHostAlias must preserve success_retval == 0 (distinct from va)"
    );
    assert_ne!(
        mprotect_alias.success_retval,
        mprotect_alias.va.raw() as i64
    );
    assert!(mprotect_alias.payload.is_empty());
    assert!(!mprotect_alias.backing.is_shared());
    assert_eq!(mprotect_alias.prot, mprotect_prot);
    assert!(!mprotect_alias.prot_none);
    assert_eq!(
        mprotect_alias
            .transaction
            .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install)),
        Some(Ok(())),
        "mprotect HostAliasTransaction must claim and commit"
    );

    // 4. Non-alias outcomes are returned untouched by HostAliasForward::split_outcome.
    for other in [
        DispatchOutcome::Returned {
            value: -0x7fff_0000_0000_0009_i64,
        },
        DispatchOutcome::Errno {
            errno: carrick_abi::LINUX_ENOMEM,
        },
        DispatchOutcome::SetMemoryModel { tso: true },
        fd_wait(),
    ] {
        let expected_debug = format!("{other:?}");
        let HostAliasSplit::Other(returned) = HostAliasForward::split_outcome(other) else {
            panic!("non-alias outcome must not lower into HostAliasForward: {expected_debug}");
        };
        assert_eq!(format!("{returned:?}"), expected_debug);
    }
}

/// #4034: a [`DeferredSink`] runs its write only for the exact guarded
/// settlement, refuses a second stash, and refuses any other settlement,
/// leaving the embedder's writer untouched.
mod deferred_sink {
    use super::{DeferredSink, ForwardDisposition};
    use carrick_kernel::dispatch::{
        PipedOutput, PreparedStdio, StdioSink, StdioSinkWork, SyscallDispatcher,
    };
    use std::io;
    use std::sync::{Arc, Mutex};

    const BYTES: &[u8] = b"sink\n";

    struct Recording(Arc<Mutex<Vec<Vec<u8>>>>);

    impl io::Write for Recording {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().push(data.to_vec());
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn work() -> (StdioSinkWork, Arc<Mutex<Vec<Vec<u8>>>>) {
        let dispatcher = SyscallDispatcher::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        dispatcher.set_stdio_sink(StdioSink::Piped {
            stdout: PipedOutput::memory(Box::new(Recording(Arc::clone(&seen)))),
            stderr: PipedOutput::memory(Box::new(io::sink())),
        });
        let PreparedStdio::Sink(work) = dispatcher.prepare_stdio_bytes(1, BYTES) else {
            panic!("a piped write is prepared as sink work");
        };
        (work, seen)
    }

    #[test]
    fn runs_once_for_its_exact_length() {
        let (work, seen) = work();
        let mut sink = DeferredSink::default();
        assert_eq!(sink.stash(work).unwrap(), BYTES.len() as i64);
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(
            sink.run(ForwardDisposition::Return(BYTES.len() as i64))
                .unwrap(),
            ForwardDisposition::Return(BYTES.len() as i64)
        );
        assert_eq!(*seen.lock().unwrap(), vec![BYTES.to_vec()]);
    }

    #[test]
    fn empty_sink_passes_the_settlement_through() {
        let settled = ForwardDisposition::Refused(carrick_abi::LINUX_EBADF);
        assert_eq!(DeferredSink::default().run(settled).unwrap(), settled);
        assert!(DeferredSink::default().unsettled().is_ok());
    }

    #[test]
    fn refuses_a_mismatched_settlement() {
        for settled in [
            ForwardDisposition::Return(BYTES.len() as i64 - 1),
            ForwardDisposition::Refused(carrick_abi::LINUX_EIO),
        ] {
            let (work, seen) = work();
            let mut sink = DeferredSink::default();
            sink.stash(work).unwrap();
            assert!(sink.run(settled).is_err(), "{settled:?}");
            assert!(
                seen.lock().unwrap().is_empty(),
                "{settled:?} reached the writer"
            );
        }
    }

    #[test]
    fn refuses_a_second_stash_and_an_unsettled_stash() {
        let (first, seen) = work();
        let (second, _) = work();
        let mut sink = DeferredSink::default();
        sink.stash(first).unwrap();
        assert!(sink.stash(second).is_err());
        assert!(sink.unsettled().is_err());
        assert!(seen.lock().unwrap().is_empty());
    }
}

/// #4125 / #4118 P0 #4: a ring-owned member's plain forward is served under
/// the bound process's host context only when its typed stopped identity
/// matches the bound process's `TaskKey` (including `TaskSerial` generation),
/// MM, file table, carrier-mapped `lifecycle_page`, issued execution
/// generation, and `native_owned` ownership.
///
/// Negative witnesses cover:
/// 1. Foreign MM.
/// 2. Same MM, foreign task generation (`TaskSerial` mismatch on the same PID).
/// 3. Same MM, foreign `lifecycle_page` / unmapped `owner_task: None` (a
///    `vfork` child borrowing its parent's MM).
/// 4. Same MM, unissued execution generation (`0`).
/// 5. Same MM, host-owned record (`native_owned: false`).
///
/// Every refused call (`umask(0o077)` and `write(1, ..)`) fails closed with
/// `HostTaskContext` BEFORE dispatch and leaves the bound process's state
/// (verified via `umask`) byte-identical. The positive control serves the
/// exact bound member (`getpid` and `umask`).
#[test]
fn member_forward_from_a_foreign_address_context_is_refused_before_dispatch() {
    use carrick_core_abi::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    use carrick_el1_abi::MetadataResolutionError;
    use carrick_hal::retained_metadata::{
        RetainedMetadataBacking, RetainedMetadataExtent, RetainedMetadataMapper,
    };
    use carrick_kernel::dispatch::carrier_lifecycle::{
        CarrierLifecycleMappings, LifecyclePublication,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestPin {
        extent: carrick_el1_abi::MetadataExtent,
        host: std::ptr::NonNull<u8>,
    }
    // SAFETY: backing is retained inside TestExtent for the test's lifetime.
    unsafe impl carrick_el1_abi::PinnedMetadataExtent for TestPin {
        fn extent(&self) -> carrick_el1_abi::MetadataExtent {
            self.extent
        }
        fn host_base(&self) -> std::ptr::NonNull<u8> {
            self.host
        }
    }
    struct TestExtent {
        extent: carrick_el1_abi::MetadataExtent,
        backing: Arc<dyn RetainedMetadataBacking>,
    }
    impl RetainedMetadataExtent for TestExtent {
        type Pin = TestPin;
        fn pin(&self) -> Result<TestPin, MetadataResolutionError> {
            Ok(TestPin {
                extent: self.extent,
                host: std::ptr::NonNull::new(self.backing.host_base().as_mut_ptr())
                    .ok_or(MetadataResolutionError::InvalidExtent)?,
            })
        }
        fn try_retire(self) -> Result<(), Self> {
            Ok(())
        }
    }
    struct TestMapper {
        region: carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
        next_index: AtomicUsize,
    }
    impl TestMapper {
        fn new() -> Self {
            let region = carrick_test_support::TestEl1Region::zeroed();
            // SAFETY: TestEl1Region owns aligned storage for ZoneTables at EL1_ZONE_OFFSET.
            let zone = unsafe {
                &*region
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                    .cast::<carrick_el1_abi::ZoneTables>()
            };
            // SAFETY: single-threaded test bootstrap stamps carrier capabilities once.
            let caps = unsafe {
                CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
                    executors: ThreadExecutors::RingScheduled,
                    cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
                    vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
                    counter_frequency: carrick_guest_arch::CounterFrequency::new(
                        core::num::NonZeroU64::MIN,
                    ),
                    process_fork: ProcessFork::Native,
                    exec_venue: ExecVenue::NativeSuccessor,
                    signal_delivery: SignalDelivery::Full,
                    timer_delivery: TimerDelivery::Full,
                    job_control: JobControl::Served,
                    host_thread_birth:
                        carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
                    cow_supply: CowSupply::HostOnly,
                    private_file_venue: PrivateFileVenue::HostEager,
                })
            };
            assert!(unsafe {
                zone.carrier_capabilities_slot()
                    .publish_carrier_capabilities_unchecked(caps)
            });
            Self {
                region,
                next_index: AtomicUsize::new(0),
            }
        }
    }
    impl RetainedMetadataMapper for TestMapper {
        type Extent = TestExtent;
        fn region(&self) -> Result<std::ptr::NonNull<u8>, MetadataResolutionError> {
            std::ptr::NonNull::new(self.region.as_ptr().cast_mut())
                .ok_or(MetadataResolutionError::InvalidExtent)
        }
        fn map_retained(
            &self,
            backing: Arc<dyn RetainedMetadataBacking>,
        ) -> Result<TestExtent, MetadataResolutionError> {
            let idx = self.next_index.fetch_add(1, Ordering::AcqRel);
            let extent = carrick_el1_abi::MetadataExtent::new(
                carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE + (idx as u64) * 0x10_0000,
                backing.mapped_len() as u64,
                1,
            )
            .ok_or(MetadataResolutionError::InvalidExtent)?;
            Ok(TestExtent { extent, backing })
        }
    }

    let (_kernel, context) = bootstrap(4125);
    let (_other_kernel, other_context) = bootstrap(4126);
    let mappings = CarrierLifecycleMappings::new(TestMapper::new());
    let published = mappings
        .publish(0, context.thread().control_lease())
        .expect("production CarrierLifecycleMappings::publish binds process A");
    assert_eq!(published, LifecyclePublication::Published);
    let other_published = mappings
        .publish(1, other_context.thread().control_lease())
        .expect("production CarrierLifecycleMappings::publish binds process B");
    assert_eq!(other_published, LifecyclePublication::Published);

    let page = context.lifecycle_page();
    let bound_lifecycle_page = page
        .guest_page()
        .expect("CarrierLifecycleMappings::publish records guest_page on the lease")
        .raw();
    let other_lifecycle_page = other_context
        .lifecycle_page()
        .guest_page()
        .expect("CarrierLifecycleMappings::publish records guest_page for process B")
        .raw();
    assert_ne!(bound_lifecycle_page, other_lifecycle_page);

    // SAFETY: test exercises member forward authentication on a ring-stocked process.
    let _ring_owner = page
        .begin_ring_stock_admission(unsafe {
            carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
        })
        .expect("fresh page has no committed owner")
        .expect("fresh page admits ring stock")
        .commit();

    let bound_mm = context.shared().mm().id().raw();
    let bound_files = context.resources().files().id().raw();
    let bound_task = context.task().key();
    let resolved_owner = mappings.owner_of_guest_page(bound_lifecycle_page);
    assert_eq!(
        resolved_owner,
        Some(bound_task),
        "production CarrierLifecycleMappings::owner_of_guest_page must resolve bound process TaskKey"
    );
    let other_resolved_owner = mappings.owner_of_guest_page(other_lifecycle_page);
    assert_eq!(other_resolved_owner, Some(other_context.task().key()));
    assert_ne!(other_resolved_owner, Some(bound_task));

    let bound_member = StoppedMemberIdentity {
        owner_task: resolved_owner,
        mm: bound_mm,
        file_table: bound_files,
        lifecycle_page: bound_lifecycle_page,
        execution_generation: 1,
        native_owned: true,
    };
    let foreign_mm = StoppedMemberIdentity {
        mm: bound_mm ^ 0x8000_0000_0000_0001,
        ..bound_member
    };
    let foreign_generation = StoppedMemberIdentity {
        owner_task: Some(carrick_kernel::kernel::TaskKey {
            id: bound_task.id,
            serial: carrick_sched_core::process::TaskSerial::from_raw_u64(
                bound_task.serial.raw().wrapping_add(1).max(1),
            )
            .unwrap(),
        }),
        ..bound_member
    };
    let foreign_mapped_process = StoppedMemberIdentity {
        owner_task: other_resolved_owner,
        lifecycle_page: other_lifecycle_page,
        ..bound_member
    };
    let vfork_child_same_mm = StoppedMemberIdentity {
        owner_task: mappings.owner_of_guest_page(bound_lifecycle_page + 0x4000),
        lifecycle_page: bound_lifecycle_page + 0x4000,
        ..bound_member
    };
    assert_eq!(vfork_child_same_mm.owner_task, None);
    let unissued_generation = StoppedMemberIdentity {
        execution_generation: 0,
        ..bound_member
    };
    let host_owned_record = StoppedMemberIdentity {
        native_owned: false,
        ..bound_member
    };

    let mut dispatcher = SyscallDispatcher::new();
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x4000, vec![0x5a; 16]);
    let initial_umask = context.resources().credentials().umask();
    assert_ne!(
        initial_umask, 0o077,
        "control umask must differ from mutant value"
    );

    let umask_call = carrick_hal::RawSyscall {
        current_guest_sp: None,
        number: carrick_abi::CanonicalNr(166),
        args: [0o077, 0, 0, 0, 0, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
        native_number: carrick_abi::NativeNr(166),
    };
    let write_call = carrick_hal::RawSyscall {
        current_guest_sp: None,
        number: carrick_abi::CanonicalNr(64),
        args: [1, 0x4000, 4, 0, 0, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
        native_number: carrick_abi::NativeNr(64),
    };

    for (label, rejected) in [
        ("foreign MM", foreign_mm),
        ("same MM foreign TaskSerial generation", foreign_generation),
        (
            "same MM foreign carrier-mapped process lifecycle_page",
            foreign_mapped_process,
        ),
        ("same MM vfork child lifecycle_page", vfork_child_same_mm),
        ("same MM unissued execution generation", unissued_generation),
        ("same MM host-owned record", host_owned_record),
    ] {
        let served_write = serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            rejected,
            write_call,
        )
        .expect("an authentication refusal breaks no invariant");
        assert_eq!(
            served_write,
            Err(ForwardAuthorityRefusal::HostTaskContext { native: 64 }),
            "{label}: write must be refused before dispatch"
        );
        let served_umask = serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            rejected,
            umask_call,
        )
        .expect("an authentication refusal breaks no invariant");
        assert_eq!(
            served_umask,
            Err(ForwardAuthorityRefusal::HostTaskContext { native: 166 }),
            "{label}: umask must be refused before dispatch"
        );
        assert_eq!(
            context.resources().credentials().umask(),
            initial_umask,
            "{label}: refused member forward must leave bound process state unchanged"
        );
    }

    assert_eq!(
        serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            bound_member,
            umask_call,
        )
        .expect("bound member umask breaks no invariant"),
        Ok(i64::from(initial_umask)),
        "positive control: none of the refused calls mutated umask; bound member observes initial_umask"
    );
    let restore_umask = carrick_hal::RawSyscall {
        args: [u64::from(initial_umask), 0, 0, 0, 0, 0],
        ..umask_call
    };
    assert_eq!(
        serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            bound_member,
            restore_umask,
        )
        .expect("bound member restore umask breaks no invariant"),
        Ok(0o077),
        "positive control: bound member umask actually mutated the process umask to 0o077"
    );

    let mut getpid = |stopped| {
        serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            stopped,
            carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::CanonicalNr(172),
                args: [0; 6],
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                native_number: carrick_abi::NativeNr(172),
            },
        )
        .expect("a member's getpid breaks no invariant")
    };
    assert_eq!(
        getpid(bound_member),
        Ok(i64::from(context.task().key().id.raw())),
        "a bound ring-owned member is served under the bound process's context"
    );
    assert_eq!(
        getpid(foreign_generation),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 172 }),
        "same-MM foreign generation is refused for every call"
    );
    assert_eq!(
        getpid(foreign_mm),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 172 }),
        "foreign MM is refused for every call"
    );
}

/// #4118 Bug 2: `settle_shared_futex_outcome` settles `SharedFutexWake` and
/// `SharedFutexRequeue` into `DispatchOutcome::Returned` for every carrier so
/// they never fall through to `BlockedContinuation::from_dispatch_outcome` as
/// `NonBlockingOutcome`, while leaving real blocking waits untouched.
/// `ContinuationBuildError::NonBlockingOutcome` names the exact variant.
#[test]
fn settle_shared_futex_outcome_converts_wake_and_requeue_and_names_non_blocking_variants() {
    use carrick_guest_mem::{HostVa, SharedFutexLocation};
    use carrick_kernel::dispatch::SharedFutexTarget;
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, ContinuationBuildError, ContinuationCapture, RestartClass,
    };
    use std::time::Duration;

    let dispatcher = SyscallDispatcher::new();
    let target = SharedFutexTarget {
        location: SharedFutexLocation::Direct {
            word: HostVa::new(0xdead_beef_0000),
            waiter_key: 0x1122_3344,
        },
        waiter_key: 0x1122_3344,
    };
    let wake = DispatchOutcome::SharedFutexWake { target, count: 1 };
    assert!(matches!(
        settle_shared_futex_outcome(&dispatcher, wake),
        DispatchOutcome::Returned { value: 0 }
    ));
    let requeue = DispatchOutcome::SharedFutexRequeue {
        from: target,
        to: target,
        wake: 1,
        requeue: 2,
    };
    assert!(matches!(
        settle_shared_futex_outcome(&dispatcher, requeue),
        DispatchOutcome::Returned { value: 0 }
    ));
    // Negative control: a real blocking outcome passes through untouched.
    let sleep = DispatchOutcome::WaitOnSleep {
        duration: Duration::from_millis(5),
        remaining: None,
    };
    assert!(matches!(
        settle_shared_futex_outcome(&dispatcher, sleep),
        DispatchOutcome::WaitOnSleep { .. }
    ));

    // ContinuationBuildError::NonBlockingOutcome carries the exact variant name.
    let (kernel, context) = bootstrap(41183);
    let scheduler = Arc::new(crate::vcpu_loop::executor::tests::single_cpu_scheduler(
        kernel,
    ));
    let kick = Arc::new(crate::vcpu_loop::executor::WorkerKick::new(Arc::new(
        crate::vcpu_loop::executor::ReceiptLog::default(),
    )));
    let registration = scheduler
        .register_executor(kick)
        .expect("register executor");
    let generation = carrick_kernel::kernel::continuation::test_support::publish(&context, 0x4118);
    let _auth = crate::vcpu_loop::executor::tests::enqueue_root(&scheduler, &context, generation);
    let mut running = scheduler
        .try_take(&registration)
        .expect("take root")
        .expect("root runnable");
    let lease = running.take_lease();
    let capture = ContinuationCapture::from_lease(
        &context,
        &lease,
        syscall_request().syscall().unwrap(),
        RestartClass::Never,
    )
    .expect("capture lease");
    let err = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::SharedFutexWake { target, count: 1 },
        capture,
    )
    .expect_err("SharedFutexWake is non-blocking");
    assert!(
        matches!(
            err,
            ContinuationBuildError::NonBlockingOutcome("SharedFutexWake")
        ),
        "expected NonBlockingOutcome(\"SharedFutexWake\"), got {err:?}"
    );
    assert!(
        err.to_string().contains("SharedFutexWake"),
        "display string must name the offending variant: {err}"
    );
    running.restore_lease(lease).expect("restore lease");
    scheduler
        .settle_runnable_successor(running)
        .expect("settle running");
    scheduler.close();
}

/// #4118 Bug 3c witness: when a ring-owned switched member (e.g. Go's
/// `sysmon`) exits EL1 on `Action::ServedWithWork` (`ServedBoundary::Completed`,
/// e.g. after in-ring `gettid`), `settle_el1_syscall_boundary` must return
/// `Completed(x0)` directly AND clear `served_with_work` on the slot so:
/// 1. the already-served syscall is never re-dispatched under the root
///    leader's context (which overwrote `sysmon`'s `gettid` with root's TID),
/// 2. `served_with_work` is never left stranded on slot 0 to hijack the
///    root's very next forwarded `mmap` as a bogus `Completed(args[0])`.
#[test]
fn serial_host_settle_el1_syscall_boundary_completes_served_member_without_stranding_next_forward()
{
    const SLOT: usize = 0;
    let region = carrick_test_support::TestEl1Region::zeroed();
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.as_ptr());
    let dispatcher = SyscallDispatcher::new();

    let task_ptr = (region.as_ptr() as usize
        + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
        + SLOT * core::mem::size_of::<carrick_el1_abi::CurrentTask>())
        as *const carrick_el1_abi::CurrentTask;
    // SAFETY: `TestEl1Region` allocates and zero-initializes the full EL1
    // current-task table, and `HostGlobalsLease` serializes access.
    let current_task = unsafe { &*task_ptr };

    // 1. Ring-owned member exits via Action::ServedWithWork after in-ring
    //    gettid (178) placed member TID 11941 in x0.
    current_task.linux.record_completed_with_work();
    assert!(carrick_el1_abi::peek_served_with_work(SLOT));
    let member_gettid = carrick_hal::RawSyscall {
        current_guest_sp: Some(0x7fff_0000),
        number: carrick_abi::CanonicalNr(178),
        native_number: carrick_abi::NativeNr(178),
        args: [11941, 0, 0, 0, 0, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
    };
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, member_gettid),
        El1SyscallBoundary::Completed(11941),
        "ring-completed ServedWithWork exit must complete with EL1's x0, never re-dispatch"
    );
    assert!(
        !carrick_el1_abi::peek_served_with_work(SLOT),
        "settling the member's ServedWithWork must clear the slot's flag"
    );

    // 2. Root's next real forwarded syscall (mmap 222) must see Forward,
    //    never a stranded Completed from the switched member.
    let root_mmap = carrick_hal::RawSyscall {
        current_guest_sp: Some(0x7fff_1000),
        number: carrick_abi::CanonicalNr(222),
        native_number: carrick_abi::NativeNr(222),
        args: [0x33c6_911b_6000, 0x10000, 3, 0x22, u64::MAX, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
    };
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, root_mmap),
        El1SyscallBoundary::Forward(root_mmap),
        "root's subsequent mmap must forward untouched"
    );

    // 3. ForwardOriginal restores orig_arg0 before host dispatch.
    current_task
        .linux
        .record_forward_work(0xabcd_ef01_2345_6789);
    let orig_forward = carrick_hal::RawSyscall {
        current_guest_sp: Some(0x7fff_2000),
        number: carrick_abi::CanonicalNr(222),
        native_number: carrick_abi::NativeNr(222),
        args: [0x1111, 0x2000, 3, 0x22, u64::MAX, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
    };
    let mut expected = orig_forward;
    expected.args[0] = 0xabcd_ef01_2345_6789;
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, orig_forward),
        El1SyscallBoundary::Forward(expected),
        "ForwardOriginal must restore orig_arg0 before forwarding"
    );

    // 4. ReplayOriginal (commit owed) also restores orig_arg0.
    current_task.linux.record_commit_owed(0x9876_5432_10fe_dcba);
    let mut expected_replay = orig_forward;
    expected_replay.args[0] = 0x9876_5432_10fe_dcba;
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, orig_forward),
        El1SyscallBoundary::Forward(expected_replay),
        "ReplayOriginal must restore orig_arg0 before forwarding"
    );

    // 5. RerunAfterWork preserves wait4(-4) as a rerun boundary, never Completed(-4).
    let neg_four = (-4_i64) as u64;
    current_task.linux.record_rerun_work(neg_four);
    let wait4_neg_four = carrick_hal::RawSyscall {
        current_guest_sp: Some(0x7fff_2000),
        number: carrick_abi::CanonicalNr(260),
        native_number: carrick_abi::NativeNr(260),
        args: [neg_four, 0, 0, 0, 0, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
    };
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, wait4_neg_four),
        El1SyscallBoundary::RerunAfterWork { x0: neg_four },
        "wait4(-4) rerun must never report Completed(-4)"
    );
}

/// #4174: red-first production-entry witnesses proving that non-blocking
/// `DispatchOutcome` variants (owner-memory contention, suspended copy-in /
/// output, IPC lock contention, owner cancellation, zone futex wait, shared
/// futex wake/requeue, and host-side lifecycle outcomes) must never fall into
/// `ForwardDecision::Blocked` or reach `block_on_continuation` (`"dispatch
/// outcome is not blocking"`) on either `settle_dispatched` or
/// `resume_retained_forward`.
mod non_blocking_outcome_routing_witnesses {
    use std::num::NonZeroU64;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use carrick_abi::LinuxGuestAbi;
    use carrick_guest_mem::{
        CurrentMmMemory, GuestMemory, GuestWriteRange, MemoryError, MemoryPrepareError,
        MemorySupplyRequest, OwnedMemoryWait, PhysicalMemoryWait, PreparedGuestWrite,
        SharedFutexLocation, UserMemoryVenue,
    };
    use carrick_hal::carrier::{ArmCell, ArmedEntry, CarrierWatchdog, KickCustody};
    use carrick_hal::guest_arch_binding::core_arch::CpuId;
    use carrick_hal::threaded::{Aarch64TaskCpuStateV1, GuestCpuState};
    use carrick_hal::{ArmedKick, CarrierCpu, TrapError};
    use carrick_kernel::compat::SyscallArgs;
    use carrick_kernel::dispatch::{
        DispatchOutcome, GuestPtr, SharedFutexTarget, SyscallDispatcher, SyscallRequest,
    };
    use carrick_kernel::kernel::continuation::{CarrierWaitService, OwnerWaitCancellation};
    use carrick_kernel::kernel::objects::{
        ExecutionGeneration, MigratableTaskState, ThreadExecutionLease, ThreadKey,
    };
    use carrick_kernel::kernel::{KernelContext, KernelTaskBinding, Scheduler};

    use super::{
        BlockingDispatchSplit, CompatReporter, DeferredForwardKind, ForwardAuthorityRefusal,
        ForwardBinding, ForwardDecision, ForwardHost, ForwardRequest, ForwardSeat, ForwardStats,
        HostAliasForward, HostContextCrossing, RetainedDeferred, RetainedForwardSlot,
        SeatForwardHost, SeatForwardKind, SeatServed, SharedFutexForward, StdioDispatched,
        UnservedForwardOutcomeKind, block_bound_forward, refuse_unserved_deferred,
        resume_retained_forward, settle_dispatched, split_blocking_dispatch_outcome,
        syscall_request,
    };
    use crate::vcpu_loop::executor::carrier::{
        CarrierSeat, CarrierSeatFactory, IsaTaskBinding, Lane, ParkedContextCodec, ServicedStop,
        StopSeat,
    };
    use crate::vcpu_loop::executor::{
        ExecutionLeaseAuthoritySlot, ExecutorExit, ExecutorSubmissionContext,
        PersistentTaskBinding, TaskLoadIdentity,
    };

    #[derive(Clone, Debug, Default)]
    struct DummyKick;
    impl carrick_hal::VcpuKickDyn for DummyKick {
        fn kick(&self) {}
    }
    impl carrick_kernel::kernel::scheduler::ExecutorKick for DummyKick {
        fn try_bind(&self, _binding: carrick_kernel::kernel::scheduler::ExecutorBinding) -> bool {
            true
        }
        fn unbind(&self, _binding: carrick_kernel::kernel::scheduler::ExecutorBinding) {}
        fn rebind_exact_with(
            &self,
            _predecessor: carrick_kernel::kernel::scheduler::ExecutorBinding,
            _successor: carrick_kernel::kernel::scheduler::ExecutorBinding,
            _publish: &mut dyn FnMut() -> bool,
        ) -> bool {
            false
        }
        fn deliver_exact(
            &self,
            _token: carrick_kernel::kernel::scheduler::ExecutorKickToken,
        ) -> bool {
            true
        }
        fn current_binding(&self) -> Option<carrick_kernel::kernel::scheduler::ExecutorBinding> {
            None
        }
    }

    struct DummyWatchdog;
    impl CarrierWatchdog for DummyWatchdog {
        fn start() -> Self {
            Self
        }
        fn during_guest<T>(&self, run: impl FnOnce() -> T) -> T {
            run()
        }
        fn expired(&self) -> bool {
            false
        }
    }

    struct DummyCpu {
        arm: ArmCell,
    }
    impl CarrierCpu for DummyCpu {
        type Image = ();
        type Reg = ();
        type SysReg = ();
        type Kick = DummyKick;
        type Watchdog = DummyWatchdog;
        type Exit = ();
        fn for_current_thread_kick() -> DummyKick {
            DummyKick
        }
        fn read_image(&self) -> Result<(), TrapError> {
            Ok(())
        }
        fn write_image(&mut self, (): &()) -> Result<(), TrapError> {
            Ok(())
        }
        fn arm_cell(&self) -> &ArmCell {
            &self.arm
        }
        fn run(&mut self, _entry: ArmedEntry<'_, DummyKick>) -> Result<(), TrapError> {
            Ok(())
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            Ok(())
        }
        fn arm_run_kick(
            &mut self,
            _kick: &DummyKick,
            _custody: KickCustody,
        ) -> Result<(), TrapError> {
            Ok(())
        }
        fn disarm_run_kick(_kick: &DummyKick, _custody: KickCustody) {}
        fn physical_slot(&self) -> Option<CpuId> {
            None
        }
        fn get_reg(&self, _reg: ()) -> Result<u64, TrapError> {
            Ok(0)
        }
        fn read_sys_reg(&self, _reg: ()) -> Result<u64, TrapError> {
            Ok(0)
        }
        fn write_sys_reg(&mut self, _reg: (), _value: u64) -> Result<(), TrapError> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct TestPhysicalWait;
    impl PhysicalMemoryWait for TestPhysicalWait {
        fn is_ready(&self) -> bool {
            false
        }
        fn enroll(
            &self,
            _wake: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), false)
        }
    }

    fn test_owner_wait() -> carrick_el1_abi::PortalOwnerWait {
        // SAFETY: synthetic admitted owner handle for unit tests only.
        unsafe {
            carrick_el1_abi::PortalOwnerWait::from_owner(
                carrick_el1_abi::El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).expect("non-zero"),
                    carrick_el1_abi::ReservationMm::new(2).expect("non-zero"),
                    NonZeroU64::new(3).expect("non-zero"),
                ),
                carrick_el1_abi::PortalWaitCause::Editor,
                9,
            )
        }
    }

    fn test_supply_request() -> MemorySupplyRequest {
        MemorySupplyRequest::Grant(
            carrick_el1_abi::PortalGrantWindow::decode([
                1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0,
            ])
            .expect("valid grant window"),
        )
    }

    #[derive(Clone, Copy)]
    enum VenueMode {
        Normal,
        PrepareSupply,
        ReadSuspended,
    }

    struct OwnerProbeVenue {
        mode: VenueMode,
        futex_word: u32,
        shared_word: Box<std::sync::atomic::AtomicU32>,
        shared_va: u64,
    }

    impl OwnerProbeVenue {
        fn new(mode: VenueMode) -> Self {
            Self {
                mode,
                futex_word: 0x1234_5678,
                shared_word: Box::new(std::sync::atomic::AtomicU32::new(0x1234_5678)),
                shared_va: 0x8000,
            }
        }
    }

    impl GuestMemory for OwnerProbeVenue {
        fn user_memory_venue(&self) -> UserMemoryVenue {
            match self.mode {
                VenueMode::Normal => UserMemoryVenue::Legacy,
                VenueMode::PrepareSupply | VenueMode::ReadSuspended => UserMemoryVenue::Owner,
            }
        }

        fn prepare_write(
            &mut self,
            _ranges: &[GuestWriteRange],
        ) -> Result<Box<dyn PreparedGuestWrite + '_>, MemoryPrepareError> {
            match self.mode {
                VenueMode::PrepareSupply => Err(MemoryPrepareError::Supply(test_supply_request())),
                _ => Err(MemoryPrepareError::OwnerWait(test_owner_wait())),
            }
        }

        fn read_bytes(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            match self.mode {
                VenueMode::ReadSuspended => Err(MemoryError::ReadSuspended(Box::new(
                    carrick_guest_mem::MemoryReadSuspension {
                        wait: carrick_guest_mem::MemoryReadWait::Supply(test_supply_request()),
                        continuation: carrick_guest_mem::OwnedReadContinuation::new(0xfeed_u64),
                    },
                ))),
                VenueMode::Normal | VenueMode::PrepareSupply => {
                    if address == 0x4000 && length == 4 {
                        Ok(self.futex_word.to_le_bytes().to_vec())
                    } else if address == self.shared_va && length == 4 {
                        Ok(self
                            .shared_word
                            .load(std::sync::atomic::Ordering::Acquire)
                            .to_le_bytes()
                            .to_vec())
                    } else {
                        Ok(vec![0u8; length])
                    }
                }
            }
        }

        fn write_bytes(&mut self, _address: u64, _bytes: &[u8]) -> Result<(), MemoryError> {
            Ok(())
        }

        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            self.read_bytes(address, length)
        }

        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            self.write_bytes(address, bytes)
        }

        fn atomic_load_user_u32(&self, address: u64) -> Result<u32, MemoryError> {
            match self.mode {
                VenueMode::ReadSuspended => {
                    Err(MemoryError::Supply(Box::new(test_supply_request())))
                }
                VenueMode::Normal | VenueMode::PrepareSupply => {
                    if address == self.shared_va {
                        Ok(self.shared_word.load(std::sync::atomic::Ordering::Acquire))
                    } else {
                        Ok(self.futex_word)
                    }
                }
            }
        }

        fn shared_futex_location(&self, address: u64) -> Option<SharedFutexLocation> {
            if address == self.shared_va {
                let host = carrick_guest_mem::HostVa::new(
                    std::ptr::from_ref(self.shared_word.as_ref()).addr(),
                );
                Some(SharedFutexLocation::Direct {
                    word: host,
                    waiter_key: self.shared_va as usize,
                })
            } else {
                None
            }
        }
    }

    impl CurrentMmMemory for OwnerProbeVenue {}

    struct ProbeFactory;
    impl CarrierSeatFactory for ProbeFactory {
        type Seat = RetainedProbeSeat;
        fn claim(&self, _slot: usize) -> Result<Self::Seat, TrapError> {
            Ok(RetainedProbeSeat::new(VenueMode::Normal))
        }
    }

    struct RetainedProbeSeat {
        venue: OwnerProbeVenue,
        completed: Vec<(u64, i64)>,
        observed_retained_lease: Vec<Option<(ThreadKey, ExecutionGeneration)>>,
    }

    impl RetainedProbeSeat {
        fn new(mode: VenueMode) -> Self {
            Self {
                venue: OwnerProbeVenue::new(mode),
                completed: Vec::new(),
                observed_retained_lease: Vec::new(),
            }
        }
    }

    impl CarrierSeat for RetainedProbeSeat {
        type TaskId = u64;
        type Cpu = DummyCpu;
        type Factory = ProbeFactory;
        type Stopped = ();
        type IdleStopped = ();
        fn physical_slot(&self) -> Option<CpuId> {
            None
        }
        fn leader_save_point(
            &self,
            _task: u64,
        ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError> {
            Ok(carrick_hal::carrier::stop::LeaderSavePoint::Saveable)
        }
        fn prepare_entry(&mut self) -> Result<(), TrapError> {
            Ok(())
        }
        fn arm_loaded_kick(
            &mut self,
            _task: u64,
            _kick: &DummyKick,
        ) -> Result<ArmedKick<DummyCpu>, TrapError> {
            Err(TrapError::Hypervisor("unused".into()))
        }
        fn run_loaded(
            &mut self,
            _task: u64,
            _armed: &ArmedKick<DummyCpu>,
        ) -> Result<(), TrapError> {
            Ok(())
        }
        fn reset_for_shutdown(&mut self, _task: u64) -> Result<(), TrapError> {
            Ok(())
        }
        fn audit_boundary(&mut self) -> Result<(), TrapError> {
            Ok(())
        }
        fn is_idle_peer_slot(&self) -> bool {
            false
        }
        fn arm_idle_kick(&mut self, _kick: &DummyKick) -> Result<ArmedKick<DummyCpu>, TrapError> {
            Err(TrapError::Hypervisor("unused".into()))
        }
        fn run_idle_peer(&mut self, _armed: &ArmedKick<DummyCpu>) -> Result<(), TrapError> {
            Ok(())
        }
    }

    impl ForwardSeat for RetainedProbeSeat {
        type Frame = u64;
        type Venue<'a> = OwnerProbeVenue;

        fn complete_forward(
            &mut self,
            _task: u64,
            frame: u64,
            value: i64,
        ) -> Result<(), TrapError> {
            self.completed.push((frame, value));
            Ok(())
        }

        fn with_retained_forward<R>(
            &mut self,
            _task: u64,
            _frame: &u64,
            service: impl FnOnce(&mut Self::Venue<'_>) -> Result<R, TrapError>,
        ) -> Result<R, TrapError> {
            service(&mut self.venue)
        }

        fn dispatch_retained_syscall(
            &mut self,
            task: u64,
            frame: &u64,
            dispatcher: &mut SyscallDispatcher,
            context: &KernelContext,
            request: SyscallRequest,
            reporter: &CompatReporter,
            lease: Option<&ThreadExecutionLease>,
        ) -> Result<StdioDispatched, TrapError> {
            self.observed_retained_lease
                .push(lease.map(|lease| (lease.thread_key(), lease.generation())));
            self.with_retained_forward(task, frame, |venue| {
                dispatcher
                    .dispatch_deferring_stdio_with_lease(context, request, venue, reporter, lease)
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))
            })
        }

        fn set_memory_model(&mut self, _task: u64, _tso: bool) -> Result<SeatServed, TrapError> {
            Ok(SeatServed::Unserved(SeatForwardKind::MemoryModel))
        }

        fn map_host_alias(
            &mut self,
            _task: u64,
            _host: SeatForwardHost<'_>,
            _alias: HostAliasForward,
        ) -> Result<SeatServed, TrapError> {
            Ok(SeatServed::Unserved(SeatForwardKind::HostAlias))
        }
    }

    struct ProbeService;

    impl crate::vcpu_loop::executor::service::IsaLeaf<RetainedProbeSeat, RetainedProbeBinding>
        for ProbeService
    {
        crate::vcpu_loop::executor::service::probe_leaf!(RetainedProbeSeat, RetainedProbeBinding);
        fn operation(
            &mut self,
            _lane: &mut Lane<RetainedProbeSeat, RetainedProbeBinding>,
            loaded: Option<
                crate::vcpu_loop::executor::carrier::LoadedSeat<
                    '_,
                    '_,
                    RetainedProbeSeat,
                    RetainedProbeBinding,
                    Self::Ingress,
                >,
            >,
            op: Self::Operation,
        ) -> Result<ServicedStop, TrapError> {
            use crate::vcpu_loop::executor::service::Stopped;
            let seat = match (loaded, op) {
                (Some(l), Stopped::Loaded(stop)) => StopSeat::Loaded(l, stop),
                (None, Stopped::Idle(stop)) => StopSeat::Idle(stop),
                _ => panic!("probe changed seat"),
            };

            match seat {
                StopSeat::Loaded(..) => Ok(ServicedStop::Settled(ExecutorExit::Syscall)),
                StopSeat::Idle(()) => Ok(ServicedStop::Returned),
            }
        }
    }
    impl ParkedContextCodec<RetainedProbeSeat, RetainedProbeBinding> for ProbeService {
        type Shared = ();
        type RunExit = ();
        type Ingress = ();
        fn create(_shared: &()) -> Self {
            Self
        }
        fn publish_ingress(
            &mut self,
            _lane: &mut Lane<RetainedProbeSeat, RetainedProbeBinding>,
            _binding: &Arc<RetainedProbeBinding>,
            _task: u64,
            _generation: ExecutionGeneration,
        ) -> Result<(), TrapError> {
            Ok(())
        }
        fn resume_blocked(
            &mut self,
            _lane: &mut Lane<RetainedProbeSeat, RetainedProbeBinding>,
            _binding: &Arc<RetainedProbeBinding>,
            _task: u64,
            _submission: &mut ExecutorSubmissionContext<'_>,
        ) -> Result<ExecutorExit, TrapError> {
            Ok(ExecutorExit::Syscall)
        }
        fn signal_pending_at_entry(
            &self,
            _lane: &Lane<RetainedProbeSeat, RetainedProbeBinding>,
            _ingress: &(),
        ) -> bool {
            false
        }
        fn retarget_loaded_exec(
            &mut self,
            _seat: &mut RetainedProbeSeat,
            _predecessor: &Arc<RetainedProbeBinding>,
            _successor: &Arc<RetainedProbeBinding>,
        ) -> Result<(), TrapError> {
            Ok(())
        }
        fn root_exit_terminal(
            &self,
            _status: carrick_sched_core::process::TerminationStatus,
            _exits: usize,
        ) -> Result<(), TrapError> {
            Ok(())
        }
    }

    struct RetainedProbeBinding {
        thread: ThreadKey,
        load_identity: TaskLoadIdentity,
        kernel_binding: KernelTaskBinding,
        retained: RetainedForwardSlot<u64, ()>,
        futex: Arc<carrick_thread::thread::FutexTable>,
    }

    impl PersistentTaskBinding for RetainedProbeBinding {
        fn load_identity(&self) -> TaskLoadIdentity {
            self.load_identity
        }
        fn validate_task_state(&self, _state: &MigratableTaskState) -> Result<(), TrapError> {
            Ok(())
        }
    }

    impl IsaTaskBinding<RetainedProbeSeat> for RetainedProbeBinding {
        type Service = ProbeService;
        type SavedSide = ();
        fn task(&self) -> u64 {
            1
        }
        fn thread(&self) -> ThreadKey {
            self.thread
        }
        fn is_exec_transferred(&self) -> bool {
            false
        }
        fn load_image(
            &self,
            _seat: &mut RetainedProbeSeat,
            _lease: &ThreadExecutionLease,
            _state: &MigratableTaskState,
        ) -> Result<(), TrapError> {
            Ok(())
        }
        fn save_image(
            &self,
            _seat: &mut RetainedProbeSeat,
            _task: u64,
        ) -> Result<(GuestCpuState, ()), TrapError> {
            unreachable!()
        }
        fn commit_saved(&self, (): ()) -> Result<(), TrapError> {
            Ok(())
        }
    }

    impl ForwardBinding<RetainedProbeSeat> for RetainedProbeBinding {
        type Readiness = ();
        fn retained(&self) -> &RetainedForwardSlot<u64, ()> {
            &self.retained
        }
        fn futex(&self) -> &Arc<carrick_thread::thread::FutexTable> {
            &self.futex
        }
        fn fresh_context(&self) -> Result<KernelContext, TrapError> {
            self.kernel_binding
                .capture(self.thread.tid)
                .map_err(|e| TrapError::Hypervisor(e.to_string()))
        }
    }

    fn zero_aarch64_cpu_state(mm_generation: u64) -> Aarch64TaskCpuStateV1 {
        Aarch64TaskCpuStateV1 {
            gprs: [0; 31],
            pc: 0x40_0000,
            pstate: 0,
            trap_pc: 0,
            trap_pstate: 0,
            sp_el0: 0x7fff_0000,
            elr_el1: 0,
            spsr_el1: 0,
            ttbr0: 0,
            ttbr1: 0,
            tcr: 0,
            sctlr_el1: 0,
            mair_el1: 0,
            vbar_el1: 0,
            cpacr_el1: 0,
            cntkctl_el1: 0,
            tpidr_el1: 0,
            actlr_el1: 0,
            tpidr_el0: 0,
            tpidrro_el0: 0,
            contextidr_el1: 0,
            vregs: [0; 32],
            fpsr: 0,
            fpcr: 0,
            pending_resume_pc: None,
            last_syscall_nr: None,
            last_syscall_orig_x0: 0,
            last_fault_esr: 0,
            last_exit_class: 0,
            is_forked_child: false,
            syscall_continuation: None,
            mm_generation,
            asid_generation: 1,
        }
    }

    struct RetainedCaseOutcome {
        result: Result<ExecutorExit, TrapError>,
        completed: Vec<(u64, i64)>,
        stats: ForwardStats,
        deferred: Option<(u64, RetainedDeferred)>,
        observed_leases: Vec<Option<(ThreadKey, ExecutionGeneration)>>,
        resumed_identity: (ThreadKey, ExecutionGeneration),
    }

    fn run_resumed_retained_case(
        _pid: i32,
        mode: VenueMode,
        make_park_outcome: impl FnOnce(
            &SyscallDispatcher,
            &carrick_thread::thread::FutexTable,
        ) -> DispatchOutcome,
        park_request: ForwardRequest<()>,
        wake: impl FnOnce(&SyscallDispatcher, &RetainedProbeBinding),
        readiness: impl FnOnce(&mut OwnerProbeVenue, ()) -> Result<DispatchOutcome, TrapError>,
    ) -> RetainedCaseOutcome {
        // `resume_retained_forward` -> `resume_blocked_lease` inspects the
        // process-global host signal bridge, so serialize against parallel
        // signal-bridge tests holding `HostSignalBridgeGuard`.
        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher
            .capture_one_task_context()
            .expect("capture one task context");
        let kernel = Arc::clone(context.kernel());
        let mm = context.shared().mm().id();
        let state = MigratableTaskState {
            cpu: GuestCpuState::from_aarch64_v1(zero_aarch64_cpu_state(mm.raw())),
            mm,
            asid_generation: 1,
        };
        context
            .thread()
            .publish_initial_task_state(state)
            .expect("publish initial state");
        let scheduler = Arc::new(Scheduler::new(kernel));
        let wait_service = CarrierWaitService::new(Arc::clone(&scheduler));
        let executor_reg = scheduler
            .register_executor(Arc::new(DummyKick))
            .expect("register test executor");
        scheduler
            .make_runnable(context.thread().key())
            .expect("make root runnable");
        let mut running = scheduler
            .take(&executor_reg)
            .expect("take initial runnable thread");
        let lease = running.take_lease();
        let binding = RetainedProbeBinding {
            thread: context.thread().key(),
            load_identity: TaskLoadIdentity {
                abi: LinuxGuestAbi::Aarch64,
                version: 1,
                mm,
                asid_generation: 1,
            },
            kernel_binding: context.task_binding(),
            retained: RetainedForwardSlot::default(),
            futex: Arc::new(carrick_thread::thread::FutexTable::new()),
        };
        let reject = |_, _| Err(TrapError::Hypervisor("no descendant".into()));
        let mut submission = ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &reject,
            current: None,
            authority: ExecutionLeaseAuthoritySlot::from(Some(lease)),
            exec_replacement: None,
        };
        let frame = 0xfeed_0000_0000_0042_u64;
        let park_outcome = match split_blocking_dispatch_outcome(make_park_outcome(
            &dispatcher,
            binding.futex.as_ref(),
        )) {
            BlockingDispatchSplit::Blocking(blocking) => blocking,
            BlockingDispatchSplit::NonBlocking(non_blocking) => panic!(
                "test park outcome must be blocking, got {:?}",
                non_blocking.as_outcome()
            ),
        };
        let blocked = block_bound_forward::<RetainedProbeSeat, _>(
            &binding,
            &mut submission,
            park_request,
            park_outcome,
            Some(frame),
        )
        .expect("initial blocking forward parks cleanly");
        let ExecutorExit::BlockedContinuation { continuation, .. } = blocked else {
            panic!("expected BlockedContinuation");
        };
        let lease = submission
            .take_execution_lease()
            .expect("take running lease");
        running.restore_lease(lease).expect("restore lease");
        let mut registration = wait_service.prepare_registration(&continuation);
        wait_service
            .enroll(&mut registration)
            .expect("enroll wait registration");
        scheduler
            .settle_blocked_continuation(running, *continuation, registration)
            .expect("settle blocked continuation");

        wake(&dispatcher, &binding);

        // Wait up to 2s for the WaitService wake to make the thread runnable.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut resumed_running = loop {
            match scheduler.take(&executor_reg) {
                Ok(running) => break running,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::yield_now();
                }
                Err(error) => panic!("woken continuation never became runnable: {error:?}"),
            }
        };
        let resumed_lease = resumed_running.take_lease();

        let resumed_identity = (resumed_lease.thread_key(), resumed_lease.generation());
        let (tx, _rx) = mpsc::channel();
        let mut lane = Lane::<RetainedProbeSeat, RetainedProbeBinding> {
            seat: RetainedProbeSeat::new(mode),
            idle_kick: DummyKick,
            idle_armed: None,
            completed: tx,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 8,
            max_idle_exits: 8,
            scheduler: Arc::clone(&scheduler),
            binding: None,
            task: Some(1),
            loaded_generation: Some(resumed_lease.generation()),
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        let mut resume_submission = ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &reject,
            current: None,
            authority: ExecutionLeaseAuthoritySlot::from(Some(resumed_lease)),
            exec_replacement: None,
        };
        let dispatcher = Mutex::new(dispatcher);
        let reporter = CompatReporter::default();
        let stats = ForwardStats::default();
        let host = ForwardHost {
            dispatcher: &dispatcher,
            reporter: &reporter,
            stats: &stats,
        };
        let mut deferred_seen: Option<(u64, RetainedDeferred)> = None;
        let result = resume_retained_forward(
            &mut lane,
            &binding,
            1,
            host,
            &mut resume_submission,
            readiness,
            |_lane, _binding, _task, frame, _request, deferred, _submission| {
                let kind = deferred.kind();
                deferred_seen = Some((frame, deferred));
                refuse_unserved_deferred(&stats, kind)
            },
        );
        let completed = lane.seat.completed;
        let observed_leases = lane.seat.observed_retained_lease;
        RetainedCaseOutcome {
            result,
            completed,
            stats,
            deferred: deferred_seen,
            observed_leases,
            resumed_identity,
        }
    }

    #[test]
    fn settle_dispatched_never_routes_non_blocking_outcomes_into_blocked_continuation() {
        use carrick_kernel::dispatch::{DispatchContention, OwnerMemoryAction};

        let owner = HostContextCrossing::Owner { may_park: true };
        let no_park = HostContextCrossing::Owner { may_park: false };
        let wake_target = SharedFutexTarget::new(
            SharedFutexLocation::Direct {
                word: carrick_guest_mem::HostVa::new(0x1000),
                waiter_key: 0x1000,
            },
            0x1000,
        );
        let requeue_to = SharedFutexTarget::new(
            SharedFutexLocation::Direct {
                word: carrick_guest_mem::HostVa::new(0x2000),
                waiter_key: 0x2000,
            },
            0x2000,
        );

        // Exact routing assertions for every non-blocking outcome variant
        // (M30): every contention variant must route to `ForwardDecision::Contention`
        // with its exact inner action and committed byte count, never to
        // `Blocked`, `Immediate`, or a generic refusal.
        let decision = settle_dispatched(
            DispatchOutcome::OwnerMemoryWait {
                wait: test_owner_wait(),
                committed: 17,
            },
            owner,
            98,
            syscall_request(),
        )
        .expect("OwnerMemoryWait must not hit broken invariant");
        assert!(
            matches!(
                decision,
                Ok(ForwardDecision::Contention(
                    _,
                    ref contention
                )) if matches!(
                    contention.as_ref(),
                    DispatchContention::OwnerMemory(OwnerMemoryAction::Wait { committed: 17, .. })
                )
            ),
            "OwnerMemoryWait must route to Contention(OwnerMemory(Wait {{ committed: 17 }}))"
        );

        let decision = settle_dispatched(
            DispatchOutcome::OwnerMemorySupply {
                request: test_supply_request(),
                committed: 23,
            },
            owner,
            98,
            syscall_request(),
        )
        .expect("OwnerMemorySupply must not hit broken invariant");
        assert!(
            matches!(
                decision,
                Ok(ForwardDecision::Contention(
                    _,
                    ref contention
                )) if matches!(
                    contention.as_ref(),
                    DispatchContention::OwnerMemory(OwnerMemoryAction::Supply { committed: 23, .. })
                )
            ),
            "OwnerMemorySupply must route to Contention(OwnerMemory(Supply {{ committed: 23 }}))"
        );

        let decision = settle_dispatched(
            DispatchOutcome::OwnerPhysicalWait {
                wait: OwnedMemoryWait(Arc::new(TestPhysicalWait)),
                committed: 31,
            },
            owner,
            98,
            syscall_request(),
        )
        .expect("OwnerPhysicalWait must not hit broken invariant");
        assert!(
            matches!(
                decision,
                Ok(ForwardDecision::Contention(
                    _,
                    ref contention
                )) if matches!(
                    contention.as_ref(),
                    DispatchContention::OwnerMemory(OwnerMemoryAction::PhysicalWait {
                        committed: 31,
                        ..
                    })
                )
            ),
            "OwnerPhysicalWait must route to Contention(OwnerMemory(PhysicalWait {{ committed: 31 }}))"
        );

        let decision = settle_dispatched(
            DispatchOutcome::IpcLockContended(
                crate::vcpu_loop::ipc_lock_park_tests::contended_pipe2(),
            ),
            owner,
            98,
            syscall_request(),
        )
        .expect("IpcLockContended must not hit broken invariant");
        assert!(
            matches!(
                decision,
                Ok(ForwardDecision::Contention(
                    _,
                    ref contention
                )) if matches!(contention.as_ref(), DispatchContention::IpcLock(_))
            ),
            "IpcLockContended must route to Contention(IpcLock)"
        );

        let decision = settle_dispatched(
            crate::vcpu_loop::ipc_lock_park_tests::zone_futex_wait(),
            owner,
            98,
            syscall_request(),
        )
        .expect("ZoneFutexWait must not hit broken invariant");
        assert!(
            matches!(
                decision,
                Ok(ForwardDecision::ZoneFutexWait(_, ref wait))
                    if wait.guest_address.raw() == 0x71_0800
            ),
            "ZoneFutexWait must route to ForwardDecision::ZoneFutexWait with guest address 0x71_0800"
        );

        assert!(matches!(
            settle_dispatched(
                DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::NativeFatal),
                owner,
                98,
                syscall_request(),
            )
            .expect("OwnerCancelled must not hit broken invariant"),
            Ok(ForwardDecision::OwnerCancelled(
                OwnerWaitCancellation::NativeFatal
            ))
        ));

        assert!(matches!(
            settle_dispatched(
                DispatchOutcome::SharedFutexWake {
                    target: wake_target,
                    count: 1,
                },
                owner,
                98,
                syscall_request(),
            )
            .expect("SharedFutexWake must not hit broken invariant"),
            Ok(ForwardDecision::SharedFutex(SharedFutexForward::Wake {
                target,
                count: 1,
            })) if target == wake_target
        ));

        assert!(matches!(
            settle_dispatched(
                DispatchOutcome::SharedFutexRequeue {
                    from: wake_target,
                    to: requeue_to,
                    wake: 1,
                    requeue: 2,
                },
                owner,
                98,
                syscall_request(),
            )
            .expect("SharedFutexRequeue must not hit broken invariant"),
            Ok(ForwardDecision::SharedFutex(SharedFutexForward::Requeue {
                from,
                to,
                wake: 1,
                requeue: 2,
            })) if from == wake_target && to == requeue_to
        ));

        for (expected_kind, outcome) in [
            (
                UnservedForwardOutcomeKind::Fork,
                DispatchOutcome::Fork {
                    flags: 0,
                    pidfd_out: None,
                    clone_parent: false,
                    parent_tid_addr: None,
                    child_tid_addr: None,
                    exit_signal: 0,
                    child_stack: 0,
                    vfork: None,
                },
            ),
            (
                UnservedForwardOutcomeKind::Execve,
                DispatchOutcome::Execve {
                    path: "/bin/true".to_owned(),
                    argv: vec![b"/bin/true".to_vec()],
                    env: Vec::new(),
                },
            ),
            (
                UnservedForwardOutcomeKind::CloneThread,
                DispatchOutcome::CloneThread {
                    flags: 0,
                    stack: 0x2000,
                    parent_tid_addr: 0,
                    child_tid_addr: 0,
                    clear_child_tid_addr: 0,
                    tls: Some(0),
                },
            ),
            (
                UnservedForwardOutcomeKind::SignalThread,
                DispatchOutcome::SignalThread {
                    tid: carrick_hal::ThreadId::synthetic_for_tests(9),
                    signum: 10,
                    kernel_target: None,
                },
            ),
            (
                UnservedForwardOutcomeKind::SigReturn,
                DispatchOutcome::SigReturn,
            ),
        ] {
            let decision = settle_dispatched(outcome, owner, 98, syscall_request())
                .expect("unserved control outcome must refuse typed, not invariant-fail");
            assert!(
                matches!(
                    decision,
                    Err(ForwardAuthorityRefusal::UnservedForwardOutcome(kind))
                        if kind == expected_kind
                ),
                "{expected_kind:?} must refuse with UnservedForwardOutcome({expected_kind:?})"
            );
        }

        // Negative refusal witnesses: every parkable contention variant refuses
        // with `BlockingWait` when `may_park == false`, while `SharedFutex` and
        // `OwnerCancelled` do not park and settle cleanly even when
        // `may_park == false`.
        for (name, outcome) in [
            (
                "OwnerMemoryWait",
                DispatchOutcome::OwnerMemoryWait {
                    wait: test_owner_wait(),
                    committed: 0,
                },
            ),
            (
                "OwnerMemorySupply",
                DispatchOutcome::OwnerMemorySupply {
                    request: test_supply_request(),
                    committed: 0,
                },
            ),
            (
                "OwnerPhysicalWait",
                DispatchOutcome::OwnerPhysicalWait {
                    wait: OwnedMemoryWait(Arc::new(TestPhysicalWait)),
                    committed: 0,
                },
            ),
            (
                "IpcLockContended",
                DispatchOutcome::IpcLockContended(
                    crate::vcpu_loop::ipc_lock_park_tests::contended_pipe2(),
                ),
            ),
            (
                "ZoneFutexWait",
                crate::vcpu_loop::ipc_lock_park_tests::zone_futex_wait(),
            ),
        ] {
            assert!(
                matches!(
                    settle_dispatched(outcome, no_park, 98, syscall_request())
                        .expect("no invariant error"),
                    Err(ForwardAuthorityRefusal::BlockingWait)
                ),
                "{name} must refuse with BlockingWait when may_park == false"
            );
        }
        assert!(matches!(
            settle_dispatched(
                DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::GroupExit),
                no_park,
                98,
                syscall_request(),
            )
            .expect("no invariant error"),
            Ok(ForwardDecision::OwnerCancelled(
                OwnerWaitCancellation::GroupExit
            ))
        ));
        assert!(matches!(
            settle_dispatched(
                DispatchOutcome::SharedFutexWake {
                    target: wake_target,
                    count: 3,
                },
                HostContextCrossing::Member,
                98,
                syscall_request(),
            )
            .expect("no invariant error"),
            Ok(ForwardDecision::SharedFutex(SharedFutexForward::Wake {
                target,
                count: 3,
            })) if target == wake_target
        ));
    }

    fn run_redispatched_retained_case(
        pid: i32,
        mode: VenueMode,
        park_request: ForwardRequest<()>,
        readiness: impl FnOnce(&mut OwnerProbeVenue, ()) -> Result<DispatchOutcome, TrapError>,
    ) -> RetainedCaseOutcome {
        let word = Box::new(std::sync::atomic::AtomicU32::new(7));
        let word_addr = word.as_ref() as *const std::sync::atomic::AtomicU32 as usize;
        let location = SharedFutexLocation::Direct {
            word: carrick_guest_mem::HostVa::new(word_addr),
            waiter_key: word_addr,
        };
        let key = carrick_thread::platform_futex::carrier_shared_futex_key(location);
        let result = run_resumed_retained_case(
            pid,
            mode,
            |dispatcher, _| DispatchOutcome::WaitOnSharedWord {
                location,
                waiter_key: word_addr,
                generation: dispatcher.shared_futex().table().prepare_wait(key),
                value: 7,
                sysv: None,
            },
            park_request,
            |dispatcher, _| {
                word.store(8, std::sync::atomic::Ordering::Release);
                dispatcher.shared_futex().table().wake(key, 1);
            },
            readiness,
        );
        drop(word);
        result
    }

    #[test]
    fn resume_retained_forward_output_suspended_does_not_crash_non_blocking() {
        let out = run_resumed_retained_case(
            41740,
            VenueMode::PrepareSupply,
            |_, _| DispatchOutcome::WaitOnSleep {
                duration: Duration::ZERO,
                remaining: Some(GuestPtr(0x4000)),
            },
            ForwardRequest::Syscall(SyscallRequest::new(
                carrick_abi::syscall::nr::CLOCK_NANOSLEEP.raw(),
                SyscallArgs::new([1, 0, 0x3000, 0x4000, 0, 0]),
            )),
            |_, _| {},
            |_, ()| Ok(DispatchOutcome::Returned { value: 0 }),
        );
        match &out.result {
            Err(TrapError::Hypervisor(msg)) => assert!(
                !msg.contains("dispatch outcome is not blocking"),
                "OutputSuspended on resume_retained_forward must not reach block_on_continuation: {msg}"
            ),
            Ok(_) => panic!("unhandled OutputSuspended must not silently succeed"),
            Err(other) => panic!("unexpected error: {other:?}"),
        }
        assert!(out.completed.is_empty());
        let (frame, deferred) = out
            .deferred
            .expect("OutputSuspended must route to on_deferred");
        assert_eq!(frame, 0xfeed_0000_0000_0042);
        assert!(matches!(
            deferred,
            RetainedDeferred::Contention(c)
                if matches!(
                    *c,
                    carrick_kernel::dispatch::DispatchContention::SuspendedOwner(_)
                )
        ));
        assert_eq!(
            out.stats.authority_refusals().unwrap(),
            vec![ForwardAuthorityRefusal::CarrierUnservedDeferred(
                DeferredForwardKind::Contention
            )]
        );
    }

    #[test]
    fn resume_retained_forward_shared_futex_wake_completes_instead_of_crashing() {
        let wake_word = Box::new(std::sync::atomic::AtomicU32::new(1));
        let wake_addr = wake_word.as_ref() as *const std::sync::atomic::AtomicU32 as usize;
        let wake_loc = SharedFutexLocation::Direct {
            word: carrick_guest_mem::HostVa::new(wake_addr),
            waiter_key: wake_addr,
        };
        let wake_key = carrick_thread::platform_futex::carrier_shared_futex_key(wake_loc);

        let park_word = Box::new(std::sync::atomic::AtomicU32::new(7));
        let park_addr = park_word.as_ref() as *const std::sync::atomic::AtomicU32 as usize;
        let park_loc = SharedFutexLocation::Direct {
            word: carrick_guest_mem::HostVa::new(park_addr),
            waiter_key: park_addr,
        };
        let park_key = carrick_thread::platform_futex::carrier_shared_futex_key(park_loc);
        let shared_slot = std::sync::Mutex::new(None);
        let prepared_wait = std::sync::Mutex::new(None);
        let out = run_resumed_retained_case(
            41741,
            VenueMode::Normal,
            |dispatcher, _| {
                *shared_slot.lock().unwrap() = Some(dispatcher.shared_futex());
                let prepared = dispatcher.shared_futex().table().prepare_wait(wake_key);
                assert!(!dispatcher.shared_futex().table().is_woken(&prepared));
                *prepared_wait.lock().unwrap() = Some(prepared);
                DispatchOutcome::WaitOnSharedWord {
                    location: park_loc,
                    waiter_key: park_addr,
                    generation: dispatcher.shared_futex().table().prepare_wait(park_key),
                    value: 7,
                    sysv: None,
                }
            },
            ForwardRequest::HostReadiness(()),
            |dispatcher, _| {
                park_word.store(8, std::sync::atomic::Ordering::Release);
                dispatcher.shared_futex().table().wake(park_key, 1);
            },
            |_, ()| {
                Ok(DispatchOutcome::SharedFutexWake {
                    target: SharedFutexTarget::new(wake_loc, wake_addr),
                    count: 1,
                })
            },
        );
        let shared = shared_slot.into_inner().unwrap().expect("shared table");
        let prepared = prepared_wait.into_inner().unwrap().expect("prepared wait");
        assert!(
            shared.table().is_woken(&prepared),
            "serve_shared_futex must wake the queued shared waiter"
        );
        drop(park_word);
        drop(wake_word);
        assert!(out.deferred.is_none());
        assert!(
            out.result.is_ok(),
            "SharedFutexWake on resume_retained_forward must complete, got {:?}",
            out.result
        );
        assert_eq!(
            out.completed,
            vec![(0xfeed_0000_0000_0042, 1)],
            "SharedFutexWake must wake the real queued waiter and complete with count 1"
        );
    }

    #[test]
    fn resume_retained_forward_shared_futex_requeue_completes_with_woken_plus_requeued() {
        let from_word = Box::new(std::sync::atomic::AtomicU32::new(1));
        let to_word = Box::new(std::sync::atomic::AtomicU32::new(2));
        let from_addr = from_word.as_ref() as *const std::sync::atomic::AtomicU32 as usize;
        let to_addr = to_word.as_ref() as *const std::sync::atomic::AtomicU32 as usize;
        let from_loc = SharedFutexLocation::Direct {
            word: carrick_guest_mem::HostVa::new(from_addr),
            waiter_key: from_addr,
        };
        let to_loc = SharedFutexLocation::Direct {
            word: carrick_guest_mem::HostVa::new(to_addr),
            waiter_key: to_addr,
        };
        let from_key = carrick_thread::platform_futex::carrier_shared_futex_key(from_loc);
        let to_key = carrick_thread::platform_futex::carrier_shared_futex_key(to_loc);

        let park_word = Box::new(std::sync::atomic::AtomicU32::new(7));
        let park_addr = park_word.as_ref() as *const std::sync::atomic::AtomicU32 as usize;
        let park_loc = SharedFutexLocation::Direct {
            word: carrick_guest_mem::HostVa::new(park_addr),
            waiter_key: park_addr,
        };
        let park_key = carrick_thread::platform_futex::carrier_shared_futex_key(park_loc);
        let shared_slot = std::sync::Mutex::new(None);
        let waits = std::sync::Mutex::new(Vec::new());
        let out = run_resumed_retained_case(
            41744,
            VenueMode::Normal,
            |dispatcher, _| {
                *shared_slot.lock().unwrap() = Some(dispatcher.shared_futex());
                waits
                    .lock()
                    .unwrap()
                    .push(dispatcher.shared_futex().table().prepare_wait(from_key));
                waits
                    .lock()
                    .unwrap()
                    .push(dispatcher.shared_futex().table().prepare_wait(from_key));
                DispatchOutcome::WaitOnSharedWord {
                    location: park_loc,
                    waiter_key: park_addr,
                    generation: dispatcher.shared_futex().table().prepare_wait(park_key),
                    value: 7,
                    sysv: None,
                }
            },
            ForwardRequest::HostReadiness(()),
            |dispatcher, _| {
                park_word.store(8, std::sync::atomic::Ordering::Release);
                dispatcher.shared_futex().table().wake(park_key, 1);
            },
            |_, ()| {
                Ok(DispatchOutcome::SharedFutexRequeue {
                    from: SharedFutexTarget::new(from_loc, from_addr),
                    to: SharedFutexTarget::new(to_loc, to_addr),
                    wake: 1,
                    requeue: 1,
                })
            },
        );
        let shared = shared_slot.into_inner().unwrap().expect("shared table");
        let waits = waits.into_inner().unwrap();
        assert!(shared.table().is_woken(&waits[0]));
        assert!(!shared.table().is_woken(&waits[1]));
        assert_eq!(shared.table().wake(to_key, 1), 1);
        assert!(shared.table().is_woken(&waits[1]));
        drop(park_word);
        drop(from_word);
        drop(to_word);
        assert!(out.deferred.is_none());
        assert!(out.result.is_ok(), "got {:?}", out.result);
        assert_eq!(out.completed, vec![(0xfeed_0000_0000_0042, 2)]);
    }

    #[test]
    fn resume_retained_forward_sleep_copyin_suspended_does_not_crash_non_blocking() {
        let out = run_redispatched_retained_case(
            41742,
            VenueMode::ReadSuspended,
            ForwardRequest::Syscall(SyscallRequest::new(
                carrick_abi::syscall::nr::CLOCK_NANOSLEEP.raw(),
                SyscallArgs::new([1, 0, 0x3000, 0, 0, 0]),
            )),
            |_, ()| Ok(DispatchOutcome::Returned { value: 0 }),
        );
        match &out.result {
            Err(TrapError::Hypervisor(msg)) => assert!(
                !msg.contains("dispatch outcome is not blocking"),
                "SleepCopyInSuspended on resume_retained_forward must not reach block_on_continuation: {msg}"
            ),
            Ok(_) => panic!("unhandled SleepCopyInSuspended must not silently succeed"),
            Err(other) => panic!("unexpected error: {other:?}"),
        }
        assert!(out.completed.is_empty());
        assert_eq!(
            out.observed_leases,
            vec![Some(out.resumed_identity)],
            "dispatch_retained_syscall must receive the exact live ThreadExecutionLease"
        );
        let (frame, deferred) = out
            .deferred
            .expect("SleepCopyInSuspended must route to on_deferred");
        assert_eq!(frame, 0xfeed_0000_0000_0042);
        assert!(matches!(
            deferred,
            RetainedDeferred::Contention(c)
                if matches!(
                    *c,
                    carrick_kernel::dispatch::DispatchContention::SuspendedOwner(_)
                )
        ));
        assert_eq!(
            out.stats.authority_refusals().unwrap(),
            vec![ForwardAuthorityRefusal::CarrierUnservedDeferred(
                DeferredForwardKind::Contention
            )]
        );
    }

    #[test]
    fn resume_retained_forward_owner_memory_supply_does_not_crash_non_blocking() {
        let out = run_redispatched_retained_case(
            41743,
            VenueMode::PrepareSupply,
            ForwardRequest::Syscall(SyscallRequest::new(
                carrick_abi::syscall::nr::CLOCK_GETRES.raw(),
                SyscallArgs::new([1, 0x4000, 0, 0, 0, 0]),
            )),
            |_, ()| Ok(DispatchOutcome::Returned { value: 0 }),
        );
        match &out.result {
            Err(TrapError::Hypervisor(msg)) => assert!(
                !msg.contains("dispatch outcome is not blocking"),
                "OwnerMemorySupply on resume_retained_forward must not reach block_on_continuation: {msg}"
            ),
            Ok(_) => panic!("unhandled OwnerMemorySupply must not silently succeed"),
            Err(other) => panic!("unexpected error: {other:?}"),
        }
        assert!(out.completed.is_empty());
        assert_eq!(out.observed_leases, vec![Some(out.resumed_identity)]);
        let (frame, deferred) = out
            .deferred
            .expect("OwnerMemorySupply must route to on_deferred");
        assert_eq!(frame, 0xfeed_0000_0000_0042);
        assert!(matches!(
            deferred,
            RetainedDeferred::Contention(c)
                if matches!(
                    *c,
                    carrick_kernel::dispatch::DispatchContention::OwnerMemory(_)
                )
        ));
        assert_eq!(
            out.stats.authority_refusals().unwrap(),
            vec![ForwardAuthorityRefusal::CarrierUnservedDeferred(
                DeferredForwardKind::Contention
            )]
        );
    }

    #[test]
    fn resume_retained_forward_owner_cancelled_and_unserved_control_outcomes_refuse_typed() {
        let cancelled = run_redispatched_retained_case(
            41745,
            VenueMode::Normal,
            ForwardRequest::HostReadiness(()),
            |_, ()| {
                Ok(DispatchOutcome::OwnerCancelled(
                    OwnerWaitCancellation::NativeFatal,
                ))
            },
        );
        assert!(cancelled.result.is_err());
        assert!(cancelled.completed.is_empty());
        assert!(matches!(
            cancelled.deferred,
            Some((
                0xfeed_0000_0000_0042,
                RetainedDeferred::OwnerCancelled(OwnerWaitCancellation::NativeFatal)
            ))
        ));
        assert_eq!(
            cancelled.stats.authority_refusals().unwrap(),
            vec![ForwardAuthorityRefusal::CarrierUnservedDeferred(
                DeferredForwardKind::OwnerCancelled
            )]
        );

        let zone_wait_outcome = crate::vcpu_loop::ipc_lock_park_tests::zone_futex_wait();
        let zone_wait = run_redispatched_retained_case(
            41749,
            VenueMode::Normal,
            ForwardRequest::HostReadiness(()),
            |_, ()| Ok(zone_wait_outcome),
        );
        assert!(zone_wait.result.is_err());
        assert!(zone_wait.completed.is_empty());
        assert!(matches!(
            zone_wait.deferred,
            Some((
                0xfeed_0000_0000_0042,
                RetainedDeferred::ZoneFutexWait(ref wait)
            )) if wait.guest_address.raw() == 0x71_0800
        ));
        assert_eq!(
            zone_wait.stats.authority_refusals().unwrap(),
            vec![ForwardAuthorityRefusal::CarrierUnservedDeferred(
                DeferredForwardKind::ZoneFutexWait
            )]
        );

        let control_cases: Vec<(UnservedForwardOutcomeKind, &str, DispatchOutcome)> = vec![
            (
                UnservedForwardOutcomeKind::CloneThread,
                "invariant_unserved_forward_clone_thread",
                DispatchOutcome::CloneThread {
                    flags: 0,
                    stack: 0x2000,
                    parent_tid_addr: 0,
                    child_tid_addr: 0,
                    clear_child_tid_addr: 0,
                    tls: Some(0),
                },
            ),
            (
                UnservedForwardOutcomeKind::SigReturn,
                "invariant_unserved_forward_sigreturn",
                DispatchOutcome::SigReturn,
            ),
            (
                UnservedForwardOutcomeKind::SignalThread,
                "invariant_unserved_forward_signal_thread",
                DispatchOutcome::SignalThread {
                    tid: carrick_hal::ThreadId::synthetic_for_tests(7),
                    signum: 10,
                    kernel_target: None,
                },
            ),
        ];
        for (idx, (kind, family, outcome)) in control_cases.into_iter().enumerate() {
            let out = run_redispatched_retained_case(
                41746 + idx as i32,
                VenueMode::Normal,
                ForwardRequest::HostReadiness(()),
                |_, ()| Ok(outcome),
            );
            let err = out
                .result
                .expect_err("unserved control outcome must fail closed");
            assert!(
                !err.to_string().contains("dispatch outcome is not blocking"),
                "unserved control outcome must refuse typed, not crash block_on_continuation: {err}"
            );
            assert!(
                out.completed.is_empty(),
                "refused control outcome must leave retained frame uncompleted"
            );
            assert!(out.deferred.is_none());
            assert_eq!(
                out.stats.authority_refusals().unwrap(),
                vec![ForwardAuthorityRefusal::UnservedForwardOutcome(kind)]
            );
            let (_, counts) = out.stats.snapshot().unwrap();
            assert_eq!(counts.get(family).copied(), Some(1));
        }
    }
}
