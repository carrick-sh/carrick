use super::*;
use carrick_abi::SigSet;
use carrick_kernel::dispatch::{FdWaitCompletion, WaitFds};
use carrick_kernel::kernel::continuation::test_support::bootstrap;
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

/// #2780: a member's finished call resumes it; a call that must wait
/// is a `Continuation` and fails closed; a process terminal is refused.
#[test]
fn member_crossing_splits_finished_from_waiting() {
    let finished = member(DispatchOutcome::Returned { value: 2 }, 1);
    assert!(matches!(
        finished,
        Ok(MemberCrossing::NonBlocking(ForwardDisposition::Return(2)))
    ));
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
        Ok(MemberCrossing::NonBlocking(ForwardDisposition::Refused(
            carrick_abi::LINUX_EBADF
        )))
    ));
    let waiting = member(fd_wait(), 0);
    assert!(matches!(waiting, Ok(MemberCrossing::Continuation)));
    assert!(matches!(
        waiting.and_then(MemberCrossing::settle::<()>),
        Err(ForwardAuthorityRefusal::BlockingWait)
    ));
    assert!(matches!(
        member(DispatchOutcome::Exit { code: 0 }, 231),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 231 })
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
    assert!(matches!(*outcome, DispatchOutcome::WaitOnFds { .. }));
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
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 231 })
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

/// #3631 L2b: `sched_yield` returns 0 to its caller on every carrier and
/// authority, never a park and never a refusal.
#[test]
fn neutral_scheduler_yield_returns_zero_on_every_authority() {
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
                Ok(ForwardDecision::Immediate(ForwardDisposition::Return(0)))
            ),
            "{host_context:?}: sched_yield returns 0"
        );
    }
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
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 0x3b })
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
