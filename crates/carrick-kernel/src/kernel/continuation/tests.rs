//! Unit and integration test suite for the kernel continuation model.

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use carrick_abi::{LinuxCloneFlags, SigBlockMask, SigSet, WaitSigMask};
use carrick_guest_mem::{GuestMemory, GuestVa, HostVa, SharedFutexLocation};
use carrick_hal::ThreadId;

use super::test_support::*;
use super::*;
use crate::dispatch::SharedFutexTarget;

#[test]
fn socket_waits_restart_with_sa_restart_except_timed_calls() {
    use carrick_abi::syscall::nr;
    use carrick_signal_core::wait::SocketWaitTimeout;

    for number in [
        nr::ACCEPT,
        nr::ACCEPT4,
        nr::CONNECT,
        nr::RECVFROM,
        nr::RECVMSG,
        nr::RECVMMSG,
        nr::SENDTO,
        nr::SENDMSG,
        nr::SENDMMSG,
    ] {
        assert_eq!(
            RestartClass::for_syscall(number.raw()),
            RestartClass::Never,
            "socket syscall {} must not restart without continuation timeout proof",
            number.raw()
        );
        assert_eq!(
            RestartClass::for_syscall_wait(number.raw(), SocketWaitTimeout::Untimed),
            RestartClass::RestartSyscall,
            "untimed socket syscall {} must restart after SA_RESTART",
            number.raw()
        );
        assert_eq!(
            RestartClass::for_syscall_wait(number.raw(), SocketWaitTimeout::Timed),
            RestartClass::Never,
            "timed socket syscall {} must fail with EINTR",
            number.raw()
        );
    }
    // Linux signal(7): SO_RCVTIMEO/SO_SNDTIMEO calls report EINTR (4)
    // even when the handler has SA_RESTART.
    assert_eq!(LINUX_EINTR.guest_retval(), -4);
}

#[test]
fn socket_timeout_forces_eintr_even_with_restart_action() {
    let (_kernel, context) = bootstrap(15_371);
    let generation = publish(&context, 0x705);
    for (number, timeout, arg4, expected) in [
        (
            carrick_abi::syscall::nr::RECVFROM,
            Some(Duration::from_secs(1)),
            0,
            RestartClass::Never,
        ),
        (
            carrick_abi::syscall::nr::SENDTO,
            Some(Duration::from_secs(1)),
            0,
            RestartClass::Never,
        ),
        (
            carrick_abi::syscall::nr::CONNECT,
            Some(Duration::from_secs(1)),
            0,
            RestartClass::Never,
        ),
        (
            carrick_abi::syscall::nr::READ,
            Some(Duration::from_secs(1)),
            0,
            RestartClass::Never,
        ),
        (
            carrick_abi::syscall::nr::WRITE,
            Some(Duration::from_secs(1)),
            0,
            RestartClass::Never,
        ),
        (
            carrick_abi::syscall::nr::RECVFROM,
            None,
            0,
            RestartClass::RestartSyscall,
        ),
        (
            carrick_abi::syscall::nr::RECVMMSG,
            None,
            0,
            RestartClass::RestartSyscall,
        ),
        (
            carrick_abi::syscall::nr::RECVMMSG,
            None,
            0x2000,
            RestartClass::Never,
        ),
    ] {
        let req = crate::dispatch::SyscallRequest::new(
            number.raw(),
            crate::compat::SyscallArgs::from([0, 0, 0, 0, arg4, 0]),
        );
        let capture = ContinuationCapture::new(
            &context,
            generation,
            req,
            RestartClass::for_syscall(number.raw()),
        )
        .unwrap();
        let continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout,
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd {
                    on_timeout: LINUX_EAGAIN.guest_retval(),
                },
            },
            capture,
        )
        .unwrap();
        assert_eq!(continuation.authority().restart_class(), expected);
    }
    assert_eq!(LINUX_EINTR.guest_retval(), -4);
}

#[test]
fn redispatch_resume_does_not_veto_later_signal_restart() {
    let mut resumed = ContinuationResult {
        completion: ContinuationCompletion::Redispatch,
        restart: RestartDecision::NoRestart,
        reserved_signal: None,
    };
    let effects = resumed.take_resume_effects();
    assert_eq!(effects.restart, None);
    assert!(effects.reserved_signal.is_none());
}

fn block_on_timeout<F: std::future::Future>(future: F, timeout: Duration) -> Option<F::Output> {
    struct ThreadWaker(std::thread::Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let start = Instant::now();
    let mut future = std::pin::pin!(future);
    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return Some(value);
        }
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return None;
        }
        let remaining = timeout.saturating_sub(elapsed);
        std::thread::park_timeout(remaining);
    }
}

fn await_event_timeout(
    service: &CarrierWaitService,
    token: ContinuationWakeToken,
    timeout: Duration,
) -> Option<Result<ContinuationEvent, WaitServiceError>> {
    let service = service.clone();
    block_on_timeout(async move { service.event(token).await }, timeout)
}

/// Match a direct shared futex's producer key to the word that owns it.
fn direct_shared_word_location(word: &std::sync::atomic::AtomicU32) -> SharedFutexLocation {
    let address = word as *const std::sync::atomic::AtomicU32 as usize;
    SharedFutexLocation::Direct {
        word: HostVa::new(address),
        waiter_key: address,
    }
}

fn shared_queue_key(location: SharedFutexLocation) -> carrick_thread::thread::FutexKey {
    carrick_thread::platform_futex::carrier_shared_futex_key(location)
}

fn synthetic_shared_queue_key(word: usize, waiter_key: usize) -> carrick_thread::thread::FutexKey {
    shared_queue_key(SharedFutexLocation::Direct {
        word: HostVa::new(word),
        waiter_key,
    })
}

fn write_relative_timerfd_spec(
    memory: &mut crate::dispatch::LinearMemory,
    address: u64,
    duration: Duration,
) {
    // `struct itimerspec` is two Linux `timespec`s: zero interval followed by
    // the relative initial expiration.  Keep the arm on the syscall path so
    // these continuation tests exercise timerfd_settime's notification edge.
    let mut spec = [0u8; 32];
    spec[16..24].copy_from_slice(&(duration.as_secs() as i64).to_le_bytes());
    spec[24..32].copy_from_slice(&i64::from(duration.subsec_nanos()).to_le_bytes());
    memory
        .write_bytes(address, &spec)
        .expect("write timerfd itimerspec");
}

fn timerfd_continuation_fixture(
    context: &KernelContext,
    dispatcher: &mut crate::dispatch::SyscallDispatcher,
    memory: &mut crate::dispatch::LinearMemory,
) -> (u64, DispatchOutcome) {
    let reporter = crate::compat::CompatReporter::default();
    let fd = match dispatcher
        .dispatch(
            context,
            crate::dispatch::SyscallRequest::new(
                carrick_abi::syscall::nr::TIMERFD_CREATE.raw(),
                crate::compat::SyscallArgs([
                    crate::dispatch::format_time::LINUX_CLOCK_MONOTONIC,
                    0,
                    0,
                    0,
                    0,
                    0,
                ]),
            ),
            memory,
            &reporter,
        )
        .expect("dispatch timerfd_create")
    {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("timerfd_create failed: {other:?}"),
    };
    let read = dispatcher
        .dispatch(
            context,
            crate::dispatch::SyscallRequest::new(
                carrick_abi::syscall::nr::READ.raw(),
                crate::compat::SyscallArgs([fd, 0x4000, 8, 0, 0, 0]),
            ),
            memory,
            &reporter,
        )
        .expect("dispatch timerfd read");
    (fd, read)
}

fn arm_timerfd_through_dispatcher(
    context: &KernelContext,
    dispatcher: &mut crate::dispatch::SyscallDispatcher,
    memory: &mut crate::dispatch::LinearMemory,
    fd: u64,
    duration: Duration,
) {
    const SPEC_ADDR: u64 = 0x4100;
    write_relative_timerfd_spec(memory, SPEC_ADDR, duration);
    assert_eq!(
        dispatcher
            .dispatch(
                context,
                crate::dispatch::SyscallRequest::new(
                    carrick_abi::syscall::nr::TIMERFD_SETTIME.raw(),
                    crate::compat::SyscallArgs([fd, 0, SPEC_ADDR, 0, 0, 0]),
                ),
                memory,
                &crate::compat::CompatReporter::default(),
            )
            .expect("dispatch timerfd_settime"),
        DispatchOutcome::Returned { value: 0 }
    );
}

fn complete_timerfd_continuation_after_ready(
    mut continuation: BlockedContinuation,
    mut event: ContinuationEvent,
    context: &KernelContext,
    generation: ExecutionGeneration,
    service: &CarrierWaitService,
    memory: &mut crate::dispatch::LinearMemory,
) -> DispatchOutcome {
    // A settime notification can win the race before the new deadline.  The
    // carrier must then re-plan the retained read and await the real expiry;
    // this is the same completion/re-enrollment handoff as the vCPU loop.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let completion = continuation
            .resume(event, context)
            .expect("resume timerfd continuation")
            .completion;
        let ContinuationCompletion::TimerFdRead(read) = completion else {
            panic!("timerfd continuation did not retain its read: {completion:?}");
        };
        match read.complete(context, memory) {
            crate::dispatch::format_time::TimerFdReadStep::Done(outcome) => return outcome,
            crate::dispatch::format_time::TimerFdReadStep::Wait(read) => {
                continuation = BlockedContinuation::from_dispatch_outcome(
                    DispatchOutcome::BlockingTimerFdRead(read),
                    capture(context, generation),
                )
                .expect("re-plan timerfd continuation");
                let mut registration = service.prepare_registration(&continuation);
                let token = registration.wake_token();
                service
                    .enroll(&mut registration)
                    .expect("re-enroll timerfd read");
                continuation
                    .attach_registration(registration)
                    .expect("attach re-planned timerfd registration");
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .expect("timerfd continuation missed its bounded completion deadline");
                event = await_event_timeout(service, token, remaining)
                    .expect("timerfd expiry must wake the re-planned continuation")
                    .expect("timerfd re-planned wait service event");
                assert!(
                    matches!(event, ContinuationEvent::Ready | ContinuationEvent::Timeout),
                    "timerfd re-plan produced an unrelated continuation event: {event:?}"
                );
            }
        }
    }
}

#[test]
fn carrier_wait_service_try_new_succeeds() {
    let (kernel, _) = bootstrap(15_469);
    let scheduler = Arc::new(Scheduler::new(kernel));
    assert!(CarrierWaitService::try_new(scheduler).is_ok());
}

#[test]
fn timerfd_read_continuation_waits_for_dispatcher_arm_then_completes_read() {
    let (kernel, context) = bootstrap(15_471);
    let generation = publish(&context, 0x916);
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 0x400]);
    let (fd, read) = timerfd_continuation_fixture(&context, &mut dispatcher, &mut memory);
    assert!(matches!(read, DispatchOutcome::BlockingTimerFdRead(_)));

    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(read, capture(&context, generation))
            .expect("timerfd continuation");
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll timerfd read");
    continuation
        .attach_registration(registration)
        .expect("attach timerfd registration");

    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("timerfd registration")
            .state,
        RegistrationState::Enrolled,
        "the disarmed read must be enrolled before timerfd_settime arms it"
    );

    assert!(
        await_event_timeout(&service, token, Duration::from_millis(20)).is_none(),
        "disarmed timerfd read must remain parked"
    );

    arm_timerfd_through_dispatcher(
        &context,
        &mut dispatcher,
        &mut memory,
        fd,
        Duration::from_millis(20),
    );
    let event = await_event_timeout(&service, token, Duration::from_secs(1))
        .expect("timerfd arm must wake the retained continuation")
        .expect("timerfd wait service event");
    assert!(
        matches!(event, ContinuationEvent::Ready | ContinuationEvent::Timeout),
        "timerfd arm produced an unrelated continuation event: {event:?}"
    );

    assert_eq!(
        complete_timerfd_continuation_after_ready(
            continuation,
            event,
            &context,
            generation,
            &service,
            &mut memory,
        ),
        DispatchOutcome::Returned { value: 8 }
    );
    assert_eq!(
        u64::from_le_bytes(
            memory
                .read_bytes(0x4000, 8)
                .expect("read timerfd expiration bytes")
                .try_into()
                .expect("timerfd expiration width")
        ),
        1,
        "the resumed read must copy one timer expiration"
    );
}

#[test]
fn timerfd_rearm_wakes_retained_read_before_old_deadline() {
    let clock = Arc::new(crate::kernel::ClockDomain::deterministic(
        std::time::UNIX_EPOCH,
    ));
    // An untimed participant prevents auto-advance; only this test moves time.
    let clock_holder = clock.enroll_waiter(None);
    let container =
        Arc::new(crate::kernel::Container::for_reference_model().with_clock(Arc::clone(&clock)));
    let input = crate::kernel::RootBootstrap::for_reference_model(
        15_472,
        ThreadId::synthetic_for_tests(15_472),
        "controlled timerfd rearm".into(),
    )
    .unwrap()
    .with_container(container);
    let (kernel, context) = Kernel::bootstrap_root(input).unwrap();
    let generation = publish(&context, 0x917);
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 0x400]);
    let reporter = crate::compat::CompatReporter::default();
    let fd = match dispatcher
        .dispatch(
            &context,
            crate::dispatch::SyscallRequest::new(
                carrick_abi::syscall::nr::TIMERFD_CREATE.raw(),
                crate::compat::SyscallArgs([
                    crate::dispatch::format_time::LINUX_CLOCK_MONOTONIC,
                    0,
                    0,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("dispatch timerfd_create")
    {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("timerfd_create failed: {other:?}"),
    };
    arm_timerfd_through_dispatcher(
        &context,
        &mut dispatcher,
        &mut memory,
        fd,
        Duration::from_secs(2),
    );
    let read = dispatcher
        .dispatch(
            &context,
            crate::dispatch::SyscallRequest::new(
                carrick_abi::syscall::nr::READ.raw(),
                crate::compat::SyscallArgs([fd, 0x4000, 8, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("dispatch timerfd read");
    assert!(matches!(read, DispatchOutcome::BlockingTimerFdRead(_)));

    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(read, capture(&context, generation))
            .expect("timerfd continuation");
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll timerfd read");
    continuation
        .attach_registration(registration)
        .expect("attach timerfd registration");

    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("timerfd registration")
            .state,
        RegistrationState::Enrolled,
        "the long timer must be enrolled before it is replaced"
    );

    arm_timerfd_through_dispatcher(
        &context,
        &mut dispatcher,
        &mut memory,
        fd,
        Duration::from_millis(20),
    );
    let event = await_event_timeout(&service, token, Duration::from_secs(30))
        .expect("timerfd rearm must wake the retained continuation")
        .expect("timerfd wait service event");
    assert!(
        matches!(event, ContinuationEvent::Ready | ContinuationEvent::Timeout),
        "timerfd rearm produced an unrelated continuation event: {event:?}"
    );
    let completion = continuation
        .resume(event, &context)
        .expect("resume changed timer")
        .completion;
    let ContinuationCompletion::TimerFdRead(read) = completion else {
        panic!("retained read")
    };
    let crate::dispatch::format_time::TimerFdReadStep::Wait(read) =
        read.complete(&context, &mut memory)
    else {
        panic!("new deadline must still be held")
    };
    assert_eq!(
        read.plan().virtual_due,
        Some(Duration::from_millis(20)),
        "retained read must replace its two-second deadline"
    );
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingTimerFdRead(read),
        capture(&context, generation),
    )
    .unwrap();
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).unwrap();
    continuation.attach_registration(registration).unwrap();
    assert_eq!(clock.monotonic_now(), Duration::ZERO);
    clock.advance(Duration::from_millis(20)).unwrap();
    let event = await_event_timeout(&service, token, Duration::from_secs(30))
        .expect("controlled expiry watchdog")
        .unwrap();
    assert_eq!(
        complete_timerfd_continuation_after_ready(
            continuation,
            event,
            &context,
            generation,
            &service,
            &mut memory,
        ),
        DispatchOutcome::Returned { value: 8 }
    );
    assert_eq!(
        clock.monotonic_now(),
        Duration::from_millis(20),
        "old deadline remains unexpired"
    );
    clock.remove_waiter(clock_holder);
    assert_eq!(
        u64::from_le_bytes(
            memory
                .read_bytes(0x4000, 8)
                .expect("read timerfd expiration bytes")
                .try_into()
                .expect("timerfd expiration width")
        ),
        1
    );
}

#[test]
fn enrollment_samples_signal_pending_before_continuation_capture() {
    let (kernel, context) = bootstrap(15_470);
    let generation = publish(&context, 0x915);
    let signal = crate::kernel::LinuxSignal::for_signal_number(crate::linux_abi::LINUX_SIGKILL)
        .expect("SIGKILL");

    // Reproduce the procladder last-child race: the parent posts SIGKILL
    // before this child reaches pause(2), so continuation capture observes
    // the already-advanced task-wake generation. Subscription alone cannot
    // report that older edge; enrollment must sample authoritative pending
    // signal state after installing every producer subscription.
    context
        .signal_authority()
        .enqueue_task_standard(signal, None);
    context.task().wake();

    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("pause-shaped continuation");
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll continuation with preexisting SIGKILL");

    let state = service.inner.state.lock();
    let entry = state
        .entries
        .get(&token.continuation)
        .expect("live continuation registration");
    assert_eq!(entry.state, RegistrationState::Ready);
    assert_eq!(
        entry
            .event
            .as_ref()
            .and_then(ContinuationEvent::reserved_signal)
            .map(ReservedSignal::signum),
        Some(crate::linux_abi::LINUX_SIGKILL),
        "preexisting fatal signal must prevent the child from parking"
    );
}

use crate::compat::SyscallArgs;
use crate::dispatch::{BlockingWrite, DispatchOutcome, SyscallRequest, WaitFds};
use crate::kernel::objects::{BlockedReason, ExecutionGeneration, ThreadExecutionState};
use crate::kernel::{ClonePlan, KernelContext, Scheduler};
use crate::thread::FutexTable;

fn pipe_pair() -> [RawFd; 2] {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    fds
}

fn close_pair(fds: [RawFd; 2]) {
    for fd in fds {
        unsafe { libc::close(fd) };
    }
}

fn install_test_fd_authority(
    context: &KernelContext,
    guest_fd: i32,
) -> crate::kernel::objects::FileSlotAuthority {
    let files = context.resources().files();
    let number = crate::kernel::FileSlotNumber::for_open_fd(guest_fd).expect("test guest fd");
    let ids = crate::kernel::ObjectIdRegistry::new();
    files.install(
        number,
        Arc::new(crate::kernel::FileDescription::regular(
            ids.file_description_id().expect("test description"),
        )),
        false,
    );
    files
        .capture_slot_authority(number)
        .expect("test slot authority")
}

fn outcome_for(
    family: ContinuationFamily,
    tid: ThreadId,
    context: &KernelContext,
) -> DispatchOutcome {
    match family {
        ContinuationFamily::FutexWait => DispatchOutcome::FutexWait {
            wait: FutexTable::new().prepare_wait(0x1000),
            timeout: Some(Duration::from_secs(2)),
        },
        ContinuationFamily::FutexWaitv => DispatchOutcome::FutexWaitv {
            wait: FutexTable::new().prepare_wait(0x2000),
            timeout: Some(Duration::from_secs(3)),
            index: 4,
        },
        ContinuationFamily::SharedFutexWait => DispatchOutcome::SharedFutexWait {
            target: SharedFutexTarget {
                location: SharedFutexLocation::Direct {
                    word: HostVa::new(0x3000),
                    waiter_key: 31,
                },
                waiter_key: 31,
            },
            generation: context
                .kernel()
                .shared_futex()
                .table()
                .prepare_wait(synthetic_shared_queue_key(0x3000, 31)),
            value: 7,
            timeout: Some(Duration::from_secs(4)),
        },
        ContinuationFamily::SharedFutexWaitv => DispatchOutcome::SharedFutexWaitv {
            target: SharedFutexTarget {
                location: SharedFutexLocation::Direct {
                    word: HostVa::new(0x4000),
                    waiter_key: 41,
                },
                waiter_key: 41,
            },
            generation: context
                .kernel()
                .shared_futex()
                .table()
                .prepare_wait(synthetic_shared_queue_key(0x4000, 41)),
            value: 8,
            timeout: Some(Duration::from_secs(5)),
            index: 9,
        },
        ContinuationFamily::WaitOnSharedWord => DispatchOutcome::WaitOnSharedWord {
            location: SharedFutexLocation::Direct {
                word: HostVa::new(0x5000),
                waiter_key: 51,
            },
            waiter_key: 51,
            generation: context
                .kernel()
                .shared_futex()
                .table()
                .prepare_wait(synthetic_shared_queue_key(0x5000, 51)),
            value: 10,
            sysv: None,
        },
        ContinuationFamily::WaitOnFds => DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: Some(Duration::from_secs(6)),
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: -11 },
        },
        ContinuationFamily::WaitOnFdsSelect => DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: Some(Duration::from_secs(7)),
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Select {
                clear_on_timeout: vec![(0x7000, 16), (0x7100, 8)],
            },
        },
        ContinuationFamily::WaitOnPollFds => DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: Some(Duration::from_secs(8)),
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Poll { on_timeout: 0 },
        },
        ContinuationFamily::BlockingWrite => {
            let fds = pipe_pair();
            let write = BlockingWrite::for_tests(fds[1], vec![1, 2, 3, 4], 2, tid, true)
                .expect("pinned partial write");
            close_pair(fds);
            DispatchOutcome::BlockingWrite(write)
        }
        ContinuationFamily::BlockingOpen => {
            let (read_fd, token) =
                crate::dispatch::fifo_beacon::ParkedOpenerToken::new_writer((1, 9999))
                    .expect("writer token");
            let ids = crate::kernel::ObjectIdRegistry::new();
            let table = Arc::new(crate::kernel::objects::FileTable::new(
                ids.file_table_id().expect("table id"),
            ));
            let reservation = table.reserve_slot_at_or_above(0, 1024).expect("reserve");
            let open = crate::dispatch::retained_open::BlockingOpen::new_fifo_writer(
                reservation,
                (1, 9999),
                "/tmp/fifo_test".to_owned(),
                carrick_abi::LINUX_O_WRONLY,
                1,
                token,
                read_fd,
            );
            DispatchOutcome::BlockingOpen(open)
        }
        ContinuationFamily::TimerFdRead => DispatchOutcome::BlockingTimerFdRead(
            crate::dispatch::format_time::timerfd_read_for_continuation_test(),
        ),
        ContinuationFamily::Semop => {
            DispatchOutcome::BlockingSemop(crate::dispatch::blocking_semop_for_continuation_test())
        }
        ContinuationFamily::Mqueue => DispatchOutcome::BlockingMqueue(
            crate::dispatch::blocking_mqueue_for_continuation_test(tid),
        ),
        ContinuationFamily::FdWait => {
            let wait = match crate::dispatch::fd_wait::BlockingFdWait::new(
                crate::dispatch::fd_wait::BlockingFdWaitKind::Poll {
                    entries: Vec::new(),
                },
                None,
                WaitFds::empty(),
            ) {
                Ok(wait) => wait,
                Err(errno) => panic!("empty retained fd wait must admit: errno {errno:?}"),
            };
            DispatchOutcome::BlockingFdWait {
                wait,
                sig_mask: WaitSigMask::NONE,
            }
        }
        ContinuationFamily::BlockingRecordLock => {
            let contention = crate::dispatch::RecordLockContentionFixture::new();
            DispatchOutcome::BlockingRecordLock(contention.waiter(tid, 1))
        }
        ContinuationFamily::WaitOnHvpatchChild => DispatchOutcome::WaitOnHvpatchChild {
            target: None,
            sig_mask: WaitSigMask::NONE,
            precheck: crate::kernel::ChildWaitPrecheck::unsampled(),
        },
        ContinuationFamily::WaitOnSignals => DispatchOutcome::WaitOnSignals {
            wait_set: SigSet::from_raw(0x55),
            block_mask: SigBlockMask::blocking_all_of(SigSet::from_raw(0xaa)),
            timeout: Some(Duration::from_secs(9)),
        },
        ContinuationFamily::WaitOnSleep => DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(10),
            remaining: Some(crate::dispatch::GuestPtr(0x9000)),
        },
        ContinuationFamily::VforkParent => {
            panic!("vfork continuation is constructed from the published Kernel relationship")
        }
        ContinuationFamily::PtraceStopSettle => {
            panic!("a ptrace settlement wait names an exact tracee and tracer precheck")
        }
        ContinuationFamily::ZoneFutexWait | ContinuationFamily::KillableOwnerZone => {
            panic!("a zone futex wait is constructed from the zone record it parked in")
        }
    }
}

#[test]
fn continuation_family_event_codes_are_stable_unique_and_nonzero() {
    let mut families = DISPATCH_FAMILIES.to_vec();
    families.push(ContinuationFamily::VforkParent);
    families.push(ContinuationFamily::ZoneFutexWait);
    families.push(ContinuationFamily::KillableOwnerZone);
    families.push(ContinuationFamily::PtraceStopSettle);
    let mut codes = families
        .into_iter()
        .map(ContinuationFamily::event_code)
        .collect::<Vec<_>>();
    assert!(codes.iter().all(|code| *code != 0));
    codes.sort_unstable();
    codes.dedup();
    // 12 and 13 are RETIRED, not reusable: they named the host-pid
    // `WaitOnProcExit`/`WaitOnProcState` families of the 1:1 native lane. A
    // core or LLDB snapshot taken before that lane went away still decodes
    // them, so the range has permanent holes rather than renumbering.
    assert_eq!(
        codes,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24
        ]
    );
}

fn assert_send_static<T: Send + 'static>(_: &T) {}

#[test]
fn exhaustive_real_dispatch_shapes_become_owned_send_static_continuations() {
    let (kernel, context) = bootstrap(15_000);
    let generation = publish(&context, 0x100);
    let now = Instant::now();
    for family in DISPATCH_FAMILIES {
        let continuation = BlockedContinuation::from_dispatch_outcome(
            outcome_for(family, context.thread().registry_id(), &context),
            capture(&context, generation),
        )
        .expect("blocking outcome must convert");
        assert_eq!(continuation.family(), family);
        assert_send_static(&continuation);
        let authority = continuation.authority();
        assert_eq!(authority.thread(), context.thread().key());
        assert_eq!(authority.execution_generation(), generation);
        assert_eq!(authority.mm(), context.shared().mm().id());
        assert_eq!(
            authority.asid_generation(),
            context.shared().mm().id().raw()
        );
        assert_eq!(authority.syscall().unwrap().request(), request(73));
        assert_eq!(authority.restart_class(), RestartClass::RestartSyscall);
        let masks = continuation.signal_masks();
        assert_eq!(masks.persistent(), SigSet::EMPTY);
        assert_eq!(masks.restore_after_signal(), None);
        assert_eq!(
            masks.temporary().is_some(),
            matches!(
                family,
                ContinuationFamily::WaitOnFds
                    | ContinuationFamily::WaitOnFdsSelect
                    | ContinuationFamily::WaitOnPollFds
                    | ContinuationFamily::BlockingWrite
                    | ContinuationFamily::BlockingOpen
                    | ContinuationFamily::TimerFdRead
                    | ContinuationFamily::Semop
                    | ContinuationFamily::Mqueue
                    | ContinuationFamily::FdWait
                    | ContinuationFamily::BlockingRecordLock
                    | ContinuationFamily::WaitOnHvpatchChild
                    | ContinuationFamily::WaitOnSignals
            )
        );
        if let Some(deadline) = continuation.deadline() {
            assert!(deadline >= now, "deadline must be absolute monotonic time");
        }
        for range in continuation.guest_outputs() {
            assert_eq!(range.mm(), context.shared().mm().id());
            assert_eq!(range.asid_generation(), context.shared().mm().id().raw());
            assert!(!range.is_empty());
        }
    }
    drop(kernel);
}

#[test]
fn vfork_parent_owns_exact_parent_child_relationship_and_release_token() {
    let (kernel, context) = bootstrap(15_010);
    let generation = publish(&context, 0x200);
    let plan =
        ClonePlan::from_flags(LinuxCloneFlags::VFORK | LinuxCloneFlags::VM).expect("vfork plan");
    let published = kernel
        .reserve_fork(&context, plan, "continuation vfork".to_owned(), None)
        .expect("reserve vfork")
        .prepare_reference(ThreadId::synthetic_for_tests(15_011))
        .expect("prepare vfork")
        .commit()
        .expect("publish vfork");
    let (child, wait) = published.into_parts().expect("start child");
    let wait = wait.expect("vfork parent wait");
    let current = context
        .task_binding()
        .capture(context.thread().key().tid)
        .expect("recapture parent after vfork publication");
    let continuation = BlockedContinuation::from_vfork_parent(
        capture(&current, generation),
        child.task().key(),
        wait.clone(),
    )
    .expect("owned vfork wait");
    assert_eq!(continuation.family(), ContinuationFamily::VforkParent);
    assert_eq!(continuation.vfork_child(), Some(child.task().key()));
    assert_send_static(&continuation);
    assert!(matches!(
        continuation.resume(ContinuationEvent::Ready, &current),
        Err(ContinuationResumeError::PrematureVforkRelease)
    ));

    let probe = Arc::new(AtomicUsize::new(0));
    let make = || {
        let mut continuation = BlockedContinuation::from_vfork_parent(
            capture(&current, generation),
            child.task().key(),
            wait.clone(),
        )
        .expect("repeat owned vfork wait");
        continuation.install_cleanup_probe(Arc::clone(&probe));
        continuation
    };
    let mut specimens = std::iter::repeat_with(make).take(6).collect::<Vec<_>>();

    kernel
        .exit_task(
            child.task().key().id,
            crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
            None,
        )
        .expect("publish exact vfork child release");
    let fresh = context
        .task_binding()
        .capture(context.thread().key().tid)
        .expect("recapture parent after exact vfork release");
    let ready = specimens
        .remove(0)
        .resume(ContinuationEvent::Ready, &fresh)
        .expect("vfork release result");
    assert_eq!(
        ready.completion,
        ContinuationCompletion::Return(i64::from(child.task().key().id.raw()))
    );
    for cause in [
        CancellationCause::Exec,
        CancellationCause::ThreadExit,
        CancellationCause::ProcessExit,
        CancellationCause::Quiesce,
    ] {
        assert_eq!(specimens.remove(0).cancel(cause).cleanup_count(), 1);
    }
    drop(specimens.pop().expect("drop specimen"));
    assert_eq!(probe.load(Ordering::SeqCst), 6);
}

/// A child wait resolves in the kernel-graph domain and nowhere else. The
/// `DispatchOutcome::WaitOnProcExit`/`WaitOnProcState` shapes that carried a
/// Darwin pid into this builder (and the `HostProcessWaitOnHvpatch` rejection
/// that guarded against them) went away with the retired 1:1 native lane, so
/// the type can no longer spell a host-pid child wait at all; what is left to
/// pin is that `ChildSelector` only ever names a `TaskKey`.
#[test]
fn hvpatch_resolves_child_selectors_in_kernel_domain() {
    let (_kernel, context) = bootstrap(15_020);
    let generation = publish(&context, 0x300);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnHvpatchChild {
            target: None,
            sig_mask: WaitSigMask::NONE,
            precheck: crate::kernel::ChildWaitPrecheck::unsampled(),
        },
        capture(&context, generation),
    )
    .expect("kernel child selector");
    assert_eq!(
        continuation.child_selector(),
        Some(ChildSelector::AnyChildOf(context.task().key()))
    );
}

#[test]
fn hvpatch_child_selector_survives_unpublished_terminal_clear() {
    let (kernel, context) = bootstrap(15_425);
    let generation = publish(&context, 0x710);
    let child = kernel
        .fork_task(
            &context,
            crate::kernel::ClonePlan::from_flags(LinuxCloneFlags::empty()).unwrap(),
            ThreadId::synthetic_for_tests(15_426),
            "unpublished child clear".into(),
            None,
        )
        .unwrap();
    let retired = kernel
        .prepare_task_exit_key(
            child.task().key(),
            crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
            None,
        )
        .unwrap()
        .retire_notifying(|_| {})
        .unwrap();
    let wait = kernel.wait_child(
        context.task().key().id,
        Some(child.task().key().id),
        crate::kernel::WaitMode::Observe,
    );
    let continuation = match wait {
        Ok(crate::kernel::WaitOutcome::StillRunning(precheck)) => {
            BlockedContinuation::from_dispatch_outcome(
                DispatchOutcome::WaitOnHvpatchChild {
                    target: Some(child.task().key().id.raw()),
                    sig_mask: WaitSigMask::NONE,
                    precheck,
                },
                capture(&context, generation),
            )
        }
        other => {
            retired.publish().unwrap();
            panic!("unpublished child must stay waitable: {other:?}");
        }
    };
    retired.publish().unwrap();
    let continuation = continuation.expect("staged child keeps exact selector through enrollment");
    assert_eq!(
        continuation.child_selector(),
        Some(ChildSelector::Exact(child.task().key()))
    );
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).unwrap();
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .unwrap()
            .state,
        RegistrationState::Ready
    );
}

#[test]
fn hvpatch_child_enrollment_requires_a_real_task_event() {
    let (kernel, context) = bootstrap(15_021);
    let generation = publish(&context, 0x301);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnHvpatchChild {
            target: None,
            sig_mask: WaitSigMask::NONE,
            precheck: crate::kernel::ChildWaitPrecheck::unsampled(),
        },
        capture(&context, generation),
    )
    .expect("kernel child continuation");
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll quiet child wait");

    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("live child registration")
            .state,
        RegistrationState::Enrolled,
        "enrollment polling must not manufacture child readiness"
    );

    assert!(
        !service.publish_host_signal(),
        "a host signal without this task's wake must not redispatch wait4"
    );
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("quiet child registration")
            .state,
        RegistrationState::Enrolled,
        "host signal publication is a state sample, not a child-wake edge"
    );

    assert!(kernel.publish_task_event_and_wake(context.task().key(), || true));
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("woken child registration")
            .state,
        RegistrationState::Ready,
        "a real task event must redispatch the child wait"
    );
}

#[test]
fn diagnostic_names_the_wait_and_whether_a_producer_can_still_reach_it() {
    let (kernel, context) = bootstrap(15_120);
    let generation = publish(&context, 0x360);
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnHvpatchChild {
            target: None,
            sig_mask: WaitSigMask::NONE,
            precheck: crate::kernel::ChildWaitPrecheck::unsampled(),
        },
        capture(&context, generation),
    )
    .expect("kernel child continuation");
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll child wait");
    continuation
        .attach_registration(registration)
        .expect("bind registration");

    let enrolled = continuation.diagnostic();
    assert_eq!(enrolled.id, continuation.id().raw());
    assert_eq!(enrolled.family, "wait-on-hvpatch-child");
    assert!(
        enrolled.detail.starts_with("process any-child-of="),
        "detail must name the child selector, got {}",
        enrolled.detail
    );
    let bound = enrolled.registration.expect("registration diagnostic");
    assert_eq!(bound.state, "enrolled");
    assert!(bound.service_alive);
    assert_eq!(bound.event, None);
    assert_eq!(bound.continuation, token.continuation.raw());

    // A wake the thread has not consumed yet reads `ready`: the producer
    // fired and the scheduler owes the thread a redispatch. That is a
    // different bug from "nothing can wake it", so the two must not
    // render the same.
    assert!(kernel.publish_task_event_and_wake(context.task().key(), || true));
    assert_eq!(
        continuation
            .diagnostic()
            .registration
            .expect("registration diagnostic")
            .state,
        "ready"
    );
    assert_eq!(
        continuation
            .diagnostic()
            .registration
            .expect("registration diagnostic")
            .event,
        Some("ready")
    );

    // Once the service forgets the entry, nothing can publish into it.
    // This is the lost-wake signature a wedge snapshot has to be able to
    // state on its own.
    service
        .inner
        .state
        .lock()
        .entries
        .remove(&token.continuation);
    assert_eq!(
        continuation
            .diagnostic()
            .registration
            .expect("registration diagnostic")
            .state,
        "absent"
    );
}

/// A child that exits AFTER the wait scan found nothing but BEFORE the
/// continuation is captured must still wake the parent.
///
/// This is the `go build` wedge: the exit's producer edge is published
/// while the syscall is still returning `StillRunning`, the capture then
/// re-reads the parent's wake generation and sees the post-edge value,
/// and `subscribe_wake` enrols past the only edge that will ever fire.
/// The snapshot signature is a zombie child, an `enrolled` parent wait
/// with `event: None`, and `observed_wake == current_wake`
/// (`target/perf/wedges/ohw-r2c-32079`).
///
/// Red-first receipt: build the continuation from a precheck sampled
/// AFTER the edge (`ChildWaitPrecheck::unsampled()` is not enough —
/// use the post-edge generation) and this assertion fails, which is the
/// behaviour every capture-time reading had.
#[test]
fn child_wait_enrolled_after_the_exit_edge_still_sees_it() {
    let (kernel, context) = bootstrap(15_121);
    let generation = publish(&context, 0x361);

    // What the wait scan observed: no child reapable, parent at this
    // wake generation.
    let precheck = crate::kernel::ChildWaitPrecheck::for_test(context.task().wake_generation());

    // The child exits here — after the scan, before the capture — and its
    // terminal path publishes the parent's wake edge.
    // Returns false: no listener is enrolled yet — which is exactly the
    // problem. The generation still moves.
    let _ = context.task().publish_wake_subscriptions();
    assert_ne!(
        context.task().wake_generation(),
        precheck.wake_generation(),
        "the simulated exit must actually move the parent's generation"
    );

    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnHvpatchChild {
            target: None,
            sig_mask: WaitSigMask::NONE,
            precheck,
        },
        capture(&context, generation),
    )
    .expect("kernel child continuation");
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll child wait");

    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("child registration")
            .state,
        RegistrationState::Ready,
        "an exit edge published between the child scan and the capture must \
         still make the wait ready; enrolling past it parks the parent forever"
    );
}

/// A tracee that settles AFTER the ptrace admission found its stop unsettled
/// but BEFORE the request's continuation is captured must still wake it.
/// The settlement edge publishes `settled` and then wakes the tracer, so the
/// continuation has to enroll at the generation the admission sampled —
/// enrolling at the capture's re-reading would subscribe past the only edge.
#[test]
fn ptrace_settle_wait_enrolled_after_the_settle_edge_still_sees_it() {
    let (kernel, context) = bootstrap(15_122);
    let generation = publish(&context, 0x362);
    let precheck =
        crate::kernel::objects::PtraceSettlePrecheck::for_test(context.task().wake_generation());
    // The tracee settles here and wakes its tracer; nothing is enrolled yet.
    let _ = context.task().publish_wake_subscriptions();
    assert_ne!(context.task().wake_generation(), precheck.wake_generation());

    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnPtraceStopSettle {
            tracee: context.task().key(),
            precheck,
        },
        capture(&context, generation),
    )
    .expect("ptrace settle continuation");
    assert_eq!(continuation.family(), ContinuationFamily::PtraceStopSettle);
    assert_eq!(
        continuation.signal_masks().temporary(),
        None,
        "the settle wait is killable-only and installs no temporary mask"
    );
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll ptrace settle wait");
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("ptrace settle registration")
            .state,
        RegistrationState::Ready,
        "a settle edge published between admission and capture must make the wait ready"
    );
}

#[test]
fn futex_wait_ignores_unrelated_task_event_until_generation_changes() {
    let (kernel, context) = bootstrap(15_022);
    let generation = publish(&context, 0x302);
    let futex = Arc::new(FutexTable::new());
    let address = 0xcafe;
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::FutexWait {
            wait: futex.prepare_wait(address),
            timeout: None,
        },
        capture(&context, generation),
    )
    .expect("futex continuation");
    continuation.bind_product_futex(&futex);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll futex wait");

    assert!(kernel.publish_task_event_and_wake(context.task().key(), || true));
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation())
            .expect("futex registration after unrelated task event")
            .state,
        RegistrationState::Enrolled,
        "an unrelated task event must not manufacture futex readiness",
    );

    assert_eq!(futex.wake(address, 1), 1);
    assert_eq!(
        await_event(&service, token).expect("exact futex generation wake"),
        ContinuationEvent::Ready,
    );
}

#[test]
fn ready_futex_registration_accepts_exact_terminal_cancellation() {
    let (kernel, context) = bootstrap(15_023);
    let generation = publish(&context, 0x303);
    let futex = Arc::new(FutexTable::new());
    let address = 0xcaff;
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::FutexWait {
            wait: futex.prepare_wait(address),
            timeout: None,
        },
        capture(&context, generation),
    )
    .expect("futex continuation");
    continuation.bind_product_futex(&futex);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service
        .enroll(&mut registration)
        .expect("enroll futex wait");

    assert_eq!(futex.wake(address, 1), 1);
    assert_eq!(
        service.inner.state.lock().entries[&token.continuation()].state,
        RegistrationState::Ready,
        "the real futex wake must reach Ready before cancellation",
    );
    service
        .cancel_registration_with_cause(registration, CancellationCause::ProcessExit)
        .expect("Ready is still cancellable before resume admission");
    assert_eq!(
        await_event(&service, token),
        Err(WaitServiceError::Cancelled(CancellationCause::ProcessExit)),
    );
    assert!(!service.publish_ready(token).accepted());
}

struct RaceFixture {
    scheduler: Arc<Scheduler>,
    service: Arc<CarrierWaitService>,
    context: KernelContext,
    executor: crate::kernel::ExecutorRegistration,
    running: crate::kernel::RunnableThread,
    continuation: BlockedContinuation,
    registration: ContinuationRegistration,
}

fn race_fixture(pid: i32) -> RaceFixture {
    let (kernel, context) = bootstrap(pid);
    let generation = publish(&context, pid as u64);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(30),
            remaining: Some(crate::dispatch::GuestPtr(0xa000)),
        },
        capture(&context, generation),
    )
    .expect("continuation");
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let executor = scheduler
        .register_executor(Arc::new(TestKick::default()))
        .expect("executor");
    scheduler
        .make_runnable(context.thread().key())
        .expect("queue root");
    let running = scheduler.take(&executor).expect("claim root");
    let service = Arc::new(CarrierWaitService::new(Arc::clone(&scheduler)));
    let registration = service.prepare_registration(&continuation);
    RaceFixture {
        scheduler,
        service,
        context,
        executor,
        running,
        continuation,
        registration,
    }
}

fn control_quantum_fixture(
    pid: i32,
    family: ContinuationFamily,
) -> (RaceFixture, Option<Arc<FutexTable>>) {
    let (kernel, context) = bootstrap(pid);
    let generation = publish(&context, pid as u64);
    let mut futex = None;
    let outcome = match family {
        ContinuationFamily::WaitOnSleep => DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(30),
            remaining: Some(crate::dispatch::GuestPtr(0xa000)),
        },
        ContinuationFamily::WaitOnPollFds => DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: Some(Duration::from_secs(30)),
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Poll { on_timeout: 0 },
        },
        ContinuationFamily::FutexWait => {
            let table = Arc::new(FutexTable::new());
            let outcome = DispatchOutcome::FutexWait {
                wait: table.prepare_wait(0xcafe),
                timeout: Some(Duration::from_secs(30)),
            };
            futex = Some(table);
            outcome
        }
        other => panic!("unsupported control-quantum fixture {other:?}"),
    };
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("control-quantum continuation");
    if let Some(table) = futex.as_ref() {
        continuation.bind_product_futex(table);
    }
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let executor = scheduler
        .register_executor(Arc::new(TestKick::default()))
        .expect("executor");
    scheduler
        .make_runnable(context.thread().key())
        .expect("queue root");
    let running = scheduler.take(&executor).expect("claim root");
    let service = Arc::new(CarrierWaitService::new(Arc::clone(&scheduler)));
    let registration = service.prepare_registration(&continuation);
    (
        RaceFixture {
            scheduler,
            service,
            context,
            executor,
            running,
            continuation,
            registration,
        },
        futex,
    )
}

#[test]
fn control_quantum_preserves_sleep_poll_and_futex_until_real_readiness() {
    for (offset, family) in [
        ContinuationFamily::WaitOnSleep,
        ContinuationFamily::WaitOnPollFds,
        ContinuationFamily::FutexWait,
    ]
    .into_iter()
    .enumerate()
    {
        let (mut fixture, futex) = control_quantum_fixture(15_140 + offset as i32, family);
        fixture
            .scheduler
            .begin_switch_out(&fixture.running)
            .expect("switch out");
        fixture
            .service
            .enroll(&mut fixture.registration)
            .expect("enroll");
        let expected_id = fixture.continuation.id();
        let expected_deadline = fixture.continuation.deadline();
        fixture
            .scheduler
            .settle_blocked_continuation(
                fixture.running,
                fixture.continuation,
                fixture.registration,
            )
            .expect("park original continuation");

        assert_eq!(
            fixture
                .scheduler
                .wake_control(fixture.context.thread().key())
                .expect("control wake"),
            crate::kernel::WakeDisposition::Queued
        );
        let running = fixture
            .scheduler
            .take(&fixture.executor)
            .expect("claim control quantum");
        let preserved = running
            .lease()
            .blocked_continuation()
            .expect("preserved continuation");
        assert_eq!(preserved.family(), family);
        assert_eq!(preserved.id(), expected_id);
        assert_eq!(preserved.deadline(), expected_deadline);
        assert!(
            preserved.ready_event().is_err(),
            "control work fabricated {family:?} readiness"
        );
        let quantum = fixture
            .context
            .thread()
            .finish_scheduler_control_quantum(fixture.context.thread().key())
            .expect("finish control quantum");
        assert_eq!(quantum.blocked_reason, Some(BlockedReason::HostWait));
        fixture
            .scheduler
            .settle_blocked(running, quantum.blocked_reason.expect("blocked reason"))
            .expect("repark exact continuation");

        if let Some(table) = futex.as_ref() {
            // A futex wait resumes with `Return(0)`, which asserts a
            // counted `FUTEX_WAKE`; a generic scheduler wake is not one.
            assert_eq!(
                fixture
                    .scheduler
                    .wake(fixture.context.thread().key())
                    .expect("generic wake of parked futex waiter"),
                crate::kernel::WakeDisposition::Pending
            );
            assert_eq!(table.wake(0xcafe, 1), 1, "exact futex producer");
        } else {
            assert_eq!(
                fixture
                    .scheduler
                    .wake(fixture.context.thread().key())
                    .expect("real producer wake"),
                crate::kernel::WakeDisposition::Queued
            );
        }
        let ready = fixture
            .scheduler
            .try_take(&fixture.executor)
            .expect("claim real readiness")
            .unwrap_or_else(|| panic!("real {family:?} readiness was not queued"));
        let resumed = ready
            .lease()
            .blocked_continuation()
            .expect("ready continuation");
        assert_eq!(resumed.id(), expected_id);
        assert_eq!(resumed.deadline(), expected_deadline);
        assert_eq!(
            resumed.ready_event().expect("real readiness event"),
            ContinuationEvent::Ready
        );
        fixture
            .scheduler
            .settle_exited(ready)
            .expect("retire fixture");
    }
}

#[test]
fn prepared_futex_registration_enrols_after_handoff_and_cancel_wakes_without_release() {
    let (fixture, futex) = control_quantum_fixture(15_144, ContinuationFamily::FutexWait);
    let futex = futex.expect("futex source");
    let token = fixture.registration.wake_token();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("prepared registration must hand off before it enrols");

    assert_eq!(
        fixture.service.inner.state.lock().entries[&token.continuation()].state,
        RegistrationState::Enrolled,
    );
    assert!(
        fixture
            .scheduler
            .binding_for_thread(fixture.context.thread().key())
            .is_none()
    );
    assert_eq!(fixture.scheduler.queued_len(), 0);
    let cancel_wake = fixture.service.observe_next_cancel_wake();
    assert!(
        fixture
            .service
            .inner
            .cancel_exact(token, CancellationCause::ProcessExit),
    );
    cancel_wake.wait();
    assert_eq!(
        fixture.scheduler.queued_len(),
        1,
        "cancel must schedule settlement"
    );
    assert_eq!(
        await_event(&fixture.service, token),
        Err(WaitServiceError::Cancelled(CancellationCause::ProcessExit)),
    );
    assert_eq!(
        futex.wake(0xcafe, 1),
        0,
        "cancel detached the held futex waiter"
    );
}

fn start_live_wait_peer(fixture: &RaceFixture, tid: i32) -> KernelContext {
    let kernel = Arc::clone(fixture.scheduler.kernel());
    let plan = crate::kernel::ClonePlan::from_flags(
        LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
    )
    .expect("thread clone plan");
    let peer = kernel
        .reserve_thread_clone(&fixture.context, plan, None)
        .expect("reserve peer")
        .prepare(ThreadId::synthetic_for_tests(tid))
        .expect("prepare peer")
        .commit()
        .expect("publish peer")
        .start_thread()
        .expect("start peer")
        .into_context();
    publish(&peer, 0x3145);
    fixture
        .scheduler
        .make_runnable(peer.thread().key())
        .expect("queue peer");
    peer
}

#[test]
fn futex_release_before_enrol_waits_for_probe_while_peer_runs() {
    let (fixture, futex) = control_quantum_fixture(15_145, ContinuationFamily::FutexWait);
    let futex = futex.expect("futex source");
    let peer = start_live_wait_peer(&fixture, 25_145);

    let token = fixture.registration.wake_token();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    let at_clear = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    fixture
        .scheduler
        .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
    let scheduler = Arc::clone(&fixture.scheduler);
    let settle = thread::spawn(move || {
        scheduler.settle_blocked_continuation(
            fixture.running,
            fixture.continuation,
            fixture.registration,
        )
    });
    at_clear.wait();
    {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert_eq!(entry.state, RegistrationState::Prepared);
        assert!(
            !entry.enrolment_complete,
            "registration is still in Handoff"
        );
    }
    assert_eq!(
        fixture.scheduler.queued_len(),
        1,
        "only the peer is runnable"
    );
    let running_peer = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("peer uses released executor");
    assert_eq!(running_peer.thread_key(), peer.thread().key());
    let _ = futex.wake(0xcafe, 1);
    assert_eq!(
        fixture.service.inner.state.lock().entries[&token.continuation()].state,
        RegistrationState::Prepared,
        "producer release before enrol cannot publish a runnable row",
    );
    release.wait();
    settle.join().expect("settler").expect("enrolled handoff");
    {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert!(entry.enrolment_complete);
        assert_eq!(entry.state, RegistrationState::Ready);
    }
    assert_eq!(
        fixture.scheduler.queued_len(),
        1,
        "root published after enrol"
    );
    fixture
        .scheduler
        .settle_exited(running_peer)
        .expect("release peer");
}

#[test]
fn host_signal_during_prepared_handoff_stays_hidden_until_enrol() {
    let fixture = race_fixture(15_151);
    let peer = start_live_wait_peer(&fixture, 25_151);
    let token = fixture.registration.wake_token();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    let at_clear = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    fixture
        .scheduler
        .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
    let scheduler = Arc::clone(&fixture.scheduler);
    let settle = thread::spawn(move || {
        scheduler.settle_blocked_continuation(
            fixture.running,
            fixture.continuation,
            fixture.registration,
        )
    });
    at_clear.wait();
    assert!(fixture.scheduler.kernel().post_signal_to_thread_key(
        fixture.context.task().key(),
        fixture.context.thread().key(),
        crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1"),
        None,
    ));
    assert!(fixture.service.publish_host_signal());
    let published_event = {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert_eq!(entry.state, RegistrationState::Ready);
        assert!(!entry.enrolment_complete);
        entry.event.clone().expect("actual signal event")
    };
    assert_eq!(
        fixture.context.thread().blocked_ready_event_for_test(),
        Err(ContinuationResumeError::MissingContinuation),
        "a Ready observation in Prepared cannot authorize load",
    );
    assert_eq!(fixture.scheduler.queued_len(), 1, "only peer is runnable");
    let running_peer = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("peer takes released executor");
    assert_eq!(running_peer.thread_key(), peer.thread().key());
    release.wait();
    settle.join().expect("settler").expect("enrolled handoff");
    assert_eq!(
        fixture.context.thread().blocked_ready_event_for_test(),
        Ok(published_event),
    );
    assert_eq!(
        fixture.scheduler.queued_len(),
        1,
        "root publishes after enrol"
    );
    fixture
        .scheduler
        .settle_exited(running_peer)
        .expect("release peer");
}

/// #4026 review P0-1: a scheduler-owned wake that lands between the seat
/// release and the enrolment must not make the root claimable. The reviewer's
/// schedule: signal publication and its paired generic wake
/// (`vcpu_loop/signal.rs`) both arrive inside the handoff window, then a free
/// executor probes the queue. The root becomes claimable only after its
/// registration is enrolled, and then it holds its ready event.
#[test]
fn scheduler_wake_during_prepared_handoff_cannot_expose_the_unenrolled_root() {
    let fixture = race_fixture(15_155);
    let peer = start_live_wait_peer(&fixture, 25_155);
    let token = fixture.registration.wake_token();
    let root = fixture.context.thread().key();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    let at_clear = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    fixture
        .scheduler
        .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
    let scheduler = Arc::clone(&fixture.scheduler);
    let settle = thread::spawn(move || {
        scheduler.settle_blocked_continuation(
            fixture.running,
            fixture.continuation,
            fixture.registration,
        )
    });
    at_clear.wait();
    assert!(fixture.scheduler.kernel().post_signal_to_thread_key(
        fixture.context.task().key(),
        fixture.context.thread().key(),
        crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1"),
        None,
    ));
    assert!(fixture.service.publish_host_signal());
    let published_event = {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert_eq!(entry.state, RegistrationState::Ready);
        assert!(!entry.enrolment_complete);
        entry.event.clone().expect("actual signal event")
    };
    let running_peer = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("peer takes released executor");
    assert_eq!(running_peer.thread_key(), peer.thread().key());
    // The paired generic wake of the signal publication.
    fixture.scheduler.wake(root).expect("paired generic wake");
    fixture
        .scheduler
        .settle_exited(running_peer)
        .expect("peer leaves the executor");
    let early = fixture
        .scheduler
        .try_take(&fixture.executor)
        .expect("probe the queue inside the handoff window")
        .map(|claim| {
            (
                claim.thread_key() == root,
                fixture.context.thread().blocked_ready_event_for_test(),
                fixture.service.inner.state.lock().entries[&token.continuation()]
                    .enrolment_complete,
            )
        });
    assert_eq!(
        early, None,
        "an unenrolled continuation must not be claimable (root, ready event, enrolled)"
    );
    assert!(
        matches!(
            fixture.context.thread().execution_state(),
            ThreadExecutionState::Blocked { .. }
        ),
        "the wake is latched in the registration, never applied to the thread"
    );
    release.wait();
    settle.join().expect("settler").expect("enrolled handoff");
    assert!(fixture.service.inner.state.lock().entries[&token.continuation()].enrolment_complete);
    assert_eq!(
        fixture.context.thread().blocked_ready_event_for_test(),
        Ok(published_event),
    );
    let claim = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("the enrolled root is claimable exactly once");
    assert_eq!(claim.thread_key(), root);
    assert_eq!(fixture.scheduler.queued_len(), 0, "one row, not two");
    fixture
        .scheduler
        .settle_exited(claim)
        .expect("release root");
}

/// #4026 review P0-1, the Runnable arm: a wake latched during switch-out
/// settles the root Runnable at its successor generation, and a second wake
/// inside the handoff window must not queue that successor before its
/// registration is enrolled.
#[test]
fn second_wake_during_handoff_cannot_queue_the_unenrolled_runnable_successor() {
    let fixture = race_fixture(15_156);
    let token = fixture.registration.wake_token();
    let root = fixture.context.thread().key();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture.scheduler.wake(root).expect("latched wake");
    let at_clear = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    fixture
        .scheduler
        .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
    let scheduler = Arc::clone(&fixture.scheduler);
    let settle = thread::spawn(move || {
        scheduler.settle_blocked_continuation(
            fixture.running,
            fixture.continuation,
            fixture.registration,
        )
    });
    at_clear.wait();
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Runnable { .. }
    ));
    assert!(!fixture.service.inner.state.lock().entries[&token.continuation()].enrolment_complete);
    fixture.scheduler.wake(root).expect("second wake");
    assert_eq!(
        fixture.scheduler.queued_len(),
        0,
        "the successor is published by its settlement, after enrolment"
    );
    assert!(
        fixture
            .scheduler
            .try_take(&fixture.executor)
            .expect("probe the queue inside the handoff window")
            .is_none(),
        "an unenrolled Runnable successor must not be claimable"
    );
    release.wait();
    settle.join().expect("settler").expect("enrolled handoff");
    assert_eq!(
        fixture.context.thread().blocked_ready_event_for_test(),
        Ok(ContinuationEvent::Ready),
        "the enrolled successor holds its ready event before it is claimed",
    );
    assert_eq!(fixture.scheduler.queued_len(), 1, "published after enrol");
    let claim = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("the enrolled successor is claimable");
    assert_eq!(claim.thread_key(), root);
    assert_eq!(fixture.scheduler.queued_len(), 0, "one row, not two");
    fixture
        .scheduler
        .settle_exited(claim)
        .expect("release root");
}

/// #4026 review P0-1, the control arm: a control wake inside the handoff
/// window latches its quantum but does not queue the unenrolled Runnable
/// successor. The settlement publishes it after enrolment, and that one claim
/// carries the quantum.
#[test]
fn control_wake_during_handoff_latches_its_quantum_without_queueing_the_unenrolled_successor() {
    for latched in [false, true] {
        let fixture = race_fixture(15_159);
        let token = fixture.registration.wake_token();
        let root = fixture.context.thread().key();
        fixture
            .scheduler
            .begin_switch_out(&fixture.running)
            .expect("switch out");
        if latched {
            fixture.scheduler.wake(root).expect("latched wake");
        }
        let at_clear = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        fixture
            .scheduler
            .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
        let scheduler = Arc::clone(&fixture.scheduler);
        let settle = thread::spawn(move || {
            scheduler.settle_blocked_continuation(
                fixture.running,
                fixture.continuation,
                fixture.registration,
            )
        });
        at_clear.wait();
        assert!(
            !fixture.service.inner.state.lock().entries[&token.continuation()].enrolment_complete
        );
        fixture
            .scheduler
            .wake_control(root)
            .expect("control wake inside the handoff window");
        assert!(
            fixture
                .context
                .thread()
                .scheduler_control_quantum(root)
                .unwrap()
                .is_some(),
            "the control quantum is latched"
        );
        assert_eq!(
            fixture.scheduler.queued_len(),
            0,
            "the successor is published by its settlement, after enrolment"
        );
        if latched {
            fixture.scheduler.wake(root).expect("paired generic wake");
            assert_eq!(
                fixture.scheduler.queued_len(),
                0,
                "a control quantum does not authorize an early generic wake"
            );
        }
        release.wait();
        settle.join().expect("settler").expect("enrolled handoff");
        assert_eq!(fixture.scheduler.queued_len(), 1, "published after enrol");
        assert_eq!(
            fixture
                .context
                .thread()
                .blocked_ready_event_for_test()
                .is_ok(),
            latched,
            "a control quantum alone does not publish guest readiness"
        );
        let claim = fixture
            .scheduler
            .take(&fixture.executor)
            .expect("the enrolled successor is claimable");
        assert_eq!(claim.thread_key(), root);
        assert!(
            fixture
                .context
                .thread()
                .scheduler_control_quantum(root)
                .unwrap()
                .is_some(),
            "the one claim carries the latched quantum"
        );
        assert_eq!(fixture.scheduler.queued_len(), 0, "one row, not two");
        fixture
            .scheduler
            .settle_exited(claim)
            .expect("release root");
    }
}

/// #4026 review P0-2: the settlement gives its claim up before enrolment, and
/// the claim was the last drain obligation of a closing queue. The successor a
/// latched wake already made Runnable must still be published: the handoff
/// keeps a drain obligation until then, so `close` cannot finish in between.
#[test]
fn close_with_a_latched_wake_keeps_the_queue_open_until_the_successor_is_published() {
    let fixture = race_fixture(15_154);
    let root = fixture.context.thread().key();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture.scheduler.wake(root).expect("latched wake");
    fixture.scheduler.close();
    let result = fixture.scheduler.settle_blocked_continuation(
        fixture.running,
        fixture.continuation,
        fixture.registration,
    );
    assert!(
        result.is_ok(),
        "the settlement publishes its successor: {result:?}, state {:?}, queued {}",
        fixture.context.thread().execution_state(),
        fixture.scheduler.queued_len(),
    );
    assert_eq!(
        fixture.scheduler.queued_len(),
        1,
        "the successor has its row"
    );
    assert_eq!(
        fixture.context.thread().blocked_ready_event_for_test(),
        Ok(ContinuationEvent::Ready),
        "the published successor is enrolled and holds its ready event",
    );
    let claim = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("the successor is claimable while the queue drains");
    assert_eq!(claim.thread_key(), root);
    fixture
        .scheduler
        .settle_exited(claim)
        .expect("the successor settles and the queue finishes closing");
    assert_eq!(fixture.scheduler.queued_len(), 0);
}

/// #4026 review P0-3: the deferred step (a vfork child's activation) runs
/// only behind a successful enrolment. A registration cancelled inside the
/// handoff window is already terminal: the step is dropped unrun.
#[test]
fn deferred_step_is_dropped_unrun_when_the_registration_is_cancelled_during_handoff() {
    for pre_enrolled in [false, true] {
        let (mut fixture, _futex) = control_quantum_fixture(15_157, ContinuationFamily::FutexWait);
        if pre_enrolled {
            fixture.service.enroll(&mut fixture.registration).unwrap();
        }
        let token = fixture.registration.wake_token();
        let root = fixture.context.thread().key();
        fixture
            .scheduler
            .begin_switch_out(&fixture.running)
            .expect("switch out");
        let at_clear = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        fixture
            .scheduler
            .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
        let scheduler = Arc::clone(&fixture.scheduler);
        let ran = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        struct CountDrop(Arc<AtomicUsize>);
        impl Drop for CountDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let step_ran = Arc::clone(&ran);
        let captured = CountDrop(Arc::clone(&dropped));
        let settle = thread::spawn(move || {
            scheduler.settle_blocked_continuation_then(
                fixture.running,
                fixture.continuation,
                fixture.registration,
                move |_enrolled| {
                    let _captured = &captured;
                    step_ran.fetch_add(1, Ordering::SeqCst);
                    Ok::<(), core::convert::Infallible>(())
                },
            )
        });
        at_clear.wait();
        let generation = match fixture.context.thread().execution_state() {
            ThreadExecutionState::Blocked { generation, .. } => generation,
            other => panic!("expected blocked handoff, found {other:?}"),
        };
        assert!(
            fixture
                .scheduler
                .fail_blocked_exact(
                    root,
                    generation,
                    crate::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
                )
                .expect("terminal owner")
        );
        assert!(matches!(
            fixture.service.inner.state.lock().entries[&token.continuation()].state,
            RegistrationState::Cancelled(_)
        ));
        release.wait();
        assert!(
            settle.join().expect("settler").is_ok(),
            "an already-terminal settlement is not a scheduler failure"
        );
        assert_eq!(
            ran.load(Ordering::SeqCst),
            0,
            "no deferred step behind a cancelled enrolment"
        );
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "the step's captured state is dropped exactly once: that is its rollback"
        );
        assert!(matches!(
            fixture.context.thread().execution_state(),
            ThreadExecutionState::Failed { .. }
        ));
        assert_eq!(fixture.scheduler.queued_len(), 0);
    }
}

/// #4026 review P0-3: a target reaped under the settlement has no enrolment
/// at all, so the deferred step is dropped unrun there too.
#[test]
fn deferred_step_is_dropped_unrun_when_the_target_was_reaped() {
    #[derive(Debug)]
    struct ReapOnTransition {
        kernel: Arc<Kernel>,
        task: crate::kernel::ids::TaskId,
        fired: AtomicUsize,
    }
    impl crate::kernel::scheduler::SchedulerGenerationObserver for ReapOnTransition {
        fn transition(
            &self,
            _thread: ThreadKey,
            _predecessor: ExecutionGeneration,
            _successor: ExecutionGeneration,
            _kind: crate::kernel::scheduler::SchedulerGenerationTransition,
        ) -> Result<(), crate::kernel::scheduler::RunQueueError> {
            self.fired.fetch_add(1, Ordering::SeqCst);
            assert!(self.kernel.reap_task_record_for_test(self.task));
            Err(crate::kernel::scheduler::RunQueueError::AuthorityMismatch)
        }
    }
    let fixture = race_fixture(15_158);
    let token = fixture.registration.wake_token();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    let observer = Arc::new(ReapOnTransition {
        kernel: Arc::clone(fixture.scheduler.kernel()),
        task: fixture.context.thread().task_key().id,
        fired: AtomicUsize::new(0),
    });
    fixture
        .scheduler
        .install_generation_observer(
            Arc::clone(&observer) as Arc<dyn crate::kernel::scheduler::SchedulerGenerationObserver>
        )
        .expect("install observer");
    let ran = Arc::new(AtomicUsize::new(0));
    let step_ran = Arc::clone(&ran);
    let disposition = fixture
        .scheduler
        .settle_blocked_continuation_then(
            fixture.running,
            fixture.continuation,
            fixture.registration,
            move |_enrolled| {
                step_ran.fetch_add(1, Ordering::SeqCst);
                Ok::<(), core::convert::Infallible>(())
            },
        )
        .expect("a reaped target settles; it never fails the executor");
    assert_eq!(observer.fired.load(Ordering::SeqCst), 1);
    assert_eq!(
        disposition,
        crate::kernel::scheduler::SettlementDisposition::TargetReaped
    );
    assert_eq!(
        ran.load(Ordering::SeqCst),
        0,
        "no deferred step for a target with no enrolment"
    );
    assert!(
        fixture
            .service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation())
            .is_none_or(|entry| !entry.enrolment_complete),
        "a reaped target's registration is never enrolled"
    );
    assert_eq!(fixture.scheduler.queued_len(), 0);
}

#[test]
fn failed_post_handoff_enrol_retires_exact_registration_without_late_work() {
    let (fixture, futex) = control_quantum_fixture(15_146, ContinuationFamily::FutexWait);
    let futex = futex.expect("futex source");
    let peer = start_live_wait_peer(&fixture, 25_146);
    let token = fixture.registration.wake_token();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture.service.fail_next_enroll_for_test();
    assert!(
        fixture
            .scheduler
            .settle_blocked_continuation(
                fixture.running,
                fixture.continuation,
                fixture.registration
            )
            .is_err()
    );
    {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert_eq!(
            entry.state,
            RegistrationState::Cancelled(CancellationCause::ServiceShutdown)
        );
        assert!(entry.subscriptions.is_empty());
        assert!(!entry.enrolment_complete);
    }
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(fixture.context.thread().continuation_diagnostic().is_none());
    assert_eq!(fixture.scheduler.queued_len(), 1, "peer remains runnable");
    let running_peer = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("peer remains claimable");
    assert_eq!(running_peer.thread_key(), peer.thread().key());
    assert_eq!(
        await_event(&fixture.service, token),
        Err(WaitServiceError::Cancelled(
            CancellationCause::ServiceShutdown
        )),
    );
    assert!(!fixture.service.publish_ready(token).accepted());
    assert_eq!(futex.wake(0xcafe, 1), 0);
    fixture
        .scheduler
        .settle_exited(running_peer)
        .expect("release peer");
}

#[test]
fn preparing_cancel_via_public_registration_refuses_late_producer_work() {
    let (fixture, futex) = control_quantum_fixture(15_149, ContinuationFamily::FutexWait);
    let futex = futex.expect("futex source");
    let token = fixture.registration.wake_token();
    fixture
        .service
        .cancel_registration_with_cause(fixture.registration, CancellationCause::ProcessExit)
        .expect("cancel the exact Prepared registration");
    {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert_eq!(
            entry.state,
            RegistrationState::Cancelled(CancellationCause::ProcessExit)
        );
        assert!(!entry.enrolment_complete);
        assert!(entry.subscriptions.is_empty());
    }
    assert!(!fixture.service.publish_ready(token).accepted());
    drop(fixture.continuation);
    assert_eq!(
        futex.wake(0xcafe, 1),
        0,
        "cancel and local cleanup detach the prepared futex waiter",
    );
    {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert_eq!(
            entry.state,
            RegistrationState::Cancelled(CancellationCause::ProcessExit)
        );
        assert!(entry.subscriptions.is_empty());
    }
    assert_eq!(
        await_event(&fixture.service, token),
        Err(WaitServiceError::Cancelled(CancellationCause::ProcessExit)),
    );
}

#[test]
fn preparing_cancel_with_concurrent_recheck_clone_dequeues_futex_once() {
    let (fixture, futex) = control_quantum_fixture(15_152, ContinuationFamily::FutexWait);
    let futex = futex.expect("futex source");
    let token = fixture.registration.wake_token();
    let at_clone = Arc::new(Barrier::new(2));
    let release_clone = Arc::new(Barrier::new(2));
    let at_clone_hook = Arc::clone(&at_clone);
    let release_hook = Arc::clone(&release_clone);
    fixture.service.set_before_recheck_hook(move || {
        at_clone_hook.wait();
        release_hook.wait();
    });
    let inner = Arc::clone(&fixture.service.inner);
    let recheck =
        thread::spawn(move || inner.recheck_token(token, readiness::HostFdSample::Sample));
    at_clone.wait();
    fixture
        .service
        .cancel_registration_with_cause(fixture.registration, CancellationCause::ProcessExit)
        .expect("cancel exact Prepared registration while a recheck owns a clone");
    drop(fixture.continuation);
    let counted = futex.wake(0xcafe, 1);
    release_clone.wait();
    assert_eq!(recheck.join().expect("recheck thread"), Ok(None));
    fixture.service.clear_test_hooks();
    assert_eq!(
        counted, 0,
        "cancel must remove queue membership even while a recheck retains a probe clone",
    );
    assert_eq!(
        fixture.service.inner.state.lock().entries[&token.continuation()].state,
        RegistrationState::Cancelled(CancellationCause::ProcessExit),
    );
    assert_eq!(
        await_event(&fixture.service, token),
        Err(WaitServiceError::Cancelled(CancellationCause::ProcessExit)),
    );
}

#[test]
fn terminal_during_handoff_withdraws_prepared_wait_while_peer_runs() {
    let (fixture, futex) = control_quantum_fixture(15_150, ContinuationFamily::FutexWait);
    let futex = futex.expect("futex source");
    let peer = start_live_wait_peer(&fixture, 25_150);
    let token = fixture.registration.wake_token();
    let root = fixture.context.thread().key();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    let at_clear = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    fixture
        .scheduler
        .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
    let scheduler = Arc::clone(&fixture.scheduler);
    let settle = thread::spawn(move || {
        scheduler.settle_blocked_continuation(
            fixture.running,
            fixture.continuation,
            fixture.registration,
        )
    });
    at_clear.wait();
    let generation = match fixture.context.thread().execution_state() {
        ThreadExecutionState::Blocked { generation, .. } => generation,
        other => panic!("expected blocked handoff, found {other:?}"),
    };
    assert_eq!(
        fixture.service.inner.state.lock().entries[&token.continuation()].state,
        RegistrationState::Prepared,
    );
    let running_peer = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("peer takes released seat");
    assert_eq!(running_peer.thread_key(), peer.thread().key());
    assert!(
        fixture
            .scheduler
            .fail_blocked_exact(
                root,
                generation,
                crate::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
            )
            .expect("terminal owner")
    );
    {
        let state = fixture.service.inner.state.lock();
        let entry = &state.entries[&token.continuation()];
        assert_eq!(
            entry.state,
            RegistrationState::Cancelled(CancellationCause::ServiceShutdown)
        );
        assert!(entry.subscriptions.is_empty());
    }
    release.wait();
    settle.join().expect("settler").expect("terminal handoff");
    {
        // The handoff's deferred enrolment met a registration cancelled
        // while Preparing: it must stay cancelled, never become Enrolled.
        let state = fixture.service.inner.state.lock();
        if let Some(entry) = state.entries.get(&token.continuation()) {
            assert_eq!(
                entry.state,
                RegistrationState::Cancelled(CancellationCause::ServiceShutdown),
                "a registration cancelled during handoff must not enrol"
            );
            assert!(entry.subscriptions.is_empty());
        }
        assert_eq!(state.reactor_work.nearest_deadline(), None);
    }
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(fixture.context.thread().continuation_diagnostic().is_none());
    assert_eq!(fixture.scheduler.queued_len(), 0);
    assert_eq!(futex.wake(0xcafe, 1), 0);
    fixture
        .scheduler
        .settle_exited(running_peer)
        .expect("release peer");
}

#[test]
fn cancelled_control_wake_refuses_foreign_and_stale_continuations_unchanged() {
    let (fixture, _) = control_quantum_fixture(15_147, ContinuationFamily::FutexWait);
    let token = fixture.registration.wake_token();
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("park exact continuation");
    let before = fixture.context.thread().execution_state();
    let (_, foreign_context) = bootstrap(15_148);
    let foreign = ExactWakeTarget::new(
        token.task(),
        foreign_context.thread().key(),
        token.execution(),
    )
    .for_continuation(token.continuation());
    let stale = ExactWakeTarget::new(token.task(), token.thread(), token.execution())
        .for_continuation(ContinuationId(token.continuation().raw() + 1));
    for bad in [foreign, stale] {
        assert!(matches!(
            fixture.scheduler.wake_cancelled_continuation(
                wait_service::CancelledContinuationWake::from_target_for_test(bad)
            ),
            Ok(crate::kernel::WakeDisposition::Pending)
        ));
        assert_eq!(fixture.context.thread().execution_state(), before);
        assert_eq!(fixture.scheduler.queued_len(), 0);
    }
}

#[test]
fn futex_readiness_during_control_quantum_wakes_live_continuation() {
    let (mut fixture, futex) = control_quantum_fixture(15_144, ContinuationFamily::FutexWait);
    let futex = futex.expect("futex table");
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    let token = fixture.registration.wake_token();
    let continuation_id = fixture.continuation.id();
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("park");
    fixture
        .scheduler
        .wake_control(fixture.context.thread().key())
        .expect("control wake");
    let running = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("control quantum");
    assert_eq!(futex.wake(0xcafe, 1), 1, "exact futex producer");
    assert!(
        fixture.service.registration_timing(token).is_ok(),
        "registration remains owned while control quantum runs"
    );
    let quantum = fixture
        .context
        .thread()
        .finish_scheduler_control_quantum(fixture.context.thread().key())
        .expect("finish control quantum");
    fixture
        .scheduler
        .settle_blocked(running, quantum.blocked_reason.expect("blocked reason"))
        .expect("settle control quantum");
    let mut ready = fixture
        .scheduler
        .try_take(&fixture.executor)
        .expect("claim exact futex readiness")
        .expect("live continuation was not queued");
    let continuation = ready
        .lease_mut()
        .take_blocked_continuation()
        .expect("preserved continuation");
    assert_eq!(continuation.id(), continuation_id);
    assert_eq!(
        continuation.ready_event().expect("ready event"),
        ContinuationEvent::Ready
    );
    drop(continuation);
    assert_eq!(
        fixture
            .scheduler
            .wake_exact(token.exact_target())
            .expect("consumed continuation wake"),
        crate::kernel::WakeDisposition::Pending,
        "a consumed continuation no longer owns the running lease"
    );
    fixture
        .scheduler
        .settle_runnable(ready)
        .expect("continue without completed wait");
    assert_eq!(
        fixture
            .scheduler
            .wake_exact(token.exact_target())
            .expect("stale continuation wake"),
        crate::kernel::WakeDisposition::Pending,
        "a consumed continuation no longer owns the running generation"
    );
    let next = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("claim successor");
    fixture
        .scheduler
        .settle_exited(next)
        .expect("retire fixture");
}

#[test]
fn real_readiness_between_control_queue_and_claim_is_not_lost() {
    let (mut fixture, _futex) = control_quantum_fixture(15_143, ContinuationFamily::WaitOnSleep);
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    let expected_id = fixture.continuation.id();
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("park");
    assert_eq!(
        fixture
            .scheduler
            .wake_control(fixture.context.thread().key())
            .expect("queue control"),
        crate::kernel::WakeDisposition::Queued
    );
    assert_eq!(
        fixture
            .scheduler
            .wake(fixture.context.thread().key())
            .expect("producer races before claim"),
        crate::kernel::WakeDisposition::Coalesced
    );
    let ready = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("claim control plus real readiness");
    let continuation = ready
        .lease()
        .blocked_continuation()
        .expect("preserved continuation");
    assert_eq!(continuation.id(), expected_id);
    assert_eq!(
        continuation.ready_event().expect("real event survives"),
        ContinuationEvent::Ready
    );
    fixture
        .context
        .thread()
        .finish_scheduler_control_quantum(fixture.context.thread().key())
        .expect("finish control quantum");
    fixture
        .scheduler
        .settle_exited(ready)
        .expect("retire fixture");
}

#[derive(Debug, Default)]
struct TestKick {
    binding: parking_lot::Mutex<Option<crate::kernel::ExecutorBinding>>,
    kicks: AtomicUsize,
}

impl crate::kernel::ExecutorKick for TestKick {
    fn try_bind(&self, binding: crate::kernel::ExecutorBinding) -> bool {
        let mut current = self.binding.lock();
        if current.is_some() {
            return false;
        }
        *current = Some(binding);
        true
    }

    fn unbind(&self, binding: crate::kernel::ExecutorBinding) {
        let mut current = self.binding.lock();
        if *current == Some(binding) {
            *current = None;
        }
    }

    fn rebind_exact_with(
        &self,
        predecessor: crate::kernel::ExecutorBinding,
        successor: crate::kernel::ExecutorBinding,
        publish: &mut dyn FnMut() -> bool,
    ) -> bool {
        let mut current = self.binding.lock();
        if *current != Some(predecessor) {
            return false;
        }
        if !publish() {
            return false;
        }
        *current = Some(successor);
        true
    }

    fn deliver_exact(&self, token: crate::kernel::ExecutorKickToken) -> bool {
        let current = self.binding.lock();
        if current.as_ref().is_none_or(|binding| {
            binding.executor() != token.executor()
                || binding.executor_epoch() != token.executor_epoch()
                || binding.thread() != token.thread()
                || binding.generation() != token.generation()
        }) {
            return false;
        }
        self.kicks.fetch_add(1, Ordering::SeqCst);
        true
    }

    fn current_binding(&self) -> Option<crate::kernel::ExecutorBinding> {
        *self.binding.lock()
    }
}

fn publish_with_real_barrier(
    service: Arc<CarrierWaitService>,
    token: ContinuationWakeToken,
) -> thread::JoinHandle<WakePublishReceipt> {
    let barrier = Arc::new(Barrier::new(2));
    let child_barrier = Arc::clone(&barrier);
    let join = thread::spawn(move || {
        child_barrier.wait();
        service.publish_ready(token)
    });
    barrier.wait();
    join
}

#[test]
fn event_before_enrollment_is_durable_and_settles_runnable_once() {
    let mut fixture = race_fixture(15_100);
    let receipt = publish_with_real_barrier(
        Arc::clone(&fixture.service),
        fixture.registration.wake_token(),
    )
    .join()
    .expect("publisher");
    assert!(receipt.first_publication());
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll after event");
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("settle");
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Runnable { .. }
    ));
    assert_eq!(fixture.scheduler.queued_len(), 1);
}

#[test]
fn event_during_switching_out_save_is_durable_and_queues_once() {
    let mut fixture = race_fixture(15_110);
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    let join = publish_with_real_barrier(
        Arc::clone(&fixture.service),
        fixture.registration.wake_token(),
    );
    join.join().expect("publisher");
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("settle");
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Runnable { .. }
    ));
    assert_eq!(fixture.scheduler.queued_len(), 1);
}

#[test]
fn event_after_binding_clear_before_settlement_commit_queues_once() {
    let mut fixture = race_fixture(15_120);
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    let at_clear = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    fixture
        .scheduler
        .install_continuation_settlement_barriers(Arc::clone(&at_clear), Arc::clone(&release));
    let scheduler = Arc::clone(&fixture.scheduler);
    let running = fixture.running;
    let continuation = fixture.continuation;
    let registration = fixture.registration;
    let settle = thread::spawn(move || {
        scheduler.settle_blocked_continuation(running, continuation, registration)
    });
    at_clear.wait();
    fixture
        .service
        .publish_ready(fixture.service.last_prepared_token())
        .assert_accepted();
    release.wait();
    settle.join().expect("settler").expect("settled");
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Runnable { .. }
    ));
    assert_eq!(fixture.scheduler.queued_len(), 1);
}

#[test]
fn event_after_destination_load_before_resume_kicks_exact_generation_once() {
    let mut fixture = race_fixture(15_130);
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    let token = fixture.registration.wake_token();
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("block");
    fixture.service.publish_ready(token).assert_accepted();
    let mut destination = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("destination load");
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Running {
            wake_pending: false,
            ..
        }
    ));
    let join = publish_with_real_barrier(Arc::clone(&fixture.service), token);
    let duplicate = join.join().expect("publisher");
    assert!(
        !duplicate.accepted(),
        "a consumed Ready registration must reject a stale duplicate without waking the successor"
    );
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Running {
            wake_pending: false,
            ..
        }
    ));
    let continuation = destination
        .lease()
        .blocked_continuation()
        .expect("Kernel-owned continuation migrates in exact lease");
    assert_eq!(continuation.id(), token.continuation());
    let resumed = resume_continuation(
        destination.lease_mut(),
        ContinuationEvent::Timeout,
        &fixture.context,
    )
    .expect("consume exact continuation once");
    assert!(matches!(
        resumed.completion,
        ContinuationCompletion::ReturnWithGuestWrites(0, _)
    ));
    assert_eq!(
        resume_continuation(
            destination.lease_mut(),
            ContinuationEvent::Timeout,
            &fixture.context,
        ),
        Err(ContinuationResumeError::MissingContinuation)
    );
    fixture.scheduler.settle_exited(destination).expect("exit");
    assert_eq!(fixture.scheduler.queued_len(), 0);
}

/// `vforkexecthread` residual (2026-09-01, traced with
/// `hvpatch-executor-claim-sequence.d`): the exec thread parked a
/// continuation at generation g, was claimed at g+1 while the leader's
/// fork quiesce held executor registrations closed, and so re-parked
/// `Blocked(HostWait)` WITHOUT consuming it. The kernel carried the
/// continuation through that lease untouched, the release wake bumped
/// the generation once more, and the resuming lease at g+3 failed the
/// `+1/+2` succession check with `StaleThread` — exit 127 and a fatal
/// MM-authority drop for a thread that had done nothing wrong. Every
/// settlement that carries an unconsumed continuation must re-stamp its
/// authority to the lease that held it, so the succession check stays
/// exact instead of accumulating one generation per re-park.
#[test]
fn continuation_carried_through_unconsumed_lease_resumes_on_next_claim() {
    let mut fixture = race_fixture(15_140);
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    let token = fixture.registration.wake_token();
    let parked_generation = fixture.running.generation();
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("block");
    fixture.service.publish_ready(token).assert_accepted();
    let refused = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("claim after wake");
    assert_eq!(
        refused
            .lease()
            .blocked_continuation()
            .expect("continuation rides the claiming lease")
            .authority()
            .execution_generation(),
        parked_generation
    );
    // The executor could not be admitted (fork quiesce held registration
    // closed): it re-parks without touching the continuation.
    fixture
        .scheduler
        .settle_blocked(refused, crate::kernel::objects::BlockedReason::HostWait)
        .expect("re-park without consuming");
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Blocked { .. }
    ));
    let thread = fixture.context.thread().key();
    fixture.scheduler.wake(thread).expect("release wake");
    let mut resumed = fixture
        .scheduler
        .take(&fixture.executor)
        .expect("claim after release");
    let carried = resumed
        .lease()
        .blocked_continuation()
        .expect("continuation still rides the lease");
    assert_eq!(carried.id(), token.continuation());
    let result = resume_continuation(
        resumed.lease_mut(),
        ContinuationEvent::Timeout,
        &fixture.context,
    )
    .expect("a continuation held across an unconsumed lease resumes on the next claim");
    assert!(matches!(
        result.completion,
        ContinuationCompletion::ReturnWithGuestWrites(0, _)
    ));
    fixture.scheduler.settle_exited(resumed).expect("exit");
}

#[test]
fn timeout_signal_exec_exit_and_drop_cleanup_are_literal_for_every_family() {
    let (_kernel, context) = bootstrap(15_200);
    let generation = publish(&context, 0x400);
    for family in DISPATCH_FAMILIES {
        let probe = Arc::new(AtomicUsize::new(0));
        let make = || {
            let mut continuation = BlockedContinuation::from_dispatch_outcome(
                outcome_for(family, context.thread().registry_id(), &context),
                capture(&context, generation),
            )
            .expect("continuation");
            continuation.install_cleanup_probe(Arc::clone(&probe));
            continuation
        };

        let timeout = make()
            .resume(ContinuationEvent::Timeout, &context)
            .expect("timeout result");
        match (family, timeout.completion) {
            (
                ContinuationFamily::FutexWait
                | ContinuationFamily::FutexWaitv
                | ContinuationFamily::SharedFutexWait
                | ContinuationFamily::SharedFutexWaitv,
                ContinuationCompletion::Errno(errno),
            ) => assert_eq!(errno, LINUX_ETIMEDOUT),
            (ContinuationFamily::WaitOnFds, ContinuationCompletion::Return(-11))
            | (ContinuationFamily::WaitOnPollFds, ContinuationCompletion::Return(0))
            | (ContinuationFamily::BlockingWrite, ContinuationCompletion::Return(2)) => {}
            (ContinuationFamily::TimerFdRead, ContinuationCompletion::TimerFdRead(read)) => {
                assert!(
                    !read.plan().ready,
                    "disarmed timerfd remains pending after timeout"
                );
            }
            (ContinuationFamily::Semop, ContinuationCompletion::Semop(semop)) => {
                assert!(
                    semop.deadline().is_none(),
                    "an untimed retained semop must remain pending on a synthetic timeout"
                );
            }
            (ContinuationFamily::Mqueue, ContinuationCompletion::Mqueue(mqueue)) => {
                assert!(
                    mqueue.plan().deadline.is_none(),
                    "an untimed retained mqueue operation must remain pending on a synthetic timeout"
                );
            }
            (ContinuationFamily::FdWait, ContinuationCompletion::FdWait { wait, .. }) => {
                // Timeout hands the admitted operation back to the dispatcher.
                // Dropping it here proves that this terminal test does not retain
                // its exact-description leases past the completion boundary.
                drop(wait);
            }
            (
                ContinuationFamily::WaitOnSharedWord
                | ContinuationFamily::BlockingRecordLock
                | ContinuationFamily::BlockingOpen
                | ContinuationFamily::WaitOnHvpatchChild,
                ContinuationCompletion::Redispatch,
            ) => {}
            (ContinuationFamily::WaitOnSignals, ContinuationCompletion::Errno(errno)) => {
                assert_eq!(errno, LINUX_EAGAIN)
            }
            (
                ContinuationFamily::WaitOnFdsSelect,
                ContinuationCompletion::ReturnWithGuestWrites(0, writes),
            ) => assert_eq!(writes.len(), 2),
            (
                ContinuationFamily::WaitOnSleep,
                ContinuationCompletion::ReturnWithGuestWrites(0, writes),
            ) => assert_eq!(writes.len(), 1),
            other => panic!("unexpected timeout result: {other:?}"),
        }
        let interrupted = make()
            .resume(ContinuationEvent::Signal, &context)
            .expect("signal result");
        match (&family, &interrupted.completion) {
            (ContinuationFamily::BlockingWrite, ContinuationCompletion::Return(2)) => {}
            (
                ContinuationFamily::WaitOnSleep,
                ContinuationCompletion::InterruptedSleep { remaining },
            ) => {
                assert!(remaining.is_some());
            }
            (_, ContinuationCompletion::Errno(errno)) => assert_eq!(*errno, LINUX_EINTR),
            other => panic!("unexpected signal result: {other:?}"),
        }
        if matches!(family, ContinuationFamily::WaitOnSignals) {
            assert_eq!(interrupted.restart(), RestartDecision::NoRestart);
        }
        for cause in [
            CancellationCause::Exec,
            CancellationCause::ThreadExit,
            CancellationCause::ProcessExit,
        ] {
            let receipt = make().cancel(cause);
            assert_eq!(receipt.cause(), cause);
            assert_eq!(receipt.cleanup_count(), 1);
        }
        drop(make());
        assert_eq!(
            probe.load(Ordering::SeqCst),
            6,
            "{family:?} cleans once per terminal path"
        );
    }
}

#[test]
fn select_and_sleep_guest_writes_revalidate_exact_mm_before_any_access() {
    let (_kernel, context) = bootstrap(15_210);
    let generation = publish(&context, 0x500);
    for (family, expected) in [
        (
            ContinuationFamily::WaitOnFdsSelect,
            vec![
                GuestOutputRange::new(
                    GuestVa::new(0x7000),
                    16,
                    context.shared().mm().id(),
                    context.shared().mm().id().raw(),
                )
                .unwrap(),
                GuestOutputRange::new(
                    GuestVa::new(0x7100),
                    8,
                    context.shared().mm().id(),
                    context.shared().mm().id().raw(),
                )
                .unwrap(),
            ],
        ),
        (
            ContinuationFamily::WaitOnSleep,
            vec![
                GuestOutputRange::new(
                    GuestVa::new(0x9000),
                    std::mem::size_of::<libc::timespec>(),
                    context.shared().mm().id(),
                    context.shared().mm().id().raw(),
                )
                .unwrap(),
            ],
        ),
    ] {
        let continuation = BlockedContinuation::from_dispatch_outcome(
            outcome_for(family, context.thread().registry_id(), &context),
            capture(&context, generation),
        )
        .unwrap();
        assert_eq!(continuation.guest_outputs(), expected);
        let wrong = ResumeContext::for_test(
            context.thread().key(),
            context.task().key(),
            generation,
            context.shared().mm().id(),
            context.shared().mm().id().raw() + 1,
        );
        assert_eq!(
            continuation.authorize_resume(wrong),
            Err(ContinuationResumeError::StaleAddressSpace)
        );
    }
}

#[test]
fn stale_task_mm_fd_and_registration_generations_never_wake_successors() {
    let fixture = race_fixture(15_220);
    let token = fixture.registration.wake_token();
    assert!(
        !fixture
            .service
            .publish_ready(token.with_thread_serial_offset_for_test(1))
            .accepted()
    );
    assert!(
        !fixture
            .service
            .publish_ready(token.with_execution_generation_offset_for_test(1))
            .accepted()
    );
    assert!(
        !fixture
            .service
            .publish_ready(token.with_resource_generation_offset_for_test(1))
            .accepted()
    );
    assert!(
        !fixture
            .service
            .publish_ready(token.with_mm_generation_offset_for_test(1))
            .accepted()
    );
    assert!(
        !fixture
            .service
            .publish_ready(token.with_asid_generation_offset_for_test(1))
            .accepted()
    );
    assert!(
        !fixture
            .service
            .publish_ready(token.with_registration_generation_offset_for_test(1))
            .accepted()
    );
    assert_eq!(fixture.scheduler.queued_len(), 0);
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Running {
            wake_pending: false,
            ..
        }
    ));
}

#[test]
fn fd_wait_subscription_rejects_close_reuse_before_redispatch() {
    let (kernel, context) = bootstrap(15_226);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let generation = publish(&context, 0x552);
    let files = context.resources().files();
    let number = crate::kernel::FileSlotNumber::for_open_fd(0).expect("stdin slot");
    let ids = crate::kernel::ObjectIdRegistry::new();
    files.install(
        number,
        Arc::new(crate::kernel::FileDescription::regular(
            ids.file_description_id().expect("original description"),
        )),
        false,
    );
    let authority = files
        .capture_slot_authority(number)
        .expect("exact stdin authority");
    let fds = pipe_pair();
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::raw_one(fds[0], libc::POLLIN).with_slot_authorities(vec![authority]),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("fd-authorized continuation");
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll fd slot");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach exact registration");

    let successor = Arc::new(crate::kernel::FileDescription::regular(
        ids.file_description_id().expect("successor description"),
    ));
    files.install(number, successor, false);
    assert_eq!(
        await_event(&service, token).expect("slot replacement readiness"),
        ContinuationEvent::Ready
    );
    assert_eq!(
        continuation.resume(ContinuationEvent::Ready, &context),
        Err(ContinuationResumeError::StaleFileSlot)
    );
    close_pair(fds);
}

#[test]
fn retained_fd_wait_rejects_close_reuse_before_sampling_its_pinned_target() {
    let (kernel, context) = bootstrap(15_227);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let generation = publish(&context, 0x553);
    let files = context.resources().files();
    let number = crate::kernel::FileSlotNumber::for_open_fd(0).expect("stdin slot");
    let ids = crate::kernel::ObjectIdRegistry::new();
    files.install(
        number,
        Arc::new(crate::kernel::FileDescription::regular(
            ids.file_description_id().expect("original description"),
        )),
        false,
    );
    let authority = files
        .capture_slot_authority(number)
        .expect("exact stdin authority");
    let fds = pipe_pair();
    let wait = match crate::dispatch::fd_wait::BlockingFdWait::new(
        crate::dispatch::fd_wait::BlockingFdWaitKind::Poll {
            entries: Vec::new(),
        },
        None,
        WaitFds::raw_one(fds[0], libc::POLLIN).with_slot_authorities(vec![authority]),
    ) {
        Ok(wait) => wait,
        Err(errno) => panic!("retained fd wait admission failed: errno {errno:?}"),
    };
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingFdWait {
            wait,
            sig_mask: WaitSigMask::NONE,
        },
        capture(&context, generation),
    )
    .expect("retained fd wait continuation");
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll retained fd wait");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach exact registration");

    files.install(
        number,
        Arc::new(crate::kernel::FileDescription::regular(
            ids.file_description_id().expect("successor description"),
        )),
        false,
    );
    assert_eq!(
        await_event(&service, token).expect("slot replacement readiness"),
        ContinuationEvent::Ready
    );
    assert_eq!(
        continuation.resume(ContinuationEvent::Ready, &context),
        Err(ContinuationResumeError::StaleFileSlot)
    );
    close_pair(fds);
}

#[test]
fn epoll_strict_owner_and_watched_source_authority_have_distinct_resume_results() {
    let run_case = |pid: i32, replace_epfd: bool| {
        let (kernel, context) = bootstrap(pid);
        let generation = publish(&context, 0xa00);
        let files = context.resources().files();
        let epfd = install_test_fd_authority(&context, 40);
        let watched = install_test_fd_authority(&context, 41);
        let fds = WaitFds::empty()
            .with_redispatch_and_watched_slots(&files, [40], [41])
            .expect("split epoll authority");
        let continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds,
                timeout: None,
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            capture(&context, generation),
        )
        .expect("epoll continuation");
        let scheduler = Arc::new(Scheduler::new(kernel));
        let service = CarrierWaitService::new(scheduler);
        let mut registration = service.prepare_registration(&continuation);
        service
            .enroll(&mut registration)
            .expect("enroll epoll wait");
        let replacement = if replace_epfd { epfd } else { watched };
        let number = crate::kernel::FileSlotNumber::for_open_fd(if replace_epfd { 40 } else { 41 })
            .expect("replacement slot");
        let ids = crate::kernel::ObjectIdRegistry::new();
        files.install(
            number,
            Arc::new(crate::kernel::FileDescription::regular(
                ids.file_description_id().expect("successor description"),
            )),
            false,
        );
        let event =
            await_event(&service, registration.wake_token()).expect("slot generation publication");
        assert_eq!(event, ContinuationEvent::Ready);
        assert!(!files.validate_slot_authority(replacement));
        continuation.resume(event, &context)
    };

    let watched = run_case(15_461, false).expect("watched change recomputes epoll");
    assert_eq!(watched.completion, ContinuationCompletion::Redispatch);
    assert_eq!(
        run_case(15_462, true),
        Err(ContinuationResumeError::StaleFileSlot),
        "strict epfd reuse is EBADF authority failure"
    );
}

#[test]
fn hvpatch_fd_wait_without_explicit_slot_authority_fails_closed() {
    let (_kernel, context) = bootstrap(15_227);
    let generation = publish(&context, 0x554);
    let _fallback_would_have_matched = install_test_fd_authority(&context, 0);
    let fds = pipe_pair();
    let result = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::raw_one(fds[0], libc::POLLIN),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    );
    assert!(matches!(result, Err(ContinuationBuildError::FdPinFailed)));
    close_pair(fds);
}

#[test]
fn hvpatch_fd_less_wait_authorizes_empty_slot_authority() {
    let (_kernel, context) = bootstrap(15_228);
    let generation = publish(&context, 0x555);
    for fds in [
        WaitFds::raw(Vec::new()),
        WaitFds::raw(Vec::new()).with_slot_authorities(Vec::new()),
        WaitFds::empty(),
    ] {
        let result = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds,
                timeout: None,
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            capture(&context, generation),
        );
        assert!(result.is_ok(), "fd-less wait should accept empty authority");
    }
}

#[test]
fn hvpatch_synthetic_negative_fd_wait_accepts_slot_authority_and_task_event_wakes() {
    let (kernel, context) = bootstrap(15_229);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let authority = install_test_fd_authority(&context, 3);
    let generation = publish(&context, 0x556);
    let fds = WaitFds::raw_one(-1, 0).with_slot_authorities(vec![authority]);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds,
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Poll { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("synthetic fd continuation");
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll synthetic fd wait");
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&registration.wake_token().continuation())
            .expect("entry")
            .state,
        RegistrationState::Enrolled
    );

    let target = context.task().key();
    kernel.publish_task_event_and_wake(target, || true);

    let event = await_event(&service, registration.wake_token()).expect("task event wake");
    assert!(matches!(event, ContinuationEvent::Ready));
}

#[test]
fn shared_wait_service_is_bounded_and_blocked_tasks_own_no_executor() {
    let mut fixture = race_fixture(15_230);
    let topology = fixture.service.topology();
    assert_eq!(topology.service_threads(), 1);
    assert_eq!(topology.shared_reactors(), 1);
    assert_eq!(topology.record_lock_workers(), 0);
    for _ in 0..256 {
        let continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnSleep {
                duration: Duration::from_secs(30),
                remaining: None,
            },
            ContinuationCapture::from_lease(
                &fixture.context,
                fixture.running.lease(),
                request(73),
                RestartClass::RestartSyscall,
            )
            .expect("running lease capture"),
        )
        .unwrap();
        let mut registration = fixture.service.prepare_registration(&continuation);
        fixture.service.enroll(&mut registration).unwrap();
        fixture.service.cancel_registration(registration).unwrap();
        drop(continuation);
    }
    assert_eq!(fixture.service.topology(), topology);
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("block");
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Blocked { .. }
    ));
    assert!(
        fixture
            .scheduler
            .binding_for_thread(fixture.context.thread().key())
            .is_none()
    );
}

#[test]
fn cancelled_contended_record_locks_do_not_consume_shared_worker_capacity() {
    let (kernel, context) = bootstrap(15_231);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    assert_eq!(service.topology().record_lock_workers(), 0);
    let generation = publish(&context, 0x553);
    let contention = crate::dispatch::RecordLockContentionFixture::new();

    for serial in [2, 3] {
        let mut continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::BlockingRecordLock(
                contention.waiter(ThreadId::synthetic_for_tests(15_231), serial),
            ),
            capture(&context, generation),
        )
        .expect("contended record-lock continuation");
        let mut registration = service.prepare_registration(&continuation);
        service
            .enroll(&mut registration)
            .expect("enroll contention");
        continuation
            .attach_registration(registration)
            .expect("attach contention");
        let receipt = continuation.cancel(CancellationCause::ThreadExit);
        assert_eq!(receipt.cleanup_count(), 1);
    }

    let mut successful = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingRecordLock(
            contention.waiter(ThreadId::synthetic_for_tests(15_231), 4),
        ),
        capture(&context, generation),
    )
    .expect("third record-lock continuation");
    let mut registration = service.prepare_registration(&successful);
    service
        .enroll(&mut registration)
        .expect("enroll third lock");
    let token = registration.wake_token();
    successful
        .attach_registration(registration)
        .expect("attach third lock");
    contention.release_blocker();
    service.nudge_reactor_for_test();
    assert_eq!(
        await_event(&service, token).expect("third lock completes"),
        ContinuationEvent::Ready
    );
    assert_eq!(
        successful
            .resume(ContinuationEvent::Ready, &context)
            .expect("third lock resume")
            .completion,
        ContinuationCompletion::Return(0)
    );
}

#[test]
fn shared_reactor_observes_real_fd_and_timer_readiness_without_private_waiters() {
    let (kernel, context) = bootstrap(15_231);
    let generation = publish(&context, 0x552);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(Arc::clone(&scheduler));
    let authority = install_test_fd_authority(&context, 0);
    let fds = pipe_pair();
    let fd_continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::raw(vec![(fds[0], libc::POLLIN)]).with_slot_authorities(vec![authority]),
            timeout: Some(Duration::from_secs(1)),
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("fd continuation");
    let mut fd_registration = service.prepare_registration(&fd_continuation);
    service.enroll(&mut fd_registration).expect("enroll fd");
    let fd_token = fd_registration.wake_token();
    assert_eq!(unsafe { libc::write(fds[1], b"x".as_ptr().cast(), 1) }, 1);
    assert_eq!(
        await_event(&service, fd_token).expect("fd event"),
        ContinuationEvent::Ready
    );
    assert!(service.cancel_registration(fd_registration).is_ok());
    drop(fd_continuation);
    close_pair(fds);

    let timer = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_millis(5),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("timer continuation");
    let mut timer_registration = service.prepare_registration(&timer);
    service
        .enroll(&mut timer_registration)
        .expect("enroll timer");
    assert_eq!(
        await_event(&service, timer_registration.wake_token()).expect("timer event"),
        ContinuationEvent::Timeout
    );
    assert_eq!(service.topology().service_threads(), 1);
    assert_eq!(service.topology().shared_reactors(), 1);
    assert_eq!(service.topology().record_lock_workers(), 0);
}

#[test]
fn shared_reactor_rechecks_private_futex_and_shared_word_producer_state() {
    let (kernel, context) = bootstrap(15_232);
    let generation = publish(&context, 0x553);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);

    let futex = Arc::new(FutexTable::new());
    let wait = futex.prepare_wait(0xfeed);
    futex.wake(0xfeed, 1);
    let mut private = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::FutexWait {
            wait,
            timeout: Some(Duration::from_secs(1)),
        },
        capture(&context, generation),
    )
    .expect("private futex continuation");
    private.bind_product_futex(&futex);
    let mut registration = service.prepare_registration(&private);
    service.enroll(&mut registration).expect("enroll futex");
    assert_eq!(
        await_event(&service, registration.wake_token())
            .expect("event-before-registration generation recheck"),
        ContinuationEvent::Ready
    );
    drop(private);

    let word = std::sync::atomic::AtomicU32::new(7);
    let location = direct_shared_word_location(&word);
    let shared = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSharedWord {
            location,
            waiter_key: location.waiter_key(),
            generation: context
                .kernel()
                .shared_futex()
                .table()
                .prepare_wait(shared_queue_key(location)),
            value: 7,
            sysv: None,
        },
        capture(&context, generation),
    )
    .expect("shared-word continuation");
    let mut registration = service.prepare_registration(&shared);
    service
        .enroll(&mut registration)
        .expect("enroll shared word");
    word.store(8, Ordering::Release);
    context
        .kernel()
        .shared_futex()
        .table()
        .wake(shared_queue_key(location), 1);
    assert_eq!(
        await_event(&service, registration.wake_token()).expect("shared word durable recheck"),
        ContinuationEvent::Ready
    );
}

#[test]
fn two_live_shared_word_owners_do_not_consume_each_others_wake() {
    let (kernel_a, context_a) = bootstrap(15_234);
    let context_b = kernel_a
        .prepare_container_root(
            ThreadId::synthetic_for_tests(15235),
            None,
            "second futex task".to_owned(),
            Arc::new(crate::kernel::Container::new(
                crate::kernel::LaunchContext::unmanaged(crate::kernel::RunId::new(
                    "second futex task",
                )),
            )),
            None,
        )
        .expect("prepare second task")
        .commit()
        .expect("second task");
    let kernel_b = Arc::clone(&kernel_a);
    let generation_a = publish(&context_a, 0x556);
    let generation_b = publish(&context_b, 0x557);
    let service_a = CarrierWaitService::new(Arc::new(Scheduler::new(kernel_a)));
    let service_b = CarrierWaitService::new(Arc::new(Scheduler::new(kernel_b)));
    let word_a = std::sync::atomic::AtomicU32::new(7);
    let word_b = std::sync::atomic::AtomicU32::new(42);
    let identity_a = carrick_hal::SharedFutexFileIdentity {
        device: 0x1234,
        inode: 0,
    };
    let identity_b = carrick_hal::SharedFutexFileIdentity {
        device: 0x1234 ^ 1_u64.rotate_left(32),
        inode: 1,
    };
    let offset = 0x40;
    let hint_a = carrick_host::futex_key::shared_futex_waiter_key(identity_a, offset);
    let hint_b = carrick_host::futex_key::shared_futex_waiter_key(identity_b, offset);
    assert_eq!(hint_a, hint_b, "force the legacy hash collision");
    let location_a = SharedFutexLocation::File {
        word: HostVa::new((&word_a as *const std::sync::atomic::AtomicU32) as usize),
        identity: identity_a,
        offset,
        waiter_key: hint_a,
    };
    let location_b = SharedFutexLocation::File {
        word: HostVa::new((&word_b as *const std::sync::atomic::AtomicU32) as usize),
        identity: identity_b,
        offset,
        waiter_key: hint_b,
    };
    assert_ne!(location_a.key(), location_b.key());
    assert_ne!(shared_queue_key(location_a), shared_queue_key(location_b));
    let table = context_a.kernel().shared_futex().table();

    // Enroll B first. A one-waiter wake on A must never retire B's wait,
    // even though the old hash would have put both owners on one queue.
    let mut b = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSharedWord {
            location: location_b,
            waiter_key: location_b.waiter_key(),
            generation: table.prepare_wait(shared_queue_key(location_b)),
            value: 42,
            sysv: None,
        },
        capture(&context_b, generation_b),
    )
    .expect("second owner's wait");
    let mut registration_b = service_b.prepare_registration(&b);
    let token_b = registration_b.wake_token();
    service_b.enroll(&mut registration_b).expect("enroll B");
    b.attach_registration(registration_b).expect("attach B");

    let a = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSharedWord {
            location: location_a,
            waiter_key: location_a.waiter_key(),
            generation: table.prepare_wait(shared_queue_key(location_a)),
            value: 7,
            sysv: None,
        },
        capture(&context_a, generation_a),
    )
    .expect("first owner's wait");
    let mut registration_a = service_a.prepare_registration(&a);
    service_a.enroll(&mut registration_a).expect("enroll A");

    word_a.store(8, Ordering::Release);
    assert_eq!(table.wake(shared_queue_key(location_a), 1), 1);
    assert_eq!(
        await_event_timeout(
            &service_a,
            registration_a.wake_token(),
            Duration::from_millis(250)
        ),
        Some(Ok(ContinuationEvent::Ready)),
        "A's wake must reach A's live waiter"
    );
    assert_eq!(word_b.load(Ordering::Acquire), 42);
    assert_eq!(
        await_event_timeout(&service_b, token_b, Duration::from_millis(10)),
        None,
        "B's unchanged word must remain blocked"
    );
    assert_eq!(
        b.cancel(CancellationCause::ThreadExit).cause(),
        CancellationCause::ThreadExit
    );
}

#[test]
fn two_live_owners_of_one_shared_word_receive_one_wake_each() {
    let (kernel_a, context_a) = bootstrap(15_236);
    let context_b = kernel_a
        .prepare_container_root(
            ThreadId::synthetic_for_tests(15235),
            None,
            "second futex task".to_owned(),
            Arc::new(crate::kernel::Container::new(
                crate::kernel::LaunchContext::unmanaged(crate::kernel::RunId::new(
                    "second futex task",
                )),
            )),
            None,
        )
        .expect("prepare second task")
        .commit()
        .expect("second task");
    let kernel_b = Arc::clone(&kernel_a);
    let generation_a = publish(&context_a, 0x558);
    let generation_b = publish(&context_b, 0x559);
    let service_a = CarrierWaitService::new(Arc::new(Scheduler::new(kernel_a)));
    let service_b = CarrierWaitService::new(Arc::new(Scheduler::new(kernel_b)));
    let word = std::sync::atomic::AtomicU32::new(7);
    let location = direct_shared_word_location(&word);
    let table = context_a.kernel().shared_futex().table();

    let a = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSharedWord {
            location,
            waiter_key: location.waiter_key(),
            generation: table.prepare_wait(shared_queue_key(location)),
            value: 7,
            sysv: None,
        },
        capture(&context_a, generation_a),
    )
    .expect("first owner's wait");
    let mut registration_a = service_a.prepare_registration(&a);
    service_a.enroll(&mut registration_a).expect("enroll A");

    let b = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSharedWord {
            location,
            waiter_key: location.waiter_key(),
            generation: table.prepare_wait(shared_queue_key(location)),
            value: 7,
            sysv: None,
        },
        capture(&context_b, generation_b),
    )
    .expect("second owner's wait");
    let mut registration_b = service_b.prepare_registration(&b);
    service_b.enroll(&mut registration_b).expect("enroll B");

    word.store(8, Ordering::Release);
    assert_eq!(table.wake(shared_queue_key(location), 1), 1);
    assert_eq!(
        await_event_timeout(
            &service_a,
            registration_a.wake_token(),
            Duration::from_millis(250)
        ),
        Some(Ok(ContinuationEvent::Ready))
    );
    assert_eq!(
        await_event_timeout(
            &service_b,
            registration_b.wake_token(),
            Duration::from_millis(10)
        ),
        None,
        "FUTEX_WAKE(1) must leave the second waiter queued"
    );
    assert_eq!(table.wake(shared_queue_key(location), 1), 1);
    assert_eq!(
        await_event_timeout(
            &service_b,
            registration_b.wake_token(),
            Duration::from_millis(250)
        ),
        Some(Ok(ContinuationEvent::Ready))
    );
}

#[test]
fn two_kernels_with_the_same_file_word_do_not_share_wakes() {
    let (kernel_a, context_a) = bootstrap(15_238);
    let (kernel_b, context_b) = bootstrap(15_239);
    let generation_a = publish(&context_a, 0x55a);
    let generation_b = publish(&context_b, 0x55b);
    let service_a = CarrierWaitService::new(Arc::new(Scheduler::new(kernel_a)));
    let service_b = CarrierWaitService::new(Arc::new(Scheduler::new(kernel_b)));
    let word = std::sync::atomic::AtomicU32::new(7);
    let location = SharedFutexLocation::File {
        word: HostVa::new(std::ptr::from_ref(&word) as usize),
        identity: carrick_hal::SharedFutexFileIdentity {
            device: 42,
            inode: 73,
        },
        offset: 64,
        waiter_key: 0x55a,
    };
    let table_a = context_a.kernel().shared_futex().table();
    let table_b = context_b.kernel().shared_futex().table();
    let make_wait = |context: &KernelContext, generation, table: &FutexTable| {
        BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::SharedFutexWait {
                target: SharedFutexTarget::new(location, location.waiter_key()),
                generation: table.prepare_wait(shared_queue_key(location)),
                value: 7,
                timeout: Some(Duration::from_secs(5)),
            },
            capture(context, generation),
        )
        .expect("shared file wait")
    };
    // B enrolls first: an accidentally shared table deterministically gives
    // A's first counted wake to B, even with identical live host backing.
    let b = make_wait(&context_b, generation_b, table_b);
    let mut registration_b = service_b.prepare_registration(&b);
    service_b.enroll(&mut registration_b).expect("enroll B");
    let a = make_wait(&context_a, generation_a, table_a);
    let mut registration_a = service_a.prepare_registration(&a);
    service_a.enroll(&mut registration_a).expect("enroll A");
    assert_eq!(table_a.wake(shared_queue_key(location), 1), 1);
    let mut event_b = Box::pin(service_b.event(registration_b.wake_token()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        event_b.as_mut().poll(&mut cx).is_pending(),
        "kernel A woke kernel B's waiter on the same file word"
    );
    assert_eq!(
        await_event_timeout(
            &service_a,
            registration_a.wake_token(),
            Duration::from_millis(250)
        ),
        Some(Ok(ContinuationEvent::Ready))
    );
    assert_eq!(
        table_a.wake(shared_queue_key(location), 1),
        0,
        "A must contain no cross-instance waiter entries"
    );
    assert_eq!(table_b.wake(shared_queue_key(location), 1), 1);
    assert_eq!(
        await_event_timeout(
            &service_b,
            registration_b.wake_token(),
            Duration::from_millis(250)
        ),
        Some(Ok(ContinuationEvent::Ready))
    );
}

#[test]
fn shared_reactor_drives_write_record_signal_and_vfork_sources() {
    let (kernel, context) = bootstrap(15_233);
    let generation = publish(&context, 0x554);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);

    let pipe = pipe_pair();
    let write = BlockingWrite::for_tests(
        pipe[1],
        vec![1, 2, 3, 4],
        2,
        context.thread().registry_id(),
        false,
    )
    .expect("write state");
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingWrite(write),
        capture(&context, generation),
    )
    .expect("write continuation");
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll write");
    assert_eq!(
        await_event(&service, registration.wake_token()).expect("write completion"),
        ContinuationEvent::Ready
    );
    continuation
        .attach_registration(registration)
        .expect("attach write registration");
    let completion = continuation
        .resume(ContinuationEvent::Ready, &context)
        .expect("resume write")
        .completion;
    assert!(matches!(
        completion,
        ContinuationCompletion::BlockingWrite {
            outcome: BlockingWriteOutcome::Return(4),
            ..
        }
    ));
    close_pair(pipe);

    // The record-lock source is carrick's own logical table (the host
    // `fcntl` transport is gone), so the reactor reaches its terminal
    // result when the conflicting holder releases — not when a host
    // descriptor errors out.
    let record_contention = crate::dispatch::RecordLockContentionFixture::new();
    let lock = record_contention.waiter(ThreadId::synthetic_for_tests(15_241), 7);
    let lock_continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingRecordLock(lock),
        capture(&context, generation),
    )
    .expect("record continuation");
    let mut registration = service.prepare_registration(&lock_continuation);
    service.enroll(&mut registration).expect("enroll record");
    let record_token = registration.wake_token();
    record_contention.release_blocker();
    service.nudge_reactor_for_test();
    assert_eq!(
        await_event(&service, record_token).expect("record terminal result"),
        ContinuationEvent::Ready
    );
    drop(lock_continuation);

    let signal_continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSignals {
            wait_set: SigSet::from_raw(1 << 9),
            block_mask: SigBlockMask::NONE,
            timeout: None,
        },
        capture(&context, generation),
    )
    .expect("signal continuation");
    let mut registration = service.prepare_registration(&signal_continuation);
    service.enroll(&mut registration).expect("enroll signal");
    context.signal_authority().enqueue_thread_standard(
        crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1"),
        None,
    );
    context.task().wake();
    assert_eq!(
        await_event(&service, registration.wake_token()).expect("task signal source"),
        ContinuationEvent::Ready
    );
    drop(signal_continuation);

    let plan =
        ClonePlan::from_flags(LinuxCloneFlags::VFORK | LinuxCloneFlags::VM).expect("vfork plan");
    let published = kernel
        .reserve_fork(&context, plan, "reactor vfork".to_owned(), None)
        .expect("reserve")
        .prepare_reference(ThreadId::synthetic_for_tests(15_234))
        .expect("prepare")
        .commit()
        .expect("commit");
    let (child, wait) = published.into_parts().expect("child start");
    let wait = wait.expect("parent wait");
    let current = context
        .task_binding()
        .capture(context.thread().key().tid)
        .expect("current parent");
    let mut vfork = BlockedContinuation::from_vfork_parent(
        capture(&current, generation),
        child.task().key(),
        wait,
    )
    .expect("vfork continuation");
    let mut registration = service.prepare_registration(&vfork);
    service.enroll(&mut registration).expect("enroll vfork");
    let vfork_token = registration.wake_token();
    kernel.publish_task_event_and_wake(context.task().key(), || true);
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&vfork_token.continuation())
            .expect("vfork registration after unrelated parent task event")
            .state,
        RegistrationState::Enrolled,
        "a parent task event must not release vfork before the exact child exec/exit gate",
    );
    context.signal_authority().enqueue_thread_standard(
        crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1"),
        None,
    );
    context.task().wake();
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&vfork_token.continuation())
            .expect("vfork registration after deliverable parent signal")
            .state,
        RegistrationState::Enrolled,
        "a deliverable parent signal must remain pending until the exact vfork child release",
    );
    kernel
        .exit_task(
            child.task().key().id,
            crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
            None,
        )
        .expect("exit vfork child");
    assert_eq!(
        await_event(&service, registration.wake_token()).expect("vfork release source"),
        ContinuationEvent::Ready
    );
    let fresh = context
        .task_binding()
        .capture(context.thread().key().tid)
        .expect("parent context after child exit");
    assert_ne!(fresh.revision(), context.revision());
    vfork
        .attach_registration(registration)
        .expect("attach released vfork registration");
    assert_eq!(
        vfork
            .resume(ContinuationEvent::Ready, &fresh)
            .expect("revision advance from child exit is legitimate")
            .completion,
        ContinuationCompletion::Return(i64::from(child.task().key().id.raw()))
    );

    let published = kernel
        .reserve_fork(&fresh, plan, "reactor killable vfork".to_owned(), None)
        .expect("reserve killable vfork")
        .prepare_reference(ThreadId::synthetic_for_tests(15_235))
        .expect("prepare killable vfork")
        .commit()
        .expect("commit killable vfork");
    let (kill_child, kill_wait) = published.into_parts().expect("start killable vfork child");
    let kill_wait = kill_wait.expect("killable parent wait");
    let kill_context = fresh
        .task_binding()
        .capture(fresh.thread().key().tid)
        .expect("current killable vfork parent");
    let mut killable_vfork = BlockedContinuation::from_vfork_parent(
        capture(&kill_context, generation),
        kill_child.task().key(),
        kill_wait.clone(),
    )
    .expect("killable vfork continuation");
    let mut kill_registration = service.prepare_registration(&killable_vfork);
    service
        .enroll(&mut kill_registration)
        .expect("enroll killable vfork");
    kill_context.signal_authority().enqueue_thread_standard(
        crate::kernel::LinuxSignal::for_signal_number(crate::linux_abi::LINUX_SIGKILL)
            .expect("SIGKILL"),
        None,
    );
    kill_context.task().wake();
    let kill_event = await_event(&service, kill_registration.wake_token())
        .expect("SIGKILL interrupts TASK_KILLABLE vfork wait");
    assert!(matches!(
        &kill_event,
        ContinuationEvent::ReservedSignal(signal)
            if signal.signum() == crate::linux_abi::LINUX_SIGKILL
    ));
    assert_eq!(kill_wait.released_reason(), None);
    killable_vfork
        .attach_registration(kill_registration)
        .expect("attach SIGKILL vfork registration");
    let kill_result = killable_vfork
        .resume(kill_event, &kill_context)
        .expect("resume vfork for fatal signal delivery");
    assert_eq!(
        kill_result.completion,
        ContinuationCompletion::Errno(crate::linux_abi::LINUX_EINTR)
    );
    assert_eq!(
        kill_result
            .reserved_signal()
            .expect("reserved fatal signal")
            .signum(),
        crate::linux_abi::LINUX_SIGKILL
    );
    kernel
        .exit_task(
            kill_child.task().key().id,
            crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
            None,
        )
        .expect("retire killable vfork child after parent cancellation");
}

#[test]
fn kernel_owned_continuation_does_not_form_a_thread_or_kernel_arc_cycle() {
    let mut fixture = race_fixture(15_235);
    let thread = Arc::downgrade(fixture.context.thread());
    fixture
        .scheduler
        .begin_switch_out(&fixture.running)
        .expect("switch out");
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enroll");
    fixture
        .scheduler
        .settle_blocked_continuation(fixture.running, fixture.continuation, fixture.registration)
        .expect("block");
    drop(fixture.context);
    drop(fixture.service);
    drop(fixture.scheduler);
    assert!(
        thread.upgrade().is_none(),
        "Kernel Thread -> continuation -> KernelContext would be an unreclaimable cycle"
    );
}

#[test]
fn readiness_cancellation_race_retires_ready_before_resume_admission() {
    for pid in 15_300..15_364 {
        let mut fixture = race_fixture(pid);
        // Ready reaches the task only once enrolment has completed.
        fixture
            .service
            .enroll(&mut fixture.registration)
            .expect("enrol before the race");
        let token = fixture.registration.wake_token();
        let barrier = Arc::new(Barrier::new(4));
        let publish_service = Arc::clone(&fixture.service);
        let publish_barrier = Arc::clone(&barrier);
        let publish = thread::spawn(move || {
            publish_barrier.wait();
            publish_service.publish_ready(token)
        });
        let timeout_service = Arc::clone(&fixture.service);
        let timeout_barrier = Arc::clone(&barrier);
        let timeout = thread::spawn(move || {
            timeout_barrier.wait();
            timeout_service
                .inner
                .publish_event(token, ContinuationEvent::Timeout)
        });
        let cancel_service = Arc::clone(&fixture.service);
        let cancel_barrier = Arc::clone(&barrier);
        let registration = fixture.registration;
        let cancel = thread::spawn(move || {
            cancel_barrier.wait();
            cancel_service.cancel_registration(registration)
        });
        barrier.wait();
        let ready = publish.join().expect("ready publisher");
        let timed_out = timeout.join().expect("timeout publisher");
        let cancelled = cancel.join().expect("canceller");
        assert!(
            !(ready.accepted() && timed_out.accepted()),
            "readiness and timeout still have one publication winner"
        );
        assert!(
            cancelled.is_ok(),
            "cancellation wins before resume admission"
        );
        assert_eq!(
            await_event(&fixture.service, token),
            Err(WaitServiceError::Cancelled(
                CancellationCause::ServiceShutdown
            )),
        );
        if ready.accepted() || timed_out.accepted() {
            assert!(matches!(
                fixture.context.thread().execution_state(),
                ThreadExecutionState::Running {
                    wake_pending: true,
                    ..
                }
            ));
        } else {
            assert!(matches!(
                fixture.context.thread().execution_state(),
                ThreadExecutionState::Running {
                    wake_pending: false,
                    ..
                }
            ));
        }
        drop(fixture.continuation);
    }
}

#[test]
fn duplicate_ready_is_rejected_and_cancel_after_ready_retires_without_extra_wake() {
    let mut fixture = race_fixture(15_365);
    // Ready reaches the task only once enrolment has completed.
    fixture
        .service
        .enroll(&mut fixture.registration)
        .expect("enrol before publication");
    let token = fixture.registration.wake_token();
    let first = fixture.service.publish_ready(token);
    assert!(first.accepted());
    assert!(first.first_publication());
    let duplicate = fixture.service.publish_ready(token);
    assert!(!duplicate.accepted());
    assert!(!duplicate.first_publication());
    fixture
        .service
        .cancel_registration(fixture.registration)
        .expect("Ready is cancellable before resume admission");
    assert_eq!(
        await_event(&fixture.service, token),
        Err(WaitServiceError::Cancelled(
            CancellationCause::ServiceShutdown
        )),
    );
    assert!(matches!(
        fixture.context.thread().execution_state(),
        ThreadExecutionState::Running {
            wake_pending: true,
            ..
        }
    ));
}

#[test]
fn capture_uses_live_lease_mm_and_independent_asid_authority() {
    let (_kernel, context) = bootstrap(15_366);
    let mm = context.shared().mm().id();
    let independent_asid = mm.raw().checked_add(0x4000).expect("test asid");
    context
        .thread()
        .publish_initial_task_state(task_state_with_asid(&context, 0x701, independent_asid))
        .expect("publish independent ASID snapshot");
    let executor =
        crate::kernel::objects::ExecutorId::for_transitional_thread(context.thread().registry_id())
            .expect("executor");
    let lease = context.thread().claim_runnable(executor).expect("lease");
    let capture = ContinuationCapture::from_lease(
        &context,
        &lease,
        request(73),
        RestartClass::RestartSyscall,
    )
    .expect("lease-derived capture");
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(1),
            remaining: None,
        },
        capture,
    )
    .expect("continuation");
    assert_eq!(continuation.authority().mm(), mm);
    assert_eq!(continuation.authority().asid_generation(), independent_asid);
    assert_eq!(continuation.authority().task_revision(), context.revision());
    drop(lease);
}

#[test]
fn same_task_same_mm_revision_drift_reauthorizes_variant_resources() {
    let (kernel, context) = bootstrap(15_367);
    let generation = publish(&context, 0x702);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(1),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("continuation");
    let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
    let published = kernel
        .reserve_fork(&context, plan, "revision drift child".to_owned(), None)
        .expect("reserve fork")
        .prepare_reference(ThreadId::synthetic_for_tests(15_368))
        .expect("prepare fork")
        .commit()
        .expect("commit fork");
    let (_child, no_vfork_wait) = published.into_parts().expect("start child");
    assert!(no_vfork_wait.is_none());
    let fresh = context
        .task_binding()
        .capture(context.thread().key().tid)
        .expect("fresh same-task context");
    assert_eq!(fresh.task().key(), context.task().key());
    assert_eq!(fresh.shared().mm().id(), context.shared().mm().id());
    assert_ne!(fresh.revision(), context.revision());
    assert!(
        continuation
            .resume(ContinuationEvent::Ready, &fresh)
            .is_ok()
    );
}

#[test]
fn signal_restart_is_derived_from_captured_kernel_action_not_event_input() {
    let (_kernel, context) = bootstrap(15_369);
    let generation = publish(&context, 0x703);
    let signal = crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");
    let persistent = SigSet::EMPTY.with(10);
    context.signal_authority().set_blocked(persistent);
    let mut action = carrick_abi::LinuxSigaction::empty();
    action.sa_handler = 0x1234;
    action.sa_flags = carrick_abi::LINUX_SA_RESTART;
    let authority = context.signal_authority();
    authority.install_action(signal, action);
    authority.enqueue_thread_standard(signal, None);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::Replace(SigSet::EMPTY),
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("restartable continuation");
    continuation.install_temporary_signal_mask(&context);
    let result = continuation
        .resume(ContinuationEvent::Signal, &context)
        .expect("signal completion");
    assert_eq!(result.restart(), RestartDecision::Restart);
    assert_eq!(
        result.completion,
        ContinuationCompletion::Errno(LINUX_EINTR)
    );
    assert_eq!(context.signal_authority().blocked(), SigSet::EMPTY);
    assert_eq!(
        context.signal_authority().armed_restore_mask(),
        Some(persistent)
    );
}

#[test]
fn reserved_signal_keeps_exact_action_when_opposite_restart_signal_arrives_before_resume() {
    let (_kernel, context) = bootstrap(153_692);
    let generation = publish(&context, 0x707);
    let first = crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");
    let second = crate::kernel::LinuxSignal::for_signal_number(12).expect("SIGUSR2");
    let mut restart = carrick_abi::LinuxSigaction::empty();
    restart.sa_handler = 0x1110;
    restart.sa_flags = carrick_abi::LINUX_SA_RESTART;
    let mut no_restart = carrick_abi::LinuxSigaction::empty();
    no_restart.sa_handler = 0x2220;
    context.signal_authority().install_action(first, restart);
    context
        .signal_authority()
        .install_action(second, no_restart);
    context
        .signal_authority()
        .enqueue_thread_standard(first, None);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("continuation");
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("first signal readiness");
    assert_eq!(
        event.reserved_signal().expect("exact reservation").signum(),
        10
    );

    context
        .signal_authority()
        .enqueue_thread_standard(second, None);
    let result = continuation.resume(event, &context).expect("resume");
    assert_eq!(result.restart(), RestartDecision::Restart);
    let reserved = result.reserved_signal().expect("reserved delivery");
    assert_eq!(reserved.signum(), 10);
    assert_eq!(reserved.action(), restart);
    assert_ne!(reserved.action(), no_restart);
}

#[test]
fn ignored_lower_signal_does_not_hide_next_exact_deliverable_reservation() {
    let (_kernel, context) = bootstrap(153_694);
    let generation = publish(&context, 0x709);
    let ignored = crate::kernel::LinuxSignal::for_signal_number(17).expect("SIGCHLD");
    let caught = crate::kernel::LinuxSignal::for_signal_number(18).expect("signal 18");
    let mut ignore_action = carrick_abi::LinuxSigaction::empty();
    ignore_action.sa_handler = carrick_abi::LINUX_SIG_IGN;
    let mut caught_action = carrick_abi::LinuxSigaction::empty();
    caught_action.sa_handler = 0x4440;
    let authority = context.signal_authority();
    authority.install_action(ignored, ignore_action);
    authority.install_action(caught, caught_action);
    authority.enqueue_thread_standard(ignored, None);
    authority.enqueue_thread_standard(caught, None);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("continuation");
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("caught signal behind ignored SIGCHLD");
    assert_eq!(event.reserved_signal().expect("reservation").signum(), 18);
}

#[test]
fn kernel_signal_reservation_is_atomic_across_two_waiters_and_two_instances() {
    let (_kernel, context) = bootstrap(153_695);
    let authority = context.signal_authority();
    for signum in [10, 12] {
        let signal = crate::kernel::LinuxSignal::for_signal_number(signum).expect("signal");
        let mut action = carrick_abi::LinuxSigaction::empty();
        action.sa_handler = 0x5000 + signum as u64;
        authority.install_action(signal, action);
        authority.enqueue_thread_standard(signal, None);
    }
    let barrier = Arc::new(Barrier::new(3));
    let mut waiters = Vec::new();
    for _ in 0..2 {
        let authority = authority.clone();
        let barrier = Arc::clone(&barrier);
        waiters.push(thread::spawn(move || {
            barrier.wait();
            authority
                .reserve_deliverable_for_wait(WaitSigMask::NONE)
                .expect("one exact reservation")
        }));
    }
    barrier.wait();
    let mut reserved = waiters
        .into_iter()
        .map(|waiter| waiter.join().expect("reservation waiter"))
        .collect::<Vec<_>>();
    reserved.sort_unstable_by_key(|reservation| reservation.signum());
    assert_eq!(
        reserved
            .iter()
            .map(|reservation| reservation.signum())
            .collect::<Vec<_>>(),
        vec![10, 12]
    );
    for reservation in reserved {
        let delivery = ReservedSignal::from_kernel_reservation(authority.clone(), reservation);
        assert!(delivery.consume(), "exact signal delivers once");
        assert!(!delivery.consume(), "duplicate delivery is rejected");
    }
    assert!(authority.thread_pending().is_empty());
}

#[test]
fn kernel_signal_reservation_linearizes_disposition_and_mask_changes() {
    for (pid, initial_handler, replacement_handler) in [
        (153_696, 0x6000, carrick_abi::LINUX_SIG_IGN),
        (153_697, carrick_abi::LINUX_SIG_IGN, 0x7000),
    ] {
        let (_kernel, context) = bootstrap(pid);
        let authority = context.signal_authority();
        let signal = crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");
        let mut initial = carrick_abi::LinuxSigaction::empty();
        initial.sa_handler = initial_handler;
        authority.install_action(signal, initial);
        authority.enqueue_thread_standard(signal, None);
        let barrier = Arc::new(Barrier::new(3));
        let reserve_authority = authority.clone();
        let reserve_barrier = Arc::clone(&barrier);
        let reserver = thread::spawn(move || {
            reserve_barrier.wait();
            reserve_authority.reserve_deliverable_for_wait(WaitSigMask::NONE)
        });
        let action_authority = authority.clone();
        let action_barrier = Arc::clone(&barrier);
        let changer = thread::spawn(move || {
            action_barrier.wait();
            let mut replacement = carrick_abi::LinuxSigaction::empty();
            replacement.sa_handler = replacement_handler;
            action_authority.install_action(signal, replacement);
        });
        barrier.wait();
        changer.join().expect("action changer");
        if let Some(reservation) = reserver.join().expect("reserver") {
            let handler = reservation.action().sa_handler;
            assert_ne!(handler, carrick_abi::LINUX_SIG_IGN);
            assert!(handler == initial_handler || handler == replacement_handler);
        }
        assert!(
            authority.thread_pending().is_empty(),
            "the transaction either reserves the caught instance or discards the ignored instance"
        );
    }

    let (_kernel, context) = bootstrap(153_698);
    let authority = context.signal_authority();
    let signal = crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");
    let mut action = carrick_abi::LinuxSigaction::empty();
    action.sa_handler = 0x8000;
    authority.install_action(signal, action);
    authority.enqueue_thread_standard(signal, None);
    let barrier = Arc::new(Barrier::new(3));
    let reserve_authority = authority.clone();
    let reserve_barrier = Arc::clone(&barrier);
    let reserver = thread::spawn(move || {
        reserve_barrier.wait();
        reserve_authority.reserve_deliverable_for_wait(WaitSigMask::NONE)
    });
    let mask_authority = authority.clone();
    let mask_barrier = Arc::clone(&barrier);
    let masker = thread::spawn(move || {
        mask_barrier.wait();
        mask_authority.set_blocked(SigSet::EMPTY.with(10));
    });
    barrier.wait();
    masker.join().expect("mask changer");
    match reserver.join().expect("mask reserver") {
        Some(reservation) => {
            assert!(!reservation.effective_mask().contains(10));
            assert!(authority.thread_pending().is_empty());
        }
        None => {
            assert!(authority.thread_pending().contains(10));
            assert!(authority.blocked().contains(10));
        }
    }
}

#[test]
fn partial_blocking_write_never_restarts_after_caught_sa_restart_signal() {
    let (_kernel, context) = bootstrap(153_691);
    let generation = publish(&context, 0x706);
    let signal = crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");
    let mut action = carrick_abi::LinuxSigaction::empty();
    action.sa_handler = 0x1234;
    action.sa_flags = carrick_abi::LINUX_SA_RESTART;
    context.signal_authority().install_action(signal, action);
    context
        .signal_authority()
        .enqueue_thread_standard(signal, None);
    let fds = pipe_pair();
    let write = BlockingWrite::for_tests(
        fds[1],
        vec![1, 2, 3, 4],
        2,
        ThreadId::synthetic_for_tests(153_691),
        false,
    )
    .expect("partial blocking write");
    close_pair(fds);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingWrite(write),
        capture(&context, generation),
    )
    .expect("partial write continuation");
    let result = continuation
        .resume(ContinuationEvent::Signal, &context)
        .expect("partial signal result");
    assert_eq!(result.restart(), RestartDecision::NoRestart);
    assert_eq!(result.completion, ContinuationCompletion::Return(2));
}

#[test]
fn signal_readiness_honors_replace_additive_ignore_and_live_restart_action() {
    let (kernel, context) = bootstrap(15_370);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let usr1 = crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");
    let usr1_set = SigSet::from_raw(1 << 9);
    context.signal_authority().set_blocked(usr1_set);
    let generation = publish(&context, 0x704);

    let replacement = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::Replace(SigSet::EMPTY),
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("replacement-mask continuation");
    let mut replacement_registration = service.prepare_registration(&replacement);
    service
        .enroll(&mut replacement_registration)
        .expect("enroll replacement mask");
    context
        .signal_authority()
        .enqueue_thread_standard(usr1, None);
    context.task().wake();
    let event = await_event(&service, replacement_registration.wake_token())
        .expect("replacement mask unblocks SIGUSR1");
    assert_eq!(
        event.reserved_signal().expect("reserved SIGUSR1").signum(),
        10
    );
    let result = replacement
        .resume(event, &context)
        .expect("replacement resume");
    assert_eq!(result.restart(), RestartDecision::NoRestart);
    assert_eq!(context.signal_authority().blocked(), SigSet::EMPTY);
    assert_eq!(
        context.signal_authority().armed_restore_mask(),
        Some(usr1_set)
    );
    result
        .reserved_signal()
        .expect("reserved default delivery")
        .restore_persistent_after_default_action();
    assert_eq!(context.signal_authority().blocked(), usr1_set);

    let (kernel, context) = bootstrap(15_371);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let generation = publish(&context, 0x705);
    let additive = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::Additive(usr1_set),
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("additive-mask continuation");
    let mut additive_registration = service.prepare_registration(&additive);
    service
        .enroll(&mut additive_registration)
        .expect("enroll additive mask");
    context
        .signal_authority()
        .enqueue_thread_standard(usr1, None);
    context.task().wake();
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&additive_registration.wake_token().continuation())
            .expect("additive registration")
            .state,
        RegistrationState::Enrolled
    );

    let chld = crate::kernel::LinuxSignal::for_signal_number(17).expect("SIGCHLD");
    let mut ignored = carrick_abi::LinuxSigaction::empty();
    ignored.sa_handler = carrick_abi::LINUX_SIG_IGN;
    context.signal_authority().install_action(chld, ignored);
    context
        .signal_authority()
        .enqueue_thread_standard(chld, None);
    context.task().wake();
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&additive_registration.wake_token().continuation())
            .expect("ignored-signal registration")
            .state,
        RegistrationState::Enrolled
    );
    service
        .cancel_registration(additive_registration)
        .expect("cancel masked wait");
}

#[test]
fn failed_initial_submission_retires_exact_runnable_without_queue_row() {
    let (kernel, context) = bootstrap(15_460);
    let scheduler = Scheduler::new(kernel);
    let generation = publish(&context, 0x900);
    assert_eq!(scheduler.queued_len(), 0);
    context
        .thread()
        .fail_runnable_generation(
            generation,
            crate::kernel::objects::ExecutionFailure::SnapshotSaveFailed,
        )
        .expect("exact bootstrap failure");
    assert!(matches!(
        context.thread().execution_state(),
        ThreadExecutionState::Failed {
            generation: failed,
            reason: crate::kernel::objects::ExecutionFailure::SnapshotSaveFailed,
        } if failed == generation
    ));
    assert_eq!(scheduler.queued_len(), 0);
}

#[test]
fn indefinite_registration_has_no_synthetic_timeout_or_periodic_probe_deadline() {
    let (kernel, context) = bootstrap(15_370);
    let generation = publish(&context, 0x704);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("indefinite continuation");
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll indefinite");
    assert_eq!(continuation.deadline(), None);
    let state = service
        .registration_timing(registration.wake_token())
        .expect("registration timing");
    assert_eq!(state.deadline(), None);
    assert!(!state.has_periodic_probe());
}

/// The reactor's per-cycle cost must not grow with the number of parked
/// tasks. Before `ReactorWorkSet`, one cycle scanned every registration
/// three times — poll set, expired deadlines, record locks — so a carrier
/// with 256 sleepers paid 256 row visits on the wake path of the ONE
/// registration that actually had a readiness fd. Ablate the index (walk
/// `state.entries` again in the cycle) and this fails with visits ~=257.
/// The index is only sound if it answers exactly what the full scan did.
/// Every question the reactor asks is checked against the scan it replaced,
/// across the state transitions that move a row in or out of the work set.
#[test]
fn the_reactor_work_set_answers_exactly_what_a_full_scan_would() {
    fn scan_nearest(state: &CarrierWaitState) -> Option<Instant> {
        state
            .entries
            .values()
            .filter(|entry| entry.state == RegistrationState::Enrolled)
            .filter_map(|entry| entry.deadline)
            .min()
    }
    fn scan_expired(state: &CarrierWaitState, now: Instant) -> Vec<ContinuationId> {
        let mut ids: Vec<_> = state
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.state == RegistrationState::Enrolled
                    && entry.deadline.is_some_and(|deadline| now >= deadline)
            })
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }
    fn scan_pollable(state: &CarrierWaitState) -> Vec<ContinuationId> {
        let mut ids: Vec<_> = state
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.state == RegistrationState::Enrolled && entry.probe.contributes_pollfds()
            })
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }
    fn agree(state: &CarrierWaitState, now: Instant, at: &str) {
        assert_eq!(
            state.reactor_work.nearest_deadline(),
            scan_nearest(state),
            "nearest deadline disagrees with a full scan at {at}"
        );
        assert_eq!(
            state.reactor_work.expired_at(now).collect::<Vec<_>>(),
            scan_expired(state, now),
            "expired set disagrees with a full scan at {at}"
        );
        assert_eq!(
            state
                .reactor_work
                .pollable
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            scan_pollable(state),
            "pollable set disagrees with a full scan at {at}"
        );
    }

    let (kernel, context) = bootstrap(15_373);
    let generation = publish(&context, 0x707);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);
    let now = Instant::now();
    let mut owned = Vec::new();
    for index in 0..8 {
        let continuation = if index % 2 == 0 {
            BlockedContinuation::from_dispatch_outcome(
                DispatchOutcome::WaitOnSleep {
                    duration: Duration::from_millis(10 * (index + 1)),
                    remaining: None,
                },
                capture(&context, generation),
            )
        } else {
            BlockedContinuation::from_dispatch_outcome(
                DispatchOutcome::WaitOnFds {
                    fds: WaitFds::empty(),
                    timeout: None,
                    sig_mask: WaitSigMask::NONE,
                    completion: FdWaitCompletion::Fd { on_timeout: 0 },
                },
                capture(&context, generation),
            )
        }
        .expect("continuation");
        let registration = service.prepare_registration(&continuation);
        owned.push((continuation, registration));
    }
    agree(&service.inner.state.lock(), now, "prepared");
    for (_, registration) in owned.iter_mut() {
        service.enroll(registration).expect("enroll");
    }
    agree(&service.inner.state.lock(), now, "enrolled");
    agree(
        &service.inner.state.lock(),
        now + Duration::from_secs(1),
        "enrolled, every deadline passed",
    );
    for (_, registration) in owned.iter().take(3) {
        service.inner.cancel_exact(
            registration.wake_token(),
            CancellationCause::ServiceShutdown,
        );
    }
    agree(&service.inner.state.lock(), now, "three cancelled");
    let tokens: Vec<_> = owned
        .iter()
        .skip(3)
        .map(|(_, registration)| registration.wake_token())
        .collect();
    for token in tokens {
        service.inner.publish_event(token, ContinuationEvent::Ready);
    }
    agree(&service.inner.state.lock(), now, "the rest made ready");
    {
        let mut state = service.inner.state.lock();
        let ids: Vec<_> = state.entries.keys().copied().collect();
        for id in ids {
            state.remove_registration(id);
        }
        assert!(state.reactor_work.pollable.is_empty());
        assert!(state.reactor_work.deadlines.is_empty());
        assert!(state.reactor_work.record_locks.is_empty());
        agree(&state, now, "all removed");
    }
    drop(owned);
}

/// The index is only maintained because every mutation goes through
/// `CarrierWaitState`. A bare `entries.get_mut`/`insert`/`remove` outside
/// those three mutators is how it would silently go stale, so the shape is
/// asserted rather than left to review.
#[test]
fn every_registration_mutation_goes_through_the_indexed_mutators() {
    let source = include_str!("wait_service.rs");
    let production = source
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .expect("production half of the module");
    for (needle, allowed) in [
        ("entries.get_mut(", 1usize),
        ("entries.insert(", 1),
        ("entries.remove(", 1),
        ("entries.values_mut(", 0),
        ("entries.iter_mut(", 1),
    ] {
        assert_eq!(
            production.matches(needle).count(),
            allowed,
            "`{needle}` must appear only inside CarrierWaitState's indexed mutators"
        );
    }
}

#[test]
fn a_reactor_cycle_visits_only_its_pollable_registrations() {
    let (kernel, context) = bootstrap(15_372);
    let generation = publish(&context, 0x706);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);
    let mut owned = Vec::new();
    // 256 timer-only parks: no readiness fd, nothing for a poll set.
    for _ in 0..256 {
        let continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnSleep {
                duration: Duration::from_secs(3_600),
                remaining: None,
            },
            capture(&context, generation),
        )
        .expect("timer continuation");
        let mut registration = service.prepare_registration(&continuation);
        service.enroll(&mut registration).expect("enroll");
        owned.push((continuation, registration));
    }
    // One pollable park, so the cycle has real work to do.
    let pollable = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("pollable continuation");
    let mut pollable_registration = service.prepare_registration(&pollable);
    service
        .enroll(&mut pollable_registration)
        .expect("enroll pollable");

    let before_visits = service.reactor_cycle_visits();
    let before_calls = service.reactor_poll_calls();
    let observed = service.observe_next_reactor_poll();
    service.nudge_reactor_for_test();
    observed.wait();
    assert!(
        service.reactor_poll_calls() > before_calls,
        "reactor did not complete a cycle"
    );
    let visits = service.reactor_cycle_visits() - before_visits;
    assert!(
        visits <= 8,
        "a reactor cycle visited {visits} registrations with 257 enrolled: \
         the poll set is being rebuilt by scanning the whole map"
    );
    drop(pollable);
    drop(pollable_registration);
    drop(owned);
}

#[test]
fn idle_256_indefinite_waits_use_one_blocking_poll_without_probe_storm() {
    let (kernel, context) = bootstrap(15_371);
    let generation = publish(&context, 0x705);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);
    let mut owned = Vec::new();
    for _ in 0..256 {
        let continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout: None,
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            capture(&context, generation),
        )
        .expect("indefinite continuation");
        let mut registration = service.prepare_registration(&continuation);
        service.enroll(&mut registration).expect("enroll");
        owned.push((continuation, registration));
    }
    let before = service.reactor_poll_calls();
    let observed = service.observe_next_reactor_poll();
    service.nudge_reactor_for_test();
    observed.wait();
    let after = service.reactor_poll_calls();
    assert!(
        after > before,
        "blocking reactor did not observe its control nudge"
    );
    for _ in 0..1024 {
        thread::yield_now();
    }
    assert!(service.reactor_poll_calls() <= after + 1);
    assert_eq!(service.topology().shared_reactors(), 1);
    assert_eq!(service.topology().task_waiter_threads(), 0);
    drop(owned);
}

fn host_fd_wait(
    context: &KernelContext,
    generation: ExecutionGeneration,
    read_fd: RawFd,
) -> BlockedContinuation {
    let authority = install_test_fd_authority(context, 0);
    BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::raw(vec![(read_fd, libc::POLLIN)]).with_slot_authorities(vec![authority]),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(context, generation),
    )
    .expect("host fd continuation")
}

#[test]
fn bare_stdio_skips_slot_subscription_but_remains_in_host_reactor() {
    let (kernel, context) = bootstrap(15_912);
    let generation = publish(&context, 0x912);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let fds = pipe_pair();
    let files = context.resources().files();
    let number = crate::kernel::FileSlotNumber::for_open_fd(0).unwrap();
    let authority = files.capture_slot_or_stdio_authority(number).unwrap();
    assert!(authority.is_bare_stdio());
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::raw(vec![(fds[0], libc::POLLIN)]).with_slot_authorities(vec![authority]),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .unwrap();
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).unwrap();
    assert!(
        service
            .inner
            .state
            .lock()
            .reactor_work
            .pollable
            .contains(&registration.token.continuation)
    );
    assert_eq!(unsafe { libc::write(fds[1], b"x".as_ptr().cast(), 1) }, 1);
    assert_eq!(
        await_event_timeout(&service, registration.token, Duration::from_secs(2)),
        Some(Ok(ContinuationEvent::Ready))
    );
    close_pair(fds);
}

fn fds_host_polls_on_this_thread() -> usize {
    super::readiness::FDS_HOST_POLLS.with(std::cell::Cell::get)
}

/// Work budget for one blocked host-fd wait, from prepare to its wake: one
/// reactor nudge (enroll's) and no host `poll` on the enrolling thread. It
/// used to be three nudges -- `prepare_registration`'s, which no reactor
/// work set could observe, `enroll`'s, and the reactor nudging itself when it
/// published the readiness it had just polled -- plus an enroll-time `poll`
/// the reactor repeats right after. Node's `schdiag-ev-4` capture paid 2.00
/// nudges, 0.62 polls and ~1.8 reactor cycles per blocked wait.
#[test]
fn a_blocked_host_fd_wait_costs_one_nudge_and_no_enroll_poll() {
    let (kernel, context) = bootstrap(15_911);
    let generation = publish(&context, 0x911);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let fds = pipe_pair();
    let continuation = host_fd_wait(&context, generation, fds[0]);

    let nudges = service.reactor_nudges();
    let polls = fds_host_polls_on_this_thread();
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll");
    assert_eq!(
        fds_host_polls_on_this_thread() - polls,
        0,
        "enroll sampled the host fd the reactor polls next"
    );
    assert_eq!(unsafe { libc::write(fds[1], b"x".as_ptr().cast(), 1) }, 1);
    assert_eq!(
        await_event_timeout(&service, registration.wake_token(), Duration::from_secs(5))
            .expect("bounded wait")
            .expect("fd event"),
        ContinuationEvent::Ready
    );
    assert_eq!(
        service.reactor_nudges() - nudges,
        1,
        "one blocked wait, prepare to wake, writes exactly one reactor nudge"
    );
    drop(registration);
    drop(continuation);
    close_pair(fds);
}

#[test]
fn finite_host_fd_wait_wakes_once_at_its_deadline() {
    let (kernel, context) = bootstrap(15_912);
    let generation = publish(&context, 0x912);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let fds = pipe_pair();
    let authority = install_test_fd_authority(&context, 0);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::raw(vec![(fds[0], libc::POLLIN)]).with_slot_authorities(vec![authority]),
            timeout: Some(Duration::from_millis(50)),
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("timed host fd continuation");
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll timed fd");
    assert_eq!(
        await_event_timeout(&service, registration.wake_token(), Duration::from_secs(1))
            .expect("deadline wake")
            .expect("timer event"),
        ContinuationEvent::Timeout
    );
    drop(registration);
    drop(continuation);
    close_pair(fds);
}

/// Lost-wakeup stress for the enroll path without its host `poll`: readiness
/// lands before prepare, between prepare and enroll, during enroll, or after
/// it, and every wait still wakes within a bound. Readiness that predates
/// enrollment is now found only by the reactor's level-triggered poll after
/// enroll's nudge.
#[test]
fn host_fd_readiness_racing_enrollment_is_never_lost() {
    let (kernel, context) = bootstrap(15_912);
    let generation = publish(&context, 0x912);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    for round in 0..400u32 {
        let fds = pipe_pair();
        let continuation = host_fd_wait(&context, generation, fds[0]);
        let write_fd = fds[1];
        let write =
            move || assert_eq!(unsafe { libc::write(write_fd, b"x".as_ptr().cast(), 1) }, 1);
        let token = match round % 4 {
            0 => {
                write();
                let mut registration = service.prepare_registration(&continuation);
                service.enroll(&mut registration).expect("enroll");
                registration
            }
            1 => {
                let mut registration = service.prepare_registration(&continuation);
                write();
                service.enroll(&mut registration).expect("enroll");
                registration
            }
            _ => {
                // Race the producer against prepare+enroll.
                let spins = (round * 37) % 2_000;
                let producer = thread::spawn(move || {
                    for _ in 0..spins {
                        std::hint::spin_loop();
                    }
                    write();
                });
                let mut registration = service.prepare_registration(&continuation);
                service.enroll(&mut registration).expect("enroll");
                producer.join().expect("producer");
                registration
            }
        };
        assert_eq!(
            await_event_timeout(&service, token.wake_token(), Duration::from_secs(5))
                .unwrap_or_else(|| panic!("round {round}: readiness was lost"))
                .expect("fd event"),
            ContinuationEvent::Ready,
            "round {round}"
        );
        drop(token);
        drop(continuation);
        close_pair(fds);
    }
}

fn fill_pipe(write_fd: i32) -> Vec<u8> {
    let mut total = Vec::new();
    let chunk = [0x5au8; 1024];
    unsafe {
        let flags = libc::fcntl(write_fd, libc::F_GETFL);
        libc::fcntl(write_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        loop {
            let n = libc::write(write_fd, chunk.as_ptr().cast(), chunk.len());
            if n <= 0 {
                break;
            }
            total.extend_from_slice(&chunk[..n as usize]);
        }
    }
    total
}

fn drain_pipe(read_fd: i32, count: usize) {
    let mut buf = vec![0u8; 1024];
    let mut drained = 0;
    unsafe {
        let flags = libc::fcntl(read_fd, libc::F_GETFL);
        libc::fcntl(read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    while drained < count {
        let to_read = (count - drained).min(buf.len());
        let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), to_read) };
        if n <= 0 {
            break;
        }
        drained += n as usize;
    }
}

#[test]
fn deterministic_rendezvous_enrollment_vs_reactor_host_write_interleaving() {
    let (kernel, context) = bootstrap(15_380);
    let generation = publish(&context, 0x720);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);

    let pipe = pipe_pair();
    let dummy = fill_pipe(pipe[1]);

    let payload = vec![11, 22, 33, 44];
    let write = BlockingWrite::for_tests(
        pipe[1],
        payload.clone(),
        0,
        context.thread().registry_id(),
        false,
    )
    .expect("write state");
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingWrite(write),
        capture(&context, generation),
    )
    .expect("write continuation");
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();

    // Enroll while pipe is full: recheck gets EAGAIN and parks in pollable set
    service.enroll(&mut registration).expect("enroll write");
    continuation
        .attach_registration(registration)
        .expect("attach registration");

    let (reactor_reached_tx, reactor_reached_rx) = std::sync::mpsc::sync_channel(1);
    let (enroll_done_tx, enroll_done_rx) = std::sync::mpsc::sync_channel(1);
    let enroll_done_rx = Arc::new(std::sync::Mutex::new(enroll_done_rx));

    service.set_before_host_write_hook(move || {
        let _ = reactor_reached_tx.send(());
        let _ = enroll_done_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
    });

    // Drain dummy bytes so pipe becomes writable, triggering reactor pollout
    drain_pipe(pipe[0], dummy.len());
    service.nudge_reactor_for_test();

    // Wait for reactor to reach hook before driving write
    reactor_reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reactor reached hook");

    // Concurrent thread unblocks reactor hook
    enroll_done_tx.send(()).expect("unblock reactor");

    assert_eq!(
        await_event(&service, token).expect("write event"),
        ContinuationEvent::Ready
    );

    // Verify exact pipe bytes read
    let mut buf = vec![0u8; payload.len()];
    let read_bytes = unsafe { libc::read(pipe[0], buf.as_mut_ptr().cast(), buf.len()) };
    assert_eq!(read_bytes as usize, payload.len());
    assert_eq!(buf, payload);

    let resume_outcome = continuation
        .resume(ContinuationEvent::Ready, &context)
        .expect("resume write")
        .completion;
    assert!(matches!(
        resume_outcome,
        ContinuationCompletion::BlockingWrite {
            outcome: BlockingWriteOutcome::Return(4),
            ..
        }
    ));

    service.clear_test_hooks();
    close_pair(pipe);
}

#[test]
fn cancellation_during_inflight_host_write_competing_with_ready_event_drains_safely() {
    let (kernel, context) = bootstrap(15_381);
    let generation = publish(&context, 0x721);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);

    let pipe = pipe_pair();
    let dummy = fill_pipe(pipe[1]);

    let payload = vec![1, 2, 3, 4, 5];
    let write = BlockingWrite::for_tests(
        pipe[1],
        payload.clone(),
        0,
        context.thread().registry_id(),
        false,
    )
    .expect("write state");
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingWrite(write),
        capture(&context, generation),
    )
    .expect("write continuation");
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).expect("enroll write");
    continuation
        .attach_registration(registration)
        .expect("attach registration");

    let (drive_started_tx, drive_started_rx) = std::sync::mpsc::sync_channel(1);
    let (cancel_started_tx, cancel_started_rx) = std::sync::mpsc::sync_channel(1);
    let cancel_started_rx = Arc::new(std::sync::Mutex::new(cancel_started_rx));

    service.set_inside_host_write_hook(move || {
        let _ = drive_started_tx.send(());
        let _ = cancel_started_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
    });

    // Drain dummy bytes to make pipe writable and wake reactor
    drain_pipe(pipe[0], dummy.len());
    service.nudge_reactor_for_test();

    // Wait until reactor is inside drive_blocking_write (holding OperationClaimGuard)
    drive_started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reactor started drive");

    // While HostWrite is in-flight, an independent producer publishes Ready
    let publish_receipt = service.inner.publish_event(token, ContinuationEvent::Ready);
    assert!(publish_receipt.accepted());
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("entry")
            .state,
        RegistrationState::Ready
    );

    let (cancel_done_tx, cancel_done_rx) = std::sync::mpsc::sync_channel(1);

    let cancel_thread = thread::spawn(move || {
        let receipt = continuation.cancel(CancellationCause::ProcessExit);
        cancel_done_tx.send(receipt).expect("send receipt");
    });

    // Assert that cancel CANNOT complete/retire while operation claim is held (drain blocks)
    assert!(
        cancel_done_rx
            .recv_timeout(Duration::from_millis(50))
            .is_err(),
        "cancellation must block on operation gate drain and cannot retire early"
    );

    // Tell inside hook to complete and drop OperationClaimGuard
    cancel_started_tx.send(()).expect("unblock reactor drive");

    let receipt = cancel_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("cancel completed after claim dropped");
    assert_eq!(receipt.cause(), CancellationCause::ProcessExit);
    assert_eq!(receipt.cleanup_count(), 1);

    cancel_thread.join().expect("cancel thread join");

    // Verify gate is permanently closed: no fresh drive can claim
    let entry_gate = {
        let state = service.inner.state.lock();
        let entry = state.entries.get(&token.continuation).expect("entry");
        assert_eq!(
            entry.state,
            RegistrationState::Cancelled(CancellationCause::ProcessExit)
        );
        Arc::clone(&entry.operation_gate)
    };
    assert!(entry_gate.try_claim(token).is_none());

    // Verify that publish_event after cancellation is rejected
    let publish_receipt = service.inner.publish_event(token, ContinuationEvent::Ready);
    assert!(
        !publish_receipt.accepted(),
        "publish after cancellation must be rejected"
    );

    // Verify exact pipe bytes were written by the in-flight drive before cancellation completed
    let mut buf = vec![0u8; payload.len()];
    let read_bytes = unsafe { libc::read(pipe[0], buf.as_mut_ptr().cast(), buf.len()) };
    assert_eq!(read_bytes as usize, payload.len());
    assert_eq!(buf, payload);

    service.clear_test_hooks();
    close_pair(pipe);
}

#[test]
fn incoming_drain_waker_clone_runs_outside_registration_locks() {
    struct CloneChecking {
        gate: Arc<RegistrationOperationGate>,
        service: Arc<CarrierWaitServiceInner>,
        locked_clone: AtomicBool,
    }
    unsafe fn clone_raw(data: *const ()) -> std::task::RawWaker {
        // SAFETY: every raw waker owns one Arc count of CloneChecking.
        let owner = unsafe { &*data.cast::<CloneChecking>() };
        if owner
            .gate
            .state
            .try_lock_for(Duration::from_millis(50))
            .is_none()
            || owner
                .service
                .state
                .try_lock_for(Duration::from_millis(50))
                .is_none()
        {
            owner.locked_clone.store(true, Ordering::Release);
        }
        // SAFETY: the source waker retains a live Arc throughout cloning.
        unsafe { Arc::increment_strong_count(data.cast::<CloneChecking>()) };
        std::task::RawWaker::new(data, &VTABLE)
    }
    unsafe fn drop_raw(data: *const ()) {
        // SAFETY: consume the single Arc count owned by this raw waker.
        drop(unsafe { Arc::from_raw(data.cast::<CloneChecking>()) });
    }
    unsafe fn wake_ref_raw(_: *const ()) {}
    static VTABLE: std::task::RawWakerVTable =
        std::task::RawWakerVTable::new(clone_raw, drop_raw, wake_ref_raw, drop_raw);
    let (kernel, context) = bootstrap(15_392);
    let generation = publish(&context, 0x732);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(60),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("sleep continuation");
    let registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    let gate = Arc::clone(
        &service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("prepared registration")
            .operation_gate,
    );
    let claim = gate.try_claim(token).expect("admitted operation");
    let _ = service
        .inner
        .state
        .lock()
        .cancel_all_active(CancellationCause::ProcessExit);
    let owner = Arc::new(CloneChecking {
        gate,
        service: Arc::clone(&service.inner),
        locked_clone: AtomicBool::new(false),
    });
    let data = Arc::into_raw(Arc::clone(&owner)).cast::<()>();
    // SAFETY: VTABLE retains/releases one Arc count for each owned Waker.
    let waker = unsafe { Waker::from_raw(std::task::RawWaker::new(data, &VTABLE)) };
    let mut future = service.event(token);
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(claim);
    assert!(
        !owner.locked_clone.load(Ordering::Acquire),
        "incoming drain waker clone callback must run outside both registration locks"
    );
}

#[test]
fn incoming_task_waker_clone_runs_outside_registration_locks() {
    struct CloneChecking {
        service: Arc<CarrierWaitServiceInner>,
        locked_clone: AtomicBool,
    }
    unsafe fn clone_raw(data: *const ()) -> std::task::RawWaker {
        // SAFETY: every raw waker owns one Arc count of CloneChecking.
        let owner = unsafe { &*data.cast::<CloneChecking>() };
        if owner
            .service
            .state
            .try_lock_for(Duration::from_millis(50))
            .is_none()
        {
            owner.locked_clone.store(true, Ordering::Release);
        }
        // SAFETY: the source waker retains a live Arc throughout cloning.
        unsafe { Arc::increment_strong_count(data.cast::<CloneChecking>()) };
        std::task::RawWaker::new(data, &VTABLE)
    }
    unsafe fn drop_raw(data: *const ()) {
        // SAFETY: consume the single Arc count owned by this raw waker.
        drop(unsafe { Arc::from_raw(data.cast::<CloneChecking>()) });
    }
    unsafe fn wake_ref_raw(_: *const ()) {}
    static VTABLE: std::task::RawWakerVTable =
        std::task::RawWakerVTable::new(clone_raw, drop_raw, wake_ref_raw, drop_raw);
    let (kernel, context) = bootstrap(15_393);
    let generation = publish(&context, 0x733);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(60),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("sleep continuation");
    let registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    let owner = Arc::new(CloneChecking {
        service: Arc::clone(&service.inner),
        locked_clone: AtomicBool::new(false),
    });
    let data = Arc::into_raw(Arc::clone(&owner)).cast::<()>();
    // SAFETY: VTABLE retains/releases one Arc count for each owned Waker.
    let waker = unsafe { Waker::from_raw(std::task::RawWaker::new(data, &VTABLE)) };
    let mut future = service.event(token);
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(
        !owner.locked_clone.load(Ordering::Acquire),
        "incoming task waker clone callback must run outside registration lock"
    );
}

#[test]
fn drain_waker_runs_outside_operation_gate_lock() {
    struct GateCheckingWake {
        gate: Arc<RegistrationOperationGate>,
        observed: Arc<AtomicBool>,
        unlocked: Arc<AtomicBool>,
    }
    impl std::task::Wake for GateCheckingWake {
        fn wake(self: Arc<Self>) {
            self.unlocked
                .store(self.gate.state.try_lock().is_some(), Ordering::Release);
            self.observed.store(true, Ordering::Release);
        }
    }
    let (kernel, context) = bootstrap(15_389);
    let generation = publish(&context, 0x729);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(60),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("sleep continuation");
    let registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    let gate = Arc::clone(
        &service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("prepared registration")
            .operation_gate,
    );
    let claim = gate.try_claim(token).expect("admitted operation");
    let _ = service
        .inner
        .state
        .lock()
        .cancel_all_active(CancellationCause::ProcessExit);
    let observed = Arc::new(AtomicBool::new(false));
    let unlocked = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(GateCheckingWake {
        gate,
        observed: Arc::clone(&observed),
        unlocked: Arc::clone(&unlocked),
    }));
    let mut future = service.event(token);
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(claim);
    assert!(
        observed.load(Ordering::Acquire),
        "actual cancelled future must receive drain wake"
    );
    assert!(
        unlocked.load(Ordering::Acquire),
        "drain callback must run after releasing gate.state; callbacks may reenter service -> gate"
    );
}

#[test]
fn replaced_drain_waker_drops_outside_registration_locks() {
    struct DropCheckingWake {
        gate: Arc<RegistrationOperationGate>,
        service: Arc<CarrierWaitServiceInner>,
        observed: Arc<AtomicBool>,
        gate_unlocked: Arc<AtomicBool>,
        service_unlocked: Arc<AtomicBool>,
    }
    // Not `Waker::noop()`: the test observes WHEN this waker is dropped.
    #[allow(clippy::manual_noop_waker)]
    impl std::task::Wake for DropCheckingWake {
        fn wake(self: Arc<Self>) {}
    }
    impl Drop for DropCheckingWake {
        fn drop(&mut self) {
            self.gate_unlocked.store(
                self.gate
                    .state
                    .try_lock_for(Duration::from_millis(50))
                    .is_some(),
                Ordering::Release,
            );
            self.service_unlocked.store(
                self.service
                    .state
                    .try_lock_for(Duration::from_millis(50))
                    .is_some(),
                Ordering::Release,
            );
            self.observed.store(true, Ordering::Release);
        }
    }
    let (kernel, context) = bootstrap(15_390);
    let generation = publish(&context, 0x730);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(60),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("sleep continuation");
    let registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    let gate = Arc::clone(
        &service
            .inner
            .state
            .lock()
            .entries
            .get(&token.continuation)
            .expect("prepared registration")
            .operation_gate,
    );
    let claim = gate.try_claim(token).expect("admitted operation");
    let _ = service
        .inner
        .state
        .lock()
        .cancel_all_active(CancellationCause::ProcessExit);
    let observed = Arc::new(AtomicBool::new(false));
    let gate_unlocked = Arc::new(AtomicBool::new(false));
    let service_unlocked = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(DropCheckingWake {
        gate,
        service: Arc::clone(&service.inner),
        observed: Arc::clone(&observed),
        gate_unlocked: Arc::clone(&gate_unlocked),
        service_unlocked: Arc::clone(&service_unlocked),
    }));
    let mut future = service.event(token);
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    // Only the registration owns this waker now. Repolling with a
    // replacement must release its final references outside both locks.
    drop(waker);
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(claim);
    assert!(
        observed.load(Ordering::Acquire),
        "replacing the registered waker must release its old owner"
    );
    assert!(
        gate_unlocked.load(Ordering::Acquire),
        "replaced waker destructor must run after releasing gate.state; destructors may reenter service -> gate"
    );
    assert!(
        service_unlocked.load(Ordering::Acquire),
        "replaced waker destructor must run after releasing service.state; destructors may reenter service -> gate"
    );
}

#[test]
fn replaced_task_waker_drops_outside_registration_locks() {
    struct DropCheckingWake {
        service: Arc<CarrierWaitServiceInner>,
        observed: Arc<AtomicBool>,
        service_unlocked: Arc<AtomicBool>,
    }
    // Not `Waker::noop()`: the test observes WHEN this waker is dropped.
    #[allow(clippy::manual_noop_waker)]
    impl std::task::Wake for DropCheckingWake {
        fn wake(self: Arc<Self>) {}
    }
    impl Drop for DropCheckingWake {
        fn drop(&mut self) {
            self.service_unlocked.store(
                self.service
                    .state
                    .try_lock_for(Duration::from_millis(50))
                    .is_some(),
                Ordering::Release,
            );
            self.observed.store(true, Ordering::Release);
        }
    }
    let (kernel, context) = bootstrap(15_391);
    let generation = publish(&context, 0x731);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(60),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("sleep continuation");
    let registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    let observed = Arc::new(AtomicBool::new(false));
    let service_unlocked = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(DropCheckingWake {
        service: Arc::clone(&service.inner),
        observed: Arc::clone(&observed),
        service_unlocked: Arc::clone(&service_unlocked),
    }));
    let mut future = service.event(token);
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(
        observed.load(Ordering::Acquire),
        "replacing the registered task waker must release its old owner"
    );
    assert!(
        service_unlocked.load(Ordering::Acquire),
        "replaced task waker destructor must run after releasing service.state"
    );
}

mod serial_host {
    use super::*;

    #[test]
    fn zone_futex_detail_reports_saved_registers() {
        use carrick_el1_abi::{Aarch64ParkedContext, ThreadCtx, ThreadIdentity, ZoneTables};
        use carrick_sched_core::BoundedSpin;

        let region = carrick_test_support::TestEl1Region::zeroed();
        // SAFETY: the test region initializes the zone exactly as the carrier
        // does and outlives the scoped test binding below.
        let zone = unsafe {
            &*region
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<ZoneTables>()
        };
        crate::el1_zone::with_test_zone(zone, || {
            let record = zone
                .alloc_record(ThreadIdentity {
                    tid: 1,
                    serial: 2,
                    mm: 3,
                    file_table: 4,
                    generation: 5,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let mut frame = ThreadCtx::ZERO;
            frame.x[8] = carrick_abi::syscall::nr::FUTEX.raw();
            frame.x[..6].copy_from_slice(&[0x4000, 137, 7, 0x5000, 0, 0x80]);
            frame.pc = 0x6000;
            frame.x[30] = 0x7000;
            // SAFETY: the test has exclusive custody of the unpublished record.
            unsafe {
                *zone.record(record).ctx_mut() =
                    Aarch64ParkedContext::from_register(frame, 0x1000, 3, 1);
            }
            let seq = zone.next_seq(record);
            let guard = zone
                .lock(
                    ZoneTables::bucket_of_with_context(3, 0x4000),
                    &BoundedSpin(0),
                )
                .unwrap();
            zone.enqueue_observed(
                &guard,
                record,
                seq,
                3,
                0x4000,
                0x80,
                0,
                Some(futex_compare_sample()),
            )
            .unwrap();
            zone.set_deadline(record, 900);
            zone.publish_park(record, seq);
            drop(guard);
            let (_kernel, context) = bootstrap(15_392);
            let generation = publish(&context, 0x4000);
            let continuation = BlockedContinuation::from_zone_park(
                capture(&context, generation),
                ZoneWait::new(
                    zone.mint_host_zone_park(zone.record_ref(record)).unwrap(),
                    seq,
                ),
                Some(Duration::from_secs(1)),
            );
            let diagnostic = continuation.diagnostic();
            let detail = diagnostic.detail;
            let fields = serde_json::to_value(diagnostic.zone_futex.unwrap()).unwrap();
            assert_eq!(fields["mm"], 3);
            assert_eq!(fields["uaddr"], 0x4000);
            assert_eq!(fields["bitset"], 0x80);
            assert_eq!(fields["expected"], 7);
            assert_eq!(fields["observed"], 7);
            assert_eq!(fields["compared_uaddr"], 0x4000);
            assert_eq!(
                fields["frame"],
                serde_json::json!({
                    "id": 41, "generation": 49, "source": "retained-copy"
                })
            );
            assert_eq!(fields["deadline_ticks"], 900);
            assert_eq!(fields["op"], 137);
            assert_eq!(fields["timeout"]["kind"], "absolute-monotonic");
            assert_eq!(fields["timeout"]["timespec"], 0x5000);
            assert_eq!(fields["registers"]["syscall_number"], 98);
            assert_eq!(
                fields["registers"]["args"],
                serde_json::json!([0x4000, 137, 7, 0x5000, 0, 0x80])
            );
            assert_eq!(fields["registers"]["pc"], 0x6000);
            assert_eq!(fields["registers"]["lr"], 0x7000);
            assert!(detail.contains("uaddr=0x4000"), "{detail}");
            assert!(detail.contains("syscall=98"), "{detail}");
            assert!(detail.contains("pc=0x6000"), "{detail}");
            assert!(detail.contains("observed=Some(7)"), "{detail}");
            assert!(detail.contains("reread=unavailable"), "{detail}");
        });
    }

    fn futex_compare_sample() -> carrick_sched_core::FutexEnrollment {
        use carrick_guest_arch::{UserVa, UserWordFrame, UserWordFrameSource};
        use std::num::NonZeroU64;
        use std::sync::atomic::AtomicU32;

        let word = AtomicU32::new(7);
        carrick_sched_core::FutexEnrollment {
            address: UserVa::new(0x4000),
            expected: 7,
            observed: word.load(Ordering::Acquire),
            frame: Some(UserWordFrame {
                id: NonZeroU64::new(41).unwrap(),
                generation: NonZeroU64::new(49).unwrap(),
                source: UserWordFrameSource::RetainedCopy,
            }),
        }
    }

    #[test]
    fn zone_futex_detail_reports_x86_registers() {
        use carrick_sched_core::{BoundedSpin, ParkedContextWords, ThreadIdentity, ZoneTables};

        let region = carrick_test_support::TestEl1Region::zeroed();
        // SAFETY: this aligned, zeroed region outlives the test zone, and
        // every zero byte is valid in an unoccupied ZoneTables.
        let zone = unsafe { &*region.as_ptr().cast::<ZoneTables<ParkedContextWords>>() };
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 1,
                serial: 2,
                mm: 3,
                file_table: 4,
                generation: 5,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        // SAFETY: the fixture retains exclusive custody before publication.
        let frame = unsafe { zone.record(record).ctx_mut() };
        frame.frame = [
            0, 0, 0, 0, 0, 0, 0, 0x5000, 6, 5, 202, 0, 7, 128, 0x4000, 0x6000, 0, 0, 0, 0,
        ];
        let seq = zone.next_seq(record);
        let guard = zone
            .lock(
                ZoneTables::<ParkedContextWords>::bucket_of_with_context(3, 0x4000),
                &BoundedSpin(0),
            )
            .unwrap();
        zone.enqueue_observed(
            &guard,
            record,
            seq,
            3,
            0x4000,
            u32::MAX,
            0,
            Some(futex_compare_sample()),
        )
        .unwrap();
        zone.publish_park(record, seq);
        drop(guard);
        let snapshot = zone.parked_futex_snapshot(zone.record_ref(record)).unwrap();
        let diagnostic = ZoneFutexDiagnostic::from(snapshot);
        let wait = ZoneWait::new(
            zone.mint_host_zone_park(zone.record_ref(record)).unwrap(),
            seq,
        );
        // This fixture uses an x86 carrier zone, separate from the ARM global.
        wait.mark_consumed();
        let detail = detail_diagnostic(&ContinuationDetail::Zone(wait), Some(diagnostic));
        let fields = serde_json::to_value(diagnostic).unwrap();
        assert_eq!(fields["observed"], 7);
        assert_eq!(fields["timeout"]["kind"], "relative");
        assert_eq!(fields["registers"]["syscall_number"], 202);
        assert_eq!(
            fields["registers"]["args"],
            serde_json::json!([0x4000, 128, 7, 0x5000, 5, 6])
        );
        assert_eq!(fields["registers"]["pc"], 0x6000);
        assert!(fields["registers"]["lr"].is_null());
        assert!(detail.contains("syscall=202"), "{detail}");
        assert!(detail.contains("observed=Some(7)"), "{detail}");
    }

    #[test]
    fn deferred_fault_completion_keeps_two_live_threads_out_of_host_load() {
        fault_completion_to_host(true);
    }

    #[test]
    fn native_exception_runnable_settlement_preserves_its_normal_host_handback() {
        fault_completion_to_host(false);
    }

    #[cfg(test)]
    fn fault_completion_to_host(enroll_zone_continuation: bool) {
        use carrick_el1_abi::{Claim, SlotId, ThreadIdentity};
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken, OwnerEntry};
        struct Restore(usize);
        impl Drop for Restore {
            fn drop(&mut self) {
                carrick_el1_abi::record_el1_region_host_ptr(self.0);
            }
        }
        let _restore = Restore(carrick_el1_abi::get_el1_region_host_ptr());
        let region = carrick_test_support::TestEl1Region::zeroed();
        carrick_el1_abi::record_el1_region_host_ptr(region.as_ptr() as usize);
        let zone = carrick_el1_abi::zone_tables().unwrap();
        let (kernel, root) = bootstrap(15_390);
        root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
        let sibling = kernel
            .reserve_thread_clone(
                &root,
                crate::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(carrick_hal::ThreadId::synthetic_for_tests(15_391))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        assert_eq!(root.task().threads().len(), 2);
        publish(&root, 0x4000);
        #[derive(Debug)]
        struct NativeWaitPolicy {
            stops: Arc<std::sync::Mutex<Vec<carrick_hal::scheduler::SchedulingStopReason>>>,
        }
        impl carrick_hal::scheduler::SchedulingPolicy for NativeWaitPolicy {
            fn cpu_count(&self) -> usize {
                1
            }
            fn select_cpu(
                &self,
                placement: &carrick_hal::scheduler::TaskPlacement<'_>,
            ) -> carrick_hal::scheduler::GuestCpuId {
                carrick_hal::scheduler::GuestCpuPolicy::new(1).select_cpu(placement)
            }
            fn on_event(&self, event: &carrick_hal::scheduler::SchedulingEvent) {
                if let carrick_hal::scheduler::SchedulingEventKind::Stop(reason) = event.kind {
                    self.stops.lock().unwrap().push(reason);
                }
            }
        }
        let stops = Arc::new(std::sync::Mutex::new(Vec::new()));
        let scheduler = Arc::new(Scheduler::new_with_policy(
            Arc::clone(&kernel),
            Arc::new(NativeWaitPolicy {
                stops: Arc::clone(&stops),
            }),
        ));
        let executor = scheduler
            .register_executor(Arc::new(TestKick::default()))
            .unwrap();
        scheduler.make_runnable(root.thread().key()).unwrap();
        let running = scheduler.try_take(&executor).unwrap().expect("root row");
        let slot = SlotId::new(0);
        let id = zone
            .current_or_new(
                slot,
                ThreadIdentity {
                    tid: carrick_el1_abi::El1TaskId::from_linux_tid(root.thread().key().tid.raw())
                        .raw(),
                    serial: root.thread().key().serial.raw(),
                    mm: root.shared().mm().id().raw(),
                    file_table: root.resources().files().id().raw(),
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
            )
            .unwrap();
        let record = zone.record_ref(id);
        let custody =
            carrick_core::lifecycle::MemberControlCustody::retain(root.thread().control_slot())
                .unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        root.thread().control_slot().bind_zone_record(record);
        let key = ObjectWaitKey::native_service(record).unwrap();
        let defer = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            let _ = owned.defer_handbacks();
        };
        zone.bind_object_wait_with_completion(key, &crate::el1_zone::HostLockWait, &defer)
            .unwrap();
        let ticket = zone
            .admit_object_notification(key, &crate::el1_zone::HostLockWait, &defer)
            .unwrap();
        let queue = zone
            .object_wait_with_completion(key, &crate::el1_zone::HostLockWait, &defer)
            .unwrap();
        queue
            .park_owner_until(
                queue.snapshot(),
                id,
                OperationToken::new(1, 1).unwrap(),
                0,
                OwnerEntry::Exception,
            )
            .unwrap();
        drop(queue);
        let Claim::Parked { seq } = zone.record(id).claim() else {
            panic!("fault not parked")
        };
        let service = CarrierWaitService::new(Arc::clone(&scheduler));
        if enroll_zone_continuation {
            let continuation = BlockedContinuation::from_zone_park(
                ContinuationCapture::from_lease(
                    &root,
                    running.lease(),
                    request(73),
                    RestartClass::RestartSyscall,
                )
                .unwrap(),
                ZoneWait::new(zone.mint_host_zone_park(record).unwrap(), seq),
                None,
            );
            let mut registration = service.prepare_registration(&continuation);
            scheduler.begin_switch_out(&running).unwrap();
            service.enroll(&mut registration).unwrap();
            scheduler
                .settle_blocked_continuation(running, continuation, registration)
                .unwrap();
        } else {
            scheduler.settle_runnable(running).unwrap();
        }
        assert_eq!(
            stops.lock().unwrap().last(),
            Some(&carrick_hal::scheduler::SchedulingStopReason::HostWait)
        );
        ticket.publish(carrick_el1_abi::Waker::Host, &defer);
        assert!(matches!(
            zone.record(id).claim(),
            Claim::Transferring { .. }
        ));
        // The host idle boundary returns after the completion was deferred.
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(
            slot,
            root.shared().mm().id().raw(),
            None,
            0,
            &carrick_sched_core::OwedPasses::new(),
        );
        let space = zone
            .spaces
            .publish_closed(root.shared().mm().id().raw(), 0x1000, 0)
            .unwrap();
        zone.spaces.open(space);
        let publisher = Arc::clone(&scheduler);
        crate::el1_zone::with_test_handback_publisher(
            Arc::new(move |event| {
                if let crate::el1_zone::HandbackEvent::Ready(record) = event {
                    publisher.publish_zone_handback(record);
                }
            }),
            || crate::el1_zone::hand_back_completions_in(zone),
        );
        assert!(
            matches!(
                root.thread().execution_state(),
                ThreadExecutionState::Blocked { .. }
            ),
            "deferred exception completion made a host-load row"
        );
        assert_eq!(scheduler.queued_len(), 0);
        assert!(scheduler.try_take(&executor).unwrap().is_none());
        assert!(matches!(zone.record(id).claim(), Claim::Queued { .. }));
        assert!(
            !zone.head_needs_host(slot),
            "fault completion returned to host service"
        );
        assert_eq!(sibling.task().threads().len(), 2);
        // The native checkpoint consumes the retained fault operation. Its
        // later host handback must wake even a lease settled before enrollment.
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            id
        );
        // SAFETY: the checkpoint fixture owns this exact OnCpu continuation.
        unsafe {
            assert!(zone.record(id).take_object_operation().is_some());
            zone.record(id).consume_owner_continuation();
        }
        assert!(!zone.record(id).requires_native_entry());
        scheduler.wake(root.thread().key()).unwrap();
        scheduler.wake_control(root.thread().key()).unwrap();
        assert!(
            scheduler.try_take(&executor).unwrap().is_none(),
            "native frame was offered before its host handback"
        );
        let _ = zone
            .running_record(slot, id)
            .is_some_and(|running| running.unswitch(&carrick_sched_core::OwedPasses::new()));
        assert_eq!(
            zone.claim_for_host(
                record,
                None,
                carrick_el1_abi::Handback::Woken,
                &crate::el1_zone::HostLockWait,
                &|owned| crate::el1_zone::complete_object_wake(owned.zone(), owned),
                &carrick_sched_core::OwedPasses::new()
            ),
            carrick_el1_abi::HostClaim::Claimed
        );
        scheduler.publish_zone_handback(record);
        let resumed = scheduler
            .try_take(&executor)
            .unwrap()
            .expect("native handback lost blocked host continuation");
        scheduler.settle_exited(resumed).unwrap();
        scheduler.unregister_executor(&executor).unwrap();
        scheduler.close();
    }

    #[test]
    fn fd_wait_pins_exact_open_description_until_cleanup_and_rejects_reuse() {
        let (_kernel, context) = bootstrap(15_225);
        let generation = publish(&context, 0x551);
        let authority = install_test_fd_authority(&context, 0);
        let fds = pipe_pair();
        let continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::raw(vec![(fds[0], libc::POLLIN)])
                    .with_slot_authorities(vec![authority]),
                timeout: None,
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            capture(&context, generation),
        )
        .expect("pin exact open description");
        let pinned = continuation.pinned_fds_for_test();
        assert_eq!(pinned.len(), 1);
        close_pair(fds);
        assert_ne!(unsafe { libc::fcntl(pinned[0], libc::F_GETFD) }, -1);
        drop(continuation);
        assert_eq!(unsafe { libc::fcntl(pinned[0], libc::F_GETFD) }, -1);
    }

    #[cfg(test)]
    fn spawn_contained_test_child(test_name: &str, marker: &str) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .env(marker, "1")
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("spawn contained test child")
    }

    #[test]
    fn event_future_cancelled_observation_drains_inflight_operation_safely() {
        // A broken production lock order can deadlock irrecoverably. Contain
        // that interleaving in an owned child so the regression itself fails
        // with an assertion and leaves no live blocked test threads.
        const CHILD_MARKER: &str = "CARRICK_WAIT_TERMINAL_TEST_CHILD";
        if std::env::var_os(CHILD_MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
            let mut child = spawn_contained_test_child(
                "kernel::continuation::tests::serial_host::event_future_cancelled_observation_drains_inflight_operation_safely",
                CHILD_MARKER,
            );
            let deadline = Instant::now() + Duration::from_secs(10);
            // Bounded subprocess watchdog; this interval does not order the tested interleaving.
            // nosemgrep: rust-no-timing-band-aids
            let status = loop {
                if let Some(status) = child.try_wait().expect("read child status") {
                    break Some(status);
                }
                if Instant::now() >= deadline {
                    child.kill().expect("reap deadlocked child");
                    let status = child.wait().expect("wait for killed child");
                    eprintln!(
                        "contained terminal-retirement child {} reaped with {status}",
                        child.id()
                    );
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            };
            assert!(
                status.is_some_and(|status| status.success()),
                "production terminal-retirement child must complete successfully within its bound; child was reaped"
            );
            return;
        }
        let (kernel, context) = bootstrap(15_382);
        let generation = publish(&context, 0x722);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let service = CarrierWaitService::new(scheduler);

        let pipe = pipe_pair();
        let dummy = fill_pipe(pipe[1]);

        let payload = vec![9, 8, 7, 6];
        let write = BlockingWrite::for_tests(
            pipe[1],
            payload.clone(),
            0,
            context.thread().registry_id(),
            false,
        )
        .expect("write state");
        let mut continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::BlockingWrite(write),
            capture(&context, generation),
        )
        .expect("write continuation");
        let mut registration = service.prepare_registration(&continuation);
        let token = registration.wake_token();
        service.enroll(&mut registration).expect("enroll write");
        continuation
            .attach_registration(registration)
            .expect("attach registration");

        let (drive_started_tx, drive_started_rx) = std::sync::mpsc::sync_channel(1);
        let (cancel_started_tx, cancel_started_rx) = std::sync::mpsc::sync_channel(1);
        let cancel_started_rx = Arc::new(std::sync::Mutex::new(cancel_started_rx));

        service.set_inside_host_write_hook(move || {
            let _ = drive_started_tx.send(());
            let _ = cancel_started_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        });

        // Drain dummy bytes to wake reactor
        drain_pipe(pipe[0], dummy.len());
        service.nudge_reactor_for_test();

        drive_started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reactor started drive");

        // Cancel registration while reactor is inside hook
        let (cancel_done_tx, cancel_done_rx) = std::sync::mpsc::sync_channel(1);
        let cancel_thread = thread::spawn(move || {
            let receipt = continuation.cancel(CancellationCause::ProcessExit);
            cancel_done_tx.send(receipt).expect("send receipt");
        });

        // 1. Wait for bounded acknowledgment of the cancellation transition in service.state
        let deadline = Instant::now() + Duration::from_secs(5);
        let gate = loop {
            let state = service.inner.state.lock();
            if let Some(entry) = state.entries.get(&token.continuation) {
                if entry.state == RegistrationState::Cancelled(CancellationCause::ProcessExit) {
                    break Arc::clone(&entry.operation_gate);
                }
            }
            if Instant::now() > deadline {
                panic!("timed out waiting for cancellation to linearize in service.state");
            }
            std::thread::yield_now();
        };

        // 2. Cancellation has linearized, but cancel thread is STILL blocked on drain because reactor holds claim
        assert!(
            cancel_done_rx.try_recv().is_err(),
            "cancel must block on drain while in-flight operation is active"
        );

        // 3. Verify cancellation linearization point: admission is closed, no new claims admitted
        assert!(
            gate.try_claim(token).is_none(),
            "no fresh claim admitted after cancellation linearization point"
        );

        // 3. Verify event future poll is non-blocking and returns Pending while in-flight operation active
        let mut event_future = service.event(token);
        let noop_waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(noop_waker);
        let poll_result = Pin::new(&mut event_future).poll(&mut cx);
        assert!(
            poll_result.is_pending(),
            "poll must return Pending without blocking while in-flight operation is active"
        );

        // 4. Verify unrelated waiter progress during in-flight operation
        let unrelated_continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnSleep {
                duration: Duration::from_millis(1),
                remaining: None,
            },
            capture(&context, generation),
        )
        .expect("sleep continuation");
        let mut unrelated_reg = service.prepare_registration(&unrelated_continuation);
        let unrelated_token = unrelated_reg.wake_token();
        service
            .enroll(&mut unrelated_reg)
            .expect("enroll unrelated");
        assert_eq!(
            await_event(&service, unrelated_token).expect("unrelated event"),
            ContinuationEvent::Timeout
        );

        // 5. Release hook so claim drops
        cancel_started_tx.send(()).expect("unblock reactor drive");

        let cancel_receipt = cancel_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("cancel completed");
        assert_eq!(cancel_receipt.cause(), CancellationCause::ProcessExit);
        cancel_thread.join().expect("cancel thread join");

        // 6. Polling event future now returns Cancelled and removes the registration
        let poll_result_2 = Pin::new(&mut event_future).poll(&mut cx);
        assert!(matches!(
            poll_result_2,
            Poll::Ready(Err(WaitServiceError::Cancelled(
                CancellationCause::ProcessExit
            )))
        ));
        assert!(
            !service
                .inner
                .state
                .lock()
                .entries
                .contains_key(&token.continuation),
            "registration removed only after quiescence"
        );

        // 7. Verify payload was written before cancel completed
        let mut buf = vec![0u8; payload.len()];
        let read_bytes = unsafe { libc::read(pipe[0], buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(read_bytes as usize, payload.len());
        assert_eq!(buf, payload);

        service.clear_test_hooks();
        close_pair(pipe);
    }

    #[test]
    fn lock_ordering_opposing_locks_rendezvous_completes_without_deadlock() {
        // A broken production lock order can deadlock irrecoverably. Contain
        // that interleaving in an owned child so the regression itself fails
        // with an assertion and leaves no live blocked test threads.
        const CHILD_MARKER: &str = "CARRICK_WAIT_LOCK_ORDER_TEST_CHILD";
        if std::env::var_os(CHILD_MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
            let mut child = spawn_contained_test_child(
                "kernel::continuation::tests::serial_host::lock_ordering_opposing_locks_rendezvous_completes_without_deadlock",
                CHILD_MARKER,
            );
            let deadline = Instant::now() + Duration::from_secs(10);
            // Bounded subprocess watchdog; this interval does not order the tested interleaving.
            // nosemgrep: rust-no-timing-band-aids
            let status = loop {
                if let Some(status) = child.try_wait().expect("read child status") {
                    break Some(status);
                }
                if Instant::now() >= deadline {
                    child.kill().expect("reap deadlocked child");
                    let status = child.wait().expect("wait for killed child");
                    eprintln!(
                        "contained lock-order child {} reaped with {status}",
                        child.id()
                    );
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            };
            assert!(
                status.is_some_and(|status| status.success()),
                "production lock-order child must complete successfully within its bound; child was reaped"
            );
            return;
        }
        let (kernel, context) = bootstrap(15_388);
        let generation = publish(&context, 0x728);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let service = CarrierWaitService::new(scheduler);

        let pipe = pipe_pair();
        let dummy = fill_pipe(pipe[1]);

        let payload = vec![1, 2, 3, 4];
        let write = BlockingWrite::for_tests(
            pipe[1],
            payload.clone(),
            0,
            context.thread().registry_id(),
            false,
        )
        .expect("write state");
        let mut continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::BlockingWrite(write),
            capture(&context, generation),
        )
        .expect("write continuation");
        let mut registration = service.prepare_registration(&continuation);
        let token = registration.wake_token();

        service.enroll(&mut registration).expect("enroll write");
        continuation
            .attach_registration(registration)
            .expect("attach registration");

        let (reactor_reached_tx, reactor_reached_rx) = std::sync::mpsc::sync_channel(1);
        let (reactor_unblock_tx, reactor_unblock_rx) = std::sync::mpsc::sync_channel(1);
        let reactor_unblock_rx = Arc::new(std::sync::Mutex::new(reactor_unblock_rx));

        let (recheck_reached_tx, recheck_reached_rx) = std::sync::mpsc::sync_channel(1);
        let (recheck_unblock_tx, recheck_unblock_rx) = std::sync::mpsc::sync_channel(1);
        let recheck_unblock_rx = Arc::new(std::sync::Mutex::new(recheck_unblock_rx));

        // 1. Real reactor hook inside drive_blocking_write while holding write lock & claim
        service.set_inside_host_write_hook(move || {
            let _ = reactor_reached_tx.send(());
            let _ = reactor_unblock_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        });

        // 2. Recheck hook after acquiring claim, before probing write lock
        service.set_after_recheck_claim_hook(move || {
            let _ = recheck_reached_tx.send(());
            let _ = recheck_unblock_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        });

        // Drain pipe so real reactor wakes and executes drive_blocking_write
        drain_pipe(pipe[0], dummy.len());
        service.nudge_reactor_for_test();

        // Wait until real reactor thread is inside write lock holding OperationClaimGuard
        reactor_reached_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("real reactor reached inside drive hook");

        // Concurrent thread runs recheck_registration while reactor is inside drive hook
        let service_for_recheck = service.clone();
        let recheck_thread = thread::spawn(move || {
            let reg = ContinuationRegistration {
                token,
                service: Arc::downgrade(&service_for_recheck.inner),
                enrolled: true,
                settled: true,
            };
            service_for_recheck.recheck_registration(&reg)
        });

        // Acknowledge that recheck reached its claim point without deadlocking on service.state
        recheck_reached_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("recheck reached claim hook concurrently");

        // Unblock both threads in defined order
        recheck_unblock_tx.send(()).expect("unblock recheck");
        reactor_unblock_tx.send(()).expect("unblock reactor");

        let recheck_result = recheck_thread.join().expect("recheck join");
        assert!(recheck_result.is_ok());

        assert_eq!(
            await_event(&service, token).expect("ready event"),
            ContinuationEvent::Ready
        );

        let mut buf = vec![0u8; payload.len()];
        let read_bytes = unsafe { libc::read(pipe[0], buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(read_bytes as usize, payload.len());
        assert_eq!(buf, payload);

        service.clear_test_hooks();
        close_pair(pipe);
    }
}

#[test]
fn cancellation_before_drive_prevents_fresh_host_work() {
    let (kernel, context) = bootstrap(15_383);
    let generation = publish(&context, 0x723);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);

    let pipe = pipe_pair();
    let dummy = fill_pipe(pipe[1]);

    let payload = vec![9, 8, 7, 6];
    let write = BlockingWrite::for_tests(
        pipe[1],
        payload.clone(),
        0,
        context.thread().registry_id(),
        false,
    )
    .expect("write state");
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingWrite(write),
        capture(&context, generation),
    )
    .expect("write continuation");
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll write");

    // Cancel registration immediately before reactor drives it
    service
        .cancel_registration_with_cause(registration, CancellationCause::ProcessExit)
        .expect("cancel registration");

    // Drain dummy bytes and run a full reactor cycle
    drain_pipe(pipe[0], dummy.len());
    let observed = service.observe_next_reactor_poll();
    service.nudge_reactor_for_test();
    observed.wait();

    // Verify NO payload bytes were written to the pipe
    let mut buf = vec![0u8; payload.len()];
    let read_bytes = unsafe { libc::read(pipe[0], buf.as_mut_ptr().cast(), buf.len()) };
    assert!(
        read_bytes <= 0,
        "no fresh host write must happen after cancellation"
    );

    close_pair(pipe);
}

#[test]
fn shared_word_lifetime_and_safety_through_cancellation_retirement() {
    let (kernel, context) = bootstrap(15_384);
    let generation = publish(&context, 0x724);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);

    // Allocate atomic word on heap (simulating guest memory)
    let word_box = Box::new(std::sync::atomic::AtomicU32::new(42));
    let word_raw = Box::into_raw(word_box);
    let location = SharedFutexLocation::Direct {
        word: HostVa::new(word_raw as usize),
        waiter_key: word_raw as usize,
    };

    let futex_wait = context
        .kernel()
        .shared_futex()
        .table()
        .prepare_wait(shared_queue_key(location));
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSharedWord {
            location,
            waiter_key: location.waiter_key(),
            generation: futex_wait,
            value: 42,
            sysv: None,
        },
        capture(&context, generation),
    )
    .expect("shared word continuation");
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).expect("enroll");
    continuation
        .attach_registration(registration)
        .expect("attach registration");

    let (claim_started_tx, claim_started_rx) = std::sync::mpsc::sync_channel(1);
    let (cancel_started_tx, cancel_started_rx) = std::sync::mpsc::sync_channel(1);
    let cancel_started_rx = Arc::new(std::sync::Mutex::new(cancel_started_rx));

    service.set_after_recheck_claim_hook(move || {
        let _ = claim_started_tx.send(());
        let _ = cancel_started_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
    });

    let service_for_recheck = service.clone();
    let recheck_thread = thread::spawn(move || {
        // Background thread runs recheck_registration
        let reg = ContinuationRegistration {
            token,
            service: Arc::downgrade(&service_for_recheck.inner),
            enrolled: true,
            settled: true,
        };
        service_for_recheck.recheck_registration(&reg)
    });

    claim_started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("recheck claimed gate");

    let (cancel_done_tx, cancel_done_rx) = std::sync::mpsc::sync_channel(1);
    let cancel_thread = thread::spawn(move || {
        let receipt = continuation.cancel(CancellationCause::ThreadExit);
        cancel_done_tx.send(receipt).expect("send receipt");
    });

    // Verify cancel cannot retire while recheck claim is held
    assert!(
        cancel_done_rx
            .recv_timeout(Duration::from_millis(50))
            .is_err(),
        "cancel must block on drain while claim is held"
    );

    cancel_started_tx.send(()).expect("unblock recheck");

    let receipt = cancel_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("cancel completed");
    assert_eq!(receipt.cause(), CancellationCause::ThreadExit);

    let recheck_result = recheck_thread.join().expect("recheck thread join");
    assert!(recheck_result.is_ok());
    // Publication was rejected because cancellation won, so recheck returns Ok(None)
    assert_eq!(recheck_result.unwrap(), None);

    cancel_thread.join().expect("cancel thread join");

    // Now memory is safely dropped on heap without any risk of concurrent access
    unsafe {
        drop(Box::from_raw(word_raw));
    }

    service.clear_test_hooks();
}

#[test]
fn recheck_registration_race_rejects_late_publication_and_requeues_reserved_signal() {
    let (kernel, context) = bootstrap(15_385);
    let generation = publish(&context, 0x725);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);

    let signal = crate::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");

    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSignals {
            wait_set: SigSet::EMPTY.with(signal.raw()),
            block_mask: SigBlockMask::NONE,
            timeout: None,
        },
        capture(&context, generation),
    )
    .expect("signals continuation");
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).expect("enroll");
    continuation
        .attach_registration(registration)
        .expect("attach registration");

    // Queue deliverable signal after enrollment so recheck_registration exercises the probe race
    context
        .signal_authority()
        .enqueue_thread_standard(signal, None);

    let (probe_started_tx, probe_started_rx) = std::sync::mpsc::sync_channel(1);
    let (cancel_done_tx, cancel_done_rx) = std::sync::mpsc::sync_channel(1);
    let cancel_done_rx = Arc::new(std::sync::Mutex::new(cancel_done_rx));

    service.set_after_recheck_claim_hook(move || {
        let _ = probe_started_tx.send(());
        let _ = cancel_done_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
    });

    let service_for_recheck = service.clone();
    let recheck_thread = thread::spawn(move || {
        let reg = ContinuationRegistration {
            token,
            service: Arc::downgrade(&service_for_recheck.inner),
            enrolled: true,
            settled: true,
        };
        service_for_recheck.recheck_registration(&reg)
    });

    probe_started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("recheck reached probe");

    // Cancel continuation while recheck is in flight
    let (cancel_receipt_tx, cancel_receipt_rx) = std::sync::mpsc::sync_channel(1);
    let cancel_thread = thread::spawn(move || {
        let receipt = continuation.cancel(CancellationCause::ProcessExit);
        cancel_receipt_tx.send(receipt).expect("send receipt");
    });

    // Verify cancel blocks until recheck drops claim
    assert!(
        cancel_receipt_rx
            .recv_timeout(Duration::from_millis(50))
            .is_err(),
        "cancel must block on drain"
    );

    cancel_done_tx.send(()).expect("unblock recheck");

    let recheck_result = recheck_thread.join().expect("recheck join");
    assert!(recheck_result.is_ok());
    // Since publication was rejected, recheck_registration returns Ok(None)
    assert_eq!(recheck_result.unwrap(), None);

    let cancel_receipt = cancel_receipt_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("cancel completed");
    assert_eq!(cancel_receipt.cause(), CancellationCause::ProcessExit);
    cancel_thread.join().expect("cancel thread join");

    // Verify that the signal was requeued to the signal authority and not lost
    assert!(
        context
            .signal_authority()
            .thread_pending()
            .contains(signal.raw())
    );

    service.clear_test_hooks();
}

#[test]
fn stale_and_reused_token_rejection_prevents_cross_wait_resurrection() {
    let (kernel, context) = bootstrap(15_386);
    let generation = publish(&context, 0x726);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);

    let continuation1 = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(60),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("continuation1");
    let mut registration1 = service.prepare_registration(&continuation1);
    service.enroll(&mut registration1).expect("enroll 1");
    let stale_token = registration1.wake_token();

    // Cancel registration 1
    service
        .cancel_registration_with_cause(registration1, CancellationCause::ProcessExit)
        .expect("cancel 1");

    // Prepare registration 2
    let continuation2 = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(60),
            remaining: None,
        },
        capture(&context, generation),
    )
    .expect("continuation2");
    let mut registration2 = service.prepare_registration(&continuation2);
    service.enroll(&mut registration2).expect("enroll 2");
    let fresh_token = registration2.wake_token();

    // Publishing with stale token must be rejected
    let stale_receipt = service
        .inner
        .publish_event(stale_token, ContinuationEvent::Ready);
    assert!(
        !stale_receipt.accepted(),
        "stale token publication must be rejected"
    );

    // Fresh token is still Enrolled and not ready
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&fresh_token.continuation)
            .expect("fresh entry")
            .state,
        RegistrationState::Enrolled
    );

    // Publishing with fresh token succeeds
    let fresh_receipt = service
        .inner
        .publish_event(fresh_token, ContinuationEvent::Ready);
    assert!(
        fresh_receipt.accepted(),
        "fresh token publication must succeed"
    );
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&fresh_token.continuation)
            .expect("fresh entry")
            .state,
        RegistrationState::Ready
    );

    drop(continuation1);
    drop(continuation2);
}

#[test]
fn unrelated_waiter_progress_during_concurrent_host_write() {
    let (kernel, context) = bootstrap(15_387);
    let generation = publish(&context, 0x727);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let service = CarrierWaitService::new(scheduler);

    let pipe = pipe_pair();
    let write = BlockingWrite::for_tests(
        pipe[1],
        vec![1, 2, 3, 4],
        0,
        context.thread().registry_id(),
        false,
    )
    .expect("write state");
    let write_cont = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::BlockingWrite(write),
        capture(&context, generation),
    )
    .expect("write continuation");
    let mut write_reg = service.prepare_registration(&write_cont);
    service.enroll(&mut write_reg).expect("enroll write");

    let write_arc = match &write_cont.state().detail {
        ContinuationDetail::BlockingWrite(w) => Arc::clone(w),
        _ => unreachable!(),
    };

    let barrier_locked = Arc::new(Barrier::new(2));
    let barrier_finish = Arc::new(Barrier::new(2));

    let b_locked = Arc::clone(&barrier_locked);
    let b_finish = Arc::clone(&barrier_finish);
    let w_held = Arc::clone(&write_arc);

    let locker_thread = thread::spawn(move || {
        let _guard = w_held.lock();
        b_locked.wait();
        b_finish.wait();
    });

    // Wait until locker_thread holds write.lock()
    barrier_locked.wait();

    // An unrelated waiter enrolls and rechecks while write.lock() is held.
    // It must not be able to resolve itself: `enroll()` rechecks the
    // waiter's own readiness probe, and the previous 1 ms sleep deadline
    // could elapse before that recheck, leaving the entry Ready (by
    // timeout) before our explicit publish. A signal wait with no timeout
    // on a signal nobody sends has no self-resolving probe.
    let sleep_cont = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSignals {
            wait_set: SigSet::from_raw(1 << (12 - 1)), // SIGUSR2
            block_mask: SigBlockMask::NONE,
            timeout: None,
        },
        capture(&context, generation),
    )
    .expect("sleep continuation");
    let mut sleep_reg = service.prepare_registration(&sleep_cont);
    service
        .enroll(&mut sleep_reg)
        .expect("enroll sleep must not block on write lock");

    let sleep_token = sleep_reg.wake_token();

    // The sleep must still be Enrolled (not Ready from its own deadline).
    assert_eq!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&sleep_token.continuation)
            .expect("sleep entry")
            .state,
        RegistrationState::Enrolled,
        "the unrelated waiter resolved itself during enroll"
    );

    let sleep_receipt = service
        .inner
        .publish_event(sleep_token, ContinuationEvent::Ready);
    assert!(sleep_receipt.accepted());

    barrier_finish.wait();
    locker_thread.join().expect("locker thread join");
    close_pair(pipe);
}

#[test]
fn syslog_read_continuation_real_fd_event_and_redispatch() {
    let (kernel, context) = bootstrap(15_390);
    context.task().with_caps(|caps| {
        caps.effective |= 1 << crate::namespace::process::CAP_SYSLOG;
        caps.permitted |= 1 << crate::namespace::process::CAP_SYSLOG;
    });

    // Drain any bootstrap records
    let _ = kernel.syslog().read_consuming(65536);
    assert_eq!(kernel.syslog().size_unread(), 0);

    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 1024]);
    let reporter = crate::compat::CompatReporter::default();

    // 1. Dispatch action 2 (SYSLOG_ACTION_READ) on empty ring -> WaitOnFds
    let req = crate::dispatch::SyscallRequest::new(
        116,
        crate::compat::SyscallArgs([2, 0x4000, 512, 0, 0, 0]),
    );
    let outcome = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    assert!(matches!(&outcome, DispatchOutcome::WaitOnFds { .. }));

    // 2. Convert to BlockedContinuation and enroll in CarrierWaitService
    let generation = publish(&context, 0x981);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("syslog blocked continuation");

    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll syslog continuation");
    let wake_token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach registration");

    // 3. Producer thread appends a log record after enrollment
    let kernel_clone = Arc::clone(&kernel);
    let barrier = Arc::new(Barrier::new(2));
    let barrier_clone = Arc::clone(&barrier);
    let producer = thread::spawn(move || {
        barrier_clone.wait();
        thread::sleep(Duration::from_millis(20));
        kernel_clone
            .syslog()
            .append(6, 0, 12345, b"continuation log record\n".to_vec());
    });

    barrier.wait();
    let event = match await_event_timeout(&service, wake_token, Duration::from_secs(5)) {
        Some(res) => res.expect("syslog wake event"),
        None => {
            let _ = continuation.cancel(CancellationCause::ServiceShutdown);
            let _ = producer.join();
            panic!("syslog continuation wait timed out: missing producer readiness notification");
        }
    };
    assert_eq!(event, ContinuationEvent::Ready);
    producer.join().expect("producer join");

    // 4. Resume continuation to consume registration from service
    let resume_res = continuation
        .resume(event, &context)
        .expect("continuation resume");
    assert_eq!(resume_res.completion, ContinuationCompletion::Redispatch);

    // 5. Syscall continuation redispatch consumes the record
    let outcome2 = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    match outcome2 {
        DispatchOutcome::Returned { value } => {
            assert!(value > 0);
            let bytes = memory.read_bytes(0x4000, value as usize).unwrap();
            assert_eq!(bytes, b"<6>continuation log record\n");
        }
        other => panic!("expected Returned on redispatch, got {other:?}"),
    }
}

#[test]
fn syslog_read_continuation_cancellation_and_retirement() {
    let (kernel, context) = bootstrap(15_391);
    context.task().with_caps(|caps| {
        caps.effective |= 1 << crate::namespace::process::CAP_SYSLOG;
        caps.permitted |= 1 << crate::namespace::process::CAP_SYSLOG;
    });

    let _ = kernel.syslog().read_consuming(65536);
    assert_eq!(kernel.syslog().size_unread(), 0);

    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 1024]);
    let reporter = crate::compat::CompatReporter::default();

    let req = crate::dispatch::SyscallRequest::new(
        116,
        crate::compat::SyscallArgs([2, 0x4000, 512, 0, 0, 0]),
    );
    let outcome = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    assert!(matches!(&outcome, DispatchOutcome::WaitOnFds { .. }));

    let generation = publish(&context, 0x982);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("syslog blocked continuation");

    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll syslog continuation");
    let wake_token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach registration");

    // 1. Verify active enrollment state in CarrierWaitService
    {
        let state = service.inner.state.lock();
        let entry = state
            .entries
            .get(&wake_token.continuation)
            .expect("enrolled continuation entry");
        assert_eq!(entry.state, RegistrationState::Enrolled);
        assert!(
            state
                .reactor_work
                .pollable
                .contains(&wake_token.continuation),
            "enrolled syslog continuation must be in reactor pollable set"
        );
    }

    // 2. Cancel the continuation before data append
    let receipt = continuation.cancel(CancellationCause::ProcessExit);
    assert_eq!(receipt.cause(), CancellationCause::ProcessExit);
    assert_eq!(receipt.continuation, wake_token.continuation);

    // 3. Exact ownership-state assertions against CarrierWaitService API:
    // (a) Wake token retirement / subscription removal from reactor work set
    {
        let state = service.inner.state.lock();
        let entry = state
            .entries
            .get(&wake_token.continuation)
            .expect("cancelled continuation entry");
        assert_eq!(
            entry.state,
            RegistrationState::Cancelled(CancellationCause::ProcessExit)
        );
        assert!(
            !state
                .reactor_work
                .pollable
                .contains(&wake_token.continuation),
            "cancelled continuation must be removed from reactor pollable work set"
        );
    }

    // (b) Stale Ready rejection: publishing ready to cancelled token must be rejected
    let stale_publish_receipt = service.publish_ready(wake_token);
    assert!(
        !stale_publish_receipt.accepted(),
        "stale Ready publish on cancelled token must be rejected"
    );
    assert!(
        !stale_publish_receipt.first_publication(),
        "stale Ready publish must not be first"
    );

    // (c) Event future resolution: awaiting event on cancelled token returns Cancelled and purges entry
    let event_res = await_event(&service, wake_token);
    assert!(
        matches!(
            event_res,
            Err(WaitServiceError::Cancelled(CancellationCause::ProcessExit))
        ),
        "awaiting event on cancelled token must return Cancelled(ProcessExit)"
    );
    assert!(
        !service
            .inner
            .state
            .lock()
            .entries
            .contains_key(&wake_token.continuation),
        "cancelled entry must be fully purged after event future resolution"
    );
    assert!(
        matches!(
            service.registration_timing(wake_token),
            Err(WaitServiceError::StaleRegistration)
        ),
        "retired continuation timing must report StaleRegistration"
    );

    // 4. Producer writes record after old waiter cancellation and retirement
    kernel
        .syslog()
        .append(6, 0, 12346, b"post-cancel record\n".to_vec());

    // 5. Subsequent fresh dispatch consumes the record without issue
    let outcome2 = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    match outcome2 {
        DispatchOutcome::Returned { value } => {
            assert!(value > 0);
            let bytes = memory.read_bytes(0x4000, value as usize).unwrap();
            assert_eq!(bytes, b"<6>post-cancel record\n");
        }
        other => panic!("expected Returned on fresh dispatch, got {other:?}"),
    }
}

#[test]
fn controller_mixed_ppoll_netlink_real_service_wake() {
    use carrick_guest_mem::GuestMemory;
    use std::future::Future;
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let kernel = Arc::clone(context.kernel());
    let published = kernel
        .reserve_fork(
            &context,
            ClonePlan::from_flags(LinuxCloneFlags::empty()).unwrap(),
            "mixed-mask peer".to_owned(),
            None,
        )
        .unwrap()
        .prepare_reference(ThreadId::synthetic_for_tests(153_980))
        .unwrap()
        .commit()
        .unwrap();
    let (peer, wait) = published.into_parts().unwrap();
    assert!(wait.is_none());
    let context = context
        .task_binding()
        .capture(context.thread().key().tid)
        .unwrap();
    let persistent = SigSet::EMPTY.with(10);
    let peer_mask = SigSet::EMPTY.with(12);
    context.signal_authority().set_blocked(persistent);
    peer.signal_authority().set_blocked(peer_mask);
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 4096]);
    let reporter = crate::compat::CompatReporter::default();
    fn returned(outcome: DispatchOutcome) -> i64 {
        match outcome {
            DispatchOutcome::Returned { value } => value,
            other => panic!("fixture syscall: {other:?}"),
        }
    }
    let efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let nlfd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(198, SyscallArgs([16, 3, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let mut pollfds = [0u8; 16];
    pollfds[0..4].copy_from_slice(&(efd as i32).to_le_bytes());
    pollfds[4..6].copy_from_slice(&1i16.to_le_bytes());
    pollfds[8..12].copy_from_slice(&(nlfd as i32).to_le_bytes());
    pollfds[12..14].copy_from_slice(&1i16.to_le_bytes());
    memory.write_bytes(0x4000, &pollfds).unwrap();
    memory.write_bytes(0x4200, &0u64.to_le_bytes()).unwrap();
    let req = SyscallRequest::new(73, SyscallArgs([0x4000, 2, 0, 0x4200, 8, 0]));
    let outcome = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    assert!(
        matches!(&outcome, DispatchOutcome::BlockingFdWait { .. }),
        "mixed ppoll must yield: {outcome:?}"
    );
    let generation = publish(&context, 0x982);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("actual mixed ppoll continuation");
    continuation.install_temporary_signal_mask(&context);
    assert_eq!(context.signal_authority().blocked(), SigSet::EMPTY);
    assert_eq!(peer.signal_authority().blocked(), peer_mask);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll real mixed ppoll");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach real registration");

    // Produce a real synthetic netlink reply after enrollment; eventfd stays empty.
    let mut header = [0u8; 16];
    header[0..4].copy_from_slice(&16u32.to_le_bytes());
    header[4..6].copy_from_slice(&18u16.to_le_bytes());
    header[6..8].copy_from_slice(&0x301u16.to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    memory.write_bytes(0x4100, &header).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(206, SyscallArgs([nlfd as u64, 0x4100, 16, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        16
    );

    struct ThreadWake(std::thread::Thread);
    impl std::task::Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(service.event(token));
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        if let Poll::Ready(event) = future.as_mut().poll(&mut cx) {
            break Some(event);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break None;
        }
        std::thread::park_timeout(remaining);
    };
    if event.is_none() {
        let _ = continuation.cancel(CancellationCause::ServiceShutdown);
        let observed = dispatcher
            .dispatch(&context, req, &mut memory, &reporter)
            .unwrap();
        panic!("real mixed ppoll lost synthetic producer wake; fresh logical recheck={observed:?}");
    }
    let event = event.unwrap().expect("real producer wake");
    assert_eq!(event, ContinuationEvent::Ready);
    let completion = continuation.resume(event, &context).unwrap().completion;
    let ContinuationCompletion::FdWait { wait, .. } = completion else {
        panic!("mixed ppoll must complete its retained operation: {completion:?}");
    };
    assert!(matches!(
        wait.complete(
            &context,
            &mut memory,
            &dispatcher,
            (context.shared().mm().id(), 0)
        ),
        crate::dispatch::fd_wait::BlockingFdWaitStep::Done(DispatchOutcome::Returned { value: 1 })
    ));
    assert_eq!(context.signal_authority().blocked(), persistent);
    assert_eq!(context.signal_authority().armed_restore_mask(), None);
    assert_eq!(peer.signal_authority().blocked(), peer_mask);
}

#[test]
fn red_until_step3_m3_cancel_leaves_temporary_wait_mask_installed() {
    let (kernel, context) = bootstrap(153_981);
    let published = kernel
        .reserve_fork(
            &context,
            ClonePlan::from_flags(LinuxCloneFlags::empty()).unwrap(),
            "cancel-mask peer".to_owned(),
            None,
        )
        .unwrap()
        .prepare_reference(ThreadId::synthetic_for_tests(153_982))
        .unwrap()
        .commit()
        .unwrap();
    let (peer, wait) = published.into_parts().unwrap();
    assert!(wait.is_none());
    let context = context
        .task_binding()
        .capture(context.thread().key().tid)
        .unwrap();
    let persistent = SigSet::EMPTY.with(10);
    context.signal_authority().set_blocked(persistent);
    peer.signal_authority().set_blocked(SigSet::EMPTY.with(12));
    let generation = publish(&context, 0x983);
    let probe = Arc::new(AtomicUsize::new(0));
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::Replace(SigSet::EMPTY),
            completion: FdWaitCompletion::Poll { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .unwrap();
    continuation.install_cleanup_probe(Arc::clone(&probe));
    continuation.install_temporary_signal_mask(&context);
    let receipt = continuation.cancel(CancellationCause::ServiceShutdown);
    assert_eq!(receipt.cleanup_count(), 1);
    assert_eq!(probe.load(Ordering::SeqCst), 1);
    assert_eq!(peer.signal_authority().blocked(), SigSet::EMPTY.with(12));
    let result = if context.signal_authority().blocked() == persistent
        && context.signal_authority().armed_restore_mask().is_none()
    {
        Ok(())
    } else {
        Err("cancelled wait retains temporary mask and armed restore")
    };
    assert_eq!(
        result.expect_err("flips at M3 cutover"),
        "cancelled wait retains temporary mask and armed restore"
    );
    assert_eq!(context.signal_authority().blocked(), SigSet::EMPTY);
    assert_eq!(
        context.signal_authority().armed_restore_mask(),
        Some(persistent)
    );
}

#[test]
fn controller_nested_epoll_real_service_wake() {
    use carrick_guest_mem::GuestMemory;
    use std::future::Future;
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let kernel = Arc::clone(context.kernel());
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 4096]);
    let reporter = crate::compat::CompatReporter::default();
    fn returned(outcome: DispatchOutcome) -> i64 {
        match outcome {
            DispatchOutcome::Returned { value } => value,
            other => panic!("fixture syscall: {other:?}"),
        }
    }
    let efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let inner = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let outer = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    // inner epoll watches efd (EPOLLIN, data=101)
    let mut ev = [0u8; 16];
    ev[0..4].copy_from_slice(&carrick_abi::LINUX_EPOLLIN.to_le_bytes());
    ev[8..16].copy_from_slice(&101u64.to_le_bytes());
    memory.write_bytes(0x4000, &ev).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        21,
                        SyscallArgs([
                            inner as u64,
                            carrick_abi::LINUX_EPOLL_CTL_ADD,
                            efd as u64,
                            0x4000,
                            0,
                            0
                        ])
                    ),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        0
    );
    // outer epoll watches inner (EPOLLIN, data=202)
    ev[8..16].copy_from_slice(&202u64.to_le_bytes());
    memory.write_bytes(0x4020, &ev).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        21,
                        SyscallArgs([
                            outer as u64,
                            carrick_abi::LINUX_EPOLL_CTL_ADD,
                            inner as u64,
                            0x4020,
                            0,
                            0
                        ])
                    ),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        0
    );

    // epoll_pwait on outer with no timeout (yields continuation)
    let req = SyscallRequest::new(22, SyscallArgs([outer as u64, 0x4040, 1, !0u64, 0, 0]));
    let outcome = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    assert!(
        matches!(
            &outcome,
            DispatchOutcome::WaitOnFds {
                completion: FdWaitCompletion::Poll { .. },
                ..
            }
        ),
        "nested epoll wait must yield: {outcome:?}"
    );
    let generation = publish(&context, 0x983);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("actual nested epoll continuation");
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll nested epoll");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach nested epoll registration");

    // Write 1 to efd
    memory.write_bytes(0x4100, &1u64.to_le_bytes()).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(64, SyscallArgs([efd as u64, 0x4100, 8, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        8
    );

    struct ThreadWake(std::thread::Thread);
    impl std::task::Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(service.event(token));
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        if let Poll::Ready(event) = future.as_mut().poll(&mut cx) {
            break Some(event);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break None;
        }
        std::thread::park_timeout(remaining);
    };
    if event.is_none() {
        let _ = continuation.cancel(CancellationCause::ServiceShutdown);
        let observed = dispatcher
            .dispatch(&context, req, &mut memory, &reporter)
            .unwrap();
        panic!("nested epoll lost synthetic producer wake; fresh logical recheck={observed:?}");
    }
    let event = event.unwrap().expect("nested epoll wake");
    assert_eq!(event, ContinuationEvent::Ready);
    assert_eq!(
        continuation.resume(event, &context).unwrap().completion,
        ContinuationCompletion::Redispatch
    );
    assert_eq!(
        dispatcher
            .dispatch(&context, req, &mut memory, &reporter)
            .unwrap(),
        DispatchOutcome::Returned { value: 1 }
    );
}

#[test]
fn controller_carrier_wait_service_cancellation_and_retirement() {
    use carrick_guest_mem::GuestMemory;
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let kernel = Arc::clone(context.kernel());
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 4096]);
    let reporter = crate::compat::CompatReporter::default();
    fn returned(outcome: DispatchOutcome) -> i64 {
        match outcome {
            DispatchOutcome::Returned { value } => value,
            other => panic!("fixture syscall: {other:?}"),
        }
    }
    let efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let files = context.resources().files();
    let slot = crate::kernel::FileSlotNumber::for_open_fd(efd as i32).unwrap();
    let slot_authority = files.capture_slot_or_stdio_authority(slot).unwrap();
    let efd_desc = files.resolve_slot_authority(slot_authority).unwrap();
    let efd_wq = efd_desc.wait_queue().unwrap();
    assert_eq!(efd_wq.callback_count(), 0, "initial callback count is 0");

    let mut pollfds = [0u8; 8];
    pollfds[0..4].copy_from_slice(&(efd as i32).to_le_bytes());
    pollfds[4..6].copy_from_slice(&1i16.to_le_bytes());
    memory.write_bytes(0x4000, &pollfds).unwrap();
    let req = SyscallRequest::new(73, SyscallArgs([0x4000, 1, 0, 0, 0, 0]));
    let outcome = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    assert!(matches!(&outcome, DispatchOutcome::BlockingFdWait { .. }));

    let generation = publish(&context, 0x984);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("continuation");
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach");

    // While enrolled, wait_queue has 1 callback
    assert_eq!(efd_wq.callback_count(), 1, "callback enrolled while active");

    // Cancel continuation
    let receipt = continuation.cancel(CancellationCause::ThreadExit);
    assert_eq!(receipt.cleanup_count(), 1);

    // After cancellation, callback is immediately removed
    assert_eq!(
        efd_wq.callback_count(),
        0,
        "callback removed upon cancellation"
    );

    // A producer write after cancellation must NOT publish to cancelled token
    let publish_receipt = service.publish_ready(token);
    assert!(
        !publish_receipt.accepted(),
        "publication to cancelled token must be rejected"
    );

    // Close efd and reinstall another descriptor at the same slot
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(57, SyscallArgs([efd as u64, 0, 0, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        0
    );
    let new_efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    assert_eq!(new_efd, efd, "reused fd slot");

    // Write to new descriptor
    memory.write_bytes(0x4100, &5u64.to_le_bytes()).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(64, SyscallArgs([new_efd as u64, 0x4100, 8, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        8
    );
    // Stale token still rejected
    assert!(
        !service.publish_ready(token).accepted(),
        "stale token publication rejected after slot reuse"
    );
}

#[test]
fn controller_in_flight_callback_rejected_on_retired_or_recycled_registration() {
    use carrick_guest_mem::GuestMemory;
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let kernel = Arc::clone(context.kernel());
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 4096]);
    let reporter = crate::compat::CompatReporter::default();
    fn returned(outcome: DispatchOutcome) -> i64 {
        match outcome {
            DispatchOutcome::Returned { value } => value,
            other => panic!("fixture syscall: {other:?}"),
        }
    }
    let efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let mut pollfds = [0u8; 8];
    pollfds[0..4].copy_from_slice(&(efd as i32).to_le_bytes());
    pollfds[4..6].copy_from_slice(&1i16.to_le_bytes());
    memory.write_bytes(0x4000, &pollfds).unwrap();
    let req = SyscallRequest::new(73, SyscallArgs([0x4000, 1, 0, 0, 0, 0]));
    let outcome = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();

    let generation = publish(&context, 0x985);
    let mut continuation1 =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("continuation1");
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let mut registration1 = service.prepare_registration(&continuation1);
    service.enroll(&mut registration1).expect("enroll1");
    let token1 = registration1.wake_token();
    continuation1
        .attach_registration(registration1)
        .expect("attach1");

    let files = context.resources().files();
    let slot = crate::kernel::FileSlotNumber::for_open_fd(efd as i32).unwrap();
    let authority = files.capture_slot_or_stdio_authority(slot).unwrap();
    let description = files.resolve_slot_authority(authority).unwrap();
    let callbacks = description
        .wait_queue()
        .unwrap()
        .controller_callback_snapshot();
    assert_eq!(
        callbacks.len(),
        1,
        "capture the actual installed service closure"
    );

    // A real eventfd producer invokes the installed service callback.
    memory.write_bytes(0x4200, &1u64.to_le_bytes()).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(64, SyscallArgs([efd as u64, 0x4200, 8, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        8
    );
    assert!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token1.continuation)
            .unwrap()
            .event
            .is_some(),
        "producer queued readiness on the current registration"
    );
    let outcome1 = continuation1
        .resume(ContinuationEvent::Ready, &context)
        .unwrap();
    assert!(matches!(
        outcome1.completion,
        ContinuationCompletion::FdWait { .. }
    ));

    // Now token1 is completely retired and consumed.
    // Any in-flight callback for token1 must be rejected:
    let in_flight_receipt = service.publish_ready(token1);
    assert!(
        !in_flight_receipt.accepted(),
        "in-flight callback on consumed registration must be rejected"
    );

    // Drain the same object before the second wait; no synthetic readiness.
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(63, SyscallArgs([efd as u64, 0x4200, 8, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        8
    );

    // Now create continuation2 on the same thread/slot with a fresh registration generation
    let outcome_fresh = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    let mut continuation2 =
        BlockedContinuation::from_dispatch_outcome(outcome_fresh, capture(&context, generation))
            .expect("continuation2");
    let mut registration2 = service.prepare_registration(&continuation2);
    service.enroll(&mut registration2).expect("enroll2");
    let token2 = registration2.wake_token();
    assert_ne!(
        token1, token2,
        "new registration has distinct monotonic token"
    );
    continuation2
        .attach_registration(registration2)
        .expect("attach2");

    // Stale in-flight callback for token1 must NOT wake token2
    let stale_receipt = service.publish_ready(token1);
    assert!(
        !stale_receipt.accepted(),
        "stale token1 publication rejected even after new registration token2 exists"
    );

    assert!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token2.continuation)
            .unwrap()
            .event
            .is_none(),
        "new registration starts without a queued event"
    );
    // Invoke the actual producer closure captured before retirement, not publish_ready directly.
    callbacks[0](0);
    assert!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token2.continuation)
            .unwrap()
            .event
            .is_none(),
        "retired producer closure must not queue an event for the new registration"
    );

    // A real eventfd producer invokes the installed service callback.
    memory.write_bytes(0x4200, &1u64.to_le_bytes()).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(64, SyscallArgs([efd as u64, 0x4200, 8, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        8
    );
    assert!(
        service
            .inner
            .state
            .lock()
            .entries
            .get(&token2.continuation)
            .unwrap()
            .event
            .is_some(),
        "producer queued readiness on the current registration"
    );
    let outcome2 = continuation2
        .resume(ContinuationEvent::Ready, &context)
        .unwrap();
    assert!(matches!(
        outcome2.completion,
        ContinuationCompletion::FdWait { .. }
    ));
}

#[test]
fn controller_nested_epoll_5_levels_deep_real_service_wake() {
    use carrick_guest_mem::GuestMemory;
    use std::future::Future;
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let kernel = Arc::clone(context.kernel());
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 8192]);
    let reporter = crate::compat::CompatReporter::default();
    fn returned(outcome: DispatchOutcome) -> i64 {
        match outcome {
            DispatchOutcome::Returned { value } => value,
            other => panic!("fixture syscall: {other:?}"),
        }
    }
    let efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let ep1 = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let ep2 = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let ep3 = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let ep4 = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let ep5 = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let ep6 = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(20, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );

    let mut add = |dispatcher: &mut crate::dispatch::SyscallDispatcher,
                   ep: i64,
                   target: i64,
                   data: u64,
                   addr: u64| {
        let mut ev = [0u8; 16];
        ev[0..4].copy_from_slice(&carrick_abi::LINUX_EPOLLIN.to_le_bytes());
        ev[8..16].copy_from_slice(&data.to_le_bytes());
        memory.write_bytes(addr, &ev).unwrap();
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    21,
                    SyscallArgs([
                        ep as u64,
                        carrick_abi::LINUX_EPOLL_CTL_ADD,
                        target as u64,
                        addr,
                        0,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap()
    };

    // ep1 watches efd
    assert_eq!(returned(add(&mut dispatcher, ep1, efd, 101, 0x4000)), 0);
    // ep2 watches ep1
    assert_eq!(returned(add(&mut dispatcher, ep2, ep1, 202, 0x4020)), 0);
    // ep3 watches ep2
    assert_eq!(returned(add(&mut dispatcher, ep3, ep2, 303, 0x4040)), 0);
    // ep4 watches ep3
    assert_eq!(returned(add(&mut dispatcher, ep4, ep3, 404, 0x4060)), 0);
    // ep5 watches ep4 (depth 5)
    assert_eq!(returned(add(&mut dispatcher, ep5, ep4, 505, 0x4080)), 0);

    // 6th level ep6 watches ep5 -> must be rejected with ELOOP (exceeds max nesting depth of 5)
    let eloop_outcome = add(&mut dispatcher, ep6, ep5, 606, 0x40A0);
    assert!(
        matches!(eloop_outcome, DispatchOutcome::Errno { errno } if errno == carrick_abi::LINUX_ELOOP),
        "6th nesting level must be rejected with ELOOP: {eloop_outcome:?}"
    );

    // epoll_pwait on outermost admitted epoll (ep5) with no timeout
    let req = SyscallRequest::new(22, SyscallArgs([ep5 as u64, 0x4100, 1, !0u64, 0, 0]));
    let outcome = dispatcher
        .dispatch(&context, req, &mut memory, &reporter)
        .unwrap();
    assert!(
        matches!(
            &outcome,
            DispatchOutcome::WaitOnFds {
                completion: FdWaitCompletion::Poll { .. },
                ..
            }
        ),
        "nested 5-level epoll wait must yield: {outcome:?}"
    );
    let generation = publish(&context, 0x986);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("actual 5-level nested epoll continuation");
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll 5-level nested epoll");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach 5-level nested epoll registration");

    // Write 1 to leaf efd
    memory.write_bytes(0x4200, &1u64.to_le_bytes()).unwrap();
    assert_eq!(
        returned(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(64, SyscallArgs([efd as u64, 0x4200, 8, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap()
        ),
        8
    );

    struct ThreadWake(std::thread::Thread);
    impl std::task::Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(service.event(token));
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        if let Poll::Ready(event) = future.as_mut().poll(&mut cx) {
            break Some(event);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break None;
        }
        std::thread::park_timeout(remaining);
    };
    if event.is_none() {
        let _ = continuation.cancel(CancellationCause::ServiceShutdown);
        let observed = dispatcher
            .dispatch(&context, req, &mut memory, &reporter)
            .unwrap();
        panic!(
            "5-level nested epoll lost synthetic producer wake; fresh logical recheck={observed:?}"
        );
    }
    let event = event.unwrap().expect("5-level nested epoll wake");
    assert_eq!(event, ContinuationEvent::Ready);
    assert_eq!(
        continuation.resume(event, &context).unwrap().completion,
        ContinuationCompletion::Redispatch
    );
    assert_eq!(
        dispatcher
            .dispatch(&context, req, &mut memory, &reporter)
            .unwrap(),
        DispatchOutcome::Returned { value: 1 }
    );
    let out_bytes = memory.read_bytes(0x4100, 16).unwrap();
    let out_event =
        <carrick_abi::LinuxEpollEvent as zerocopy::FromBytes>::read_from_bytes(&out_bytes).unwrap();
    let events = out_event.events;
    let data = out_event.data;
    assert_eq!(
        events & carrick_abi::LINUX_EPOLLIN,
        carrick_abi::LINUX_EPOLLIN
    );
    assert_eq!(data.raw(), 505);
}

/// The enrollment gap: the window between a wait-shaped syscall's own
/// readiness check and the wait service's enrollment on the description's wait
/// queue. A producer edge landing inside it fires `wake_all()` with nobody
/// enrolled, so the wake is gone; only a readiness probe taken AFTER the
/// enrollment is live can recover it.
///
/// This module is the acceptance property for the typed-wait-source migration.
/// It is red while a guest fd's participation in a wait is two independently
/// built lists joined by one `logical_interest` scalar, because a registration
/// built from a slot alone carries no per-fd interest and the post-enrollment
/// probe is skipped.
mod wait_enrollment_gap {
    use std::sync::Arc;

    use carrick_abi::LinuxPollEvents;
    use proptest::prelude::*;

    use super::{
        BlockedContinuation, CarrierWaitService, ContinuationEvent, DispatchOutcome,
        FdWaitCompletion, Scheduler, WaitFds, WaitSigMask, await_event_timeout, bootstrap, capture,
        publish,
    };
    use crate::dispatch::fd_table::WaitQueueKind;
    use crate::dispatch::wait_queue_fixture::{self, WaitQueueFixture};

    /// Every wait here is bounded: a lost wake must be a failing assertion, not
    /// a wedged suite.
    const GAP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    /// The ONE line this module changes across the migration: how a guest fd
    /// whose readiness a carrick-owned DESCRIPTION decides is spelled as a
    /// wait. The property below never changes.
    fn description_backed_wait(
        slot: crate::kernel::objects::FileSlotAuthority,
        interest: LinuxPollEvents,
    ) -> WaitFds {
        // One typed registration: the guest fd, its exact slot, the events it
        // asked for, and the source that decides its readiness. A description
        // source contributes no reactor entry and carries its OWN interest, so
        // the wait service probes it with exactly these events once the
        // enrollment is live.
        let interest = crate::dispatch::wait_source::WaitInterest::new(interest)
            .expect("a description-backed wait always requests something");
        WaitFds::from_registrations(
            vec![crate::dispatch::wait_source::WaitRegistration::new(
                crate::dispatch::Fd(slot.number().raw()),
                slot,
                interest.events(),
                crate::dispatch::wait_source::WaitSource::Description { interest },
            )],
            Vec::new(),
        )
        .expect("typed description-backed wait")
    }

    struct GapRun {
        _kernel: Arc<crate::kernel::Kernel>,
        service: CarrierWaitService,
        _continuation: BlockedContinuation,
        token: super::ContinuationWakeToken,
    }

    /// Install `fixture`'s description at a guest fd, prove it is NOT ready for
    /// the fixture's interest, build the wait the syscall would return, then
    /// run `producer_in_gap` and enroll. `producer_in_gap == false` fires the
    /// producer AFTER enrollment instead, which the wait-queue callback covers.
    fn run_gap(
        pid: i32,
        fixture: &mut WaitQueueFixture,
        producer_in_gap: bool,
        extra_requested: LinuxPollEvents,
    ) -> GapRun {
        let requested = fixture.interest() | extra_requested;
        let (kernel, context) = bootstrap(pid);
        let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
        let service = CarrierWaitService::new(scheduler);
        let generation = publish(&context, 0x9000 + pid as u64);
        let files = context.resources().files();
        let number = crate::kernel::FileSlotNumber::for_open_fd(3).expect("guest fd 3");
        files.install(number, Arc::clone(fixture.description()), false);
        let slot = files
            .capture_slot_authority(number)
            .expect("installed slot authority");

        assert!(
            fixture
                .description()
                .readiness(requested.to_epoll(), &crate::kernel::NoReadinessContext)
                .is_empty(),
            "fixture must start NOT ready, or the gap is never entered"
        );
        assert!(
            fixture.description().wait_queue().is_some(),
            "a wait-queue-bearing kind must expose its queue"
        );

        let mut continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: description_backed_wait(slot, requested),
                timeout: None,
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            capture(&context, generation),
        )
        .expect("description-backed wait admission");

        if producer_in_gap {
            fixture.fire_producer();
        }
        let mut registration = service.prepare_registration(&continuation);
        service.enroll(&mut registration).expect("enroll wait");
        let token = registration.wake_token();
        continuation
            .attach_registration(registration)
            .expect("attach registration");
        if !producer_in_gap {
            fixture.fire_producer();
        }

        GapRun {
            _kernel: kernel,
            service,
            _continuation: continuation,
            token,
        }
    }

    fn assert_ready(run: &GapRun, what: &str) {
        match await_event_timeout(&run.service, run.token, GAP_TIMEOUT) {
            Some(Ok(ContinuationEvent::Ready)) => {}
            other => panic!("{what}: expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn every_wait_queue_kind_survives_a_wake_in_the_enrollment_gap() {
        // Report EVERY kind that loses the wake, not just the first: the gap
        // is a property of the representation, so the failing set is the
        // diagnosis.
        let mut lost = Vec::new();
        for (index, kind) in WaitQueueKind::ALL.iter().copied().enumerate() {
            let mut fixture = wait_queue_fixture::fixture(kind);
            let run = run_gap(
                16_400 + index as i32,
                &mut fixture,
                true,
                LinuxPollEvents::empty(),
            );
            if !matches!(
                await_event_timeout(&run.service, run.token, GAP_TIMEOUT),
                Some(Ok(ContinuationEvent::Ready))
            ) {
                lost.push(kind);
            }
        }
        assert!(
            lost.is_empty(),
            "producer edge lost in the enrollment gap for {lost:?}"
        );
    }

    /// The kind list cannot rot: every entry is constructible and classifies
    /// back to itself, and the classifier has no wildcard arm, so a new
    /// wait-queue-bearing description fails to compile until it is listed.
    #[test]
    fn wait_queue_kind_enumeration_is_exhaustive() {
        let mut seen = Vec::new();
        for kind in WaitQueueKind::ALL.iter().copied() {
            let fixture = wait_queue_fixture::fixture(kind);
            assert_eq!(
                wait_queue_fixture::classify(fixture.description()),
                Some(kind),
                "fixture for {kind:?} must classify as {kind:?}"
            );
            assert!(
                fixture.description().wait_queue().is_some(),
                "{kind:?} must expose a wait queue"
            );
            assert!(!seen.contains(&kind), "{kind:?} listed twice");
            seen.push(kind);
        }
        assert_eq!(
            seen.len(),
            10,
            "every OpenDescription::wait_queue arm needs a WaitQueueKind"
        );
    }

    /// An in-zone listener is reachable from BOTH sides: a host client
    /// connecting to its Darwin listen socket, and a guest connect pairing in
    /// memory. Neither producer may be lost in the gap.
    #[test]
    fn inzone_listener_wakes_from_host_kqueue_and_from_description_queue() {
        let mut host = wait_queue_fixture::inzone_listener_host_socket_with_host_client();
        let run = run_gap(16_500, &mut host, true, LinuxPollEvents::empty());
        assert_ready(&run, "in-zone listener woken by a HOST client connect");

        let mut inzone = wait_queue_fixture::fixture(WaitQueueKind::InZoneListenerHostSocket);
        let run = run_gap(16_501, &mut inzone, true, LinuxPollEvents::empty());
        assert_ready(&run, "in-zone listener woken by an in-zone connect");
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        /// The property, generated: for any kind and either ordering of the
        /// producer against the enrollment, the waiter is reported Ready.
        #[test]
        fn a_producer_edge_is_never_lost_whichever_side_of_enrollment_it_lands(
            kind_index in 0usize..WaitQueueKind::ALL.len(),
            producer_in_gap in any::<bool>(),
            extra_interest in any::<bool>(),
        ) {
            let kind = WaitQueueKind::ALL[kind_index];
            let mut fixture = wait_queue_fixture::fixture(kind);
            // A guest may request MORE than the producer satisfies. `PRI` is
            // satisfied by no fixture here, so the answer must not change.
            let extra = if extra_interest {
                LinuxPollEvents::PRI
            } else {
                LinuxPollEvents::empty()
            };
            let pid = 16_600 + (kind_index as i32) * 4 + i32::from(producer_in_gap);
            let run = run_gap(pid, &mut fixture, producer_in_gap, extra);
            match await_event_timeout(&run.service, run.token, GAP_TIMEOUT) {
                Some(Ok(ContinuationEvent::Ready)) => {}
                other => panic!("{kind:?} (producer_in_gap={producer_in_gap}): expected Ready, got {other:?}"),
            }
        }
    }
}

#[derive(Default)]
struct TestWakeAuditor {
    rejections: parking_lot::Mutex<Vec<(TaskKey, crate::observe::WakeRejectionReason)>>,
}

impl crate::observe::KernelAuditor for TestWakeAuditor {
    fn wake_rejected(
        &self,
        target: TaskKey,
        reason: crate::observe::WakeRejectionReason,
    ) -> crate::observe::AuditVerdict {
        self.rejections.lock().push((target, reason));
        crate::observe::AuditVerdict::Continue
    }
}

#[test]
fn continuation_publish_ready_racing_child_reap_is_dropped_without_abort() {
    let (kernel, root) = bootstrap(15_900);
    let child = kernel
        .fork_task(
            &root,
            crate::kernel::ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
            ThreadId::synthetic_for_tests(15_901),
            "reaped-wake-child".to_owned(),
            None,
        )
        .expect("fork child");
    let child_task = child.task().key();

    let recorder = Arc::new(TestWakeAuditor::default());
    kernel.set_auditors(Arc::new(crate::observe::auditor::AuditorChain::new(vec![
        Arc::clone(&recorder) as Arc<dyn crate::observe::KernelAuditor>,
    ])));

    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let wait_service = CarrierWaitService::new(Arc::clone(&scheduler));

    let generation = publish(&child, 0x980);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(10),
            remaining: None,
        },
        capture(&child, generation),
    )
    .expect("sleep continuation");

    let mut registration = wait_service.prepare_registration(&continuation);
    wait_service
        .enroll(&mut registration)
        .expect("enroll sleep");
    let token = registration.wake_token();

    drop(child);
    kernel
        .exit_task_key_eventually(
            child_task,
            crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
        )
        .expect("exit child");
    kernel
        .wait_child(
            root.task().key().id,
            Some(child_task.id),
            crate::kernel::WaitMode::Consume,
        )
        .expect("reap child");
    assert!(!kernel.task_exists(child_task.id), "child is reaped");

    let receipt = wait_service.publish_ready(token);
    assert!(receipt.accepted());

    assert!(
        recorder.rejections.lock().is_empty(),
        "wake of reaped task through continuation must not audit or abort, got: {:?}",
        *recorder.rejections.lock()
    );
}

/// A blocking `read(2)` on an empty eventfd parks as a continuation on the
/// object's own wait queue (the eventfd has no host readiness descriptor). A
/// producer `write(2)` that lands either after enrollment or in the window
/// between the reader's dispatch and its enrollment must wake it, and the
/// redispatched read must return the counter.
fn blocking_eventfd_read_wakes_with(write_before_enroll: bool) {
    use carrick_guest_mem::GuestMemory;
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let kernel = Arc::clone(context.kernel());
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0u8; 4096]);
    let reporter = crate::compat::CompatReporter::default();
    fn returned(outcome: DispatchOutcome) -> i64 {
        match outcome {
            DispatchOutcome::Returned { value } => value,
            other => panic!("fixture syscall: {other:?}"),
        }
    }
    let efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let read = SyscallRequest::new(63, SyscallArgs([efd as u64, 0x4000, 8, 0, 0, 0]));
    let outcome = dispatcher
        .dispatch(&context, read, &mut memory, &reporter)
        .unwrap();
    assert!(
        matches!(&outcome, DispatchOutcome::WaitOnFds { .. }),
        "empty blocking eventfd read must park: {outcome:?}"
    );
    let generation = publish(&context, 0x985);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("eventfd read continuation");
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(kernel)));

    let write = |dispatcher: &mut crate::dispatch::SyscallDispatcher,
                 memory: &mut crate::dispatch::LinearMemory| {
        memory.write_bytes(0x4100, &5u64.to_le_bytes()).unwrap();
        assert_eq!(
            returned(
                dispatcher
                    .dispatch(
                        &context,
                        SyscallRequest::new(64, SyscallArgs([efd as u64, 0x4100, 8, 0, 0, 0])),
                        memory,
                        &reporter,
                    )
                    .unwrap()
            ),
            8
        );
    };
    if write_before_enroll {
        write(&mut dispatcher, &mut memory);
    }
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach");
    if !write_before_enroll {
        write(&mut dispatcher, &mut memory);
    }

    struct ThreadWake(std::thread::Thread);
    impl std::task::Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(service.event(token));
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        if let Poll::Ready(event) = future.as_mut().poll(&mut cx) {
            break Some(event);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break None;
        }
        std::thread::park_timeout(remaining);
    };
    let Some(event) = event else {
        let _ = continuation.cancel(CancellationCause::ServiceShutdown);
        panic!(
            "blocking eventfd read lost the producer wake (write_before_enroll={write_before_enroll})"
        );
    };
    let event = event.expect("eventfd read wake");
    assert_eq!(event, ContinuationEvent::Ready);
    assert_eq!(
        continuation.resume(event, &context).unwrap().completion,
        ContinuationCompletion::Redispatch
    );
    assert_eq!(
        returned(
            dispatcher
                .dispatch(&context, read, &mut memory, &reporter)
                .unwrap()
        ),
        8
    );
    let value = memory.read_bytes(0x4000, 8).unwrap();
    assert_eq!(u64::from_le_bytes(value.try_into().unwrap()), 5);
}

#[test]
fn blocking_eventfd_read_wakes_on_producer_write_after_enroll() {
    blocking_eventfd_read_wakes_with(false);
}

#[test]
fn blocking_eventfd_read_wakes_on_producer_write_before_enroll() {
    blocking_eventfd_read_wakes_with(true);
}

#[test]
fn group_stop_interrupts_epoll_sibling_but_preserves_pipe_wait() {
    let (kernel, root) = bootstrap(153_799);
    let plan = crate::kernel::ClonePlan::from_flags(
        LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
    )
    .expect("thread plan");
    let sibling = kernel
        .clone_thread(&root, plan, ThreadId::synthetic_for_tests(153_800), None)
        .expect("sibling");
    let generation = publish(&sibling, 0x799);
    let make_wait = |nr| {
        BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout: Some(Duration::from_secs(5)),
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            ContinuationCapture::new(&sibling, generation, request(nr), RestartClass::Never)
                .expect("capture"),
        )
        .expect("wait")
    };
    let mut epoll = make_wait(carrick_abi::syscall::nr::EPOLL_PWAIT.raw());
    let pipe = make_wait(carrick_abi::syscall::nr::READ.raw());
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let mut registration = service.prepare_registration(&epoll);
    service
        .enroll(&mut registration)
        .expect("enroll sibling epoll");
    let token = registration.wake_token();
    epoll
        .attach_registration(registration)
        .expect("attach epoll");
    let epoll_probe = SignalReadinessProbe::from_continuation(&epoll);
    let pipe_probe = SignalReadinessProbe::from_continuation(&pipe);
    let stop = crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGSTOP).unwrap();
    let cont = crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGCONT).unwrap();
    assert!(kernel.stop_task_for_job_control(root.task().key().id, stop, None));
    assert!(root.task().is_job_control_stopped());
    assert!(kernel.post_signal_to_task(root.task().key().id, cont, None));
    assert!(!root.task().is_job_control_stopped());
    assert!(pipe_probe.event().is_none(), "pipe read must remain parked");
    let event = epoll_probe
        .event()
        .expect("stop+continue must interrupt sibling epoll");
    assert_eq!(
        await_event_timeout(&service, token, Duration::from_secs(1)),
        Some(Ok(event.clone()))
    );
    let result = epoll.resume(event, &sibling).expect("epoll resume");
    assert_eq!(
        result.completion,
        ContinuationCompletion::Errno(LINUX_EINTR)
    );
    assert_eq!(result.restart(), RestartDecision::NoRestart);
    assert_eq!(
        pipe.resume(ContinuationEvent::Ready, &sibling)
            .unwrap()
            .completion,
        ContinuationCompletion::Redispatch
    );
}

#[test]
fn group_stop_socket_policy_requires_an_admitted_socket_timeout() {
    let (_kernel, context) = bootstrap(153_801);
    let generation = publish(&context, 0x801);
    for nr in [
        carrick_abi::syscall::nr::RECVFROM,
        carrick_abi::syscall::nr::SENDTO,
    ] {
        for timeout in [None, Some(Duration::from_secs(5))] {
            let continuation = BlockedContinuation::from_dispatch_outcome(
                DispatchOutcome::WaitOnFds {
                    fds: WaitFds::empty(),
                    timeout,
                    sig_mask: WaitSigMask::NONE,
                    completion: FdWaitCompletion::Fd {
                        on_timeout: LINUX_EAGAIN.guest_retval(),
                    },
                },
                ContinuationCapture::new(
                    &context,
                    generation,
                    request(nr.raw()),
                    RestartClass::Never,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(continuation.interrupts_on_group_stop(), timeout.is_some());
        }
    }
}

#[test]
fn group_stop_preserves_published_terminal_results() {
    let (kernel, context) = bootstrap(153_802);
    let generation = publish(&context, 0x802);
    for (family, nr, value) in [
        (
            ContinuationFamily::Semop,
            carrick_abi::syscall::nr::SEMTIMEDOP,
            0,
        ),
        (
            ContinuationFamily::WaitOnSignals,
            carrick_abi::syscall::nr::RT_SIGTIMEDWAIT,
            10,
        ),
        (
            ContinuationFamily::WaitOnFds,
            carrick_abi::syscall::nr::RECVFROM,
            3,
        ),
        (
            ContinuationFamily::WaitOnFds,
            carrick_abi::syscall::nr::EPOLL_PWAIT,
            1,
        ),
    ] {
        let outcome = if family == ContinuationFamily::WaitOnFds {
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout: Some(Duration::from_secs(5)),
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd {
                    on_timeout: LINUX_EAGAIN.guest_retval(),
                },
            }
        } else {
            outcome_for(family, ThreadId::synthetic_for_tests(153_802), &context)
        };
        let continuation = BlockedContinuation::from_dispatch_outcome(
            outcome,
            ContinuationCapture::new(&context, generation, request(nr.raw()), RestartClass::Never)
                .unwrap(),
        )
        .unwrap();
        // A terminal publication owns the result: semaphore changes, a
        // dequeued signal, copied bytes, or harvested events cannot be undone.
        let completed = if family == ContinuationFamily::Semop {
            let ContinuationDetail::Semop(wait) = &continuation.state().detail else {
                panic!("semaphore continuation");
            };
            crate::dispatch::complete_semop_for_continuation_test(
                wait.lock().take().expect("admitted semaphore operation"),
            )
        } else {
            if family == ContinuationFamily::WaitOnSignals {
                let signal = crate::kernel::LinuxSignal::for_signal_number(10).unwrap();
                let authority = context.signal_authority();
                let wanted = SigSet::EMPTY.with(signal.raw());
                authority.enqueue_thread_standard(signal, None);
                assert!(authority.take_lowest_in(wanted).is_some());
                assert!(!authority.has_pending_in(wanted), "signal already dequeued");
            }
            DispatchOutcome::Returned { value }
        };
        *continuation.state().producer_completion.lock() = Some(completed);
        let stop =
            crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGSTOP).unwrap();
        let cont =
            crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGCONT).unwrap();
        assert!(kernel.stop_task_for_job_control(context.task().key().id, stop, None));
        assert!(kernel.post_signal_to_task(context.task().key().id, cont, None));
        assert_eq!(
            continuation
                .resume(ContinuationEvent::Signal, &context)
                .unwrap()
                .completion,
            ContinuationCompletion::Return(value),
            "{family:?}"
        );
    }
}

#[test]
fn serial_host_bridge_nonfatal_owner_wake_has_linear_work() {
    let mut observations = Vec::new();
    for n in [1, 8, 32] {
        let (kernel, root) = bootstrap(15_480);
        root.thread()
            .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
        let mut contexts = vec![root.retain_exact()];
        for index in 1..n {
            let plan = crate::kernel::ClonePlan::from_flags(
                LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
            )
            .unwrap();
            contexts.push(
                kernel
                    .clone_thread(
                        &root,
                        plan,
                        ThreadId::synthetic_for_tests(15_480 + index),
                        None,
                    )
                    .unwrap(),
            );
        }
        let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
        let mut registrations = Vec::new();
        for context in &contexts {
            let generation = publish(context, 0x802);
            let custody = carrick_core::lifecycle::MemberControlCustody::retain(
                context.thread().control_slot(),
            )
            .unwrap();
            custody.commit_registration();
            custody.commit_native_signal_owner();
            let write = BlockedContinuation::from_killable_owner_zone_park(
                capture(context, generation),
                ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1),
            );
            let mut registration = service.prepare_registration(&write);
            service.enroll(&mut registration).unwrap();
            registrations.push((write, registration));
        }
        let before = kernel
            .native_owner_waits
            .bridge_claims
            .load(Ordering::Relaxed);
        carrick_signal_linux::publish_process_timer_signal(carrick_abi::LINUX_SIGALRM, None);
        root.task().wake();
        let work = kernel
            .native_owner_waits
            .bridge_claims
            .load(Ordering::Relaxed)
            - before;
        let pending =
            carrick_signal_linux::take_pending_event_for(root.thread().registry_id().raw());
        assert_eq!(pending.unwrap().signum, carrick_abi::LINUX_SIGALRM);
        observations.push((n as usize, work));
    }
    assert_eq!(
        observations,
        [(1, 1), (8, 8), (32, 32)],
        "one nonfatal wake must query the bridge once per parked member"
    );
}

#[test]
fn serial_host_bridge_sigkill_wakes_two_native_owner_waiters() {
    for thread_directed in [false, true] {
        let (kernel, root) = bootstrap(15_470);
        let plan = crate::kernel::ClonePlan::from_flags(
            LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
        )
        .unwrap();
        let sibling = kernel
            .clone_thread(&root, plan, ThreadId::synthetic_for_tests(15_471), None)
            .unwrap();
        let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
        let mut registrations = Vec::new();
        for context in [&root, &sibling] {
            let generation = publish(context, 0x802);
            let custody = carrick_core::lifecycle::MemberControlCustody::retain(
                context.thread().control_slot(),
            )
            .unwrap();
            custody.commit_registration();
            custody.commit_native_signal_owner();
            let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
            let write = BlockedContinuation::from_killable_owner_zone_park(
                capture(context, generation),
                wait,
            );
            let mut registration = service.prepare_registration(&write);
            service.enroll(&mut registration).unwrap();
            registrations.push((write, registration));
        }
        let tid = sibling.thread().registry_id().raw();
        if thread_directed {
            carrick_signal_linux::publish_pending_for(tid, carrick_abi::LINUX_SIGKILL);
        } else {
            carrick_signal_linux::publish_process_signal(carrick_abi::LINUX_SIGKILL);
            assert!(carrick_signal_linux::claim_pending_in_for(
                tid,
                SigSet::EMPTY.with(carrick_abi::LINUX_SIGKILL),
            ));
        }
        // The host pump's existing edge; neither owner dependency is released.
        root.task().wake();
        let events = registrations
            .iter()
            .map(|(_, registration)| {
                await_event_timeout(&service, registration.wake_token(), Duration::from_secs(1))
            })
            .collect::<Vec<_>>();
        let pending = carrick_signal_linux::take_pending_event_for(tid);
        for event in events {
            assert_eq!(
                event.unwrap().unwrap(),
                ContinuationEvent::OwnerCancelled(OwnerWaitCancellation::NativeFatal,)
            );
        }
        assert_eq!(pending.unwrap().signum, carrick_abi::LINUX_SIGKILL);
        for context in [&root, &sibling] {
            assert_eq!(
                owner_wait_cancellation(context),
                Some(OwnerWaitCancellation::NativeFatal),
                "bridge dequeue must not erase process cancellation"
            );
        }
    }
}

#[test]
fn terminal_zone_capture_has_no_syscall_and_keeps_signals_pending() {
    let (_kernel, context) = bootstrap(15_399);
    publish(&context, 0x704);
    let executor =
        crate::kernel::objects::ExecutorId::for_transitional_thread(context.thread().registry_id())
            .unwrap();
    let lease = context.thread().claim_runnable(executor).unwrap();
    // This test exercises capture and completion, not zone enrollment. No
    // global carrier region is installed and the record is never published.
    let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
    wait.mark_consumed();
    let continuation =
        BlockedContinuation::from_retained_memory_zone_park(&context, &lease, wait).unwrap();
    assert!(continuation.authority().is_retained_memory_action());
    assert_eq!(continuation.authority().syscall(), None);
    assert_eq!(continuation.authority().mm(), context.shared().mm().id());
    assert_eq!(
        continuation.authority().execution_generation(),
        lease.generation()
    );
    assert_eq!(
        continuation.authority().restart_class(),
        RestartClass::Never
    );
    assert!(!continuation.accepts_generic_scheduler_wake());
    let signal = crate::kernel::LinuxSignal::for_signal_number(10).unwrap();
    context
        .signal_authority()
        .enqueue_thread_standard(signal, None);
    let signal_probe = SignalReadinessProbe::from_continuation(&continuation);
    assert_eq!(signal_probe.event(), None);
    assert_eq!(signal_probe.event_after_task_wake(), None);
    assert!(context.signal_authority().thread_pending().contains(10));
    let result = continuation
        .resume(ContinuationEvent::Signal, &context)
        .unwrap();
    assert_eq!(
        result.completion,
        ContinuationCompletion::ResumeRetainedMemory
    );
    assert_eq!(result.restart(), RestartDecision::NoRestart);
    assert!(result.reserved_signal().is_none());
    assert!(context.signal_authority().thread_pending().contains(10));
}

#[test]
fn retained_write_owner_park_ignores_two_signals_until_release_but_kill_wakes() {
    for (case, fatal) in [(15_460, false), (15_461, true)] {
        let (kernel, context) = bootstrap(case);
        let generation = publish(&context, case as u64);
        let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
        let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
        let mut write =
            BlockedContinuation::from_killable_owner_zone_park(capture(&context, generation), wait);
        let mut registration = service.prepare_registration(&write);
        service.enroll(&mut registration).expect("park owned write");
        let token = registration.wake_token();
        let mut wakes = 0;
        for signum in [carrick_abi::LINUX_SIGUSR1, carrick_abi::LINUX_SIGUSR2] {
            context.signal_authority().enqueue_thread_standard(
                crate::kernel::LinuxSignal::for_signal_number(signum).unwrap(),
                None,
            );
            context.task().wake();
            service.publish_signal_for_thread(context.thread().key());
            if await_event_timeout(&service, token, Duration::from_millis(20)).is_some() {
                wakes += 1;
            }
            assert_eq!(wakes, 0, "ordinary signal woke and re-parked owned write");
        }
        if fatal {
            context.signal_authority().enqueue_thread_standard(
                crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGKILL).unwrap(),
                None,
            );
            context.task().wake();
            service.publish_signal_for_thread(context.thread().key());
            let event = await_event_timeout(&service, token, Duration::from_secs(1))
                .expect("SIGKILL must wake")
                .expect("kill event");
            wakes += 1;
            assert_eq!(
                event,
                ContinuationEvent::OwnerCancelled(OwnerWaitCancellation::Carrier)
            );
            write.attach_registration(registration).unwrap();
            let result = write.resume(event, &context).unwrap();
            assert_eq!(
                result.completion,
                ContinuationCompletion::OwnerCancelled(OwnerWaitCancellation::Carrier)
            );
            assert!(result.reserved_signal().is_none());
            assert!(
                context
                    .signal_authority()
                    .thread_pending()
                    .contains(carrick_abi::LINUX_SIGKILL),
                "owner cancellation must leave delivery with the signal owner"
            );
            assert_eq!(wakes, 1);
        } else {
            assert!(
                context
                    .signal_authority()
                    .thread_pending()
                    .contains(carrick_abi::LINUX_SIGUSR1)
            );
            assert!(
                context
                    .signal_authority()
                    .thread_pending()
                    .contains(carrick_abi::LINUX_SIGUSR2)
            );
            service.publish_ready(token);
            let event = await_event_timeout(&service, token, Duration::from_secs(1))
                .expect("owner release must wake")
                .expect("release event");
            wakes += 1;
            write.zone_wait().unwrap().mark_consumed();
            write.attach_registration(registration).unwrap();
            let result = write.resume(event, &context).unwrap();
            assert_eq!(result.completion, ContinuationCompletion::Return(0));
            assert_eq!(wakes, 1);
            assert!(
                context
                    .signal_authority()
                    .thread_pending()
                    .contains(carrick_abi::LINUX_SIGUSR1)
            );
            assert!(
                context
                    .signal_authority()
                    .thread_pending()
                    .contains(carrick_abi::LINUX_SIGUSR2)
            );
            for signum in [carrick_abi::LINUX_SIGUSR1, carrick_abi::LINUX_SIGUSR2] {
                let mask = SigSet::from_raw(1_u64 << (signum - 1));
                assert!(
                    context.signal_authority().take_lowest_in(mask).is_some(),
                    "signal must remain deliverable after write completion"
                );
            }
        }
    }
}

/// #1845: a `pipe2` create retained across a held IPC lane lock parks
/// under the same killable owner gate (the runtime's `ipc_lock_park` uses
/// `settle_into_zone(KillableOwnerMemory)` with `RestartClass::Never`).
/// `pipe2(2)` never fails with EINTR: a caught signal stays pending, the
/// release completes the park, and only SIGKILL cancels it.
#[test]
fn retained_pipe2_lock_park_keeps_caught_signal_pending_until_release() {
    for (case, fatal) in [(15_464, false), (15_465, true)] {
        let (kernel, context) = bootstrap(case);
        let generation = publish(&context, case as u64);
        let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
        let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
        let capture = ContinuationCapture::new(
            &context,
            generation,
            request(carrick_abi::syscall::nr::PIPE2.raw()),
            RestartClass::Never,
        )
        .expect("capture pipe2");
        let mut create = BlockedContinuation::from_killable_owner_zone_park(capture, wait);
        let mut registration = service.prepare_registration(&create);
        service
            .enroll(&mut registration)
            .expect("park retained create");
        let token = registration.wake_token();
        context.signal_authority().enqueue_thread_standard(
            crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGUSR1).unwrap(),
            None,
        );
        context.task().wake();
        service.publish_signal_for_thread(context.thread().key());
        let early = await_event_timeout(&service, token, Duration::from_millis(20));
        assert!(
            early.is_none(),
            "a caught signal must not interrupt a retained pipe2 create: {early:?}"
        );
        if fatal {
            context.signal_authority().enqueue_thread_standard(
                crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGKILL).unwrap(),
                None,
            );
            context.task().wake();
            service.publish_signal_for_thread(context.thread().key());
            let event = await_event_timeout(&service, token, Duration::from_secs(1))
                .expect("SIGKILL must wake")
                .expect("kill event");
            create.attach_registration(registration).unwrap();
            let result = create.resume(event, &context).unwrap();
            assert_eq!(
                result.completion,
                ContinuationCompletion::OwnerCancelled(OwnerWaitCancellation::Carrier)
            );
        } else {
            service.publish_ready(token);
            let event = await_event_timeout(&service, token, Duration::from_secs(1))
                .expect("lock release must wake")
                .expect("release event");
            create.zone_wait().unwrap().mark_consumed();
            create.attach_registration(registration).unwrap();
            let result = create.resume(event, &context).unwrap();
            assert_eq!(result.completion, ContinuationCompletion::Return(0));
            assert_eq!(result.restart(), RestartDecision::NoRestart);
            assert!(
                context
                    .signal_authority()
                    .thread_pending()
                    .contains(carrick_abi::LINUX_SIGUSR1),
                "the caught signal is delivered after pipe2 completes"
            );
        }
    }
}

#[test]
fn serial_host_native_owner_wait_defers_bridge_sigstop() {
    let (_kernel, context) = bootstrap(15_463);
    let generation = publish(&context, 15_463);
    let control = context.thread().control_slot();
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
    let continuation =
        BlockedContinuation::from_killable_owner_zone_park(capture(&context, generation), wait);
    let tid = context.thread().key().tid.raw();
    let _ = carrick_signal_linux::take_pending_event_for(tid);
    carrick_signal_linux::publish_process_signal(carrick_abi::LINUX_SIGSTOP);
    let event = SignalReadinessProbe::from_continuation(&continuation).event();
    // Consume the test's process-wide bridge event even when the assertion
    // fails, so this red witness cannot contaminate another serial test.
    let pending = carrick_signal_linux::take_pending_event_for(tid);
    assert_eq!(event, None, "SIGSTOP cannot complete an owner wait");
    assert_eq!(pending.unwrap().signum, carrick_abi::LINUX_SIGSTOP);
}

/// A host signal can be imported by the guest before a forwarded read has
/// enrolled its host wait. The bridge is then empty, but the native pending
/// projection still owns the signal and enrollment must redispatch the read.
#[test]
fn serial_host_native_projected_signal_wakes_host_read_enrollment() {
    let (kernel, context) = bootstrap(15_464);
    let generation = publish(&context, 0x464);
    let control = context.thread().control_slot();
    let custody = Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap());
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let native = carrick_personality_linux::abi::thread::NativePendingCustody::try_admit(
        Arc::clone(&custody),
    )
    .unwrap();
    let tid = context.thread().key().tid.raw();
    let _ = carrick_signal_linux::take_pending_event_for(tid);
    let fds = pipe_pair();
    let continuation = host_fd_wait(&context, generation, fds[0]);
    let pending = carrick_personality_linux::abi::thread::PendingSignals(
        1u64 << (carrick_abi::LINUX_SIGTERM - 1),
    );
    native.replace_from_locked_queue(pending);
    assert_eq!(control.pending().load(), pending);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).unwrap();
    let observed = await_event_timeout(&service, token, Duration::from_millis(100));
    close_pair(fds);
    native.replace_from_locked_queue(carrick_personality_linux::abi::thread::PendingSignals(0));
    assert_eq!(
        observed
            .expect("native pending signal must wake the enrolled read")
            .unwrap(),
        ContinuationEvent::Signal
    );
}

/// #4350: a signal the ring queues after the host enrolled a thread's wait
/// ends that wait at the sender's doorbell. The ring sees the wait in the
/// thread's control slot; the host then reads the signal against the wait's
/// mask, and only that wait.
#[test]
fn serial_host_native_signal_after_enrollment_ends_the_host_wait() {
    use carrick_el1_abi::{BlockedMask, JobStopWord, PendingSignals};
    let usr1 = PendingSignals(1u64 << (carrick_abi::LINUX_SIGUSR1 - 1));
    let (kernel, context) = bootstrap(15_466);
    let generation = publish(&context, 0x466);
    let control = context.thread().control_slot();
    let custody = Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap());
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let native = carrick_el1_abi::NativePendingCustody::try_admit(Arc::clone(&custody)).unwrap();
    let _ = carrick_signal_linux::take_pending_event_for(context.thread().key().tid.raw());
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let short = Duration::from_millis(100);
    // A signal the wait blocks, one it does not, and a group stop whose signal
    // already left the queue.
    for (case, pending, blocked, stop, ends) in [
        ("blocked", usr1.0, usr1.0, JobStopWord::CLEAR, false),
        ("caught", usr1.0, 0, JobStopWord::CLEAR, true),
        ("group stop", 0, 0, JobStopWord::owed(1), true),
    ] {
        control.set_non_interrupting(BlockedMask(blocked));
        assert!(
            !native.replace_from_locked_queue(PendingSignals(0)),
            "{case}: no wait is enrolled yet"
        );
        let fds = pipe_pair();
        let continuation = host_fd_wait(&context, generation, fds[0]);
        let mut registration = service.prepare_registration(&continuation);
        let token = registration.wake_token();
        service.enroll(&mut registration).unwrap();
        assert!(
            await_event_timeout(&service, token, short).is_none(),
            "{case}: nothing ended the wait before the signal"
        );
        assert!(
            native.replace_from_locked_queue(PendingSignals(pending)),
            "{case}: the ring must see the host's wait"
        );
        native.replace_job_stop(stop);
        kernel.notify_native_owner_waits();
        let observed = await_event_timeout(&service, token, short).map(Result::unwrap);
        drop(registration);
        close_pair(fds);
        native.replace_job_stop(JobStopWord::CLEAR);
        assert_eq!(
            observed,
            ends.then_some(ContinuationEvent::Signal),
            "{case}"
        );
        assert!(
            !native.replace_from_locked_queue(PendingSignals(0)),
            "{case}: an ended wait leaves the thread's control slot"
        );
    }
}

/// #4350: the doorbell samples a child wait like any other. A task wake would
/// make it `Ready` and run the whole wait again for a blocked signal.
#[test]
fn serial_host_native_doorbell_does_not_restart_a_child_wait() {
    use carrick_el1_abi::{BlockedMask, PendingSignals};
    let usr1 = PendingSignals(1u64 << (carrick_abi::LINUX_SIGUSR1 - 1));
    let (kernel, context) = bootstrap(15_467);
    let generation = publish(&context, 0x467);
    let control = context.thread().control_slot();
    let custody = Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap());
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let native = carrick_el1_abi::NativePendingCustody::try_admit(Arc::clone(&custody)).unwrap();
    let _ = carrick_signal_linux::take_pending_event_for(context.thread().key().tid.raw());
    control.set_non_interrupting(BlockedMask(usr1.0));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnHvpatchChild {
            target: None,
            sig_mask: WaitSigMask::NONE,
            precheck: crate::kernel::ChildWaitPrecheck::for_test(context.task().wake_generation()),
        },
        capture(&context, generation),
    )
    .unwrap();
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).unwrap();
    assert!(native.replace_from_locked_queue(usr1));
    kernel.notify_native_owner_waits();
    let short = Duration::from_millis(100);
    assert!(await_event_timeout(&service, token, short).is_none());
    control.set_non_interrupting(BlockedMask(0));
    kernel.notify_native_owner_waits();
    let observed = await_event_timeout(&service, token, short).map(Result::unwrap);
    native.replace_from_locked_queue(PendingSignals(0));
    assert_eq!(observed, Some(ContinuationEvent::Signal));
}

#[test]
fn serial_host_native_projected_sigkill_wakes_killable_owner_wait() {
    let (kernel, context) = bootstrap(15_465);
    let generation = publish(&context, 0x465);
    let control = context.thread().control_slot();
    let custody = Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap());
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let native = carrick_personality_linux::abi::thread::NativePendingCustody::try_admit(
        Arc::clone(&custody),
    )
    .unwrap();
    let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
    let continuation =
        BlockedContinuation::from_killable_owner_zone_park(capture(&context, generation), wait);
    let pending = carrick_personality_linux::abi::thread::PendingSignals(
        1u64 << (carrick_abi::LINUX_SIGKILL - 1),
    );
    native.replace_from_locked_queue(pending);
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
    let mut registration = service.prepare_registration(&continuation);
    let token = registration.wake_token();
    service.enroll(&mut registration).unwrap();
    let observed = await_event_timeout(&service, token, Duration::from_millis(100));
    native.replace_from_locked_queue(carrick_personality_linux::abi::thread::PendingSignals(0));
    assert_eq!(
        observed
            .expect("native SIGKILL must wake the owner wait")
            .unwrap(),
        ContinuationEvent::OwnerCancelled(super::OwnerWaitCancellation::NativeFatal)
    );
}

#[test]
fn serial_host_native_signal_owner_killable_owner_write_ignores_sigalrm_until_sigkill() {
    let (_kernel, context) = bootstrap(15_462);
    let generation = publish(&context, 15_462);
    let control = context.thread().control_slot();
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let sigalrm =
        crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGALRM).unwrap();
    let mut action = carrick_abi::LinuxSigaction::empty();
    action.sa_handler = 0x7000;
    context.signal_authority().install_action(sigalrm, action);
    let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
    let write =
        BlockedContinuation::from_killable_owner_zone_park(capture(&context, generation), wait);
    let tid = context.thread().key().tid.raw();
    let _ = carrick_signal_linux::take_pending_event_for(tid);
    carrick_signal_linux::publish_process_timer_signal(carrick_abi::LINUX_SIGALRM, None);
    let probe = SignalReadinessProbe::from_continuation(&write);
    assert_eq!(
        probe.event(),
        None,
        "caught SIGALRM must not wake a native killable-owner write park"
    );
    assert!(
        carrick_signal_linux::claim_unblocked_pending_for(tid + 1, carrick_abi::SigBlockMask::NONE,),
        "killable-owner write park must not consume PROC_WAKE_OWNER for SIGALRM"
    );
    assert_eq!(
        carrick_signal_linux::take_pending_event_for(tid + 1)
            .unwrap()
            .signum,
        carrick_abi::LINUX_SIGALRM
    );
    carrick_signal_linux::publish_process_signal(carrick_abi::LINUX_SIGKILL);
    let event = probe.event();
    // Clean the bridge even on a red witness, before asserting.
    let pending = carrick_signal_linux::take_pending_event_for(tid);
    assert_eq!(
        event,
        Some(ContinuationEvent::OwnerCancelled(
            super::OwnerWaitCancellation::NativeFatal
        )),
        "SIGKILL must wake a native killable-owner write park"
    );
    assert_eq!(pending.unwrap().signum, carrick_abi::LINUX_SIGKILL);
}

#[test]
fn terminal_zone_capture_rejects_another_threads_execution_lease() {
    let (_kernel, context) = bootstrap(15_400);
    let (_other_kernel, other) = bootstrap(15_401);
    publish(&context, 0x705);
    let executor =
        crate::kernel::objects::ExecutorId::for_transitional_thread(context.thread().registry_id())
            .unwrap();
    let lease = context.thread().claim_runnable(executor).unwrap();
    let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
    wait.mark_consumed();
    assert!(matches!(
        BlockedContinuation::from_retained_memory_zone_park(&other, &lease, wait),
        Err(ContinuationBuildError::StaleExecutionAuthority),
    ));
}

#[test]
fn terminal_action_cannot_be_folded_into_a_guest_syscall_result() {
    let (_kernel, context) = bootstrap(15_402);
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let mut memory = crate::dispatch::LinearMemory::new(0x4000, vec![0; 16]);
    assert_eq!(
        fold_continuation_completion(
            ContinuationCompletion::ResumeRetainedMemory,
            &dispatcher,
            &context,
            &mut memory,
            (context.shared().mm().id(), context.shared().mm().id().raw()),
        )
        .unwrap_err(),
        CompletionFoldError::TerminalAction,
    );
}

#[test]
fn completion_owner_wait_during_group_exit_is_not_a_configuration_failure() {
    use carrick_guest_mem::{GuestMemory, MemoryError};
    struct Refusing(carrick_el1_abi::PortalOwnerWait, usize);
    impl GuestMemory for Refusing {
        fn user_memory_venue(&self) -> carrick_guest_mem::UserMemoryVenue {
            carrick_guest_mem::UserMemoryVenue::Owner
        }
        fn prepare_write(
            &mut self,
            _: &[carrick_guest_mem::GuestWriteRange],
        ) -> Result<
            Box<dyn carrick_guest_mem::PreparedGuestWrite + '_>,
            carrick_guest_mem::MemoryPrepareError,
        > {
            self.1 += 1;
            Err(carrick_guest_mem::MemoryPrepareError::OwnerWait(self.0))
        }
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            unreachable!()
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            self.1 += 1;
            Err(MemoryError::OwnerWait(self.0))
        }
    }
    impl CurrentMmMemory for Refusing {}
    let (kernel, context) = bootstrap(15_709);
    let sibling = kernel
        .reserve_thread_clone(
            &context,
            crate::kernel::ClonePlan::from_flags(
                LinuxCloneFlags::VM | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::THREAD,
            )
            .unwrap(),
            None,
        )
        .unwrap()
        .prepare(ThreadId::synthetic_for_tests(15_712))
        .unwrap()
        .commit()
        .unwrap()
        .into_context()
        .unwrap();
    assert!(context.exact_thread_is_live() && sibling.exact_thread_is_live());
    let mm = context.shared().mm().id();
    let wait = unsafe {
        carrick_el1_abi::PortalOwnerWait::from_owner(
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                std::num::NonZeroU64::new(1).unwrap(),
                carrick_el1_abi::ReservationMm::new(mm.raw()).unwrap(),
                std::num::NonZeroU64::new(1).unwrap(),
            ),
            carrick_el1_abi::PortalWaitCause::Editor,
            7,
        )
    };
    let mut memory = Refusing(wait, 0);
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let completion = ContinuationCompletion::ReturnWithGuestWrites(
        0,
        vec![GuestOutputRange::new(GuestVa::new(0x7000), 16, mm, mm.raw()).unwrap()],
    );
    let result = fold_continuation_completion(
        completion,
        &dispatcher,
        &context,
        &mut memory,
        (mm, mm.raw()),
    );
    assert!(
        result.is_ok(),
        "owner wait escaped completion folding: {result:?}"
    );
    let Some(DispatchOutcome::OutputSuspended(pending)) = result.unwrap() else {
        panic!("the live sibling's editor must suspend copyout");
    };
    assert_eq!(memory.1, 1, "the first fold must reach owner preparation");
    use carrick_el1_abi::Lifecycle;
    sibling
        .lifecycle_page()
        .process_exit_custody()
        .cancellation_authority()
        .publish(
            carrick_core::cancellation::ProcessCancellation::GroupExit,
            || panic!("no admitted effects"),
        );
    assert!(context.exact_thread_is_live() && sibling.exact_thread_is_live());
    assert_eq!(
        pending
            .resume(
                &context,
                &mut memory,
                (mm, mm.raw()),
                &crate::dispatch::SyscallDispatcher::new().fs_view()
            )
            .unwrap(),
        DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::GroupExit)
    );
    assert_eq!(memory.1, 1, "terminal resume must not reprepare output");
}

#[test]
fn completion_owner_wait_retains_output_progress_and_original_result() {
    use carrick_guest_mem::{GuestMemory, MemoryError, MemoryPrepareError, UserMemoryVenue};
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Debug)]
    struct Dependency(Arc<AtomicBool>);
    impl Drop for Dependency {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    impl carrick_guest_mem::PhysicalMemoryWait for Dependency {
        fn is_ready(&self) -> bool {
            true
        }
        fn enroll(
            &self,
            _: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), true)
        }
    }
    struct Memory {
        wait: Option<carrick_guest_mem::MemoryReadWait>,
        released: Option<Arc<AtomicBool>>,
        attempts: usize,
        commits: Vec<(u64, usize)>,
    }
    struct Output<'a>(&'a mut Memory, u64, usize);
    impl carrick_guest_mem::PreparedGuestWrite for Output<'_> {
        fn commit(self: Box<Self>, bytes: &[&[u8]]) {
            assert_eq!(bytes[0], vec![0; self.2]);
            self.0.commits.push((self.1, self.2));
        }
    }
    impl GuestMemory for Memory {
        fn user_memory_venue(&self) -> UserMemoryVenue {
            UserMemoryVenue::Owner
        }
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            unreachable!()
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            panic!("owner completion must prepare output")
        }
        fn prepare_write(
            &mut self,
            ranges: &[carrick_guest_mem::GuestWriteRange],
        ) -> Result<Box<dyn carrick_guest_mem::PreparedGuestWrite + '_>, MemoryPrepareError>
        {
            self.attempts += 1;
            assert_eq!(ranges.len(), 1);
            if self.attempts == 2 {
                return Err(match self.wait.take().unwrap() {
                    carrick_guest_mem::MemoryReadWait::Owner(wait) => {
                        MemoryPrepareError::OwnerWait(wait)
                    }
                    carrick_guest_mem::MemoryReadWait::Physical(wait) => {
                        MemoryPrepareError::Physical(wait)
                    }
                    carrick_guest_mem::MemoryReadWait::Supply(request) => {
                        MemoryPrepareError::Supply(request)
                    }
                });
            }
            if self.attempts > 2
                && let Some(released) = &self.released
            {
                assert!(
                    released.load(Ordering::Acquire),
                    "retained physical writer still held during re-preparation"
                );
            }
            let (address, len) = (ranges[0].address().raw(), ranges[0].len());
            assert!(len <= 4096);
            Ok(Box::new(Output(self, address, len)))
        }
    }
    impl CurrentMmMemory for Memory {}
    let (_kernel, context) = bootstrap(15_710);
    let mm = context.shared().mm().id();
    let wait = unsafe {
        carrick_el1_abi::PortalOwnerWait::from_owner(
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                std::num::NonZeroU64::new(1).unwrap(),
                carrick_el1_abi::ReservationMm::new(mm.raw()).unwrap(),
                std::num::NonZeroU64::new(1).unwrap(),
            ),
            carrick_el1_abi::PortalWaitCause::Editor,
            7,
        )
    };
    for (cancel, physical) in [(false, false), (false, true), (true, false)] {
        let released = physical.then(|| Arc::new(AtomicBool::new(false)));
        let dependency = match &released {
            Some(released) => carrick_guest_mem::MemoryReadWait::Physical(
                carrick_guest_mem::OwnedMemoryWait(Arc::new(Dependency(Arc::clone(released)))),
            ),
            None => carrick_guest_mem::MemoryReadWait::Owner(wait),
        };
        let mut memory = Memory {
            wait: Some(dependency),
            released,
            attempts: 0,
            commits: Vec::new(),
        };
        let completion = ContinuationCompletion::ReturnWithGuestWrites(
            23,
            vec![GuestOutputRange::new(GuestVa::new(0x7fff), 5000, mm, mm.raw()).unwrap()],
        );
        let dispatcher = crate::dispatch::SyscallDispatcher::new();
        let Some(DispatchOutcome::OutputSuspended(pending)) = fold_continuation_completion(
            completion,
            &dispatcher,
            &context,
            &mut memory,
            (context.shared().mm().id(), context.shared().mm().id().raw()),
        )
        .unwrap() else {
            panic!("must retain refused output")
        };
        if physical {
            assert!(matches!(
                pending.wait(),
                carrick_guest_mem::MemoryReadWait::Physical(_)
            ));
        } else {
            assert_eq!(
                pending.wait(),
                &carrick_guest_mem::MemoryReadWait::Owner(wait)
            );
        }
        assert_eq!(memory.commits, [(0x7fff, 1)]);
        if cancel {
            use carrick_el1_abi::Lifecycle;
            context
                .lifecycle_page()
                .process_exit_custody()
                .cancellation_authority()
                .publish(
                    carrick_core::cancellation::ProcessCancellation::GroupExit,
                    || panic!("no effects held"),
                );
            assert_eq!(
                pending
                    .resume(
                        &context,
                        &mut memory,
                        (mm, mm.raw()),
                        &crate::dispatch::SyscallDispatcher::new().fs_view()
                    )
                    .unwrap(),
                DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::GroupExit)
            );
            assert_eq!(memory.attempts, 2);
            assert_eq!(memory.commits, [(0x7fff, 1)]);
        } else {
            assert_eq!(
                pending
                    .resume(
                        &context,
                        &mut memory,
                        (mm, mm.raw()),
                        &crate::dispatch::SyscallDispatcher::new().fs_view()
                    )
                    .unwrap(),
                DispatchOutcome::Returned { value: 23 }
            );
            assert_eq!(memory.attempts, 4);
            assert_eq!(memory.commits, [(0x7fff, 1), (0x8000, 4096), (0x9000, 903)]);
        }
    }
}

#[test]
fn completion_owner_wait_legacy_timeout_preserves_fatal_signal_delivery() {
    use carrick_el1_abi::Lifecycle;
    let (_kernel, context) = bootstrap(15_711);
    let mm = context.shared().mm().id();
    let mut memory = crate::dispatch::LinearMemory::new(0x7000, vec![0xa5; 16]);
    context
        .lifecycle_page()
        .process_exit_custody()
        .cancellation_authority()
        .publish(
            carrick_core::cancellation::ProcessCancellation::FatalSignal,
            || panic!("no admitted effects"),
        );
    assert_eq!(
        fold_continuation_completion(
            ContinuationCompletion::ReturnWithGuestWrites(
                0,
                vec![GuestOutputRange::new(GuestVa::new(0x7000), 16, mm, mm.raw()).unwrap()]
            ),
            &crate::dispatch::SyscallDispatcher::new(),
            &context,
            &mut memory,
            (context.shared().mm().id(), context.shared().mm().id().raw()),
        )
        .unwrap(),
        Some(DispatchOutcome::Returned { value: 0 }),
    );
    assert_eq!(memory.read_bytes(0x7000, 16).unwrap(), vec![0; 16]);
}

#[test]
fn completion_owner_wait_authenticates_thread_and_independent_asid() {
    let (_kernel, context) = bootstrap(15_713);
    let (_other_kernel, other) = bootstrap(15_714);
    let mm = context.shared().mm().id();
    let operation = RetainedOutputCompletion::completed_wait(
        Ok(0),
        vec![GuestOutputRange::new(GuestVa::new(0x7000), 16, mm, 41).unwrap()],
        &context,
        (mm, 41),
    )
    .unwrap();
    assert_eq!(operation.authenticate_identity(&context, (mm, 41)), Ok(()));
    assert_eq!(
        operation.authenticate_identity(&context, (mm, 42)),
        Err(CompletionFoldError::AddressSpace)
    );
    assert_eq!(
        operation.authenticate_identity(&other, (mm, 41)),
        Err(CompletionFoldError::Thread)
    );
    let mut memory = crate::dispatch::LinearMemory::new(0x7000, vec![0xa5; 16]);
    assert!(matches!(
        operation.resume(
            &context,
            &mut memory,
            (mm, 42),
            &crate::dispatch::SyscallDispatcher::new().fs_view()
        ),
        Err(crate::dispatch::DispatchError::CompletionInvariant(
            CompletionFoldError::AddressSpace
        ))
    ));
    assert_eq!(memory.read_bytes(0x7000, 16).unwrap(), vec![0xa5; 16]);
    assert_eq!(
        fold_continuation_completion(
            ContinuationCompletion::ReturnWithGuestWrites(
                0,
                vec![GuestOutputRange::new(GuestVa::new(0x7000), 16, mm, 41).unwrap()]
            ),
            &crate::dispatch::SyscallDispatcher::new(),
            &context,
            &mut memory,
            (mm, 42),
        )
        .unwrap_err(),
        CompletionFoldError::AddressSpace
    );
}

#[test]
fn interrupted_sleep_completion_retains_bytes_across_refusals() {
    use carrick_abi::KernelAbi;
    use carrick_guest_mem::{MemoryPrepareError, MemoryReadWait, UserMemoryVenue};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct Dependency(Arc<AtomicBool>);
    impl Drop for Dependency {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    impl carrick_guest_mem::PhysicalMemoryWait for Dependency {
        fn is_ready(&self) -> bool {
            true
        }
        fn enroll(
            &self,
            _: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), true)
        }
    }
    struct Memory {
        refusals: std::collections::VecDeque<Option<MemoryReadWait>>,
        released: Arc<AtomicBool>,
        attempts: usize,
        commits: Vec<(u64, Vec<u8>)>,
    }
    struct Output<'a>(&'a mut Memory, u64);
    impl carrick_guest_mem::PreparedGuestWrite for Output<'_> {
        fn commit(self: Box<Self>, bytes: &[&[u8]]) {
            self.0.commits.push((self.1, bytes[0].to_vec()));
        }
    }
    impl carrick_guest_mem::GuestMemory for Memory {
        fn user_memory_venue(&self) -> UserMemoryVenue {
            UserMemoryVenue::Owner
        }
        fn read_bytes_raw(
            &self,
            _: u64,
            _: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            unreachable!()
        }
        fn write_bytes_raw(
            &mut self,
            _: u64,
            _: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            panic!("interrupted sleep must prepare retained output")
        }
        fn prepare_write(
            &mut self,
            ranges: &[carrick_guest_mem::GuestWriteRange],
        ) -> Result<Box<dyn carrick_guest_mem::PreparedGuestWrite + '_>, MemoryPrepareError>
        {
            self.attempts += 1;
            if let Some(Some(wait)) = self.refusals.pop_front() {
                return Err(match wait {
                    MemoryReadWait::Owner(wait) => MemoryPrepareError::OwnerWait(wait),
                    MemoryReadWait::Supply(request) => MemoryPrepareError::Supply(request),
                    MemoryReadWait::Physical(wait) => MemoryPrepareError::Physical(wait),
                });
            }
            if self.refusals.is_empty() {
                assert!(
                    self.released.load(Ordering::Acquire),
                    "physical custody survived re-preparation"
                );
            }
            assert_eq!(ranges.len(), 1);
            Ok(Box::new(Output(self, ranges[0].address().raw())))
        }
    }
    impl CurrentMmMemory for Memory {}

    for supply in [false, true] {
        for crossing in [false, true] {
            for cancel_after in [None, Some(1), Some(2)] {
                for fatal in [false, true] {
                    let (_kernel, context) = bootstrap(15_720);
                    let mm = context.shared().mm().id();
                    let owner = unsafe {
                        carrick_el1_abi::PortalOwnerWait::from_owner(
                            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                                std::num::NonZeroU64::new(1).unwrap(),
                                carrick_el1_abi::ReservationMm::new(mm.raw()).unwrap(),
                                std::num::NonZeroU64::new(1).unwrap(),
                            ),
                            carrick_el1_abi::PortalWaitCause::Editor,
                            7,
                        )
                    };
                    let first = if supply {
                        MemoryReadWait::Supply(carrick_guest_mem::MemorySupplyRequest::Grant(
                            carrick_el1_abi::PortalGrantWindow::decode([
                                1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0,
                            ])
                            .unwrap(),
                        ))
                    } else {
                        MemoryReadWait::Owner(owner)
                    };
                    let released = Arc::new(AtomicBool::new(false));
                    let physical = MemoryReadWait::Physical(carrick_guest_mem::OwnedMemoryWait(
                        Arc::new(Dependency(Arc::clone(&released))),
                    ));
                    let mut memory = Memory {
                        refusals: if crossing {
                            [None, Some(first), Some(physical)].into()
                        } else {
                            [Some(first), Some(physical)].into()
                        },
                        released: Arc::clone(&released),
                        attempts: 0,
                        commits: Vec::new(),
                    };
                    let duration = Duration::new(23, 456_789);
                    let expected = carrick_abi::LinuxTimespec::new(23, 456_789)
                        .abi_bytes()
                        .to_vec();
                    let address = if crossing { 0x7fff } else { 0x7000 };
                    let mut outcome = fold_continuation_completion(
                        ContinuationCompletion::InterruptedSleep {
                            remaining: Some((
                                GuestOutputRange::new(GuestVa::new(address), 16, mm, 41).unwrap(),
                                duration,
                            )),
                        },
                        &crate::dispatch::SyscallDispatcher::new(),
                        &context,
                        &mut memory,
                        (mm, 41),
                    )
                    .unwrap()
                    .unwrap();
                    for stage in 1..=2 {
                        let DispatchOutcome::OutputSuspended(pending) = outcome else {
                            panic!("saved remainder must suspend at stage {stage}: {outcome:?}")
                        };
                        assert_eq!(memory.attempts, stage + usize::from(crossing));
                        assert_eq!(memory.commits.len(), usize::from(crossing));
                        if crossing {
                            assert_eq!(memory.commits[0], (address, expected[..1].to_vec()));
                        }
                        if cancel_after == Some(stage) {
                            use carrick_el1_abi::Lifecycle;
                            context
                                .lifecycle_page()
                                .process_exit_custody()
                                .cancellation_authority()
                                .publish(
                                    if fatal {
                                        carrick_core::cancellation::ProcessCancellation::FatalSignal
                                    } else {
                                        carrick_core::cancellation::ProcessCancellation::GroupExit
                                    },
                                    || panic!("no output effects held"),
                                );
                        }
                        outcome = pending
                            .resume(
                                &context,
                                &mut memory,
                                (mm, 41),
                                &crate::dispatch::SyscallDispatcher::new().fs_view(),
                            )
                            .unwrap();
                        if cancel_after == Some(stage) {
                            break;
                        }
                    }
                    if let Some(cancel_after) = cancel_after {
                        assert!(matches!(outcome, DispatchOutcome::OwnerCancelled(_)));
                        assert_eq!(memory.attempts, cancel_after + usize::from(crossing));
                        assert_eq!(memory.commits.len(), usize::from(crossing));
                        // A not-yet-returned refusal belongs to the producer fixture.
                        memory.refusals.clear();
                        assert!(released.load(Ordering::Acquire));
                    } else {
                        assert_eq!(outcome, DispatchOutcome::errno(LINUX_EINTR));
                        assert_eq!(memory.attempts, if crossing { 4 } else { 3 });
                        assert_eq!(memory.commits.len(), if crossing { 2 } else { 1 });
                        assert_eq!(
                            memory
                                .commits
                                .iter()
                                .flat_map(|(_, b)| b.clone())
                                .collect::<Vec<_>>(),
                            expected
                        );
                        assert_eq!(memory.commits[0].0, address);
                        if crossing {
                            assert_eq!(memory.commits[1].0, 0x8000);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn interrupted_sleep_completion_authenticates_range_and_handles_fault_or_null() {
    let (_kernel, context) = bootstrap(15_721);
    let mm = context.shared().mm().id();
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let mut memory =
        crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory::new(0x7000, 16, 0xa5);
    let completion = |address, asid| ContinuationCompletion::InterruptedSleep {
        remaining: Some((
            GuestOutputRange::new(GuestVa::new(address), 16, mm, asid).unwrap(),
            Duration::new(2, 3),
        )),
    };
    assert_eq!(
        fold_continuation_completion(
            completion(0x7000, 41),
            &dispatcher,
            &context,
            &mut memory,
            (mm, 42),
        ),
        Err(CompletionFoldError::AddressSpace)
    );
    assert_eq!(memory.prepares, 0);
    assert_eq!(memory.inner.read_bytes(0x7000, 16).unwrap(), vec![0xa5; 16]);
    assert_eq!(
        fold_continuation_completion(
            completion(0x8000, 41),
            &dispatcher,
            &context,
            &mut memory,
            (mm, 41),
        )
        .unwrap(),
        Some(DispatchOutcome::errno(crate::linux_abi::LINUX_EFAULT))
    );
    let prepares = memory.prepares;
    assert_eq!(
        fold_continuation_completion(
            ContinuationCompletion::InterruptedSleep { remaining: None },
            &dispatcher,
            &context,
            &mut memory,
            (mm, 41),
        )
        .unwrap(),
        Some(DispatchOutcome::errno(LINUX_EINTR))
    );
    assert_eq!(
        memory.prepares, prepares,
        "null remainder must not prepare output"
    );
    assert_eq!(
        fold_continuation_completion(
            ContinuationCompletion::InterruptedSleep {
                remaining: Some((
                    GuestOutputRange::new(GuestVa::new(0x7000), 8, mm, 41).unwrap(),
                    Duration::new(2, 3),
                ))
            },
            &dispatcher,
            &context,
            &mut memory,
            (mm, 41),
        ),
        Err(CompletionFoldError::OutputLength)
    );
    assert_eq!(memory.prepares, prepares);
    assert_eq!(memory.inner.read_bytes(0x7000, 16).unwrap(), vec![0xa5; 16]);
}

#[test]
fn interrupted_sleep_completion_rejects_stale_resume_before_preparation() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    let (_kernel, context) = bootstrap(15_722);
    let (_other_kernel, other) = bootstrap(15_723);
    let mm = context.shared().mm().id();
    for wrong_thread in [false, true] {
        let mut memory = OwnerRefusingMemory::new(0x7000, 16, 0xa5);
        memory.refuse_next();
        let Some(DispatchOutcome::OutputSuspended(pending)) = fold_continuation_completion(
            ContinuationCompletion::InterruptedSleep {
                remaining: Some((
                    GuestOutputRange::new(GuestVa::new(0x7000), 16, mm, 41).unwrap(),
                    Duration::new(2, 3),
                )),
            },
            &crate::dispatch::SyscallDispatcher::new(),
            &context,
            &mut memory,
            (mm, 41),
        )
        .unwrap() else {
            panic!("retained remainder")
        };
        let prepares = memory.prepares;
        let result = pending.resume(
            if wrong_thread { &other } else { &context },
            &mut memory,
            if wrong_thread { (mm, 41) } else { (mm, 42) },
            &crate::dispatch::SyscallDispatcher::new().fs_view(),
        );
        let Err(crate::dispatch::DispatchError::CompletionInvariant(error)) = result else {
            panic!("stale completion must fail authentication")
        };
        assert_eq!(
            error,
            if wrong_thread {
                CompletionFoldError::Thread
            } else {
                CompletionFoldError::AddressSpace
            }
        );
        assert_eq!(memory.prepares, prepares);
        assert_eq!(memory.inner.read_bytes(0x7000, 16).unwrap(), vec![0xa5; 16]);
    }
}

#[test]
fn fault_owner_resume_after_exec_cancels_once_without_syscall_completion() {
    let (kernel, context) = bootstrap(15_812);
    publish(&context, 0x1812);
    let executor =
        crate::kernel::objects::ExecutorId::for_transitional_thread(context.thread().registry_id())
            .unwrap();
    let lease = context.thread().claim_runnable(executor).unwrap();
    let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
    wait.mark_consumed();
    let mut continuation =
        BlockedContinuation::from_fault_owner_zone_park(&context, &lease, wait).unwrap();
    let cleanups = Arc::new(AtomicUsize::new(0));
    continuation.install_cleanup_probe(cleanups.clone());
    drop(lease);
    let prepared = kernel.prepare_exec(&context, None).unwrap();
    let successor = kernel.commit_exec(prepared, None).unwrap();
    assert_ne!(successor.shared().mm().id(), context.shared().mm().id());
    let result = continuation
        .resume(ContinuationEvent::Ready, &context)
        .expect("an old fault is cancelled after exec, never a configuration failure");
    assert_eq!(
        result.completion,
        ContinuationCompletion::OwnerCancelled(OwnerWaitCancellation::GroupExit,)
    );
    assert_eq!(cleanups.load(Ordering::SeqCst), 1);
    assert_eq!(result.restart(), RestartDecision::NoRestart);
    assert!(result.reserved_signal().is_none());
}

#[test]
fn blocking_dispatch_split_matches_predicate_and_continuation_builder_for_all_variants() {
    use std::collections::BTreeSet;
    use std::sync::mpsc;

    /// Compile-time exhaustive discriminant of every [`DispatchOutcome`] variant
    /// (17 blocking + 26 non-blocking = 43 total). Adding a new variant to
    /// `DispatchOutcome` fails to compile in `outcome_variant` until covered here.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum DispatchOutcomeVariant {
        // 17 blocking variants:
        FutexWait,
        FutexWaitv,
        SharedFutexWait,
        SharedFutexWaitv,
        WaitOnSharedWord,
        WaitOnFds,
        BlockingWrite,
        BlockingOpen,
        BlockingTimerFdRead,
        BlockingSemop,
        BlockingMqueue,
        BlockingFdWait,
        BlockingRecordLock,
        WaitOnHvpatchChild,
        WaitOnPtraceStopSettle,
        WaitOnSignals,
        WaitOnSleep,
        // 26 non-blocking variants:
        OutputSuspended,
        PipeReadSuspended,
        WriteCopyInSuspended,
        SleepCopyInSuspended,
        IpcLockContended,
        Returned,
        SchedulerYield,
        Errno,
        OwnerCancelled,
        OwnerMemoryWait,
        OwnerMemorySupply,
        OwnerPhysicalWait,
        Exit,
        SignalDeath,
        Fork,
        Execve,
        SetMemoryModel,
        MapHostAlias,
        SigReturn,
        CloneThread,
        ThreadExit,
        SignalThread,
        SharedFutexWake,
        SharedFutexRequeue,
        ZoneFutexWait,
        ZoneFutexWoken,
    }

    const ALL_BLOCKING_VARIANTS: [DispatchOutcomeVariant; 17] = [
        DispatchOutcomeVariant::FutexWait,
        DispatchOutcomeVariant::FutexWaitv,
        DispatchOutcomeVariant::SharedFutexWait,
        DispatchOutcomeVariant::SharedFutexWaitv,
        DispatchOutcomeVariant::WaitOnSharedWord,
        DispatchOutcomeVariant::WaitOnFds,
        DispatchOutcomeVariant::BlockingWrite,
        DispatchOutcomeVariant::BlockingOpen,
        DispatchOutcomeVariant::BlockingTimerFdRead,
        DispatchOutcomeVariant::BlockingSemop,
        DispatchOutcomeVariant::BlockingMqueue,
        DispatchOutcomeVariant::BlockingFdWait,
        DispatchOutcomeVariant::BlockingRecordLock,
        DispatchOutcomeVariant::WaitOnHvpatchChild,
        DispatchOutcomeVariant::WaitOnPtraceStopSettle,
        DispatchOutcomeVariant::WaitOnSignals,
        DispatchOutcomeVariant::WaitOnSleep,
    ];

    const ALL_NON_BLOCKING_VARIANTS: [DispatchOutcomeVariant; 26] = [
        DispatchOutcomeVariant::OutputSuspended,
        DispatchOutcomeVariant::PipeReadSuspended,
        DispatchOutcomeVariant::WriteCopyInSuspended,
        DispatchOutcomeVariant::SleepCopyInSuspended,
        DispatchOutcomeVariant::IpcLockContended,
        DispatchOutcomeVariant::Returned,
        DispatchOutcomeVariant::SchedulerYield,
        DispatchOutcomeVariant::Errno,
        DispatchOutcomeVariant::OwnerCancelled,
        DispatchOutcomeVariant::OwnerMemoryWait,
        DispatchOutcomeVariant::OwnerMemorySupply,
        DispatchOutcomeVariant::OwnerPhysicalWait,
        DispatchOutcomeVariant::Exit,
        DispatchOutcomeVariant::SignalDeath,
        DispatchOutcomeVariant::Fork,
        DispatchOutcomeVariant::Execve,
        DispatchOutcomeVariant::SetMemoryModel,
        DispatchOutcomeVariant::MapHostAlias,
        DispatchOutcomeVariant::SigReturn,
        DispatchOutcomeVariant::CloneThread,
        DispatchOutcomeVariant::ThreadExit,
        DispatchOutcomeVariant::SignalThread,
        DispatchOutcomeVariant::SharedFutexWake,
        DispatchOutcomeVariant::SharedFutexRequeue,
        DispatchOutcomeVariant::ZoneFutexWait,
        DispatchOutcomeVariant::ZoneFutexWoken,
    ];

    // Exhaustive match over DispatchOutcome (no wildcard): guarantees every
    // enum variant maps to a unique discriminant checked below.
    fn outcome_variant(outcome: &DispatchOutcome) -> DispatchOutcomeVariant {
        match outcome {
            DispatchOutcome::FutexWait { .. } => DispatchOutcomeVariant::FutexWait,
            DispatchOutcome::FutexWaitv { .. } => DispatchOutcomeVariant::FutexWaitv,
            DispatchOutcome::SharedFutexWait { .. } => DispatchOutcomeVariant::SharedFutexWait,
            DispatchOutcome::SharedFutexWaitv { .. } => DispatchOutcomeVariant::SharedFutexWaitv,
            DispatchOutcome::WaitOnSharedWord { .. } => DispatchOutcomeVariant::WaitOnSharedWord,
            DispatchOutcome::WaitOnFds { .. } => DispatchOutcomeVariant::WaitOnFds,
            DispatchOutcome::BlockingWrite(_) => DispatchOutcomeVariant::BlockingWrite,
            DispatchOutcome::BlockingOpen(_) => DispatchOutcomeVariant::BlockingOpen,
            DispatchOutcome::BlockingTimerFdRead(_) => DispatchOutcomeVariant::BlockingTimerFdRead,
            DispatchOutcome::BlockingSemop(_) => DispatchOutcomeVariant::BlockingSemop,
            DispatchOutcome::BlockingMqueue(_) => DispatchOutcomeVariant::BlockingMqueue,
            DispatchOutcome::BlockingFdWait { .. } => DispatchOutcomeVariant::BlockingFdWait,
            DispatchOutcome::BlockingRecordLock(_) => DispatchOutcomeVariant::BlockingRecordLock,
            DispatchOutcome::WaitOnHvpatchChild { .. } => {
                DispatchOutcomeVariant::WaitOnHvpatchChild
            }
            DispatchOutcome::WaitOnPtraceStopSettle { .. } => {
                DispatchOutcomeVariant::WaitOnPtraceStopSettle
            }
            DispatchOutcome::WaitOnSignals { .. } => DispatchOutcomeVariant::WaitOnSignals,
            DispatchOutcome::WaitOnSleep { .. } => DispatchOutcomeVariant::WaitOnSleep,
            DispatchOutcome::OutputSuspended(_) => DispatchOutcomeVariant::OutputSuspended,
            DispatchOutcome::PipeReadSuspended(_) => DispatchOutcomeVariant::PipeReadSuspended,
            DispatchOutcome::WriteCopyInSuspended(_) => {
                DispatchOutcomeVariant::WriteCopyInSuspended
            }
            DispatchOutcome::SleepCopyInSuspended(_) => {
                DispatchOutcomeVariant::SleepCopyInSuspended
            }
            DispatchOutcome::IpcLockContended(_) => DispatchOutcomeVariant::IpcLockContended,
            DispatchOutcome::Returned { .. } => DispatchOutcomeVariant::Returned,
            DispatchOutcome::SchedulerYield => DispatchOutcomeVariant::SchedulerYield,
            DispatchOutcome::Errno { .. } => DispatchOutcomeVariant::Errno,
            DispatchOutcome::OwnerCancelled(_) => DispatchOutcomeVariant::OwnerCancelled,
            DispatchOutcome::OwnerMemoryWait { .. } => DispatchOutcomeVariant::OwnerMemoryWait,
            DispatchOutcome::OwnerMemorySupply { .. } => DispatchOutcomeVariant::OwnerMemorySupply,
            DispatchOutcome::OwnerPhysicalWait { .. } => DispatchOutcomeVariant::OwnerPhysicalWait,
            DispatchOutcome::Exit { .. } => DispatchOutcomeVariant::Exit,
            DispatchOutcome::SignalDeath { .. } => DispatchOutcomeVariant::SignalDeath,
            DispatchOutcome::Fork { .. } => DispatchOutcomeVariant::Fork,
            DispatchOutcome::Execve { .. } => DispatchOutcomeVariant::Execve,
            DispatchOutcome::SetMemoryModel { .. } => DispatchOutcomeVariant::SetMemoryModel,
            DispatchOutcome::MapHostAlias { .. } => DispatchOutcomeVariant::MapHostAlias,
            DispatchOutcome::SigReturn => DispatchOutcomeVariant::SigReturn,
            DispatchOutcome::CloneThread { .. } => DispatchOutcomeVariant::CloneThread,
            DispatchOutcome::ThreadExit { .. } => DispatchOutcomeVariant::ThreadExit,
            DispatchOutcome::SignalThread { .. } => DispatchOutcomeVariant::SignalThread,
            DispatchOutcome::SharedFutexWake { .. } => DispatchOutcomeVariant::SharedFutexWake,
            DispatchOutcome::SharedFutexRequeue { .. } => {
                DispatchOutcomeVariant::SharedFutexRequeue
            }
            DispatchOutcome::ZoneFutexWait { .. } => DispatchOutcomeVariant::ZoneFutexWait,
            DispatchOutcome::ZoneFutexWoken { .. } => DispatchOutcomeVariant::ZoneFutexWoken,
        }
    }

    let (_kernel, context) = bootstrap(15_813);
    let generation = publish(&context, 0x1813);
    let tid = ThreadId::synthetic_for_tests(15_813);
    let mut seen_blocking = BTreeSet::new();

    // Every blocking DispatchOutcome family (all 16 DISPATCH_FAMILIES plus
    // WaitOnPtraceStopSettle = all 17 blocking DispatchOutcome variants).
    for family in DISPATCH_FAMILIES {
        let outcome = outcome_for(family, tid, &context);
        let variant = outcome_variant(&outcome);
        seen_blocking.insert(variant);
        assert!(
            is_blocking_dispatch_outcome(&outcome),
            "{family:?} must satisfy is_blocking_dispatch_outcome"
        );
        let BlockingDispatchSplit::Blocking(blocking) = split_blocking_dispatch_outcome(outcome)
        else {
            panic!("{family:?} must split into BlockingDispatchSplit::Blocking");
        };
        assert!(is_blocking_dispatch_outcome(blocking.as_outcome()));
        assert_eq!(outcome_variant(blocking.as_outcome()), variant);
        let continuation =
            BlockedContinuation::from_blocking_outcome(blocking, capture(&context, generation))
                .unwrap_or_else(|error| {
                    panic!("{family:?} must construct a BlockedContinuation: {error}")
                });
        assert_eq!(continuation.family(), family);
    }

    let ptrace_outcome = DispatchOutcome::WaitOnPtraceStopSettle {
        tracee: context.task().key(),
        precheck: crate::kernel::objects::PtraceSettlePrecheck::for_test(0),
    };
    let ptrace_variant = outcome_variant(&ptrace_outcome);
    assert!(seen_blocking.insert(ptrace_variant));
    assert!(is_blocking_dispatch_outcome(&ptrace_outcome));
    let BlockingDispatchSplit::Blocking(ptrace_blocking) =
        split_blocking_dispatch_outcome(ptrace_outcome)
    else {
        panic!("WaitOnPtraceStopSettle must split into BlockingDispatchSplit::Blocking");
    };
    assert_eq!(
        outcome_variant(ptrace_blocking.as_outcome()),
        ptrace_variant
    );
    let ptrace_continuation =
        BlockedContinuation::from_blocking_outcome(ptrace_blocking, capture(&context, generation))
            .expect("WaitOnPtraceStopSettle builds continuation");
    assert_eq!(
        ptrace_continuation.family(),
        ContinuationFamily::PtraceStopSettle
    );

    let expected_blocking = BTreeSet::from(ALL_BLOCKING_VARIANTS);
    assert_eq!(
        seen_blocking, expected_blocking,
        "all 17 blocking DispatchOutcome variants must be witnessed"
    );

    #[derive(Debug)]
    struct ReadyPhysicalWait;
    impl carrick_guest_mem::PhysicalMemoryWait for ReadyPhysicalWait {
        fn is_ready(&self) -> bool {
            true
        }
        fn enroll(
            &self,
            _: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), true)
        }
    }

    // SAFETY: synthetic non-zero owner handle for unit testing non-blocking
    // classification of owner-wait and copy-in-suspended outcomes.
    let owner_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            std::num::NonZeroU64::new(1).unwrap(),
            carrick_el1_abi::ReservationMm::new(2).unwrap(),
            std::num::NonZeroU64::new(3).unwrap(),
        )
    };
    let owner_wait =
        carrick_el1_abi::PortalOwnerWait::host_readiness(owner_handle, 0x8000_0000_0000_0007);

    // Every one of the 26 non-blocking DispatchOutcome variants must classify
    // as NonBlocking, preserve full payloads through into_outcome, and be
    // refused by BlockedContinuation::from_dispatch_outcome with
    // NonBlockingOutcome.
    let mut non_blocking_outcomes = vec![
        DispatchOutcome::Returned {
            value: -0x7fff_0000_0000_000d_i64,
        },
        DispatchOutcome::SchedulerYield,
        DispatchOutcome::Errno {
            errno: carrick_abi::LINUX_EINTR,
        },
        DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::GroupExit),
        DispatchOutcome::OwnerMemoryWait {
            wait: owner_wait,
            committed: 0x0001_0000_0000_0003,
        },
        DispatchOutcome::OwnerMemorySupply {
            request: carrick_guest_mem::MemorySupplyRequest::Grant(
                carrick_el1_abi::PortalGrantWindow::decode([
                    1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0,
                ])
                .unwrap(),
            ),
            committed: 12,
        },
        DispatchOutcome::OwnerPhysicalWait {
            wait: carrick_guest_mem::OwnedMemoryWait(Arc::new(ReadyPhysicalWait)),
            committed: 5,
        },
        DispatchOutcome::Exit { code: 42 },
        DispatchOutcome::SignalDeath { signum: 15 },
        DispatchOutcome::Fork {
            flags: 0,
            pidfd_out: None,
            clone_parent: false,
            parent_tid_addr: None,
            child_tid_addr: None,
            exit_signal: 17,
            child_stack: 0,
            vfork: None,
        },
        DispatchOutcome::Execve {
            path: "/bin/true".to_owned(),
            argv: vec![b"/bin/true".to_vec()],
            env: Vec::new(),
        },
        DispatchOutcome::SetMemoryModel { tso: true },
        DispatchOutcome::SigReturn,
        DispatchOutcome::CloneThread {
            stack: 0x8000_0000_0000_2000,
            tls: Some(0x8000_0000_0000_3000),
            flags: 0,
            parent_tid_addr: 0,
            child_tid_addr: 0,
            clear_child_tid_addr: 0,
        },
        DispatchOutcome::ThreadExit { code: 9 },
        DispatchOutcome::SignalThread {
            tid,
            signum: 10,
            kernel_target: None,
        },
        DispatchOutcome::ZoneFutexWoken {
            value: 3,
            woken: Vec::new(),
        },
        DispatchOutcome::SharedFutexWake {
            target: SharedFutexTarget {
                location: SharedFutexLocation::Direct {
                    word: HostVa::new(0x6000),
                    waiter_key: 61,
                },
                waiter_key: 61,
            },
            count: 2,
        },
        DispatchOutcome::SharedFutexRequeue {
            from: SharedFutexTarget {
                location: SharedFutexLocation::Direct {
                    word: HostVa::new(0x6000),
                    waiter_key: 61,
                },
                waiter_key: 61,
            },
            to: SharedFutexTarget {
                location: SharedFutexLocation::Direct {
                    word: HostVa::new(0x7000),
                    waiter_key: 71,
                },
                waiter_key: 71,
            },
            wake: 1,
            requeue: 2,
        },
    ];

    let syscall_nr = |name: &str| {
        carrick_abi::syscall::lookup_aarch64_by_name(name)
            .unwrap()
            .number
    };

    // Production MapHostAlias outcome from SyscallDispatcher.
    let mut dispatcher = SyscallDispatcher::new();
    let reporter = crate::compat::CompatReporter::default();
    let mut mem = crate::dispatch::LinearMemory::new(0x1000, vec![0u8; 0x1000]);
    let alias_va: u64 = 0x0000_0100_0000_0000;
    let alias_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                syscall_nr("mmap"),
                crate::compat::SyscallArgs::new([
                    alias_va,
                    0x4000,
                    carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                    carrick_abi::LINUX_MAP_PRIVATE
                        | carrick_abi::LINUX_MAP_ANONYMOUS
                        | carrick_abi::LINUX_MAP_FIXED,
                    u64::MAX,
                    0,
                ]),
            ),
            &mut mem,
            &reporter,
        )
        .expect("high-VA mmap produces MapHostAlias");
    assert!(
        matches!(alias_outcome, DispatchOutcome::MapHostAlias { va, .. } if va.raw() == alias_va),
        "expected production MapHostAlias, got {alias_outcome:?}"
    );
    non_blocking_outcomes.push(alias_outcome);

    // Production OutputSuspended from fold_continuation_completion on an
    // owner-refused interrupted-sleep remainder write.
    let mut output_mem =
        crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory::new(0x4000, 4096, 0xa5);
    output_mem.refuse_next();
    let remaining = GuestOutputRange::new(
        GuestVa::new(0x4000),
        16,
        context.shared().mm_id(),
        context.shared().mm().id().raw(),
    )
    .expect("valid remaining output range");
    let output_suspended = fold_continuation_completion(
        ContinuationCompletion::InterruptedSleep {
            remaining: Some((remaining, Duration::from_millis(750))),
        },
        &dispatcher,
        &context,
        &mut output_mem,
        (context.shared().mm().id(), context.shared().mm().id().raw()),
    )
    .expect("fold interrupted sleep")
    .expect("owner refusal produces OutputSuspended");
    assert!(
        matches!(output_suspended, DispatchOutcome::OutputSuspended(_)),
        "expected OutputSuspended, got {output_suspended:?}"
    );
    non_blocking_outcomes.push(output_suspended);

    // Production PipeReadSuspended from READV on a pipe with owner-refused
    // write preparation.
    let mut pipe_dispatcher = SyscallDispatcher::new();
    let pipe_ctx = pipe_dispatcher.capture_one_task_context().unwrap();
    let mut pipe_mem =
        crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory::new(0x1000, 0x4000, 0xa5);
    assert_eq!(
        pipe_dispatcher
            .dispatch(
                &pipe_ctx,
                SyscallRequest::new(
                    syscall_nr("pipe2"),
                    crate::compat::SyscallArgs::new([0x1000, 0, 0, 0, 0, 0]),
                ),
                &mut pipe_mem,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let pipe_fds = pipe_mem.read_bytes(0x1000, 8).unwrap();
    let pipe_reader = i32::from_ne_bytes(pipe_fds[0..4].try_into().unwrap()) as u64;
    let pipe_writer = i32::from_ne_bytes(pipe_fds[4..8].try_into().unwrap()) as u64;
    pipe_mem.seed(0x1100, b"hello");
    assert_eq!(
        pipe_dispatcher
            .dispatch(
                &pipe_ctx,
                SyscallRequest::new(
                    syscall_nr("write"),
                    crate::compat::SyscallArgs::new([pipe_writer, 0x1100, 5, 0, 0, 0]),
                ),
                &mut pipe_mem,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 5 }
    );
    let mut iov = 0x2000u64.to_ne_bytes().to_vec();
    iov.extend_from_slice(&5u64.to_ne_bytes());
    pipe_mem.seed(0x1200, &iov);
    let _ = pipe_mem.refuse_after_prepares(0);
    let pipe_read_suspended = pipe_dispatcher
        .dispatch(
            &pipe_ctx,
            SyscallRequest::new(
                syscall_nr("readv"),
                crate::compat::SyscallArgs::new([pipe_reader, 0x1200, 1, 0, 0, 0]),
            ),
            &mut pipe_mem,
            &reporter,
        )
        .unwrap();
    assert!(
        matches!(pipe_read_suspended, DispatchOutcome::PipeReadSuspended(_)),
        "expected PipeReadSuspended, got {pipe_read_suspended:?}"
    );
    non_blocking_outcomes.push(pipe_read_suspended);

    // Production WriteCopyInSuspended & SleepCopyInSuspended from a memory
    // backing that suspends guest copy-in on owner contention.
    struct SuspendingReadMemory {
        wait: carrick_el1_abi::PortalOwnerWait,
    }
    impl carrick_guest_mem::GuestMemory for SuspendingReadMemory {
        fn read_bytes_raw(
            &self,
            _: u64,
            _: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            Err(carrick_guest_mem::MemoryError::ReadSuspended(Box::new(
                carrick_guest_mem::MemoryReadSuspension {
                    wait: carrick_guest_mem::MemoryReadWait::Owner(self.wait),
                    continuation: carrick_guest_mem::OwnedReadContinuation::new(vec![0u8; 8]),
                },
            )))
        }
        fn write_bytes_raw(
            &mut self,
            _: u64,
            _: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            Ok(())
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for SuspendingReadMemory {}

    let mut suspending_mem = SuspendingReadMemory { wait: owner_wait };
    let write_copy_in_suspended = pipe_dispatcher
        .dispatch(
            &pipe_ctx,
            SyscallRequest::new(
                syscall_nr("write"),
                crate::compat::SyscallArgs::new([pipe_writer, 0x2000, 5, 0, 0, 0]),
            ),
            &mut suspending_mem,
            &reporter,
        )
        .unwrap();
    assert!(
        matches!(
            write_copy_in_suspended,
            DispatchOutcome::WriteCopyInSuspended(_)
        ),
        "expected WriteCopyInSuspended, got {write_copy_in_suspended:?}"
    );
    non_blocking_outcomes.push(write_copy_in_suspended);

    let sleep_copy_in_suspended = pipe_dispatcher
        .dispatch(
            &pipe_ctx,
            SyscallRequest::new(
                syscall_nr("nanosleep"),
                crate::compat::SyscallArgs::new([0x2000, 0, 0, 0, 0, 0]),
            ),
            &mut suspending_mem,
            &reporter,
        )
        .unwrap();
    assert!(
        matches!(
            sleep_copy_in_suspended,
            DispatchOutcome::SleepCopyInSuspended(_)
        ),
        "expected SleepCopyInSuspended, got {sleep_copy_in_suspended:?}"
    );
    non_blocking_outcomes.push(sleep_copy_in_suspended);

    // Production IpcLockContended & ZoneFutexWait under a real ZoneTables.
    // SAFETY: all-zero is the valid empty zone state; leaked for `with_test_zone`.
    let zone: &'static carrick_el1_abi::ZoneTables =
        carrick_test_support::ZeroedBox::leak(unsafe {
            carrick_test_support::ZeroedBox::<carrick_el1_abi::ZoneTables>::new_zeroed()
        });
    let (ipc_lock_contended, zone_futex_wait) = crate::el1_zone::with_test_zone(zone, || {
        use carrick_el1_abi::ipc::pipe::{End, WaitFor};
        use carrick_el1_abi::ipc::{IpcBacking, object_wait_key};

        let mut ipc_dispatcher = SyscallDispatcher::new();
        let ipc_ctx = ipc_dispatcher.capture_one_task_context().unwrap();
        let ipc_owner = ipc_ctx.kernel().ipc().unwrap();
        let recycled = ipc_owner
            .create_pipe(crate::dispatch::fs::DEFAULT_PIPE_CAPACITY)
            .unwrap();
        for end in [End::Reader, End::Writer] {
            ipc_owner
                .release(
                    IpcBacking::Pipe {
                        object: recycled,
                        end,
                    }
                    .encode(),
                )
                .unwrap();
        }
        let contended = thread::scope(|scope| {
            let (held_tx, held_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel::<()>();
            scope.spawn(move || {
                let complete = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                    '_,
                    carrick_el1_abi::Aarch64ParkedContext,
                >| {
                    crate::el1_zone::complete_object_wake(owned.zone(), owned);
                };
                let guard = zone
                    .object_wait(
                        object_wait_key(recycled, WaitFor::Writable).unwrap(),
                        &crate::el1_zone::HostLockWait,
                        &complete,
                    )
                    .unwrap();
                held_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(Duration::from_secs(10));
                drop(guard);
            });
            held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut ipc_mem = crate::dispatch::LinearMemory::new(0x4000_0000, vec![0u8; 0x1000]);
            let outcome = ipc_dispatcher
                .dispatch(
                    &ipc_ctx,
                    SyscallRequest::new(
                        syscall_nr("pipe2"),
                        crate::compat::SyscallArgs::new([0x4000_0100, 0, 0, 0, 0, 0]),
                    ),
                    &mut ipc_mem,
                    &reporter,
                )
                .unwrap();
            let _ = release_tx.send(());
            outcome
        });
        assert!(
            matches!(contended, DispatchOutcome::IpcLockContended(_)),
            "expected IpcLockContended, got {contended:?}"
        );

        let mut futex_mem = crate::dispatch::LinearMemory::new(0x10000, vec![0u8; 0x1000]);
        let clock = crate::kernel::container::ClockDomain::default();
        let shared = carrick_thread::platform_futex::SharedFutexTable::new();
        let futex_table = crate::thread::FutexTable::new();
        let registry = crate::thread::ThreadRegistry::new(tid);
        let zone_wait = crate::dispatch::futex::dispatch_threaded_futex(
            &context,
            &clock,
            &shared,
            SyscallRequest::new(
                syscall_nr("futex"),
                crate::compat::SyscallArgs::new([
                    0x10800,
                    carrick_abi::LINUX_FUTEX_WAIT as u64,
                    0,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut futex_mem,
            &reporter,
            &futex_table,
            tid,
            &registry,
            None,
            None,
            crate::el1_zone::FutexQueueAuthority::of_context(&context),
            None,
        );
        assert!(
            matches!(zone_wait, DispatchOutcome::ZoneFutexWait { .. }),
            "expected ZoneFutexWait, got {zone_wait:?}"
        );
        (contended, zone_wait)
    });
    non_blocking_outcomes.push(ipc_lock_contended);
    non_blocking_outcomes.push(zone_futex_wait);

    let mut seen_non_blocking = BTreeSet::new();
    for outcome in non_blocking_outcomes {
        let variant = outcome_variant(&outcome);
        assert!(
            seen_non_blocking.insert(variant),
            "duplicate non-blocking variant {variant:?}"
        );
        assert!(
            !is_blocking_dispatch_outcome(&outcome),
            "{outcome:?} must not satisfy is_blocking_dispatch_outcome"
        );
        let expected_debug = format!("{outcome:?}");
        let BlockingDispatchSplit::NonBlocking(non_blocking) =
            split_blocking_dispatch_outcome(outcome)
        else {
            panic!("{expected_debug} must split into BlockingDispatchSplit::NonBlocking");
        };
        assert!(!is_blocking_dispatch_outcome(non_blocking.as_outcome()));
        assert_eq!(outcome_variant(non_blocking.as_outcome()), variant);
        assert_eq!(format!("{:?}", non_blocking.as_outcome()), expected_debug);
        let recovered = non_blocking.into_outcome();
        let expected_variant_name = recovered.variant_name();
        assert_eq!(outcome_variant(&recovered), variant);
        assert_eq!(format!("{recovered:?}"), expected_debug);
        assert_eq!(
            BlockedContinuation::from_dispatch_outcome(recovered, capture(&context, generation))
                .expect_err("non-blocking outcome must be refused by from_dispatch_outcome"),
            ContinuationBuildError::NonBlockingOutcome(expected_variant_name)
        );
    }

    let expected_non_blocking = BTreeSet::from(ALL_NON_BLOCKING_VARIANTS);
    assert_eq!(
        seen_non_blocking, expected_non_blocking,
        "all 26 non-blocking DispatchOutcome variants must be witnessed"
    );
    assert!(
        seen_blocking.is_disjoint(&seen_non_blocking),
        "blocking and non-blocking variant sets must be disjoint"
    );
    assert_eq!(
        seen_blocking.len() + seen_non_blocking.len(),
        43,
        "all 43 DispatchOutcome variants must be partitioned across blocking and non-blocking"
    );
}

#[test]
fn blocking_dispatch_split_handles_production_nanosleep_and_getpid_on_canonical_dispatch() {
    let (_kernel, context) = bootstrap(15_814);
    let generation = publish(&context, 0x1814);
    let mut dispatcher = SyscallDispatcher::new();
    let reporter = crate::compat::CompatReporter::default();
    // Guest timespec { tv_sec = 0, tv_nsec = 5_000_000 } at 0x2000.
    let mut bytes = vec![0u8; 0x1000];
    bytes[0..8].copy_from_slice(&0_i64.to_ne_bytes());
    bytes[8..16].copy_from_slice(&5_000_000_i64.to_ne_bytes());
    let mut mem = crate::dispatch::LinearMemory::new(0x2000, bytes);

    let sleep_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::lookup_aarch64_by_name("nanosleep")
                    .unwrap()
                    .number,
                crate::compat::SyscallArgs::new([0x2000, 0, 0, 0, 0, 0]),
            ),
            &mut mem,
            &reporter,
        )
        .expect("nanosleep dispatches");
    let BlockingDispatchSplit::Blocking(blocking) = split_blocking_dispatch_outcome(sleep_outcome)
    else {
        panic!("production nanosleep must split into BlockingDispatchSplit::Blocking");
    };
    let continuation =
        BlockedContinuation::from_blocking_outcome(blocking, capture(&context, generation))
            .expect("blocking nanosleep builds Sleep continuation");
    assert_eq!(continuation.family(), ContinuationFamily::WaitOnSleep);

    let getpid_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::lookup_aarch64_by_name("getpid")
                    .unwrap()
                    .number,
                crate::compat::SyscallArgs::new([0; 6]),
            ),
            &mut mem,
            &reporter,
        )
        .expect("getpid dispatches");
    let BlockingDispatchSplit::NonBlocking(non_blocking) =
        split_blocking_dispatch_outcome(getpid_outcome)
    else {
        panic!("production getpid must split into BlockingDispatchSplit::NonBlocking");
    };
    assert_eq!(
        non_blocking.into_outcome(),
        DispatchOutcome::Returned { value: 15_814 }
    );
}

#[test]
fn terminal_cancel_and_control_quantum_on_unready_continuation() {
    use crate::kernel::objects::{BlockedReason, ExecutorId};

    let (kernel, context) = bootstrap(15_813);
    publish(&context, 0x1813);
    let executor = ExecutorId::for_transitional_thread(context.thread().registry_id()).unwrap();
    let thread = context.thread();
    let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));

    // 1. Enrolled FutexWait + wake_control -> finish_unready_blocked_control_quantum
    //    returns Some(HostWait) and clears control_quantum.
    let lease = thread.claim_runnable(executor).unwrap();
    let mut futex = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::FutexWait {
            wait: carrick_thread::thread::FutexTable::new().prepare_wait(0x7000_2000),
            timeout: None,
        },
        ContinuationCapture::from_lease(
            &context,
            &lease,
            SyscallRequest::new(98, SyscallArgs::new([0x7000_2000, 0, 0, 0, 0, 0])),
            RestartClass::Never,
        )
        .unwrap(),
    )
    .unwrap();
    let mut registration = service.prepare_registration(&futex);
    service.enroll(&mut registration).unwrap();
    futex.attach_registration(registration).unwrap();
    assert!(futex.is_awaiting_event());
    let _ = thread
        .scheduler_park_continuation_from_executor(lease, BlockedReason::HostWait, futex)
        .unwrap();
    let _ = thread.scheduler_control_wake(thread.key()).unwrap();
    let mut lease = thread.claim_runnable(executor).unwrap();
    assert!(lease.blocked_continuation().unwrap().is_awaiting_event());
    assert_eq!(
        lease.finish_unready_blocked_control_quantum().unwrap(),
        Some(BlockedReason::HostWait),
        "control wake on Enrolled continuation must return BlockedReason::HostWait"
    );
    // Negative control: calling again with control_quantum cleared returns None.
    assert_eq!(
        lease.finish_unready_blocked_control_quantum().unwrap(),
        None,
        "without an active control_quantum, unready continuation must not re-park"
    );
    // Terminal cancel removes and cancels the Enrolled continuation cleanly.
    let receipt = lease
        .cancel_blocked_continuation_for_terminal(CancellationCause::ThreadExit, false)
        .expect("terminal cancel must produce a CancellationReceipt");
    assert_eq!(receipt.cause, CancellationCause::ThreadExit);
    assert!(lease.blocked_continuation().is_none());
    thread.exit_from_executor(lease).unwrap();

    // 2. Running-edge wake_control during BlockedContinuation settlement must
    //    preserve BlockedReason::HostWait on the resulting control_quantum, and
    //    both Ready and Cancelled registrations must return None from
    //    finish_unready_blocked_control_quantum.
    let (kernel2, context2) = bootstrap(15_814);
    publish(&context2, 0x1814);
    let executor2 = ExecutorId::for_transitional_thread(context2.thread().registry_id()).unwrap();
    let thread2 = context2.thread();
    let service2 = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel2))));
    let lease2 = thread2.claim_runnable(executor2).unwrap();
    let mut futex2 = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::FutexWait {
            wait: carrick_thread::thread::FutexTable::new().prepare_wait(0x7000_3000),
            timeout: None,
        },
        ContinuationCapture::from_lease(
            &context2,
            &lease2,
            SyscallRequest::new(98, SyscallArgs::new([0x7000_3000, 0, 0, 0, 0, 0])),
            RestartClass::Never,
        )
        .unwrap(),
    )
    .unwrap();
    let mut reg2 = service2.prepare_registration(&futex2);
    let token2 = reg2.wake_token();
    service2.enroll(&mut reg2).unwrap();
    futex2.attach_registration(reg2).unwrap();
    // wake_control while Running sets requeue_pending=true, blocked_reason=None.
    let _ = thread2.scheduler_control_wake(thread2.key()).unwrap();
    let _ = thread2
        .scheduler_park_continuation_from_executor(lease2, BlockedReason::HostWait, futex2)
        .unwrap();
    let mut lease2 = thread2.claim_runnable(executor2).unwrap();
    assert_eq!(
        lease2.finish_unready_blocked_control_quantum().unwrap(),
        Some(BlockedReason::HostWait),
        "Running-edge control_pending must inherit BlockedReason::HostWait at BlockedContinuation settlement"
    );
    // Negative control: once Cancelled, is_awaiting_event() is false and
    // finish_unready_blocked_control_quantum() returns None even with a
    // control_quantum latched.
    let _ = thread2.scheduler_control_wake(thread2.key()).unwrap();
    service2
        .inner
        .cancel_exact(token2, CancellationCause::ServiceShutdown);
    assert!(!lease2.blocked_continuation().unwrap().is_awaiting_event());
    assert_eq!(
        lease2.finish_unready_blocked_control_quantum().unwrap(),
        None,
        "Cancelled continuation must fail closed, never re-park"
    );
    let _ = lease2
        .cancel_blocked_continuation_for_terminal(CancellationCause::ThreadExit, false)
        .unwrap();
    thread2.exit_from_executor(lease2).unwrap();
}
