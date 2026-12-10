//! Time and clock syscall dispatch tests.
//!
//! Split out of the former tests/syscall_dispatch.rs monolith. Shared imports,
//! constants, and helpers live in tests/common/syscall_support.rs.

#[path = "common/syscall_support.rs"]
mod support;

use carrick_kernel::dispatch::GuestPtr;
use carrick_kernel::linux_abi::{LINUX_CLOCK_THREAD_CPUTIME_ID, LINUX_SIGPROF, LinuxSysinfo};
use support::*;

#[test]
fn clock_gettime_writes_packed_linux_timespec() {
    let mut memory = LinearMemory::new(0x4000, vec![0; core::mem::size_of::<LinuxTimespec>()]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(113, SyscallArgs::from([0, 0x4000, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let timespec = read_timespec(&memory, 0x4000);
    let sec = timespec.tv_sec;
    let nsec = timespec.tv_nsec;
    assert!(sec > 0);
    assert!((0..1_000_000_000).contains(&nsec));
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn sysinfo_reports_uptime_not_epoch_time() {
    let mut memory = LinearMemory::new(0x4000, vec![0; core::mem::size_of::<LinuxSysinfo>()]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(179, SyscallArgs::from([0x4000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let bytes = memory
        .read_bytes(0x4000, core::mem::size_of::<LinuxSysinfo>())
        .unwrap();
    let (info, _) = LinuxSysinfo::read_from_prefix(&bytes).unwrap();
    let uptime = info.uptime;
    assert!(
        (0..20 * 365 * 24 * 60 * 60).contains(&uptime),
        "sysinfo.uptime must be seconds since boot, not Unix epoch seconds: {uptime}",
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn clock_getres_writes_packed_linux_timespec() {
    let mut memory = LinearMemory::new(0x4000, vec![0; core::mem::size_of::<LinuxTimespec>()]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(114, SyscallArgs::from([1, 0x4000, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let timespec = read_timespec(&memory, 0x4000);
    let sec = timespec.tv_sec;
    assert_eq!(sec, 0);
    let nsec = timespec.tv_nsec;
    assert!(nsec > 0);
    assert!(nsec < 1_000_000_000);
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn nanosleep_accepts_packed_timespec_and_rejects_invalid_inputs() {
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x80]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    memory
        .write_bytes(0x4000, LinuxTimespec::new(0, 0).as_bytes())
        .unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(101, SyscallArgs::from([0x4000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(101, SyscallArgs::from([0x5000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(14)
        }
    );

    memory
        .write_bytes(0x4010, LinuxTimespec::new(0, 1_000_000_000).as_bytes())
        .unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(101, SyscallArgs::from([0x4010, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn relative_sleeps_carry_remaining_time_pointer_for_eintr() {
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x80]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    memory
        .write_bytes(0x4000, LinuxTimespec::new(5, 0).as_bytes())
        .unwrap();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(101, SyscallArgs::from([0x4000, 0x4020, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::WaitOnSleep {
            duration: std::time::Duration::from_secs(5),
            remaining: Some(GuestPtr(0x4020)),
        }
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    115,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 0, 0x4000, 0x4030, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::WaitOnSleep {
            duration: std::time::Duration::from_secs(5),
            remaining: Some(GuestPtr(0x4030)),
        }
    );
}

#[test]
fn clock_nanosleep_accepts_relative_and_absolute_timespecs() {
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x80]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    memory
        .write_bytes(0x4000, LinuxTimespec::new(0, 0).as_bytes())
        .unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    115,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 0, 0x4000, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    115,
                    SyscallArgs::from([
                        LINUX_CLOCK_MONOTONIC,
                        LINUX_TIMER_ABSTIME,
                        0x4000,
                        0,
                        0,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(115, SyscallArgs::from([99, 0, 0x4000, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    115,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 2, 0x4000, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    115,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 0, 0x5000, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(14)
        }
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn clock_settime_bootstrap_returns_eperm_before_validating_arguments() {
    const LINUX_CLOCK_REALTIME: u64 = 0;
    const LINUX_CLOCK_MONOTONIC: u64 = 1;
    const LINUX_EPERM: LinuxErrno = LinuxErrno::new(1);

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x80]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    memory
        .write_bytes(0x4000, LinuxTimespec::new(1_700_000_000, 0).as_bytes())
        .unwrap();

    // CLOCK_REALTIME with a valid timespec: we are unprivileged.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    112,
                    SyscallArgs::from([LINUX_CLOCK_REALTIME, 0x4000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno { errno: LINUX_EPERM }
    );

    // CLOCK_MONOTONIC is not settable -- but EPERM still wins, because
    // `clock_settime` checks CAP_SYS_TIME BEFORE it validates arguments. The
    // `eventwaitmatrix` probe's Docker oracle returns EPERM here (and for an
    // unknown clock id, a NULL timespec, and an out-of-range `tv_nsec`) in a
    // container without the capability, which is Docker's default profile.
    // This assertion previously expected EINVAL, which is what carrick
    // answered while it validated arguments first.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    112,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 0x4000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno { errno: LINUX_EPERM }
    );

    // Unknown clock id -- EPERM, for the same reason: unprivileged
    // `clock_settime` never reaches the argument checks. The EINVAL arm is
    // still there, behind CAP_SYS_TIME, and is what `clocksettimevdso`
    // (`--cap-add SYS_TIME`) exercises.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(112, SyscallArgs::from([99, 0x4000, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno { errno: LINUX_EPERM }
    );

    // A bad timespec pointer is EPERM here too, not EFAULT: the pointer is
    // never dereferenced without the capability.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    112,
                    SyscallArgs::from([LINUX_CLOCK_REALTIME, 0x9000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno { errno: LINUX_EPERM }
    );

    // And an out-of-range tv_nsec, completing the set the oracle showed
    // collapsing to EPERM: unknown clock, non-settable clock, bad pointer,
    // bad tv_nsec.
    memory
        .write_bytes(0x4010, LinuxTimespec::new(0, 1_000_000_000).as_bytes())
        .unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    112,
                    SyscallArgs::from([LINUX_CLOCK_REALTIME, 0x4010, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno { errno: LINUX_EPERM }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn getitimer_setitimer_bootstrap_validate_args_and_zero_output() {
    const LINUX_EFAULT: LinuxErrno = LinuxErrno::new(14);
    const LINUX_EINVAL: LinuxErrno = LinuxErrno::new(22);

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    // Stamp non-zero bytes so we can confirm getitimer zeroes the output.
    memory.write_bytes(0x4000, &[0xaa; 32]).unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(102, SyscallArgs::from([0, 0x4000, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let curr = read_itimerval(&memory, 0x4000);
    assert_eq!(curr, LinuxItimerval::zeroed());

    // getitimer with NULL output pointer → EFAULT.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(102, SyscallArgs::from([0, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EFAULT
        }
    );

    // getitimer with invalid which → EINVAL.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(102, SyscallArgs::from([99, 0x4000, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EINVAL
        }
    );

    // setitimer: provide a valid new value, and confirm old_value is zeroed.
    let new_value = LinuxItimerval::new(LinuxTimeval::new(0, 0), LinuxTimeval::new(1, 500_000));
    memory.write_bytes(0x4040, new_value.as_bytes()).unwrap();
    memory.write_bytes(0x4080, &[0xbb; 32]).unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(103, SyscallArgs::from([0, 0x4040, 0x4080, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let old = read_itimerval(&memory, 0x4080);
    assert_eq!(old, LinuxItimerval::zeroed());

    // setitimer with invalid which → EINVAL.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(103, SyscallArgs::from([99, 0x4040, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EINVAL
        }
    );

    // setitimer with invalid tv_usec → EINVAL.
    let bad_value = LinuxItimerval::new(LinuxTimeval::new(0, 0), LinuxTimeval::new(0, 1_000_000));
    memory.write_bytes(0x40c0, bad_value.as_bytes()).unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(103, SyscallArgs::from([0, 0x40c0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EINVAL
        }
    );

    // setitimer with NULL new_value and NULL old_value is still accepted.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(103, SyscallArgs::from([0, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );

    let report = reporter.finish();
    assert!(report.unhandled_syscalls.is_empty());
    let setitimer_partial = report
        .partial_syscalls
        .iter()
        .find(|entry| entry.number == 103)
        .expect("setitimer should record a partial_syscall event");
    assert_eq!(setitimer_partial.name, "setitimer");
    assert!(
        setitimer_partial.reason.contains("SIGALRM"),
        "expected reason to mention SIGALRM, got {:?}",
        setitimer_partial.reason,
    );
}

#[test]
fn timer_create_rejects_thread_cpu_sigev_thread_id() {
    const LINUX_EINVAL: LinuxErrno = LinuxErrno::new(22);
    const LINUX_SIGEV_THREAD_ID: i32 = 4;

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    let mut sev = [0u8; 64];
    sev[8..12].copy_from_slice(&LINUX_SIGPROF.to_le_bytes());
    sev[12..16].copy_from_slice(&LINUX_SIGEV_THREAD_ID.to_le_bytes());
    // `_sigev_un._tid` must name a thread: the kernel answers EINVAL for an
    // unset one, verified against the oracle with a raw-syscall probe over
    // sigev_notify 0..4 (notify=4 with `_tid` left zero -> EINVAL). This test
    // used to leave it zero and expect success, which was carrick being more
    // lenient than Linux.
    sev[16..20].copy_from_slice(&1_i32.to_le_bytes());
    memory.write_bytes(0x4000, &sev).unwrap();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    107,
                    SyscallArgs::from([LINUX_CLOCK_THREAD_CPUTIME_ID, 0x4000, 0x4080, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EINVAL
        }
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    107,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 0x4000, 0x4080, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );

    // SIGEV_THREAD_ID with an unset `_tid` is EINVAL even for a clock carrick
    // supports — the kernel's own rule, not a carrick limitation.
    let mut unset_tid = sev;
    unset_tid[16..20].copy_from_slice(&0_i32.to_le_bytes());
    memory.write_bytes(0x4040, &unset_tid).unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    107,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 0x4040, 0x4088, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EINVAL
        }
    );
    let id = u64::from_le_bytes(memory.read_bytes(0x4080, 8).unwrap().try_into().unwrap());
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(111, SyscallArgs::from([id, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn timer_create_accepts_thread_cpu_sigev_thread_id_for_same_process_thread() {
    const LINUX_SIGEV_THREAD_ID: i32 = 4;

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    let root_ctx = dispatcher.capture_one_task_context().unwrap();
    let second_reg_id = test_tid(2);
    let second_tid = dispatcher
        .register_one_task_thread(&root_ctx, second_reg_id)
        .unwrap();

    let mut sev = [0u8; 64];
    sev[8..12].copy_from_slice(&LINUX_SIGPROF.to_le_bytes());
    sev[12..16].copy_from_slice(&LINUX_SIGEV_THREAD_ID.to_le_bytes());
    sev[16..20].copy_from_slice(&second_tid.raw().to_le_bytes());
    memory.write_bytes(0x4000, &sev).unwrap();

    assert_eq!(
        dispatcher
            .dispatch(
                &root_ctx,
                SyscallRequest::new(
                    107,
                    SyscallArgs::from([LINUX_CLOCK_THREAD_CPUTIME_ID, 0x4000, 0x4080, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let id = u64::from_le_bytes(memory.read_bytes(0x4080, 8).unwrap().try_into().unwrap());
    assert_eq!(
        dispatcher
            .dispatch(
                &root_ctx,
                SyscallRequest::new(111, SyscallArgs::from([id, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn adjtimex_and_clock_adjtime_return_eperm() {
    const LINUX_CLOCK_REALTIME: u64 = 0;
    const LINUX_CLOCK_MONOTONIC: u64 = 1;
    const LINUX_EPERM: LinuxErrno = LinuxErrno::new(1);
    const LINUX_EFAULT: LinuxErrno = LinuxErrno::new(14);
    const LINUX_EINVAL: LinuxErrno = LinuxErrno::new(22);
    const LINUX_EOPNOTSUPP: LinuxErrno = LinuxErrno::new(95);

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    // 256 bytes is plenty to cover any plausible timex layout.
    memory.write_bytes(0x4000, &[0; 256]).unwrap();

    // adjtimex with a valid pointer and adjustment mode → EPERM.
    memory.write_bytes(0x4000, &1u32.to_ne_bytes()).unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(171, SyscallArgs::from([0x4000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno { errno: LINUX_EPERM }
    );

    // adjtimex with NULL pointer → EFAULT.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(171, SyscallArgs::from([0, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EFAULT
        }
    );

    // adjtimex with bad pointer → EFAULT.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(171, SyscallArgs::from([0x9000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EFAULT
        }
    );

    // clock_adjtime with CLOCK_REALTIME and valid pointer → EPERM.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    266,
                    SyscallArgs::from([LINUX_CLOCK_REALTIME, 0x4000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno { errno: LINUX_EPERM }
    );

    // clock_adjtime with CLOCK_MONOTONIC → EOPNOTSUPP, not EINVAL. The clock
    // is KNOWN but not adjustable, and `clock_adjtime` distinguishes the two
    // where carrick used to answer EINVAL for both. EINVAL is reserved for an
    // unknown clock id, asserted below. Oracle: the `eventwaitmatrix` probe,
    // which covers CLOCK_MONOTONIC, CLOCK_BOOTTIME and
    // CLOCK_PROCESS_CPUTIME_ID.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    266,
                    SyscallArgs::from([LINUX_CLOCK_MONOTONIC, 0x4000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EOPNOTSUPP
        }
    );

    // clock_adjtime with valid clock but bad pointer → EFAULT.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    266,
                    SyscallArgs::from([LINUX_CLOCK_REALTIME, 0x9000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EFAULT
        }
    );

    // An UNKNOWN clock id keeps EINVAL, which is the distinction the
    // EOPNOTSUPP arm above exists to make. Nothing covered this arm before.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(266, SyscallArgs::from([99, 0x4000, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LINUX_EINVAL
        }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn gettimeofday_writes_packed_linux_timeval_and_timezone() {
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x80]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(169, SyscallArgs::from([0x4000, 0x4020, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let timeval = read_timeval(&memory, 0x4000);
    let sec = timeval.tv_sec;
    let usec = timeval.tv_usec;
    assert!(sec > 0);
    assert!((0..1_000_000).contains(&usec));
    let timezone = read_timezone(&memory, 0x4020);
    let minuteswest = timezone.tz_minuteswest;
    let dsttime = timezone.tz_dsttime;
    assert_eq!(minuteswest, 0);
    assert_eq!(dsttime, 0);
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn times_bootstrap_writes_tms_and_returns_monotonic_clock() {
    let mut memory = LinearMemory::new(0x4000, vec![0xff; core::mem::size_of::<LinuxTms>()]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();

    // Valid buffer: write tms accounting, return positive clock value.
    let outcome = dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(153, SyscallArgs::from([0x4000, 0, 0, 0, 0, 0])),
            &mut memory,
            &reporter,
        )
        .unwrap();
    let clock_with_buf = match outcome {
        DispatchOutcome::Returned { value } => value,
        other => panic!("expected Returned, got {other:?}"),
    };
    assert!(clock_with_buf > 0);
    let tms = read_tms(&memory, 0x4000);
    let utime = tms.tms_utime;
    let stime = tms.tms_stime;
    let cutime = tms.tms_cutime;
    let cstime = tms.tms_cstime;
    assert!(utime >= 0);
    assert!(stime >= 0);
    assert_eq!(cutime, 0);
    assert_eq!(cstime, 0);

    // NULL buffer: just return the clock value, nothing written.
    let outcome = dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(153, SyscallArgs::from([0, 0, 0, 0, 0, 0])),
            &mut memory,
            &reporter,
        )
        .unwrap();
    let clock_null = match outcome {
        DispatchOutcome::Returned { value } => value,
        other => panic!("expected Returned, got {other:?}"),
    };
    assert!(clock_null > 0);

    // Bad pointer: EFAULT.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(153, SyscallArgs::from([0xdead_0000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(14)
        }
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

// Integration tests link the production library without cfg(test), so a
// test-only dispatch-context fallback cannot make these witnesses pass.
#[test]
fn s3_production_threaded_pi_futex_copyout() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let tid =
        carrick_kernel::thread::ThreadId::from_guest_supplied_tid(context.thread().key().tid.raw());
    let registry = carrick_kernel::thread::ThreadRegistry::new(tid);
    let futex = carrick_kernel::thread::FutexTable::new();
    let mut memory = LinearMemory::new(0x4000, vec![0; 64]);
    assert_eq!(
        dispatcher
            .dispatch_threaded(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::FUTEX.raw(),
                    SyscallArgs::from([0x4000, carrick_abi::LINUX_FUTEX_LOCK_PI, 0, 0, 0, 0])
                ),
                &mut memory,
                &CompatReporter::default(),
                ThreadCtx::new(tid, &registry, &futex),
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_ne!(memory.read_bytes(0x4000, 4).unwrap(), [0; 4]);
}

#[test]
fn s3_production_interrupted_sleep_copyout() {
    use carrick_kernel::kernel::continuation::{
        ContinuationCompletion, GuestOutputRange, fold_continuation_completion,
    };
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0xa5; 64]);
    let current_mm = (context.shared().mm().id(), context.shared().mm().id().raw());
    let output = GuestOutputRange::new(
        carrick_guest_mem::GuestVa::new(0x4000),
        16,
        current_mm.0,
        current_mm.1,
    )
    .unwrap();
    let outcome = fold_continuation_completion(
        ContinuationCompletion::InterruptedSleep {
            remaining: Some((output, std::time::Duration::from_millis(750))),
        },
        &dispatcher,
        &context,
        &mut memory,
        current_mm,
    )
    .unwrap()
    .expect("an interrupted sleep must complete without redispatch");
    assert_eq!(
        outcome,
        DispatchOutcome::errno(carrick_abi::LINUX_EINTR),
        "publishing the retained remainder preserves the terminal EINTR"
    );
    assert_eq!(
        memory.read_bytes(0x4000, 16).unwrap(),
        LinuxTimespec::new(0, 750_000_000).as_bytes(),
        "publish the complete retained remainder rather than zero output"
    );
    assert_eq!(memory.read_bytes(0x4010, 48).unwrap(), [0xa5; 48]);
}

#[test]
fn s3_production_ready_retained_timerfd_copyout() {
    use carrick_kernel::kernel::continuation::{
        ContinuationCompletion, fold_continuation_completion,
    };
    let mut dispatcher = SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 256]);
    let reporter = CompatReporter::default();
    let fd = match dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::TIMERFD_CREATE.raw(),
                SyscallArgs::from([carrick_abi::LINUX_CLOCK_REALTIME as u64, 0, 0, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("timerfd create: {other:?}"),
    };
    let mut spec = [0; 32];
    spec[16..24].copy_from_slice(&3600i64.to_ne_bytes());
    memory.write_bytes(0x4080, &spec).unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::TIMERFD_SETTIME.raw(),
                    SyscallArgs::from([fd, 0, 0x4080, 0, 0, 0])
                ),
                &mut memory,
                &reporter
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let read = match dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::READ.raw(),
                SyscallArgs::from([fd, 0x4000, 8, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::BlockingTimerFdRead(read) => read,
        other => panic!("retained timerfd read: {other:?}"),
    };
    context
        .task()
        .container()
        .clock()
        .set_realtime_offset_ns(7_200_000_000_000);
    assert_eq!(
        fold_continuation_completion(
            ContinuationCompletion::TimerFdRead(read),
            &dispatcher,
            &context,
            &mut memory,
            (context.shared().mm().id(), context.shared().mm().id().raw()),
        )
        .unwrap(),
        Some(DispatchOutcome::Returned { value: 8 })
    );
    assert_eq!(memory.read_bytes(0x4000, 8).unwrap(), 1u64.to_ne_bytes());
}

/// One POSIX-timer syscall through `dispatcher`'s production entry, as its
/// own guest task.
#[allow(clippy::unwrap_used)]
fn timer_syscall(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut LinearMemory,
    number: u64,
    args: [u64; 6],
) -> DispatchOutcome {
    let reporter = CompatReporter::default();
    dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(number, SyscallArgs::from(args)),
            memory,
            &reporter,
        )
        .unwrap()
}

/// Two carrier kernels LIVE AT ONCE in one host process each own their POSIX
/// timers (#3833), through the production `timer_create` / `timer_settime` /
/// `timer_gettime` / `timer_delete` dispatch:
///
/// - each carrier allocates from its own first id;
/// - carrier B is refused (`EINVAL`) on an id only carrier A allocated, and
///   the refusal leaves A's timer in place;
/// - carrier B deleting ITS id 1 leaves carrier A's armed id 1 armed.
///
/// On a host-process table the second carrier's first id continues the first
/// carrier's sequence and B reads, re-arms and deletes A's timer.
#[test]
fn posix_timers_belong_to_the_carrier_that_created_them() {
    const TIMER_CREATE: u64 = 107;
    const TIMER_GETTIME: u64 = 108;
    const TIMER_SETTIME: u64 = 110;
    const TIMER_DELETE: u64 = 111;
    const LINUX_CLOCK_MONOTONIC: u64 = 1;
    const EINVAL: DispatchOutcome = DispatchOutcome::Errno {
        errno: LinuxErrno::new(22),
    };
    const OK: DispatchOutcome = DispatchOutcome::Returned { value: 0 };
    const ID_OUT: u64 = 0x4000;
    const NEW_SPEC: u64 = 0x4040;
    const CUR_SPEC: u64 = 0x4080;

    let mut carrier_a = SyscallDispatcher::new();
    let mut carrier_b = SyscallDispatcher::new();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
    // it_interval = 0, it_value = one hour: armed, never due in this test.
    let mut far = [0u8; 32];
    far[16..24].copy_from_slice(&3600_i64.to_le_bytes());
    memory.write_bytes(NEW_SPEC, &far).unwrap();

    let create = |dispatcher: &mut SyscallDispatcher, memory: &mut LinearMemory| -> u64 {
        // Poison the out word so a stale read cannot pass for a fresh id.
        memory
            .write_bytes(ID_OUT, &0x5a5a_5a5a_u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            timer_syscall(
                dispatcher,
                memory,
                TIMER_CREATE,
                [LINUX_CLOCK_MONOTONIC, 0, ID_OUT, 0, 0, 0],
            ),
            OK
        );
        u64::from(u32::from_le_bytes(
            memory.read_bytes(ID_OUT, 4).unwrap().try_into().unwrap(),
        ))
    };
    let a_first = create(&mut carrier_a, &mut memory);
    let a_second = create(&mut carrier_a, &mut memory);
    let b_first = create(&mut carrier_b, &mut memory);
    assert_eq!(
        (a_first, a_second, b_first),
        (1, 2, 1),
        "each carrier allocates POSIX timer ids from its own first id"
    );

    let armed_value = |dispatcher: &mut SyscallDispatcher, memory: &mut LinearMemory, id: u64| {
        memory.write_bytes(CUR_SPEC, &[0xff; 32]).unwrap();
        let outcome = timer_syscall(
            dispatcher,
            memory,
            TIMER_GETTIME,
            [id, CUR_SPEC, 0, 0, 0, 0],
        );
        let spec = memory.read_bytes(CUR_SPEC, 32).unwrap();
        let seconds = i64::from_le_bytes(spec[16..24].try_into().unwrap());
        let nanos = i64::from_le_bytes(spec[24..32].try_into().unwrap());
        (outcome, seconds != 0 || nanos != 0)
    };

    // Carrier A arms both of its timers.
    for id in [a_first, a_second] {
        assert_eq!(
            timer_syscall(
                &mut carrier_a,
                &mut memory,
                TIMER_SETTIME,
                [id, 0, NEW_SPEC, 0, 0, 0],
            ),
            OK
        );
    }

    // Carrier B never allocated id 2: every entry refuses it ...
    assert_eq!(
        timer_syscall(
            &mut carrier_b,
            &mut memory,
            TIMER_GETTIME,
            [a_second, CUR_SPEC, 0, 0, 0, 0],
        ),
        EINVAL
    );
    assert_eq!(
        timer_syscall(
            &mut carrier_b,
            &mut memory,
            TIMER_SETTIME,
            [a_second, 0, NEW_SPEC, 0, 0, 0],
        ),
        EINVAL
    );
    assert_eq!(
        timer_syscall(
            &mut carrier_b,
            &mut memory,
            TIMER_DELETE,
            [a_second, 0, 0, 0, 0, 0],
        ),
        EINVAL
    );
    // ... and carrier A's timer is unchanged by the refusals.
    assert_eq!(
        armed_value(&mut carrier_a, &mut memory, a_second),
        (OK, true)
    );

    // The shared NUMBER 1 names two timers: B's is disarmed, A's is armed,
    // and B deleting its own leaves A's armed.
    assert_eq!(
        armed_value(&mut carrier_b, &mut memory, b_first),
        (OK, false)
    );
    assert_eq!(
        timer_syscall(
            &mut carrier_b,
            &mut memory,
            TIMER_DELETE,
            [b_first, 0, 0, 0, 0, 0],
        ),
        OK
    );
    assert_eq!(
        timer_syscall(
            &mut carrier_b,
            &mut memory,
            TIMER_GETTIME,
            [b_first, CUR_SPEC, 0, 0, 0, 0],
        ),
        EINVAL
    );
    assert_eq!(
        armed_value(&mut carrier_a, &mut memory, a_first),
        (OK, true)
    );
    for id in [a_first, a_second] {
        assert_eq!(
            timer_syscall(
                &mut carrier_a,
                &mut memory,
                TIMER_DELETE,
                [id, 0, 0, 0, 0, 0],
            ),
            OK
        );
    }
}
