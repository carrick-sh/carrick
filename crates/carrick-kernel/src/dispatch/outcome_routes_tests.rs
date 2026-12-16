//! Dual-ISA (AArch64 + x86_64) production-dispatch witnesses for typed
//! `ZoneFutexAction`/`ZoneFutexWait`/`ZoneFutexWoken` and
//! `VforkParentResume`/`VforkParentReturn`/`StampedVforkParentReturn` (#4085 L4c slice 4).

use std::sync::Arc;
use std::time::Duration;

use carrick_abi::{
    KernelAbi, LINUX_EAGAIN, LINUX_EINTR, LINUX_FUTEX_PRIVATE_FLAG, LINUX_FUTEX_WAIT,
    LINUX_FUTEX_WAIT_BITSET, LINUX_FUTEX_WAKE, LinuxGuestAbi, LinuxTimespec, syscall::nr,
};
use carrick_el1_abi::{RecordRef, ThreadIdentity, ZoneTables};
use carrick_guest_mem::GuestMemory;

use super::{
    DispatchOutcome, LinearMemory, SyscallArgs, SyscallDispatcher, SyscallRequest,
    VforkParentResume, VforkParentResumeError, ZoneFutexAction,
};
use crate::compat::CompatReporter;
use crate::el1_zone::{HandbackEvent, HostLockWait, with_test_handback_publisher, with_test_zone};
use crate::kernel::continuation::OwnerWaitCancellation;

fn run_production_dispatch_zone_futex_and_vfork_witness(abi: LinuxGuestAbi) {
    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();

    // 1. ZoneFutexWait + ZoneFutexWoken via real `SyscallDispatcher::dispatch`
    //    under a live `ZoneTables` on the requested guest ABI.
    // SAFETY: all-zero is the valid empty zone state; leaked for `with_test_zone`.
    let zone: &'static ZoneTables = carrick_test_support::ZeroedBox::leak(unsafe {
        carrick_test_support::ZeroedBox::<ZoneTables>::new_zeroed()
    });

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher
        .capture_one_task_context()
        .expect("capture root context");
    let reporter = CompatReporter::default();
    let req = |number: carrick_abi::CanonicalNr, args: [u64; 6]| {
        SyscallRequest::new(number.raw(), SyscallArgs::from(args)).with_guest_abi(abi)
    };

    const FUTEX_PAGE: u64 = 0x4000_2000;
    const FUTEX_VA: u64 = FUTEX_PAGE + 0x180;
    const TIMESPEC_VA: u64 = FUTEX_PAGE + 0x200;
    const EXPECTED_WORD: u32 = 0x8000_a55a;
    const BITSET: u32 = 0x8000_0005;

    let mut mem = LinearMemory::new(FUTEX_PAGE, vec![0; 0x1000]);
    mem.write_bytes(FUTEX_VA, &EXPECTED_WORD.to_le_bytes())
        .expect("write futex word");
    let ts = LinuxTimespec::new(5, 250_000_000);
    mem.write_bytes(TIMESPEC_VA, &ts.abi_bytes())
        .expect("write timespec");

    let observed_handbacks = Arc::new(parking_lot::Mutex::new(Vec::<RecordRef>::new()));
    let handbacks_sink = Arc::clone(&observed_handbacks);
    let publisher = Arc::new(move |event: HandbackEvent<'_>| {
        if let HandbackEvent::Ready(record) = event {
            handbacks_sink.lock().push(record);
        }
    });

    with_test_zone(zone, || {
        with_test_handback_publisher(publisher, || {
            // 1a. Real FUTEX_WAIT_BITSET_PRIVATE -> into_zone_futex_action() -> Wait.
            let bitset_wait_outcome = dispatcher
                .dispatch(
                    &root,
                    req(
                        nr::FUTEX,
                        [
                            FUTEX_VA,
                            LINUX_FUTEX_WAIT_BITSET | LINUX_FUTEX_PRIVATE_FLAG,
                            u64::from(EXPECTED_WORD),
                            0,
                            0,
                            u64::from(BITSET),
                        ],
                    ),
                    &mut mem,
                    &reporter,
                )
                .expect("dispatch FUTEX_WAIT_BITSET_PRIVATE");
            let ZoneFutexAction::Wait(wait) = bitset_wait_outcome
                .into_zone_futex_action()
                .expect("ZoneFutexWait must lower via into_zone_futex_action")
            else {
                panic!("expected ZoneFutexAction::Wait");
            };
            assert!(std::ptr::eq(wait.queue().tables(), zone));
            assert_eq!(wait.queue().mm(), root.shared().mm().id());
            assert_eq!(wait.guest_address().raw(), FUTEX_VA);
            assert_eq!(wait.value(), EXPECTED_WORD);
            assert_eq!(wait.bitset(), BITSET);
            assert_eq!(wait.timeout(), None);
            assert_eq!(wait.index(), 0);

            // 1b. Real FUTEX_WAIT_PRIVATE with timeout -> into_zone_futex_wait() -> Wait.
            let timed_wait_outcome = dispatcher
                .dispatch(
                    &root,
                    req(
                        nr::FUTEX,
                        [
                            FUTEX_VA,
                            LINUX_FUTEX_WAIT | LINUX_FUTEX_PRIVATE_FLAG,
                            u64::from(EXPECTED_WORD),
                            TIMESPEC_VA,
                            0,
                            0,
                        ],
                    ),
                    &mut mem,
                    &reporter,
                )
                .expect("dispatch timed FUTEX_WAIT_PRIVATE");
            let timed_wait = timed_wait_outcome
                .into_zone_futex_wait()
                .expect("timed ZoneFutexWait must lower via into_zone_futex_wait");
            assert_eq!(timed_wait.guest_address().raw(), FUTEX_VA);
            assert_eq!(timed_wait.scheduler_address(), wait.scheduler_address());
            assert_eq!(timed_wait.value(), EXPECTED_WORD);
            assert_eq!(timed_wait.bitset(), u32::MAX);
            assert_eq!(timed_wait.timeout(), Some(Duration::new(5, 250_000_000)));
            assert_eq!(timed_wait.index(), 0);

            // Park a real zone record using the lowered `wait` fields, then wake
            // it via real `FUTEX_WAKE_PRIVATE`.
            let queue = wait.queue();
            let guard = zone
                .lock(
                    ZoneTables::bucket_of_with_context(queue.key(), wait.scheduler_address()),
                    &HostLockWait,
                )
                .expect("bucket lock");
            let rec_id = zone
                .alloc_record(ThreadIdentity {
                    tid: u64::try_from(root.thread().key().tid.raw()).expect("tid"),
                    serial: root.thread().key().serial.raw(),
                    mm: queue.key(),
                    file_table: 1,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .expect("alloc zone record");
            let seq = zone.next_seq(rec_id);
            zone.enqueue(
                &guard,
                rec_id,
                seq,
                queue.key(),
                wait.scheduler_address(),
                wait.bitset(),
                wait.index(),
            )
            .expect("enqueue waiter");
            zone.publish_park(rec_id, seq);
            let parked_ref = zone.record_ref(rec_id);
            drop(guard);

            // 1c. Real FUTEX_WAKE_PRIVATE -> into_zone_futex_wait() refuses (returns
            //     Err(ZoneFutexWoken) untouched) -> into_zone_futex_action() yields
            //     Woken -> publish_handbacks_and_return() hands back the exact record.
            let wake_outcome = dispatcher
                .dispatch(
                    &root,
                    req(
                        nr::FUTEX,
                        [
                            FUTEX_VA,
                            LINUX_FUTEX_WAKE | LINUX_FUTEX_PRIVATE_FLAG,
                            1,
                            0,
                            0,
                            0,
                        ],
                    ),
                    &mut mem,
                    &reporter,
                )
                .expect("dispatch FUTEX_WAKE_PRIVATE");
            let returned_wake = wake_outcome
                .into_zone_futex_wait()
                .expect_err("into_zone_futex_wait must refuse ZoneFutexWoken");
            let ZoneFutexAction::Woken(woken) = returned_wake
                .into_zone_futex_action()
                .expect("ZoneFutexWoken must lower via into_zone_futex_action")
            else {
                panic!("expected ZoneFutexAction::Woken");
            };
            assert_eq!(woken.value(), 1);
            assert_eq!(woken.woken(), &[parked_ref]);
            assert!(
                observed_handbacks.lock().is_empty(),
                "handbacks must not fire before publish_handbacks_and_return"
            );
            let count = woken.publish_handbacks_and_return();
            assert_eq!(count, 1);
            assert_eq!(
                observed_handbacks.lock().as_slice(),
                &[parked_ref],
                "publish_handbacks_and_return must deliver the exact woken record"
            );
            zone.free_record(rec_id);
        });
    });

    // 1d. Negative refusals on non-zone-futex outcomes preserve the exact outcome.
    for non_zone in [
        DispatchOutcome::Returned {
            value: 0x7fff_0000_0000_0123,
        },
        DispatchOutcome::errno(LINUX_EAGAIN),
        DispatchOutcome::ThreadExit { code: 0x3a },
    ] {
        let expected = format!("{non_zone:?}");
        let kept = non_zone
            .into_zone_futex_action()
            .expect_err("non-zone outcome must fail into_zone_futex_action");
        assert_eq!(format!("{kept:?}"), expected);
        let kept_again = kept
            .into_zone_futex_wait()
            .expect_err("non-zone outcome must fail into_zone_futex_wait");
        assert_eq!(format!("{kept_again:?}"), expected);
    }

    // 2. VforkParentResume: RestoreIdentityAndReturn, ThreadExit, and negative refusals.
    const CHILD_PID: i32 = 0x0001_2345;
    let VforkParentResume::RestoreIdentityAndReturn(token) =
        VforkParentResume::from_outcome(CHILD_PID, Some(DispatchOutcome::Returned { value: 0 }))
            .expect("Returned release completion must authorize identity restore")
    else {
        panic!("expected RestoreIdentityAndReturn");
    };
    assert_eq!(token.child_pid(), CHILD_PID);

    let mut id_mem = LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0xde; 0x4000]);
    let stamped = token
        .stamp_identity_page(&mut id_mem, &dispatcher, &root)
        .expect("stamp parent identity page");
    assert_eq!(stamped.child_pid(), CHILD_PID);
    if crate::syscall_shim_enabled() {
        let expected_pid = dispatcher.identity_snapshot(&root).pid;
        let bytes = id_mem
            .read_bytes(
                crate::memory::LINUX_IDENTITY_PAGE_BASE + crate::memory::IDENTITY_OFF_PID,
                4,
            )
            .expect("read stamped parent pid");
        assert_eq!(
            u32::from_ne_bytes(bytes.try_into().expect("u32")),
            expected_pid,
            "stamp_identity_page must overwrite poisoned identity page with parent pid"
        );
    }
    assert_eq!(
        stamped.into_return_outcome(),
        DispatchOutcome::Returned {
            value: i64::from(CHILD_PID),
        }
    );

    // 2b. When syscall-shim is active, a failing identity-page stamp returns Err
    //     and produces no StampedVforkParentReturn.
    if crate::syscall_shim_enabled() {
        let VforkParentResume::RestoreIdentityAndReturn(token) =
            VforkParentResume::from_outcome(CHILD_PID, Some(DispatchOutcome::Returned { value: 0 }))
                .expect("release completion")
        else {
            panic!("expected RestoreIdentityAndReturn");
        };
        let mut unmapped = LinearMemory::new(0x1000, vec![0; 0x100]);
        assert!(
            token
                .stamp_identity_page(&mut unmapped, &dispatcher, &root)
                .is_err(),
            "failing identity stamp must not produce StampedVforkParentReturn"
        );
    }

    // 2c. ThreadExit forwards cleanly without stamping.
    let VforkParentResume::ThreadExit(exit) =
        VforkParentResume::from_outcome(CHILD_PID, Some(DispatchOutcome::ThreadExit { code: 0x4b }))
            .expect("ThreadExit must be accepted for torn-down vfork parent")
    else {
        panic!("expected ThreadExit");
    };
    assert_eq!(exit.code(), 0x4b);
    assert_eq!(exit.into_outcome(), DispatchOutcome::ThreadExit { code: 0x4b });

    // 2d. Negative refusals: non-positive child_pid and non-release outcomes.
    for bad_pid in [0, -1, i32::MIN] {
        assert_eq!(
            VforkParentResume::from_outcome(bad_pid, Some(DispatchOutcome::Returned { value: 0 })),
            Err(VforkParentResumeError::InvalidChildPid(bad_pid)),
            "non-positive child_pid {bad_pid} must be refused on Returned"
        );
        assert_eq!(
            VforkParentResume::from_outcome(bad_pid, Some(DispatchOutcome::ThreadExit { code: 0 })),
            Err(VforkParentResumeError::InvalidChildPid(bad_pid)),
            "non-positive child_pid {bad_pid} must be refused on ThreadExit"
        );
    }
    for non_release in [
        None,
        Some(DispatchOutcome::errno(LINUX_EINTR)),
        Some(DispatchOutcome::Exit { code: 9 }),
        Some(DispatchOutcome::OwnerCancelled(
            OwnerWaitCancellation::GroupExit,
        )),
    ] {
        let err = VforkParentResume::from_outcome(CHILD_PID, non_release)
            .expect_err("non-release outcome must fail closed");
        assert_eq!(err, VforkParentResumeError::MissingReleaseCompletion);
        assert_eq!(
            err.to_string(),
            "vfork parent resumed without release completion"
        );
    }
}

#[test]
fn arm_production_dispatch_zone_futex_action_and_vfork_parent_resume() {
    run_production_dispatch_zone_futex_and_vfork_witness(LinuxGuestAbi::Aarch64);
}

#[test]
fn x86_production_dispatch_zone_futex_action_and_vfork_parent_resume() {
    run_production_dispatch_zone_futex_and_vfork_witness(LinuxGuestAbi::X86_64);
}
