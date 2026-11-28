//! Native leaf hooks for the bounded CPL0 lifecycle execution witness.
//! Claims, runnable/wait queues, birth publication and Linux policy are shared
//! owners. This two-context sidecar is fixture hardware custody, not a binding
//! of the runtime's production executor pool.
use crate::cpl0_entry::{CpuBinding, NativeFrame};
#[cfg(target_os = "none")]
use crate::cpl0_scheduler::{NativeTlsRegister, read_tls, write_tls};
use crate::cpl0_scheduler::{WakeCpu, XsaveArea};
use carrick_core_abi::EntryMmKey;
use carrick_el1_abi::{Counters, CurrentTask, EntryRef, ThreadControlSlot, ThreadLifecyclePage};
use carrick_guest_arch::{RootGpa, UserVa};
use carrick_personality_linux::abi::entry::SyscallResult;
use carrick_personality_linux::lifecycle::LifecycleOutcome;
use carrick_personality_linux::{
    abi::thread::LifecycleDecline,
    dispatch::{EntryCounters, FamilyCompletion, PendingFamilies},
    lifecycle::{BornEnqueue, ChildContext, ExitRecord, LifecycleNative, UserCopy},
    sched::{FutexCall, FutexFrequency, FutexVenue, FutexWait},
    thread::LifecycleThread,
};
use carrick_sched_core::{
    Claim, RecordRef, SlotId, ThreadIdentity, WakeEffects, Waker, WakerQueue, ZoneTables,
};
use core::sync::atomic::{AtomicU16, Ordering};
#[cfg(target_os = "none")]
use rust_alloc::vec::Vec;

/// Terminal native-custody failures after guest mutation. These are kernel
/// invariant errors, never a request to replay the syscall on the host.
#[repr(u64)]
#[derive(Clone, Copy, Debug)]
pub enum LifecycleInvariant {
    ForkBacking = 0x101,
    ForkCommit,
    ForkPublication,
    WaitEnrollment,
    WaitPublication,
    WaitSwitch,
    ExitPublication,
    // 0x108 was `ExitWake`: the child-exit wake can no longer be refused
    // (#1941). Later codes keep their values.
    ExitReap = 0x109,
    ExitRecord,
    ExitRetirement,
    ExitSwitch,
    /// A committed child birth was not queued (#1100).
    BornEnqueue,
}
#[cfg(target_os = "none")]
fn committed<T>(value: Option<T>, reason: LifecycleInvariant) -> T {
    value.unwrap_or_else(|| crate::kernel::lifecycle_invariant_error(reason))
}

const CHILD_WAIT_KEY: u64 = 0x5_0300;

/// A fresh host-loaded home record remains private until park publication.
/// Refusal returns that allocation; a switched-in record remains its owner's.
#[cfg(target_os = "none")]
struct PendingWaitRecord<'a> {
    zone: &'a ZoneTables,
    slot: SlotId,
    record: carrick_sched_core::RecordId,
    unpublished: bool,
}
#[cfg(target_os = "none")]
impl<'a> PendingWaitRecord<'a> {
    fn acquire(zone: &'a ZoneTables, slot: SlotId, identity: ThreadIdentity) -> Option<Self> {
        let unpublished = zone.slot(slot).current().is_none();
        let record = zone.current_or_new(slot, identity).ok()?;
        Some(Self {
            zone,
            slot,
            record,
            unpublished,
        })
    }

    fn published(mut self) {
        self.unpublished = false;
    }
}
#[cfg(target_os = "none")]
impl Drop for PendingWaitRecord<'_> {
    fn drop(&mut self) {
        if self.unpublished {
            self.zone.discard_unpublished(self.slot, self.record);
        }
    }
}

/// Signed 32-bit guest syscall return value carried through a `carrick-sched-core`
/// wait entry's `u32` wake-result slot (`0`, a positive PID, or a negative
/// `-errno` such as `-EFAULT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeRetval(i32);

impl WakeRetval {
    pub fn from_guest_retval(retval: i64) -> Option<Self> {
        i32::try_from(retval).ok().map(Self)
    }

    pub const fn to_slot(self) -> u32 {
        self.0 as u32
    }

    pub const fn from_slot(slot: u32) -> i64 {
        (slot as i32) as i64
    }
}

/// Owned exclusion for child exit publication and wait enrollment. The
/// constructor is the only way to acquire this exact MM's child-wait bucket.
pub struct ChildWaitGuard<'a> {
    bucket: carrick_sched_core::BucketGuard<'a>,
    parent_mm: EntryMmKey,
    exit: &'a ChildExitRecord,
}
impl<'a> ChildWaitGuard<'a> {
    /// The bucket is a short section, like a futex word's: a held one waits
    /// for its holder, so neither `wait4` nor an exit publication can see
    /// contention (#3191).
    fn acquire(zone: &'a ZoneTables, exit: &'a ChildExitRecord) -> Self {
        let parent_mm = exit.parent_mm;
        Self {
            bucket: zone.short_lock(
                ZoneTables::bucket_of(parent_mm.raw(), CHILD_WAIT_KEY),
                &carrick_sched_core::ShortLockSpin,
            ),
            parent_mm,
            exit,
        }
    }

    #[cfg(target_os = "none")]
    fn enroll(
        &self,
        record: carrick_sched_core::RecordId,
        seq: u32,
        wake_result: WakeRetval,
    ) -> Result<(), carrick_sched_core::Exhausted> {
        self.bucket.zone().enqueue(
            &self.bucket,
            record,
            seq,
            self.parent_mm.raw(),
            CHILD_WAIT_KEY,
            u32::MAX,
            wake_result.to_slot(),
        )
    }
}

/// Retained one-child fixture exit record. Zero is live, 1..=256 is a zombie
/// carrying the Linux eight-bit exit code, and 257 is reaped. The wait-bucket
/// lock couples publication with park/wake; atomics preserve stopped-host
/// observation and make accidental second reaping fail closed.
///
/// Exit publication requires the same owned bucket guard as wait enrollment.
/// ```compile_fail
/// use carrick_x86::cpl0_lifecycle::ChildExitRecord;
/// let record = ChildExitRecord::new(carrick_core_abi::EntryMmKey::from_raw(77));
/// record.publish_exit(3);
/// ```
pub struct ChildExitRecord {
    state: AtomicU16,
    parent_mm: EntryMmKey,
}
/// Unique proof that the child was consumed, required for guest output writes.
pub struct ReapedChild {
    status: u8,
    parent_mm: EntryMmKey,
}
impl ReapedChild {
    pub fn status(&self) -> u8 {
        self.status
    }
    pub fn parent_mm(&self) -> EntryMmKey {
        self.parent_mm
    }
}
impl ChildExitRecord {
    pub const fn new(parent_mm: EntryMmKey) -> Self {
        Self {
            state: AtomicU16::new(0),
            parent_mm,
        }
    }
    pub fn lock<'a>(&'a self, zone: &'a ZoneTables) -> ChildWaitGuard<'a> {
        ChildWaitGuard::acquire(zone, self)
    }
    pub fn publish_exit(&self, guard: &ChildWaitGuard<'_>, status: u8) -> bool {
        if !core::ptr::eq(guard.exit, self)
            || guard.parent_mm != self.parent_mm
            || guard.bucket.bucket() != ZoneTables::bucket_of(self.parent_mm.raw(), CHILD_WAIT_KEY)
        {
            return false;
        }
        self.state
            .compare_exchange(
                0,
                u16::from(status) + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
    pub fn exited_status(&self) -> Option<u8> {
        let state = self.state.load(Ordering::Acquire);
        (1..=256).contains(&state).then(|| (state - 1) as u8)
    }
    pub fn reap(&self, guard: &ChildWaitGuard<'_>, status: u8) -> Option<ReapedChild> {
        if !core::ptr::eq(guard.exit, self) {
            return None;
        }
        self.state
            .compare_exchange(
                u16::from(status) + 1,
                257,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| ReapedChild {
                status,
                parent_mm: self.parent_mm,
            })
    }
    pub fn reaped(&self) -> bool {
        self.state.load(Ordering::Acquire) == 257
    }
}

/// This CPU's executing CPL0 root: the lane's one reader of the live CR3,
/// for the fork parent's root and the switch-in check (#1100, #1405).
/// These reads authenticate execution roots; neither decides retirement or
/// terminal custody. Keeping them here does not add a terminal-custody owner.
#[cfg(target_os = "none")]
fn lane_live_root() -> Option<RootGpa> {
    carrick_el1::isa::x86::hardware_live_root().ok()
}

#[cfg(test)]
mod process_exit_tests {
    use super::ChildExitRecord;
    use carrick_sched_core::ZoneTables;

    #[test]
    fn child_exit_preserves_an_unrelated_runnable_context_result() {
        use super::*;
        let zone = unsafe {
            // SAFETY: aligned zeroed allocation is the empty ZoneTables representation.
            let pointer = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>())
                .cast::<ZoneTables>();
            assert!(!pointer.is_null());
            std::boxed::Box::from_raw(pointer)
        };
        let slot = SlotId::new(0);
        let parent = ThreadIdentity {
            tid: 41,
            serial: 101,
            mm: 77,
            file_table: 5,
            generation: 11,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot_with_affinity(
            slot,
            parent.mm,
            Some(0),
            carrick_sched_core::AffinitySource::UNBOUND,
            &carrick_sched_core::OwedPasses::new(),
        );
        let space = zone
            .spaces
            .publish_closed(parent.mm, 0x1000, 0)
            .expect("space");
        zone.spaces.open(space);
        let id = zone.alloc_record(parent).expect("runnable parent");
        assert!(
            zone.requeue_preempted(slot, id, &carrick_sched_core::OwedPasses::new())
                .is_queued()
        );
        let mut lane = LifecycleLane {
            contexts: [const { NativeBirthContext::EMPTY }; 2],
            parent,
            slot,
            maintenance_root: RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(0x1000))
                .expect("maintenance root"),
            data_start: 0,
            data_end: 0,
            wakes: 0,
            births: 0,
            retirements: 0,
        };
        lane.contexts[0].record = Some(zone.record_ref(id));
        lane.contexts[0].frame.rax = 0xabcdef;
        lane.contexts[0].xsave.0.fill(0x5a);
        let task = CurrentTask::new();
        let counters = Counters::new();
        let page = ThreadLifecyclePage::new();
        let controls = core::array::from_fn(|_| ThreadControlSlot::new());
        let mut frame = NativeFrame::default();
        let mut xsave = XsaveArea::ZERO;
        #[allow(clippy::panic)]
        fn terminal_failure(
            _: carrick_core_abi::ExecutionBinding,
            cause: carrick_core_abi::NativeRunFailureCause,
        ) -> ! {
            std::panic::panic_any(cause)
        }
        let mut native = NativeLane {
            terminal_failure,
            handoff: None,
            frame: &mut frame,
            xsave: &mut xsave,
            task: &task,
            counters: &counters,
            zone: &zone,
            lane: &mut lane,
            page: &page,
            controls: &controls,
            args: [0; 6],
        };
        assert!(native.resume_after_child_exit().is_some());
        assert_eq!(native.frame.rax, 0xabcdef);
        assert!(native.xsave.0.iter().all(|byte| *byte == 0x5a));
        assert_eq!(task.mm.key.load(Ordering::Acquire), parent.mm);
        // A lifecycle failure's cause names the `fail_lifecycle` caller,
        // through the lane's terminal transport (#2853).
        let line = line!() + 2;
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            native.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::NativeQuarantined)
        }))
        .expect_err("fail_lifecycle is terminal");
        let cause = failed
            .downcast_ref::<carrick_core_abi::NativeRunFailureCause>()
            .expect("the terminal transport receives the cause");
        assert_eq!(
            cause.reason,
            carrick_core_abi::NativeRunFailureReason::NativeQuarantined
        );
        assert_eq!(cause.location.line(), line);
        assert!(
            cause.location.file().ends_with("cpl0_lifecycle.rs"),
            "{cause}"
        );
    }

    #[test]
    fn child_exits_before_parent_waits_and_is_reaped_once() {
        let record = ChildExitRecord::new(carrick_core_abi::EntryMmKey::from_raw(77));
        // SAFETY: typed zeroed allocation preserves the ZoneTables alignment;
        // its FromZeros representation permits an empty retained fixture.
        let zone = unsafe {
            let pointer = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>())
                .cast::<ZoneTables>();
            assert!(!pointer.is_null());
            std::boxed::Box::from_raw(pointer)
        };
        let guard = record.lock(&zone);
        let other = ChildExitRecord::new(carrick_core_abi::EntryMmKey::from_raw(77));
        assert!(!other.publish_exit(&guard, 3));
        assert!(other.reap(&guard, 3).is_none());
        assert!(record.publish_exit(&guard, 3));
        assert_eq!(record.exited_status(), Some(3));
        assert!(record.reap(&guard, 3).is_some());
        assert_eq!(record.exited_status(), None);
        assert!(record.reap(&guard, 3).is_none());
    }

    /// #3191: the child-wait bucket is the same short section as a futex
    /// bucket. A `wait4` or a child's exit publication that finds it held
    /// waits for the holder and then takes it: main gave up after 1024 spins,
    /// so `wait4` answered EAGAIN and an exit publication went fatal.
    #[test]
    #[allow(clippy::disallowed_methods)] // VM-free two-actor held-bucket witness.
    fn child_wait_guard_on_a_held_bucket_waits_for_the_release() {
        use std::sync::atomic::Ordering;
        use std::sync::mpsc;
        use std::time::Duration;

        let record = ChildExitRecord::new(carrick_core_abi::EntryMmKey::from_raw(77));
        // SAFETY: typed zeroed allocation preserves the ZoneTables alignment;
        // its FromZeros representation permits an empty retained fixture.
        let zone = unsafe {
            let pointer = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>())
                .cast::<ZoneTables>();
            assert!(!pointer.is_null());
            std::boxed::Box::from_raw(pointer)
        };
        let held = record.lock(&zone);
        let before = zone.counters.bucket_contentions.load(Ordering::Acquire);
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let (zone, record) = (&*zone, &record);
            scope.spawn(move || {
                let second = record.lock(zone);
                let published = Some(record.publish_exit(&second, 5));
                done_tx.send(published).expect("report");
            });
            // Busy once: the contender's acquisition found the bucket held
            // (a counted contention event). From here a waiting acquisition
            // cannot answer until the release; main's 1024-spin refusal did.
            while zone.counters.bucket_contentions.load(Ordering::Acquire) == before {
                std::thread::yield_now();
            }
            match done_rx.recv_timeout(Duration::from_millis(500)) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                other => {
                    drop(held);
                    panic!("the child-wait bucket answered while held: {other:?}");
                }
            }
            drop(held);
            assert_eq!(done_rx.recv().expect("finished"), Some(true));
        });
        assert_eq!(record.exited_status(), Some(5));
    }

    #[test]
    fn wake_retval_round_trips_pid_zero_efault_and_refuses_out_of_range() {
        use super::WakeRetval;
        for expected in [42_i64, 0_i64, carrick_abi::LINUX_EFAULT.guest_retval()] {
            let encoded = WakeRetval::from_guest_retval(expected).expect("in-range wake retval");
            assert_eq!(WakeRetval::from_slot(encoded.to_slot()), expected);
        }
        assert_eq!(WakeRetval::from_guest_retval(i64::from(i32::MAX) + 1), None);
        assert_eq!(WakeRetval::from_guest_retval(i64::from(i32::MIN) - 1), None);
    }

    #[test]
    fn native_futex_zero_realtime_bitset_completes_with_einval() {
        use super::*;

        let zone = unsafe {
            // SAFETY: aligned zeroed allocation is the empty ZoneTables representation.
            let pointer = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>())
                .cast::<ZoneTables>();
            assert!(!pointer.is_null());
            std::boxed::Box::from_raw(pointer)
        };
        let task = CurrentTask::new();
        task.mm.key.store(77, Ordering::Release);
        let counters = Counters::new();
        let page = ThreadLifecyclePage::new();
        let controls = core::array::from_fn(|_| ThreadControlSlot::new());
        let parent = ThreadIdentity {
            tid: 41,
            serial: 101,
            mm: 77,
            file_table: 5,
            generation: 11,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let mut lane = LifecycleLane {
            contexts: [const { NativeBirthContext::EMPTY }; 2],
            parent,
            slot: SlotId::new(0),
            maintenance_root: RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(0x1000))
                .expect("maintenance root"),
            data_start: 0,
            data_end: 0,
            wakes: 0,
            births: 0,
            retirements: 0,
        };
        let mut frame = NativeFrame::default();
        let mut xsave = XsaveArea::ZERO;
        #[allow(clippy::panic)]
        fn terminal_failure(
            _: carrick_core_abi::ExecutionBinding,
            cause: carrick_core_abi::NativeRunFailureCause,
        ) -> ! {
            std::panic::panic_any(cause.reason)
        }
        let mut native = NativeLane {
            terminal_failure,
            handoff: None,
            frame: &mut frame,
            xsave: &mut xsave,
            task: &task,
            counters: &counters,
            zone: &zone,
            lane: &mut lane,
            page: &page,
            controls: &controls,
            args: [0x1000, 393, 0, 0, 0, 0],
        };

        let completion = PendingFamilies::futex(&mut native);

        assert_eq!(completion, FamilyCompletion::Complete(-22));
        assert_eq!(native.frame.rax as i64, -22);
    }

    /// #3191: a futex wait that finds its word's bucket held waits for the
    /// holder's short section and then decides in the ring. Here another
    /// thread holds the exact bucket while the lane's production `futex`
    /// entry serves `FUTEX_WAIT_PRIVATE` on a word that differs from the
    /// expected value. While the bucket is held the call must not return
    /// (main declined after 1024 spins: `Forward`, which a lane with no host
    /// route answers with a counted ENOSYS). Once the holder releases, the
    /// same call reads the word under the bucket and answers EAGAIN, with
    /// nothing forwarded.
    #[test]
    #[allow(clippy::disallowed_methods)] // VM-free two-actor held-bucket witness.
    fn native_futex_wait_on_a_held_bucket_waits_for_the_release_then_decides() {
        use super::*;
        use std::sync::mpsc;
        use std::time::Duration;

        let zone = unsafe {
            // SAFETY: aligned zeroed allocation is the empty ZoneTables representation.
            let pointer = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>())
                .cast::<ZoneTables>();
            assert!(!pointer.is_null());
            std::boxed::Box::from_raw(pointer)
        };
        let word = std::boxed::Box::new(core::sync::atomic::AtomicU32::new(0));
        let address = word.as_ptr() as u64;
        let key = carrick_personality_linux::sched::MmFutexKey::for_mapping(
            UserVa::new(address),
            carrick_personality_linux::sched::MmFutexMapping::Private,
        )
        .expect("aligned private key");
        let bucket = ZoneTables::bucket_of(77, key.scheduler_address());
        let held = zone.short_lock(bucket, &carrick_sched_core::ShortLockSpin);
        let before = zone.counters.bucket_contentions.load(Ordering::Acquire);
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let zone = &*zone;
            scope.spawn(move || {
                let task = CurrentTask::new();
                task.mm.key.store(77, Ordering::Release);
                let counters = Counters::new();
                let page = ThreadLifecyclePage::new();
                let controls = core::array::from_fn(|_| ThreadControlSlot::new());
                let parent = ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 77,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: 0,
                    control_slot: 0,
                };
                let mut lane = LifecycleLane {
                    contexts: [const { NativeBirthContext::EMPTY }; 2],
                    parent,
                    slot: SlotId::new(0),
                    maintenance_root: RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                        0x1000,
                    ))
                    .expect("maintenance root"),
                    data_start: address,
                    data_end: address + 4,
                    wakes: 0,
                    births: 0,
                    retirements: 0,
                };
                let mut frame = NativeFrame::default();
                let mut xsave = XsaveArea::ZERO;
                #[allow(clippy::panic)]
                fn terminal_failure(
                    _: carrick_core_abi::ExecutionBinding,
                    cause: carrick_core_abi::NativeRunFailureCause,
                ) -> ! {
                    std::panic::panic_any(cause.reason)
                }
                let mut native = NativeLane {
                    terminal_failure,
                    handoff: None,
                    frame: &mut frame,
                    xsave: &mut xsave,
                    task: &task,
                    counters: &counters,
                    zone,
                    lane: &mut lane,
                    page: &page,
                    controls: &controls,
                    // FUTEX_WAIT_PRIVATE, expecting 1 on a word reading 0.
                    args: [address, 128, 1, 0, 0, 0],
                };
                let completion = PendingFamilies::futex(&mut native);
                done_tx
                    .send((completion, native.frame.rax as i64))
                    .expect("report");
            });
            // Busy once: the lane's own acquisition found the bucket held
            // (a counted contention event). From here a waiting acquisition
            // cannot answer until the release; main's 1024-spin refusal
            // answered `Forward` within microseconds.
            while zone.counters.bucket_contentions.load(Ordering::Acquire) == before {
                std::thread::yield_now();
            }
            match done_rx.recv_timeout(Duration::from_millis(500)) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                other => {
                    drop(held);
                    panic!("the wait answered while its bucket was held: {other:?}");
                }
            }
            drop(held);
            // Then success: the same call decides under the bucket.
            let (completion, rax) = done_rx.recv().expect("the wait finished");
            assert_eq!(
                completion,
                FamilyCompletion::Complete(-11),
                "served in the ring, never forwarded"
            );
            assert_eq!(rax, -11, "EAGAIN: the word differs");
        });
    }

    /// The #1941 lane wake fixture: a zone where `waker` (CPU 0) runs a
    /// thread of process `MM` in the guest, each slot of `busy` runs
    /// another of its threads, and a waiter whose affinity allows only
    /// `waiter_cpus` is parked on `UADDR`. Every other slot is stopped.
    #[cfg(test)]
    struct LaneWake {
        zone: std::boxed::Box<super::ZoneTables>,
        task: carrick_el1_abi::CurrentTask,
        waiter: carrick_sched_core::RecordId,
        seq: u32,
    }
    #[cfg(test)]
    impl LaneWake {
        const MM: u64 = 77;
        const UADDR: u64 = 0x5_0040;
        const WAKER: super::SlotId = super::SlotId::new(0);

        fn identity(tid: u64, affinity: u64) -> super::ThreadIdentity {
            super::ThreadIdentity {
                tid,
                serial: tid + 60,
                mm: Self::MM,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity,
                lifecycle_page: 0,
                control_slot: 0,
            }
        }

        fn new(busy: &[(super::SlotId, u32)], waiter_cpus: u64) -> Self {
            Self::new_key(busy, waiter_cpus, Self::UADDR)
        }
        fn new_key(busy: &[(super::SlotId, u32)], waiter_cpus: u64, key: u64) -> Self {
            use super::*;
            let zone = unsafe {
                // SAFETY: aligned zeroed allocation is the empty ZoneTables representation.
                let pointer = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>())
                    .cast::<ZoneTables>();
                assert!(!pointer.is_null());
                std::boxed::Box::from_raw(pointer)
            };
            for &(slot, cpu) in core::iter::once(&(Self::WAKER, 0)).chain(busy) {
                assert!(zone.reset_slot(slot));
                zone.drive(
                    slot,
                    u64::from(cpu) + 1,
                    &carrick_sched_core::OwedPasses::new(),
                );
                zone.publish_slot(
                    slot,
                    Self::MM,
                    Some(cpu),
                    0,
                    &carrick_sched_core::OwedPasses::new(),
                );
                assert!(zone.occupancy.replace(
                    carrick_sched_core::ExecutionSlot::zone(slot),
                    0,
                    Self::MM
                ));
                zone.enter_guest(slot);
            }
            let waiter = zone
                .alloc_record(Self::identity(43, waiter_cpus))
                .expect("waiter");
            assert!(zone.mark_native_owned(waiter));
            let seq = zone.next_seq(waiter);
            {
                let guard = zone
                    .lock(
                        ZoneTables::bucket_of(Self::MM, key),
                        &carrick_sched_core::BoundedSpin(0),
                    )
                    .expect("bucket");
                zone.enqueue(&guard, waiter, seq, Self::MM, key, u32::MAX, 0)
                    .expect("park");
                zone.publish_park(waiter, seq);
            }
            let task = CurrentTask::new();
            task.mm.key.store(Self::MM, Ordering::Release);
            Self {
                zone,
                task,
                waiter,
                seq,
            }
        }

        /// Serve one `FUTEX_WAKE_PRIVATE` of one waiter on `UADDR` through
        /// the lane's production entry, `PendingFamilies::futex` ->
        /// `serve_futex` -> `FutexVenue::wake` -> `NativeLane::wake_word`.
        /// Returns the completion, the syscall result and the lane's wakes.
        fn serve_wake(&self) -> (super::FamilyCompletion, u64, u64) {
            self.serve_wake_kind(false)
        }
        fn serve_wake_kind(&self, child_tid: bool) -> (super::FamilyCompletion, u64, u64) {
            use super::*;
            let counters = Counters::new();
            let page = ThreadLifecyclePage::new();
            let controls = core::array::from_fn(|_| ThreadControlSlot::new());
            let mut lane = LifecycleLane {
                contexts: [const { NativeBirthContext::EMPTY }; 2],
                parent: Self::identity(41, 0),
                slot: Self::WAKER,
                maintenance_root: RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(0x1000))
                    .expect("maintenance root"),
                data_start: LIFECYCLE_DATA,
                data_end: LIFECYCLE_DATA + 0x1000,
                wakes: 0,
                births: 0,
                retirements: 0,
            };
            let mut frame = NativeFrame::default();
            let mut xsave = XsaveArea::ZERO;
            #[allow(clippy::panic)]
            fn terminal_failure(
                _: carrick_core_abi::ExecutionBinding,
                cause: carrick_core_abi::NativeRunFailureCause,
            ) -> ! {
                std::panic::panic_any(cause.reason)
            }
            let mut native = NativeLane {
                terminal_failure,
                handoff: None,
                frame: &mut frame,
                xsave: &mut xsave,
                task: &self.task,
                counters: &counters,
                zone: &self.zone,
                lane: &mut lane,
                page: &page,
                controls: &controls,
                // FUTEX_WAKE | FUTEX_PRIVATE_FLAG, one waiter.
                args: [Self::UADDR, 129, 1, 0, 0, 0],
            };
            let completion = if child_tid {
                assert!(LifecycleNative::wake_child_tid(
                    &mut native,
                    EntryMmKey::from_raw(Self::MM),
                    UserVa::new(Self::UADDR),
                ));
                FamilyCompletion::Complete(0)
            } else {
                PendingFamilies::futex(&mut native)
            };
            (completion, native.frame.rax, native.lane.wakes)
        }
    }

    #[test]
    fn cpl0_child_tid_wake_meets_shared_private_waiter() {
        use super::*;
        let key = carrick_personality_linux::sched::MmFutexKey::shared_private(UserVa::new(
            LaneWake::UADDR,
        ))
        .unwrap();
        let fixture = LaneWake::new_key(&[], 1, key.scheduler_address());
        fixture.serve_wake_kind(true);
        assert!(
            matches!(
                fixture.zone.record(fixture.waiter).claim(),
                Claim::Queued { .. }
            ),
            "CPL0 exit must release the shared join waiter"
        );
    }

    /// #1941 x86 parity: the lane's `FUTEX_WAKE_PRIVATE`
    /// (`PendingFamilies::futex` -> `serve_futex` -> `FutexVenue::wake` ->
    /// `wake_word` -> `ZoneTables::wake_placed`) reaches a waiter pinned to a
    /// busy vCPU and finishes in the ring: the waiter is queued on its busy
    /// allowed slot, the reschedule kick is published, nothing forwards.
    #[test]
    fn native_futex_wake_queues_a_waiter_pinned_to_a_busy_cpu_in_ring() {
        use super::*;
        // Slot 1 (CPU 1) runs another thread of the same process, in the
        // guest and not idle; the waiter may run only on CPU 1.
        let busy_slot = SlotId::new(1);
        let fixture = LaneWake::new(&[(busy_slot, 1)], 1 << 1);
        let zone = &fixture.zone;

        let (completion, result, wakes) = fixture.serve_wake();

        assert_eq!(
            completion,
            FamilyCompletion::Complete(1),
            "the wake finishes in the ring, never a host forward"
        );
        assert_eq!(result, 1);
        assert_eq!(wakes, 1);
        assert_eq!(
            zone.record(fixture.waiter).claim(),
            Claim::Queued {
                slot: busy_slot,
                seq: fixture.seq
            },
            "queued on its busy allowed slot"
        );
        assert_eq!(
            zone.counters.el1_sgis.load(Ordering::Relaxed),
            1,
            "the busy slot is sent its reschedule kick"
        );
    }

    /// #1941 x86 parity, no slot at all: the waiter's only allowed CPU has
    /// no slot an executor drives, so no slot may run it and its affinity
    /// excludes the waker's CPU. The lane must still finish the wake in the
    /// ring, and hand the waiter to the host through the carrier's
    /// completion chain, owing the host a boundary (the waker's
    /// pending-host-work doorbell). It used to be queued on the waker's
    /// slot, `misplaced`, where x86 switched it in on the CPU its affinity
    /// excludes (#1961 second review, P0-1).
    #[test]
    fn native_futex_wake_of_a_waiter_no_driven_cpu_may_run_goes_to_the_host() {
        use super::*;
        // Only the waker's slot is driven; the waiter may run only on CPU 1.
        let fixture = LaneWake::new(&[], 1 << 1);
        let zone = &fixture.zone;
        assert!(!fixture.task.linux.has_pending_host_work());

        let (completion, result, wakes) = fixture.serve_wake();

        assert_eq!(
            completion,
            FamilyCompletion::Complete(1),
            "the wake finishes in the ring, never a host forward"
        );
        assert_eq!(result, 1);
        assert_eq!(wakes, 1);
        assert_eq!(
            zone.record(fixture.waiter).claim(),
            Claim::Transferring {
                seq: fixture.seq,
                cancelled: false,
                host_requested: false
            },
            "handed to the host, never queued on the waker's CPU"
        );
        assert_eq!(zone.slot(LaneWake::WAKER).queued(), 0);
        assert_eq!(zone.counters.el1_misplaced.load(Ordering::Relaxed), 0);
        assert!(
            fixture.task.linux.has_pending_host_work(),
            "the handed-back waiter owes the host a boundary"
        );
        zone.take_completion_handbacks(&carrick_sched_core::ShortLockSpin, &mut |_| {});
        assert_eq!(
            zone.place_native_handback(
                zone.record_ref(fixture.waiter),
                &carrick_sched_core::OwedPasses::new()
            ),
            Some(carrick_sched_core::NativePlacement::Held)
        );
        let peer = SlotId::new(1);
        zone.drive(peer, 2, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(
            peer,
            LaneWake::MM,
            Some(1),
            0,
            &carrick_sched_core::OwedPasses::new(),
        );
        assert_eq!(
            zone.record(fixture.waiter).claim(),
            Claim::Queued {
                slot: peer,
                seq: fixture.seq
            }
        );
        assert_eq!(zone.slot(peer).queued(), 1);
    }
}

pub const LIFECYCLE_ZONE: u64 = 0xffff_ffff_b000_0000;
// Sidecars follow progress state. Page-table roots have a separate low-GPA
// reservation; scheduler capacity cannot overwrite these native owners.
pub const LIFECYCLE_STRIDE: u64 = 0x1_0000;
pub const LIFECYCLE_LANE: u64 = LIFECYCLE_ZONE
    + crate::cpl0_scheduler::PROGRESS_SUPERVISOR_BYTES.next_multiple_of(LIFECYCLE_STRIDE);
#[cfg(not(target_os = "none"))]
pub const LIFECYCLE_DATA: u64 = 0x5_0000;

#[repr(C)]
#[derive(Clone)]
pub struct NativeBirthContext {
    pub record: Option<RecordRef>,
    pub frame: NativeFrame,
    pub fs_base: u64,
    pub gs_base: u64,
    pub xsave: XsaveArea,
}
impl NativeBirthContext {
    #[cfg(not(target_os = "none"))]
    pub const EMPTY: Self = Self {
        record: None,
        frame: NativeFrame {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            rbp: 0,
            rbx: 0,
            r9: 0,
            r8: 0,
            r10: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rax: 0,
            rcx: 0,
            r11: 0,
            rsp: 0,
            user_rcx: 0,
            user_r11: 0,
            syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
                carrick_guest_arch::SavedSyscallPc::AfterSyscall,
            ),
        },
        fs_base: 0,
        gs_base: 0,
        xsave: XsaveArea::ZERO,
    };
}

impl carrick_guest_arch::ThreadContext for NativeBirthContext {
    fn thread_pointer(&self, register: carrick_guest_arch::ThreadPointerRegister) -> u64 {
        match register {
            carrick_guest_arch::ThreadPointerRegister::X86(
                carrick_guest_arch::X86ThreadPointerRegister::Fs,
            ) => self.fs_base,
            carrick_guest_arch::ThreadPointerRegister::X86(
                carrick_guest_arch::X86ThreadPointerRegister::Gs,
            ) => self.gs_base,
            _ => 0,
        }
    }

    fn set_thread_pointer(
        &mut self,
        register: carrick_guest_arch::ThreadPointerRegister,
        value: u64,
    ) {
        match register {
            carrick_guest_arch::ThreadPointerRegister::X86(
                carrick_guest_arch::X86ThreadPointerRegister::Fs,
            ) => self.fs_base = value,
            carrick_guest_arch::ThreadPointerRegister::X86(
                carrick_guest_arch::X86ThreadPointerRegister::Gs,
            ) => self.gs_base = value,
            _ => {}
        }
    }
}
#[repr(C)]
pub struct LifecycleLane {
    pub contexts: [NativeBirthContext; 2],
    pub parent: ThreadIdentity,
    pub slot: SlotId,
    pub maintenance_root: RootGpa,
    pub data_start: u64,
    pub data_end: u64,
    pub wakes: u64,
    pub births: u64,
    pub retirements: u64,
}

/// The image owner supplies the terminal transport with its retained custody.
pub type TerminalFailure =
    fn(carrick_core_abi::ExecutionBinding, carrick_core_abi::NativeRunFailureCause) -> !;

pub struct NativeLane<'a> {
    terminal_failure: TerminalFailure,
    handoff: Option<carrick_core_abi::EntryHandoffReceipt>,
    pub frame: &'a mut NativeFrame,
    pub xsave: &'a mut XsaveArea,
    pub task: &'a CurrentTask,
    pub counters: &'a Counters,
    pub zone: &'a ZoneTables,
    pub lane: &'a mut LifecycleLane,
    pub page: &'a ThreadLifecyclePage,
    pub controls: &'a [ThreadControlSlot; 9],
    pub args: [u64; 6],
}
impl NativeLane<'_> {
    #[cfg(any(target_os = "none", test))]
    fn resume_after_child_exit(
        &mut self,
    ) -> Option<carrick_personality_linux::lifecycle::LifecycleOutcome> {
        let progress = self.switch_next()?;
        Some(
            carrick_personality_linux::lifecycle::LifecycleOutcome::Transferred {
                progress,
                result: SyscallResult::new(self.frame.rax as i64),
            },
        )
    }
    /// This lane's CPU as the shared x86 wake mechanics.
    fn wake_cpu(&self) -> WakeCpu<'_> {
        WakeCpu {
            task: self.task,
            waker: self.lane.slot,
        }
    }
    fn current_index(&self) -> usize {
        usize::from(self.task.execution.task.load(Ordering::Acquire) != self.lane.parent.tid)
    }
    fn valid_user_range(&self, start: u64, size: usize) -> bool {
        start >= self.lane.data_start
            && start
                .checked_add(size as u64)
                .is_some_and(|end| end <= self.lane.data_end)
    }
    /// The bounded carrier retains this eagerly backed private RAM aperture.
    /// Shared spellings use the same neutral admission and key rule as the
    /// production process owner; no mapping outside the aperture is admitted.
    fn futex_key(&self, address: UserVa) -> Option<carrick_personality_linux::sched::MmFutexKey> {
        use carrick_personality_linux::sched::{MmFutexKey, MmFutexMapping};
        let shared = FutexCall { args: self.args }
            .shared_private_candidate()
            .is_some();
        if shared && !self.valid_user_range(address.raw(), 4) {
            return None;
        }
        MmFutexKey::for_mapping(
            address,
            if shared {
                MmFutexMapping::SharedPrivate
            } else {
                MmFutexMapping::Private
            },
        )
    }
    /// A futex wake always finishes in the ring (#1941): the bucket lock is
    /// short, and [`ZoneTables::wake_placed`] never refuses an EL1 waker.
    fn wake_word(&mut self, mm: u64, address: u64, mask: u32, limit: u32) {
        let (zone, slot) = (self.zone, self.lane.slot);
        let before = WakerQueue::observe(zone, slot);
        let guard = self.zone.futex_bucket(mm, address);
        let mut effects = WakeEffects::default();
        let count = self.zone.wake_placed(
            &guard,
            mm,
            address,
            mask,
            limit,
            Waker::El1 {
                slot: self.lane.slot,
            },
            &mut [],
            &mut effects,
        );
        drop(guard);
        effects.apply(zone, slot, before, &mut self.wake_cpu());
        self.frame.rax = u64::from(count);
        self.lane.wakes += u64::from(count);
    }
    /// Send the idle-scan passes a lock-taking zone operation owed (#3083)
    /// through this lane's wake venue (its IPI route).
    fn send_owed_passes(&mut self, passes: carrick_sched_core::OwedPasses) {
        let (zone, slot) = (self.zone, self.lane.slot);
        let mut effects = WakeEffects::default();
        passes.fold_into(&mut effects);
        if effects.sgi.iter().any(|word| *word != 0) {
            let before = WakerQueue::observe(zone, slot);
            effects.apply(zone, slot, before, &mut self.wake_cpu());
        }
    }
    fn switch_next(&mut self) -> Option<carrick_core::Served> {
        let switched = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = self.zone.switch_in_full(self.lane.slot, &passes);
            self.send_owed_passes(passes);
            owed
        }?;
        let reference = self.zone.record_ref(switched.record);
        let index = self
            .lane
            .contexts
            .iter()
            .position(|ctx| ctx.record == Some(reference))?;
        let identity = self.zone.record(switched.record).identity();
        let context = self.lane.contexts[index].clone();
        // The word alone never decides (#1405, the x86 half of #1100): a
        // kept word runs as is only with the space's open grant (gate, key,
        // no owed invalidation) and the live CR3 being the grant's root.
        // Otherwise CR3 leaves for the maintenance root before vacancy is
        // published, the install reads the gate again, and the space's
        // root is loaded after it.
        #[cfg(target_os = "none")]
        let plan = {
            let installed = self.zone.installed_space(self.lane.slot);
            // CPL0 installs only published spaces and has no host-installed
            // words, so an unpublished space is refused here, as the
            // install below would refuse it.
            let authority = match self.zone.spaces.kept_authority(identity.mm) {
                carrick_sched_core::KeptAuthority::Open(grant) => {
                    carrick_sched_core::KeptAuthority::Open(carrick_sched_core::KeptGrant {
                        root: grant.root & !0xfff,
                        ..grant
                    })
                }
                _ => carrick_sched_core::KeptAuthority::Refused,
            };
            carrick_sched_core::switch_in_root(
                installed,
                identity.mm,
                lane_live_root().map(|root| root.address().raw()),
                authority,
                self.lane.maintenance_root.address().raw(),
            )
        };
        #[cfg(not(target_os = "none"))]
        let plan = carrick_sched_core::SwitchInRoot::Install {
            leave_live_root: false,
        };
        let keep = plan == carrick_sched_core::SwitchInRoot::Keep;
        #[cfg(target_os = "none")]
        if matches!(
            plan,
            carrick_sched_core::SwitchInRoot::StaleWord
                | carrick_sched_core::SwitchInRoot::Install {
                    leave_live_root: true
                }
        ) {
            use carrick_guest_arch::{AddressContext, ContextGeneration, MmGeneration, MmuBackend};
            let context = AddressContext {
                root: self.lane.maintenance_root,
                mm: MmGeneration::new(core::num::NonZeroU64::MIN),
                generation: ContextGeneration::new(core::num::NonZeroU64::MIN),
            };
            carrick_el1::isa::x86::X86Backend
                .install_context(context)
                .ok()?;
        }
        let grant = if keep {
            None
        } else {
            self.zone.release_space(self.lane.slot);
            Some(self.zone.install_space(self.lane.slot, identity.mm)?)
        };
        #[cfg(target_os = "none")]
        if let Some(grant) = grant {
            use carrick_guest_arch::{
                AddressContext, ContextGeneration, FrameGpa, MmGeneration, MmuBackend, RootGpa,
            };
            let root = RootGpa::page_aligned(FrameGpa::new(grant.ttbr0))?;
            let mm = core::num::NonZeroU64::new(identity.mm)?;
            let generation = core::num::NonZeroU64::new(identity.generation)?;
            carrick_el1::isa::x86::X86Backend
                .install_context(AddressContext {
                    root,
                    mm: MmGeneration::new(mm),
                    generation: ContextGeneration::new(generation),
                })
                .ok()?;
        }
        #[cfg(not(target_os = "none"))]
        let _ = (grant, keep);
        *self.frame = context.frame;
        if let Some(result) = switched.result {
            let slot = u32::try_from(result).ok()?;
            self.frame.rax = WakeRetval::from_slot(slot) as u64;
        }
        self.task
            .execution
            .task
            .store(identity.tid, Ordering::Relaxed);
        self.task
            .mm
            .thread_generation
            .store(identity.serial, Ordering::Relaxed);
        self.task.mm.key.store(identity.mm, Ordering::Relaxed);
        self.task
            .publish_lifecycle(identity.lifecycle_page, identity.control_slot);
        self.task.execution.generation.store(
            carrick_core_abi::SnapshotGeneration::from_raw(identity.generation),
            Ordering::Release,
        );
        *self.xsave = context.xsave.clone();
        #[cfg(target_os = "none")]
        {
            write_tls(NativeTlsRegister::Fs, context.fs_base);
            write_tls(NativeTlsRegister::UserGs, context.gs_base);
        }
        Some(carrick_core::Served::Returned { switched: true })
    }

    pub fn prepare_child_with_register(
        &mut self,
        record: RecordRef,
        context: ChildContext,
        reg: carrick_guest_arch::X86ThreadPointerRegister,
    ) {
        let mut frame = *self.frame;
        frame.rax = context.result.raw() as u64;
        frame.rsp = context.stack.raw();
        #[cfg(target_os = "none")]
        let inherited_fs = read_tls(NativeTlsRegister::Fs);
        #[cfg(not(target_os = "none"))]
        let inherited_fs = self.lane.contexts[self.current_index()].fs_base;
        #[cfg(target_os = "none")]
        let inherited_gs = read_tls(NativeTlsRegister::UserGs);
        #[cfg(not(target_os = "none"))]
        let inherited_gs = self.lane.contexts[self.current_index()].gs_base;
        let xsave = self.xsave.clone();
        let (fs_base, gs_base) = match reg {
            carrick_guest_arch::X86ThreadPointerRegister::Fs => {
                (context.tls.map_or(inherited_fs, UserVa::raw), inherited_gs)
            }
            carrick_guest_arch::X86ThreadPointerRegister::Gs => {
                (inherited_fs, context.tls.map_or(inherited_gs, UserVa::raw))
            }
        };
        self.lane.contexts[1] = NativeBirthContext {
            record: Some(record),
            frame,
            fs_base,
            gs_base,
            xsave,
        };
    }
}
impl UserCopy for NativeLane<'_> {
    fn atomic_load_u32(
        &mut self,
        address: UserVa,
        value: &mut u32,
    ) -> carrick_core::user_copy::CopyOutcome {
        use carrick_core::user_copy::CopyOutcome;
        if address.raw() & 3 != 0 || !self.valid_user_range(address.raw(), 4) {
            return CopyOutcome::Fault;
        }
        // SAFETY: the stopped host retains this aligned, eagerly backed
        // aperture in the exact current MM throughout the native turn.
        *value = unsafe { core::sync::atomic::AtomicU32::from_ptr(address.raw() as *mut u32) }
            .load(Ordering::Acquire);
        CopyOutcome::Done
    }
    fn atomic_compare_exchange_u32(
        &mut self,
        address: UserVa,
        expected: u32,
        desired: u32,
        observed: &mut u32,
    ) -> carrick_core::user_copy::CopyOutcome {
        use carrick_core::user_copy::CopyOutcome;
        if address.raw() & 3 != 0 || !self.valid_user_range(address.raw(), 4) {
            return CopyOutcome::Fault;
        }
        // SAFETY: same exact-MM retained writable aperture as the load.
        let word = unsafe { core::sync::atomic::AtomicU32::from_ptr(address.raw() as *mut u32) };
        *observed =
            match word.compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire) {
                Ok(word) | Err(word) => word,
            };
        CopyOutcome::Done
    }

    fn copy_in(&mut self, dst: &mut [u8], address: UserVa) -> carrick_core::user_copy::CopyOutcome {
        if !self.valid_user_range(address.raw(), dst.len()) {
            return carrick_core::user_copy::CopyOutcome::Fault;
        }
        // SAFETY: stopped-host provisioned user aperture, selected by this
        // exact lane/MM; the current native root retains its private backing.
        unsafe {
            core::ptr::copy_nonoverlapping(address.raw() as *const u8, dst.as_mut_ptr(), dst.len());
        }
        carrick_core::user_copy::CopyOutcome::Done
    }
    fn copy_out(&mut self, address: UserVa, src: &[u8]) -> carrick_core::user_copy::CopyOutcome {
        if !self.valid_user_range(address.raw(), src.len()) {
            return carrick_core::user_copy::CopyOutcome::Fault;
        }
        // SAFETY: same retained writable exact-MM aperture as copy_in; fixture
        // copy buffers are supervisor stack storage and cannot alias it.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), address.raw() as *mut u8, src.len());
        }
        carrick_core::user_copy::CopyOutcome::Done
    }
}
impl<'a> LifecycleNative<'a> for NativeLane<'a> {
    fn wait_guest_copy(
        &mut self,
        _: carrick_core::user_copy::GuestCopyRequest,
    ) -> LifecycleOutcome {
        // This lane's stopped-host aperture is eagerly provisioned. Its copy
        // adapter can return Done or Fault, never a materialization request.
        self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::NativeQuarantined)
    }
    fn finish_signal_output(
        &mut self,
        address: UserVa,
        bytes: Vec<u8>,
        work: bool,
    ) -> LifecycleOutcome {
        let _ = (address, bytes, work);
        // This eagerly provisioned aperture never returns NotYet. A deferred
        // answer here would lose its setup effect if redispatched.
        self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::NativeQuarantined)
    }
    fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
        carrick_guest_arch::GuestIsa::X86_64
    }

    #[track_caller]
    fn fail_lifecycle(&mut self, reason: carrick_core_abi::NativeRunFailureReason) -> ! {
        let cause = reason.at_caller();
        (self.terminal_failure)(
            carrick_core::entry::binding(&self.task.execution, &self.task.mm),
            cause,
        )
    }

    fn arguments(&self) -> [u64; 6] {
        self.args
    }
    fn binding(&self) -> Option<carrick_core_abi::ExecutionBinding> {
        Some(carrick_core::entry::binding(
            &self.task.execution,
            &self.task.mm,
        ))
    }
    fn task_state(&self) -> Option<&'a carrick_personality_linux::abi::entry::LinuxTaskState> {
        Some(&self.task.linux)
    }
    fn thread(&self) -> Option<LifecycleThread<'a>> {
        Some(LifecycleThread {
            page: self.page,
            slot: &self.controls[self.current_index()],
        })
    }
    fn born_slot(
        &self,
        page: &ThreadLifecyclePage,
        entry: EntryRef,
    ) -> Option<&'a ThreadControlSlot> {
        core::ptr::eq(page, self.page)
            .then(|| self.page.pool_control(self.controls, entry.index()))
            .flatten()
    }
    fn record_decline(&self, reason: LifecycleDecline) {
        self.counters.record_lifecycle_decline(reason);
    }
    fn has_scheduler(&self) -> bool {
        true
    }
    fn user_sp(&mut self) -> Option<UserVa> {
        Some(UserVa::new(self.frame.rsp))
    }
    fn affinity(&self) -> Option<u64> {
        Some(1u64 << self.lane.slot.raw())
    }
    fn allocate_record(
        &mut self,
        identity: ThreadIdentity,
    ) -> Result<RecordRef, carrick_sched_core::Exhausted> {
        self.zone
            .alloc_record(identity)
            .map(|id| self.zone.record_ref(id))
    }
    fn free_record(&mut self, record: RecordRef) {
        if self.zone.record(record.id).incarnation() == record.incarnation {
            self.zone.free_record(record.id);
        }
    }
    fn can_prepare_child(&self, stack: UserVa, tls: Option<UserVa>) -> bool {
        child_context_supported(stack, tls)
    }
    fn prepare_child(&mut self, record: RecordRef, context: ChildContext) {
        self.prepare_child_with_register(
            record,
            context,
            carrick_guest_arch::X86ThreadPointerRegister::Fs,
        );
    }
    fn enqueue_born(&mut self, record: RecordRef) -> BornEnqueue {
        let queued = BornEnqueue::from({
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = self
                .zone
                .requeue_preempted(self.lane.slot, record.id, &passes);
            self.send_owed_passes(passes);
            owed
        });
        if queued == BornEnqueue::Queued {
            self.lane.births += 1;
        }
        queued
    }
    fn exit_record(&self) -> Option<ExitRecord> {
        let id = self.zone.slot(self.lane.slot).current()?;
        let rec = self.zone.record(id);
        Some(ExitRecord {
            reference: self.zone.record_ref(id),
            identity: rec.identity(),
            home: self.zone.slot(self.lane.slot).host_record() == Some(id),
            unadopted: rec.is_unadopted_birth(),
            on_cpu: matches!(rec.claim(), Claim::OnCpu { slot, .. } if slot == self.lane.slot),
            needs_host: rec.needs_host(),
            cancelled: rec.is_cancelled(),
            object_operation: rec.has_object_operation(),
        })
    }
    fn wake_child_tid(&mut self, mm: EntryMmKey, address: UserVa) -> bool {
        let Some(key) = carrick_personality_linux::sched::MmFutexKey::shared_private(address)
        else {
            return true;
        };
        self.wake_word(
            mm.raw(),
            key.scheduler_address(),
            carrick_personality_linux::thread::CHILD_TID_WAKE_MASK,
            carrick_personality_linux::thread::CHILD_TID_WAKE_COUNT,
        );
        true
    }
    fn release_current(
        &mut self,
        record: RecordRef,
        retirement: carrick_core::terminal::ZoneRetirement<'_, '_>,
    ) -> bool {
        if self.zone.live(record).is_none() {
            return false;
        }
        self.handoff = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = retirement.retire_current(
                carrick_core::entry::binding(&self.task.execution, &self.task.mm),
                carrick_core_abi::BornInZoneSource {
                    zone: self.zone,
                    slot: self.lane.slot,
                },
                record.id,
                &passes,
            );
            self.send_owed_passes(passes);
            owed
        }
        .ok();
        if self.handoff.is_some() {
            self.lane.retirements += 1;
            true
        } else {
            false
        }
    }
    fn run_next(&mut self, _: SyscallResult) -> (carrick_core::Served, SyscallResult) {
        let served = self.switch_next().unwrap_or(carrick_core::Served::Idle);
        (served, SyscallResult::new(self.frame.rax as i64))
    }
    fn result(&self) -> SyscallResult {
        SyscallResult::new(self.frame.rax as i64)
    }
    fn set_result(&mut self, result: SyscallResult) {
        self.frame.rax = result.raw() as u64;
    }
    #[cfg(target_os = "none")]
    fn process_fork(
        &mut self,
        child_tid: carrick_personality_linux::lifecycle::ProcessForkChildTid,
    ) -> Option<LifecycleOutcome> {
        // This bounded CPL0 fixture has no child-MM copy aperture. Keep its
        // former ENOSYS for TID-bearing clones until that owner can publish
        // the child-only write and wake, instead of reporting false success.
        // Nor can it suspend a vfork parent or place a child stack.
        if child_tid.set
            || child_tid.clear
            || child_tid.stack.is_some()
            || child_tid.parent != carrick_personality_linux::lifecycle::ProcessForkParent::Runs
        {
            return None;
        }
        if !crate::process::process_mode()
            || self.lane.slot.raw() != 0
            || self.task.mm.key.load(Ordering::Acquire) != crate::process::parent_mm()
        {
            return None;
        }
        let refused = || {
            Some(LifecycleOutcome::Returned {
                result: SyscallResult::new(carrick_syscall_abi::LINUX_EAGAIN.guest_retval()),
                work: false,
            })
        };
        if self.lane.contexts[1].record.is_some() {
            return refused();
        }
        let mut child = self.lane.parent;
        child.tid = crate::process::child_pid(child.tid);
        let Some(serial) = child.serial.checked_add(1) else {
            return refused();
        };
        child.serial = serial;
        let Some(generation) = child.generation.checked_add(1) else {
            return refused();
        };
        child.generation = generation;
        child.mm = crate::process::child_mm();
        let Some(control) = child
            .control_slot
            .checked_add(core::mem::size_of::<ThreadControlSlot>() as u64)
        else {
            return refused();
        };
        child.control_slot = control;
        let Some(visible_tid) = u32::try_from(child.tid).ok() else {
            return refused();
        };
        let Some(parent_root) = lane_live_root() else {
            return refused();
        };
        let Some(residency) = crate::process::residency() else {
            return refused();
        };
        let Some(record) = self.zone.alloc_record(child).ok() else {
            return refused();
        };
        let reference = self.zone.record_ref(record);
        // Reserve scheduler capacity before the fork owner changes any MM,
        // COW grant or residency publication. The entry stays closed.
        let Some(index) = self.zone.spaces.publish_closed(
            child.mm,
            crate::process::child_root().address().raw(),
            0,
        ) else {
            self.zone.free_record(record);
            return refused();
        };
        committed(
            crate::process::publish_child_stack(residency, parent_root).then_some(()),
            LifecycleInvariant::ForkBacking,
        );
        let (child_root, publication) = committed(
            crate::process::fork_mm(parent_root),
            LifecycleInvariant::ForkCommit,
        );
        committed(
            (publication.mm_key == self.lane.parent.mm
                && publication.root_gpa == parent_root.address().raw()
                && child_root == crate::process::child_root())
            .then_some(()),
            LifecycleInvariant::ForkPublication,
        );
        self.zone.spaces.open(index);
        self.prepare_child(
            reference,
            ChildContext {
                result: SyscallResult::new(0),
                stack: UserVa::new(self.frame.rsp),
                tls: None,
                visible_tid,
            },
        );
        committed(
            (self.enqueue_born(reference) == BornEnqueue::Queued).then_some(()),
            LifecycleInvariant::BornEnqueue,
        );
        Some(LifecycleOutcome::Returned {
            result: SyscallResult::new(child.tid as i64),
            work: false,
        })
    }
    #[cfg(target_os = "none")]
    fn process_wait4(
        &mut self,
        pid: carrick_personality_linux::lifecycle::ProcessWaitPid,
        status: UserVa,
        options: carrick_syscall_abi::LinuxWaitOptions,
        rusage: UserVa,
    ) -> Option<LifecycleOutcome> {
        use carrick_syscall_abi::LinuxWaitOptions;
        if !crate::process::process_mode()
            || self.task.mm.key.load(Ordering::Acquire) != crate::process::parent_mm()
        {
            return None;
        }
        let returned = |value| {
            Some(LifecycleOutcome::Returned {
                result: SyscallResult::new(value),
                work: false,
            })
        };
        if options.bits() & !LinuxWaitOptions::WAIT4_SUPPORTED.bits() != 0 {
            return returned(carrick_syscall_abi::LINUX_EINVAL.guest_retval()); // EINVAL
        }
        let child_pid = crate::process::child_pid(self.lane.parent.tid);
        if !matches!(i64::from(pid.raw()), -1 | 0) && i64::from(pid.raw()) != child_pid as i64
            || options.contains(LinuxWaitOptions::WCLONE)
                && !options.contains(LinuxWaitOptions::WALL)
            || self.lane.contexts[1].record.is_none()
            || crate::process::child_exit().reaped()
        {
            return returned(carrick_syscall_abi::LINUX_ECHILD.guest_retval()); // ECHILD
        }
        let guard = crate::process::child_exit().lock(self.zone);
        if crate::process::child_exit().reaped() {
            return returned(carrick_syscall_abi::LINUX_ECHILD.guest_retval());
        }
        let code = crate::process::child_exit().exited_status();
        if code.is_none() && options.contains(LinuxWaitOptions::WNOHANG) {
            return returned(0);
        }
        let Some(outputs) = crate::process::prepare_wait_outputs(self, status, rusage) else {
            return returned(carrick_abi::LINUX_EFAULT.guest_retval());
        };
        let wait_result = outputs.result(child_pid);
        if let Some(code) = code {
            let Some(child) = crate::process::child_exit().reap(&guard, code) else {
                return returned(carrick_syscall_abi::LINUX_ECHILD.guest_retval());
            };
            outputs.complete(child);
            return returned(wait_result);
        }
        let Some(pending) = PendingWaitRecord::acquire(self.zone, self.lane.slot, self.lane.parent)
        else {
            return returned(carrick_syscall_abi::LINUX_EAGAIN.guest_retval());
        };
        let record = pending.record;
        let _ = committed(
            u32::try_from(child_pid).ok(),
            LifecycleInvariant::WaitEnrollment,
        );
        let wake_result = committed(
            WakeRetval::from_guest_retval(wait_result),
            LifecycleInvariant::WaitEnrollment,
        );
        let reference = self.zone.record_ref(record);
        let xsave = self.xsave.clone();
        let mut saved_frame = *self.frame;
        saved_frame.rax = wait_result as u64;
        let context = NativeBirthContext {
            record: Some(reference),
            frame: saved_frame,
            fs_base: read_tls(NativeTlsRegister::Fs),
            gs_base: read_tls(NativeTlsRegister::UserGs),
            xsave,
        };
        let Some(start) = carrick_core::entry::prepare_handoff(
            carrick_core::entry::binding(&self.task.execution, &self.task.mm),
            carrick_core_abi::BornInZoneSource {
                zone: self.zone,
                slot: self.lane.slot,
            },
            record,
        ) else {
            return returned(carrick_syscall_abi::LINUX_EAGAIN.guest_retval());
        };
        let seq = self.zone.next_seq(record);
        if guard.enroll(record, seq, wake_result).is_err() {
            return returned(carrick_syscall_abi::LINUX_EAGAIN.guest_retval());
        }
        self.frame.rax = wait_result as u64;
        self.lane.contexts[0] = context;
        crate::process::publish_wait_outputs(outputs);
        let passes = carrick_sched_core::OwedPasses::new();
        self.handoff = Some(committed(
            carrick_core::entry::publish_handoff_park(
                start,
                &guard.bucket,
                carrick_core_abi::EntryRecordGeneration(seq),
                &passes,
            ),
            LifecycleInvariant::WaitPublication,
        ));
        pending.published();
        self.zone.clear_current(self.lane.slot);
        drop(guard);
        self.send_owed_passes(passes);
        let progress = committed(self.switch_next(), LifecycleInvariant::WaitSwitch);
        Some(LifecycleOutcome::Transferred {
            progress,
            result: SyscallResult::new(self.frame.rax as i64),
        })
    }
    #[cfg(target_os = "none")]
    fn process_exit_group(&mut self, status: u8) -> Option<LifecycleOutcome> {
        if !crate::process::process_mode()
            || self.task.mm.key.load(Ordering::Acquire) != crate::process::child_mm()
        {
            return None;
        }
        let before = WakerQueue::observe(self.zone, self.lane.slot);
        let guard = crate::process::child_exit().lock(self.zone);
        committed(
            crate::process::child_exit()
                .publish_exit(&guard, status)
                .then_some(()),
            LifecycleInvariant::ExitPublication,
        );
        let mut effects = WakeEffects::default();
        let count = self.zone.wake_placed(
            &guard.bucket,
            crate::process::parent_mm(),
            CHILD_WAIT_KEY,
            u32::MAX,
            1,
            Waker::El1 {
                slot: self.lane.slot,
            },
            &mut [],
            &mut effects,
        );
        if count != 0 {
            let child = committed(
                crate::process::child_exit().reap(&guard, status),
                LifecycleInvariant::ExitReap,
            );
            crate::process::complete_published_wait_outputs(child);
            self.lane.wakes += u64::from(count);
        }
        drop(guard);
        let (zone, slot) = (self.zone, self.lane.slot);
        effects.apply(zone, slot, before, &mut self.wake_cpu());
        let record = committed(
            self.zone.slot(self.lane.slot).current(),
            LifecycleInvariant::ExitRecord,
        );
        // This bounded fixture's child-exit owner published above. Its sidecar
        // has no host executor claim or saved TaskCpuResidency; pool-member
        // membership and missing-load authority belong to the shared runtime.
        let passes = carrick_sched_core::OwedPasses::new();
        self.handoff = Some(committed(
            carrick_core::entry::retire_current(
                carrick_core::entry::binding(&self.task.execution, &self.task.mm),
                carrick_core_abi::BornInZoneSource {
                    zone: self.zone,
                    slot: self.lane.slot,
                },
                record,
                &passes,
            ),
            LifecycleInvariant::ExitRetirement,
        ));
        self.send_owed_passes(passes);
        self.lane.retirements += 1;
        Some(committed(
            self.resume_after_child_exit(),
            LifecycleInvariant::ExitSwitch,
        ))
    }
}
impl FutexVenue for NativeLane<'_> {
    type Served = carrick_core::Served;
    fn mm(&self) -> Option<carrick_core_abi::ReservationMm> {
        carrick_core_abi::ReservationMm::new(self.task.mm.key.load(Ordering::Acquire))
    }
    fn timed_wait_allowed(&self) -> bool {
        // Timers are leased to the exact record/park sequence through the
        // shared scheduler owner, as on ARM. Only the counter is x86's: the
        // TSC, whose rate CPUID must qualify before a deadline is computed.
        #[cfg(target_os = "none")]
        {
            use carrick_guest_arch::InterruptBackend;
            carrick_el1::isa::x86::X86Backend.frequency().is_ok()
        }
        #[cfg(not(target_os = "none"))]
        false
    }
    fn read_u64(
        &mut self,
        address: carrick_guest_arch::UserVa,
    ) -> Result<u64, carrick_personality_linux::sched::UserReadRefusal> {
        // The same rule as this lane's futex word (`atomic_load_u32`): the
        // retained, eagerly backed aperture is the whole readable range, so
        // anything outside it is EFAULT and nothing is ever "not yet".
        if !self.valid_user_range(address.raw(), 8) {
            return Err(carrick_personality_linux::sched::UserReadRefusal::Fault);
        }
        // SAFETY: checked retained readable aperture in the currently installed MM.
        Ok(unsafe { core::ptr::read_unaligned(address.raw() as *const u64) })
    }
    fn frequency(&self) -> FutexFrequency {
        #[cfg(target_os = "none")]
        {
            use carrick_guest_arch::InterruptBackend;
            if let Ok(frequency) = carrick_el1::isa::x86::X86Backend.frequency() {
                return FutexFrequency::from_hz(frequency.raw().get());
            }
        }
        FutexFrequency::from_hz(1)
    }
    fn now(&self) -> carrick_guest_arch::CounterTick {
        #[cfg(target_os = "none")]
        {
            use carrick_guest_arch::InterruptBackend;
            if let Ok(now) = carrick_el1::isa::x86::X86Backend.counter() {
                return now;
            }
        }
        carrick_guest_arch::CounterTick::new(0)
    }
    fn realtime_offset(&self) -> Option<u64> {
        self.zone.realtime_offset()
    }
    fn invalid(&mut self, result: SyscallResult) -> Option<Self::Served> {
        self.frame.rax = result.raw() as u64;
        Some(carrick_core::Served::Returned { switched: false })
    }
    fn wake(
        &mut self,
        mm: carrick_core_abi::ReservationMm,
        address: carrick_guest_arch::UserVa,
        mask: u32,
        limit: u32,
    ) -> Self::Served {
        let Some(key) = self.futex_key(address) else {
            self.frame.rax = carrick_abi::LINUX_EINVAL.guest_retval() as u64;
            return carrick_core::Served::Returned { switched: false };
        };
        self.wake_word(mm.raw(), key.scheduler_address(), mask, limit);
        carrick_core::Served::Returned { switched: false }
    }
    fn wait(&mut self, wait: FutexWait) -> Option<Self::Served> {
        let key = self.futex_key(wait.address)?;
        // A held bucket is the holder's short section: wait for it, never
        // decline (#3191).
        let guard = self
            .zone
            .futex_bucket(wait.mm.raw(), key.scheduler_address());
        let mut word = 0;
        match UserCopy::atomic_load_u32(self, wait.address, &mut word) {
            carrick_core::user_copy::CopyOutcome::Done => {}
            carrick_core::user_copy::CopyOutcome::Fault => {
                self.frame.rax = carrick_abi::LINUX_EFAULT.guest_retval() as u64;
                return Some(carrick_core::Served::Returned { switched: false });
            }
            carrick_core::user_copy::CopyOutcome::NotYet(_) => {
                // This adapter admits only its retained, eagerly backed aperture.
                self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::NativeQuarantined);
            }
        }
        if word != wait.expected {
            self.frame.rax = wait.mismatch_result.raw() as u64;
            return Some(carrick_core::Served::Returned { switched: false });
        }
        // An expired deadline answers before any park is published.
        if wait.expired_at(self.now()) {
            self.frame.rax = wait.timeout_result.raw() as u64;
            return Some(carrick_core::Served::Returned { switched: false });
        }
        let record = self
            .zone
            .current_or_new(self.lane.slot, self.lane.parent)
            .ok()?;
        let reference = self.zone.record_ref(record);
        #[cfg(target_os = "none")]
        let fs_base = read_tls(NativeTlsRegister::Fs);
        #[cfg(not(target_os = "none"))]
        let fs_base = 0;
        #[cfg(target_os = "none")]
        let gs_base = read_tls(NativeTlsRegister::UserGs);
        #[cfg(not(target_os = "none"))]
        let gs_base = 0;
        let xsave = self.xsave.clone();
        self.lane.contexts[0] = NativeBirthContext {
            record: Some(reference),
            frame: *self.frame,
            fs_base,
            gs_base,
            xsave,
        };
        let start = carrick_core::entry::prepare_handoff(
            carrick_core::entry::binding(&self.task.execution, &self.task.mm),
            carrick_core_abi::BornInZoneSource {
                zone: self.zone,
                slot: self.lane.slot,
            },
            record,
        )?;
        let seq = self.zone.next_seq(record);
        // Reserve the exact record/sequence timer lease, with the timeout
        // answer, before the park is published: wake and expiry then
        // arbitrate on that one park, and the winner releases the lease.
        if wait.deadline.is_some() {
            self.zone
                .arm_timer_result(
                    self.lane.slot,
                    record,
                    seq,
                    carrick_guest_arch::NativeReturnWord(wait.timeout_result.raw() as u64),
                )
                .ok()?;
        }
        let enrollment = carrick_sched_core::FutexEnrollment {
            address: wait.address,
            expected: wait.expected,
            observed: word,
            frame: None,
        };
        if self
            .zone
            .enqueue_observed(
                &guard,
                record,
                seq,
                wait.mm.raw(),
                key.scheduler_address(),
                wait.bitset,
                0,
                Some(enrollment),
            )
            .is_err()
        {
            self.zone.cancel_timer_admission(reference);
            return None;
        }
        self.zone
            .set_deadline(record, wait.deadline.map_or(0, |deadline| deadline.raw()));
        self.handoff = Some({
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_core_abi::EntryRecordGeneration(seq),
                &passes,
            );
            self.send_owed_passes(passes);
            owed
        }?);
        self.zone.clear_current(self.lane.slot);
        drop(guard);
        self.switch_next()
    }
}
impl<'a> PendingFamilies<'a> for NativeLane<'a> {
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
        carrick_personality_linux::crossing::HostCrossingSet::X86
    }
    fn settles_owed_work_at_continuation_boundary(&self) -> bool {
        // The carrier clears earlier work before wait4 dispatch; a completed
        // signal return publishes its work before the guest resumes.
        true
    }
    fn take_handoff_receipt(&mut self) -> Option<carrick_core_abi::EntryHandoffReceipt> {
        self.handoff.take()
    }
    fn original_argument0(&self) -> u64 {
        self.args[0]
    }
    fn install_result(&mut self, result: SyscallResult) {
        self.frame.rax = result.raw() as u64;
    }
    fn binding(&self) -> Option<carrick_core_abi::ExecutionBinding> {
        LifecycleNative::binding(self)
    }
    fn record_source(&self) -> Option<carrick_core_abi::BornInZoneSource<'a>> {
        Some(carrick_core_abi::BornInZoneSource {
            zone: self.zone,
            slot: self.lane.slot,
        })
    }
    fn task_state(&self) -> Option<&carrick_personality_linux::abi::entry::LinuxTaskState> {
        Some(&self.task.linux)
    }
    fn lifecycle_native(&mut self) -> Option<&mut dyn LifecycleNative<'a>> {
        Some(self)
    }
    fn lifecycle_available(&self) -> bool {
        true
    }
    fn entry_counters(&self) -> Option<EntryCounters<'_>> {
        Some(EntryCounters {
            served: &self.counters.served,
            forwarded: &self.counters.forwarded,
        })
    }
    fn futex(&mut self) -> FamilyCompletion {
        let original = self.args[0];
        let call = FutexCall { args: self.args };
        let candidate = call.shared_private_candidate();
        // A shared wake outside the aperture has no key here, and its wake
        // never declines once policy runs, so it is decided first. A shared
        // wait reads and validates its timeout in policy before its key
        // (`wait` declines a word outside the aperture).
        if candidate.is_some() && call.is_wake() && self.futex_key(UserVa::new(original)).is_none()
        {
            return FamilyCompletion::Forward;
        }
        let Some(served) =
            carrick_personality_linux::sched::serve_futex(candidate.unwrap_or(call), self)
        else {
            return FamilyCompletion::Forward;
        };
        carrick_personality_linux::dispatch::transfer_effect(
            &self.task.linux,
            original,
            self.frame.rax as i64,
            served.into(),
        )
    }
}
/// Image acquisition of bounded retained native custody; no Linux routing here.
/// # Safety
/// The carrier must retain initialized aligned lane, zone and metadata storage
/// at these supervisor-only addresses until both fixture vCPUs stop.
pub unsafe fn acquire<'a>(
    frame: &'a mut NativeFrame,
    xsave: &'a mut XsaveArea,
    binding: &CpuBinding,
    task: &'a CurrentTask,
    counters: &'a Counters,
    args: [u64; 6],
    terminal_failure: TerminalFailure,
) -> Option<NativeLane<'a>> {
    let address = binding.scheduler_witness.load(Ordering::Acquire);
    if address != LIFECYCLE_LANE && address != LIFECYCLE_LANE + LIFECYCLE_STRIDE {
        return None;
    }
    let index = (address - LIFECYCLE_LANE) / LIFECYCLE_STRIDE;
    // SAFETY: caller retains these exact supervisor mappings; fixed addresses
    // and stride distinguish the two live process sidecars and control arrays.
    let lane = unsafe { &mut *(address as *mut LifecycleLane) };
    // SAFETY: caller retains the initialized aligned supervisor zone mapping.
    let zone = unsafe { &*(LIFECYCLE_ZONE as *const ZoneTables) };
    // SAFETY: caller retains this exact lane's initialized aligned lifecycle page.
    let page = unsafe {
        &*((carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE + index * 0x4000)
            as *const ThreadLifecyclePage)
    };
    // SAFETY: caller retains this exact lane's initialized aligned control array.
    let controls = unsafe {
        &*((carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE + 0xb000 + index * 0x1000)
            as *const [ThreadControlSlot; 9])
    };
    Some(NativeLane {
        terminal_failure,
        handoff: None,
        frame,
        xsave,
        task,
        counters,
        zone,
        lane,
        page,
        controls,
        args,
    })
}

/// Machine return/TLS qualification only; Linux retains clone flag and errno
/// policy. This bounded native binding uses the existing 48-bit user return
/// convention and refuses unavailable contexts before any shared birth effect.
pub fn child_context_supported(stack: UserVa, tls: Option<UserVa>) -> bool {
    stack.raw() != 0 && stack.raw() < (1u64 << 47) && tls.is_none_or(|tls| tls.raw() < (1u64 << 47))
}
