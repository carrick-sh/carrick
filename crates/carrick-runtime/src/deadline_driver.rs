#![cfg_attr(
    all(
        not(target_os = "macos"),
        not(feature = "carrier-pool-test-control"),
        not(all(
            feature = "platform-linux",
            target_os = "linux",
            target_arch = "aarch64"
        )),
        not(test)
    ),
    expect(
        dead_code,
        reason = "KVM persistent runtime binding follows the shared driver API"
    )
)]

//! Carrier-lifetime deadline delivery, independent of vCPU execution leases.
//!
//! Uses the Condvar/shutdown discipline of #1836's ClockResourceService.
//! Targets supply their own calibrated counter and exact expiry arbitration;
//! this driver neither interprets syscalls nor keeps a second timer inventory.
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use carrick_el1_abi::ZoneTables;
use carrick_guest_arch::CounterTick;
use parking_lot::{Condvar, Mutex};

pub(crate) trait DeadlineTarget: Send + Sync + 'static {
    fn remaining(&self) -> Option<Duration>;
    fn expire(&self);
}

/// Mechanics of the guest counter on which the slot armed its park.
pub(crate) trait GuestCounter: Send + Sync + 'static {
    fn now(&self) -> CounterTick;
    fn until(&self, deadline: CounterTick) -> Duration;
}

/// A persistent carrier pins its published tables until the worker joins.
/// A scoped carrier instead exposes its zone only while scheduling is enabled.
struct MappedZone {
    zone: &'static ZoneTables,
    _mapping: Box<dyn Send + Sync>,
}

pub(crate) struct NativeParks<C> {
    clock: C,
    mapped: Option<MappedZone>,
}

impl<C: GuestCounter> NativeParks<C> {
    pub(crate) fn current(clock: C) -> Self {
        Self {
            clock,
            mapped: None,
        }
    }

    fn zone(&self) -> Option<&ZoneTables> {
        match &self.mapped {
            Some(mapped) => Some(mapped.zone),
            None => carrick_kernel::el1_zone::zone(),
        }
    }
}

impl<C: GuestCounter> DeadlineTarget for NativeParks<C> {
    fn remaining(&self) -> Option<Duration> {
        let park = self.zone()?.native_timed_park()?;
        Some(self.clock.until(park.deadline))
    }

    fn expire(&self) {
        if let Some(zone) = self.zone() {
            carrick_kernel::el1_zone::expire_native_timers(zone, self.clock.now());
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
mod hosted {
    use super::{CounterTick, Duration, GuestCounter, MappedZone, NativeParks, ZoneTables};
    use carrick_host::clock::{TickScale, monotonic_ticks, tick_scale};
    use std::num::NonZeroU32;

    pub(crate) struct HostCounter {
        numer: NonZeroU32,
        denom: NonZeroU32,
    }

    impl HostCounter {
        pub(super) fn new(scale: TickScale) -> Option<Self> {
            Some(Self {
                numer: NonZeroU32::new(scale.numer)?,
                denom: NonZeroU32::new(scale.denom)?,
            })
        }

        pub(super) fn duration(&self, ticks: u64) -> Duration {
            // A sub-nanosecond residual must sleep, not spin on the index.
            let ns = (u128::from(ticks) * u128::from(self.numer.get()))
                .div_ceil(u128::from(self.denom.get()));
            Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
        }
    }

    impl GuestCounter for HostCounter {
        fn now(&self) -> CounterTick {
            CounterTick::new(monotonic_ticks())
        }

        fn until(&self, deadline: CounterTick) -> Duration {
            self.duration(deadline.raw().saturating_sub(self.now().raw()))
        }
    }

    impl NativeParks<HostCounter> {
        /// Validate the host timebase before an executor can transfer a park.
        pub(crate) fn hosted(
            zone: &'static ZoneTables,
            mapping: Box<dyn Send + Sync>,
        ) -> Option<Self> {
            Some(Self {
                mapped: Some(MappedZone {
                    zone,
                    _mapping: mapping,
                }),
                ..Self::current(HostCounter::new(tick_scale()?)?)
            })
        }
    }
}

#[derive(Default)]
struct State {
    shutdown: bool,
}
#[derive(Default)]
pub(crate) struct Doorbell {
    state: Mutex<State>,
    changed: Condvar,
}
impl Doorbell {
    pub(crate) fn notify(&self) {
        let _guard = self.state.lock();
        self.changed.notify_one();
    }
}

pub(crate) struct DeadlineDriver {
    doorbell: Arc<Doorbell>,
    worker: Option<JoinHandle<()>>,
}
impl DeadlineDriver {
    pub(crate) fn start(target: Arc<dyn DeadlineTarget>) -> std::io::Result<Self> {
        let doorbell = Arc::new(Doorbell::default());
        let thread_doorbell = Arc::clone(&doorbell);
        let worker = std::thread::Builder::new()
            .name("carrier-deadlines".into())
            .spawn(move || {
                let mut state = thread_doorbell.state.lock();
                loop {
                    if state.shutdown {
                        break;
                    }
                    match target.remaining() {
                        Some(remaining) if remaining.is_zero() => {
                            drop(state);
                            target.expire();
                            state = thread_doorbell.state.lock();
                        }
                        Some(remaining) => {
                            thread_doorbell.changed.wait_for(&mut state, remaining);
                        }
                        None => thread_doorbell.changed.wait(&mut state),
                    }
                }
            })?;
        Ok(Self {
            doorbell,
            worker: Some(worker),
        })
    }
    pub(crate) fn notifier(&self) -> Arc<dyn Fn() + Send + Sync> {
        let doorbell = Arc::clone(&self.doorbell);
        Arc::new(move || doorbell.notify())
    }
}
impl DeadlineDriver {
    /// Teardown reports a failed worker through the run's existing error owner.
    /// The join still precedes release of the callback's mapping custody.
    pub(crate) fn shutdown(mut self) -> std::io::Result<()> {
        self.stop()
    }
    fn stop(&mut self) -> std::io::Result<()> {
        {
            let mut state = self.doorbell.state.lock();
            state.shutdown = true;
            self.doorbell.changed.notify_one();
        }
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| std::io::Error::other("carrier deadline worker panicked"))?;
        }
        Ok(())
    }
}
impl Drop for DeadlineDriver {
    fn drop(&mut self) {
        // Error/implicit teardown must join too. Normal carrier shutdown uses
        // the fallible method above and propagates its result to RuntimeError.
        let _ = self.stop();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::hosted::HostCounter;
    use super::*;
    use carrick_sched_core::{
        Claim, Handback, RecordRef, ShortLockSpin, SlotId, ThreadIdentity, ZoneTables,
    };
    use std::sync::mpsc;
    use std::time::Instant;

    struct NativeTarget {
        zone: Box<ZoneTables>,
        origin: Instant,
        completed: mpsc::SyncSender<RecordRef>,
        waiting: mpsc::SyncSender<()>,
    }
    impl DeadlineTarget for NativeTarget {
        fn remaining(&self) -> Option<Duration> {
            let park = self.zone.native_timed_park();
            if park.is_none() {
                let _ = self.waiting.try_send(());
            }
            park.map(|park| {
                Duration::from_nanos(park.deadline.raw()).saturating_sub(self.origin.elapsed())
            })
        }
        fn expire(&self) {
            let now = u64::try_from(self.origin.elapsed().as_nanos()).unwrap();
            while let Some(record) = self.zone.expire_native_timer(
                carrick_guest_arch::CounterTick::new(now),
                &ShortLockSpin,
                &|owned| {
                    let _ = owned.into_parts();
                },
            ) {
                self.completed.send(record).unwrap();
            }
        }
    }

    fn park<C: Copy + Send + Sync + zerocopy::FromZeros>(
        zone: &ZoneTables<C>,
        slot: SlotId,
        tid: u64,
        deadline: u64,
        result: u64,
    ) -> RecordRef {
        let record = zone
            .alloc_record(ThreadIdentity {
                tid,
                serial: tid,
                mm: 1,
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let exact = zone.record_ref(record);
        assert!(zone.mark_native_owned(record));
        let seq = zone.next_seq(record);
        zone.arm_timer_result(
            slot,
            record,
            seq,
            carrick_guest_arch::NativeReturnWord(result),
        )
        .unwrap();
        let guard = zone
            .lock(
                ZoneTables::<C>::bucket_of_with_context(1, 0x4400),
                &ShortLockSpin,
            )
            .unwrap();
        zone.enqueue(&guard, record, seq, 1, 0x4400, u32::MAX, 0)
            .unwrap();
        zone.set_deadline(record, deadline);
        zone.publish_park(record, seq);
        drop(guard);
        zone.leave_guest(slot, &ShortLockSpin, &carrick_sched_core::OwedPasses::new());
        exact
    }

    // Exercise the same admission and handback as a departing guest slot.
    fn hand_back(zone: &carrick_el1_abi::ZoneTables, tid: u64, deadline: u64) -> RecordRef {
        let slot = SlotId::new(0);
        let exact = park(zone, slot, tid, deadline, 0xaced_8765_4321_0000 | tid);
        carrick_kernel::el1_zone::hand_back_foreign_timer(slot);
        assert_eq!(zone.native_timed_park().unwrap().record, exact);
        exact
    }

    /// The two real clocks advance during the test. Enclose their reading
    /// between two independent samples, with no scheduler latency budget.
    pub(crate) fn check_native_clock(
        target: &impl DeadlineTarget,
        now: u64,
        until: impl Fn(u64) -> Duration,
    ) {
        let zone = carrick_kernel::el1_zone::zone().unwrap();
        assert_eq!(target.remaining(), None);
        let future = now + (1 << 48);
        let later = hand_back(zone, 41, future);
        let upper = until(future);
        let remaining = target.remaining().expect("handed-back timer");
        let lower = until(future);
        assert!(
            !remaining.is_zero() && (lower..=upper).contains(&remaining),
            "wrong clock duration: {remaining:?} outside {lower:?}..={upper:?}"
        );
        target.expire();
        assert_eq!(zone.native_timed_park().unwrap().record, later);

        let due = hand_back(zone, 42, now);
        assert_eq!(target.remaining(), Some(Duration::ZERO));
        target.expire();
        let rec = zone.live(due).unwrap();
        assert_eq!(
            rec.result(),
            0xaced_8765_4321_002a,
            "due park was not delivered"
        );
        assert_eq!(rec.entry_count(), 0);
        assert_eq!(zone.timer_node_count(), 1);
        assert_eq!(zone.native_timed_park().unwrap().record, later);
        assert!(matches!(
            zone.live(later).unwrap().claim(),
            Claim::Parked { .. }
        ));
    }

    fn with_region(run: impl FnOnce(&'static carrick_el1_abi::ZoneTables)) {
        let region = carrick_test_support::TestEl1Region::zeroed();
        let lease = carrick_test_support::HostGlobalsLease::acquire();
        let _published = lease.publish_el1_region(region.as_ptr());
        let zone = carrick_el1_abi::zone_tables().unwrap();
        crate::host_globals_tests::with_shared_test_zone(lease.share(), zone, || run(zone));
    }

    #[test]
    fn hosted_native_deadline_uses_monotonic_ticks_and_retains_mapping() {
        with_region(|zone| {
            let mapping = Arc::new(());
            let weak = Arc::downgrade(&mapping);
            let target = NativeParks::hosted(zone, Box::new(mapping)).unwrap();
            assert!(weak.upgrade().is_some(), "lost mapping custody");
            let scale = carrick_host::clock::tick_scale().unwrap();
            check_native_clock(
                &target,
                carrick_host::clock::monotonic_ticks(),
                |deadline| {
                    let ticks = deadline.saturating_sub(carrick_host::clock::monotonic_ticks());
                    let ns = (u128::from(ticks) * u128::from(scale.numer))
                        .div_ceil(u128::from(scale.denom));
                    Duration::from_nanos(ns.try_into().unwrap())
                },
            );
            drop(target);
            assert!(weak.upgrade().is_none());
        });
    }

    #[test]
    fn native_deadline_expires_at_the_first_due_tick() {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct Clock(Arc<AtomicU64>, HostCounter);
        impl GuestCounter for Clock {
            fn now(&self) -> CounterTick {
                CounterTick::new(self.0.load(Ordering::Relaxed))
            }
            fn until(&self, deadline: CounterTick) -> Duration {
                self.1
                    .duration(deadline.raw().saturating_sub(self.now().raw()))
            }
        }
        with_region(|zone| {
            let deadline = 0x8123_4567_89ab_cdef;
            let tick = Arc::new(AtomicU64::new(deadline - 1));
            let scale = carrick_host::clock::TickScale { numer: 2, denom: 3 };
            let target =
                NativeParks::current(Clock(tick.clone(), HostCounter::new(scale).unwrap()));
            let record = hand_back(zone, 43, deadline);
            let before = zone.native_timed_park();
            assert_eq!(
                target.remaining(),
                Some(Duration::from_nanos(1)),
                "fractional tick must sleep"
            );
            target.expire();
            assert_eq!(zone.native_timed_park(), before, "early expiry");
            tick.store(deadline, Ordering::Relaxed);
            assert_eq!(target.remaining(), Some(Duration::ZERO));
            target.expire();
            assert_eq!(
                zone.live(record).unwrap().result(),
                0xaced_8765_4321_002b,
                "missed exact tick"
            );
            assert_eq!(target.remaining(), None);
            assert_eq!(zone.timer_node_count(), 0);
        });
    }

    /// CPL0 borrows the same heap while the boot CPU is away. An eligible
    /// peer adopts the park before its guest timer check (#3563).
    #[test]
    fn cpl0_native_deadline_survives_adoption_at_the_same_tick() {
        use carrick_sched_core::{OwedPasses, ParkedContextWords, WakeEffects};
        // SAFETY: all-zero is the initial CPL0 zone representation.
        let zone = unsafe {
            carrick_test_support::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let slot = SlotId::new(0);
        let peer = SlotId::new(1);
        let passes = OwedPasses::new();
        for (seat, cpu) in [(slot, 1), (peer, 0)] {
            zone.drive(seat, u64::from(cpu) + 1, &passes);
            zone.publish_slot(seat, 1, Some(cpu), 0, &passes);
            zone.enter_guest(seat);
        }
        let deadline = 0x8123_4567_89ab_cdef;
        let result = 0xfedc_ba98_0000_0001;
        let exact = park(&zone, slot, 44, deadline, result);
        assert_eq!(zone.lend_slot_timers(slot), 1);
        assert!(!zone.native_timer_due(CounterTick::new(deadline - 1)));
        assert!(zone.native_timer_due(CounterTick::new(deadline)));
        assert_eq!(zone.adopt_carrier_deadlines(peer), 1);
        assert_eq!(zone.native_timed_park(), None);
        assert_eq!(zone.timer_owner(peer).unwrap().record, exact);
        let expire = |now| {
            zone.expire_timer_and_rearm(
                peer,
                now,
                result,
                1,
                &|_| unreachable!(),
                &passes,
                &mut WakeEffects::default(),
            )
        };
        assert_eq!(
            expire(deadline - 1),
            Some(deadline),
            "lost adopted deadline"
        );
        assert!(matches!(
            zone.live(exact).unwrap().claim(),
            Claim::Parked { .. }
        ));
        assert_eq!(expire(deadline), None, "late guest expiry");
        let rec = zone.live(exact).unwrap();
        assert_eq!(rec.result(), result);
        assert!(matches!(rec.claim(), Claim::Queued { slot, .. } if slot == peer));
        assert_eq!(zone.timer_node_count(), 0);
    }

    /// Uses the real indexed timer and futex enrollment, with no live vCPU,
    /// and requires the Condvar worker itself to deliver the original expiry.
    #[test]
    fn driver_delivers_native_park_with_no_slots_and_joins_before_zone_drop() {
        // SAFETY: the typed allocation meets ZoneTables alignment, and all
        // zero is the valid initial shared ABI representation.
        let zone = unsafe { Box::<ZoneTables>::new_zeroed().assume_init() };
        let slot = SlotId::new(0);
        let origin = Instant::now();
        let deadline = 100_000_000;
        let exact = park(&zone, slot, 1, deadline, 0xface);
        let record = exact.id;
        let (tx, rx) = mpsc::sync_channel(1);
        let (waiting_tx, waiting_rx) = mpsc::sync_channel(1);
        let target = Arc::new(NativeTarget {
            zone,
            origin,
            completed: tx,
            waiting: waiting_tx,
        });
        let driver = DeadlineDriver::start(target.clone()).unwrap();
        waiting_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(target.zone.take_foreign_timer(slot).unwrap().native);
        assert!(target.zone.reset_slot(slot));
        driver.notifier()();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), exact);
        assert!(origin.elapsed() >= Duration::from_nanos(deadline));
        driver.shutdown().unwrap();
        assert!(matches!(
            target.zone.record(record).claim(),
            Claim::Host { .. }
        ));
        assert!(target.zone.record(record).needs_native_handback());
        assert_eq!(target.zone.record(record).result(), 0xface);
        assert_eq!(target.zone.record(record).entry_count(), 0);
        assert_eq!(target.zone.timer_node_count(), 0);
        assert!(rx.try_recv().is_err());
        target.zone.free_record(record);
        assert!(target.zone.live(exact).is_none());
        assert_ne!(
            target.zone.record(record).handback(),
            Some(Handback::Control)
        );
    }
    #[test]
    fn shutdown_joins_an_admitted_callback_before_releasing_target() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Target {
            done: AtomicBool,
            entered: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl DeadlineTarget for Target {
            fn remaining(&self) -> Option<Duration> {
                (!self.done.load(Ordering::Acquire)).then_some(Duration::ZERO)
            }
            fn expire(&self) {
                self.done.store(true, Ordering::Release);
                self.entered.send(()).unwrap();
                self.release
                    .lock()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
        }
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let driver = DeadlineDriver::start(Arc::new(Target {
            done: AtomicBool::new(false),
            entered: entered_tx,
            release: Mutex::new(release_rx),
        }))
        .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (joined_tx, joined_rx) = mpsc::sync_channel(1);
        std::thread::scope(|scope| {
            scope.spawn(move || {
                driver.shutdown().unwrap();
                joined_tx.send(()).unwrap();
            });
            assert!(joined_rx.try_recv().is_err());
            release_tx.send(()).unwrap();
            joined_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });
    }
    #[test]
    #[allow(clippy::panic)]
    fn worker_failure_is_reported_by_carrier_shutdown() {
        struct BrokenTarget(mpsc::SyncSender<()>);
        impl DeadlineTarget for BrokenTarget {
            fn remaining(&self) -> Option<Duration> {
                Some(Duration::ZERO)
            }
            fn expire(&self) {
                self.0.send(()).unwrap();
                panic!("intentional deadline callback failure");
            }
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let driver = DeadlineDriver::start(Arc::new(BrokenTarget(tx))).unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(driver.shutdown().is_err());
    }
}
