//! The guest-timer seam between the backend-neutral dispatcher and the
//! execution backend that fires `setitimer`/`alarm` expiries and supplies
//! delivery for `timer_settime` expiries.
//!
//! The neutral slot/spec/remaining bookkeeping is `carrick-timer-core`'s and
//! is shared verbatim by every lane; what differs per lane is how an armed
//! interval-timer slot becomes a delivered signal (the HVF kqueue
//! `EVFILT_TIMER` pump, or a wall-clock fallback thread that publishes and
//! kicks). POSIX timer identity, arm state, and timing instead live in the
//! carrier kernel's `PosixTimerTable`; the bridge exposes only the bound
//! [`TimerDelivery`] used when that table's owner fires.
//!
//! The interval-timer methods keep the argument and return types of the free
//! functions they replaced (`carrick_timer_core::itimer` and the lane's
//! `spawn_fallback_timer` glue).
//!
//! This crate holds ONE implementation over the neutral registry,
//! [`TimerCoreBridge`], generic over the lane's [`TimerFiring`] — the only
//! part that differs between lanes — and two firings:
//!
//! - [`KickerTimerFiring`] ([`KickerGuestTimers`]), the kick+futex lanes (KVM,
//!   bhyve, NVMM, native BSD): no signal-pump kqueue, so a fallback timer
//!   THREAD sleeps to the deadline and then publishes the process-directed
//!   signal into the neutral pending store and kicks every vCPU. It replaces
//!   the runtime's former inline Linux `timer_delivery` / `itimer` /
//!   `posix_timer` modules. The kicker is process-global, registered once by
//!   the run loop ([`register_kicker`](crate::guest_timer_bridge::register_kicker))
//!   exactly as before.
//! - `NullTimerFiring` (`NullGuestTimerBridge`, feature `test-support`, so
//!   not linkable from a product docs build): fires nothing — no thread, no
//!   publication, no backend delivery.
//!
//! The registered [`TimerDelivery`] backend
//! ([`register_delivery`](crate::guest_timer_bridge::register_delivery) /
//! [`delivery`](crate::guest_timer_bridge::delivery)) is the process-global
//! seam EVERY lane's bridge reads, HVF included.

use std::marker::PhantomData;
use std::sync::{Arc, Mutex, OnceLock};

use carrick_timer_core::TimerSpecNs;

use crate::{ThreadId, TimerDelivery, VcpuRegistry};

/// The backend's timer registry and firing mechanism as the dispatcher
/// consumes them. `which` is the interval-timer slot (`ITIMER_REAL` /
/// `ITIMER_VIRTUAL` / `ITIMER_PROF` as `usize`); `id` a POSIX timer id.
pub trait GuestTimerBridge: Send + Sync {
    /// Write the neutral interval-timer slot for `which` and return the arm
    /// generation the fallback thread checks.
    fn itimer_arm(&self, which: usize, spec: TimerSpecNs, needs_periodic: bool) -> u64;

    /// Clear the interval-timer slot for `which` (bumps the generation so an
    /// in-flight fallback thread retires).
    fn itimer_disarm(&self, which: usize);

    /// The Linux signum interval timer `which` delivers.
    fn itimer_signum_for(&self, which: usize) -> i32;

    /// Spawn the wall-clock fallback thread for `which` when the backend's
    /// [`TimerDelivery`] does not own delivery (no pump kqueue yet, or no
    /// backend registered).
    fn itimer_spawn_fallback_timer(&self, which: usize, generation: u64, spec: TimerSpecNs);

    /// Publish a PROCESS-directed `signum` and wake the guest so an unblocked
    /// thread delivers it — the path an asynchronous host-side producer (a
    /// timer thread, an `RLIMIT_CPU` watchdog) uses.
    fn deliver(&self, signum: i32);

    /// The backend [`TimerDelivery`] the run loop registered, or `None` if no
    /// run loop has registered one (a unit test exercising the dispatcher
    /// without a backing run loop).
    fn delivery(&self) -> Option<Arc<dyn TimerDelivery>>;
}

impl std::fmt::Debug for dyn GuestTimerBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GuestTimerBridge")
    }
}

// ---------------------------------------------------------------------------
// The kick+futex lanes' process-global delivery state (moved verbatim from the
// runtime's inline Linux `timer_delivery` module).
// ---------------------------------------------------------------------------

struct Delivery {
    kicker: Arc<dyn VcpuRegistry>,
    /// Nudges the carrier's futex waiters so a parked thread re-checks pending
    /// after the publish + kick (the container-scoped futex notify on the
    /// runtime's `carrick-thread` table, supplied by the carrier because this
    /// crate sits below it).
    wake: Box<dyn Fn() + Send + Sync>,
    // Wall-clock interval/POSIX timer signals (SIGALRM/SIGVTALRM/SIGPROF) are
    // PROCESS-directed: Linux delivers them to the thread group, runnable by
    // any thread that does not block the signal. `main_tid` is retained only
    // as the kick target for the legacy single-threaded path; `deliver` now
    // publishes into the SHARED process-directed mask and kicks ALL vCPUs so
    // a blocked-main / multi-thread guest still gets the timer (matching the
    // dispatcher's process-directed routing).
    #[allow(dead_code)]
    main_tid: ThreadId,
}

fn cell() -> &'static Mutex<Option<Delivery>> {
    static C: OnceLock<Mutex<Option<Delivery>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

fn lock() -> std::sync::MutexGuard<'static, Option<Delivery>> {
    cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Install the kicker + target tid + futex wake for the kick+futex lanes'
/// wall-clock `deliver`. Called once at run-loop startup.
pub fn register_kicker(
    kicker: Arc<dyn VcpuRegistry>,
    main_tid: ThreadId,
    wake: Box<dyn Fn() + Send + Sync>,
) {
    *crate::guest_timer_bridge::lock() = Some(Delivery {
        kicker,
        wake,
        main_tid,
    });
}

/// Publish a PROCESS-directed timer `signum` into the shared process-directed
/// pending mask and kick EVERY vCPU so any unblocked thread re-checks pending
/// at its safe point and delivers (a blocked main thread does not drop the
/// timer). No-op if no run loop has registered (e.g. a unit test exercising
/// arm/disarm only).
pub fn deliver(signum: i32) {
    if let Some(d) = crate::guest_timer_bridge::lock().as_ref() {
        carrick_signal_linux::publish_process_timer_signal(signum, None);
        d.kicker.kick_all();
        (d.wake)();
    }
}

// The process-global `TimerDelivery` backend handle: the one seam every lane's
// bridge reads (`GuestTimerBridge::delivery`), extended from the kicker
// registration above so the dispatch arm can reach the backend's arm/disarm
// without a run-loop reference. The run-loop startup registers the concrete
// backend (HVF `HvfTimerDelivery`, KVM `KvmTimerDelivery`, ...).
static DELIVERY: OnceLock<Arc<dyn TimerDelivery>> = OnceLock::new();

/// Install the backend [`TimerDelivery`]. Called once at run-loop startup
/// (the kick+futex lanes register their kicker at the same site). Subsequent
/// calls are ignored.
pub fn register_delivery(delivery: Arc<dyn TimerDelivery>) {
    let _ = DELIVERY.set(delivery);
}

/// The registered backend [`TimerDelivery`], or `None` if no run loop has
/// registered one. Every real run-loop entry registers a backend before the
/// dispatcher can run a `setitimer`/`timer_settime`, so the `None` arm only
/// matters for a unit test exercising the dispatcher without a backing run
/// loop, where the dispatch arm falls back to the shared wall-clock timer
/// thread.
pub fn delivery() -> Option<Arc<dyn TimerDelivery>> {
    DELIVERY.get().map(Arc::clone)
}

/// The firing half of a [`TimerCoreBridge`]: how a slot the neutral
/// `carrick-timer-core` registry just armed becomes a delivered guest signal
/// on this lane. Static methods, like
/// [`HostSignalGlue`](carrick_signal_linux::HostSignalGlue): the lane is a
/// type, not a value.
pub trait TimerFiring: 'static {
    /// Start the fallback thread for interval timer `which` at arm
    /// `generation`, used when the backend's [`TimerDelivery`] does not own
    /// delivery.
    fn spawn_itimer_fallback(which: usize, generation: u64, spec: TimerSpecNs);

    /// Publish a PROCESS-directed `signum` from a host-side producer and wake
    /// the guest so an unblocked thread delivers it.
    fn deliver(signum: i32);

    /// The backend [`TimerDelivery`] the run loop registered, if any.
    fn delivery() -> Option<Arc<dyn TimerDelivery>>;

    /// Read the current guest CPU runtime in nanoseconds, if supported by the
    /// lane. A CPU itimer arms its due point against this, so a firing that
    /// delivers CPU timers must return its real clock.
    fn sample_cpu_now() -> Option<u64>;

    /// Read the active guest vCPU count, if supported by the lane.
    fn active_vcpus() -> u64;
}

/// A [`GuestTimerBridge`] over the neutral `carrick-timer-core` registry —
/// the slot/spec/remaining/overrun bookkeeping every lane shares verbatim —
/// with the lane's [`TimerFiring`] supplying the only part that differs. One
/// body; the lanes are instantiations.
pub struct TimerCoreBridge<F: TimerFiring>(PhantomData<fn() -> F>);

impl<F: TimerFiring> TimerCoreBridge<F> {
    /// The bridge over firing `F`; `const` so a lane can hold one in a `static`.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<F: TimerFiring> Default for TimerCoreBridge<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: TimerFiring> std::fmt::Debug for TimerCoreBridge<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TimerCoreBridge")
    }
}

impl<F: TimerFiring> GuestTimerBridge for TimerCoreBridge<F> {
    fn itimer_arm(&self, which: usize, spec: TimerSpecNs, needs_periodic: bool) -> u64 {
        let cpu_now = if carrick_timer_core::itimer::is_cpu_timer(which) {
            F::sample_cpu_now().unwrap_or(0)
        } else {
            0
        };
        carrick_timer_core::itimer::arm_with_cpu_now(which, spec, needs_periodic, cpu_now)
    }

    fn itimer_disarm(&self, which: usize) {
        carrick_timer_core::itimer::disarm(which);
    }

    fn itimer_signum_for(&self, which: usize) -> i32 {
        itimer_signum_for(which)
    }

    fn itimer_spawn_fallback_timer(&self, which: usize, generation: u64, spec: TimerSpecNs) {
        F::spawn_itimer_fallback(which, generation, spec);
    }

    fn deliver(&self, signum: i32) {
        F::deliver(signum);
    }

    fn delivery(&self) -> Option<Arc<dyn TimerDelivery>> {
        F::delivery()
    }
}

/// Linux signal number delivered when `which`'s timer expires.
#[inline]
pub fn itimer_signum_for(which: usize) -> i32 {
    match which {
        1 => carrick_abi::LINUX_SIGVTALRM,
        2 => carrick_abi::LINUX_SIGPROF,
        _ => carrick_abi::LINUX_SIGALRM,
    }
}

/// Linux per-thread CPU clock: `CLOCK_THREAD_CPUTIME_ID` or dynamic per-thread CPU clock.
#[inline]
pub fn is_thread_cpu_clock(clock_id: i32) -> bool {
    clock_id == (carrick_abi::LINUX_CLOCK_THREAD_CPUTIME_ID as i32)
        || (clock_id < 0 && (clock_id & 4) != 0)
}

/// Linux per-process CPU clock: `CLOCK_PROCESS_CPUTIME_ID` or dynamic per-process CPU clock.
#[inline]
pub fn is_process_cpu_clock(clock_id: i32) -> bool {
    clock_id == (carrick_abi::LINUX_CLOCK_PROCESS_CPUTIME_ID as i32)
        || (clock_id < 0 && (clock_id & 4) == 0)
}

/// The kick+futex lanes' [`TimerFiring`]: a helper thread per armed timer that
/// runs the shared timer-core timing loop and delivers each expiry through
/// the process-global [`deliver`] (publish the process-directed signal + kick
/// every vCPU + nudge the futex waiters).
#[derive(Debug, Default, Clone, Copy)]
pub struct KickerTimerFiring;

impl TimerFiring for KickerTimerFiring {
    /// Spawn the fallback timer thread for `which`. The timing-loop body is
    /// shared (`timer_delivery::run_fallback`); the per-fire action delivers
    /// via [`deliver`]. For wall-time `ITIMER_REAL` the shared loop sleeps to
    /// the deadline; for CPU-time `ITIMER_VIRTUAL`/`ITIMER_PROF` it polls the
    /// gated CPU expiry decision against the guest CPU total the shared
    /// engines commit (`timer_delivery::GuestCpuSampler`) -- so CPU itimers
    /// fire off real guest CPU time and never while the guest is idle. At most
    /// one thread per `which` is live -- a disarm/re-arm bumps the generation
    /// so the old thread exits.
    fn spawn_itimer_fallback(which: usize, generation: u64, spec: TimerSpecNs) {
        let signum = itimer_signum_for(which);
        let _ = std::thread::Builder::new()
            .name(format!("carrick-itimer-{which}"))
            .spawn(move || {
                crate::timer_delivery::run_fallback(
                    which,
                    generation,
                    spec,
                    &crate::timer_delivery::GuestCpuSampler,
                    || {
                        deliver(signum);
                    },
                );
            });
    }

    fn deliver(signum: i32) {
        deliver(signum);
    }

    fn delivery() -> Option<Arc<dyn TimerDelivery>> {
        delivery()
    }

    fn sample_cpu_now() -> Option<u64> {
        use carrick_timer_core::CpuSampler;
        Some(crate::timer_delivery::GuestCpuSampler.total_cpu_ns())
    }

    fn active_vcpus() -> u64 {
        use carrick_timer_core::CpuSampler;
        crate::timer_delivery::GuestCpuSampler.active_vcpus()
    }
}

/// The shared [`GuestTimerBridge`] of every kick+futex lane. See the module
/// docs; the process-global kicker/delivery registration is
/// [`register_kicker`] / [`register_delivery`].
pub type KickerGuestTimers = TimerCoreBridge<KickerTimerFiring>;

/// The [`TimerFiring`] of a lane with nothing behind the registry: an armed
/// timer never fires (no thread, no publication), `deliver` publishes nothing
/// and no backend delivery is registered (`delivery()` is `None`, so the
/// dispatch arm takes its fallback path exactly as a backing-loop-less unit
/// test always has). The registry itself is still the neutral timer-core
/// (kernel state): `timer_create`/`timer_gettime`/`timer_delete` answer
/// exactly as on a product lane.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct NullTimerFiring;

#[cfg(any(test, feature = "test-support"))]
impl TimerFiring for NullTimerFiring {
    fn spawn_itimer_fallback(_which: usize, _generation: u64, _spec: TimerSpecNs) {}

    fn deliver(_signum: i32) {}

    fn delivery() -> Option<Arc<dyn TimerDelivery>> {
        None
    }

    fn sample_cpu_now() -> Option<u64> {
        None
    }

    fn active_vcpus() -> u64 {
        0
    }
}

/// The timer bridge a dispatcher boots with when no carrier has handed it
/// one: the shared [`TimerCoreBridge`] body over [`NullTimerFiring`].
#[cfg(any(test, feature = "test-support"))]
pub type NullGuestTimerBridge = TimerCoreBridge<NullTimerFiring>;

/// Crate-test-shared lock serialising every test that touches the
/// process-global `carrick-timer-core` registry or the neutral pending store
/// (`timer_delivery::tests` clears both; the tests below arm and read them).
/// Module scope, not inside `mod tests`, so sibling test modules take the SAME
/// lock; `std::sync::Mutex` so a poisoned guard is recovered, not propagated.
#[cfg(test)]
pub(crate) static TIMER_REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_bridge_has_no_backend_delivery() {
        let _serial = TIMER_REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bridge = NullGuestTimerBridge::default();
        assert!(bridge.delivery().is_none());
        assert_eq!(bridge.itimer_signum_for(0), carrick_abi::LINUX_SIGALRM);
    }

    #[test]
    fn null_firing_arms_the_registry_but_never_fires() {
        let _serial = TIMER_REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        carrick_signal_linux::clear_proc_pending();
        let bridge = NullGuestTimerBridge::default();
        let table = crate::posix_timer::PosixTimerTable::new();
        let id = table.create_for_clock(0, carrick_abi::LINUX_SIGALRM, None, 0);
        assert!(table.exists(id));
        let spec = TimerSpecNs {
            value: 1,
            interval: 0,
        };
        // The arm is recorded in the neutral registry (the old value is the
        // disarmed spec) and stays queryable ...
        let old = table
            .arm_with_delivery(id, spec, bridge.delivery().as_deref())
            .expect("known id");
        assert_eq!(old.spec, TimerSpecNs::DISARM);
        assert!(table.remaining(id).is_some());
        assert!(!table.owner().has_live_thread());
        // ... while nothing fires: a 1 ns deadline has long passed and the
        // neutral pending store has still not seen SIGALRM (a lane that fires
        // publishes there; `timer_delivery::tests` proves the kick+futex
        // firing does, under this same lock).
        std::thread::sleep(std::time::Duration::from_millis(5));
        bridge.deliver(carrick_abi::LINUX_SIGALRM);
        assert_eq!(
            carrick_signal_linux::take_process_pending(),
            carrick_signal_linux::NO_PENDING_SIGNAL
        );
        assert!(table.delete(id));
        assert!(!table.exists(id));
    }

    /// Guest CPU the kick lanes' engines would have committed through
    /// `guest_cpu::timed_run`, advanced from the test thread.
    fn burn_guest_cpu(ns: u64) {
        carrick_host::guest_cpu::add(ns);
    }

    /// Wait (bounded) until `signum` is pending process-wide.
    fn signal_pends_within(signum: i32, bound: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + bound;
        loop {
            let pending = carrick_signal_linux::take_process_pending();
            if pending == signum {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn register_test_kicker() {
        let registry: Arc<dyn VcpuRegistry> = Arc::new(crate::GenericVcpuRegistry::new());
        register_kicker(
            registry,
            ThreadId::synthetic_for_tests(0x17e7),
            Box::new(|| {}),
        );
    }

    #[test]
    fn kicker_itimer_virtual_fires_once_guest_cpu_crosses_due() {
        let _serial = TIMER_REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        carrick_timer_core::itimer::clear();
        carrick_signal_linux::clear_proc_pending();
        register_test_kicker();
        let bridge = KickerGuestTimers::default();
        let which = 1; // ITIMER_VIRTUAL
        let spec = TimerSpecNs {
            value: 2_000_000,
            interval: 0,
        };
        let generation = bridge.itimer_arm(which, spec, false);
        bridge.itimer_spawn_fallback_timer(which, generation, spec);
        // Not due: no guest CPU has run since the arm.
        assert!(!signal_pends_within(
            carrick_abi::LINUX_SIGVTALRM,
            std::time::Duration::from_millis(20)
        ));
        burn_guest_cpu(3_000_000);
        assert!(
            signal_pends_within(
                carrick_abi::LINUX_SIGVTALRM,
                std::time::Duration::from_secs(5)
            ),
            "ITIMER_VIRTUAL never fired on a kick lane after guest CPU crossed its due time"
        );
        assert!(!carrick_timer_core::itimer::is_armed(which));
        carrick_signal_linux::clear_proc_pending();
    }

    #[test]
    fn kicker_cpu_posix_timer_fires_once_guest_cpu_crosses_due() {
        let _serial = TIMER_REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        carrick_signal_linux::clear_proc_pending();
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(crate::GenericVcpuRegistry::new());
        let delivery =
            crate::FallbackTimerDelivery::new(kicker, ThreadId::synthetic_for_tests(0x17e7));
        let table = crate::posix_timer::PosixTimerTable::new();
        let id = table.create_for_clock(
            carrick_abi::LINUX_CLOCK_PROCESS_CPUTIME_ID as i32,
            carrick_abi::LINUX_SIGPROF,
            None,
            0,
        );
        let spec = TimerSpecNs {
            value: 2_000_000,
            interval: 0,
        };
        table
            .arm_with_delivery(id, spec, Some(&delivery))
            .expect("known id");
        assert!(!signal_pends_within(
            carrick_abi::LINUX_SIGPROF,
            std::time::Duration::from_millis(20)
        ));
        burn_guest_cpu(3_000_000);
        assert!(
            signal_pends_within(
                carrick_abi::LINUX_SIGPROF,
                std::time::Duration::from_secs(5)
            ),
            "a CLOCK_PROCESS_CPUTIME_ID timer never fired on a kick lane after guest CPU crossed its due time"
        );
        assert!(!table.is_armed(id));
        assert_eq!(table.remaining(id), Some(TimerSpecNs::DISARM));
        assert!(table.delete(id));
        assert!(!table.owner().has_live_thread());
        carrick_signal_linux::clear_proc_pending();
    }

    #[test]
    fn kicker_one_shot_timers_are_disarmed_when_signal_becomes_pending() {
        struct DueCpuSampler(u64);
        impl carrick_timer_core::CpuSampler for DueCpuSampler {
            fn total_cpu_ns(&self) -> u64 {
                self.0
            }
            fn active_vcpus(&self) -> u64 {
                1
            }
        }

        let _serial = TIMER_REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        carrick_timer_core::itimer::clear();
        carrick_signal_linux::clear_proc_pending();
        let bridge = KickerGuestTimers::default();

        for which in 0..carrick_timer_core::itimer::ITIMER_COUNT {
            let signum = bridge.itimer_signum_for(which);
            let spec = TimerSpecNs {
                value: 1,
                interval: 0,
            };
            let generation = carrick_timer_core::itimer::arm_with_cpu_now(which, spec, false, 0);
            let observed = Arc::new(Mutex::new(None));
            let observed_in_wake = Arc::clone(&observed);
            let registry: Arc<dyn VcpuRegistry> = Arc::new(crate::GenericVcpuRegistry::new());
            register_kicker(
                registry,
                ThreadId::synthetic_for_tests(0x17e7),
                Box::new(move || {
                    *observed_in_wake.lock().unwrap_or_else(|e| e.into_inner()) = Some((
                        carrick_signal_linux::has_process_pending(),
                        carrick_timer_core::itimer::is_armed(which),
                        carrick_timer_core::itimer::generation(which),
                    ));
                }),
            );
            crate::timer_delivery::run_fallback(
                which,
                generation,
                spec,
                &DueCpuSampler(spec.value),
                || deliver(signum),
            );
            let (sig_pending, armed_at_publish, gen_at_publish) = observed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .expect("one-shot itimer fires through deliver");
            assert!(sig_pending, "which={which} signal must be pending at wake");
            assert!(
                !armed_at_publish,
                "which={which} one-shot itimer still armed when signal became pending"
            );
            assert_ne!(
                gen_at_publish, generation,
                "which={which} generation not bumped when signal became pending"
            );
            assert_eq!(carrick_signal_linux::take_process_pending(), signum);
        }

        let table = Arc::new(crate::posix_timer::PosixTimerTable::new());
        let id = table.create_for_clock(
            carrick_abi::LINUX_CLOCK_PROCESS_CPUTIME_ID as i32,
            carrick_abi::LINUX_SIGPROF,
            None,
            0,
        );
        let spec = TimerSpecNs {
            value: 1_000,
            interval: 0,
        };
        let armed_arm = Arc::new(Mutex::new(None));
        let arm_for_wake = Arc::clone(&armed_arm);
        let table_for_wake = Arc::clone(&table);
        let (observed_tx, observed) = std::sync::mpsc::channel();
        let registry: Arc<dyn VcpuRegistry> = Arc::new(crate::GenericVcpuRegistry::new());
        register_kicker(
            registry,
            ThreadId::synthetic_for_tests(0x17e7),
            Box::new(move || {
                let (slot, generation): (Arc<crate::posix_timer::PosixTimerSlot>, u64) =
                    arm_for_wake
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                        .expect("armed before the first expiry");
                let _ = observed_tx.send((
                    carrick_signal_linux::has_process_pending(),
                    table_for_wake.is_armed(id),
                    table_for_wake.remaining(id),
                    crate::posix_timer::generation_matches(&slot, generation),
                ));
            }),
        );
        let step = std::sync::atomic::AtomicU64::new(0);
        let cpu_now: crate::posix_timer::PosixCpuClock = Arc::new(move || {
            let n = step.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(if n == 0 { 0 } else { spec.value })
        });
        // The production arm, on the carrier's timer owner, with the kick
        // lanes' process-directed `deliver` as the firing.
        table
            .arm(id, spec, |armed| {
                *armed_arm.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((Arc::clone(&armed.slot), armed.generation));
                let signum = armed.signum;
                Some(crate::posix_timer::PosixFiring {
                    cpu_now: Some(cpu_now),
                    on_fire: Box::new(move || {
                        deliver(signum);
                        true
                    }),
                })
            })
            .expect("known id");
        let (sig_pending, armed_at_publish, rem_at_publish, gen_matches_at_publish) = observed
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("one-shot CPU POSIX timer fires through deliver");
        assert!(sig_pending, "POSIX timer signal must be pending at wake");
        assert!(
            !armed_at_publish,
            "one-shot CPU POSIX timer still armed when signal became pending"
        );
        assert_eq!(rem_at_publish, Some(TimerSpecNs::DISARM));
        assert!(
            !gen_matches_at_publish,
            "one-shot CPU POSIX timer generation not bumped when signal became pending"
        );
        assert_eq!(
            carrick_signal_linux::take_process_pending(),
            carrick_abi::LINUX_SIGPROF
        );
        assert!(table.delete(id));
        carrick_signal_linux::clear_proc_pending();
    }
}
