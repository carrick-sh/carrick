//! HVF's [`TimerDelivery`]. Interval timers are delivered by an `EVFILT_TIMER`
//! armed on the signal-pump kqueue (so a busy in-guest vCPU is kicked on
//! expiry); `arm_itimer` returns `true` when it owns delivery and `false` (no
//! pump kq yet — e.g. a fresh fork child) so the caller spawns the shared
//! wall-clock fallback thread. POSIX per-process timers live in the carrier's
//! `PosixTimerTable` and fire on its one timer thread; this lane supplies only
//! the delivery ([`TimerDelivery::posix_firing`]). The neutral slot
//! mutation is the timer-core's; this struct only owns the kqueue glue.
//!
//! The registered-backend handle the dispatch arm reads
//! (`GuestTimerBridge::delivery`) is the process-global seam in
//! `carrick_hal::guest_timer_bridge` (`register_delivery` / `delivery`),
//! shared with every other lane; the run loop registers [`HvfTimerDelivery`]
//! there.
use std::sync::Arc;

use carrick_hal::guest_timer_bridge::{TimerCoreBridge, TimerFiring};
use carrick_hal::posix_timer::{PosixArm, PosixFiring};
use carrick_hal::{TimerArm, TimerDelivery, TimerSpecNs};
use carrick_timer_core::{CpuNs, WallNs};

pub struct HvfTimerDelivery;

/// HVF's [`TimerFiring`]: the lane half of the shared
/// [`TimerCoreBridge`] body. The neutral slot/spec/remaining/overrun
/// bookkeeping is the timer-core's and identical on every lane; only these
/// four items differ, which is exactly what the seam was introduced for
/// (b15efe531, "one body; the lanes are instantiations").
#[derive(Debug, Default, Clone, Copy)]
pub struct HvfTimerFiring;

impl TimerFiring for HvfTimerFiring {
    fn spawn_itimer_fallback(which: usize, generation: u64, spec: TimerSpecNs) {
        crate::itimer::spawn_fallback_timer(which, generation, spec);
    }

    /// Publish a process-directed signal from a host-side producer: the
    /// kqueue signal pump wakes parked waiters and kicks any in-guest vCPU.
    fn deliver(signum: i32) {
        crate::host_signal::publish_process_timer_signal(signum, None);
    }

    fn delivery() -> Option<Arc<dyn TimerDelivery>> {
        carrick_hal::guest_timer_bridge::delivery()
    }

    fn sample_cpu_now() -> Option<u64> {
        use carrick_timer_core::CpuSampler;
        Some(carrick_hal::timer_delivery::GuestCpuSampler.total_cpu_ns())
    }

    fn active_vcpus() -> u64 {
        use carrick_timer_core::CpuSampler;
        carrick_hal::timer_delivery::GuestCpuSampler.active_vcpus()
    }
}

/// HVF's [`GuestTimerBridge`]: the shared [`TimerCoreBridge`] body over this
/// lane's [`HvfTimerFiring`], reached by the dispatcher only through the
/// trait.
pub type HvfGuestTimers = TimerCoreBridge<HvfTimerFiring>;

impl TimerDelivery for HvfTimerDelivery {
    /// Arm `which` as an `EVFILT_TIMER` on the pump kqueue. The neutral slot
    /// state was already written by the dispatch arm (`itimer::arm`). Mirrors
    /// the original inline `setitimer` dispatch arm: a pure-periodic timer
    /// (it_value == it_interval, non-CPU) is `EV_ADD`; everything else is a
    /// `EV_ADD | EV_ONESHOT` for the first expiry (the pump promotes a
    /// two-phase timer to periodic on its first fire via `take_needs_periodic`).
    /// CPU timers (`VIRTUAL`/`PROF`) arm a wall-clock RECHECK one-shot. Returns
    /// `true` when armed on the kq; `false` (no kq) → caller spawns the fallback.
    fn arm_itimer(
        &self,
        which: usize,
        spec: TimerSpecNs,
        _needs_periodic: bool,
        _signum: i32,
    ) -> bool {
        let kq = crate::host_signal::pump_kqueue();
        if kq < 0 {
            return false;
        }
        // The fresh ident this arm allocated (itimer::arm ran first, in the
        // setitimer dispatch). A recently-fired EV_ONESHOT ident is poisoned on
        // Darwin — re-arming it never counts down — so each arm uses a new ident.
        let ident = crate::itimer::live_ident(which);
        let cpu_timer = crate::itimer::is_cpu_timer(which);
        // CPU timers can't fire on a wall-clock deadline (spec.value is a guest
        // CPU budget there); arm a recheck one-shot so the pump re-evaluates
        // guest-CPU progress instead of consuming it.
        let kqueue_value_ns = if cpu_timer {
            crate::itimer::cpu_timer_recheck_delay_ns(CpuNs(spec.value))
        } else {
            WallNs(spec.value)
        };
        let value_i64 = i64::try_from(kqueue_value_ns.raw()).unwrap_or(i64::MAX);
        let interval_i64 = i64::try_from(spec.interval).unwrap_or(i64::MAX);
        // Pure-periodic ⇔ it_value == it_interval (and not a CPU timer): one EV_ADD
        // periodic kevent covers every expiry. Otherwise (one-shot, or two-phase
        // it_value != it_interval) arm a one-shot; the pump re-arms as needed.
        let periodic = spec.interval != 0 && spec.value == spec.interval && !cpu_timer;
        let (flags, data) = if periodic {
            (libc::EV_ADD, interval_i64)
        } else {
            (libc::EV_ADD | libc::EV_ONESHOT, value_i64)
        };
        let res = crate::darwin_kqueue::apply_changes(
            kq,
            &[crate::darwin_kqueue::Kevent::timer(ident, flags, data)
                .with_udata_u64(crate::itimer::generation(which))],
        );
        // Wake the pump so it re-registers this arm FROM ITS OWN kevent context
        // (see the pump reconcile loop). A timer EV_ADDed from this (dispatcher)
        // thread while the pump is blocked in kevent() is not reliably monitored
        // by that wait; the pump thread owns the authoritative registration. Both
        // registrations carry the same generation in udata.
        crate::host_signal::wake_signal_pump_all();
        res.is_ok()
    }

    fn disarm_itimer(&self, which: usize) {
        // Read the live ident BEFORE disarm — disarm forgets it (resets the slot
        // to the base-ident fallback), so this must run first to EV_DELETE the
        // ident the arm actually registered.
        let ident = crate::itimer::live_ident(which);
        crate::itimer::disarm(which);
        let kq = crate::host_signal::pump_kqueue();
        if kq >= 0 {
            let _ = crate::darwin_kqueue::apply_changes(
                kq,
                &[crate::darwin_kqueue::Kevent::timer(
                    ident,
                    libc::EV_DELETE,
                    0,
                )],
            );
        }
    }

    /// HVF's POSIX-timer delivery. The arm, the timing and the retirement
    /// are the carrier's `PosixTimerTable` (one timer thread per carrier);
    /// this is only HOW an expiry reaches the guest on this lane.
    ///
    /// HVF honours `target_tid`: with `SIGEV_THREAD_ID` the expiry is
    /// THREAD-directed, and only an unspecified target falls back to the
    /// process-directed publication. The kqueue signal pump then kicks the
    /// targeted or in-guest vCPU. The timer id and sigevent value ride in
    /// the ingress event's SI_TIMER payload.
    fn posix_firing(&self, id: i32, armed: &PosixArm) -> Option<PosixFiring> {
        let signum = armed.signum;
        let timer_slot = armed.slot.clone();
        let target_tid = armed.target_tid;
        let value = armed.si_value;
        let on_fire = move || {
            let info = carrick_signal_linux::PendingTimerInfo {
                id,
                overrun: timer_slot
                    .overruns
                    .load(std::sync::atomic::Ordering::SeqCst) as i32,
                value,
            };
            if let Some(tid) = target_tid {
                crate::host_signal::publish_thread_timer_signal(tid, signum, info);
            } else {
                crate::host_signal::publish_process_timer_signal(signum, Some(info));
            }
            // One guest process per host process on this lane: the target
            // lives as long as the carrier's timer owner.
            true
        };
        Some(PosixFiring {
            cpu_now: carrick_hal::timer_delivery::posix_cpu_clock(armed.slot.clock_kind),
            on_fire: Box::new(on_fire),
        })
    }

    fn current_arm(&self, which: usize) -> Option<TimerArm> {
        crate::itimer::current_arm(which)
    }
}
