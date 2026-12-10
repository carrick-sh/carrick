//! A carrier's POSIX per-process timer table (timer_create / timer_settime /
//! timer_gettime / timer_delete / timer_getoverrun).
//!
//! The table is KERNEL state of one carrier ([`PosixTimerTable`], owned by the
//! carrier's `Kernel`), not a host-process static: two carriers in one host
//! process each allocate their own ids from their own first id and can
//! neither see, re-arm nor delete the other's timers (#3833).
//!
//! Delivery is one step driver per arm, enrolled on the table's
//! [`TimerOwner`]: the carrier's single interruptible timer thread, woken on
//! `timer_delete`/disarm and joined once nothing is armed or at shutdown.
//! No per-timer thread sleeps in `std::thread::sleep`.
//!
//! Every arm (`timer_settime`, including a disarm) and `timer_delete` runs
//! under the slot's [`TransitionGate`], and a driver delivers only
//! through `fire_if_current`, which checks its generation, charges any
//! overrun, retires a one-shot, and runs the delivery callback inside ONE gate hold. Once an arm or
//! delete returns, no driver of a superseded generation delivers or
//! touches the slot (Linux: no expiry of the old setting generates a signal
//! after `timer_settime`/`timer_delete` returns).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub use carrick_timer_core::posix::{OVERRUN_MAX, PosixTimerSpec};
use carrick_timer_core::{ClockKind, CpuNs, FireOutcome, TimerSpecNs, TransitionGate, WallNs};

use crate::timer_owner::{TimerDriver, TimerKey, TimerOwner, TimerScope, TimerStep};

pub struct PosixTimerSlot {
    pub clock_id: i32,
    /// Clock domain measured by this timer slot.
    pub clock_kind: ClockKind,
    /// Optional thread target (e.g. SIGEV_THREAD_ID). If set, expiries are
    /// directed to this specific guest tid rather than process-wide.
    pub target_tid: Option<i32>,
    /// The current arm's spec.
    pub spec: Mutex<PosixTimerSpec>,
    /// Host monotonic timestamp (ns since `BASE_INSTANT`) the current arm
    /// was published. `0` while disarmed.
    pub armed_at_ns: AtomicU64,
    /// Bumped on every arm/disarm; a driver of an older generation retires
    /// on the mismatch.
    pub generation: AtomicU64,
    /// Overrun count since the last successful expiry observation.
    pub overruns: AtomicU32,
    /// Serializes arm/disarm/delete with driver delivery; see the
    /// module docs.
    gate: TransitionGate,
    /// Orders whole `timer_settime`/`timer_delete` transitions of this slot
    /// (the slot mutation AND the driver enrolment that follows it), so the
    /// LAST arm's driver is the one enrolled, and an arm that lost a race
    /// with `timer_delete` enrols nothing. `true` once deleted. Never held by
    /// a driver.
    lifecycle: Mutex<bool>,
}

impl PosixTimerSlot {
    fn new(
        clock_id: i32,
        clock_kind: ClockKind,
        signum: i32,
        target_tid: Option<i32>,
        si_value: i64,
    ) -> Self {
        Self {
            clock_id,
            clock_kind,
            target_tid,
            spec: Mutex::new(PosixTimerSpec {
                signum,
                spec: TimerSpecNs::DISARM,
                si_value,
            }),
            armed_at_ns: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            overruns: AtomicU32::new(0),
            gate: TransitionGate::new(),
            lifecycle: Mutex::new(false),
        }
    }
}

static BASE_INSTANT: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn now_ns() -> u64 {
    let base = *BASE_INSTANT.get_or_init(Instant::now);
    let elapsed = Instant::now().saturating_duration_since(base);
    u64::try_from(elapsed.as_nanos())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

/// The first POSIX timer id every carrier allocates.
pub const FIRST_POSIX_TIMER_ID: i32 = 1;

/// A guest CPU clock a CPU-clock POSIX timer measures; `None` once the
/// measured task is gone.
pub type PosixCpuClock = std::sync::Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// How ONE lane turns an expiry of an armed POSIX timer into a delivered
/// guest signal: the only per-lane part of `timer_settime`. Built by the
/// lane's [`TimerDelivery::posix_firing`](crate::TimerDelivery::posix_firing);
/// the arm, the timing and the retirement are the table's.
pub struct PosixFiring {
    /// The CPU clock a CPU-clock timer measures (`None` for a wall clock; a
    /// CPU-clock timer with no clock never fires).
    pub cpu_now: Option<PosixCpuClock>,
    /// Deliver one expiry. Runs on the carrier's timer thread under the
    /// slot gate: it must stay bounded and must not re-enter the table for
    /// this timer. Returns `false` when the timer's target process is gone:
    /// the driver then retires instead of rescheduling a periodic timer
    /// nobody can receive.
    pub on_fire: Box<dyn Fn() -> bool + Send>,
}

/// Result of a successful POSIX-timer arm: the previous spec (`timer_settime`'s
/// `old_value`) plus the bits a lane needs to build its [`PosixFiring`].
pub struct PosixArm {
    /// The spec in effect before this arm (Linux `old_value`).
    pub old: PosixTimerSpec,
    /// Generation stamped on this arm; its driver retires on a mismatch.
    pub generation: u64,
    /// Signum to publish on each expiry.
    pub signum: i32,
    /// Optional thread target (from `SIGEV_THREAD_ID`).
    pub target_tid: Option<i32>,
    /// The `sigev_value` payload to deliver in `LinuxSiginfo::timer`.
    pub si_value: i64,
    /// The slot, so a delivery callback can read `overruns`.
    pub slot: std::sync::Arc<PosixTimerSlot>,
}

/// One Linux process's POSIX timer table, fired by its carrier's timer
/// owner. Linux timers belong to the process (`timer_create(2)`): a fork
/// child starts with an empty table, and exec or exit deletes every timer,
/// so the carrier keeps one table per process, each in its own
/// [`TimerScope`] of the carrier's one [`TimerOwner`]. See the module docs.
pub struct PosixTimerTable {
    slots: Mutex<HashMap<i32, std::sync::Arc<PosixTimerSlot>>>,
    next_id: AtomicI32,
    owner: std::sync::Arc<TimerOwner>,
    scope: TimerScope,
}

impl Default for PosixTimerTable {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for PosixTimerTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PosixTimerTable")
            .field("timers", &self.slots().len())
            .field("owner", &self.owner)
            .finish()
    }
}

impl PosixTimerTable {
    /// A table with its own private timer owner.
    pub fn new() -> Self {
        Self::on_owner(&std::sync::Arc::new(TimerOwner::new()))
    }

    /// A table whose timers are driven by `owner` (the carrier's one timer
    /// thread), in a key scope no other table of that owner shares.
    pub fn on_owner(owner: &std::sync::Arc<TimerOwner>) -> Self {
        let owner = std::sync::Arc::clone(owner);
        let scope = owner.allocate_scope();
        Self {
            slots: Mutex::new(HashMap::new()),
            next_id: AtomicI32::new(FIRST_POSIX_TIMER_ID),
            owner,
            scope,
        }
    }

    /// The timer owner that drives this table, shared with every other
    /// table and timer family of the carrier.
    pub fn owner(&self) -> &TimerOwner {
        &self.owner
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, HashMap<i32, std::sync::Arc<PosixTimerSlot>>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn slot(&self, id: i32) -> Option<std::sync::Arc<PosixTimerSlot>> {
        self.slots().get(&id).cloned()
    }

    fn key(&self, id: i32) -> TimerKey {
        TimerKey::new(self.scope, u64::from(id as u32))
    }

    /// Allocate a new timer (no arm yet) targeting the process. Returns the new id.
    pub fn create(&self, clock_id: i32, signum: i32) -> i32 {
        self.create_with_clock_kind(clock_id, ClockKind::Wall, signum, None, 0)
    }

    /// `timer_create`: allocate a timer (no arm yet) on Linux clock
    /// `clock_id`, with an optional thread target (`SIGEV_THREAD_ID`) and the
    /// `sigev_value` payload. Returns the new id.
    pub fn create_for_clock(
        &self,
        clock_id: i32,
        signum: i32,
        target_tid: Option<i32>,
        si_value: i64,
    ) -> i32 {
        let clock_kind = if crate::guest_timer_bridge::is_thread_cpu_clock(clock_id) {
            ClockKind::ThreadCpu
        } else if crate::guest_timer_bridge::is_process_cpu_clock(clock_id) {
            ClockKind::ProcessCpu
        } else {
            ClockKind::Wall
        };
        self.create_with_clock_kind(clock_id, clock_kind, signum, target_tid, si_value)
    }

    /// Allocate a new timer with an explicit [`ClockKind`], target thread, and `sigev_value` payload.
    pub fn create_with_clock_kind(
        &self,
        clock_id: i32,
        clock_kind: ClockKind,
        signum: i32,
        target_tid: Option<i32>,
        si_value: i64,
    ) -> i32 {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.slots().insert(
            id,
            std::sync::Arc::new(PosixTimerSlot::new(
                clock_id, clock_kind, signum, target_tid, si_value,
            )),
        );
        id
    }

    /// `timer_settime`: replace timer `id`'s spec, bump its generation, and
    /// enrol the new arm's driver on the carrier's timer owner. Returns the
    /// PREVIOUS spec (`old_value`), or `None` for an unknown id.
    ///
    /// A `spec.value == 0` disarms. Otherwise `firing` supplies the lane's
    /// delivery for this arm; `None` records the arm without a driver (a
    /// dispatcher with no backend delivery bound).
    ///
    /// Returns only after any in-flight delivery of the previous setting has
    /// finished; no driver of the previous generation delivers afterwards.
    pub fn arm(
        &self,
        id: i32,
        spec: TimerSpecNs,
        firing: impl FnOnce(&PosixArm) -> Option<PosixFiring>,
    ) -> Option<PosixTimerSpec> {
        let slot = self.slot(id)?;
        let deleted = slot.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        if *deleted {
            return None;
        }
        let gate = slot.gate.hold();
        let old = {
            let mut cur = slot.spec.lock().unwrap_or_else(|e| e.into_inner());
            let old = *cur;
            cur.spec = spec;
            old
        };
        slot.overruns.store(0, Ordering::SeqCst);
        let new_gen = slot
            .generation
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        if spec.value == 0 {
            slot.armed_at_ns.store(0, Ordering::SeqCst);
        } else {
            slot.armed_at_ns.store(now_ns(), Ordering::SeqCst);
        }
        drop(gate);
        let armed = PosixArm {
            old,
            generation: new_gen,
            signum: old.signum,
            target_tid: slot.target_tid,
            si_value: old.si_value,
            slot: std::sync::Arc::clone(&slot),
        };
        let driver = if spec.value == 0 {
            None
        } else {
            firing(&armed).and_then(|firing| posix_driver(&armed, spec, firing))
        };
        let key = self.key(id);
        match driver {
            Some((first_due, driver)) => {
                let _ = self.owner.schedule(key, first_due, driver);
            }
            // A disarm (or an arm nothing delivers) retires the previous
            // arm's driver now and wakes the timer thread.
            None => self.owner.cancel(key),
        }
        drop(deleted);
        Some(old)
    }

    /// [`Self::arm`] with the firing of the dispatcher's bound
    /// [`TimerDelivery`](crate::TimerDelivery), if any.
    pub fn arm_with_delivery(
        &self,
        id: i32,
        spec: TimerSpecNs,
        delivery: Option<&dyn crate::TimerDelivery>,
    ) -> Option<PosixTimerSpec> {
        self.arm(id, spec, |armed| delivery?.posix_firing(id, armed))
    }

    /// Seed a timer's overrun counter to at least `count` (saturated at OVERRUN_MAX).
    pub fn seed_overrun(&self, id: i32, count: u32) {
        let capped = count.min(OVERRUN_MAX);
        if let Some(slot) = self.slot(id) {
            slot.overruns.fetch_max(capped, Ordering::SeqCst);
        }
    }

    /// Compute the remaining value/interval for a timer. Returns `None` for an unknown id.
    pub fn remaining(&self, id: i32) -> Option<TimerSpecNs> {
        let slot = self.slot(id)?;
        let spec = slot.spec.lock().unwrap_or_else(|e| e.into_inner()).spec;
        let armed_at = slot.armed_at_ns.load(Ordering::SeqCst);
        Some(carrick_timer_core::posix::remaining_time(
            spec,
            armed_at,
            now_ns(),
        ))
    }

    /// `timer_delete`: remove a timer. Returns whether the id existed.
    ///
    /// Returns only after any in-flight delivery has finished and the timer's
    /// driver is off the carrier's timer owner; when it was the last armed
    /// timer of the carrier, the timer thread has been joined.
    pub fn delete(&self, id: i32) -> bool {
        let removed = self.slots().remove(&id);
        // Retire outside the table lock: a driver holds the slot gate across
        // its delivery callback, which must not be able to stall unrelated
        // table operations.
        let Some(slot) = removed else {
            return false;
        };
        self.retire(id, &slot);
        true
    }

    fn retire(&self, id: i32, slot: &PosixTimerSlot) {
        let mut deleted = slot.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        *deleted = true;
        {
            let _gate = slot.gate.hold();
            slot.generation.fetch_add(1, Ordering::SeqCst);
        }
        self.owner.cancel(self.key(id));
    }

    /// Does a timer with `id` exist in this carrier's table?
    pub fn exists(&self, id: i32) -> bool {
        self.slots().contains_key(&id)
    }

    /// Whether `id` is currently armed (`false` for an unknown, disarmed, or
    /// expired one-shot timer).
    pub fn is_armed(&self, id: i32) -> bool {
        self.slot(id)
            .is_some_and(|s| s.armed_at_ns.load(Ordering::SeqCst) != 0)
    }

    /// Snapshot the overrun counter for `id`. Returns `None` for an unknown id.
    pub fn getoverrun(&self, id: i32) -> Option<u32> {
        self.slot(id)
            .map(|s| s.overruns.load(Ordering::SeqCst).min(OVERRUN_MAX))
    }

    /// The clock a timer was created with (Linux `timer_create` clock_id).
    pub fn clock_id(&self, id: i32) -> i32 {
        self.slot(id).map(|s| s.clock_id).unwrap_or(0)
    }

    /// The clock domain a timer measures ([`ClockKind`]). Returns `None` for an unknown id.
    pub fn clock_kind(&self, id: i32) -> Option<ClockKind> {
        self.slot(id).map(|s| s.clock_kind)
    }

    /// Delete every timer of this table (Linux: exec and exit delete a
    /// process's timers). Returns only after no driver of a deleted timer
    /// can deliver.
    pub fn clear(&self) {
        let drained: Vec<_> = self.slots().drain().collect();
        for (id, slot) in drained {
            self.retire(id, &slot);
        }
    }

    /// Owner shutdown: delete every timer, stop accepting arms on this
    /// table's timer owner (every table and family sharing it), and join
    /// its thread.
    pub fn shutdown(&self) {
        self.clear();
        self.owner.shutdown();
    }
}

/// Whether the driver of `slot`/`generation` is still the live arm.
/// A snapshot only: delivery must go through `fire_if_current`.
pub fn generation_matches(slot: &PosixTimerSlot, generation: u64) -> bool {
    slot.generation.load(Ordering::SeqCst) == generation
}

/// Deliver one expiry for the driver of arm `generation`: if that arm
/// is still live, charge `overrun` (a periodic expiry after the first) and
/// retire a one-shot and run `on_fire`, all under the slot gate, so an arm or delete that returned
/// before this call is never followed by a delivery or an overrun charge for
/// the superseded setting. Returns [`FireOutcome::Retired`] when the arm is
/// gone or `spec` was a one-shot (just delivered), else
/// [`FireOutcome::Fired`]. `on_fire` must not re-enter `arm`/`delete` for this
/// timer.
fn fire_if_current(
    slot: &PosixTimerSlot,
    generation: u64,
    spec: TimerSpecNs,
    overrun: bool,
    on_fire: &dyn Fn() -> bool,
) -> FireOutcome {
    let _gate = slot.gate.hold();
    if !generation_matches(slot, generation) {
        return FireOutcome::Retired;
    }
    if overrun {
        record_overrun(slot);
    }
    if spec.interval == 0 {
        // The signal's observer must see the expired timer, including a new
        // generation that retires this driver. The gate owns this transition
        // against timer_settime/delete; the atomic stores precede publication.
        slot.spec
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .spec
            .value = 0;
        slot.armed_at_ns.store(0, Ordering::SeqCst);
        slot.generation.fetch_add(1, Ordering::SeqCst);
    }
    // A target that is gone retires the driver: a periodic timer of an
    // exited process must not keep the owner thread waking.
    if !on_fire() || spec.interval == 0 {
        FireOutcome::Retired
    } else {
        FireOutcome::Fired
    }
}

/// Bump a slot's overrun counter (a periodic expiry its driver
/// observed). Saturates at `OVERRUN_MAX`.
pub fn record_overrun(slot: &PosixTimerSlot) {
    let _ = slot
        .overruns
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < OVERRUN_MAX).then_some(n + 1)
        });
}

/// The step driver of one arm and its first due instant. `None` for a
/// CPU-clock timer the lane has no clock for: it never fires.
fn posix_driver(
    armed: &PosixArm,
    spec: TimerSpecNs,
    firing: PosixFiring,
) -> Option<(Instant, TimerDriver)> {
    let slot = std::sync::Arc::clone(&armed.slot);
    let generation = armed.generation;
    let PosixFiring { cpu_now, on_fire } = firing;
    if slot.clock_kind.is_cpu() {
        let cpu_now = cpu_now?;
        return Some((
            Instant::now(),
            cpu_driver(slot, generation, spec, cpu_now, on_fire),
        ));
    }
    let mut overrun = false;
    let driver: TimerDriver = Box::new(move || {
        if fire_if_current(&slot, generation, spec, overrun, &*on_fire) != FireOutcome::Fired {
            return TimerStep::Retired;
        }
        overrun = true;
        TimerStep::At(Instant::now() + Duration::from_nanos(spec.interval))
    });
    Some((Instant::now() + Duration::from_nanos(spec.value), driver))
}

/// CPU-time POSIX timer driver: each step samples the CPU clock total and
/// either delivers a due expiry or asks to be re-run after the recheck delay.
/// The due point is anchored at the driver's first sample; a vanished sample
/// ends the timer.
fn cpu_driver(
    slot: std::sync::Arc<PosixTimerSlot>,
    generation: u64,
    spec: TimerSpecNs,
    cpu_now: PosixCpuClock,
    on_fire: Box<dyn Fn() -> bool + Send>,
) -> TimerDriver {
    let mut due: Option<u64> = None;
    let mut fired = false;
    Box::new(move || {
        if !generation_matches(&slot, generation) {
            return TimerStep::Retired;
        }
        let Some(now) = cpu_now() else {
            return TimerStep::Retired;
        };
        let due_ns = *due.get_or_insert_with(|| now.saturating_add(spec.value));
        if now < due_ns {
            let remaining = CpuNs(due_ns - now);
            let delay = if slot.clock_kind.is_thread_cpu() {
                WallNs(remaining.raw().clamp(1, 1_000_000))
            } else {
                carrick_timer_core::itimer::cpu_timer_recheck_delay_ns(remaining)
            };
            return TimerStep::At(Instant::now() + Duration::from_nanos(delay.raw()));
        }
        // The sample above ran outside the gate; the generation check, the
        // overrun charge and the delivery happen in one gate hold.
        if fire_if_current(&slot, generation, spec, fired, &*on_fire) != FireOutcome::Fired {
            return TimerStep::Retired;
        }
        fired = true;
        due = Some(now.saturating_add(spec.interval));
        TimerStep::At(Instant::now())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAR: TimerSpecNs = TimerSpecNs {
        value: 3_600_000_000_000,
        interval: 0,
    };

    fn no_firing(_: &PosixArm) -> Option<PosixFiring> {
        None
    }

    /// The driver of a live periodic arm retires on the expiry whose
    /// delivery reports its target gone, instead of rescheduling forever,
    /// and keeps rescheduling while delivery lands. Wall and CPU clocks.
    #[test]
    fn a_periodic_driver_retires_when_its_target_is_gone() {
        let periodic = TimerSpecNs {
            value: 1,
            interval: 1_000_000,
        };
        for (clock_id, kind, target_live) in [
            (1, ClockKind::Wall, true),
            (1, ClockKind::Wall, false),
            (2, ClockKind::ProcessCpu, true),
            (2, ClockKind::ProcessCpu, false),
        ] {
            let table = PosixTimerTable::new();
            let id = table.create_with_clock_kind(clock_id, kind, 14, None, 0);
            let fires = std::sync::Arc::new(AtomicU32::new(0));
            let mut driver = None;
            table
                .arm(id, periodic, |armed| {
                    let counted = std::sync::Arc::clone(&fires);
                    // Each sample advances the CPU clock by one interval.
                    let clock = std::sync::Arc::new(AtomicU64::new(1 << 40));
                    let cpu_now: Option<PosixCpuClock> = kind.is_cpu().then(|| {
                        std::sync::Arc::new(move || {
                            Some(clock.fetch_add(periodic.interval, Ordering::SeqCst))
                        }) as PosixCpuClock
                    });
                    driver = posix_driver(
                        armed,
                        periodic,
                        PosixFiring {
                            cpu_now,
                            on_fire: Box::new(move || {
                                counted.fetch_add(1, Ordering::SeqCst);
                                target_live
                            }),
                        },
                    );
                    None
                })
                .expect("known id");
            let (_, mut driver) = driver.expect("a driver for a clock with a sampler");
            let mut step = driver();
            if kind.is_cpu() {
                // The first CPU step anchors the due point; the clock has
                // advanced past it by the next step.
                assert!(matches!(step, TimerStep::At(_)));
                step = driver();
            }
            assert_eq!(fires.load(Ordering::SeqCst), 1, "{kind:?}: one expiry");
            assert_eq!(
                matches!(step, TimerStep::Retired),
                !target_live,
                "{kind:?}: a periodic driver retires exactly when its target is gone"
            );
        }
    }

    fn counting_firing(fires: &std::sync::Arc<AtomicU32>) -> PosixFiring {
        let counted = std::sync::Arc::clone(fires);
        PosixFiring {
            cpu_now: None,
            on_fire: Box::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                true
            }),
        }
    }

    #[test]
    fn create_arm_remaining_delete_roundtrip() {
        let table = PosixTimerTable::new();
        let id = table.create(0, 14);
        assert_eq!(id, FIRST_POSIX_TIMER_ID);
        assert!(table.exists(id));
        let _ = table.arm(
            id,
            TimerSpecNs {
                value: 1_000_000_000,
                interval: 0,
            },
            no_firing,
        );
        let rem = table.remaining(id).expect("armed timer has remaining");
        assert!(rem.value > 0);
        assert_eq!(rem.interval, 0);
        assert!(table.delete(id));
        assert!(!table.exists(id));
        assert_eq!(table.remaining(id), None);
    }

    #[test]
    fn clear_empties_the_table_and_joins_the_timer_thread() {
        let table = PosixTimerTable::new();
        let fires = std::sync::Arc::new(AtomicU32::new(0));
        let id = table.create(0, 14);
        assert!(
            table
                .arm(id, FAR, |_| Some(counting_firing(&fires)))
                .is_some()
        );
        assert!(table.owner().has_live_thread());
        table.clear();
        assert!(!table.exists(id));
        assert!(!table.owner().has_live_thread());
        assert_eq!(fires.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn two_tables_allocate_and_resolve_ids_apart() {
        let a = PosixTimerTable::new();
        let b = PosixTimerTable::new();
        let a_id = a.create(0, 14);
        let b_id = b.create(0, 14);
        assert_eq!((a_id, b_id), (FIRST_POSIX_TIMER_ID, FIRST_POSIX_TIMER_ID));
        let a_second = a.create(0, 14);
        assert!(!b.exists(a_second));
        assert!(!b.delete(a_second));
        assert!(b.arm(a_second, FAR, no_firing).is_none());
        assert!(a.exists(a_second));
        assert!(b.delete(b_id));
        assert!(a.exists(a_id), "deleting B's id 1 must leave A's id 1");
    }

    #[test]
    fn delete_and_disarm_leave_no_timer_thread() {
        let table = PosixTimerTable::new();
        let fires = std::sync::Arc::new(AtomicU32::new(0));
        let first = table.create(0, 14);
        let second = table.create(0, 14);
        assert!(
            table
                .arm(first, FAR, |_| Some(counting_firing(&fires)))
                .is_some()
        );
        assert!(
            table
                .arm(second, FAR, |_| Some(counting_firing(&fires)))
                .is_some()
        );
        assert_eq!(table.owner().armed(), 2);
        assert!(table.owner().has_live_thread());
        // A disarming timer_settime takes its driver off the owner ...
        assert!(table.arm(first, TimerSpecNs::DISARM, no_firing).is_some());
        assert_eq!(table.owner().armed(), 1);
        assert!(table.owner().has_live_thread());
        // ... and deleting the last armed timer joins the thread.
        assert!(table.delete(second));
        assert_eq!(table.owner().armed(), 0);
        assert!(!table.owner().has_live_thread());
        assert_eq!(fires.load(Ordering::SeqCst), 0);
        assert!(table.delete(first));
    }

    #[test]
    fn an_arm_that_lost_the_race_with_delete_enrols_nothing() {
        let table = PosixTimerTable::new();
        let id = table.create(0, 14);
        // The arm resolved the slot before timer_delete removed it.
        let slot = table.slot(id).expect("live slot");
        assert!(table.delete(id));
        table.slots().insert(id, slot);
        let fires = std::sync::Arc::new(AtomicU32::new(0));
        assert!(
            table
                .arm(
                    id,
                    TimerSpecNs {
                        value: 1,
                        interval: 0
                    },
                    |_| Some(counting_firing(&fires))
                )
                .is_none(),
            "a deleted slot must refuse the arm"
        );
        assert_eq!(table.owner().armed(), 0);
        assert!(!table.owner().has_live_thread());
    }

    #[test]
    fn wall_one_shot_fires_once_then_periodic_charges_overruns() {
        let table = PosixTimerTable::new();
        let id = table.create(0, 14);
        let (fired_tx, fired_rx) = std::sync::mpsc::channel();
        let firing = |fired_tx: std::sync::mpsc::Sender<u32>| {
            move |armed: &PosixArm| {
                let slot = armed.slot.clone();
                Some(PosixFiring {
                    cpu_now: None,
                    on_fire: Box::new(move || {
                        let _ = fired_tx.send(slot.overruns.load(Ordering::SeqCst));
                        true
                    }),
                })
            }
        };
        let one_shot = TimerSpecNs {
            value: 1_000,
            interval: 0,
        };
        assert!(table.arm(id, one_shot, firing(fired_tx.clone())).is_some());
        assert_eq!(fired_rx.recv_timeout(PARK_BOUND), Ok(0));
        assert!(!table.is_armed(id));
        let periodic = TimerSpecNs {
            value: 1_000,
            interval: 1_000,
        };
        assert!(table.arm(id, periodic, firing(fired_tx)).is_some());
        assert_eq!(fired_rx.recv_timeout(PARK_BOUND), Ok(0));
        assert_eq!(fired_rx.recv_timeout(PARK_BOUND), Ok(1));
        assert!(table.delete(id));
        assert!(!table.owner().has_live_thread());
    }

    #[test]
    fn getoverrun_starts_at_zero() {
        let table = PosixTimerTable::new();
        let id = table.create(0, 14);
        assert_eq!(table.getoverrun(id), Some(0));
        table.delete(id);
    }

    #[test]
    fn create_carries_target_tid_and_clock_domain() {
        let table = PosixTimerTable::new();
        let id = table.create_with_clock_kind(2, ClockKind::ProcessCpu, 14, Some(42), 0);
        assert_eq!(table.clock_kind(id), Some(ClockKind::ProcessCpu));
        let mut seen = None;
        let _ = table.arm(
            id,
            TimerSpecNs {
                value: 1_000_000,
                interval: 0,
            },
            |armed| {
                seen = Some((armed.target_tid, armed.slot.clock_kind));
                None
            },
        );
        assert_eq!(seen, Some((Some(42), ClockKind::ProcessCpu)));
        table.delete(id);
        let thread = table.create_for_clock(
            carrick_abi::LINUX_CLOCK_THREAD_CPUTIME_ID as i32,
            14,
            None,
            0,
        );
        assert_eq!(table.clock_kind(thread), Some(ClockKind::ThreadCpu));
    }

    /// A CPU-clock sampler for the timer driver that replays `script`
    /// (one value per sample) and PARKS on sample `park_at` -- after the
    /// driver's generation check, before its expiry decision -- until the test
    /// has deleted or re-armed the timer. Forces the arm/delete-vs-fire
    /// interleaving deterministically instead of racing the timer thread.
    struct ScriptedCpu {
        script: Vec<u64>,
        park_at: usize,
        next: std::sync::atomic::AtomicUsize,
        parked: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        resume: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    const PARK_BOUND: Duration = Duration::from_secs(5);

    impl ScriptedCpu {
        fn sample(&self) -> Option<u64> {
            let index = self.next.fetch_add(1, Ordering::SeqCst);
            if index == self.park_at {
                let parked = self
                    .parked
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                let resume = self
                    .resume
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let (Some(parked), Some(resume)) = (parked, resume) {
                    parked.send(()).expect("test observes the parked driver");
                    resume
                        .recv_timeout(PARK_BOUND)
                        .expect("test resumes the parked driver");
                }
            }
            self.script.get(index).or(self.script.last()).copied()
        }
    }

    /// A table holding one far-future wall timer, so the carrier's timer
    /// thread stays up while a test retires the timer under test mid-step.
    /// Deleting the returned id is the test's join point: it returns only
    /// after the thread has run out of drivers and exited.
    fn table_with_ballast() -> (PosixTimerTable, i32) {
        let table = PosixTimerTable::new();
        let ballast = table.create(0, 14);
        let fires = std::sync::Arc::new(AtomicU32::new(0));
        assert!(
            table
                .arm(ballast, FAR, |_| Some(counting_firing(&fires)))
                .is_some()
        );
        (table, ballast)
    }

    /// Arm CPU-clock timer `id` through the production arm with a sampler
    /// whose sample `park_at` parks; returns once the carrier's timer thread
    /// is parked there, with the fire counter and the resume sender.
    fn arm_parked_cpu_driver(
        table: &PosixTimerTable,
        id: i32,
        spec: TimerSpecNs,
        script: Vec<u64>,
        park_at: usize,
    ) -> (std::sync::Arc<AtomicU32>, std::sync::mpsc::Sender<()>, u64) {
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let sampler = std::sync::Arc::new(ScriptedCpu {
            script,
            park_at,
            next: std::sync::atomic::AtomicUsize::new(0),
            parked: Mutex::new(Some(parked_tx)),
            resume: Mutex::new(Some(resume_rx)),
        });
        let cpu_now: PosixCpuClock = std::sync::Arc::new(move || sampler.sample());
        let fires = std::sync::Arc::new(AtomicU32::new(0));
        let counted = std::sync::Arc::clone(&fires);
        let mut generation = 0;
        table
            .arm(id, spec, |armed| {
                generation = armed.generation;
                Some(PosixFiring {
                    cpu_now: Some(cpu_now),
                    on_fire: Box::new(move || {
                        counted.fetch_add(1, Ordering::SeqCst);
                        true
                    }),
                })
            })
            .expect("arm");
        parked_rx
            .recv_timeout(PARK_BOUND)
            .expect("timer driver reaches its parking CPU sample");
        (fires, resume_tx, generation)
    }

    /// Arm a one-shot process-CPU timer, park its driver at the expiry
    /// decision with the due point reached, run `retire`, resume, and return
    /// how many expiries the driver delivered.
    fn cpu_one_shot_fires_after(retire: impl FnOnce(&PosixTimerTable, i32)) -> u32 {
        let (table, ballast) = table_with_ballast();
        let id = table.create_with_clock_kind(2, ClockKind::ProcessCpu, 27, None, 0);
        let spec = TimerSpecNs {
            value: 1_000,
            interval: 0,
        };
        // Sample 0 anchors the due point; sample 1 (parked) reports the
        // CPU total exactly at the due point.
        let (fires, resume, _generation) =
            arm_parked_cpu_driver(&table, id, spec, vec![0, 1_000], 1);
        retire(&table, id);
        resume.send(()).expect("driver still parked");
        assert!(table.delete(ballast));
        let _ = table.delete(id);
        assert!(!table.owner().has_live_thread());
        fires.load(Ordering::SeqCst)
    }

    #[test]
    fn cpu_driver_does_not_fire_after_timer_delete_returns() {
        let fires = cpu_one_shot_fires_after(|table, id| {
            assert!(table.delete(id));
        });
        assert_eq!(fires, 0, "a POSIX timer fired after timer_delete returned");
    }

    #[test]
    fn cpu_one_shot_is_retired_before_delivery() {
        let table = PosixTimerTable::new();
        let id = table.create_with_clock_kind(2, ClockKind::ProcessCpu, 27, None, 0);
        let spec = TimerSpecNs {
            value: 1_000,
            interval: 0,
        };
        let mut armed_slot = None;
        table
            .arm(id, spec, |armed| {
                armed_slot = Some((armed.slot.clone(), armed.generation));
                None
            })
            .expect("arm");
        let (slot, generation) = armed_slot.expect("armed");
        let outcome = fire_if_current(&slot, generation, spec, false, &|| {
            assert_eq!(slot.armed_at_ns.load(Ordering::Acquire), 0);
            assert_ne!(slot.generation.load(Ordering::Acquire), generation);
            true
        });
        assert_eq!(outcome, FireOutcome::Retired);
        assert_eq!(table.remaining(id).expect("timer exists").value, 0);
        assert!(table.delete(id));
    }

    #[test]
    fn cpu_driver_does_not_fire_after_disarming_settime_returns() {
        let fires = cpu_one_shot_fires_after(|table, id| {
            let _ = table
                .arm(id, TimerSpecNs::DISARM, no_firing)
                .expect("disarm");
        });
        assert_eq!(
            fires, 0,
            "a POSIX timer fired after a disarming timer_settime returned"
        );
    }

    #[test]
    fn cpu_driver_stale_step_leaves_replacement_arm_alone() {
        let (table, ballast) = table_with_ballast();
        let id = table.create_with_clock_kind(2, ClockKind::ProcessCpu, 27, None, 0);
        let spec = TimerSpecNs {
            value: 1_000,
            interval: 1_000,
        };
        // Sample 0 anchors the due point, sample 1 = first expiry
        // (delivered), sample 2 parks with the next periodic expiry already
        // reached.
        let (fires, resume, _stale) =
            arm_parked_cpu_driver(&table, id, spec, vec![0, 1_000, 5_000], 2);
        // timer_settime replaces the arm. The stale driver must neither
        // deliver the old setting's next expiry nor charge an overrun to the
        // replacement (which enrols no driver of its own here).
        let mut replacement = None;
        table
            .arm(
                id,
                TimerSpecNs {
                    value: 1_000_000_000,
                    interval: 1_000_000_000,
                },
                |armed| {
                    replacement = Some((armed.slot.clone(), armed.generation));
                    None
                },
            )
            .expect("re-arm");
        resume.send(()).expect("driver still parked");
        assert!(table.delete(ballast));
        assert!(!table.owner().has_live_thread());
        assert_eq!(
            fires.load(Ordering::SeqCst),
            1,
            "a stale POSIX-timer driver delivered after timer_settime replaced its arm"
        );
        assert_eq!(
            table.getoverrun(id),
            Some(0),
            "a stale POSIX-timer driver charged an overrun to the replacement arm"
        );
        let (slot, generation) = replacement.expect("replacement armed");
        assert!(generation_matches(&slot, generation));
        let _ = table.delete(id);
    }
}
