//! The host venue of the in-guest scheduler zone (EL1 plan 1b).
//!
//! Guest EL1 serves the private futex operations of a zone process in the
//! guest and switches between its threads without a host exit; the host
//! serves the rest of that process's private futex operations (timed waits,
//! `futex_waitv`, requeue, and every wait EL1 forwarded) on the SAME queues,
//! through the same `carrick_sched_core` functions. One queue per process, two
//! venues. The ownership protocol of a parked thread is in
//! `carrick_sched_core`; this module is the host's side of it:
//!
//! - [`zone`]: the tables, when the carrier maps the EL1 region, schedules
//!   threads in the guest (it has the in-kernel GIC, [`enable`]) and the
//!   `CARRICK_EL1_FUTEX=0` bisection hatch is not set.
//! - [`claim`]: take a parked thread for a signal, a timeout, a control wake
//!   or a cancellation; a thread EL1 holds is reached by kicking its vCPU
//!   slot (its executor hands it back at that exit), never by writing it.
//! - [`wake`] / [`requeue_key`]: host wakes, whose woken records the runtime then
//!   hands back to their threads.

use std::sync::{Arc, OnceLock};

use carrick_el1_abi::{Handback, HostClaim, LockWait, RecordRef, SlotId, ZoneTables, zone_tables};

/// The host waits for a bucket lock by spinning, then yielding. A holder is
/// either a host thread in a short critical section or a vCPU inside EL1,
/// which its executor always resumes to completion.
pub struct HostLockWait;

/// A carrier-scoped zone (the x86 CPL0 zone in its carrier's guest RAM).
pub type CarrierZone =
    std::sync::Arc<dyn carrick_sched_core::CarrierZoneWake<carrick_sched_core::ParkedContextWords>>;
type CarrierZoneRef<'a> =
    &'a dyn carrick_sched_core::CarrierZoneWake<carrick_sched_core::ParkedContextWords>;

/// Effects collected while an IPC object and its waiter queue are locked.
/// Storage is uninitialized until a waiter is affected: no population scan,
/// per-transfer heap allocation, or delivery while shared locks are held.
///
/// The process-global zone ([`zone`]) serves when present (ARM). Otherwise
/// a host release reaches the carrier-scoped zone it was built for, if any
/// (#2031: x86 exit-drain releases otherwise lost every zone wake).
pub(crate) struct ObjectWakeDelivery {
    handed: [std::mem::MaybeUninit<RecordRef>; carrick_sched_core::ZONE_RECORDS],
    len: usize,
    slots: [u64; carrick_el1_abi::ZONE_SLOTS / 64],
    carrier: Option<CarrierZone>,
    /// The venue that collected: `handed` and `slots` belong to it.
    collected_in_carrier: bool,
    /// Every vCPU stopped for good: nothing is collected.
    guest_stopped: bool,
}
impl ObjectWakeDelivery {
    pub(crate) fn new() -> Self {
        Self::for_carrier(None)
    }
    pub(crate) fn for_carrier(carrier: Option<CarrierZone>) -> Self {
        Self {
            handed: [const { std::mem::MaybeUninit::uninit() }; carrick_sched_core::ZONE_RECORDS],
            len: 0,
            slots: [0; carrick_el1_abi::ZONE_SLOTS / 64],
            carrier,
            collected_in_carrier: false,
            guest_stopped: false,
        }
    }
    /// Delivers nothing and takes no zone lock (#2955).
    pub(crate) fn to_a_stopped_guest() -> Self {
        Self {
            guest_stopped: true,
            ..Self::new()
        }
    }
    pub(crate) fn collect(&mut self, wake: carrick_el1_abi::ipc::IpcWake) {
        let Self {
            handed,
            len,
            slots,
            carrier,
            collected_in_carrier,
            guest_stopped,
        } = self;
        if *guest_stopped {
            return;
        }
        let collected = if let Some(zone) = zone() {
            collect_object_wake(
                zone,
                &HostLockWait,
                &|owned| crate::el1_zone::complete_object_wake(owned.zone(), owned),
                wake,
                handed,
                len,
                slots,
            )
        } else if let Some(carrier) = carrier.as_deref() {
            *collected_in_carrier = true;
            collect_object_wake(
                carrier.zone(),
                &CarrierLockWait(carrier),
                &|owned| complete_carrier_object_wake(carrier, owned),
                wake,
                handed,
                len,
                slots,
            )
        } else {
            Ok(())
        };
        match collected {
            Ok(()) => {}
            Err(CollectFault::DuplicateDelivery) => {
                carrick_fatal::carrick_fatal!("ipc::wake", "duplicate object waiter delivery");
            }
            Err(CollectFault::Ownership) => {
                carrick_fatal::carrick_fatal!("ipc::wake", "object wake ownership failed")
            }
        }
    }
    pub(crate) fn deliver(self) {
        let carrier = self
            .carrier
            .as_deref()
            .filter(|_| self.collected_in_carrier);
        for record in &self.handed[..self.len] {
            // SAFETY: collect initialized precisely this prefix.
            let record = unsafe { record.assume_init() };
            match carrier {
                Some(carrier) => hand_back_in_carrier(carrier, record),
                None => publish_handback(record),
            }
        }
        for (word, mut bits) in self.slots.into_iter().enumerate() {
            while bits != 0 {
                let index = word * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if let Some(slot) = SlotId::from_index(index) {
                    match carrier {
                        Some(carrier) => carrier.resched(slot),
                        None => resched_slot(slot),
                    }
                }
            }
        }
    }
}

/// A broken invariant [`collect_object_wake`] reports to its one owner.
enum CollectFault {
    DuplicateDelivery,
    Ownership,
}

/// Notify the object's own lanes, then the readable lane of every zone
/// epoll the change queued an item on, collecting into preallocated storage.
fn collect_object_wake<C: carrick_el1_abi::EntryContext>(
    zone: &carrick_sched_core::ZoneTables<C>,
    wait: &impl LockWait<C>,
    completion: &dyn Fn(carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>),
    wake: carrick_el1_abi::ipc::IpcWake,
    handed: &mut [std::mem::MaybeUninit<RecordRef>; carrick_sched_core::ZONE_RECORDS],
    len: &mut usize,
    slots: &mut [u64; carrick_el1_abi::ZONE_SLOTS / 64],
) -> Result<(), CollectFault> {
    let lanes = [
        (wake.readers, carrick_el1_abi::ipc::pipe::WaitFor::Readable),
        (wake.writers, carrick_el1_abi::ipc::pipe::WaitFor::Writable),
    ]
    .into_iter()
    .filter(|(active, _)| *active)
    .map(|(_, direction)| (wake.object, direction))
    .chain(
        wake.epolls
            .iter()
            .map(|epoll| (epoll, carrick_el1_abi::ipc::pipe::WaitFor::Readable)),
    );
    for (object, direction) in lanes {
        let Some(key) = carrick_el1_abi::ipc::object_wait_key(object, direction) else {
            continue;
        };
        let Ok(queue) = zone.object_wait(key, wait, completion) else {
            continue;
        };
        let mut duplicate = false;
        {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = queue.notify_object_host(
                &mut |record| {
                    let Some(slot) = handed.get_mut(*len) else {
                        duplicate = true;
                        return;
                    };
                    slot.write(record);
                    *len += 1;
                },
                &mut |placed| {
                    if placed.resched {
                        let index = usize::from(placed.slot.raw());
                        slots[index / 64] |= 1 << (index % 64);
                    }
                },
                &passes,
            );
            // The owed passes go with the placements' kicks, through the
            // venue `slots` is delivered by (this zone's carrier, or the
            // global kicker), never the global kicker for a carrier zone.
            passes.deliver(|slot| {
                let index = usize::from(slot.raw());
                slots[index / 64] |= 1 << (index % 64);
            });
            owed
        }
        .map_err(|_| CollectFault::Ownership)?;
        if duplicate {
            return Err(CollectFault::DuplicateDelivery);
        }
    }
    Ok(())
}

/// A host thread waiting for a carrier zone's bucket lock. A holder that
/// leaves completion effects to the waiter delivers them to the carrier.
struct CarrierLockWait<'a>(CarrierZoneRef<'a>);

impl LockWait<carrick_sched_core::ParkedContextWords> for CarrierLockWait<'_> {
    fn complete_object_wake(
        &self,
        _: &carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>,
        owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_sched_core::ParkedContextWords,
        >,
    ) {
        complete_carrier_object_wake(self.0, owned);
    }

    fn wait(&self, attempt: u32) -> bool {
        <HostLockWait as LockWait>::wait(&HostLockWait, attempt)
    }
}

/// [`complete_object_wake`] for a carrier zone, on a host thread: there is
/// no stopped CPU to defer to, so completed records go straight back to
/// their native ring owner ([`hand_back_in_carrier`]).
fn complete_carrier_object_wake(
    carrier: CarrierZoneRef<'_>,
    owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_sched_core::ParkedContextWords,
    >,
) {
    let zone = owned.zone();
    let (waker, effects) =
        owned.deliver_handbacks(&mut |record| hand_back_in_carrier(carrier, record));
    let own = match waker {
        carrick_sched_core::Waker::El1 { slot } => Some(slot),
        carrick_sched_core::Waker::Host => None,
    };
    for slot in effects
        .sgi_slots()
        .chain(own.filter(|_| effects.queued_own || effects.misplaced))
    {
        zone.owe_resched(slot);
        carrier.resched(slot);
    }
}

/// [`hand_back_completions_in`] for a carrier-scoped zone (x86 CPL0): the
/// ring defers a completion it could not place to this zone's chain and
/// rings only its venue's doorbell, so the host boundary that consumes the
/// doorbell settles the chain here (#2928). Each record goes back to its
/// native ring owner ([`hand_back_in_carrier`]). A reschedule the carrier
/// could not deliver leaves a halted CPU with work it never runs: a broken
/// invariant.
pub(crate) fn hand_back_carrier_completions(carrier: CarrierZoneRef<'_>) {
    carrier
        .zone()
        .take_completion_handbacks(&CarrierLockWait(carrier), &mut |record| {
            hand_back_in_carrier(carrier, record)
        });
    if let Some(undelivered) = carrier.take_undelivered() {
        carrick_fatal::carrick_fatal!("el1_zone::carrier_handback", "{}", undelivered.0);
    }
}

/// A record a carrier-zone wake handed to the host (no guest slot could
/// take it: every eligible CPU was stopped, e.g. the one serving the exit
/// whose drain woke it). A native thread has no host continuation, so its
/// readiness completion is retained on its owner's queue, exactly like
/// [`route_native_handback_in_zone`]; a stopped driver takes it on entry.
fn hand_back_in_carrier(carrier: CarrierZoneRef<'_>, record: RecordRef) {
    {
        let passes = carrick_sched_core::OwedPasses::new();
        carrier
            .zone()
            .hand_back_to_owner(record, &mut |slot| carrier.resched(slot), &passes);
        passes.deliver(|slot| carrier.resched(slot));
    }
}

/// Sample a native member's host-readiness queue
/// ([`carrick_sched_core::object_wait::ObjectWaitKey::native_host_ready`])
/// before a non-blocking probe of a host object, binding the queue to the
/// member's record incarnation on first use. The member parks with this
/// revision when the probe finds the object not ready, so a readiness
/// notification published after the sample reruns it at once. `None` when
/// no zone serves the member or its queue is contended or retired.
pub(crate) fn host_ready_revision(carrier: Option<&CarrierZone>, record: RecordRef) -> Option<u64> {
    let key = carrick_sched_core::object_wait::ObjectWaitKey::native_host_ready(record)?;
    fn sample<C: carrick_el1_abi::EntryContext>(
        zone: &carrick_sched_core::ZoneTables<C>,
        key: carrick_sched_core::object_wait::ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>),
    ) -> Option<u64> {
        let observe = || {
            zone.object_wait(key, wait, completion)
                .map(|queue| queue.snapshot().revision())
        };
        match observe() {
            Ok(revision) => Some(revision),
            Err(carrick_sched_core::object_wait::ObjectWaitError::Stale) => {
                // First use by this record incarnation. A concurrent binder
                // wins the same generation; either way the next observe sees it.
                let _ = zone.bind_object_wait(key, wait, completion);
                observe().ok()
            }
            Err(_) => None,
        }
    }
    if let Some(zone) = zone() {
        sample(zone, key, &HostLockWait, &|owned| {
            complete_object_wake(owned.zone(), owned)
        })
    } else {
        let carrier = carrier?;
        sample(
            carrier.zone(),
            key,
            &CarrierLockWait(carrier.as_ref()),
            &|owned| complete_carrier_object_wake(carrier.as_ref(), owned),
        )
    }
}

/// Publish a host object's readiness to the member waiting on it: notify
/// its host-readiness queue from a host thread and deliver the wake (the
/// member publishes its call's record again). A member that is not waiting (its queue
/// retired, rebound or empty) is not affected beyond the epoch bump that
/// makes a pending park rerun.
pub(crate) fn notify_host_ready(carrier: Option<&CarrierZone>, record: RecordRef) {
    let Some(key) = carrick_sched_core::object_wait::ObjectWaitKey::native_host_ready(record)
    else {
        return;
    };
    fn notify<C: carrick_el1_abi::EntryContext>(
        zone: &carrick_sched_core::ZoneTables<C>,
        key: carrick_sched_core::object_wait::ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>),
        delivery: &mut ObjectWakeDelivery,
    ) {
        let Ok(queue) = zone.object_wait(key, wait, completion) else {
            return;
        };
        let ObjectWakeDelivery {
            handed, len, slots, ..
        } = delivery;
        let _ = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = queue.notify_object_host(
                &mut |record| {
                    // One member's queue hands back at most that member.
                    if let Some(target) = handed.get_mut(*len) {
                        target.write(record);
                        *len += 1;
                    }
                },
                &mut |placed| {
                    if placed.resched {
                        let index = usize::from(placed.slot.raw());
                        slots[index / 64] |= 1 << (index % 64);
                    }
                },
                &passes,
            );
            // Delivered with the placements' kicks, by `delivery`'s venue.
            passes.deliver(|slot| {
                let index = usize::from(slot.raw());
                slots[index / 64] |= 1 << (index % 64);
            });
            owed
        };
        // A refused notification leaves the epoch unmoved and the member
        // parked: the queue was retired with its record.
    }
    let mut delivery = Box::new(ObjectWakeDelivery::for_carrier(carrier.cloned()));
    if let Some(zone) = zone() {
        notify(
            zone,
            key,
            &HostLockWait,
            &|owned| complete_object_wake(owned.zone(), owned),
            &mut delivery,
        );
    } else if let Some(carrier) = carrier {
        delivery.collected_in_carrier = true;
        notify(
            carrier.zone(),
            key,
            &CarrierLockWait(carrier.as_ref()),
            &|owned| complete_carrier_object_wake(carrier.as_ref(), owned),
            &mut delivery,
        );
    }
    delivery.deliver();
}

/// Metadata readiness uses the same record-owned waits as IPC, with a
/// separately admitted queue and a typed token that IPC cannot construct.
#[derive(Debug)]
pub struct MetadataCompletionWake;

impl carrick_el1_abi::MetadataCompletionWake for MetadataCompletionWake {
    fn publish_and_wake(
        &self,
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        generation: u64,
        response: [u64; 4],
    ) {
        let publish =
            || mailbox.publish_response(response[0], response[1], response[2], response[3]);
        let Some(zone) = zone() else {
            publish();
            return;
        };
        let Some(key) =
            carrick_sched_core::object_wait::ObjectWaitKey::metadata_request(generation)
        else {
            carrick_fatal::carrick_fatal!("metadata::wake", "zero metadata request incarnation");
        };
        let Ok(queue) = zone.object_wait(key, &HostLockWait, &|owned| {
            crate::el1_zone::complete_object_wake(owned.zone(), owned)
        }) else {
            // No zone participant bound a queue (e.g. guest scheduling disabled).
            publish();
            return;
        };
        let mut delivery = ObjectWakeDelivery::new();
        publish();
        let ObjectWakeDelivery {
            handed, len, slots, ..
        } = &mut delivery;
        {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = queue.notify_object_host(
                &mut |record| {
                    let Some(target) = handed.get_mut(*len) else {
                        carrick_fatal::carrick_fatal!(
                            "metadata::wake",
                            "duplicate metadata waiter delivery"
                        );
                    };
                    target.write(record);
                    *len += 1;
                },
                &mut |placed| {
                    if placed.resched {
                        let index = usize::from(placed.slot.raw());
                        slots[index / 64] |= 1 << (index % 64);
                    }
                },
                &passes,
            );
            passes.deliver(crate::el1_zone::resched_slot);
            owed
        }
        .unwrap_or_else(|_| {
            carrick_fatal::carrick_fatal!("metadata::wake", "metadata wake ownership failed")
        });
        drop(queue);
        delivery.deliver();
        fn deliver_space_wake(
            zone: &carrick_el1_abi::ZoneTables,
            _: carrick_sched_core::Waker,
            effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                '_,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
        ) {
            carrick_sched_core::LockWait::complete_object_wake(&HostLockWait, zone, effects);
        }
        zone.notify_metadata_waiters(
            carrick_sched_core::spaces::notification::SpaceReleaseVenue {
                zone,
                waker: carrick_sched_core::Waker::Host,
                deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                    deliver_space_wake,
                ),
            },
        );
    }
}

pub fn notify_transfer_waiters(
    zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
    mm: Option<core::num::NonZeroU64>,
) {
    fn deliver_space_wake(
        zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
        _: carrick_sched_core::Waker,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ) {
        carrick_sched_core::LockWait::complete_object_wake(&HostLockWait, zone, effects);
    }
    zone.notify_transfer_waiters(
        mm,
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                deliver_space_wake,
            ),
        },
    );
}

pub(crate) fn complete_object_wake<C: carrick_el1_abi::EntryContext>(
    zone: &carrick_sched_core::ZoneTables<C>,
    owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>,
) {
    let (waker, effects) = owned.deliver_handbacks(&mut publish_handback);
    let own = match waker {
        carrick_sched_core::Waker::El1 { slot } => Some(slot),
        carrick_sched_core::Waker::Host => None,
    };
    assert!(own.is_some() || (!effects.queued_own && !effects.owes_host_boundary()));
    for slot in effects
        .sgi_slots()
        .chain(own.filter(|_| effects.queued_own))
    {
        if zone.slot_owes_host_placement_resched(slot) {
            zone.owe_resched(slot);
            resched_slot(slot);
        }
    }
    if effects.owes_host_boundary()
        && let Some(slot) = own
    {
        kick_slot(slot);
    }
    // A host wake that placed a thread straight onto a running slot never
    // reaches `deliver_placement`: publish its demand here, after the
    // placement and its SGI (#4142 review P0-3).
    if effects.host_placed || effects.queued_own {
        notify_zone_demand_changed();
    }
}

/// Host object-wait wake delivery for carriers that claim native-service
/// tickets over a retained EL1 region.
pub fn complete_host_object_wake(
    zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
    owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
) {
    complete_object_wake(zone, owned);
}

impl LockWait for HostLockWait {
    fn complete_object_wake(
        &self,
        zone: &carrick_sched_core::ZoneTables,
        owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>,
    ) {
        complete_object_wake(zone, owned);
    }

    fn wait(&self, attempt: u32) -> bool {
        if attempt < 128 {
            std::hint::spin_loop();
        } else {
            std::thread::yield_now();
        }
        true
    }
}

impl LockWait<carrick_el1_abi::Aarch64ParkedContext> for HostLockWait {
    fn complete_object_wake(
        &self,
        zone: &ZoneTables,
        owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ) {
        complete_object_wake(zone, owned);
    }

    fn wait(&self, attempt: u32) -> bool {
        <Self as LockWait>::wait(self, attempt)
    }
}

fn hatch_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("CARRICK_EL1_FUTEX").map_or(true, |value| value.trim() != "0")
    })
}

const ZONE_MODE_GUEST_INTERRUPTS: u8 = 1 << 0;
const ZONE_MODE_SHARED_FUTEX: u8 = 1 << 1;

static GUEST_SCHEDULER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The carrier schedules threads in the guest: its VM has the interrupt
/// controller the in-guest scheduler needs (virtual timer and SGIs taken at
/// EL1). Without it (`CARRICK_HVF_GIC=0`, other backends) the zone is off,
/// exactly as with `CARRICK_EL1_FUTEX=0`: a woken thread could otherwise
/// wait behind a running one with nothing to preempt it.
pub fn enable(guest_interrupts: bool) {
    if guest_interrupts {
        GUEST_SCHEDULER.fetch_or(
            ZONE_MODE_GUEST_INTERRUPTS,
            std::sync::atomic::Ordering::Release,
        );
    } else {
        GUEST_SCHEDULER.fetch_and(
            !ZONE_MODE_GUEST_INTERRUPTS,
            std::sync::atomic::Ordering::Release,
        );
    }
}

/// Enable routing `SharedFutexLocation::File` through [`ZoneTables`]
/// (`FutexQueueKey::SharedObject`) on carriers whose native ring and host
/// dispatcher share the one zone queue (`soft-a64`). HVF stays disabled until
/// the L7b.8 cutover (#4308).
pub fn enable_shared_futex(enabled: bool) {
    if enabled {
        GUEST_SCHEDULER.fetch_or(ZONE_MODE_SHARED_FUTEX, std::sync::atomic::Ordering::Release);
    } else {
        GUEST_SCHEDULER.fetch_and(
            !ZONE_MODE_SHARED_FUTEX,
            std::sync::atomic::Ordering::Release,
        );
    }
}

pub fn shared_futex_enabled() -> bool {
    #[cfg(feature = "test-support")]
    if let Some(enabled) = TEST_SHARED_FUTEX.get() {
        return enabled;
    }
    GUEST_SCHEDULER.load(std::sync::atomic::Ordering::Acquire) & ZONE_MODE_SHARED_FUTEX != 0
}

/// Scoped opt-in for [`enable_shared_futex`], matching [`GuestSchedulerScope`].
pub struct SharedFutexZoneScope(bool);

impl SharedFutexZoneScope {
    pub fn enable(enabled: bool) -> Self {
        let prev = if enabled {
            GUEST_SCHEDULER.fetch_or(ZONE_MODE_SHARED_FUTEX, std::sync::atomic::Ordering::AcqRel)
        } else {
            GUEST_SCHEDULER.fetch_and(!ZONE_MODE_SHARED_FUTEX, std::sync::atomic::Ordering::AcqRel)
        };
        Self(prev & ZONE_MODE_SHARED_FUTEX != 0)
    }
}

impl Drop for SharedFutexZoneScope {
    fn drop(&mut self) {
        enable_shared_futex(self.0);
    }
}

#[cfg(feature = "test-support")]
std::thread_local! {
    static TEST_ZONE: std::cell::Cell<Option<&'static ZoneTables>> = const { std::cell::Cell::new(None) };
    static TEST_SHARED_FUTEX: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Bind a VM-free fixture's real scheduler tables to host operations on this
/// thread. The scoped binding cannot affect parallel tests or escape unwind.
#[cfg(feature = "test-support")]
pub fn with_test_zone<T>(zone: &'static ZoneTables, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<&'static ZoneTables>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_ZONE.set(self.0);
        }
    }
    let _restore = Restore(TEST_ZONE.replace(Some(zone)));
    run()
}

/// Decide [`shared_futex_enabled`] for host operations on this thread, as
/// [`with_test_zone`] decides their zone: [`SharedFutexZoneScope`] would switch
/// it for every test running beside this one.
#[cfg(feature = "test-support")]
pub fn with_test_shared_futex<T>(enabled: bool, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_SHARED_FUTEX.set(self.0);
        }
    }
    let _restore = Restore(TEST_SHARED_FUTEX.replace(Some(enabled)));
    run()
}

/// Publish the installed carrier policy independently of in-guest scheduling.
/// Affinity remains authoritative when the futex-zone hatch is disabled.
pub fn publish_carrier_cpu_count(count: usize) {
    if let Some(zone) = zone_tables() {
        zone.publish_carrier_cpu_count(count);
    }
}

/// The zone tables, if this carrier serves private futexes in the zone.
pub fn zone() -> Option<&'static ZoneTables> {
    #[cfg(feature = "test-support")]
    if let Some(zone) = TEST_ZONE.get() {
        return Some(zone);
    }
    if !hatch_enabled()
        || GUEST_SCHEDULER.load(std::sync::atomic::Ordering::Acquire) & ZONE_MODE_GUEST_INTERRUPTS
            == 0
    {
        return None;
    }
    zone_tables()
}

/// The carrier's in-guest scheduling for as long as this lives: [`enable`]d
/// on creation, and off again once dropped. The flag is process-global, so a
/// carrier whose lifetime is shorter than the process (the soft carrier) holds
/// this instead of leaving the zone on for whatever runs after it.
#[must_use = "dropping the scope turns the guest scheduler off"]
pub struct GuestSchedulerScope(());

impl GuestSchedulerScope {
    pub fn enable(guest_interrupts: bool) -> Self {
        enable(guest_interrupts);
        Self(())
    }
}

impl Drop for GuestSchedulerScope {
    fn drop(&mut self) {
        enable(false);
    }
}

/// The producer knows why it rang the slot. A reschedule can coincide
/// with a host cancellation, so sampling pending host work cannot tell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotWake {
    /// Return to the host to settle its published work.
    HostWork,
    /// Recheck the guest scheduler's reschedule debt.
    Reschedule,
}

/// The carrier's delivery mechanism for a zone slot.
pub type SlotKicker = Box<dyn Fn(SlotId, SlotWake) + Send + Sync>;

/// The last registration's serial, and the registered kicker with the
/// serial of its registration.
static SLOT_KICKER: parking_lot::RwLock<(u64, Option<(u64, SlotKicker)>)> =
    parking_lot::RwLock::new((0, None));

/// One carrier's registration of its slot kicker. Dropping it unregisters
/// exactly this kicker, after any kick already running through it returns:
/// no kick reaches the vCPUs of a carrier that has retired.
#[must_use = "dropping the registration unregisters the kicker"]
pub struct SlotKickerRegistration(u64);

impl Drop for SlotKickerRegistration {
    fn drop(&mut self) {
        let mut kicker = SLOT_KICKER.write();
        if kicker
            .1
            .as_ref()
            .is_some_and(|(serial, _)| *serial == self.0)
        {
            kicker.1 = None;
        }
    }
}

/// Register the carrier's slot kicker for the life of the returned
/// registration. A later registration replaces it.
pub fn register_slot_kicker(kicker: SlotKicker) -> SlotKickerRegistration {
    let mut registered = SLOT_KICKER.write();
    registered.0 += 1;
    let serial = registered.0;
    registered.1 = Some((serial, kicker));
    SlotKickerRegistration(serial)
}

/// Run the registered kicker for `slot`. The kick runs under the read lock
/// (recursively: a waiting unregistration cannot block it), so an
/// unregistration waits for it.
fn run_slot_kicker(slot: SlotId, wake: SlotWake) {
    if let Some((_, kicker)) = SLOT_KICKER.read_recursive().1.as_ref() {
        kicker(slot, wake);
    }
}

/// Force the vCPU on `slot` to exit, so its executor takes back every thread
/// EL1 holds there.
pub fn kick_slot(slot: SlotId) {
    carrick_el1_abi::mark_pending_host_work(usize::from(slot.raw()));
    run_slot_kicker(slot, SlotWake::HostWork);
}

/// Claim `record` for `kind` (with `seq`, only that park). A thread EL1 holds
/// has its slot kicked; the caller then waits for the handback.
pub fn claim(record: RecordRef, seq: Option<u32>, kind: Handback) -> HostClaim {
    let Some(zone) = zone().or_else(zone_tables) else {
        return HostClaim::Stale;
    };
    if zone.requires_native_entry(record) {
        // Only the fault service may complete/cancel its retained operation.
        // A host readiness claim must not interrupt that service with a
        // fabricated completion. Quiescence owners retain the core custody API.
        route_native_handback_in_zone(zone, record);
        return HostClaim::Deferred;
    }
    let outcome = {
        let passes = carrick_sched_core::OwedPasses::new();
        let owed = zone.claim_for_host(
            record,
            seq,
            kind,
            &HostLockWait,
            &|owned| crate::el1_zone::complete_object_wake(owned.zone(), owned),
            &passes,
        );
        passes.deliver(crate::el1_zone::resched_slot);
        owed
    };
    if let HostClaim::El1Held { slot } = outcome {
        kick_slot(slot);
    }
    if zone.requires_native_entry(record) {
        route_native_handback_in_zone(zone, record);
        return HostClaim::Deferred;
    }
    outcome
}

/// Deliver all due exact native parks. HostLockWait is the existing short
/// authority acquisition policy: no fallible refusal discards a timer receipt.
pub fn expire_native_timers(zone: &ZoneTables, now: carrick_sched_core::CounterTick) {
    while zone.native_timer_due(now) {
        if let Some(record) = zone.expire_native_timer(now, &HostLockWait, &|owned| {
            crate::el1_zone::complete_object_wake(owned.zone(), owned)
        }) {
            route_native_handback_in_zone(zone, record);
        }
    }
}

/// Move native deadline serving custody before the departing slot is reused.
/// The Parked claim, enrollment, saved result and original tick stay intact.
/// Host-owned waits retain their existing control-handback continuation.
pub fn hand_back_foreign_timer(slot: SlotId) {
    let Some(zone) = zone() else {
        return;
    };
    let mut transferred = false;
    while let Some(foreign) = zone.take_foreign_timer(slot) {
        if foreign.native {
            transferred = true;
            continue;
        }
        if let HostClaim::Claimed = claim(foreign.record, Some(foreign.seq), Handback::Control) {
            hand_back(&[foreign.record]);
        }
    }
    if transferred {
        deliver_handback_event(HandbackEvent::NativeDeadlineChanged);
    }
}

/// Whether host custody also licenses resuming this thread on the host.
/// Native exception custody belongs to its fault-service checkpoint.
pub fn host_resume_ready(record: RecordRef) -> bool {
    zone()
        .or_else(zone_tables)
        .is_some_and(|zone| zone.host_resume_readiness(record) == Some(true))
}

/// Mint a [`carrick_sched_core::HostZonePark`] proof from the global zone
/// tables and publish `host_continuation` on `record` (§2.1 rule 1).
pub fn mint_host_zone_park(record: RecordRef) -> Option<carrick_sched_core::HostZonePark> {
    zone_tables()?.mint_host_zone_park(record)
}

/// Clear the incarnation-tagged `host_continuation` word published for a host
/// zone wait when that wait is consumed or dropped (§2.1 rule 1).
pub fn clear_host_continuation(record: RecordRef) {
    if let Some(zone) = zone_tables() {
        zone.clear_host_continuation(record);
    }
}

/// Retire a parked thread whose host continuation is gone: free a record
/// the host could claim, or flag one EL1 holds so its slot discards it.
pub fn cancel(record: RecordRef) {
    let Some(zone) = zone_tables() else {
        return;
    };
    let passes = carrick_sched_core::OwedPasses::new();
    let owed = zone.claim_for_host(
        record,
        None,
        Handback::Cancelled,
        &HostLockWait,
        &|owned| crate::el1_zone::complete_object_wake(owned.zone(), owned),
        &passes,
    );
    passes.deliver(crate::el1_zone::resched_slot);
    match owed {
        HostClaim::Claimed | HostClaim::AlreadyHost => {
            if zone.live(record).is_some() {
                zone.free_record(record.id);
            }
        }
        HostClaim::El1Held { slot } => {
            kick_slot(slot);
        }
        HostClaim::Deferred | HostClaim::Stale => {}
    }
}

/// What a host futex wake did: how many waiters it woke, and which of them
/// the runtime hands back to their threads (host-owned with
/// [`Handback::Woken`]). Where the guest schedules, the others are already
/// queued in the guest, never host-owned on the way.
#[derive(Debug, Default)]
pub struct ZoneWake {
    pub count: u32,
    pub handed: Vec<RecordRef>,
}

/// The one queue venue serving an address space's private futexes (#685).
///
/// Every waiter and every waker of one mm, host or EL1, must meet in the
/// same queue. The venue is therefore a function of the address space
/// alone, resolved from its [`MmId`](crate::kernel::MmId) here and nowhere
/// else: never from a per-job cache, which a job that has not refreshed it
/// (or a waker running on another thread's behalf) reads as "no zone"
/// while the mm's other threads park in the zone.
///
/// A carrier either serves private futexes in the zone for every address
/// space or for none: [`zone`] is decided once, by [`enable`] before any
/// executor starts, and never changes for a live carrier. So an mm's venue
/// is fixed for its whole life. The only constructors are
/// [`FutexQueueAuthority::of_mm`] and [`FutexQueueAuthority::of_context`];
/// a caller cannot pick a venue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexQueueAuthority(FutexQueueVenue);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FutexQueueVenue {
    /// The in-guest zone's queues, shared with EL1.
    Zone(ZoneFutexQueue),
    /// The carrier's host `FutexTable` (no zone on this carrier).
    Table,
}

impl FutexQueueAuthority {
    /// The venue of address space `mm`.
    pub fn of_mm(mm: crate::kernel::MmId) -> Self {
        Self(match zone() {
            Some(tables) => FutexQueueVenue::Zone(ZoneFutexQueue { tables, mm }),
            None => FutexQueueVenue::Table,
        })
    }

    /// The venue of the address space `context` runs in.
    pub fn of_context(context: &crate::kernel::KernelContext) -> Self {
        Self::of_mm(context.shared().mm_id())
    }

    /// The zone queue, when the zone serves this address space; `None`: the
    /// host `FutexTable` does.
    pub const fn zone(self) -> Option<ZoneFutexQueue> {
        match self.0 {
            FutexQueueVenue::Zone(queue) => Some(queue),
            FutexQueueVenue::Table => None,
        }
    }

    /// Wake the joiner of a cleared `CLONE_CHILD_CLEARTID` word in this
    /// address space's queue: the host half of a thread retirement whose
    /// in-zone exit did not wake (EL1's wake is all or nothing, so a
    /// declined in-zone exit woke nobody). The caller hands back
    /// `handed`.
    pub fn wake_child_tid(self, futex: &crate::thread::FutexTable, address: u64) -> ZoneWake {
        let wake = match self.0 {
            FutexQueueVenue::Zone(queue) => queue.wake(
                match carrick_personality_linux::sched::MmFutexKey::shared_private(
                    carrick_core::personality::UserVa::new(address),
                ) {
                    Some(key) => key,
                    None => {
                        return ZoneWake {
                            count: 0,
                            handed: Vec::new(),
                        };
                    }
                },
                carrick_personality_linux::thread::CHILD_TID_WAKE_MASK,
                carrick_personality_linux::thread::CHILD_TID_WAKE_COUNT,
            ),
            FutexQueueVenue::Table => ZoneWake {
                count: futex.wake(
                    address,
                    carrick_personality_linux::thread::CHILD_TID_WAKE_COUNT,
                ),
                handed: Vec::new(),
            },
        };
        crate::event_ring::rec_futex_wake(address, wake.count);
        wake
    }
}

/// The zone queue of one address space: the zone tables and the mm whose
/// key (`MmId::raw`, the same key EL1 loads for the task) selects its
/// buckets. Built only by [`FutexQueueAuthority`].
#[derive(Clone, Copy)]
pub struct ZoneFutexQueue {
    tables: &'static ZoneTables,
    mm: crate::kernel::MmId,
}

impl ZoneFutexQueue {
    pub const fn tables(self) -> &'static ZoneTables {
        self.tables
    }

    pub const fn mm(self) -> crate::kernel::MmId {
        self.mm
    }

    /// The zone key of the address space (`ThreadIdentity::mm`, the bucket
    /// context): the ABI spelling of [`Self::mm`].
    pub const fn key(self) -> u64 {
        self.mm.raw()
    }

    /// Host `FUTEX_WAKE(_BITSET)` on this queue.
    pub fn wake(
        self,
        uaddr: carrick_personality_linux::sched::MmFutexKey,
        bitset: u32,
        count: u32,
    ) -> ZoneWake {
        self.wake_key(
            carrick_sched_core::FutexQueueKey::Mm {
                mm: self.key(),
                uaddr: uaddr.scheduler_address(),
            },
            bitset,
            count,
        )
    }

    /// Host `FUTEX_WAKE(_BITSET)` for `key` (MM-scoped or `MAP_SHARED` object).
    pub fn wake_key(
        self,
        key: carrick_sched_core::FutexQueueKey,
        bitset: u32,
        count: u32,
    ) -> ZoneWake {
        wake_key(self.tables, key, bitset, count)
    }

    /// Host `FUTEX_(CMP_)REQUEUE` on this queue ([`requeue_key`]).
    pub fn requeue<E>(
        self,
        from: carrick_personality_linux::sched::MmFutexKey,
        to: carrick_personality_linux::sched::MmFutexKey,
        wake_count: u32,
        requeue_count: u32,
        check: impl FnOnce() -> Result<(), E>,
    ) -> Result<(Vec<RecordRef>, u32), E> {
        self.requeue_key(
            carrick_sched_core::FutexQueueKey::Mm {
                mm: self.key(),
                uaddr: from.scheduler_address(),
            },
            carrick_sched_core::FutexQueueKey::Mm {
                mm: self.key(),
                uaddr: to.scheduler_address(),
            },
            wake_count,
            requeue_count,
            check,
        )
    }

    /// Host `FUTEX_(CMP_)REQUEUE` for `from`/`to` keys (MM-scoped or shared object).
    pub fn requeue_key<E>(
        self,
        from: carrick_sched_core::FutexQueueKey,
        to: carrick_sched_core::FutexQueueKey,
        wake_count: u32,
        requeue_count: u32,
        check: impl FnOnce() -> Result<(), E>,
    ) -> Result<(Vec<RecordRef>, u32), E> {
        requeue_key(self.tables, from, to, wake_count, requeue_count, check)
    }
}

impl std::fmt::Debug for ZoneFutexQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneFutexQueue")
            .field("tables", &std::ptr::from_ref(self.tables))
            .field("mm", &self.mm)
            .finish()
    }
}

impl PartialEq for ZoneFutexQueue {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.tables, other.tables) && self.mm == other.mm
    }
}

impl Eq for ZoneFutexQueue {}

/// Wake every waiter of a lifecycle exit-wait channel (`exit_wait()` of a
/// task's lifecycle page): a carrier-internal rendezvous keyed by the ABI
/// entry mm, not a guest futex, so it does not go through
/// [`FutexQueueAuthority`]. Hands the woken back; `None` without a zone.
pub fn wake_exit_wait_channel(
    mm: carrick_el1_abi::EntryMmKey,
    address: std::num::NonZeroU64,
) -> Option<u32> {
    let zone = zone()?;
    let woken = wake(zone, mm.raw(), address.get(), u32::MAX, u32::MAX);
    hand_back(&woken.handed);
    Some(woken.count)
}

/// Publish one actual physical producer's release through the exact carrier
/// owner's notification source. This uses the existing static zone mapping
/// contract; it does not extend that mapping's lifetime.
pub fn publish_owner_physical_release(
    handle: carrick_el1_abi::El1MmHandle,
    complete: impl Fn(
        &ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
) -> bool {
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    let Some(zone) = zone() else {
        return false;
    };
    // The existing runtime zone venue owns this carrier mapping. Match
    // its adjacent portal identity too: numeric MM/incarnation values
    // alone must never let an old carrier wake its successor.
    let region = carrick_el1_abi::get_el1_region_host_ptr();
    if region == 0
        || region.checked_add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            != Some(zone as *const _ as usize)
    {
        return false;
    }
    let Some(portal) = region.checked_add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize) else {
        return false;
    };
    // SAFETY: zone() returned the initialized retained ABI mapping; the
    // fixed adjacent portal shares that mapping's runtime lifetime.
    let portal = unsafe { &*(portal as *const carrick_el1_abi::MmPortalSlots) };
    if portal.carrier() != Some(handle.carrier()) {
        return false;
    }
    let Some(mm) = std::num::NonZeroU64::new(handle.mm().raw()) else {
        return false;
    };
    let Some(entry) = zone.space_entry(mm) else {
        return false;
    };
    let Ok(source) = entry.notifications(handle.incarnation()) else {
        return false;
    };
    source
        .reserve(SpaceWaitCause::PendingEdit)
        .publish(carrick_sched_core::Waker::Host, &|effects| {
            complete(zone, effects)
        });
    true
}

/// Host `FUTEX_WAKE(_BITSET)` on a zone process: wake up to `count` waiters
/// of `(mm, uaddr)` matching `bitset`. Guest futexes reach it only through
/// [`ZoneFutexQueue::wake`].
fn wake(zone: &ZoneTables, mm: u64, uaddr: u64, bitset: u32, count: u32) -> ZoneWake {
    wake_key(
        zone,
        carrick_sched_core::FutexQueueKey::Mm { mm, uaddr },
        bitset,
        count,
    )
}

fn wake_key(
    zone: &ZoneTables,
    key: carrick_sched_core::FutexQueueKey,
    bitset: u32,
    count: u32,
) -> ZoneWake {
    let mut wake = ZoneWake::default();
    let Some(bucket) = ZoneTables::bucket_of_key(key) else {
        return wake;
    };
    let mut placements = Vec::new();
    let mut transfers = Vec::new();
    let Some(guard) = zone.lock(bucket, &HostLockWait) else {
        return wake;
    };
    // The wake consumes the bucket's guard and runs these callbacks (and
    // every placement) only after releasing it (#3191).
    wake.count = {
        let passes = carrick_sched_core::OwedPasses::new();
        let owed = zone.wake_host_for(
            guard,
            key,
            bitset,
            count,
            schedules_in_guest(),
            &mut |transfer| transfers.push(transfer),
            &mut |placement| placements.push(placement),
            &passes,
        );
        passes.deliver(crate::el1_zone::resched_slot);
        owed
    };
    for placement in placements {
        deliver_placement(Some(placement));
    }
    // A futex_waitv park is queued on other buckets too.
    wake.handed = transfers
        .into_iter()
        .filter_map(|transfer| {
            transfer.finish(&HostLockWait, &|owned| {
                crate::el1_zone::complete_object_wake(owned.zone(), owned)
            })
        })
        .collect();
    wake
}

/// Host `FUTEX_(CMP_)REQUEUE` on a zone process: under both bucket locks,
/// check `check` (the CMP value comparison; `Err` aborts with that errno),
/// wake up to `wake_count` waiters of `from`, then move up to
/// `requeue_count` of the rest to `to`. Returns the woken records and the
/// number moved. Guest futexes reach it only through
/// [`ZoneFutexQueue::requeue_key`].
fn requeue_key<E>(
    zone: &ZoneTables,
    from: carrick_sched_core::FutexQueueKey,
    to: carrick_sched_core::FutexQueueKey,
    wake_count: u32,
    requeue_count: u32,
    check: impl FnOnce() -> Result<(), E>,
) -> Result<(Vec<RecordRef>, u32), E> {
    let (Some(from_bucket), Some(to_bucket)) = (
        ZoneTables::bucket_of_key(from),
        ZoneTables::bucket_of_key(to),
    ) else {
        return Ok((Vec::new(), 0));
    };
    let (first, second) = if from_bucket <= to_bucket {
        (from_bucket, to_bucket)
    } else {
        (to_bucket, from_bucket)
    };
    let mut woken = Vec::new();
    let mut transfers = Vec::new();
    let moved;
    {
        let Some(first_guard) = zone.lock(first, &HostLockWait) else {
            return Ok((woken, 0));
        };
        let second_guard = if second != first {
            zone.lock(second, &HostLockWait)
        } else {
            None
        };
        let (from_guard, to_guard) = match &second_guard {
            Some(second_guard) if from_bucket == first => (&first_guard, second_guard),
            Some(second_guard) => (second_guard, &first_guard),
            None => (&first_guard, &first_guard),
        };
        check()?;
        let mut remaining = wake_count;
        let mut batch = [const { carrick_el1_abi::WakeRecord::Empty }; 64];
        while remaining > 0 {
            let n = zone.wake_for(from_guard, from, u32::MAX, remaining, &mut batch);
            transfers.extend(
                batch
                    .iter_mut()
                    .take(n as usize)
                    .map(|entry| core::mem::replace(entry, carrick_el1_abi::WakeRecord::Empty)),
            );
            if (n as usize) < batch.len() {
                break;
            }
            remaining -= n;
        }
        moved = zone.requeue_for(from_guard, to_guard, from, to, requeue_count);
    }
    woken.extend(transfers.iter_mut().filter_map(|entry| {
        entry.take_ready(&HostLockWait, &|owned| {
            crate::el1_zone::complete_object_wake(owned.zone(), owned)
        })
    }));
    Ok((woken, moved))
}

/// Route an actual kernel group stop through the existing zone ownership
/// protocol. Exact thread identities fence this from other tasks, including
/// tasks sharing an address space. One bounded census per stop; no polling.
pub(crate) fn claim_group_stop(threads: &[crate::kernel::ThreadKey]) {
    let Some(zone) = zone_tables() else {
        return;
    };
    let keys: std::collections::BTreeSet<_> = threads.iter().copied().collect();
    for index in 1..carrick_sched_core::ZONE_RECORDS {
        let Some(id) = u32::try_from(index)
            .ok()
            .and_then(carrick_el1_abi::RecordId::from_raw)
        else {
            continue;
        };
        let record = zone.record_ref(id);
        if thread_key_of(record).is_some_and(|key| keys.contains(&key)) {
            match claim(record, None, Handback::GroupStop) {
                HostClaim::Claimed | HostClaim::AlreadyHost => publish_handback(record),
                HostClaim::El1Held { .. } | HostClaim::Deferred | HostClaim::Stale => {}
            }
        }
    }
}

/// Whether the zone thread `record` is running or runnable in the guest
/// (`Some(true)`: queued, on a vCPU, or claimed by the host to run) or parked
/// there (`Some(false)`); `None` if the record is gone.
pub fn record_runs(record: RecordRef) -> Option<bool> {
    let rec = zone().or_else(zone_tables)?.live(record)?;
    match rec.claim() {
        carrick_el1_abi::Claim::Parked { .. } | carrick_el1_abi::Claim::Transferring { .. } => {
            Some(false)
        }
        carrick_el1_abi::Claim::Queued { .. }
        | carrick_el1_abi::Claim::OnCpu { .. }
        | carrick_el1_abi::Claim::OnCpuRequested { .. }
        | carrick_el1_abi::Claim::Host { .. }
        | carrick_el1_abi::Claim::FirstEntryHost { .. } => Some(true),
        _ => None,
    }
}

/// Exact retained thread binding, independent of vCPU home/foreign scope.
/// One live-record lookup: no record or slot population scan.
pub fn thread_record_runs(record: RecordRef, key: crate::kernel::ThreadKey) -> Option<bool> {
    thread_record_runs_in(zone_tables()?, record, key)
}

fn thread_record_runs_in(
    zone: &ZoneTables,
    record: RecordRef,
    key: crate::kernel::ThreadKey,
) -> Option<bool> {
    let rec = zone.live(record)?;
    let identity = rec.identity();
    if identity.tid != carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw()
        || identity.serial != key.serial.raw()
    {
        return None;
    }
    let claim = rec.claim();
    // The record may be retired/reused during the snapshot. Never project
    // another thread's claim through an old control-slot reference.
    zone.live(record)?;
    match claim {
        carrick_el1_abi::Claim::Parked { .. } | carrick_el1_abi::Claim::Transferring { .. } => {
            Some(false)
        }
        carrick_el1_abi::Claim::Queued { .. }
        | carrick_el1_abi::Claim::OnCpu { .. }
        | carrick_el1_abi::Claim::OnCpuRequested { .. }
        | carrick_el1_abi::Claim::Host { .. }
        | carrick_el1_abi::Claim::FirstEntryHost { .. } => Some(true),
        _ => None,
    }
}

/// Read `key`'s exact zone execution/syscall state from the ARM global zone
/// or the x86 carrier-scoped zone. Contention (`Busy`) yields and re-probes
/// while holding no locks, so `/proc/.../syscall` never returns an errno or
/// partial line under lock contention.
pub(crate) fn thread_syscall_by_record(
    kernel: &crate::kernel::Kernel,
    record: RecordRef,
    key: crate::kernel::ThreadKey,
) -> carrick_sched_core::ZoneSyscallObservation {
    let tid = carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw();
    let serial = Some(key.serial.raw());
    if let Some(zone) = zone_tables() {
        return retry_zone_query::<carrick_el1_abi::Aarch64ParkedContext, _>(&HostLockWait, || {
            zone.record_syscall_observation(record, tid, serial, &HostLockWait, &|owned| {
                complete_object_wake(owned.zone(), owned);
            })
        });
    }
    if let Some(carrier) = kernel.carrier_zone() {
        let wait = CarrierLockWait(carrier.as_ref());
        return retry_zone_query(&wait, || {
            carrier
                .zone()
                .record_syscall_observation(record, tid, serial, &wait, &|owned| {
                    complete_carrier_object_wake(carrier.as_ref(), owned);
                })
        });
    }
    carrick_sched_core::ZoneSyscallObservation::NotFound
}

/// Read `tid`'s exact zone execution/syscall state from the ARM global zone
/// or the x86 carrier-scoped zone (preferring `owner`'s carrier zone when
/// present). Contention yields and re-probes while holding no locks.
pub(crate) fn thread_syscall_by_tid(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    tid: u64,
    expected_serial: Option<u64>,
) -> carrick_sched_core::ZoneSyscallObservation {
    if let Some(zone) = zone_tables() {
        return retry_zone_query::<carrick_el1_abi::Aarch64ParkedContext, _>(&HostLockWait, || {
            zone.thread_syscall_by_tid(tid, expected_serial, &HostLockWait, &|owned| {
                complete_object_wake(owned.zone(), owned);
            })
        });
    }
    let carrier = owner
        .and_then(|owner| owner.carrier_zone())
        .or_else(|| kernel.carrier_zone());
    if let Some(carrier) = carrier {
        let wait = CarrierLockWait(carrier.as_ref());
        return retry_zone_query(&wait, || {
            carrier
                .zone()
                .thread_syscall_by_tid(tid, expected_serial, &wait, &|owned| {
                    complete_carrier_object_wake(carrier.as_ref(), owned);
                })
        });
    }
    carrick_sched_core::ZoneSyscallObservation::NotFound
}

/// Read an authenticated zone record's exact syscall/execution state directly
/// by `RecordRef`, preferring `owner`'s carrier zone on x86 and falling back to
/// the process-global ARM zone.
pub(crate) fn thread_syscall_by_zone_record(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    record: RecordRef,
    tid: u64,
    expected_serial: Option<u64>,
) -> carrick_sched_core::ZoneSyscallObservation {
    if let Some(zone) = zone_tables() {
        return retry_zone_query::<carrick_el1_abi::Aarch64ParkedContext, _>(&HostLockWait, || {
            zone.record_syscall_observation(record, tid, expected_serial, &HostLockWait, &|owned| {
                complete_object_wake(owned.zone(), owned);
            })
        });
    }
    let carrier = owner
        .and_then(|owner| owner.carrier_zone())
        .or_else(|| kernel.carrier_zone());
    if let Some(carrier) = carrier {
        let wait = CarrierLockWait(carrier.as_ref());
        return retry_zone_query(&wait, || {
            carrier.zone().record_syscall_observation(
                record,
                tid,
                expected_serial,
                &wait,
                &|owned| {
                    complete_carrier_object_wake(carrier.as_ref(), owned);
                },
            )
        });
    }
    carrick_sched_core::ZoneSyscallObservation::NotFound
}

/// Resolve the authenticated live identity and guest-visible IDs of `record`
/// (optionally enforcing `required_namespace`). Uses the ARM carrier's
/// per-kernel `ZoneNamespaceSource` when `zone_tables()` serves, or `owner`'s
/// carrier-scoped zone (or `kernel.carrier_zone()`) on x86 CPL0. Returns `None`
/// if no carrier retains a supervisor metadata resolver or namespace disagrees.
pub(crate) fn record_visible_match(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    record: RecordRef,
    required_namespace: Option<carrick_el1_abi::VisibleNamespace>,
) -> Option<carrick_sched_core::ZoneNamespaceMatch> {
    if let Some(zone) = zone_tables() {
        let resolver = kernel.zone_namespace()?;
        return retry_zone_query::<carrick_el1_abi::Aarch64ParkedContext, _>(&HostLockWait, || {
            zone.record_namespace_match(
                record,
                required_namespace,
                |control_slot, lifecycle_page| {
                    resolver.record_namespace_ids(control_slot, lifecycle_page)
                },
            )
        });
    }
    let carrier = owner
        .and_then(|owner| owner.carrier_zone())
        .or_else(|| kernel.carrier_zone())?;
    let wait = CarrierLockWait(carrier.as_ref());
    retry_zone_query(&wait, || {
        carrier.zone().record_namespace_match(
            record,
            required_namespace,
            |control_slot, lifecycle_page| {
                carrier.record_namespace_ids(control_slot, lifecycle_page)
            },
        )
    })
}

/// Find a live zone record inside `caller_namespace` matching `visible_tid`
/// (optionally restricted to `required_mm`) using the carrier's supervisor
/// metadata mapping.
pub(crate) fn find_record_by_visible_tid(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    caller_namespace: carrick_el1_abi::VisibleNamespace,
    visible_tid: u32,
    required_mm: Option<u64>,
    prefer_leader: bool,
) -> Option<carrick_sched_core::ZoneNamespaceMatch> {
    if let Some(zone) = zone_tables() {
        let resolver = kernel.zone_namespace()?;
        return retry_zone_query::<carrick_el1_abi::Aarch64ParkedContext, _>(&HostLockWait, || {
            zone.find_record_by_namespace_member(
                caller_namespace,
                visible_tid,
                required_mm,
                prefer_leader,
                |control_slot, lifecycle_page| {
                    resolver.record_namespace_ids(control_slot, lifecycle_page)
                },
            )
        });
    }
    let carrier = owner
        .and_then(|owner| owner.carrier_zone())
        .or_else(|| kernel.carrier_zone())?;
    let wait = CarrierLockWait(carrier.as_ref());
    retry_zone_query(&wait, || {
        carrier.zone().find_record_by_namespace_member(
            caller_namespace,
            visible_tid,
            required_mm,
            prefer_leader,
            |control_slot, lifecycle_page| {
                carrier.record_namespace_ids(control_slot, lifecycle_page)
            },
        )
    })
}

/// Collect the sorted, deduplicated guest-visible TIDs of all live zone
/// records in `caller_namespace` sharing `mm`.
pub(crate) fn mm_visible_tids(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    caller_namespace: carrick_el1_abi::VisibleNamespace,
    mm: u64,
) -> Vec<u32> {
    if let Some(zone) = zone_tables() {
        let Some(resolver) = kernel.zone_namespace() else {
            return Vec::new();
        };
        let mut tids =
            retry_zone_query::<carrick_el1_abi::Aarch64ParkedContext, _>(&HostLockWait, || {
                let mut collected = Vec::new();
                zone.for_each_mm_namespace_id(
                    caller_namespace,
                    mm,
                    |control_slot, lifecycle_page| {
                        resolver.record_namespace_ids(control_slot, lifecycle_page)
                    },
                    |matched| collected.push(matched.member.get()),
                )?;
                Ok(collected)
            });
        tids.sort_unstable();
        tids.dedup();
        return tids;
    }
    let Some(carrier) = owner
        .and_then(|owner| owner.carrier_zone())
        .or_else(|| kernel.carrier_zone())
    else {
        return Vec::new();
    };
    let wait = CarrierLockWait(carrier.as_ref());
    let mut tids = retry_zone_query(&wait, || {
        let mut collected = Vec::new();
        carrier.zone().for_each_mm_namespace_id(
            caller_namespace,
            mm,
            |control_slot, lifecycle_page| {
                carrier.record_namespace_ids(control_slot, lifecycle_page)
            },
            |matched| collected.push(matched.member.get()),
        )?;
        Ok(collected)
    });
    tids.sort_unstable();
    tids.dedup();
    tids
}

/// Resolve the exact [`crate::kernel::ThreadKey`] recorded on `record` in whichever zone owns it.
pub(crate) fn record_thread_key(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    record: RecordRef,
) -> Option<crate::kernel::ThreadKey> {
    if let Some(zone) = zone_tables() {
        thread_key_in(zone, record)
    } else {
        let carrier = owner
            .and_then(|owner| owner.carrier_zone())
            .or_else(|| kernel.carrier_zone())?;
        thread_key_in(carrier.zone(), record)
    }
}

/// Resolve the Linux TID recorded on `record` in whichever zone owns it.
pub(crate) fn record_tid(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    record: RecordRef,
) -> Option<u32> {
    let key = record_thread_key(kernel, owner, record)?;
    u32::try_from(key.tid.raw()).ok()
}

fn retry_zone_query<Ctx: Copy + Send + Sync + zerocopy::FromZeros, T>(
    wait: &impl LockWait<Ctx>,
    mut probe: impl FnMut() -> Result<T, carrick_sched_core::ParkedSnapshotBusy>,
) -> T {
    let mut attempt = 0u32;
    loop {
        match probe() {
            Ok(value) => return value,
            Err(carrick_sched_core::ParkedSnapshotBusy) => {
                let _ = wait.wait(attempt);
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

/// The kernel thread a record names.
pub fn thread_key_of(record: RecordRef) -> Option<crate::kernel::ThreadKey> {
    thread_key_in(zone().or_else(zone_tables)?, record)
}

fn thread_key_in<Ctx: Copy + Send + Sync + zerocopy::FromZeros>(
    zone: &carrick_sched_core::ZoneTables<Ctx>,
    record: RecordRef,
) -> Option<crate::kernel::ThreadKey> {
    let rec = zone.live(record)?;
    let identity = rec.identity();
    let tid = i32::try_from(identity.tid).ok()?;
    let serial = std::num::NonZeroU64::new(identity.serial)?;
    crate::kernel::ThreadKey::from_zone_identity(tid, serial)
}

/// Outcome of [`read_quiesced_parked_registers`].
///
/// Cold, rare (crash capture only): boxing `Found` would add an allocation
/// for every call solely to shrink the two empty variants.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum QuiescedParkedRegisters {
    /// `key` has no live EL1-parked record right now: it is running, is
    /// host-owned, or its record is gone. The caller's own crash-capture
    /// safe-point protocol owns the answer instead.
    NotParked,
    /// The exact architectural state EL1 saved for `key`, converted to the
    /// core-dump register-file shape.
    Found(carrick_hal::Aarch64CoreRegisters),
    /// A record matched `key`'s identity but changed while it was being
    /// read: refuse to attribute those bytes to `key` rather than publish an
    /// unauthenticated register file.
    Unauthenticated,
}

/// Read `key`'s EL1 save area for address space `mm`, converted to the
/// host's crash-capture register-file shape, if EL1 currently holds it
/// parked (queued on a futex wait queue or a vCPU run queue).
///
/// A thread parked in a syscall resumes directly at EL0 with no host trap
/// pending, exactly as the runtime's zone-residency loader (`materialize_zone`,
/// `carrick-runtime`) overlays it to run: there is no separate "live vCPU
/// state" for a thread EL1 is not currently running, so the same
/// `pc`/`pstate` pair fills every raw/live/resume field of the result,
/// mirroring that loader's field assignments.
///
/// # Safety
///
/// The caller must have already authenticated that no vCPU of address space
/// `mm` can be executing guest code right now (every one of its vCPUs
/// force-exited to the host and its execution-lease set drained) — the
/// crash-capture quiesce barrier does exactly this before it ever polls a
/// register-file quorum. See [`ZoneTables::read_parked_context`] for why that
/// authentication is what makes this read race-free.
pub unsafe fn read_quiesced_parked_registers(
    mm: u64,
    key: crate::kernel::ThreadKey,
) -> QuiescedParkedRegisters {
    // `zone()`, not the raw `zone_tables()`: a carrier with the futex zone or
    // guest scheduling hatched off never parks a thread in EL1 in the first
    // place, so its (still-mapped) records must not be consulted as if they
    // could be authoritative.
    let Some(zone) = zone() else {
        return QuiescedParkedRegisters::NotParked;
    };
    let Ok(tid) = u64::try_from(key.tid.raw()) else {
        return QuiescedParkedRegisters::NotParked;
    };
    // SAFETY: forwarded by the caller (see the doc comment above).
    match unsafe { zone.read_parked_context(mm, tid, key.serial.raw()) } {
        carrick_el1_abi::ParkedContextRead::NotParked => QuiescedParkedRegisters::NotParked,
        carrick_el1_abi::ParkedContextRead::Unauthenticated => {
            QuiescedParkedRegisters::Unauthenticated
        }
        carrick_el1_abi::ParkedContextRead::Found(ctx) => {
            let ctx = ctx.native;
            QuiescedParkedRegisters::Found(carrick_hal::Aarch64CoreRegisters {
                gprs: ctx.x,
                sp_el0: ctx.sp_el0,
                resume_pc: ctx.pc,
                resume_pstate: ctx.pstate,
                pc: ctx.pc,
                pstate: ctx.pstate,
                elr_el1: ctx.pc,
                spsr_el1: ctx.pstate,
                tpidr_el0: ctx.tpidr_el0,
                vregs: ctx.v,
                fpsr: ctx.fpsr as u32,
                fpcr: ctx.fpcr as u32,
            })
        }
    }
}

/// Complete the detached wake claims EL1 transferred at its exit boundary.
pub fn hand_back_completions() {
    if let Some(zone) = zone() {
        hand_back_completions_in(zone);
    }
}

/// Settle every deferred object-wait completion on `zone`'s carrier chain:
/// each `Transferring` record becomes host-owned and goes to its thread's
/// continuation, in the one owned `HostTransfer` publication. EL1 announces
/// that chain only with the venue's pending-host-work doorbell, so every
/// host boundary that consumes the doorbell settles the chain through here
/// (`el1_delegation::deliver_boundary_wakes`), exactly like the owed IPC
/// wakes the same doorbell stands for (#641).
pub(crate) fn hand_back_completions_in(zone: &ZoneTables) {
    zone.take_completion_handbacks(&HostLockWait, &mut |record| {
        publish_handback_in_zone(zone, record, &mut |record| {
            deliver_handback_event(HandbackEvent::Ready(record));
        });
    });
}

/// Prompt `slot`'s vCPU without requesting a host exit. A host placement
/// owes it a reschedule SGI (`ZoneTables::take_resched`), which its run loop
/// raises before the vCPU runs on.
pub fn resched_slot(slot: SlotId) {
    run_slot_kicker(slot, SlotWake::Reschedule);
}

fn deliver_placement(placed: Option<carrick_el1_abi::HostPlacement>) -> bool {
    match placed {
        Some(placement) => {
            if placement.resched
                && zone_tables()
                    .is_none_or(|zone| zone.slot_owes_host_placement_resched(placement.slot))
            {
                resched_slot(placement.slot);
            }
            // The host queued a thread on the slot's zone run queue: demand on
            // the slot's CPU, which a host-loaded thread an executor runs
            // there yields to within a slice. The one funnel of every host
            // placement (a host futex wake, a native handback, a first
            // entry); the scheduler recomputes its deadlines (#4141).
            notify_zone_demand_changed();
            true
        }
        None => false,
    }
}

fn guest_scheduling_hatch_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("CARRICK_EL1_SCHED").map_or(true, |value| value.trim() != "0")
    })
}

/// Whether this carrier schedules its threads in the guest (EL1 plan 1d):
/// a runnable thread goes to an EL1 run queue, never to a host run queue,
/// and an executor with no thread waits in the guest. `CARRICK_EL1_SCHED=0`
/// (exact) is the bisection hatch: host run queues and condvar parks, with
/// the in-guest futex zone still on.
pub fn schedules_in_guest() -> bool {
    guest_scheduling_hatch_enabled() && zone().is_some()
}

/// Count a runnable thread an executor took from a host run queue.
pub fn count_host_queue_claim() {
    if let Some(zone) = zone() {
        zone.counters
            .host_queue_claims
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Count an executor parking on a host run-queue condvar for work.
pub fn count_host_executor_park() {
    if let Some(zone) = zone() {
        zone.counters
            .host_executor_parks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Queue, in the guest, a thread the host made runnable at `generation`
/// (a completed host wait, a first run, a control action): a service record
/// ([`Handback::Service`]) that EL1 orders with the rest of a vCPU's run
/// queue and that the vCPU's executor loads when EL1 reaches it. False: no
/// record could be allocated; the caller keeps the thread on the host.
pub fn place_service(
    thread: &crate::kernel::Thread,
    generation: crate::kernel::objects::ExecutionGeneration,
) -> bool {
    let Some(zone) = zone() else {
        return false;
    };
    let affinity_source = thread.control_slot().affinity_source();
    if !affinity_source.is_guest_mapped() {
        return false;
    }
    let identity = carrick_el1_abi::ThreadIdentity {
        tid: carrick_el1_abi::El1TaskId::from_linux_tid(thread.key().tid.raw()).raw(),
        serial: thread.key().serial.raw(),
        mm: 0,
        file_table: 0,
        generation: generation.raw(),
        affinity_source,
        affinity: thread.affinity().words()[0],
        lifecycle_page: 0,
        control_slot: 0,
    };
    let Ok(record) = zone.alloc_host_runnable(identity) else {
        return false;
    };
    #[cfg(all(feature = "test-support", feature = "deferred-capture-test-control"))]
    if deferred_capture_control::hold(zone, record) {
        return true;
    }
    if deliver_placement({
        let passes = carrick_sched_core::OwedPasses::new();
        let owed = zone.place_from_host(record, &passes);
        passes.deliver(crate::el1_zone::resched_slot);
        owed
    }) {
        return true;
    }
    zone.free_record(record);
    false
}

/// Take a service record the host could not place (host-owned): free it and
/// return the exact row it stood for. `None` for any other record.
pub fn take_unplaced_service(
    record: RecordRef,
) -> Option<(
    crate::kernel::ThreadKey,
    crate::kernel::objects::ExecutionGeneration,
)> {
    let zone = zone_tables()?;
    let rec = zone.live(record)?;
    if rec.handback() != Some(Handback::Service)
        || !matches!(rec.claim(), carrick_el1_abi::Claim::Host { .. })
    {
        return None;
    }
    let key = service_key(record);
    zone.free_record(record.id);
    key
}

/// The exact runnable generation a service record names.
pub fn service_key(
    record: RecordRef,
) -> Option<(
    crate::kernel::ThreadKey,
    crate::kernel::objects::ExecutionGeneration,
)> {
    let zone = zone_tables()?;
    let rec = zone.live(record)?;
    let key = thread_key_of(record)?;
    Some((
        key,
        crate::kernel::objects::ExecutionGeneration::from_raw(rec.identity().generation),
    ))
}

/// How the host hands a zone thread back to its host continuation (its zone
/// wait becomes ready and the scheduler makes it runnable). Registered by
/// the carrier with its scheduler.
#[derive(Clone, Copy, Debug)]
pub enum HandbackEvent<'a> {
    /// Queue evacuation finished; deferred identity filtering has not begun.
    DeferredCaptured(&'a [RecordRef]),
    /// A host-owned record can be offered to its continuation.
    Ready(RecordRef),
    /// A native queue retained work without a live driver. Wake execution
    /// capacity through the scheduler control epoch, without a host task row.
    NativeQueued,
    /// A slot's zone run queue gained or revealed runnable work on a guest CPU
    /// (`deliver_placement`, `probe_held_completions`,
    /// `el1_delegation::deliver_boundary_wakes`, or
    /// `carrier_loop::publish_stopped_zone_slot`). The zone demand on that
    /// guest CPU changed: the host preemption driver recomputes its fairness
    /// deadlines, so a host-loaded thread the slot's executor runs yields to
    /// it within a slice (#4141).
    ZoneDemandChanged,
    /// Deadline serving custody moved to the carrier's lifetime driver.
    NativeDeadlineChanged,
}

pub type HandbackPublisher = Arc<dyn Fn(HandbackEvent<'_>) + Send + Sync>;

static HANDBACK_PUBLISHER: parking_lot::RwLock<Option<HandbackPublisher>> =
    parking_lot::RwLock::new(None);

/// How a carrier's native deadline driver learns that the zone's earliest
/// native deadline moved ([`HandbackEvent::NativeDeadlineChanged`]). Neither
/// carrier's executor consumes `zone.native_timed_park()`, so neither pokes
/// executor control here — poking control while `settle_idle_exit` runs inside
/// `run_idle_peer` self-kicks the still-live `GuestIdleTarget::Zone(0)` slot
/// (#4142).
#[derive(Clone)]
pub enum CarrierDeadlineNotice {
    /// HVF's runtime directory: its driver serves the carrier of the live
    /// scheduler only, so it is notified only while that scheduler is live.
    /// A retired scheduler's driver is never woken.
    WhileSchedulerLive(Arc<dyn Fn() + Send + Sync>),
    /// The soft A64 seat: its deadline driver is
    /// notified unconditionally (a seat may run with no scheduler registered),
    /// and executor control is never poked.
    Unconditional(Arc<dyn Fn() + Send + Sync>),
}

/// The handback publisher of a carrier's scheduler: one implementation for
/// every backend (HVF and soft A64 carried their own copies of this match
/// until #4141). The scheduler serves each event
/// ([`crate::kernel::scheduler::Scheduler::serve_handback_event`]); a moved
/// native deadline also reaches the carrier's deadline driver as its
/// [`CarrierDeadlineNotice`] says; a ready record also wakes `ready`, a
/// carrier thread parked on its own handback (the soft A64 seat claim's
/// first touch).
pub fn carrier_handback_publisher(
    scheduler: std::sync::Weak<crate::kernel::scheduler::Scheduler>,
    deadline: Option<CarrierDeadlineNotice>,
    ready: Option<Arc<crate::dispatch::carrier_loop::SingleCarrierHandbackWait>>,
) -> HandbackPublisher {
    // Host fairness is not the publisher's: only a running preemption
    // driver's `HostFairnessOwner` takes it from EL1 (#4142 review P1).
    Arc::new(move |event| {
        if let (HandbackEvent::Ready(record), Some(ready)) = (event, ready.as_ref()) {
            ready.notify_ready(record);
        }
        let live = scheduler.upgrade();
        if matches!(event, HandbackEvent::NativeDeadlineChanged) {
            match (deadline.as_ref(), live.as_ref()) {
                (Some(CarrierDeadlineNotice::WhileSchedulerLive(notify)), Some(_))
                | (Some(CarrierDeadlineNotice::Unconditional(notify)), _) => notify(),
                _ => {}
            }
        }
        if let Some(scheduler) = live {
            scheduler.serve_handback_event(event);
        }
    })
}

/// Register the handback publisher of the carrier's current scheduler. Each
/// start of the executor pool registers its own scheduler (a carrier may run
/// several containers in turn): a publisher of a retired scheduler would drop
/// every handback.
pub fn register_handback_publisher(publisher: HandbackPublisher) {
    *HANDBACK_PUBLISHER.write() = Some(publisher);
}

/// Bind a VM-free fixture's scheduler handback publisher for the duration of
/// one serial test, restoring the process-global carrier publisher afterward.
#[cfg(any(test, feature = "test-support"))]
pub fn with_test_handback_publisher<T>(publisher: HandbackPublisher, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<HandbackPublisher>);
    impl Drop for Restore {
        fn drop(&mut self) {
            *HANDBACK_PUBLISHER.write() = self.0.take();
        }
    }
    let _restore = Restore(HANDBACK_PUBLISHER.write().replace(publisher));
    run()
}

/// Hand host-owned zone threads back to their host continuations: each
/// zone wait becomes ready and the scheduler makes its thread runnable.
pub fn hand_back(records: &[RecordRef]) {
    for record in records {
        publish_handback(*record);
    }
}

fn publish_handback(record: RecordRef) {
    if let Some(zone) = zone_tables() {
        publish_handback_in_zone(zone, record, &mut |record| {
            deliver_handback_event(HandbackEvent::Ready(record));
        });
    } else {
        deliver_handback_event(HandbackEvent::Ready(record));
    }
}

fn publish_handback_in_zone(
    zone: &ZoneTables,
    record: RecordRef,
    publish: &mut impl FnMut(RecordRef),
) {
    zone.counters
        .host_handbacks
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if route_native_handback_in_zone(zone, record) {
        return;
    }
    if route_first_entry_in_zone(zone, record) {
        return;
    }
    publish(record);
}

/// Route at readiness publication, before any scheduler row or reactor event
/// can be produced. Physical host custody does not create a native thread's
/// host continuation: exception and scalar IPC readiness retain the ring owner.
pub(crate) fn route_native_handback(record: RecordRef) -> bool {
    zone()
        .or_else(zone_tables)
        .is_some_and(|zone| route_native_handback_in_zone(zone, record))
}

/// Affinity publication owes a scan after all graph/identity locks are gone.
pub fn probe_held_completions() {
    if let Some(zone) = zone_tables() {
        let mut effects = carrick_sched_core::WakeEffects::default();
        let placed = zone.probe_held(&mut effects);
        for slot in effects.sgi_slots() {
            zone.owe_resched(slot);
            resched_slot(slot);
        }
        if placed > 0 {
            notify_zone_demand_changed();
        }
    }
}

/// Tell the carrier's scheduler that zone-queued demand on a guest CPU
/// changed, so the host preemption driver recomputes fairness deadlines
/// (#4141).
/// The one neutral read of zone demand on guest CPU `cpu` for `kernel`'s
/// carrier: threads queued on that CPU's slots in the process-global zone
/// (ARM EL1) or, with none, in the kernel's carrier-scoped zone (x86 CPL0).
/// Every preemption query reads demand here, never one ISA's zone (#4142
/// review P0-2).
pub(crate) fn zone_demand_on_cpu(kernel: &crate::kernel::Kernel, cpu: u32) -> usize {
    match zone() {
        Some(zone) => zone.queued_on_cpu(cpu),
        None => kernel.carrier_zone_queued_on_cpu(cpu),
    }
}

pub(crate) fn notify_zone_demand_changed() {
    deliver_handback_event(HandbackEvent::ZoneDemandChanged);
}

fn route_native_handback_in_zone(zone: &ZoneTables, record: RecordRef) -> bool {
    let Some(rec) = zone.live(record) else {
        return false;
    };
    if !rec.needs_native_handback() {
        return false;
    }
    let Some(outcome) = ({
        let passes = carrick_sched_core::OwedPasses::new();
        let owed = zone.place_native_handback(record, &passes);
        passes.deliver(crate::el1_zone::resched_slot);
        owed
    }) else {
        return false;
    };
    if let carrick_sched_core::NativePlacement::Placed(placement) = outcome {
        deliver_placement(Some(placement));
        if !zone.slot(placement.slot).is_live() {
            deliver_handback_event(HandbackEvent::NativeQueued);
        }
        // A queue retained on a stopped/away driver is also stealable. Wake
        // live eligible drivers once; a later driver checks queues on entry.
        if !zone.slot(placement.slot).is_live() && rec.home().is_none() {
            for index in 0..carrick_sched_core::ZONE_SLOTS {
                let slot = SlotId::new(index as u8);
                if zone.slot(slot).is_live() && zone.record_allows_slot(record.id, slot) {
                    zone.owe_resched(slot);
                    resched_slot(slot);
                }
            }
        }
    }
    true
}

/// An uninitialized Born thread has reserved activation capacity, but no
/// continuation to wake. Keep its exact record on an executor service queue.
pub(crate) fn route_first_entry_handback(record: RecordRef) -> bool {
    zone_tables().is_some_and(|zone| route_first_entry_in_zone(zone, record))
}

fn route_first_entry_in_zone(zone: &ZoneTables, record: RecordRef) -> bool {
    let Some(custody) = zone.claim_first_entry_placement(record) else {
        return false;
    };
    let passes = carrick_sched_core::OwedPasses::new();
    let owed = zone.place_first_entry(custody, &passes);
    passes.deliver(crate::el1_zone::resched_slot);
    let custody = match owed {
        Ok(placement) => return deliver_placement(Some(placement)),
        Err(custody) => custody,
    };
    !zone.release_first_entry_placement(custody)
}

fn deliver_handback_event(event: HandbackEvent<'_>) {
    // An auditor may hold a deferred delivery while another execution lane
    // progresses. Never retain the registration lock across its callback.
    let publisher = HANDBACK_PUBLISHER.read().clone();
    if let Some(publisher) = publisher {
        publisher(event);
    }
}

fn capture_handbacks(records: &[RecordRef]) {
    if !records.is_empty() {
        deliver_handback_event(HandbackEvent::DeferredCaptured(records));
    }
}

/// The executor of `slot`, stopped: hand every queued thread the host asked
/// for while EL1 held it to its host continuation (a signal, an exit or
/// exec drain acts on it there).
pub fn hand_back_wanted(slot: SlotId) {
    let Some(zone) = zone() else {
        return;
    };
    let mut wanted = Vec::new();
    {
        let passes = carrick_sched_core::OwedPasses::new();
        let owed = zone.take_host_wanted(slot, &mut |record| wanted.push(record), &passes);
        passes.deliver(crate::el1_zone::resched_slot);
        owed
    };
    for record in wanted {
        publish_handback(record);
    }
}

/// The executor of `slot` is about to park on a host run queue (the
/// `CARRICK_EL1_SCHED=0` hatch): nothing runs its vCPU while it waits, so
/// every thread queued there goes to its host continuation.
pub fn drain_to_host(slot: SlotId) {
    let Some(zone) = zone() else {
        return;
    };
    let mut handed = Vec::new();
    {
        let passes = carrick_sched_core::OwedPasses::new();
        let owed = zone.drain_slot(
            slot,
            &mut |record, discard| {
                if discard {
                    zone.free_record(record.id);
                } else {
                    handed.push(record);
                }
            },
            &passes,
        );
        passes.deliver(crate::el1_zone::resched_slot);
        owed
    };
    for record in handed {
        publish_handback(record);
    }
}

/// Executor `driver` of `slot` entered a blocking inline host wait and lent
/// its guest CPU: its stopped vCPU may hold no thread another vCPU could run,
/// so what is queued there goes elsewhere, and no placement chooses the slot
/// until [`come_back_to_slot`] (`ZoneTables::step_away`). Captured service
/// work returns to its host run queue, where an executor
/// borrowing the lent CPU can claim it.
///
/// Refused when the slot still holds a ring-owned occupancy word
/// ([`SlotLeaveRefusal::RingOccupant`]): the stopped vCPU would hold that
/// address space for the whole host wait, invisibly to every pause (#1100).
pub fn step_away_from_slot(slot: SlotId, driver: u64) -> Result<(), SlotLeaveRefusal> {
    let Some(zone) = zone() else {
        return Ok(());
    };
    refuse_ring_occupant(zone, slot, driver)?;
    #[cfg(all(feature = "test-support", feature = "deferred-capture-test-control"))]
    deferred_capture_control::release_at_step_away(zone, slot, driver);
    let mut records = Vec::new();
    let mut placements = Vec::new();
    let passes = carrick_sched_core::OwedPasses::new();
    let owed = zone.step_away(
        slot,
        driver,
        &mut |record| records.push(record),
        &mut |placement| placements.push(placement),
        &passes,
    );
    passes.deliver(crate::el1_zone::resched_slot);
    if owed {
        settle_vacated(
            zone,
            Some(slot),
            records,
            placements,
            &mut publish_handback,
            &mut capture_handbacks,
        );
    }
    Ok(())
}

/// Why an executor may not stop driving (or step away from) its zone slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SlotLeaveRefusal {
    /// The slot still has a switched record, another executor drives it,
    /// or its vCPU is running (`ZoneTables::leave_slot`).
    #[error("slot {slot:?} retains a switched record, another driver, or a running vCPU")]
    Retained { slot: SlotId },
    /// The stopped vCPU's slot still names `space` with no host task loaded:
    /// an EL1 exit left a ring-owned word behind (#1100). A broken invariant.
    #[error("slot {slot:?} still names ring-installed address space {space} out of the guest")]
    RingOccupant { slot: SlotId, space: u64 },
}

/// The leaving driver's slot may not keep a ring-owned word: only a vCPU in
/// the guest may hold one ([`crate::kernel::ZoneSlotOccupant::Ring`]). A slot
/// another executor drives now is that executor's to judge.
fn refuse_ring_occupant(
    zone: &ZoneTables,
    slot: SlotId,
    driver: u64,
) -> Result<(), SlotLeaveRefusal> {
    if zone.slot(slot).driver() != Some(driver) {
        return Ok(());
    }
    match crate::kernel::zone_slot_occupant_in(zone, slot) {
        crate::kernel::ZoneSlotOccupant::Ring { space } => {
            Err(SlotLeaveRefusal::RingOccupant { slot, space })
        }
        _ => Ok(()),
    }
}

/// The vCPU of carrier-zone `slot` (x86 CPL0) leaves the guest for as long
/// as its executor waits on the host run queue, and has no guest idle entry
/// of its own (the boot CPU). Nothing serves the slot's timer meanwhile, so
/// a thread parked there with a deadline would sleep until the executor came
/// back, however long its host wait lasts (#3563). The slot lends its timed
/// parks to the carrier deadline heap, and every live peer is resched: each
/// adopts, at its timer check, the parks whose threads may run on it.
/// Returns the parks lent.
pub(crate) fn lend_carrier_slot_timers(carrier: &CarrierZone, slot: SlotId) -> usize {
    let zone = carrier.zone();
    let lent = zone.lend_slot_timers(slot);
    if lent != 0 {
        for index in 0..carrick_sched_core::ZONE_SLOTS {
            if let Some(peer) = SlotId::from_index(index)
                && peer != slot
                && zone.slot(peer).is_live()
            {
                carrier.resched(peer);
            }
        }
    }
    lent
}

/// Executor `driver` of `slot` is back from its blocking host wait.
pub fn come_back_to_slot(slot: SlotId, driver: u64) {
    if let Some(zone) = zone() {
        {
            let passes = carrick_sched_core::OwedPasses::new();
            zone.step_back(slot, driver, &passes);
            passes.deliver(crate::el1_zone::resched_slot);
        }
    }
}

/// Executor `driver` stopped driving `slot`: the mailbox lease the slot
/// follows moved on and it drives `now` instead, or (`now` `None`) it parks
/// with no guest CPU and drives nothing. If nobody took `slot` over, what is
/// queued there leaves; a first-entry thread no live slot will take waits on
/// `now`, while a service thread goes back to its host run queue.
/// Refused while the slot retains a switched record or (#1100) still names a
/// ring-installed address space: a mailbox lease that moves on, or an
/// executor that parks off-guest, must leave its slot vacated.
pub fn leave_slot(slot: SlotId, driver: u64, now: Option<SlotId>) -> Result<(), SlotLeaveRefusal> {
    let Some(zone) = zone() else {
        return Ok(());
    };
    leave_slot_in(zone, slot, driver, now)
}

/// [`leave_slot`] on the tables `zone`.
pub fn leave_slot_in(
    zone: &ZoneTables,
    slot: SlotId,
    driver: u64,
    now: Option<SlotId>,
) -> Result<(), SlotLeaveRefusal> {
    refuse_ring_occupant(zone, slot, driver)?;
    let mut records = Vec::new();
    let mut placements = Vec::new();
    let passes = carrick_sched_core::OwedPasses::new();
    let owed = zone.leave_slot(
        slot,
        driver,
        &mut |record| records.push(record),
        &mut |placement| placements.push(placement),
        &passes,
    );
    passes.deliver(crate::el1_zone::resched_slot);
    if owed {
        settle_vacated(
            zone,
            now,
            records,
            placements,
            &mut publish_handback,
            &mut capture_handbacks,
        );
        Ok(())
    } else {
        Err(SlotLeaveRefusal::Retained { slot })
    }
}

/// Deliver what vacating a slot placed, and place or hand back what it took:
/// a first-entry thread no live slot takes waits on `fallback`, if any. Preserve
/// the incarnation captured at evacuation: another host claimant can retire
/// and reuse the record before this deferred publication runs.
fn settle_vacated(
    zone: &ZoneTables,
    fallback: Option<SlotId>,
    records: Vec<RecordRef>,
    placements: Vec<carrick_el1_abi::HostPlacement>,
    publish: &mut impl FnMut(RecordRef),
    captured: &mut impl FnMut(&[RecordRef]),
) {
    for placement in placements {
        deliver_placement(Some(placement));
    }
    // Deliver already-owed kicks before an observer can delay this batch.
    captured(&records);
    for record in records {
        let Some(rec) = zone.live(record) else {
            continue;
        };
        if rec.is_unadopted_birth() {
            // A Born thread has reserved first-entry capacity, but no host
            // continuation yet. Even a Resumed handback must reach an
            // executor for activation rather than publish a continuation wake.
            if deliver_placement({
                let passes = carrick_sched_core::OwedPasses::new();
                let owed = zone.place_from_host(record.id, &passes);
                passes.deliver(crate::el1_zone::resched_slot);
                owed
            }) {
                continue;
            }
            if deliver_placement(fallback.and_then(|fallback| {
                let passes = carrick_sched_core::OwedPasses::new();
                let owed = zone.requeue_on(fallback, record.id, &passes);
                passes.deliver(crate::el1_zone::resched_slot);
                owed
            })) {
                continue;
            }
        }
        // A captured service record stands for a held host row. Release it
        // through Scheduler::publish_zone_handback instead of admitting this
        // incarnation to another zone queue. Either the away driver or an
        // eligible peer can enter another inline host wait before consuming
        // service work; re-placement lets the same record circulate forever.
        publish(record);
    }
}

/// Bounded observers for signed first-entry ownership witnesses. No observer
/// is installed by product code; callbacks run without the subscription lock.
#[cfg(any(test, feature = "test-support"))]
pub mod first_entry_test_control {
    use super::{HostClaim, RecordRef};
    use std::sync::Arc;

    #[derive(Clone, Copy, Debug)]
    pub enum Event {
        ClosingEntered(Option<RecordRef>),
        ClosingClaim(RecordRef, HostClaim),
        ClosingFinished,
        ExecutorTaken(RecordRef),
        Adopted(RecordRef),
        BeforePublish(crate::kernel::ThreadKey),
        BeforeRetire(RecordRef),
        Retired(RecordRef),
        /// Every first-entry adoption path retires through one closure; this
        /// names the adopted thread, which `Retired` cannot once the record
        /// is freed.
        ThreadRetired(crate::kernel::ThreadKey),
        NextFatal,
    }

    type Observer = Arc<dyn Fn(Event) + Send + Sync>;
    static OBSERVER: parking_lot::RwLock<Option<Observer>> = parking_lot::RwLock::new(None);

    pub struct Subscription;
    impl Drop for Subscription {
        fn drop(&mut self) {
            *OBSERVER.write() = None;
        }
    }

    pub fn subscribe(observer: Observer) -> Subscription {
        let mut current = OBSERVER.write();
        assert!(
            current.is_none(),
            "one signed first-entry witness at a time"
        );
        *current = Some(observer);
        Subscription
    }

    pub fn emit(event: Event) {
        let observer = OBSERVER.read().clone();
        if let Some(observer) = observer {
            observer(event);
        }
    }

    /// Why a first-entry publication was not preceded by its retirement.
    /// The two cases are distinct verdicts: one is the defect, the other an
    /// incomplete observation that must never read as success.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum OrderError {
        /// The old activation was retired only after runnable publication.
        PublishedBeforeRetired(crate::kernel::ThreadKey),
        /// No retirement was ever observed for a published thread.
        RetirementUnobserved(crate::kernel::ThreadKey),
    }

    /// Per-thread ordering of [`Event::ThreadRetired`] before
    /// [`Event::BeforePublish`], independent of which executor path took the
    /// first entry.
    #[derive(Debug, Default)]
    pub struct RetireBeforePublish {
        log: Vec<(crate::kernel::ThreadKey, bool)>,
    }

    impl RetireBeforePublish {
        pub fn observe(&mut self, event: Event) {
            match event {
                Event::ThreadRetired(key) => self.log.push((key, false)),
                Event::BeforePublish(key) => self.log.push((key, true)),
                _ => {}
            }
        }

        /// The number of publications checked, or the first violation.
        pub fn verdict(&self) -> Result<usize, OrderError> {
            let mut published = 0;
            for (index, &(key, is_publish)) in self.log.iter().enumerate() {
                if !is_publish {
                    continue;
                }
                let retired = |entries: &[(crate::kernel::ThreadKey, bool)]| {
                    entries.iter().any(|&(k, p)| k == key && !p)
                };
                if retired(&self.log[..index]) {
                    published += 1;
                } else if retired(&self.log[index..]) {
                    return Err(OrderError::PublishedBeforeRetired(key));
                } else {
                    return Err(OrderError::RetirementUnobserved(key));
                }
            }
            Ok(published)
        }
    }

    #[cfg(test)]
    mod order_tests {
        use super::*;

        fn key(tid: i32) -> crate::kernel::ThreadKey {
            crate::kernel::ThreadKey::from_zone_identity(tid, std::num::NonZeroU64::new(1).unwrap())
                .unwrap()
        }

        #[test]
        fn retirement_before_publication_is_accepted_per_thread() {
            let mut order = RetireBeforePublish::default();
            order.observe(Event::ThreadRetired(key(10)));
            order.observe(Event::BeforePublish(key(10)));
            order.observe(Event::ThreadRetired(key(11)));
            order.observe(Event::BeforePublish(key(11)));
            assert_eq!(order.verdict(), Ok(2));
        }

        #[test]
        fn publication_before_retirement_is_a_violation() {
            let mut order = RetireBeforePublish::default();
            order.observe(Event::BeforePublish(key(10)));
            order.observe(Event::ThreadRetired(key(10)));
            assert_eq!(
                order.verdict(),
                Err(OrderError::PublishedBeforeRetired(key(10)))
            );
        }

        #[test]
        fn another_threads_retirement_does_not_cover_a_publication() {
            let mut order = RetireBeforePublish::default();
            order.observe(Event::ThreadRetired(key(11)));
            order.observe(Event::BeforePublish(key(10)));
            assert_eq!(
                order.verdict(),
                Err(OrderError::RetirementUnobserved(key(10)))
            );
        }
    }

    pub fn closing_entered(
        context: &crate::kernel::KernelContext,
        closing_slot: Option<super::SlotId>,
    ) {
        if OBSERVER.read().is_none() {
            return;
        }
        let record = context.task().threads().into_iter().find_map(|thread| {
            if thread.execution_state().generation().is_some() {
                return None;
            }
            let record = thread.control_slot().zone_record()?;
            let live = super::zone_tables()?.live(record)?;
            // The Closing executor itself is paused. Select a real birth on
            // another driven lane, so its executor can reach the service take.
            (live.last_slot().is_some()
                && live.last_slot() != closing_slot
                && matches!(live.claim(), carrick_el1_abi::Claim::Parked { .. }))
            .then_some(record)
        });
        emit(Event::ClosingEntered(record));
    }

    /// The caller owns activation custody: no reuse or requeue can race the
    /// inspection. Refuse incomplete inspection rather than treating it as clear.
    pub fn links_clear(record: RecordRef) -> Option<bool> {
        struct Deadline(std::time::Instant);
        impl carrick_el1_abi::LockWait<carrick_el1_abi::Aarch64ParkedContext> for Deadline {
            fn wait(&self, _: u32) -> bool {
                std::thread::yield_now();
                self.0.elapsed() < std::time::Duration::from_secs(5)
            }
        }
        // The inspection takes every run-queue lock, and a release that an
        // idle scan enrolled on owes that scan a pass: send it.
        let passes = carrick_sched_core::OwedPasses::new();
        let clear = super::zone_tables()?.first_entry_links_clear_for_test(
            record,
            &Deadline(std::time::Instant::now()),
            &passes,
        );
        passes.deliver(crate::el1_zone::resched_slot);
        clear
    }
}

/// Signed-witness control for the deferred-capture boundary (#695). Armed,
/// once any slot has stepped away (past the workload's first run), it holds
/// the next real service placement (host-owned, unqueued) and
/// queues it on the first slot that may run it just before that slot's
/// driver steps away, so the vacate captures exactly that record. It never
/// creates a record. A hold not released by its deadline goes to the host
/// run queue like any unplaced service record, and the outcome says so.
#[cfg(all(feature = "test-support", feature = "deferred-capture-test-control"))]
pub mod deferred_capture_control {
    use super::{RecordRef, SlotId, ZoneTables, publish_handback};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// How an armed hold ended.
    #[derive(
        ::core::clone::Clone,
        ::core::marker::Copy,
        ::core::fmt::Debug,
        ::core::cmp::Eq,
        ::core::cmp::PartialEq,
    )]
    pub enum HoldOutcome {
        /// No service placement happened while armed.
        NotHeld,
        /// Queued on `slot` immediately before its driver stepped away.
        ReleasedAtStepAway { record: RecordRef, slot: SlotId },
        /// The deadline (or disarm) passed first; handed to the host queue.
        Expired { record: RecordRef },
    }

    struct Hold {
        armed: bool,
        /// A slot stepped away since arming: the workload is past its first
        /// run, so a held thread cannot be the only one able to progress.
        stepped_away: bool,
        held: Option<RecordRef>,
        outcome: HoldOutcome,
        epoch: u64,
    }

    static HOLD: Mutex<Hold> = Mutex::new(Hold {
        armed: false,
        stepped_away: false,
        held: None,
        outcome: HoldOutcome::NotHeld,
        epoch: 0,
    });

    /// One armed hold. Dropping or finishing it disarms and releases any
    /// record still held, so a hold can never strand a thread.
    #[must_use = "finish the hold to read its outcome"]
    pub struct ArmedHold {
        epoch: u64,
        finished: bool,
    }

    /// Arm a hold of the next service placement for at most `deadline`.
    pub fn arm(deadline: Duration) -> ArmedHold {
        let epoch = {
            let mut hold = HOLD
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                !hold.armed && hold.held.is_none(),
                "one deferred-capture hold at a time"
            );
            hold.epoch = hold.epoch.wrapping_add(1);
            hold.armed = true;
            hold.stepped_away = false;
            hold.outcome = HoldOutcome::NotHeld;
            hold.epoch
        };
        let until = Instant::now() + deadline;
        let _expiry = std::thread::Builder::new()
            .name("deferred-capture-hold".into())
            .spawn(move || {
                std::thread::sleep(until.saturating_duration_since(Instant::now()));
                expire(epoch);
            });
        ArmedHold {
            epoch,
            finished: false,
        }
    }

    impl ArmedHold {
        /// Disarm and report how the hold ended.
        pub fn finish(mut self) -> HoldOutcome {
            self.finished = true;
            expire(self.epoch);
            let mut hold = HOLD
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            hold.armed = false;
            hold.outcome
        }
    }

    impl Drop for ArmedHold {
        fn drop(&mut self) {
            if !self.finished {
                expire(self.epoch);
                HOLD.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .armed = false;
            }
        }
    }

    pub(super) fn hold(zone: &ZoneTables, record: carrick_el1_abi::RecordId) -> bool {
        let mut hold = HOLD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !hold.armed
            || !hold.stepped_away
            || hold.held.is_some()
            || hold.outcome != HoldOutcome::NotHeld
        {
            return false;
        }
        hold.held = Some(zone.record_ref(record));
        true
    }

    pub(super) fn release_at_step_away(zone: &ZoneTables, slot: SlotId, driver: u64) {
        let mut hold = HOLD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if hold.armed {
            hold.stepped_away = true;
        }
        let Some(record) = hold.held else {
            return;
        };
        if zone.record_ref(record.id) != record {
            // Retired and reused meanwhile: nothing of this hold remains.
            hold.held = None;
            return;
        }
        if zone.slot(slot).driver() != Some(driver)
            || !zone.slot(slot).is_live()
            || !zone.record_allows_slot(record.id, slot)
        {
            return;
        }
        // The requeue's lock release can owe idle scans a pass (#3083): own
        // the sink and send what it owes on every outcome, never drop it.
        let passes = carrick_sched_core::OwedPasses::new();
        let placed = super::deliver_placement(zone.requeue_on(slot, record.id, &passes));
        passes.deliver(crate::el1_zone::resched_slot);
        if !placed {
            return;
        }
        hold.held = None;
        hold.outcome = HoldOutcome::ReleasedAtStepAway { record, slot };
    }

    fn expire(epoch: u64) {
        let record = {
            let mut hold = HOLD
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if hold.epoch != epoch {
                return;
            }
            let Some(record) = hold.held.take() else {
                return;
            };
            hold.outcome = HoldOutcome::Expired { record };
            record
        };
        // The ordinary path of a service record no slot took.
        publish_handback(record);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use carrick_el1_abi::{Claim, ThreadIdentity};

    #[test]
    fn serial_host_carrier_topology_is_published_with_zone_disabled() {
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let previous = carrick_el1_abi::get_el1_region_host_ptr();
        struct Restore(usize, bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                carrick_el1_abi::record_el1_region_host_ptr(self.0);
                enable(self.1);
            }
        }
        let _restore = Restore(
            previous,
            GUEST_SCHEDULER.load(std::sync::atomic::Ordering::Acquire) & ZONE_MODE_GUEST_INTERRUPTS
                != 0,
        );
        carrick_el1_abi::record_el1_region_host_ptr(region.as_mut_ptr() as usize);
        enable(false);
        let (_, context) = crate::kernel::Kernel::bootstrap_root(
            crate::kernel::RootBootstrap::for_reference_model(
                1,
                crate::thread::ThreadId::synthetic_for_tests(1),
                "zone-disabled-topology".to_owned(),
            )
            .expect("root bootstrap"),
        )
        .expect("root kernel");
        let count = context.kernel().guest_cpu_count();
        context.kernel().publish_guest_cpu_count(count);
        assert!(zone().is_none());
        let raw = carrick_el1_abi::zone_tables().unwrap();
        assert_eq!(raw.carrier_affinity_mask(), Some(u64::MAX >> (64 - count)));
        assert_eq!(raw.carrier_cpu_count(), Some(count));
    }

    #[test]
    fn foreign_parked_thread_projection_uses_exact_incarnation_not_vcpu_home() {
        let zone = heap_zone();
        let own = crate::kernel::ThreadKey::from_zone_identity(
            18,
            std::num::NonZeroU64::new(262).unwrap(),
        )
        .unwrap();
        let other = crate::kernel::ThreadKey::from_zone_identity(
            18,
            std::num::NonZeroU64::new(290).unwrap(),
        )
        .unwrap();
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 18,
                serial: 262,
                mm: 7,
                ..ThreadIdentity::default()
            })
            .unwrap();
        let reference = zone.record_ref(record);
        let control = carrick_el1_abi::ThreadControlSlot::new();
        control.bind_zone_record(reference);
        zone.publish_park(record, zone.next_seq(record));
        assert_eq!(zone.record(record).home(), None);
        assert_eq!(
            thread_record_runs_in(&zone, control.zone_record().unwrap(), own),
            Some(false)
        );
        assert_eq!(thread_record_runs_in(&zone, reference, other), None);
        zone.free_record(record);
        let reused = zone
            .alloc_record(ThreadIdentity {
                tid: 18,
                serial: 290,
                mm: 22,
                ..ThreadIdentity::default()
            })
            .unwrap();
        assert_eq!(reused, record);
        zone.publish_park(reused, zone.next_seq(reused));
        assert_eq!(thread_record_runs_in(&zone, reference, own), None);
        assert_eq!(
            thread_record_runs_in(&zone, zone.record_ref(reused), other),
            Some(false)
        );
    }

    /// #1100 W2b/W2c: a stopped vCPU whose slot still names a space EL1
    /// installed (no host task loaded, so no port) may neither stop being
    /// driven (its mailbox lease moving on, or an off-guest park) nor step
    /// away for a host wait: it would hold that space out of the guest,
    /// invisibly to every pause. Once the word is vacated both proceed.
    /// Serial: the slot's host port table is process-global.
    #[test]
    fn serial_host_a_ring_owned_word_refuses_leave_and_step_away() {
        let zone: &'static ZoneTables = Box::leak(heap_zone());
        let slot = SlotId::new(5);
        let next = SlotId::new(6);
        zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
        zone.spaces.set_idle_ttbr(0x30000);
        let space = zone.spaces.publish_closed(4, 0x10000, 0x10000).unwrap();
        zone.spaces.open(space);
        // EL1's installer: the word, then the gate (no host port behind it).
        assert!(zone.install_space(slot, 4).is_some());
        assert_eq!(
            crate::kernel::zone_slot_occupant_in(zone, slot),
            crate::kernel::ZoneSlotOccupant::Ring { space: 4 }
        );
        let refused = SlotLeaveRefusal::RingOccupant { slot, space: 4 };
        with_test_zone(zone, || {
            assert_eq!(step_away_from_slot(slot, 7), Err(refused));
            assert_eq!(leave_slot(slot, 7, Some(next)), Err(refused));
            assert_eq!(leave_slot(slot, 7, None), Err(refused));
            // Another executor's slot is that executor's to judge.
            assert_eq!(step_away_from_slot(slot, 8), Ok(()));
            assert_eq!(zone.slot(slot).driver(), Some(7));
            zone.release_space(slot);
            assert_eq!(step_away_from_slot(slot, 7), Ok(()));
            zone.step_back(slot, 7, &carrick_sched_core::OwedPasses::new());
            assert_eq!(leave_slot(slot, 7, None), Ok(()));
        });
    }

    fn heap_zone() -> Box<ZoneTables> {
        let layout = std::alloc::Layout::new::<ZoneTables>();
        // SAFETY: all-zero is the valid empty zone state. Box owns this
        // aligned allocation and releases it after the test.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables>();
            assert!(!ptr.is_null());
            Box::from_raw(ptr)
        }
    }

    fn identity(tid: u64) -> ThreadIdentity {
        ThreadIdentity {
            tid,
            serial: tid,
            mm: 7,
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        }
    }

    fn with_group_stop_pair(
        tid: i32,
        sibling_tid: i32,
        body: impl FnOnce(
            &crate::kernel::Kernel,
            &crate::kernel::KernelContext,
            crate::kernel::ThreadKey,
            crate::kernel::ThreadKey,
            &carrick_el1_abi::ZoneTables,
        ),
    ) {
        use crate::kernel::continuation::test_support::bootstrap;
        let (kernel, context) = bootstrap(tid);
        let plan = crate::kernel::ClonePlan::from_flags(
            crate::linux_abi::LinuxCloneFlags::THREAD
                | crate::linux_abi::LinuxCloneFlags::SIGHAND
                | crate::linux_abi::LinuxCloneFlags::VM,
        )
        .unwrap();
        let sibling = kernel
            .clone_thread(
                &context,
                plan,
                crate::thread::ThreadId::synthetic_for_tests(sibling_tid),
                None,
            )
            .unwrap();
        let layout =
            std::alloc::Layout::from_size_align(carrick_el1_abi::EL1_REGION_SIZE as usize, 64)
                .unwrap();
        // SAFETY: an aligned zeroed carrier region is a valid empty ABI image.
        let region = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!region.is_null());
        carrick_el1_abi::record_el1_region_host_ptr(region as usize);
        let zone = carrick_el1_abi::zone_tables().unwrap();
        let key = context.thread().key();
        let sibling_key = sibling.thread().key();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            body(&kernel, &context, key, sibling_key, zone);
        }));
        // Clear the process-global mapping before any assertion may unwind.
        carrick_el1_abi::record_el1_region_host_ptr(0);
        // SAFETY: the original aligned allocation is no longer published.
        unsafe {
            std::alloc::dealloc(region, layout);
        }
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    #[test]
    fn serial_host_group_stop_claims_zone_wait_before_continue() {
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
        let (mut claimed, mut reason, mut sibling_claimed, mut foreign_parked) =
            (false, None, false, false);
        with_group_stop_pair(
            153_900,
            153_901,
            |kernel, context, key, sibling_key, zone| {
                let record = zone
                    .alloc_record(ThreadIdentity {
                        tid: key.tid.raw() as u64,
                        serial: key.serial.raw(),
                        mm: 7,
                        file_table: 1,
                        generation: 1,
                        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                        affinity: 0,
                        lifecycle_page: 0,
                        control_slot: 0,
                    })
                    .unwrap();
                let lane = ObjectWaitKey::new(1, 1).unwrap();
                zone.bind_object_wait(lane, &HostLockWait, &|owned| {
                    crate::el1_zone::complete_object_wake(owned.zone(), owned)
                })
                .unwrap();
                let queue = zone
                    .object_wait(lane, &HostLockWait, &|owned| {
                        crate::el1_zone::complete_object_wake(owned.zone(), owned)
                    })
                    .unwrap();
                queue
                    .park(queue.snapshot(), record, OperationToken::new(1, 1).unwrap())
                    .unwrap();
                drop(queue);
                let sibling_record = zone
                    .alloc_record(ThreadIdentity {
                        tid: sibling_key.tid.raw() as u64,
                        serial: sibling_key.serial.raw(),
                        mm: 7,
                        file_table: 1,
                        generation: 1,
                        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                        affinity: 0,
                        lifecycle_page: 0,
                        control_slot: 0,
                    })
                    .unwrap();
                let foreign_record = zone.alloc_record(identity(153_902)).unwrap();
                for (parked, token) in [(sibling_record, 2), (foreign_record, 3)] {
                    let queue = zone
                        .object_wait(lane, &HostLockWait, &|owned| {
                            crate::el1_zone::complete_object_wake(owned.zone(), owned)
                        })
                        .unwrap();
                    queue
                        .park(
                            queue.snapshot(),
                            parked,
                            OperationToken::new(token, 1).unwrap(),
                        )
                        .unwrap();
                }
                let stop =
                    crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGSTOP)
                        .unwrap();
                let cont =
                    crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGCONT)
                        .unwrap();
                assert!(kernel.stop_task_for_job_control(context.task().key().id, stop, None));
                assert!(kernel.post_signal_to_task(context.task().key().id, cont, None));
                claimed = matches!(zone.record(record).claim(), Claim::Host { .. });
                reason = zone.record(record).handback();
                sibling_claimed = matches!(zone.record(sibling_record).claim(), Claim::Host { .. });
                foreign_parked =
                    matches!(zone.record(foreign_record).claim(), Claim::Parked { .. });
            },
        );
        assert!(
            claimed,
            "group stop must take the parked zone operation before SIGCONT"
        );
        assert_eq!(reason, Some(Handback::GroupStop));
        assert!(sibling_claimed, "every sibling joins the group stop");
        assert!(
            foreign_parked,
            "a distinct thread group sharing the MM is untouched"
        );
        let op = carrick_el1_abi::ipc::IpcOperation {
            kind: carrick_el1_abi::ipc::IpcOpKind::EpollWait,
            ..carrick_el1_abi::ipc::IpcOperation::EMPTY
        };
        assert_eq!(
            crate::kernel::continuation::ipc::interrupted(
                &op,
                crate::kernel::continuation::ipc::IpcCause::Stop,
                crate::kernel::continuation::ipc::CounterClock {
                    now: 1,
                    numer: 1,
                    denom: 1
                },
            ),
            crate::kernel::continuation::ipc::IpcHostOutcome::Complete {
                result: carrick_abi::LINUX_EINTR.guest_retval(),
                sigpipe: false,
            }
        );
    }

    #[test]
    fn serial_claim_group_stop_refuses_native_owned_without_host_continuation() {
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
        with_group_stop_pair(
            153_910,
            153_911,
            |_kernel, _context, key, sibling_key, zone| {
                let alloc_native = |k: crate::kernel::ThreadKey| {
                    let id = zone
                        .alloc_record(ThreadIdentity {
                            tid: k.tid.raw() as u64,
                            serial: k.serial.raw(),
                            mm: 7,
                            file_table: 1,
                            generation: 1,
                            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                            affinity: 0,
                            lifecycle_page: 0,
                            control_slot: 0,
                        })
                        .unwrap();
                    assert!(zone.mark_native_owned(id));
                    id
                };
                let ring_only = alloc_native(key);
                let host_parked = alloc_native(sibling_key);
                let lane = ObjectWaitKey::new(1, 2).unwrap();
                zone.bind_object_wait(lane, &HostLockWait, &|owned| {
                    crate::el1_zone::complete_object_wake(owned.zone(), owned)
                })
                .unwrap();
                for (parked, token) in [(ring_only, 1), (host_parked, 2)] {
                    let queue = zone
                        .object_wait(lane, &HostLockWait, &|owned| {
                            crate::el1_zone::complete_object_wake(owned.zone(), owned)
                        })
                        .unwrap();
                    queue
                        .park(
                            queue.snapshot(),
                            parked,
                            OperationToken::new(token, 1).unwrap(),
                        )
                        .unwrap();
                }
                let _proof = zone
                    .mint_host_zone_park(zone.record_ref(host_parked))
                    .unwrap();
                claim_group_stop(&[key, sibling_key]);
                assert!(matches!(
                    zone.record(ring_only).claim(),
                    Claim::Parked { .. }
                ));
                assert!(!zone.record(ring_only).host_wanted());
                assert_eq!(
                    zone.counters
                        .native_host_claim_refusals
                        .load(std::sync::atomic::Ordering::Relaxed),
                    1
                );
                assert!(matches!(
                    zone.record(host_parked).claim(),
                    Claim::Host { .. }
                ));
                assert_eq!(
                    zone.record(host_parked).handback(),
                    Some(Handback::GroupStop)
                );
            },
        );
    }

    /// Contract kernel.el1.deferred-handback-identity. The slot evacuation
    /// and its publication are separate phases: a control claimant can retire
    /// a host-owned record in between. Publication owes the original thread
    /// only, never a new waiter that reused the record number.
    #[test]
    fn deferred_slot_handback_does_not_wake_a_reused_record() {
        use carrick_conformance_contract::{
            Completeness, ContractId, ContractObservation, ContractRegistry, ExecutionLayer,
            SemanticAssertion, WorkMetric, WorkSnapshot, evaluate,
        };
        use sha2::{Digest, Sha256};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let registry = ContractRegistry::load(root).unwrap();
        let contract = registry
            .require("kernel.el1.deferred-handback-identity")
            .unwrap();
        let mut observations = Vec::new();
        for count in [1, 8, 32] {
            let zone = heap_zone();
            let slot = SlotId::new(3);
            zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
            let mut original = Vec::new();
            for tid in 1..=count {
                let record = zone.alloc_record(identity(tid)).unwrap();
                let seq = zone.next_seq(record);
                zone.publish_park(record, seq);
                assert_eq!(
                    zone.claim_for_host(
                        zone.record_ref(record),
                        Some(seq),
                        Handback::Woken,
                        &HostLockWait,
                        &|owned| crate::el1_zone::complete_object_wake(owned.zone(), owned),
                        &carrick_sched_core::OwedPasses::new()
                    ),
                    HostClaim::Claimed,
                );
                original.push(zone.record_ref(record));
                assert!(
                    zone.requeue_on(slot, record, &carrick_sched_core::OwedPasses::new())
                        .is_some()
                );
            }
            let mut records = Vec::new();
            let mut placements = Vec::new();
            assert!(zone.leave_slot(
                slot,
                7,
                &mut |record| records.push(record),
                &mut |placement| placements.push(placement),
                &carrick_sched_core::OwedPasses::new(),
            ));
            assert_eq!(records.len(), count as usize);
            assert!(placements.is_empty());

            // The other owner completes each original host continuation,
            // frees its record, and a new thread parks in the same slot.
            let mut replacements = Vec::new();
            for old in original {
                assert!(matches!(
                    zone.live(old).unwrap().claim(),
                    Claim::Host { .. }
                ));
                assert_eq!(
                    zone.claim_for_host(
                        old,
                        None,
                        Handback::Cancelled,
                        &HostLockWait,
                        &|owned| { crate::el1_zone::complete_object_wake(owned.zone(), owned) },
                        &carrick_sched_core::OwedPasses::new()
                    ),
                    HostClaim::AlreadyHost,
                );
                zone.free_record(old.id);
                let record = zone
                    .alloc_record(identity(100 + u64::from(old.id.raw())))
                    .unwrap();
                assert_eq!(record, old.id);
                assert_ne!(zone.record_ref(record), old);
                let seq = zone.next_seq(record);
                zone.publish_park(record, seq);
                replacements.push((record, seq));
            }
            let mut published = Vec::new();
            settle_vacated(
                &zone,
                None,
                records,
                placements,
                &mut |record| {
                    published.push(record);
                },
                &mut |_| {},
            );
            assert!(
                published.is_empty(),
                "delayed handback targeted replacement: {published:?}"
            );
            for (record, seq) in replacements {
                assert_eq!(zone.record(record).claim(), Claim::Parked { seq });
            }
            // Count the actual publication callback in this one zone's
            // deferred delivery window, not a process-global counter delta.
            let mut work = WorkSnapshot::new();
            work.insert(WorkMetric::WakePublications, published.len() as u64)
                .unwrap();
            observations.push(ContractObservation {
                contract_id: ContractId::new("kernel.el1.deferred-handback-identity").unwrap(),
                layer: ExecutionLayer::VmFree,
                implementation_revision: format!(
                    "sha256:{:x}",
                    Sha256::new()
                        .chain_update(include_bytes!("el1_zone.rs"))
                        .chain_update(include_bytes!("../../carrick-sched-core/src/lib.rs"))
                        .chain_update(include_bytes!("../../carrick-el1-abi/src/lib.rs"))
                        .finalize()
                ),
                fixture_identity: "unit:deferred_slot_handback_does_not_wake_a_reused_record"
                    .into(),
                scale: count,
                semantic_assertions: vec![SemanticAssertion::pass("replacement_remains_parked")],
                work: Some(work),
                timing: None,
                completeness: Completeness::Complete,
            });
        }
        evaluate(contract, &observations).unwrap();
        for observation in &observations {
            println!("{}", serde_json::to_string(observation).unwrap());
        }
        // The bound must reject even one extra publication at every scale.
        for index in 0..observations.len() {
            let mut extra = observations.clone();
            let mut work = WorkSnapshot::new();
            work.insert(WorkMetric::WakePublications, 1).unwrap();
            extra[index].work = Some(work);
            assert!(
                matches!(
                    evaluate(contract, &extra),
                    Err(
                        carrick_conformance_contract::ContractFailure::WorkBudgetExceeded {
                            metric: WorkMetric::WakePublications,
                            actual: 1,
                            maximum: 0,
                            ..
                        }
                    )
                ),
                "extra wake escaped the structural budget"
            );
        }
    }

    mod serial_host {
        use super::*;

        #[test]
        fn legacy_release_completion_rings_mapped_doorbell_and_returns_exact_operation() {
            use carrick_sched_core::object_wait::{
                ObjectWaitKey, OperationToken, OwnedObjectWakeEffects,
            };
            const SLOT: usize = 3;
            struct Restore(usize);
            impl Drop for Restore {
                fn drop(&mut self) {
                    carrick_el1_abi::record_el1_region_host_ptr(self.0);
                }
            }
            let _restore = Restore(carrick_el1_abi::get_el1_region_host_ptr());
            for host_release in [false, true] {
                let region = carrick_test_support::TestEl1Region::zeroed();
                carrick_el1_abi::record_el1_region_host_ptr(region.as_ptr() as usize);
                // SAFETY: this is the aligned task slot of the retained ABI region.
                let task = unsafe {
                    &*((region.as_ptr() as usize
                        + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                        + SLOT * std::mem::size_of::<carrick_el1_abi::CurrentTask>())
                        as *const carrick_el1_abi::CurrentTask)
                };
                let zone = heap_zone();
                let completion =
                    |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
                        if host_release {
                            carrick_el1::substrate::sched::object_wait::deliver_host_completion(
                                owned.zone(),
                                owned,
                            );
                        } else {
                            carrick_el1::substrate::sched::object_wait::deliver_completion(
                                owned.zone(),
                                SlotId::new(SLOT as u8),
                                owned,
                            );
                        }
                    };
                let key = ObjectWaitKey::new(3, 1).unwrap();
                zone.bind_object_wait(key, &HostLockWait, &completion)
                    .unwrap();
                let held = zone.object_wait(key, &HostLockWait, &completion).unwrap();
                let record = zone
                    .alloc_record(ThreadIdentity {
                        tid: 1845,
                        serial: 1845,
                        mm: 7,
                        file_table: 1,
                        generation: 1,
                        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                        affinity: 0,
                        lifecycle_page: 0,
                        control_slot: 0,
                    })
                    .unwrap();
                let operation = OperationToken::new(1845, 1).unwrap();
                let identity = operation.identity();
                zone.readiness_lock_custody(key)
                    .unwrap()
                    .defer(record, operation, &completion)
                    .unwrap();
                assert!(!task.linux.has_pending_host_work());
                drop(held);
                assert!(
                    task.linux.has_pending_host_work(),
                    "host_release={host_release}"
                );
                assert!(matches!(
                    zone.record(record).claim(),
                    Claim::Transferring { .. }
                ));
                let mut delivered = Vec::new();
                zone.take_completion_handbacks(&HostLockWait, &mut |record| delivered.push(record));
                assert_eq!(delivered, [zone.record_ref(record)]);
                assert_eq!(
                    unsafe { zone.record(record).take_object_operation() }
                        .unwrap()
                        .identity(),
                    identity
                );
                zone.take_completion_handbacks(&HostLockWait, &mut |_| {
                    panic!("duplicate legacy handback")
                });
            }
        }

        #[test]
        fn host_completion_preserves_a_publishing_guests_own_slot() {
            use carrick_el1::substrate::sched::object_wait::{
                clear_test_wake_trace, deliver_host_completion, test_wake_trace,
            };
            use carrick_sched_core::object_wait::{
                ObjectWaitKey, OperationToken, OwnedObjectWakeEffects,
            };
            let zone = heap_zone();
            let slot = SlotId::new(3);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 7, None, 0, &carrick_sched_core::OwedPasses::new());
            assert!(
                zone.occupancy
                    .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, 7)
            );
            zone.enter_guest(slot);
            zone.slot(slot).set_sgi_target(42);
            let completion = |owned: OwnedObjectWakeEffects<
                '_,
                carrick_el1_abi::Aarch64ParkedContext,
            >| deliver_host_completion(owned.zone(), owned);
            let key = ObjectWaitKey::new(3, 1).unwrap();
            let source = zone
                .bind_object_notification_source(key, &HostLockWait, &completion)
                .unwrap();
            let record = zone
                .alloc_record(ThreadIdentity {
                    tid: 1846,
                    serial: 1846,
                    mm: 7,
                    file_table: 1,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            {
                let queue = zone
                    .object_wait_with_completion(key, &HostLockWait, &completion)
                    .unwrap();
                queue
                    .park(
                        queue.snapshot(),
                        record,
                        OperationToken::new(1846, 1).unwrap(),
                    )
                    .unwrap();
            }
            clear_test_wake_trace();
            source
                .reserve()
                .publish(carrick_sched_core::Waker::El1 { slot }, &completion);
            assert!(
                matches!(zone.record(record).claim(), Claim::Queued { slot: target, .. } if target == slot)
            );
            assert!(zone.take_resched(slot));
            assert_eq!(test_wake_trace(), [(slot, 42)]);
        }

        #[test]
        fn deferred_capture_does_not_hold_publisher_registration() {
            struct Restore(Option<HandbackPublisher>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    *HANDBACK_PUBLISHER.write() = self.0.take();
                }
            }
            let _restore = Restore(HANDBACK_PUBLISHER.write().take());
            let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let callback_observed = Arc::clone(&observed);
            let record = RecordRef {
                id: carrick_el1_abi::RecordId::from_raw(1).unwrap(),
                incarnation: 7,
            };
            register_handback_publisher(Arc::new(move |event| {
                let HandbackEvent::DeferredCaptured(records) = event else {
                    panic!("expected deferred capture");
                };
                assert_eq!(records, &[record]);
                let registration = HANDBACK_PUBLISHER.try_write();
                assert!(
                    registration.is_some(),
                    "callback retained registration lock"
                );
                callback_observed.store(true, std::sync::atomic::Ordering::SeqCst);
            }));
            capture_handbacks(&[record]);
            assert!(observed.load(std::sync::atomic::Ordering::SeqCst));
        }

        /// #641: EL1 defers an object-wait completion it cannot place (no
        /// slot in the guest) to the carrier boundary: the record is
        /// `Transferring` with `Handback::Resumed` on the completion chain,
        /// and the slot's pending-host-work doorbell is its only signal. An
        /// idle executor consumes that doorbell through `settle_el1_boundary`
        /// before it waits in the guest again. Consuming the doorbell must
        /// settle the chain it announces; otherwise every vCPU idles in WFI
        /// while the record's thread stays blocked on its host wait forever.
        #[test]
        fn idle_boundary_doorbell_settles_deferred_completion_handback() {
            deferred_completion_reaches_idle_boundary(
                carrick_el1_abi::LinuxTaskState::mark_pending_host_work,
                |_| {},
                false,
            );
        }

        /// #641 (second signed capture): binding a task to the slot between
        /// the deferral and the idle boundary must not erase the doorbell
        /// that announces the stranded completion.
        #[test]
        fn task_binding_keeps_deferred_completion_doorbell() {
            deferred_completion_reaches_idle_boundary(
                carrick_el1_abi::LinuxTaskState::mark_pending_host_work,
                bind_task,
                false,
            );
        }

        /// The same owed work announced through a served-with-work boundary
        /// (EL1 served the call and owes host wakes): rebinding the slot must
        /// move it to the doorbell, not erase it.
        #[test]
        fn task_binding_retires_served_boundary_into_doorbell() {
            deferred_completion_reaches_idle_boundary(
                carrick_el1_abi::LinuxTaskState::record_completed_with_work,
                bind_task,
                false,
            );
        }

        #[test]
        fn deferred_exception_completion_never_publishes_host_readiness() {
            deferred_completion_reaches_idle_boundary(
                carrick_el1_abi::LinuxTaskState::mark_pending_host_work,
                |_| {},
                true,
            );
        }

        #[test]
        fn deferred_exception_completion_retains_an_away_drivers_queue() {
            deferred_completion_reaches_idle_boundary(
                carrick_el1_abi::LinuxTaskState::mark_pending_host_work,
                |slot| {
                    let zone = zone_tables().unwrap();
                    assert!(zone.step_away(
                        SlotId::new(slot as u8),
                        11,
                        &mut |_| panic!("completion is still transferring"),
                        &mut |_| panic!("no queued record yet"),
                        &carrick_sched_core::OwedPasses::new()
                    ));
                },
                true,
            );
        }

        #[test]
        fn deferred_exception_completion_without_a_driver_is_held_until_publication() {
            deferred_completion_reaches_idle_boundary(
                carrick_el1_abi::LinuxTaskState::mark_pending_host_work,
                |slot| {
                    let zone = zone_tables().unwrap();
                    let slot = SlotId::new(slot as u8);
                    let record = zone.slot(slot).host_record().unwrap();
                    zone.unhome(slot, record, 0);
                    assert!(zone.leave_slot(
                        slot,
                        11,
                        &mut |_| panic!("completion is still transferring"),
                        &mut |_| panic!("no queued record yet"),
                        &carrick_sched_core::OwedPasses::new()
                    ));
                },
                true,
            );
        }

        fn bind_task(slot: usize) {
            crate::el1_delegation::publish_current_task(
                slot,
                carrick_el1_abi::El1TaskId::from_linux_tid(2),
                carrick_el1_abi::SnapshotGeneration::from_raw(2_658),
                1,
                2,
                false,
                carrick_el1_abi::ContextGeneration::new(std::num::NonZeroU64::MIN),
            );
        }

        fn deferred_completion_reaches_idle_boundary(
            ring: fn(&carrick_el1_abi::LinuxTaskState),
            between: impl FnOnce(usize),
            exception_owner: bool,
        ) {
            use carrick_sched_core::object_wait::{
                ObjectWaitKey, OperationToken, OwnedObjectWakeEffects,
            };
            use std::sync::Mutex;
            const SLOT: usize = 3;
            struct Restore(Option<HandbackPublisher>, usize);
            impl Drop for Restore {
                fn drop(&mut self) {
                    crate::el1_delegation::clear_el1_region_host_ptr();
                    *HANDBACK_PUBLISHER.write() = self.0.take();
                    carrick_el1_abi::record_el1_region_host_ptr(self.1);
                }
            }
            let previous = (
                HANDBACK_PUBLISHER.write().take(),
                carrick_el1_abi::get_el1_region_host_ptr(),
            );
            let region = carrick_test_support::TestEl1Region::zeroed();
            // Retire the aperture before the backing allocation drops.
            let _restore = Restore(previous.0, previous.1);
            carrick_el1_abi::record_el1_region_host_ptr(region.as_ptr() as usize);
            let task = {
                let at = region.as_ptr() as usize
                    + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + SLOT * std::mem::size_of::<carrick_el1_abi::CurrentTask>();
                // SAFETY: inside the zeroed region; all-zero is an empty task.
                unsafe { &*(at as *const carrick_el1_abi::CurrentTask) }
            };
            let zone = zone_tables().unwrap();
            let ready = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&ready);
            let capacity_wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let seen_capacity = Arc::clone(&capacity_wakes);
            register_handback_publisher(Arc::new(move |event| match event {
                HandbackEvent::Ready(record) => seen.lock().unwrap().push(record),
                HandbackEvent::NativeQueued => {
                    seen_capacity.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                HandbackEvent::DeferredCaptured(_)
                | HandbackEvent::ZoneDemandChanged
                | HandbackEvent::NativeDeadlineChanged => {}
            }));
            // The guest venue (`deliver_completion`): defer what could not be
            // placed, then ring the venue slot's pending-host-work doorbell.
            let completion =
                |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
                    let (_, _, deferred) = owned.defer_handbacks();
                    if deferred {
                        ring(&task.linux);
                    }
                };
            let key = ObjectWaitKey::new(3, 11).unwrap();
            zone.bind_object_wait_with_completion(key, &HostLockWait, &completion)
                .unwrap();
            let ticket = zone
                .admit_object_notification(key, &HostLockWait, &completion)
                .unwrap();
            let record = zone
                .current_or_new(
                    SlotId::new(SLOT as u8),
                    ThreadIdentity {
                        tid: 2,
                        serial: 43,
                        mm: 2,
                        file_table: 1,
                        generation: 267,
                        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                        affinity: 0,
                        lifecycle_page: 0,
                        control_slot: 0,
                    },
                )
                .unwrap();
            let reference = zone.record_ref(record);
            {
                let guard = zone
                    .object_wait_with_completion(key, &HostLockWait, &completion)
                    .unwrap();
                if exception_owner {
                    guard
                        .park_owner_until(
                            guard.snapshot(),
                            record,
                            OperationToken::new(403, 11).unwrap(),
                            0,
                            carrick_sched_core::object_wait::OwnerEntry::Exception,
                        )
                        .unwrap();
                } else {
                    guard
                        .park(
                            guard.snapshot(),
                            record,
                            OperationToken::new(403, 11).unwrap(),
                        )
                        .unwrap();
                }
            }
            ticket.publish(carrick_sched_core::Waker::Host, &completion);
            // The captured #641 state: deferred, unplaced, doorbell rung.
            assert!(matches!(
                zone.record(record).claim(),
                Claim::Transferring { .. }
            ));
            assert_eq!(zone.record(record).handback(), Some(Handback::Resumed));
            assert!(task.linux.has_pending_host_work() || task.linux.served_boundary_pending());
            if exception_owner {
                // No vCPU was in the guest when the fault completion fired.
                // Its returning driver is stopped at this idle boundary.
                zone.drive(
                    SlotId::new(SLOT as u8),
                    11,
                    &carrick_sched_core::OwedPasses::new(),
                );
                zone.publish_slot(
                    SlotId::new(SLOT as u8),
                    2,
                    Some(0),
                    0,
                    &carrick_sched_core::OwedPasses::new(),
                );
                let space = zone.spaces.publish_closed(2, 0x1000, 0).unwrap();
                zone.spaces.open(space);
            }
            between(SLOT);
            // The idle executor's boundary consumes the doorbell.
            let (kernel, _context) = crate::kernel::continuation::test_support::bootstrap(164_100);
            let _ = crate::el1_delegation::settle_el1_boundary(SLOT, &kernel);
            assert!(!task.linux.has_pending_host_work());
            assert!(!task.linux.served_boundary_pending());
            if exception_owner {
                assert!(
                    ready.lock().unwrap().is_empty(),
                    "exception completion offered a host-ready continuation"
                );
                let slot = SlotId::new(SLOT as u8);
                let owner = match zone.record(record).claim() {
                    Claim::Queued { slot: owner, .. } => {
                        assert_eq!(
                            capacity_wakes.load(std::sync::atomic::Ordering::Relaxed),
                            usize::from(!zone.slot(owner).is_live())
                        );
                        owner
                    }
                    Claim::Held { .. } => {
                        assert_eq!(zone.slot(slot).driver(), None);
                        assert_eq!(zone.slot(slot).queued(), 0);
                        assert_eq!(capacity_wakes.load(std::sync::atomic::Ordering::Relaxed), 0);
                        slot
                    }
                    claim => panic!("exception owner lost ring custody: {claim:?}"),
                };
                zone.step_back(slot, 11, &carrick_sched_core::OwedPasses::new());
                // Returning idle entry publishes the driver and probes Held.
                zone.drive_and_publish(
                    slot,
                    11,
                    0,
                    Some(0),
                    carrick_sched_core::AffinitySource::UNBOUND,
                    &carrick_sched_core::OwedPasses::new(),
                );
                assert!(matches!(zone.record(record).claim(), Claim::Queued { .. }));
                assert!(!zone.head_needs_host(owner));
                let selected = zone
                    .switch_in_full(slot, &carrick_sched_core::OwedPasses::new())
                    .or_else(|| zone.steal(slot, &carrick_sched_core::OwedPasses::new()))
                    .unwrap();
                assert_eq!(selected.record(), record);
                let _ = zone.commit_switch_in(slot, selected);
                return;
            }
            assert!(
                matches!(zone.record(record).claim(), Claim::Host { .. }),
                "consumed doorbell left the deferred handback stranded: {:?}",
                zone.record(record).claim()
            );
            assert_eq!(ready.lock().unwrap().as_slice(), &[reference]);
            // SAFETY: the boundary published this exact Host record; the
            // test owns its operation now and returns it.
            assert_eq!(
                unsafe { zone.record(record).take_object_operation() }
                    .unwrap()
                    .index(),
                403
            );
            zone.free_record(record);
        }
    }

    /// #695: the step-away capture boundary reports exactly the host-owned
    /// records queued on the vacated slot, once, in one batch.
    #[test]
    fn step_away_captures_exactly_the_queued_service_record() {
        let zone = heap_zone();
        let slot = SlotId::new(3);
        zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
        let queued = zone.alloc_host_runnable(identity(1)).unwrap();
        let reference = zone.record_ref(queued);
        assert!(
            zone.requeue_on(slot, queued, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        let mut records = Vec::new();
        let mut placements = Vec::new();
        assert!(zone.step_away(
            slot,
            7,
            &mut |record| records.push(record),
            &mut |placement| placements.push(placement),
            &carrick_sched_core::OwedPasses::new(),
        ));
        let mut batches = Vec::new();
        settle_vacated(
            &zone,
            Some(slot),
            records,
            placements,
            &mut |_| {},
            &mut |captured| batches.push(captured.to_vec()),
        );
        assert_eq!(batches, [vec![reference]]);
    }

    /// A service row cannot wait behind drivers doing consecutive inline
    /// host calls. Its first capture transfers readiness to the host queue,
    /// even if another slot could accept it without consuming it yet.
    #[test]
    fn service_capture_publishes_once_across_repeated_step_aways() {
        for steps in [1, 8, 32] {
            for affinity in [0b01, 0b11] {
                let zone = heap_zone();
                let (away, other) = (SlotId::new(0), SlotId::new(1));
                zone.drive(away, 7, &carrick_sched_core::OwedPasses::new());
                zone.drive(other, 8, &carrick_sched_core::OwedPasses::new());
                zone.publish_slot(away, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
                zone.publish_slot(other, 0, Some(1), 0, &carrick_sched_core::OwedPasses::new());
                let record = zone
                    .alloc_host_runnable(ThreadIdentity {
                        affinity,
                        ..identity(1)
                    })
                    .unwrap();
                let reference = zone.record_ref(record);
                assert!(
                    zone.requeue_on(away, record, &carrick_sched_core::OwedPasses::new())
                        .is_some()
                );
                let mut captures = Vec::new();
                let mut published = Vec::new();
                for _ in 0..steps {
                    let mut records = Vec::new();
                    let mut placements = Vec::new();
                    assert!(zone.step_away(
                        away,
                        7,
                        &mut |record| records.push(record),
                        &mut |placement| placements.push(placement),
                        &carrick_sched_core::OwedPasses::new(),
                    ));
                    settle_vacated(
                        &zone,
                        Some(away),
                        records,
                        placements,
                        &mut |record| {
                            assert!(matches!(
                                zone.live(record).unwrap().claim(),
                                Claim::Host { .. }
                            ));
                            published.push(record);
                        },
                        &mut |records| captures.extend_from_slice(records),
                    );
                    // An inline completion returns to the same actor; it need
                    // not pass through the executor's service-head take.
                    zone.step_back(away, 7, &carrick_sched_core::OwedPasses::new());
                }
                assert_eq!(captures, [reference], "steps={steps} affinity={affinity}");
                assert_eq!(zone.slot(away).queued(), 0);
                assert_eq!(published, [reference]);
                assert_eq!(
                    zone.take_service_head(other, &carrick_sched_core::OwedPasses::new()),
                    None
                );
                zone.free_record(record);
            }
        }
    }

    /// Even an eligible peer can enter another inline host wait before
    /// consuming its service head. A captured service row must leave zone
    /// custody instead of bouncing between those drivers indefinitely.
    #[test]
    fn service_capture_does_not_bounce_between_eligible_drivers() {
        for peer_cpu in [0, 1] {
            let zone = heap_zone();
            let slots = [SlotId::new(0), SlotId::new(1)];
            for (index, slot) in slots.into_iter().enumerate() {
                zone.drive(
                    slot,
                    index as u64 + 1,
                    &carrick_sched_core::OwedPasses::new(),
                );
                zone.publish_slot(
                    slot,
                    0,
                    Some(if index == 0 { 0 } else { peer_cpu }),
                    0,
                    &carrick_sched_core::OwedPasses::new(),
                );
            }
            let record = zone
                .alloc_host_runnable(ThreadIdentity {
                    affinity: 1 | (1 << peer_cpu),
                    ..identity(1)
                })
                .unwrap();
            let reference = zone.record_ref(record);
            assert!(
                zone.requeue_on(slots[0], record, &carrick_sched_core::OwedPasses::new())
                    .is_some()
            );
            let mut captures = Vec::new();
            let mut published = Vec::new();
            for turn in 0..8 {
                let index = turn % 2;
                let slot = slots[index];
                let driver = index as u64 + 1;
                let mut records = Vec::new();
                let mut placements = Vec::new();
                assert!(zone.step_away(
                    slot,
                    driver,
                    &mut |record| records.push(record),
                    &mut |placement| placements.push(placement),
                    &carrick_sched_core::OwedPasses::new(),
                ));
                settle_vacated(
                    &zone,
                    Some(slot),
                    records,
                    placements,
                    &mut |record| published.push(record),
                    &mut |records| captures.extend_from_slice(records),
                );
                zone.step_back(slot, driver, &carrick_sched_core::OwedPasses::new());
            }
            assert_eq!(captures, [reference], "peer_cpu={peer_cpu}");
            assert_eq!(published, [reference]);
            assert_eq!(
                zone.slot(slots[0]).queued() + zone.slot(slots[1]).queued(),
                0
            );
            zone.free_record(record);
        }
    }

    #[cfg(all(feature = "test-support", feature = "deferred-capture-test-control"))]
    mod serial_host_deferred_capture_control {
        use super::*;
        use deferred_capture_control::{HoldOutcome, arm};
        use std::time::Duration;

        fn thread(mask: u64) -> &'static crate::kernel::KernelContext {
            let (_, context) = crate::kernel::continuation::test_support::bootstrap(42);
            context
                .thread()
                .set_affinity(carrick_hal::CpuAffinity::from_words(&[mask]));
            // Retain the real control while the leaked zone retains its source.
            let context = Box::leak(Box::new(context));
            let control = context.thread().control_slot();
            // SAFETY: this VM-free fixture pins the control at both aliases.
            unsafe {
                control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
                    core::ptr::from_ref(control).expose_provenance() as u64,
                ));
            }
            context
        }

        fn captures(run: impl FnOnce()) -> Vec<Vec<RecordRef>> {
            struct Restore(Option<HandbackPublisher>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    *HANDBACK_PUBLISHER.write() = self.0.take();
                }
            }
            let _restore = Restore(HANDBACK_PUBLISHER.write().take());
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink = Arc::clone(&seen);
            register_handback_publisher(Arc::new(move |event| {
                if let HandbackEvent::DeferredCaptured(records) = event {
                    sink.lock().unwrap().push(records.to_vec());
                }
            }));
            run();
            seen.lock().unwrap().clone()
        }

        #[test]
        fn hold_is_captured_exactly_once_at_the_next_step_away() {
            let context = thread(1);
            let zone: &'static ZoneTables = Box::leak(heap_zone());
            let slot = SlotId::new(0);
            zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
            let mut outcome = HoldOutcome::NotHeld;
            let batches = captures(|| {
                with_test_zone(zone, || {
                    let hold = arm(Duration::from_secs(10));
                    // Before any step-away the workload may still be in its
                    // first run: nothing is held.
                    step_away_from_slot(slot, 7).expect("step away");
                    zone.step_back(slot, 7, &carrick_sched_core::OwedPasses::new());
                    assert!(place_service(
                        context.thread(),
                        crate::kernel::objects::ExecutionGeneration::from_raw(9)
                    ));
                    // Held: not queued where the guest could run it.
                    assert_eq!(zone.slot(slot).queued(), 0);
                    step_away_from_slot(slot, 7).expect("step away");
                    // The independent actor can finish its inline host call
                    // and enter another before taking scheduler work. A held
                    // service row must not wait behind that actor or be
                    // captured again each time it lends the same CPU.
                    for _ in 0..2 {
                        come_back_to_slot(slot, 7);
                        step_away_from_slot(slot, 7).expect("step away");
                    }
                    outcome = hold.finish();
                });
            });
            let HoldOutcome::ReleasedAtStepAway { record, slot: at } = outcome else {
                panic!("hold was not released at step-away: {outcome:?}");
            };
            assert_eq!(at, slot);
            assert_eq!(batches, [vec![record]]);
        }

        #[test]
        fn nothing_is_held_before_the_first_step_away() {
            let context = thread(1);
            let zone: &'static ZoneTables = Box::leak(heap_zone());
            let slot = SlotId::new(0);
            zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
            let mut outcome = HoldOutcome::NotHeld;
            let batches = captures(|| {
                with_test_zone(zone, || {
                    let hold = arm(Duration::from_secs(10));
                    assert!(place_service(
                        context.thread(),
                        crate::kernel::objects::ExecutionGeneration::from_raw(9)
                    ));
                    // Placed normally on the live slot, not held.
                    assert_eq!(zone.slot(slot).queued(), 1);
                    outcome = hold.finish();
                });
            });
            assert_eq!(outcome, HoldOutcome::NotHeld);
            assert!(batches.is_empty());
        }

        /// #695 signed 20x at 8f932d032: holding a pingpong thread stalls its
        /// partner. A step-away only on a slot the held record may not run on
        /// releases nothing, and the hold expires. An independent actor
        /// stepping away on the record's allowed CPU releases it.
        #[test]
        fn hold_needs_a_step_away_on_an_allowed_cpu() {
            let context = thread(1);
            let zone: &'static ZoneTables = Box::leak(heap_zone());
            let (allowed, other) = (SlotId::new(0), SlotId::new(1));
            zone.drive(allowed, 7, &carrick_sched_core::OwedPasses::new());
            zone.drive(other, 8, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                allowed,
                0,
                Some(0),
                0,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.publish_slot(other, 0, Some(1), 0, &carrick_sched_core::OwedPasses::new());
            let place = || {
                assert!(place_service(
                    context.thread(),
                    crate::kernel::objects::ExecutionGeneration::from_raw(9)
                ));
            };
            // Stall shape: only the partner's slot (another CPU) steps away.
            let mut stalled = HoldOutcome::NotHeld;
            let batches = captures(|| {
                with_test_zone(zone, || {
                    let hold = arm(Duration::from_secs(10));
                    step_away_from_slot(other, 8).expect("step away");
                    zone.step_back(other, 8, &carrick_sched_core::OwedPasses::new());
                    place();
                    step_away_from_slot(other, 8).expect("step away");
                    zone.step_back(other, 8, &carrick_sched_core::OwedPasses::new());
                    stalled = hold.finish();
                });
            });
            assert!(
                matches!(stalled, HoldOutcome::Expired { .. }),
                "{stalled:?}"
            );
            assert!(batches.is_empty(), "{batches:?}");
            // Fixed shape: an independent actor on the allowed CPU steps away.
            let mut released = HoldOutcome::NotHeld;
            let batches = captures(|| {
                with_test_zone(zone, || {
                    let hold = arm(Duration::from_secs(10));
                    step_away_from_slot(other, 8).expect("step away");
                    zone.step_back(other, 8, &carrick_sched_core::OwedPasses::new());
                    place();
                    step_away_from_slot(allowed, 7).expect("step away");
                    released = hold.finish();
                });
            });
            let HoldOutcome::ReleasedAtStepAway { record, slot } = released else {
                panic!("independent actor did not release the hold: {released:?}");
            };
            assert_eq!(slot, allowed);
            assert_eq!(batches, [vec![record]]);
        }

        /// #695 signed 20x at 81de5b7c0: 4 runs resumed the held thread and
        /// it faulted on its own stack. The hold must not change what the
        /// record says or how production settles it: released at a
        /// step-away, the captured record is handed back by `settle_vacated`
        /// exactly as an unheld record queued on that slot is, with its
        /// identity (thread, generation, mm, affinity) unchanged, and the
        /// host handback retains the exact runnable generation.
        #[test]
        fn held_record_is_handed_back_like_a_production_record() {
            let context = thread(3);
            let generation = crate::kernel::objects::ExecutionGeneration::from_raw(9);
            let expected = carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(context.thread().key().tid.raw())
                    .raw(),
                serial: context.thread().key().serial.raw(),
                mm: 0,
                file_table: 0,
                generation: generation.raw(),
                affinity_source: context.thread().control_slot().affinity_source(),
                affinity: 0b11,
                lifecycle_page: 0,
                control_slot: 0,
            };
            // Where one vacated record ends up, and what it says there.
            let run = |held: bool| {
                let zone: &'static ZoneTables = Box::leak(heap_zone());
                let (away, live) = (SlotId::new(0), SlotId::new(1));
                zone.drive(away, 7, &carrick_sched_core::OwedPasses::new());
                zone.drive(live, 8, &carrick_sched_core::OwedPasses::new());
                zone.publish_slot(away, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
                zone.publish_slot(live, 0, Some(1), 0, &carrick_sched_core::OwedPasses::new());
                let mut record = None;
                let batches = captures(|| {
                    with_test_zone(zone, || {
                        if held {
                            let hold = arm(Duration::from_secs(10));
                            step_away_from_slot(live, 8).expect("step away");
                            zone.step_back(live, 8, &carrick_sched_core::OwedPasses::new());
                            assert!(place_service(context.thread(), generation));
                            assert_eq!(zone.slot(away).queued() + zone.slot(live).queued(), 0);
                            step_away_from_slot(away, 7).expect("step away");
                            let HoldOutcome::ReleasedAtStepAway { record: held, slot } =
                                hold.finish()
                            else {
                                panic!("hold was not released at the step-away");
                            };
                            assert_eq!(slot, away);
                            record = Some(held);
                        } else {
                            // Production: the record is already queued on the
                            // slot whose driver steps away.
                            let id = zone.alloc_host_runnable(expected).unwrap();
                            assert!(
                                zone.requeue_on(away, id, &carrick_sched_core::OwedPasses::new())
                                    .is_some()
                            );
                            record = Some(zone.record_ref(id));
                            step_away_from_slot(away, 7).expect("step away");
                        }
                    });
                });
                let record = record.unwrap();
                assert_eq!(batches, [vec![record]]);
                assert_eq!(zone.slot(away).queued(), 0);
                assert_eq!(zone.slot(live).queued(), 0);
                let rec = zone.live(record).expect("captured record is live");
                assert_eq!(rec.identity(), expected);
                assert_eq!(rec.handback(), Some(Handback::Service));
                // Settlement returns the same identity to host ownership
                // with no remaining zone links, held or unheld. The host
                // publisher can release this exact thread/generation row.
                assert!(matches!(rec.claim(), Claim::Host { .. }));
                assert_eq!(
                    zone.take_service_head(live, &carrick_sched_core::OwedPasses::new()),
                    None
                );
                zone.free_record(record.id);
            };
            run(false);
            run(true);
        }

        #[test]
        fn unreleased_hold_expires_to_the_host_queue() {
            let context = thread(1);
            let zone: &'static ZoneTables = Box::leak(heap_zone());
            let slot = SlotId::new(0);
            zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
            let mut outcome = HoldOutcome::NotHeld;
            let mut published = 0;
            let batches = captures(|| {
                with_test_zone(zone, || {
                    let hold = arm(Duration::from_secs(10));
                    // Before any step-away the workload may still be in its
                    // first run: nothing is held.
                    step_away_from_slot(slot, 7).expect("step away");
                    zone.step_back(slot, 7, &carrick_sched_core::OwedPasses::new());
                    assert!(place_service(
                        context.thread(),
                        crate::kernel::objects::ExecutionGeneration::from_raw(9)
                    ));
                    outcome = hold.finish();
                    published = 1;
                });
            });
            assert!(
                matches!(outcome, HoldOutcome::Expired { .. }),
                "{outcome:?}"
            );
            assert!(batches.is_empty());
            assert_eq!(published, 1);
        }
    }

    #[test]
    fn deferred_capture_precedes_filter_and_releases_queue_authority() {
        let zone = heap_zone();
        let slot = SlotId::new(3);
        zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
        let old_id = zone.alloc_host_runnable(identity(1)).unwrap();
        let old = zone.record_ref(old_id);
        assert!(
            zone.requeue_on(slot, old_id, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        let mut records = Vec::new();
        let mut placements = Vec::new();
        assert!(zone.leave_slot(
            slot,
            7,
            &mut |record| records.push(record),
            &mut |placement| placements.push(placement),
            &carrick_sched_core::OwedPasses::new(),
        ));
        let mut captured = Vec::new();
        let mut published = Vec::new();
        let mut replacement = None;
        settle_vacated(
            &zone,
            None,
            records,
            placements,
            &mut |record| published.push(record),
            &mut |records| {
                struct RefuseWait;
                impl<C: carrick_el1_abi::EntryContext> LockWait<C> for RefuseWait {
                    fn wait(&self, _: u32) -> bool {
                        false
                    }
                }
                let passes = carrick_sched_core::OwedPasses::new();
                let queue = zone.slot_lock(slot, &RefuseWait, &passes);
                assert!(queue.is_some(), "capture retained queue authority");
                drop(queue);
                passes
                    .deliver(|slot| panic!("no idle scan runs here, yet {slot:?} was owed a pass"));
                captured.extend_from_slice(records);
                assert_eq!(records, &[old]);
                // The core evacuation has returned; the hook can retire and
                // reuse this allocation before deferred filtering runs.
                zone.free_record(old.id);
                let next = zone.alloc_record(identity(2)).unwrap();
                assert_eq!(next, old.id);
                let seq = zone.next_seq(next);
                zone.publish_park(next, seq);
                replacement = Some((zone.record_ref(next), seq));
            },
        );
        assert_eq!(captured, [old]);
        assert!(published.is_empty());
        let (replacement, seq) = replacement.unwrap();
        assert_ne!(replacement, old);
        assert_eq!(
            zone.live(replacement).unwrap().claim(),
            Claim::Parked { seq }
        );
    }

    #[test]
    fn born_wake_handbacks_reach_first_entry_for_two_live_processes() {
        let zone = heap_zone();
        let mut published = Vec::new();
        for (cpu, mm) in [(0, 7), (1, 8)] {
            let slot = SlotId::new(cpu);
            zone.drive(
                slot,
                u64::from(cpu) + 1,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.publish_slot(
                slot,
                0,
                Some(u32::from(cpu)),
                0,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.enter_guest(slot);
            zone.enter_idle(slot, true, &carrick_sched_core::OwedPasses::new());
            let id = zone
                .alloc_record(ThreadIdentity {
                    mm,
                    generation: 0,
                    affinity: 1 << cpu,
                    lifecycle_page: 0x1000 + mm * 4096,
                    control_slot: 0x2000 + mm * 4096,
                    ..identity(mm)
                })
                .unwrap();
            let record = zone.record_ref(id);
            zone.publish_park(id, zone.next_seq(id));
            zone.claim_for_host(
                record,
                None,
                Handback::Woken,
                &HostLockWait,
                &|owned| crate::el1_zone::complete_object_wake(owned.zone(), owned),
                &carrick_sched_core::OwedPasses::new(),
            );
            publish_handback_in_zone(&zone, record, &mut |record| published.push(record));
            assert!(
                published.is_empty(),
                "a Born wake cannot target a nonexistent host continuation"
            );
            assert_eq!(
                zone.take_service_head(slot, &carrick_sched_core::OwedPasses::new()),
                Some(record)
            );
            assert_eq!(zone.live(record).unwrap().handback(), Some(Handback::Woken));
        }
    }

    #[test]
    fn deferred_born_handbacks_reach_executors_for_two_live_processes() {
        let zone = heap_zone();
        let mut records = Vec::new();
        for (cpu, mm) in [(0, 7), (1, 8)] {
            let slot = SlotId::new(cpu);
            zone.drive(
                slot,
                u64::from(cpu) + 1,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.publish_slot(
                slot,
                0,
                Some(u32::from(cpu)),
                0,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.enter_guest(slot);
            zone.enter_idle(slot, true, &carrick_sched_core::OwedPasses::new());
            let id = zone
                .alloc_record(ThreadIdentity {
                    mm,
                    generation: 0,
                    affinity: 1 << cpu,
                    lifecycle_page: 0x1000 + mm * 4096,
                    control_slot: 0x2000 + mm * 4096,
                    ..identity(mm)
                })
                .unwrap();
            let record = zone.record_ref(id);
            zone.publish_park(id, zone.next_seq(id));
            zone.claim_for_host(
                record,
                None,
                Handback::Resumed,
                &HostLockWait,
                &|owned| crate::el1_zone::complete_object_wake(owned.zone(), owned),
                &carrick_sched_core::OwedPasses::new(),
            );
            records.push(record);
        }
        let mut published = Vec::new();
        settle_vacated(
            &zone,
            None,
            records.clone(),
            Vec::new(),
            &mut |record| published.push(record),
            &mut |_| {},
        );
        assert!(
            published.is_empty(),
            "a Born thread has no host continuation to wake"
        );
        for (cpu, record) in records.iter().enumerate() {
            let slot = SlotId::new(cpu as u8);
            assert_eq!(
                zone.take_service_head(slot, &carrick_sched_core::OwedPasses::new()),
                Some(*record)
            );
        }
    }

    #[test]
    fn deferred_slot_handback_preserves_live_records() {
        let zone = heap_zone();
        let slot = SlotId::new(3);
        zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
        let record = zone.alloc_host_runnable(identity(1)).unwrap();
        let expected = zone.record_ref(record);
        assert!(
            zone.requeue_on(slot, record, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        let mut records = Vec::new();
        let mut placements = Vec::new();
        assert!(zone.leave_slot(
            slot,
            7,
            &mut |record| records.push(record),
            &mut |placement| placements.push(placement),
            &carrick_sched_core::OwedPasses::new(),
        ));
        let mut published = Vec::new();
        settle_vacated(
            &zone,
            None,
            records,
            placements,
            &mut |record| {
                published.push(record);
            },
            &mut |_| {},
        );
        assert_eq!(published, [expected]);
        assert!(matches!(
            zone.live(expected).unwrap().claim(),
            Claim::Host { .. }
        ));
    }

    /// #4142: `deliver_placement` must not fire a spurious `resched_slot` kick
    /// at a `Running` host-loaded scheduler-bound slot (`current == None`,
    /// `bound_cpu == Some(...)`): `deliver_placement` notifies the neutral
    /// scheduler directly (`notify_zone_demand_changed`), whereas a bare
    /// resched kick cancels the running soft vCPU and becomes a spurious
    /// `GIC_KICK_INTID` host exit on every timer wake. Switched-in ring
    /// threads, unbound host-loaded slots, and `IdleWfi` slots keep their kick.
    #[test]
    fn serial_host_deliver_placement_suppresses_spurious_resched_on_host_loaded_scheduler_slot() {
        let region = carrick_test_support::TestEl1Region::zeroed();
        struct Restore(usize);
        impl Drop for Restore {
            fn drop(&mut self) {
                carrick_el1_abi::record_el1_region_host_ptr(self.0);
            }
        }
        let _restore = Restore(carrick_el1_abi::get_el1_region_host_ptr());
        carrick_el1_abi::record_el1_region_host_ptr(region.as_ptr() as usize);
        let zone = carrick_el1_abi::zone_tables().unwrap();
        let slot = SlotId::new(0);
        let passes = carrick_sched_core::OwedPasses::new();
        let kicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let kicks_cb = std::sync::Arc::clone(&kicks);
        let _kicker = register_slot_kicker(Box::new(move |_, _| {
            kicks_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));

        // Case 1: Running host-loaded scheduler-bound slot -> NO kick once the
        // host scheduler owns fairness; without a host fairness owner attached,
        // EL1 still owns the slot's slice and keeps the resched kick.
        zone.drive(slot, 1, &passes);
        zone.publish_slot(slot, 7, Some(0), 0, &passes);
        assert!(
            zone.occupancy
                .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, 7)
        );
        zone.enter_guest(slot);
        assert!(!zone.slot_host_loaded_on_scheduler(slot));
        assert!(deliver_placement(Some(carrick_el1_abi::HostPlacement {
            slot,
            resched: true,
        })));
        assert_eq!(
            kicks.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "without an attached host fairness scheduler, Running host-loaded slot keeps resched kick"
        );
        // SAFETY: the fixture stands for the host scheduler's running
        // preemption driver for the rest of this test.
        let _fairness =
            unsafe { carrick_sched_core::HostFairnessGrant::new_for_running_driver(zone) }
                .expect("fixture owns the zone grant");
        assert!(zone.slot_host_loaded_on_scheduler(slot));
        assert!(deliver_placement(Some(carrick_el1_abi::HostPlacement {
            slot,
            resched: true,
        })));
        assert_eq!(
            kicks.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "Running host-loaded scheduler slot must not receive a spurious resched kick"
        );

        // Negative control 1: switched-in ring thread on the same bound slot -> kick.
        let ring = zone.alloc_record(identity(4142)).unwrap();
        assert!(zone.mark_native_owned(ring));
        assert!(zone.requeue_preempted(slot, ring, &passes).is_queued());
        let _switched = zone.switch_in_full(slot, &passes).unwrap();
        assert!(!zone.slot_host_loaded_on_scheduler(slot));
        assert!(deliver_placement(Some(carrick_el1_abi::HostPlacement {
            slot,
            resched: true,
        })));
        assert_eq!(
            kicks.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "switched-in ring thread must still receive resched kick"
        );

        // Negative control 2: unbound host-loaded slot (`bound_cpu = None`) -> kick.
        zone.clear_current(slot);
        zone.publish_slot(slot, 7, None, 0, &passes);
        assert!(!zone.slot_host_loaded_on_scheduler(slot));
        assert!(deliver_placement(Some(carrick_el1_abi::HostPlacement {
            slot,
            resched: true,
        })));
        assert_eq!(
            kicks.load(std::sync::atomic::Ordering::Relaxed),
            3,
            "unbound host-loaded slot must still receive resched kick"
        );

        // Negative control 3: `IdleWfi` slot -> kick.
        zone.leave_guest(slot, &HostLockWait, &passes);
        zone.occupancy
            .vacate_any(carrick_sched_core::ExecutionSlot::zone(slot));
        zone.publish_slot(slot, 0, Some(0), 0, &passes);
        zone.enter_idle(slot, true, &passes);
        assert!(deliver_placement(Some(carrick_el1_abi::HostPlacement {
            slot,
            resched: true,
        })));
        assert_eq!(
            kicks.load(std::sync::atomic::Ordering::Relaxed),
            4,
            "IdleWfi slot must still receive resched kick"
        );
    }
}
