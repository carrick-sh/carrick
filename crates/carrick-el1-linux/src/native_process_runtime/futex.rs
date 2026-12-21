//! Native Linux futex service over the existing typed scheduler and MM owners.
use super::*;
use carrick_core::user_copy::{CopyOutcome, UserCopy};
use carrick_guest_arch::CounterTick;
use carrick_personality_linux::sched::{
    FutexCall, FutexFrequency, FutexVenue, FutexWait, MmFutexKey, RelativeFutexWait,
    SharedFutexClass, UserReadRefusal,
};
use core::cell::{Cell, RefCell};

/// Classify a non-private futex word in the admitted MM (#2124, #4275).
///
/// - `MAP_PRIVATE` (excluding every `MAP_SHARED` flag) returns
///   [`SharedFutexClass::SharedPrivate`].
/// - `MAP_SHARED` live window mappings backed by a host object identity
///   (`(st_dev, st_ino)` recorded in the reservation root's source tree) return
///   [`SharedFutexClass::SharedObject`] with the word's byte offset in that
///   backing object.
/// - Any other mapping (unmapped, straddling the mapping end,
///   `SHARED_READ_ONLY` private copied snapshot custody, or shared without a
///   host object identity) returns `Ok(None)`.
///
/// The mapping root is acquired through the existing authenticated portal
/// protocol: the caller supplies the MM handle it already authenticated, and
/// the portal observes that handle's `Reservations` source before probing the
/// root lock. A held root therefore returns the holder's exact
/// [`carrick_core_abi::PortalOwnerWait`] for the caller to enrol on, never a
/// bare `Busy` that would send the syscall back through a checkpoint retry.
pub fn shared_futex_mapping<P, Policy, Geometry, Venue, B, C>(
    portal: &carrick_core::mm::transaction::MmPortal<'_, P, Policy, Geometry, Venue, B, C>,
    handle: carrick_core_abi::El1MmHandle,
    slot: u32,
    address: UserVa,
) -> Result<Option<SharedFutexClass>, NativeProcessError>
where
    P: carrick_core_abi::PinnedMetadataExtent,
    Policy: carrick_core::mm::reservation::ReservationPolicy,
    Geometry: carrick_core::mm::reservation::ReservationGeometry,
    Venue: carrick_core::mm::transaction::OwnerVenue<C>,
    B: carrick_mmu_core::owner_mmu::OwnerMmu,
    C: ProcessContext,
{
    use carrick_core_abi::ReservationNodeFlags;
    if address.raw() & 3 != 0 {
        return Ok(None);
    }
    let mut root = portal.root_for(handle, slot).map_err(|error| match error {
        carrick_core::mm::transaction::MmError::Wait(wait) => NativeProcessError::OwnerWait(wait),
        carrick_core::mm::transaction::MmError::Busy => NativeProcessError::Busy,
        _ => NativeProcessError::Stale,
    })?;
    let Some(mapping) = root.mapping(address.raw()) else {
        return Ok(None);
    };
    if address
        .raw()
        .checked_add(4)
        .is_none_or(|end| end > mapping.range.end())
    {
        return Ok(None);
    }
    let shared_flags = ReservationNodeFlags::SHARED_ANONYMOUS
        .union(ReservationNodeFlags::SHARED_READ_ONLY)
        .union(ReservationNodeFlags::SHARED_WINDOW);
    if mapping.flags.contains(ReservationNodeFlags::PRIVATE)
        && !mapping.flags.intersects(shared_flags)
    {
        return Ok(Some(SharedFutexClass::SharedPrivate));
    }
    // `SHARED_READ_ONLY` nodes hold private copied snapshot custody (`PRIVATE|FILE`),
    // not live shared pages: leave them unrouted (never `SharedObject` and never
    // `SharedPrivate` via `shared_flags` above) until read-only shared maps are
    // live windows (#4275 review P0).
    let shared_backed = !mapping
        .flags
        .contains(ReservationNodeFlags::SHARED_READ_ONLY)
        && (mapping.flags.contains(ReservationNodeFlags::SHARED_WINDOW)
            || (mapping.flags.contains(ReservationNodeFlags::FILE)
                && !mapping.flags.contains(ReservationNodeFlags::PRIVATE)));
    if !shared_backed {
        return Ok(None);
    }
    let Some(backing) = mapping.host_backing else {
        return Ok(None);
    };
    let Some(object) = root.source_object(backing) else {
        return Ok(None);
    };
    let Some(offset) = address
        .raw()
        .checked_sub(mapping.range.start())
        .and_then(|delta| backing.offset().checked_add(delta))
        .filter(|offset| offset & 3 == 0)
    else {
        return Ok(None);
    };
    Ok(Some(SharedFutexClass::SharedObject { object, offset }))
}

/// Whether `address` is a `MAP_PRIVATE` mapping of the admitted MM (root-owned
/// anonymous or host-owned opaque private such as ELF `.data`/`.bss` and
/// `[stack]`, excluding every `MAP_SHARED` class).
pub fn private_anonymous_futex_mapping<P, Policy, Geometry, Venue, B, C>(
    portal: &carrick_core::mm::transaction::MmPortal<'_, P, Policy, Geometry, Venue, B, C>,
    handle: carrick_core_abi::El1MmHandle,
    slot: u32,
    address: UserVa,
) -> Result<bool, NativeProcessError>
where
    P: carrick_core_abi::PinnedMetadataExtent,
    Policy: carrick_core::mm::reservation::ReservationPolicy,
    Geometry: carrick_core::mm::reservation::ReservationGeometry,
    Venue: carrick_core::mm::transaction::OwnerVenue<C>,
    B: carrick_mmu_core::owner_mmu::OwnerMmu,
    C: ProcessContext,
{
    Ok(matches!(
        shared_futex_mapping(portal, handle, slot, address)?,
        Some(SharedFutexClass::SharedPrivate)
    ))
}

struct Adapter<'e, 'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>> {
    entry: &'e mut NativeProcessEntry<'r, 'a, M, C, S>,
    copy: RefCell<&'e mut dyn UserCopy>,
    refusal: Cell<Option<CopyOutcome>>,
    shared: bool,
    resolved_class: Option<SharedFutexClass>,
    mapping_refusal: Option<LifecycleOutcome>,
    now: CounterTick,
    frequency: FutexFrequency,
    realtime_offset: Option<u64>,
    retained: Option<RelativeFutexWait>,
}
impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    Adapter<'_, '_, 'a, M, C, S>
{
    fn authenticate_mapping(&mut self, address: UserVa) -> Option<SharedFutexClass> {
        if !self.shared {
            return Some(SharedFutexClass::SharedPrivate);
        }
        if let Some(class) = self.resolved_class {
            return Some(class);
        }
        let retained = self.retained.as_ref().map(|wait| RelativeFutexWait {
            deadline: wait.deadline,
        });
        match self.entry.authenticate_shared_futex(address, retained) {
            Ok(Some(class)) => {
                self.resolved_class = Some(class);
                Some(class)
            }
            Ok(None) => None,
            Err(outcome) => {
                self.mapping_refusal = Some(outcome);
                None
            }
        }
    }

    fn queue_key(
        &self,
        mm: carrick_el1_abi::ReservationMm,
        address: UserVa,
    ) -> Option<carrick_sched_core::FutexQueueKey> {
        if self.shared {
            carrick_personality_linux::sched::shared_futex_queue_key(
                self.resolved_class?,
                mm,
                address,
            )
        } else {
            let key = MmFutexKey::private(address)?;
            Some(carrick_sched_core::FutexQueueKey::Mm {
                mm: mm.raw(),
                uaddr: key.scheduler_address(),
            })
        }
    }
}
impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>> FutexVenue
    for Adapter<'_, '_, 'a, M, C, S>
{
    type Served = LifecycleOutcome;
    fn mm(&self) -> Option<carrick_el1_abi::ReservationMm> {
        carrick_el1_abi::ReservationMm::new(self.entry.binding.mm.raw())
    }
    fn timed_wait_allowed(&self) -> bool {
        true
    }
    fn read_u64(&mut self, address: UserVa) -> Result<u64, UserReadRefusal> {
        let mut bytes = [0; 8];
        match self.copy.borrow_mut().copy_in(&mut bytes, address) {
            CopyOutcome::Done => Ok(u64::from_le_bytes(bytes)),
            // Policy answers EFAULT through `invalid`.
            CopyOutcome::Fault => Err(UserReadRefusal::Fault),
            CopyOutcome::NotYet(request) => {
                self.refusal.set(Some(CopyOutcome::NotYet(request)));
                Err(UserReadRefusal::Pending)
            }
        }
    }
    fn frequency(&self) -> FutexFrequency {
        self.frequency
    }
    fn now(&self) -> CounterTick {
        self.now
    }
    fn realtime_offset(&self) -> Option<u64> {
        self.realtime_offset
    }
    fn retained_deadline(&self) -> Option<CounterTick> {
        self.retained.as_ref().map(|wait| wait.deadline)
    }
    fn invalid(&mut self, result: SyscallResult) -> Option<LifecycleOutcome> {
        Some(returned(result.raw()))
    }
    fn wake(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
        address: UserVa,
        bitset: u32,
        limit: u32,
    ) -> LifecycleOutcome {
        // `serve_native_futex` authenticated a shared candidate's mapping
        // before policy: an admitted wake always finishes here (#1941).
        let Some(queue_key) = self.queue_key(mm, address) else {
            return returned(carrick_syscall_abi::LINUX_EINVAL.guest_retval());
        };
        returned(i64::from(
            self.entry.wake_native_futex_key(queue_key, bitset, limit),
        ))
    }
    fn wait(&mut self, wait: FutexWait) -> Option<LifecycleOutcome> {
        if let Some(deadline) = wait.deadline {
            self.retained = Some(RelativeFutexWait { deadline });
        }
        // Policy decoded the original relative expiry before mapping admission.
        // Both mapping and operand refusals now retain this same deadline.
        let _class = self.authenticate_mapping(wait.address)?;
        let queue_key = self.queue_key(wait.mm, wait.address)?;
        let zone = self.entry.source.zone;
        let slot = self.entry.source.slot;
        let record = self.entry.record.id;
        let guard = zone.futex_bucket_for(queue_key)?;
        let mut word = 0;
        match self
            .copy
            .borrow_mut()
            .atomic_load_u32(wait.address, &mut word)
        {
            CopyOutcome::Done => {}
            refusal => {
                drop(guard);
                self.refusal.set(Some(refusal));
                return None;
            }
        }
        if word != wait.expected {
            return Some(returned(wait.mismatch_result.raw()));
        }
        // An expired deadline answers before any park is published, on the
        // counter read now, after the word matched: the entry sample may be
        // older than a timespec copy or a bucket acquisition.
        if wait.deadline.is_some() {
            let now = self.entry.service.signal_now().unwrap_or(self.now);
            if wait.expired_at(now) {
                return Some(returned(wait.timeout_result.raw()));
            }
        }
        let start =
            carrick_core::entry::prepare_handoff(self.entry.binding, self.entry.source, record)?;
        // SAFETY: the exact current record remains exclusively OnCpu until
        // publication under this bucket transfers its saved context custody.
        unsafe {
            *zone.record(record).ctx_mut() = *self.entry.words;
        }
        let sequence = zone.next_seq(record);
        if wait.deadline.is_some()
            && zone
                .arm_timer_result(
                    slot,
                    record,
                    sequence,
                    carrick_guest_arch::NativeReturnWord(wait.timeout_result.raw() as u64),
                )
                .is_err()
        {
            drop(guard);
            // Capacity is per record; this refusal means the same execution
            // already owns a timer, not contention with another task.
            return Some(
                self.entry
                    .run_failed(carrick_core_abi::NativeRunFailureReason::NativeStale),
            );
        }
        let enrollment = carrick_sched_core::FutexEnrollment {
            address: wait.address,
            expected: wait.expected,
            observed: word,
            frame: carrick_el1::isa::futex_grant_observation(wait.mm, wait.address),
        };
        if zone
            .enqueue_observed_for(
                &guard,
                record,
                sequence,
                queue_key,
                wait.bitset,
                0,
                Some(enrollment),
            )
            .is_err()
        {
            zone.cancel_timer_admission(self.entry.record);
            drop(guard);
            return Some(
                self.entry
                    .run_failed(carrick_core_abi::NativeRunFailureReason::NativeStale),
            );
        }
        if self.entry.runtime.registry.get().is_some_and(|registry| {
            registry.futex_interrupt_pending(zone, self.entry.record, self.entry.binding)
        }) {
            zone.withdraw_guest_park(&guard, record);
            let class = if wait.deadline.is_some() {
                carrick_signal_core::wait::RestartClass::Never
            } else {
                carrick_signal_core::wait::RestartClass::IfSaRestart
            };
            self.entry.retain_futex_restart(class);
            return Some(returned(carrick_syscall_abi::LINUX_EINTR.guest_retval()));
        }
        zone.set_deadline(record, wait.deadline.map_or(0, CounterTick::raw));
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_core_abi::EntryRecordGeneration(sequence),
                &passes,
            );
            self.entry.service.send_owed_passes(passes);
            owed
        };
        drop(guard);
        let Some(receipt) = receipt else {
            return Some(
                self.entry
                    .run_failed(carrick_core_abi::NativeRunFailureReason::NativeStale),
            );
        };
        self.entry.handoff = Some(receipt);
        zone.clear_current(slot);
        zone.counters.el1_parks.fetch_add(1, Ordering::Relaxed);
        Some(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        })
    }
}
impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    NativeProcessEntry<'_, 'a, M, C, S>
{
    /// One wake authority for native futex syscalls and clear-child-tid.
    /// An EL1 wake always finishes in the ring (#1941): a waiter no guest
    /// slot may run now is queued on the slot that owns it, stopped,
    /// contended or busy (`ZoneTables::owner_candidates`), whose driver
    /// runs it when that slot is in the guest again; never on a waker whose
    /// CPU its affinity excludes, since no host boundary relocates the
    /// waker's queue: with no driven slot to own it, it goes to the host.
    pub(super) fn wake_native_futex(
        &mut self,
        mm: carrick_core_abi::ReservationMm,
        key: MmFutexKey,
        bitset: u32,
        limit: u32,
    ) -> u32 {
        self.wake_native_futex_key(
            carrick_sched_core::FutexQueueKey::Mm {
                mm: mm.raw(),
                uaddr: key.scheduler_address(),
            },
            bitset,
            limit,
        )
    }

    pub(super) fn wake_native_futex_key(
        &mut self,
        key: carrick_sched_core::FutexQueueKey,
        bitset: u32,
        limit: u32,
    ) -> u32 {
        let zone = self.source.zone;
        let Some(guard) = zone.futex_bucket_for(key) else {
            return 0;
        };
        let mut effects = WakeEffects::default();
        let count = zone.wake_placed_for(guard, key, bitset, limit, self.source.slot, &mut effects);
        self.service.wake_effects(effects);
        count
    }

    /// The one shared futex admission for both ISAs (#2124, #4275): classifies
    /// a non-private futex word as `SharedPrivate` or `SharedObject`. Owner
    /// contention retains `retained` and retries the syscall on the holder's
    /// wait; any other refusal fails the run.
    pub(super) fn authenticate_shared_futex(
        &mut self,
        address: UserVa,
        retained: Option<RelativeFutexWait>,
    ) -> Result<Option<SharedFutexClass>, LifecycleOutcome> {
        let Ok(mm) = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map(|task| task.native().resources().mm.clone())
        else {
            return Ok(None);
        };
        match self
            .service
            .futex_shared_mapping(&mm, address)
            .map_err(NativeProcessError::failure)
        {
            Ok(class) => Ok(class),
            // Contention is "not now" (#2306): keep the relative wait and
            // rerun the exact syscall after the owner releases (OwnerWait)
            // or the carrier settles (Busy).
            Err(Err(contention)) => {
                if let Some(retained) = retained {
                    self.retain_relative_futex_wait(retained);
                }
                // A synchronous release redispatches the exact syscall, as a
                // retained owner wait always has here.
                Err(match self.retain_syscall(contention) {
                    Ok(outcome) => outcome.unwrap_or(LifecycleOutcome::Redispatch),
                    Err(failure) => self.run_failed(failure.run_failure_reason()),
                })
            }
            Err(Ok(failure)) => Err(self.run_failed(failure.run_failure_reason())),
        }
    }

    pub(super) fn serve_native_futex(
        &mut self,
        mut call: FutexCall,
        copy: &mut dyn UserCopy,
    ) -> Option<LifecycleOutcome> {
        let shared = call.shared_private_candidate();
        if let Some(candidate) = shared {
            call = candidate;
        }
        if !call.admitted() {
            return None;
        }
        let wake = call.is_wake();
        // A timed wait's clock: the counter, and the zone's realtime
        // calibration for a FUTEX_CLOCK_REALTIME deadline.
        let (now, frequency) = if call.args[3] != 0 && !wake {
            (
                self.service.signal_now().ok()?,
                self.service.counter_frequency().ok()?,
            )
        } else {
            (CounterTick::new(0), FutexFrequency::from_hz(1))
        };
        let realtime_offset = self.source.zone.realtime_offset();
        let retained = self.take_relative_futex_wait();
        let mut adapter = Adapter {
            entry: self,
            copy: RefCell::new(copy),
            refusal: Cell::new(None),
            shared: shared.is_some(),
            resolved_class: None,
            mapping_refusal: None,
            now,
            frequency,
            realtime_offset,
            retained,
        };
        let result = if shared.is_some()
            && wake
            && adapter
                .authenticate_mapping(UserVa::new(call.args[0]))
                .is_none()
        {
            None
        } else {
            carrick_personality_linux::sched::serve_futex(call, &mut adapter)
        };
        if let Some(outcome) = adapter.mapping_refusal {
            return Some(outcome);
        }
        match adapter.refusal.get() {
            Some(CopyOutcome::Fault) => {
                Some(returned(carrick_syscall_abi::LINUX_EFAULT.guest_retval()))
            }
            Some(CopyOutcome::NotYet(request)) => {
                let retains = adapter.retained.is_some();
                if let Some(retained) = adapter.retained {
                    adapter.entry.retain_relative_futex_wait(retained);
                }
                let outcome = adapter.entry.wait_guest_copy(request);
                // Only a continuation that reruns this syscall keeps its
                // deadline; a terminal answer (EFAULT from a synchronous
                // owner fault) must not leave it for the next futex call.
                if retains
                    && !matches!(
                        outcome,
                        LifecycleOutcome::Redispatch | LifecycleOutcome::Transferred { .. }
                    )
                {
                    let _ = adapter.entry.take_relative_futex_wait();
                }
                Some(outcome)
            }
            Some(CopyOutcome::Done) => Some(
                adapter
                    .entry
                    .run_failed(carrick_core_abi::NativeRunFailureReason::NativeStale),
            ),
            None => result,
        }
    }
}
