//! Bounded segregated-fit metadata allocator for Carrick EL1 kernel.
//!
//! Provides $O(1)$ allocation, deallocation, bidirectional coalescing, and
//! dynamic extent expansion/return through the shared pending-host-work mailbox.

use crate::lock::SpinLock;
use core::alloc::Layout;

#[cfg(any(
    all(test, not(target_os = "none")),
    all(target_os = "none", target_arch = "aarch64")
))]
unsafe fn metadata_zone_at<'a>(base: *const u8) -> &'a carrick_el1_abi::ZoneTables {
    // SAFETY: the caller supplies the mapped, aligned zone for this lifetime.
    unsafe { &*base.cast::<carrick_el1_abi::ZoneTables>() }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
unsafe fn metadata_zone_at<'a>(base: *const u8) -> &'a carrick_sched_core::ZoneTables {
    // SAFETY: the CPL0 image retains the default ThreadCtx zone layout.
    unsafe { &*base.cast::<carrick_sched_core::ZoneTables>() }
}

pub use carrick_core::mm::capacity::*;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(always)]
fn current_el1_slot() -> Option<usize> {
    carrick_el1_abi::el1_stack_slot(crate::substrate::sched::hw::read_current_sp())
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn current_el1_slot() -> Option<usize> {
    // The CPL0 image has a retained bootstrap extent but does not yet map the
    // ARM mailbox/zone aperture used for dynamic metadata grants.
    None
}

/// The guest venue that wakes the carrier's Metadata waiters when this CPU
/// closes a node bank or residency segment window (#3085). A guest grower
/// with no portal at hand (a copy-on-write or retirement) passes it to the
/// append, so its close wakes a fork parked on that window.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub fn guest_metadata_waiters() -> Option<
    carrick_sched_core::spaces::notification::SpaceReleaseVenue<
        'static,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
> {
    let slot = carrick_sched_core::SlotId::from_index(current_el1_slot()?)?;
    // SAFETY: the carrier maps the zone for the complete EL1 lifetime.
    let zone = unsafe { metadata_zone_at(carrick_el1_abi::EL1_ZONE_BASE as *const u8) };
    crate::substrate::sched::object_wait::space_access(zone, slot).venue()
}

/// The CPL0 venue: the compact zone the stopped carrier retains, delivering
/// as the x86 portal's own release does (`native_process::release`).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub fn guest_metadata_waiters() -> Option<
    carrick_sched_core::spaces::notification::SpaceReleaseVenue<
        'static,
        carrick_sched_core::ParkedContextWords,
    >,
> {
    fn deliver(
        zone: &carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>,
        _: carrick_sched_core::Waker,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_sched_core::ParkedContextWords,
        >,
    ) {
        crate::substrate::sched::object_wait::deliver_host_completion(zone, effects);
    }
    let layout = crate::isa::x86_kernel_layout();
    // SAFETY: the stopped carrier initialized and retains this typed compact
    // zone in the supervisor region for the complete execution lifetime.
    let zone = unsafe {
        &*(layout.zone.raw()
            as *const carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>)
    };
    Some(
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::El1 {
                slot: carrick_sched_core::SlotId::new(0),
            },
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(deliver),
        },
    )
}

/// Allocator state guarded by [`MetadataStorage::lock`].
struct MetadataState {
    core: MetadataAllocatorCore,
    /// Tracks whether `MetadataGrantMailbox` may have left `IDLE`.
    /// `MetadataStorage::publish_request` is the single production writer
    /// transitioning the mailbox from `IDLE` to `REQUESTED`, and
    /// `synchronize_response` clears this flag immediately after
    /// `finish_response` returns it to `IDLE`. Keeping this guest-private
    /// flag avoids touching the host-shared mailbox page on steady-state
    /// allocations and frees (#4189, #4171).
    #[cfg(any(target_os = "none", test))]
    mailbox_in_flight: bool,
    /// Guest-private shadow of the last values written to the host-shared
    /// `KernelHeapGauge`, so steady-state alloc/dealloc avoids rewriting
    /// unchanged capacity/high-water words and defers `live_bytes` to
    /// `MetadataStorage::flush_heap_gauge` at syscall exit (#4189, #4171).
    published_capacity: u64,
    published_live: u64,
    published_high_water: u64,
    gauge_initialized: bool,
    gauge_dirty: bool,
}

impl MetadataState {
    const fn new() -> Self {
        Self {
            core: MetadataAllocatorCore::new(),
            #[cfg(any(target_os = "none", test))]
            mailbox_in_flight: false,
            published_capacity: 0,
            published_live: 0,
            published_high_water: 0,
            gauge_initialized: false,
            gauge_dirty: false,
        }
    }
}

/// Safe thread-safe wrapper around `MetadataAllocatorCore` with IRQ save/restore spinlock.
pub struct MetadataStorage {
    lock: SpinLock<MetadataState>,
    /// Guest-private dirty hint checked lock-free at syscall return before
    /// taking `lock` to flush deferred `KernelHeapGauge::live_bytes`.
    gauge_dirty_hint: core::sync::atomic::AtomicBool,
    #[cfg(test)]
    mailbox: Option<carrick_el1_abi::MetadataGrantMailbox>,
    /// Off the image, the gauge a test reads; the image publishes into its
    /// counters page (`crate::isa::counters`).
    #[cfg(not(target_os = "none"))]
    gauge: Option<&'static carrick_el1_abi::KernelHeapGauge>,
}

#[cfg(any(target_os = "none", test))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
enum MailboxSync {
    None,
    AllocReady,
    AllocDenied,
    ReturnFinished,
}

impl Default for MetadataStorage {
    fn default() -> Self {
        Self::new()
    }
}

fn bootstrap_metadata_base() -> u64 {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        carrick_el1_abi::X86_CPL0_BOOTSTRAP_METADATA_BASE
    }
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    {
        carrick_el1_abi::EL1_BOOTSTRAP_METADATA_BASE
    }
}

impl MetadataStorage {
    pub const fn new() -> Self {
        Self {
            lock: SpinLock::new(MetadataState::new()),
            gauge_dirty_hint: core::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            mailbox: None,
            #[cfg(not(target_os = "none"))]
            gauge: None,
        }
    }

    /// An allocator that publishes its heap gauge into `gauge`.
    #[cfg(not(target_os = "none"))]
    pub const fn with_heap_gauge(gauge: &'static carrick_el1_abi::KernelHeapGauge) -> Self {
        let mut storage = Self::new();
        storage.gauge = Some(gauge);
        storage
    }

    fn heap_gauge(&self) -> Option<&'static carrick_el1_abi::KernelHeapGauge> {
        #[cfg(target_os = "none")]
        {
            Some(&crate::isa::counters().capacity.kernel_heap)
        }
        #[cfg(not(target_os = "none"))]
        {
            self.gauge
        }
    }

    /// Publish the core's levels, and on a miss its size, the largest
    /// block then free and the live bytes (#3231). Counters only; the walk
    /// runs on a miss. Capacity/high-water/miss/zero transitions flush
    /// immediately; steady-state `live_bytes` changes are shadowed and flushed
    /// at syscall return via [`Self::flush_heap_gauge`] (#4189, #4171).
    fn publish_gauge(&self, state: &mut MetadataState, missed: Option<usize>) {
        let Some(gauge) = self.heap_gauge() else {
            return;
        };
        let levels = state.core.diagnostics();
        let capacity = levels.total_capacity_bytes as u64;
        let live = levels.allocated_bytes as u64;
        let high_water = levels.high_water_bytes as u64;
        if let Some(size) = missed {
            gauge.record_miss(size, state.core.largest_free_block() as u64, live);
        }
        let urgent = missed.is_some()
            || !state.gauge_initialized
            || capacity != state.published_capacity
            || high_water != state.published_high_water
            || live == 0;
        if urgent {
            if !state.gauge_initialized || capacity != state.published_capacity {
                gauge
                    .capacity_bytes
                    .store(capacity, core::sync::atomic::Ordering::Relaxed);
                state.published_capacity = capacity;
            }
            if !state.gauge_initialized || live != state.published_live {
                gauge
                    .live_bytes
                    .store(live, core::sync::atomic::Ordering::Relaxed);
                state.published_live = live;
            }
            if !state.gauge_initialized || high_water != state.published_high_water {
                gauge
                    .high_water_bytes
                    .store(high_water, core::sync::atomic::Ordering::Relaxed);
                state.published_high_water = high_water;
            }
            state.gauge_initialized = true;
            if state.gauge_dirty {
                state.gauge_dirty = false;
                self.gauge_dirty_hint
                    .store(false, core::sync::atomic::Ordering::Release);
            }
        } else if live != state.published_live && !state.gauge_dirty {
            state.gauge_dirty = true;
            self.gauge_dirty_hint
                .store(true, core::sync::atomic::Ordering::Release);
        }
    }

    /// Flush deferred `KernelHeapGauge::live_bytes` to the host-shared counters
    /// page. Lock-free no-op when no steady-state change is pending.
    #[inline]
    pub fn flush_heap_gauge(&self) {
        if !self
            .gauge_dirty_hint
            .load(core::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        self.flush_heap_gauge_slow();
    }

    #[inline(never)]
    fn flush_heap_gauge_slow(&self) {
        let Some(gauge) = self.heap_gauge() else {
            return;
        };
        let mut state = self.lock.lock_irqsave();
        if !state.gauge_dirty {
            return;
        }
        let levels = state.core.diagnostics();
        let capacity = levels.total_capacity_bytes as u64;
        let live = levels.allocated_bytes as u64;
        let high_water = levels.high_water_bytes as u64;
        if !state.gauge_initialized || capacity != state.published_capacity {
            gauge
                .capacity_bytes
                .store(capacity, core::sync::atomic::Ordering::Relaxed);
            state.published_capacity = capacity;
        }
        if !state.gauge_initialized || live != state.published_live {
            gauge
                .live_bytes
                .store(live, core::sync::atomic::Ordering::Relaxed);
            state.published_live = live;
        }
        if !state.gauge_initialized || high_water != state.published_high_water {
            gauge
                .high_water_bytes
                .store(high_water, core::sync::atomic::Ordering::Relaxed);
            state.published_high_water = high_water;
        }
        state.gauge_initialized = true;
        state.gauge_dirty = false;
        self.gauge_dirty_hint
            .store(false, core::sync::atomic::Ordering::Release);
        core::mem::drop(state);
    }

    pub fn ensure_bootstrap_admitted(&self) {
        let mut state = self.lock.lock_irqsave();
        if state.core.diagnostics().active_extents == 0 {
            let _ = state.core.admit_extent(
                bootstrap_metadata_base(),
                carrick_el1_abi::EL1_BOOTSTRAP_METADATA_SIZE as usize,
                ExtentKind::Bootstrap,
            );
        }
        core::mem::drop(state);
    }

    pub fn admit_bootstrap_region(
        &self,
        base_va: u64,
        size: usize,
    ) -> Result<(), ExtentAdmissionError> {
        let mut state = self.lock.lock_irqsave();
        let res = state
            .core
            .admit_extent(base_va, size, ExtentKind::Bootstrap)
            .map(|_| ());
        core::mem::drop(state);
        res
    }

    #[cfg(any(target_os = "none", test))]
    fn mailbox_context(&self) -> Option<(&carrick_el1_abi::MetadataGrantMailbox, usize)> {
        #[cfg(target_os = "none")]
        {
            current_el1_slot().map(|slot| (carrick_el1_abi::metadata_mailbox_guest(), slot))
        }
        #[cfg(all(test, not(target_os = "none")))]
        {
            self.mailbox.as_ref().map(|mailbox| (mailbox, 0))
        }
    }

    #[cfg(any(target_os = "none", test))]
    fn mark_pending_host_work(slot: usize) {
        #[cfg(target_os = "none")]
        if let Some(task) = carrick_el1_abi::current_task_guest(slot) {
            task.linux.mark_pending_host_work();
        }
        #[cfg(not(target_os = "none"))]
        let _ = slot;
    }

    #[cfg(any(target_os = "none", test))]
    fn publish_request(
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        state: &mut MetadataState,
        slot: usize,
        request: carrick_el1_abi::MetadataGrantRequest,
    ) -> bool {
        if state.mailbox_in_flight {
            return false;
        }
        if !mailbox.try_publish_request_prepared(request, |generation| {
            #[cfg(not(target_os = "none"))]
            {
                let _ = generation;
                true
            }
            #[cfg(target_os = "none")]
            {
                // SAFETY: the carrier maps the zone for the complete EL1 lifetime.
                let zone = unsafe { metadata_zone_at(carrick_el1_abi::EL1_ZONE_BASE as *const u8) };
                let Some(key) =
                    carrick_sched_core::object_wait::ObjectWaitKey::metadata_request(generation)
                else {
                    return false;
                };
                zone.bind_object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                    crate::substrate::sched::object_wait::deliver_host_completion(
                        owned.zone(),
                        owned,
                    )
                })
                .is_ok()
            }
        }) {
            return false;
        }
        state.mailbox_in_flight = true;
        Self::mark_pending_host_work(slot);
        true
    }

    #[cfg(any(target_os = "none", test))]
    fn synchronize_response(
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        state: &mut MetadataState,
        slot: usize,
    ) -> MailboxSync {
        if !state.mailbox_in_flight {
            return MailboxSync::None;
        }
        let Some(response) = mailbox.claim_response() else {
            return MailboxSync::None;
        };
        let outcome = match response.op {
            carrick_el1_abi::METADATA_GRANT_OP_ALLOC => {
                if response.status != carrick_el1_abi::METADATA_GRANT_SUCCESS {
                    state.core.note_grant_denied();
                    MailboxSync::AllocDenied
                } else {
                    let receipt = ExtentGrantReceipt {
                        base_va: response.arg1,
                        size: response.arg2 as usize,
                        token: response.arg3,
                    };
                    if receipt.base_va == 0
                        || receipt.size == 0
                        || receipt.token == 0
                        || state
                            .core
                            .admit_extent(
                                receipt.base_va,
                                receipt.size,
                                ExtentKind::Dynamic {
                                    token: receipt.token,
                                },
                            )
                            .is_err()
                    {
                        state.core.note_grant_denied();
                        mailbox.finish_response();
                        state.mailbox_in_flight = false;
                        if Self::publish_request(
                            mailbox,
                            state,
                            slot,
                            carrick_el1_abi::MetadataGrantRequest {
                                op: carrick_el1_abi::METADATA_GRANT_OP_FREE,
                                arg1: receipt.base_va,
                                arg2: receipt.size as u64,
                                arg3: receipt.token,
                                cookie: u64::MAX,
                            },
                        ) {
                            return MailboxSync::AllocDenied;
                        }
                        return MailboxSync::AllocDenied;
                    }
                    MailboxSync::AllocReady
                }
            }
            carrick_el1_abi::METADATA_GRANT_OP_FREE => {
                let slot_idx = response.cookie as usize;
                if slot_idx != usize::MAX {
                    let receipt = ExtentToReturn {
                        base_va: response.arg1,
                        size: response.arg2 as usize,
                        token: response.arg3,
                        slot_idx,
                    };
                    if response.status == carrick_el1_abi::METADATA_GRANT_SUCCESS {
                        state.core.complete_extent_return(receipt);
                    } else {
                        state.core.cancel_extent_return(receipt);
                    }
                }
                MailboxSync::ReturnFinished
            }
            _ => MailboxSync::None,
        };
        mailbox.finish_response();
        state.mailbox_in_flight = false;
        outcome
    }

    #[cfg(any(target_os = "none", test))]
    fn publish_pending_return(
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        state: &mut MetadataState,
        slot: usize,
    ) -> bool {
        if state.mailbox_in_flight {
            return false;
        }
        let Some(to_return) = state.core.next_pending_return() else {
            return false;
        };
        if !Self::publish_request(
            mailbox,
            state,
            slot,
            carrick_el1_abi::MetadataGrantRequest {
                op: carrick_el1_abi::METADATA_GRANT_OP_FREE,
                arg1: to_return.base_va,
                arg2: to_return.size as u64,
                arg3: to_return.token,
                cookie: to_return.slot_idx as u64,
            },
        ) {
            return false;
        }
        state.core.mark_return_requested(to_return.slot_idx);
        true
    }

    #[cfg(any(target_os = "none", test))]
    fn service_mailbox(
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        state: &mut MetadataState,
        slot: usize,
    ) -> MailboxSync {
        let outcome = Self::synchronize_response(mailbox, state, slot);
        Self::flush_pending_returns(mailbox, state, slot);
        outcome
    }

    /// Called only by the test-control drain after allocation transactions
    /// finish. Ordinary progress must preserve capacity owed to a retry.
    #[cfg(any(all(feature = "allocator-test-control", target_os = "none"), test))]
    fn drain_mailbox(
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        state: &mut MetadataState,
        slot: usize,
    ) {
        Self::synchronize_response(mailbox, state, slot);
        state.core.prepare_unused_extent_returns();
        Self::flush_pending_returns(mailbox, state, slot);
    }

    #[cfg(any(target_os = "none", test))]
    fn flush_pending_returns(
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        state: &mut MetadataState,
        slot: usize,
    ) {
        Self::publish_pending_return(mailbox, state, slot);
        // The mailbox is carrier-wide. A participant that lost publication
        // to another vCPU must still leave through a host boundary; otherwise
        // it can consume its entire bounded retry budget in EL1 before the
        // request owner is scheduled. Any participant may service the exact
        // single-flight request once its allocator stack has unwound.
        if Self::host_work_pending(state) {
            Self::mark_pending_host_work(slot);
        }
    }

    #[cfg(any(target_os = "none", test))]
    fn host_work_pending(state: &MetadataState) -> bool {
        state.core.has_pending_return() || state.mailbox_in_flight
    }

    pub fn allocate(&self, layout: Layout) -> Option<*mut u8> {
        self.allocate_or_miss(layout).ok()
    }

    /// Allocate, or say why not (#3085): a grant request now in flight
    /// for this requester's boundary, or memory no grant can add. A miss
    /// that fails (`Exhausted`) is counted apart from one a grant follows
    /// (#3231).
    fn allocate_or_miss(
        &self,
        layout: Layout,
    ) -> Result<*mut u8, carrick_core::mm::reservation::MetadataMiss> {
        let result = self.allocate_or_miss_once(layout);
        if let (Err(carrick_core::mm::reservation::MetadataMiss::Exhausted), Some(gauge)) =
            (&result, self.heap_gauge())
        {
            gauge.record_exhausted(layout.size());
        }
        result
    }

    fn allocate_or_miss_once(
        &self,
        layout: Layout,
    ) -> Result<*mut u8, carrick_core::mm::reservation::MetadataMiss> {
        use carrick_core::mm::reservation::MetadataMiss;
        let align = layout.align().max(16);
        let size = layout.size();

        // 1. Try allocating from existing extents under lock
        let mut state = self.lock.lock_irqsave();
        #[cfg(target_os = "none")]
        if state.core.diagnostics().active_extents == 0 {
            let _ = state.core.admit_extent(
                bootstrap_metadata_base(),
                carrick_el1_abi::EL1_BOOTSTRAP_METADATA_SIZE as usize,
                ExtentKind::Bootstrap,
            );
        }
        #[cfg(any(target_os = "none", test))]
        let _mailbox_sync = self
            .mailbox_context()
            .map(|(mailbox, slot)| Self::synchronize_response(mailbox, &mut state, slot))
            .unwrap_or(MailboxSync::None);
        let p = state.core.allocate(size, align);
        self.publish_gauge(&mut state, p.is_none().then_some(size));
        // Return extents freed by completed allocations, while preserving
        // unused grants that another suspended allocation may still need.
        #[cfg(any(target_os = "none", test))]
        if let Some((mailbox, slot)) = self.mailbox_context() {
            Self::flush_pending_returns(mailbox, &mut state, slot);
        }
        if let Some(p) = p {
            core::mem::drop(state);
            return Ok(p);
        }

        #[cfg(any(target_os = "none", test))]
        {
            // A refusal belongs to the capacity miss that required a grant,
            // not to an unrelated smaller allocation that happened to consume
            // the shared response while bootstrap capacity remained.
            if state.core.take_grant_denied() {
                core::mem::drop(state);
                return Err(MetadataMiss::Exhausted);
            }
            let needed_size = state.core.needed_grant_size(size, align);
            if let (Some((mailbox, slot)), Some(needed_size)) =
                (self.mailbox_context(), needed_size)
            {
                let published = Self::publish_request(
                    mailbox,
                    &mut state,
                    slot,
                    carrick_el1_abi::MetadataGrantRequest {
                        op: carrick_el1_abi::METADATA_GRANT_OP_ALLOC,
                        arg1: needed_size as u64,
                        arg2: 0,
                        arg3: 0,
                        cookie: 0,
                    },
                );
                // The mailbox is single-flight: a peer's request in flight
                // is served at any participant's boundary, so this requester
                // owes one too and reruns after it.
                let pending = published || Self::host_work_pending(&state);
                if pending && !published {
                    Self::mark_pending_host_work(slot);
                }
                core::mem::drop(state);
                return Err(if pending {
                    MetadataMiss::GrantPending
                } else {
                    MetadataMiss::Exhausted
                });
            }
        }
        core::mem::drop(state);
        Err(MetadataMiss::Exhausted)
    }

    /// Allocate using the existing allocator/mailbox policy and report the
    /// complete enclosing extent. Token zero names bootstrap storage; dynamic
    /// grants retain the host-issued nonzero token. The caller still owns the
    /// allocation and must return it through `deallocate`, never return the
    /// enclosing extent directly. Call outside reservation and descriptor locks.
    pub fn allocate_with_extent(
        &self,
        layout: Layout,
    ) -> Result<(*mut u8, ExtentGrantReceipt), carrick_core::mm::reservation::MetadataMiss> {
        let ptr = self.allocate_or_miss(layout)?;
        let state = self.lock.lock_irqsave();
        // SAFETY: allocate just returned this live payload to this caller; it
        // has not escaped and cannot have been deallocated. Header lookup is
        // constant work regardless of the number of extents or allocations.
        let receipt = unsafe { state.core.allocation_extent(ptr) };
        core::mem::drop(state);
        receipt
            .map(|receipt| (ptr, receipt))
            .ok_or(carrick_core::mm::reservation::MetadataMiss::Exhausted)
    }

    pub fn deallocate(&self, ptr: *mut u8, layout: Layout) {
        let align = layout.align().max(16);
        let mut state = self.lock.lock_irqsave();
        #[cfg(any(target_os = "none", test))]
        if let Some((mailbox, slot)) = self.mailbox_context() {
            Self::service_mailbox(mailbox, &mut state, slot);
        }
        state.core.prepare_deallocate_extent(ptr, align);
        self.publish_gauge(&mut state, None);
        #[cfg(any(target_os = "none", test))]
        if let Some((mailbox, slot)) = self.mailbox_context() {
            Self::publish_pending_return(mailbox, &mut state, slot);
        }
        core::mem::drop(state);
    }

    #[cfg(any(all(feature = "allocator-test-control", target_os = "none"), test))]
    fn service_test_host_work(&self) -> bool {
        let Some((mailbox, slot)) = self.mailbox_context() else {
            return false;
        };
        let mut state = self.lock.lock_irqsave();
        Self::service_mailbox(mailbox, &mut state, slot);
        let pending = Self::host_work_pending(&state);
        core::mem::drop(state);
        pending
    }

    #[cfg(all(feature = "allocator-test-control", not(target_os = "none"), not(test)))]
    fn service_test_host_work(&self) -> bool {
        false
    }

    #[cfg(any(all(feature = "allocator-test-control", target_os = "none"), test))]
    fn drain_test_host_work(&self) -> bool {
        let Some((mailbox, slot)) = self.mailbox_context() else {
            return false;
        };
        let mut state = self.lock.lock_irqsave();
        Self::drain_mailbox(mailbox, &mut state, slot);
        let pending = Self::host_work_pending(&state);
        core::mem::drop(state);
        pending
    }

    #[cfg(all(feature = "allocator-test-control", not(target_os = "none"), not(test)))]
    fn drain_test_host_work(&self) -> bool {
        false
    }

    pub fn diagnostics(&self) -> AllocatorDiagnostics {
        let state = self.lock.lock_irqsave();
        let diag = state.core.diagnostics();
        core::mem::drop(state);
        diag
    }
}

// Implement GlobalAlloc for MetadataStorage so it can be installed as #[global_allocator].
unsafe impl core::alloc::GlobalAlloc for MetadataStorage {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.allocate(layout).unwrap_or(core::ptr::null_mut())
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.deallocate(ptr, layout)
    }
}

/// Global EL1 kernel metadata allocator instance.
#[cfg_attr(target_os = "none", global_allocator)]
pub static GLOBAL_ALLOCATOR: MetadataStorage = MetadataStorage::new();

/// Ensure the global metadata allocator has admitted the bootstrap region.
pub fn ensure_bootstrap_initialized() {
    #[cfg(target_os = "none")]
    {
        GLOBAL_ALLOCATOR.ensure_bootstrap_admitted();
    }
}

/// Initialize the EL1 metadata allocator with the bootstrap region.
pub fn init_bootstrap_allocator(bootstrap_base: u64, bootstrap_size: usize) {
    if GLOBAL_ALLOCATOR
        .admit_bootstrap_region(bootstrap_base, bootstrap_size)
        .is_err()
    {
        crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::alloc",
            "Failed to initialize EL1 bootstrap metadata allocator"
        );
    }
}

/// In-guest allocator test execution invoked by embed test fixture via `SYS_CARRICK_EL1_CONTROL`.
#[cfg(feature = "allocator-test-control")]
static DENIAL_TEST_STAGE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "allocator-test-control")]
pub fn run_guest_allocator_test(subtest: u64, _arg: u64) -> u64 {
    match subtest {
        4 => run_guest_allocator_test(2, 0),
        5 => {
            if GLOBAL_ALLOCATOR.drain_test_host_work() {
                carrick_el1_abi::METADATA_GRANT_PENDING
            } else {
                0
            }
        }
        1 => {
            // Test 1: Arbitrary alignments (16, 32, 64, 128, 4096), payload pattern verification, and free
            let alignments = [16, 32, 64, 128, 4096];
            for (idx, &align) in alignments.iter().enumerate() {
                let layout = match Layout::from_size_align(128, align) {
                    Ok(l) => l,
                    Err(_) => return 100 + idx as u64,
                };
                let ptr = match GLOBAL_ALLOCATOR.allocate(layout) {
                    Some(p) => p,
                    None => return 110 + idx as u64,
                };
                if !(ptr as usize).is_multiple_of(align) {
                    GLOBAL_ALLOCATOR.deallocate(ptr, layout);
                    return 120 + idx as u64;
                }
                unsafe {
                    core::ptr::write_bytes(ptr, (0xA0 + idx) as u8, 128);
                    for j in 0..128 {
                        if *ptr.add(j) != (0xA0 + idx) as u8 {
                            GLOBAL_ALLOCATOR.deallocate(ptr, layout);
                            return 130 + idx as u64;
                        }
                    }
                }
                GLOBAL_ALLOCATOR.deallocate(ptr, layout);
            }
            0
        }
        2 => {
            // Test 2: Cross the 9 MiB bootstrap with one 10 MiB allocation.
            // Keeping the operation atomic across the pending-host-work
            // boundary models the transaction preflight required by the MMU:
            // a capacity miss unwinds before partial allocator state exists.
            let allocation_size = 10 * 1024 * 1024;
            let allocation_layout = match Layout::from_size_align(allocation_size, 64) {
                Ok(l) => l,
                Err(_) => return 200,
            };
            let ptr = match GLOBAL_ALLOCATOR.allocate(allocation_layout) {
                Some(ptr) => ptr,
                None => {
                    // Another allocator user may complete the shared mailbox
                    // between this miss losing publication and this check.
                    // Either way the transaction must retry from its bounded
                    // userspace loop; only exhaustion of that bound is a
                    // terminal progress failure.
                    let _ = GLOBAL_ALLOCATOR.service_test_host_work();
                    return carrick_el1_abi::METADATA_GRANT_PENDING;
                }
            };

            unsafe {
                core::ptr::write_bytes(ptr, 0x30, allocation_size);
                for offset in (0..allocation_size).step_by(4096) {
                    if *ptr.add(offset) != 0x30 {
                        GLOBAL_ALLOCATOR.deallocate(ptr, allocation_layout);
                        return 202;
                    }
                }
            }

            GLOBAL_ALLOCATOR.deallocate(ptr, allocation_layout);
            0
        }
        3 => {
            // Test 3: Denial failpoint recovery
            // Fill bootstrap with 8 x 1 MiB chunks
            let chunk_size = 1024 * 1024;
            let chunk_layout = match Layout::from_size_align(chunk_size, 64) {
                Ok(l) => l,
                Err(_) => return 300,
            };
            let mut ptrs = [core::ptr::null_mut(); 8];
            for (i, slot) in ptrs.iter_mut().enumerate() {
                let p = match GLOBAL_ALLOCATOR.allocate(chunk_layout) {
                    Some(p) => p,
                    None => return 301,
                };
                unsafe {
                    core::ptr::write_bytes(p, (0x50 + i) as u8, chunk_size);
                }
                *slot = p;
            }

            let big_layout = match Layout::from_size_align(2 * 1024 * 1024, 64) {
                Ok(l) => l,
                Err(_) => return 302,
            };
            let stage = DENIAL_TEST_STAGE.load(core::sync::atomic::Ordering::Acquire);
            let candidate = GLOBAL_ALLOCATOR.allocate(big_layout);
            if stage == 0 && candidate.is_none() && GLOBAL_ALLOCATOR.service_test_host_work() {
                for &p in &ptrs {
                    GLOBAL_ALLOCATOR.deallocate(p, chunk_layout);
                }
                return carrick_el1_abi::METADATA_GRANT_PENDING;
            }
            if stage == 0 {
                if let Some(p) = candidate {
                    GLOBAL_ALLOCATOR.deallocate(p, big_layout);
                    for &p in &ptrs {
                        GLOBAL_ALLOCATOR.deallocate(p, chunk_layout);
                    }
                    return 303;
                }
                // The denied host response has now been consumed. Existing
                // allocations must remain intact before publishing the retry.
                for (i, &p) in ptrs.iter().enumerate() {
                    unsafe {
                        for j in (0..chunk_size).step_by(4096) {
                            if *p.add(j) != (0x50 + i) as u8 {
                                for &to_free in &ptrs {
                                    GLOBAL_ALLOCATOR.deallocate(to_free, chunk_layout);
                                }
                                return 304;
                            }
                        }
                    }
                }
                DENIAL_TEST_STAGE.store(1, core::sync::atomic::Ordering::Release);
                let retry = GLOBAL_ALLOCATOR.allocate(big_layout);
                for &p in &ptrs {
                    GLOBAL_ALLOCATOR.deallocate(p, chunk_layout);
                }
                if retry.is_none() && GLOBAL_ALLOCATOR.service_test_host_work() {
                    return carrick_el1_abi::METADATA_GRANT_PENDING;
                }
                if let Some(p) = retry {
                    GLOBAL_ALLOCATOR.deallocate(p, big_layout);
                }
                return 305;
            }

            let retry_p = match candidate {
                Some(p) => p,
                None => {
                    for &p in &ptrs {
                        GLOBAL_ALLOCATOR.deallocate(p, chunk_layout);
                    }
                    if GLOBAL_ALLOCATOR.service_test_host_work() {
                        return carrick_el1_abi::METADATA_GRANT_PENDING;
                    }
                    return 305;
                }
            };
            unsafe {
                core::ptr::write_bytes(retry_p, 0x88, 2 * 1024 * 1024);
                for j in (0..2 * 1024 * 1024).step_by(4096) {
                    if *retry_p.add(j) != 0x88 {
                        GLOBAL_ALLOCATOR.deallocate(retry_p, big_layout);
                        for &to_free in ptrs.iter() {
                            GLOBAL_ALLOCATOR.deallocate(to_free, chunk_layout);
                        }
                        return 306;
                    }
                }
            }

            // Deallocate the 2 MiB dynamic chunk (triggering extent return)
            GLOBAL_ALLOCATOR.deallocate(retry_p, big_layout);

            // Deallocate all 8 bootstrap chunks
            for &p in ptrs.iter() {
                GLOBAL_ALLOCATOR.deallocate(p, chunk_layout);
            }
            DENIAL_TEST_STAGE.store(0, core::sync::atomic::Ordering::Release);
            0
        }
        _ => 1,
    }
}

// SAFETY: MetadataStorage owns its granted extents through carrier teardown.
unsafe impl carrick_core::mm::reservation::ReservationMetadataAllocator for MetadataStorage {
    fn allocate_with_extent(
        &self,
        layout: Layout,
    ) -> Result<(*mut u8, ExtentGrantReceipt), carrick_core::mm::reservation::MetadataMiss> {
        MetadataStorage::allocate_with_extent(self, layout)
    }
    fn deallocate(&self, ptr: *mut u8, layout: Layout) {
        MetadataStorage::deallocate(self, ptr, layout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage_with_mailbox() -> MetadataStorage {
        MetadataStorage {
            lock: SpinLock::new(MetadataState::new()),
            gauge_dirty_hint: core::sync::atomic::AtomicBool::new(false),
            mailbox: Some(carrick_el1_abi::MetadataGrantMailbox::new()),
            gauge: None,
        }
    }

    fn gauged_storage_with_mailbox() -> (MetadataStorage, &'static carrick_el1_abi::KernelHeapGauge)
    {
        let gauge = Box::leak(Box::new(carrick_el1_abi::KernelHeapGauge::new()));
        let mut storage = storage_with_mailbox();
        storage.gauge = Some(gauge);
        (storage, gauge)
    }

    fn heap_counts(row: &[core::sync::atomic::AtomicU64; 8]) -> [u64; 8] {
        row.each_ref()
            .map(|count| count.load(core::sync::atomic::Ordering::Relaxed))
    }

    /// #3231 heap gauge, through the allocator's `GlobalAlloc` entry: live
    /// bytes and the high-water mark follow each allocation and free, and a
    /// request no block holds counts one miss in its size bucket with the
    /// largest block then free.
    #[test]
    fn the_allocator_publishes_its_heap_gauge() {
        use core::alloc::GlobalAlloc;
        use core::sync::atomic::Ordering::Relaxed;
        let gauge: &'static carrick_el1_abi::KernelHeapGauge =
            Box::leak(Box::new(carrick_el1_abi::KernelHeapGauge::new()));
        let storage = MetadataStorage::with_heap_gauge(gauge);
        let mut backing = vec![0u128; 64 * 1024];
        storage
            .admit_bootstrap_region(backing.as_mut_ptr() as u64, backing.len() * 16)
            .unwrap();
        let block = Layout::from_size_align(256 * 1024, 16).unwrap();
        // SAFETY: a valid nonzero layout; each block is freed below.
        let (first, second) = unsafe { (storage.alloc(block), storage.alloc(block)) };
        assert!(!first.is_null() && !second.is_null());
        let live = gauge.live_bytes.load(Relaxed);
        assert!(live >= 2 * 256 * 1024, "{live}");
        assert_eq!(gauge.high_water_bytes.load(Relaxed), live);
        assert_eq!(gauge.capacity_bytes.load(Relaxed), 1 << 20);
        // SAFETY: `first` came from this allocator with this layout.
        unsafe { storage.dealloc(first, block) };
        storage.flush_heap_gauge();
        assert!(gauge.live_bytes.load(Relaxed) < live);
        assert_eq!(gauge.high_water_bytes.load(Relaxed), live);
        assert_eq!(
            gauge.misses.each_ref().map(|count| count.load(Relaxed)),
            [0; 8]
        );
        // Two MiB cannot fit in one MiB: one miss in the 4 MiB bucket.
        let large = Layout::from_size_align(2 << 20, 16).unwrap();
        // SAFETY: a valid nonzero layout.
        assert!(unsafe { storage.alloc(large) }.is_null());
        let misses = gauge.misses.each_ref().map(|count| count.load(Relaxed));
        assert_eq!(misses, [0, 0, 0, 0, 0, 1, 0, 0]);
        // No grant source: the miss failed.
        assert_eq!(heap_counts(&gauge.exhausted), [0, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!(gauge.last_miss_bytes.load(Relaxed), 2 << 20);
        // The live bytes at the miss, not after it: `second` is still live.
        assert_eq!(
            gauge.last_miss_live_bytes.load(Relaxed),
            gauge.live_bytes.load(Relaxed)
        );
        assert!(gauge.last_miss_live_bytes.load(Relaxed) >= 256 * 1024);
        let largest = gauge.last_miss_largest_free.load(Relaxed);
        let free = (1 << 20) - gauge.live_bytes.load(Relaxed);
        assert!(largest > 0 && largest < free, "{largest} of {free}");
        assert_eq!(gauge.least_largest_free_at_miss(), Some(largest));
        // SAFETY: `second` came from this allocator with this layout.
        unsafe { storage.dealloc(second, block) };
        assert_eq!(gauge.live_bytes.load(Relaxed), 0);
    }

    /// #3085: a miss that posts a grant (or meets a peer's in flight) is
    /// "not now", and the grant served at the boundary satisfies the one
    /// rerun; a denied grant, or a venue with no grant source, is memory
    /// exhausted. The two are separate values.
    #[test]
    fn a_miss_names_a_pending_grant_apart_from_exhausted_memory() {
        use carrick_core::mm::reservation::MetadataMiss;
        let large = Layout::from_size_align(24000, 64).unwrap();
        let mut bootstrap = vec![0u128; 1024];
        let sourceless = MetadataStorage::new();
        sourceless
            .admit_bootstrap_region(bootstrap.as_mut_ptr() as u64, 16384)
            .unwrap();
        assert_eq!(
            sourceless.allocate_with_extent(large).err(),
            Some(MetadataMiss::Exhausted)
        );

        let (storage, gauge) = gauged_storage_with_mailbox();
        let mailbox = storage.mailbox.as_ref().unwrap();
        let mut bootstrap = vec![0u128; 1024];
        storage
            .admit_bootstrap_region(bootstrap.as_mut_ptr() as u64, 16384)
            .unwrap();
        assert_eq!(
            storage.allocate_with_extent(large).err(),
            Some(MetadataMiss::GrantPending)
        );
        // A second requester meets the single-flight request in flight.
        assert_eq!(
            storage.allocate_with_extent(large).err(),
            Some(MetadataMiss::GrantPending)
        );
        // #3231: both missed, and neither failed.
        assert_eq!(heap_counts(&gauge.misses), [0, 0, 2, 0, 0, 0, 0, 0]);
        assert_eq!(heap_counts(&gauge.exhausted), [0; 8]);
        let request = mailbox.claim_request().unwrap();
        assert_eq!(request.op, carrick_el1_abi::METADATA_GRANT_OP_ALLOC);
        let mut granted = vec![0u128; 2048];
        mailbox.publish_response(
            carrick_el1_abi::METADATA_GRANT_SUCCESS,
            granted.as_mut_ptr() as u64,
            32768,
            76,
        );
        // The rerun after the boundary's grant is served.
        let (_, receipt) = storage.allocate_with_extent(large).unwrap();
        assert_eq!(receipt.token, 76);

        let (denied, gauge) = gauged_storage_with_mailbox();
        let mailbox = denied.mailbox.as_ref().unwrap();
        let mut bootstrap = vec![0u128; 1024];
        denied
            .admit_bootstrap_region(bootstrap.as_mut_ptr() as u64, 16384)
            .unwrap();
        assert_eq!(
            denied.allocate_with_extent(large).err(),
            Some(MetadataMiss::GrantPending)
        );
        mailbox.claim_request().unwrap();
        mailbox.publish_response(carrick_el1_abi::METADATA_GRANT_ERR_DENIED, 0, 0, 0);
        assert_eq!(
            denied.allocate_with_extent(large).err(),
            Some(MetadataMiss::Exhausted)
        );
        // The denied rerun is the one failure.
        assert_eq!(heap_counts(&gauge.misses), [0, 0, 2, 0, 0, 0, 0, 0]);
        assert_eq!(heap_counts(&gauge.exhausted), [0, 0, 1, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn delayed_grant_consumed_by_last_deallocation_returns_both_extents() {
        let storage = storage_with_mailbox();
        let mailbox = storage.mailbox.as_ref().unwrap();
        let mut occupied = vec![0u128; 1024];
        let mut delayed = vec![0u128; 1024];
        storage
            .lock
            .lock()
            .core
            .admit_extent(
                occupied.as_mut_ptr() as u64,
                16384,
                ExtentKind::Dynamic { token: 71 },
            )
            .unwrap();
        let layout = Layout::from_size_align(12000, 16).unwrap();
        let pointer = storage.allocate(layout).unwrap();
        // Participant A misses while B holds the only usable allocation.
        assert!(storage.allocate(layout).is_none());
        let request = mailbox.claim_request().unwrap();
        assert_eq!(request.op, carrick_el1_abi::METADATA_GRANT_OP_ALLOC);
        // Hold A's host owner until B is about to perform its final free.
        mailbox.publish_response(
            carrick_el1_abi::METADATA_GRANT_SUCCESS,
            delayed.as_mut_ptr() as u64,
            16384,
            72,
        );
        storage.deallocate(pointer, layout);
        let returned = mailbox
            .claim_request()
            .expect("unused delayed grant must return");
        assert_eq!(returned.op, carrick_el1_abi::METADATA_GRANT_OP_FREE);
        let first_token = returned.arg3;
        mailbox.publish_response(carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0);
        // The explicit quiescent drain follows the remaining exact receipt.
        storage.drain_test_host_work();
        let returned = mailbox
            .claim_request()
            .expect("both grants must return, including the never-allocated response");
        assert_eq!(returned.op, carrick_el1_abi::METADATA_GRANT_OP_FREE);
        let mut tokens = [first_token, returned.arg3];
        tokens.sort_unstable();
        assert_eq!(tokens, [71, 72], "each exact grant must return once");
        mailbox.publish_response(carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0);
        storage.drain_test_host_work();
        assert!(!mailbox.has_guest_work());
        assert_eq!(storage.diagnostics().active_extents, 0);
    }

    #[test]
    fn unrelated_deallocation_preserves_grant_for_waiting_allocation() {
        let storage = storage_with_mailbox();
        let mailbox = storage.mailbox.as_ref().unwrap();
        let mut bootstrap = vec![0u128; 1024];
        storage
            .admit_bootstrap_region(bootstrap.as_mut_ptr() as u64, 16384)
            .unwrap();
        let small = Layout::from_size_align(128, 16).unwrap();
        let large = Layout::from_size_align(24000, 64).unwrap();
        let unrelated = storage.allocate(small).unwrap();
        assert!(storage.allocate(large).is_none());
        assert_eq!(
            mailbox.claim_request().unwrap().op,
            carrick_el1_abi::METADATA_GRANT_OP_ALLOC
        );
        let mut granted = vec![0u128; 2048];
        mailbox.publish_response(
            carrick_el1_abi::METADATA_GRANT_SUCCESS,
            granted.as_mut_ptr() as u64,
            32768,
            74,
        );
        // Another participant consumes the response before the suspended
        // large allocation retries. Its free cannot cancel the live demand.
        storage.deallocate(unrelated, small);
        assert!(
            !mailbox.has_guest_work(),
            "unrelated free returned a demanded grant"
        );
        let pointer = storage
            .allocate(large)
            .expect("waiting allocation must use its grant");
        storage.deallocate(pointer, large);
        let returned = mailbox.claim_request().unwrap();
        assert_eq!(returned.op, carrick_el1_abi::METADATA_GRANT_OP_FREE);
        assert_eq!(returned.arg3, 74);
    }

    #[test]
    fn progress_check_and_small_allocation_preserve_waiting_capacity() {
        let storage = storage_with_mailbox();
        let mailbox = storage.mailbox.as_ref().unwrap();
        let mut bootstrap = vec![0u128; 1024];
        storage
            .admit_bootstrap_region(bootstrap.as_mut_ptr() as u64, 16384)
            .unwrap();
        let small = Layout::from_size_align(128, 16).unwrap();
        let large = Layout::from_size_align(24000, 64).unwrap();
        assert!(storage.allocate(large).is_none());
        mailbox.claim_request().unwrap();
        let mut granted = vec![0u128; 2048];
        mailbox.publish_response(
            carrick_el1_abi::METADATA_GRANT_SUCCESS,
            granted.as_mut_ptr() as u64,
            32768,
            75,
        );
        assert!(
            !storage.service_test_host_work(),
            "progress check returned waiting capacity"
        );
        let unrelated = storage.allocate(small).unwrap();
        assert!(
            !mailbox.has_guest_work(),
            "small allocation returned waiting capacity"
        );
        let pointer = storage
            .allocate(large)
            .expect("waiting allocation must use its grant");
        storage.deallocate(unrelated, small);
        storage.deallocate(pointer, large);
        let returned = mailbox.claim_request().unwrap();
        assert_eq!(returned.op, carrick_el1_abi::METADATA_GRANT_OP_FREE);
        assert_eq!(returned.arg3, 75);
        mailbox.publish_response(carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0);
        assert!(!storage.drain_test_host_work());
        assert_eq!(storage.diagnostics().active_extents, 1);
    }

    #[test]
    fn allocation_uses_fresh_grant_before_return_selection() {
        let storage = storage_with_mailbox();
        let mailbox = storage.mailbox.as_ref().unwrap();
        let layout = Layout::from_size_align(12000, 16).unwrap();
        assert!(storage.allocate(layout).is_none());
        assert_eq!(
            mailbox.claim_request().unwrap().op,
            carrick_el1_abi::METADATA_GRANT_OP_ALLOC
        );
        let mut backing = vec![0u128; 1024];
        mailbox.publish_response(
            carrick_el1_abi::METADATA_GRANT_SUCCESS,
            backing.as_mut_ptr() as u64,
            16384,
            73,
        );
        let pointer = storage
            .allocate(layout)
            .expect("requesting attempt must get first use");
        assert!(!mailbox.has_guest_work(), "live grant cannot be returned");
        storage.deallocate(pointer, layout);
        let returned = mailbox.claim_request().unwrap();
        assert_eq!(returned.op, carrick_el1_abi::METADATA_GRANT_OP_FREE);
        assert_eq!(returned.arg3, 73);
    }

    #[test]
    fn metadata_wait_view_reaches_arm_zone_tables_after_parked_records() {
        let layout = std::alloc::Layout::new::<carrick_el1_abi::ZoneTables>();
        // SAFETY: this owns an aligned, zero-valid zone for the whole test.
        let zone = unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<carrick_el1_abi::ZoneTables>();
            assert!(!ptr.is_null());
            Box::from_raw(ptr)
        };
        // SAFETY: the allocated zone is live and aligned throughout this read.
        let metadata =
            unsafe { metadata_zone_at((&*zone as *const carrick_el1_abi::ZoneTables).cast()) };
        assert_eq!(
            core::ptr::addr_of!(zone.spaces) as usize,
            core::ptr::addr_of!(metadata.spaces) as usize,
            "metadata waits must use the ARM parked-record layout"
        );
    }

    #[test]
    fn allocation_receipt_identifies_exact_extent_without_transferring_ownership() {
        let mut backing = vec![0u8; 64 * 1024];
        let storage = MetadataStorage::new();
        storage
            .lock
            .lock()
            .core
            .admit_extent(
                backing.as_mut_ptr() as u64,
                backing.len(),
                ExtentKind::Dynamic { token: 71 },
            )
            .unwrap();
        let layout = Layout::from_size_align(4096, 4096).unwrap();
        let (ptr, receipt) = storage.allocate_with_extent(layout).unwrap();
        assert_eq!(
            receipt,
            ExtentGrantReceipt {
                base_va: backing.as_mut_ptr() as u64,
                size: backing.len(),
                token: 71
            }
        );
        assert!(
            ptr as u64 >= receipt.base_va
                && ptr as u64 + layout.size() as u64 <= receipt.base_va + receipt.size as u64
        );
        assert_eq!(
            storage.lock.lock().core.extent(0).unwrap().live_allocations,
            1
        );
        storage.deallocate(ptr, layout);
        assert_eq!(
            storage.lock.lock().core.extent(0).unwrap().state,
            ExtentState::PendingReturn
        );
    }
}

#[cfg(test)]
mod host_shared_cost_tests {
    use super::MetadataStorage;
    use core::alloc::Layout;
    use core::sync::atomic::Ordering::Relaxed;

    /// #4189 / #4171 cost witness: steady-state alloc/dealloc below the
    /// high-water mark with an idle mailbox must not touch the host-shared
    /// `KernelHeapGauge` or `MetadataGrantMailbox` pages.
    #[test]
    fn steady_state_alloc_and_dealloc_skip_host_shared_mailbox_and_gauge() {
        let gauge: &'static carrick_el1_abi::KernelHeapGauge =
            Box::leak(Box::new(carrick_el1_abi::KernelHeapGauge::new()));
        let mut storage = MetadataStorage::with_heap_gauge(gauge);
        storage.mailbox = Some(carrick_el1_abi::MetadataGrantMailbox::new());
        let mailbox = storage.mailbox.as_ref().unwrap();
        let mut backing = vec![0u128; 16 * 1024];
        storage
            .admit_bootstrap_region(backing.as_mut_ptr() as u64, backing.len() * 16)
            .unwrap();
        let big = Layout::from_size_align(4096, 16).unwrap();
        let small = Layout::from_size_align(128, 16).unwrap();
        // Raise high-water mark above steady-state churn.
        let p_big = storage.allocate(big).unwrap();
        let p_small = storage.allocate(small).unwrap();
        storage.deallocate(p_big, big);
        // p_small remains live so live != 0 across the steady-state cycle below.

        // Place sentinels in the host-shared gauge words; any unconditional
        // publish() store clobbers them.
        gauge.capacity_bytes.store(0xAAAA_0001, Relaxed);
        gauge.live_bytes.store(0xAAAA_0002, Relaxed);
        gauge.high_water_bytes.store(0xAAAA_0003, Relaxed);
        // With no request published by MetadataStorage, mailbox.state must not
        // be probed or claimed on steady-state alloc/dealloc.
        let response_state = carrick_el1_abi::METADATA_MAILBOX_RESPONSE;
        mailbox.state.store(response_state, Relaxed);

        let p = storage.allocate(small).unwrap();
        let expected_live_after_alloc = storage.diagnostics().allocated_bytes as u64;
        storage.deallocate(p, small);
        let expected_live_after_free = storage.diagnostics().allocated_bytes as u64;

        assert_eq!(
            gauge.capacity_bytes.load(Relaxed),
            0xAAAA_0001,
            "steady-state alloc/dealloc must not rewrite unchanged capacity_bytes"
        );
        assert_eq!(
            gauge.live_bytes.load(Relaxed),
            0xAAAA_0002,
            "steady-state alloc/dealloc must defer live_bytes until flush_heap_gauge"
        );
        assert_eq!(
            gauge.high_water_bytes.load(Relaxed),
            0xAAAA_0003,
            "steady-state alloc/dealloc must not rewrite unchanged high_water_bytes"
        );
        assert_eq!(
            mailbox.state.load(Relaxed),
            response_state,
            "steady-state alloc/dealloc must not probe or claim an idle mailbox"
        );
        assert!(expected_live_after_alloc > expected_live_after_free);
        storage.flush_heap_gauge();
        assert_eq!(
            gauge.live_bytes.load(Relaxed),
            expected_live_after_free,
            "flush_heap_gauge must publish the exact deferred live_bytes"
        );
        assert_eq!(
            gauge.capacity_bytes.load(Relaxed),
            0xAAAA_0001,
            "flush_heap_gauge must not rewrite unchanged capacity_bytes"
        );
        assert_eq!(
            gauge.high_water_bytes.load(Relaxed),
            0xAAAA_0003,
            "flush_heap_gauge must not rewrite unchanged high_water_bytes"
        );

        assert!(mailbox.claim_response().is_some());
        mailbox.finish_response();
        storage.deallocate(p_small, small);
        assert_eq!(gauge.live_bytes.load(Relaxed), 0);
    }
}

/// Test-control witness for the EL1 stack guards (#369), invoked by the
/// embed fixture through `SYS_CARRICK_EL1_CONTROL` op 2 in the
/// test-control image only. Each level keeps a 1 KiB record live across
/// the next call, so `depth` levels need about `depth` KiB of stack: past
/// the 16 KiB stack the next frame's first store lands in the unmapped
/// guard below it, and the host reports `El1StackOverflow`. It returns
/// only when no guard stopped it, which the fixture reports as a failure.
#[cfg(feature = "allocator-test-control")]
#[inline(never)]
pub fn run_stack_guard_witness(depth: u64) -> u64 {
    let mut record = [0_u8; 1024];
    record[0] = depth as u8;
    core::hint::black_box(&mut record);
    let below = if depth == 0 {
        0
    } else {
        run_stack_guard_witness(depth - 1)
    };
    u64::from(core::hint::black_box(&record)[1023]).wrapping_add(below)
}

// The armed-fixup witnesses' landing stub lives in the reviewed
// `isa::aarch64` boundary (`carrick_el1_guard_witness_landing`).

/// Test-control witness (#369): overflow the EL1 stack while a user-copy
/// fixup is armed. The guard fault must still fail loud as a stack
/// overflow; an armed fixup may only absorb user accesses.
#[cfg(feature = "allocator-test-control")]
pub fn run_armed_stack_guard_witness(
    task: Option<&carrick_el1_abi::CurrentTask>,
    depth: u64,
) -> u64 {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    if let Some(task) = task {
        unsafe extern "C" {
            fn carrick_el1_guard_witness_landing();
        }
        task.linux.fixup_pc.store(
            carrick_el1_guard_witness_landing as *const () as usize as u64,
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    let result = run_stack_guard_witness(depth);
    if let Some(task) = task {
        task.linux
            .fixup_pc
            .store(0, core::sync::atomic::Ordering::Relaxed);
    }
    result
}

/// Test-control witness (#369): with a user-copy fixup armed, a kernel store
/// lands in this CPU's own stack guard while SP is still on the stack (a
/// downward buffer overrun, not a frame allocation). The vector's SP test
/// cannot see it; its FAR test must still fail it loud instead of taking the
/// fixup.
#[cfg(feature = "allocator-test-control")]
pub fn run_armed_guard_store_witness(task: Option<&carrick_el1_abi::CurrentTask>) -> u64 {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    if let Some(task) = task {
        unsafe extern "C" {
            fn carrick_el1_guard_witness_landing();
        }
        let Some(slot) = current_el1_slot() else {
            return 3;
        };
        let target = carrick_el1_abi::stack_slot_usable_base(slot) - 16;
        task.linux.fixup_pc.store(
            carrick_el1_guard_witness_landing as *const () as usize as u64,
            core::sync::atomic::Ordering::Relaxed,
        );
        // SAFETY: deliberately a store into this CPU's unmapped guard; it
        // faults and never completes.
        unsafe { core::ptr::write_volatile(target as *mut u64, 0) };
        task.linux
            .fixup_pc
            .store(0, core::sync::atomic::Ordering::Relaxed);
    }
    let _ = task;
    1
}

/// Test-control witness (#369): a user pointer into an EL1 stack guard is
/// EFAULT from the guarded copy (Carrick's access_ok), never a guard fault.
/// Returns 0 when the copy refused the range.
#[cfg(feature = "allocator-test-control")]
pub fn run_guard_user_pointer_witness(task: Option<&carrick_el1_abi::CurrentTask>) -> u64 {
    let Some(task) = task else {
        return 2;
    };
    let byte = 0x5a_u8;
    let guard = carrick_el1_abi::stack_slot_guard_base(0) + 0x100;
    // SAFETY: the destination is deliberately a kernel guard address; the
    // guarded copy must refuse it before touching it.
    let copied =
        unsafe { crate::substrate::file::copy_to_user_guarded(task, guard as *mut u8, &byte, 1) };
    u64::from(copied)
}
