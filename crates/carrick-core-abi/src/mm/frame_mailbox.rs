//! Exact frame supply requests and single-flight completion protocol.
use super::EL1_FRAME_GRANT_TARGET_SIZE;
use super::ReservationIncarnation;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const FRAME_GRANT_MAILBOX_IDLE: u32 = 0;
pub const FRAME_GRANT_MAILBOX_GUEST_WRITING: u32 = 1;
pub const FRAME_GRANT_MAILBOX_REQUESTED: u32 = 2;
pub const FRAME_GRANT_MAILBOX_HOST_WORKING: u32 = 3;
pub const FRAME_GRANT_MAILBOX_RESPONSE: u32 = 4;
pub const FRAME_GRANT_MAILBOX_GUEST_CONSUMING: u32 = 5;
/// Reserved ABI value; host-owned publication has no guest hand-back state.
pub const FRAME_GRANT_MAILBOX_GUEST_FAILED: u32 = 6;

pub const FRAME_GRANT_SUCCESS: u64 = 0;
pub const FRAME_GRANT_ERR_DENIED: u64 = 1;
pub const FRAME_GRANT_ERR_INVALID: u64 = 2;
pub const FRAME_GRANT_ERR_STALE: u64 = 3;

/// Included in the image ABI fingerprint: a host-published grant must never
/// be paired with an EL1 image that still owns successful leaf publication.
/// Version 6: every live residency row is counted in its segment's index
/// (#3855), so a side that publishes rows without counting them would be
/// missed by one that consults the index.
pub const FRAME_GRANT_PROTOCOL_VERSION: u64 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameGrantRequest {
    /// Exact zone/MM key selected by the loaded executor.
    pub mm_key: u64,
    /// Required root node at the fault, including retained file mappings.
    /// A refusal for an older node must not answer a reused VA.
    pub reservation_incarnation: ReservationIncarnation,
    /// Nonzero carrier-wide request incarnation chosen by EL1.
    pub request_generation: u64,
    /// The semantic address whose recoverable data abort created the request.
    pub fault_va: u64,
    /// Maximum semantic span the host may return.
    pub requested_len: u64,
    /// Exact access that faulted: one Linux read, write or execute bit. The
    /// host returns authoritative VMA permissions separately.
    pub access: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameGrantReady {
    pub mm_key: u64,
    pub request_generation: u64,
    pub semantic_base: u64,
    pub physical_ipa: u64,
    pub len: u64,
    pub permissions: u64,
    /// Raw kernel frame identity, exported only at this shared ABI boundary.
    pub frame_id: u64,
    /// Raw kernel mapping identity, exported only at this shared ABI boundary.
    pub mapping_id: u64,
    /// Exact global stage-2 owner incarnation authenticated by the host.
    pub owner_generation: u64,
    /// Exact committed inventory revision that contains `mapping_id`.
    pub inventory_revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameGrantResponse {
    pub status: u64,
    pub request: FrameGrantRequest,
}

/// Result of attempting to publish a prepared grant in its claimed slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameGrantCompletion {
    Published,
    SlotNotWorking,
    StaleRequest,
    InvalidReady,
    PublicationDeclined,
}

/// Host-published bulk first-touch protocol.
///
/// A slot transports a request, never ownership of unpublished leaves. EL1
/// alone moves IDLE -> GUEST_WRITING -> REQUESTED, with release publication.
/// The host claims REQUESTED -> HOST_WORKING with acquire/release CAS under
/// the exact MM mutation guard. It authenticates the request and prepares up
/// to 2 MiB of backing. `complete_grant` then publishes all leaves (allocating
/// tables and completing TLB maintenance), commits residency/disarms first
/// touch, and releases HOST_WORKING -> IDLE, in that order, under that guard.
/// No successful Ready is transferred to EL1. Migration and overlapping faults
/// consult the live MM mapping; they never wait for another vCPU to consume a
/// response. The MM guard serializes publication with unmap/protect/replacement.
///
/// On refusal the host moves HOST_WORKING -> RESPONSE. EL1 claims RESPONSE ->
/// GUEST_CONSUMING, discards the refusal, then releases -> IDLE. A refusal
/// from the current root node forwards once; one from a retired node cannot
/// answer a replacement at the same VA, so EL1 may issue that node's request.
/// Refusal carries no frame authority.
/// GUEST_FAILED is a reserved ABI value: host publication handles missing table
/// pages directly, so guest hand-back is no longer a reachable transition.
/// Failed publication cannot commit or free the slot; the host must refuse or
/// terminate the operation. Cancellation claims an exact REQUESTED request
/// and releases HOST_WORKING -> IDLE without modifying residency.
///
/// Invariants: committed residency implies published leaves at the commit
/// point; there is no guest-owned planned-but-unpublished interval; mailbox
/// reuse is impossible before host completion; response identity is rechecked
/// after claiming to exclude reuse ABA. A stale fault is retried only after a
/// live access check, never merely because a mailbox is busy. No retry loop or
/// additional host exit is required to publish a successful bulk extent.
/// The response payload fields remain in the ABI layout, but successful grant
/// metadata is host-local and is never a guest publication capability.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct FrameGrantMailbox {
    pub state: AtomicU32,
    status: AtomicU64,
    mm_key: AtomicU64,
    reservation_incarnation: AtomicU64,
    request_generation: AtomicU64,
    fault_va: AtomicU64,
    requested_len: AtomicU64,
    access: AtomicU64,
    semantic_base: AtomicU64,
    physical_ipa: AtomicU64,
    granted_len: AtomicU64,
    permissions: AtomicU64,
    frame_id: AtomicU64,
    mapping_id: AtomicU64,
    owner_generation: AtomicU64,
    inventory_revision: AtomicU64,
}

impl FrameGrantMailbox {
    const PAGE_SIZE: u64 = 4096;
    const PERMISSION_MASK: u64 = 0x7;

    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(FRAME_GRANT_MAILBOX_IDLE),
            status: AtomicU64::new(FRAME_GRANT_ERR_INVALID),
            mm_key: AtomicU64::new(0),
            reservation_incarnation: AtomicU64::new(0),
            request_generation: AtomicU64::new(0),
            fault_va: AtomicU64::new(0),
            requested_len: AtomicU64::new(0),
            access: AtomicU64::new(0),
            semantic_base: AtomicU64::new(0),
            physical_ipa: AtomicU64::new(0),
            granted_len: AtomicU64::new(0),
            permissions: AtomicU64::new(0),
            frame_id: AtomicU64::new(0),
            mapping_id: AtomicU64::new(0),
            owner_generation: AtomicU64::new(0),
            inventory_revision: AtomicU64::new(0),
        }
    }

    fn request_is_valid(request: FrameGrantRequest) -> bool {
        request.mm_key != 0
            && request.request_generation != 0
            && request.requested_len != 0
            && request.requested_len <= EL1_FRAME_GRANT_TARGET_SIZE
            && request.requested_len.is_multiple_of(Self::PAGE_SIZE)
            && request.access.is_power_of_two()
            && request.access & !Self::PERMISSION_MASK == 0
            && request.reservation_incarnation.raw() != 0
    }

    fn load_request(&self) -> Option<FrameGrantRequest> {
        Some(FrameGrantRequest {
            mm_key: self.mm_key.load(Ordering::Relaxed),
            reservation_incarnation: ReservationIncarnation::new(
                self.reservation_incarnation.load(Ordering::Relaxed),
            )?,
            request_generation: self.request_generation.load(Ordering::Relaxed),
            fault_va: self.fault_va.load(Ordering::Relaxed),
            requested_len: self.requested_len.load(Ordering::Relaxed),
            access: self.access.load(Ordering::Relaxed),
        })
    }

    fn permissions_allow_access(permissions: u64, access: u64) -> bool {
        match access {
            // Both ISA lowerings make any admitted accessible mapping
            // readable. The client supplies the authoritative write and
            // execute ceiling; this record authenticates that ceiling.
            1 => permissions != 0,
            2 => permissions & 2 != 0,
            4 => permissions & 4 != 0,
            _ => false,
        }
    }

    fn ready_is_valid(request: FrameGrantRequest, ready: FrameGrantReady) -> bool {
        let Some(end) = ready.semantic_base.checked_add(ready.len) else {
            return false;
        };
        ready.semantic_base.is_multiple_of(Self::PAGE_SIZE)
            && ready.physical_ipa.is_multiple_of(Self::PAGE_SIZE)
            && ready.len != 0
            && ready.len <= request.requested_len
            && ready.len.is_multiple_of(Self::PAGE_SIZE)
            && ready.semantic_base <= request.fault_va
            && request.fault_va < end
            && ready.permissions != 0
            && ready.permissions & !Self::PERMISSION_MASK == 0
            && Self::permissions_allow_access(ready.permissions, request.access)
            && ready.frame_id != 0
            && ready.mapping_id != 0
            && ready.owner_generation != 0
            && ready.inventory_revision != 0
    }

    pub fn try_publish_request(&self, request: FrameGrantRequest) -> bool {
        if !Self::request_is_valid(request)
            || self
                .state
                .compare_exchange(
                    FRAME_GRANT_MAILBOX_IDLE,
                    FRAME_GRANT_MAILBOX_GUEST_WRITING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
        {
            return false;
        }
        self.status
            .store(FRAME_GRANT_ERR_INVALID, Ordering::Relaxed);
        self.mm_key.store(request.mm_key, Ordering::Relaxed);
        self.reservation_incarnation
            .store(request.reservation_incarnation.raw(), Ordering::Relaxed);
        self.request_generation
            .store(request.request_generation, Ordering::Relaxed);
        self.fault_va.store(request.fault_va, Ordering::Relaxed);
        self.requested_len
            .store(request.requested_len, Ordering::Relaxed);
        self.access.store(request.access, Ordering::Relaxed);
        self.semantic_base.store(0, Ordering::Relaxed);
        self.physical_ipa.store(0, Ordering::Relaxed);
        self.granted_len.store(0, Ordering::Relaxed);
        self.permissions.store(0, Ordering::Relaxed);
        self.frame_id.store(0, Ordering::Relaxed);
        self.mapping_id.store(0, Ordering::Relaxed);
        self.owner_generation.store(0, Ordering::Relaxed);
        self.inventory_revision.store(0, Ordering::Relaxed);
        self.state
            .store(FRAME_GRANT_MAILBOX_REQUESTED, Ordering::Release);
        true
    }

    pub fn claim_request(&self) -> Option<FrameGrantRequest> {
        self.state
            .compare_exchange(
                FRAME_GRANT_MAILBOX_REQUESTED,
                FRAME_GRANT_MAILBOX_HOST_WORKING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;
        self.load_request()
    }

    /// Claim only the request produced by this exact forwarded fault.
    ///
    /// The mailbox is carrier-wide, so another vCPU may reach a host boundary
    /// while this request is pending. That boundary must leave the request for
    /// its owner instead of converting ordinary concurrency into a refusal.
    pub fn claim_request_for_fault(
        &self,
        mm_key: u64,
        fault_va: u64,
        access: u64,
    ) -> Option<FrameGrantRequest> {
        let matches = |request: FrameGrantRequest| {
            request.mm_key == mm_key && request.fault_va == fault_va && request.access == access
        };
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_REQUESTED {
            return None;
        }
        let preview = self.load_request()?;
        if !matches(preview) {
            return None;
        }
        self.state
            .compare_exchange(
                FRAME_GRANT_MAILBOX_REQUESTED,
                FRAME_GRANT_MAILBOX_HOST_WORKING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;
        let claimed = self.load_request();
        if claimed.is_some_and(matches) {
            return claimed;
        }

        // The mailbox completed one request and accepted another between the
        // preview and CAS. We own HOST_WORKING now, so return the new request
        // unchanged to REQUESTED for its exact host boundary.
        self.state
            .store(FRAME_GRANT_MAILBOX_REQUESTED, Ordering::Release);
        None
    }

    /// Release the exact request when the host resolved the fault through an
    /// existing path and therefore has no frame-grant response for EL1.
    pub fn cancel_request_for_fault(&self, mm_key: u64, fault_va: u64, access: u64) -> bool {
        if self
            .claim_request_for_fault(mm_key, fault_va, access)
            .is_none()
        {
            return false;
        }
        self.state
            .store(FRAME_GRANT_MAILBOX_IDLE, Ordering::Release);
        true
    }

    /// Publish the full extent before disarming first touch or releasing this
    /// slot. The caller retains exact-MM mutation authority across both hooks.
    /// A false/error publication leaves HOST_WORKING and never invokes commit.
    pub fn complete_grant<E>(
        &self,
        ready: FrameGrantReady,
        publish: impl FnOnce(FrameGrantReady) -> Result<bool, E>,
        commit: impl FnOnce(),
    ) -> Result<bool, E> {
        self.complete_grant_with_outcome(ready, publish, commit)
            .map(|outcome| outcome == FrameGrantCompletion::Published)
    }

    /// Same publication protocol, retaining the exact mailbox rejection
    /// for the host fault handler's event ring.
    pub fn complete_grant_with_outcome<E>(
        &self,
        ready: FrameGrantReady,
        publish: impl FnOnce(FrameGrantReady) -> Result<bool, E>,
        commit: impl FnOnce(),
    ) -> Result<FrameGrantCompletion, E> {
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_HOST_WORKING {
            return Ok(FrameGrantCompletion::SlotNotWorking);
        }
        let Some(request) = self.load_request() else {
            return Ok(FrameGrantCompletion::StaleRequest);
        };
        if request.mm_key != ready.mm_key || request.request_generation != ready.request_generation
        {
            return Ok(FrameGrantCompletion::StaleRequest);
        }
        if !Self::ready_is_valid(request, ready) {
            return Ok(FrameGrantCompletion::InvalidReady);
        }
        if !publish(ready)? {
            return Ok(FrameGrantCompletion::PublicationDeclined);
        }
        commit();
        self.state
            .store(FRAME_GRANT_MAILBOX_IDLE, Ordering::Release);
        Ok(FrameGrantCompletion::Published)
    }

    /// Move HOST_WORKING -> RESPONSE, running `mark` after the claim is
    /// validated and before RESPONSE is stored. Crate-private: a housed
    /// mailbox must mark its pending bit first, so the only public
    /// publication is [`FrameGrantSlot::publish_refusal`] (#3797).
    pub(crate) fn publish_refusal(&self, status: u64, mark: impl FnOnce()) -> bool {
        if status == FRAME_GRANT_SUCCESS
            || !matches!(
                status,
                FRAME_GRANT_ERR_DENIED | FRAME_GRANT_ERR_INVALID | FRAME_GRANT_ERR_STALE
            )
            || self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_HOST_WORKING
        {
            return false;
        }
        self.status.store(status, Ordering::Relaxed);
        mark();
        self.state
            .store(FRAME_GRANT_MAILBOX_RESPONSE, Ordering::Release);
        true
    }

    /// Abandon an exact claim before preparing or publishing any backing.
    /// A root-owner wait releases the vCPU slot; a later fault on its current
    /// slot creates a fresh request rather than retaining this slot across park.
    pub fn abandon_unstarted_request(&self, request: FrameGrantRequest) -> bool {
        self.release_claim(request)
    }

    /// Release a claimed request after every prepared physical and descriptor
    /// effect was rolled back. A declined publication is "not now": the
    /// faulting instruction reruns and may publish a freshly planned request.
    pub fn release_declined_publication(&self, request: FrameGrantRequest) -> bool {
        self.release_claim(request)
    }

    /// Finish a claimed owner file fault after its descriptor transaction
    /// committed. The faulting page is live, so EL1 will not fault again to
    /// consume a refusal; leaving RESPONSE would strand every later page on
    /// this vCPU's single-flight mailbox.
    pub fn complete_resolved_owner_fault(&self, request: FrameGrantRequest) -> bool {
        self.release_claim(request)
    }

    fn release_claim(&self, request: FrameGrantRequest) -> bool {
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_HOST_WORKING
            || self.load_request() != Some(request)
        {
            return false;
        }
        self.state
            .compare_exchange(
                FRAME_GRANT_MAILBOX_HOST_WORKING,
                FRAME_GRANT_MAILBOX_IDLE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn load_response(&self, request: FrameGrantRequest) -> FrameGrantResponse {
        let status = self.status.load(Ordering::Relaxed);
        FrameGrantResponse { status, request }
    }

    /// Observe a refusal bound to this exact fault. A preview is only a hint;
    /// consumers must claim and recheck its identity before releasing it.
    pub fn response_for_fault(
        &self,
        mm_key: u64,
        fault_va: u64,
        access: u64,
    ) -> Option<FrameGrantResponse> {
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_RESPONSE {
            return None;
        }
        let request = self.load_request()?;
        if request.mm_key != mm_key || request.fault_va != fault_va || request.access != access {
            return None;
        }
        Some(self.load_response(request))
    }

    /// Observe, without consuming, a refusal for the same MM, page and access.
    /// The EL1
    /// scheduler migrates threads between vCPUs, so a retried fault can land
    /// on a vCPU other than the one whose mailbox holds its response; left
    /// unclaimed, that response would also wedge the original mailbox.
    pub fn response_covering_fault(
        &self,
        mm_key: u64,
        fault_va: u64,
        access: u64,
    ) -> Option<FrameGrantResponse> {
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_RESPONSE {
            return None;
        }
        let request = self.load_request()?;
        if request.mm_key != mm_key {
            return None;
        }
        let response = self.load_response(request);
        let covers = request.fault_va / Self::PAGE_SIZE == fault_va / Self::PAGE_SIZE
            && request.access == access;
        covers.then_some(response)
    }

    pub fn claim_response(
        &self,
        mm_key: u64,
        request_generation: u64,
    ) -> Option<FrameGrantResponse> {
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_RESPONSE
            || self.mm_key.load(Ordering::Relaxed) != mm_key
            || self.request_generation.load(Ordering::Relaxed) != request_generation
        {
            return None;
        }
        self.state
            .compare_exchange(
                FRAME_GRANT_MAILBOX_RESPONSE,
                FRAME_GRANT_MAILBOX_GUEST_CONSUMING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;
        let Some(request) = self.load_request() else {
            self.state
                .store(FRAME_GRANT_MAILBOX_RESPONSE, Ordering::Release);
            return None;
        };
        if request.mm_key != mm_key || request.request_generation != request_generation {
            self.state
                .store(FRAME_GRANT_MAILBOX_RESPONSE, Ordering::Release);
            return None;
        }
        Some(self.load_response(request))
    }

    /// Guest: claim the response only when it belongs to this exact fault.
    /// The generation is read from the immutable published request, then
    /// rechecked by [`Self::claim_response`] during the state transition. This
    /// lets a retried fault find its own response without storing a second
    /// generation shadow in a per-vCPU record.
    pub fn claim_response_for_fault(
        &self,
        mm_key: u64,
        fault_va: u64,
        access: u64,
    ) -> Option<FrameGrantResponse> {
        let response = self.response_for_fault(mm_key, fault_va, access)?;
        self.claim_response(mm_key, response.request.request_generation)
    }

    /// Guest: release a claimed refusal (GUEST_CONSUMING -> IDLE). A mailbox
    /// housed in a [`FrameGrantMailboxes`] arena retires through
    /// [`FrameGrantSlot::finish_response`], which also clears its pending bit;
    /// this unhoused form leaves the bit, costing scans a stale visit.
    pub fn finish_response(&self, mm_key: u64, request_generation: u64) -> bool {
        self.finish_response_retiring(mm_key, request_generation, || {})
    }

    /// `retire` runs only once this claim is known to be the caller's and
    /// about to become IDLE, before IDLE is stored (see [`retire_pending`]).
    fn finish_response_retiring(
        &self,
        mm_key: u64,
        request_generation: u64,
        retire: impl FnOnce(),
    ) -> bool {
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_GUEST_CONSUMING
            || self.mm_key.load(Ordering::Relaxed) != mm_key
            || self.request_generation.load(Ordering::Relaxed) != request_generation
        {
            return false;
        }
        retire();
        self.state
            .compare_exchange(
                FRAME_GRANT_MAILBOX_GUEST_CONSUMING,
                FRAME_GRANT_MAILBOX_IDLE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn has_guest_work(&self) -> bool {
        self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_IDLE
    }

    /// Retire a refusal whose asserted resident page is being discarded while
    /// the root node itself remains live (for example MADV_DONTNEED). Requests
    /// still in flight are left for the host to resolve against the new state.
    pub fn withdraw_response_covering(&self, mm_key: u64, start: u64, len: u64) -> bool {
        self.withdraw_response_covering_retiring(mm_key, start, len, || {})
    }

    fn withdraw_response_covering_retiring(
        &self,
        mm_key: u64,
        start: u64,
        len: u64,
        retire: impl FnOnce(),
    ) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if self.state.load(Ordering::Acquire) != FRAME_GRANT_MAILBOX_RESPONSE {
            return false;
        }
        let Some(request) = self.load_request() else {
            return false;
        };
        let page = request.fault_va & !(Self::PAGE_SIZE - 1);
        if request.mm_key != mm_key || page < start || page >= end {
            return false;
        }
        if self
            .state
            .compare_exchange(
                FRAME_GRANT_MAILBOX_RESPONSE,
                FRAME_GRANT_MAILBOX_HOST_WORKING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        let matches = self.load_request().is_some_and(|current| {
            current.mm_key == mm_key
                && current.request_generation == request.request_generation
                && page >= start
                && page < end
        });
        if matches {
            retire();
        }
        self.state.store(
            if matches {
                FRAME_GRANT_MAILBOX_IDLE
            } else {
                FRAME_GRANT_MAILBOX_RESPONSE
            },
            Ordering::Release,
        );
        matches
    }

    /// Host, at an MM's final teardown or exec replacement: release an
    /// unclaimed request or an unconsumed refusal that belongs to `mm_key`.
    /// No thread of that MM will fault again to claim it, and a busy mailbox
    /// refuses every later request on this vCPU slot, whichever MM it next
    /// runs. The slot passes through HOST_WORKING so the owner is rechecked
    /// after the transition (excluding reuse ABA); another MM's work is
    /// restored unchanged, and a request a host boundary is serving is left
    /// to that boundary. Returns whether this call released the slot.
    pub fn withdraw_mm(&self, mm_key: u64) -> bool {
        self.withdraw_mm_retiring(mm_key, || {})
    }

    fn withdraw_mm_retiring(&self, mm_key: u64, retire: impl FnOnce()) -> bool {
        for held in [FRAME_GRANT_MAILBOX_REQUESTED, FRAME_GRANT_MAILBOX_RESPONSE] {
            if self.mm_key.load(Ordering::Relaxed) != mm_key
                || self
                    .state
                    .compare_exchange(
                        held,
                        FRAME_GRANT_MAILBOX_HOST_WORKING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
            {
                continue;
            }
            let released = self.mm_key.load(Ordering::Relaxed) == mm_key;
            if released {
                retire();
            }
            self.state.store(
                if released {
                    FRAME_GRANT_MAILBOX_IDLE
                } else {
                    held
                },
                Ordering::Release,
            );
            return released;
        }
        false
    }
}

impl Default for FrameGrantMailbox {
    fn default() -> Self {
        Self::new()
    }
}

/// Words in the pending-refusal summary: one bit per persistent vCPU slot.
pub const FRAME_GRANT_PENDING_WORDS: usize = carrick_sched_core::ZONE_SLOTS.div_ceil(64);

/// One word of the pending-refusal summary, generic so the loom model drives
/// the production publish and scan bodies with modelled atomics.
pub trait PendingSummaryWord {
    fn load(&self, order: Ordering) -> u64;
    fn fetch_or(&self, bits: u64, order: Ordering) -> u64;
    fn fetch_and(&self, bits: u64, order: Ordering) -> u64;
}

impl PendingSummaryWord for AtomicU64 {
    #[inline]
    fn load(&self, order: Ordering) -> u64 {
        AtomicU64::load(self, order)
    }

    #[inline]
    fn fetch_or(&self, bits: u64, order: Ordering) -> u64 {
        AtomicU64::fetch_or(self, bits, order)
    }

    #[inline]
    fn fetch_and(&self, bits: u64, order: Ordering) -> u64 {
        AtomicU64::fetch_and(self, bits, order)
    }
}

/// Publisher half of the pending-refusal summary (#3797).
///
/// Protocol. Invariant: from the moment a slot's state becomes RESPONSE until
/// the slot is next stored IDLE, its bit is set, so every scan that starts
/// after that RESPONSE became visible finds it. Scans never write the summary;
/// only the party that exclusively owns the slot's transition changes its bit.
///
/// - **Publish** ([`FrameGrantSlot::publish_refusal`], which owns
///   HOST_WORKING): `fetch_or` the slot's bit (AcqRel), *then* store
///   `state = RESPONSE` (Release).
/// - **Retire** ([`retire_pending`]; [`FrameGrantSlot::finish_response`] owns
///   GUEST_CONSUMING, `withdraw_*` own HOST_WORKING): once the owner has
///   committed to releasing the slot, `fetch_and` the bit clear (AcqRel),
///   *then* move `state` to IDLE (Release). A claim that restores RESPONSE
///   (an identity miss in `claim_response`, a `withdraw_*` mismatch) leaves
///   the bit alone.
/// - **Scan** ([`visit_pending`]): `load` each word (Acquire) and visit each
///   set bit whose slot state is RESPONSE. No RMW.
///
/// Why no refusal is hidden: the bit is set before RESPONSE is stored, and is
/// cleared only after an owner moved the slot out of RESPONSE for good and
/// before IDLE, so no state in between can be RESPONSE without the bit. The
/// retiring clear happens-before IDLE, which happens-before the next cycle's
/// claim and publish, so a clear never removes a later publication's bit. A
/// scan writes nothing, so one scan never hides a refusal from another. A
/// publish concurrent with a scan may be missed by that scan, exactly as the
/// full O(slots) scan missed a slot it had already passed.
///
/// Returns false for a slot outside the summary.
#[inline]
pub fn mark_pending<W: PendingSummaryWord>(words: &[W], slot: usize) -> bool {
    let Some(word) = words.get(slot / 64) else {
        return false;
    };
    word.fetch_or(1 << (slot % 64), Ordering::AcqRel);
    true
}

/// Retiring half of the pending-refusal summary; see [`mark_pending`]. Call
/// only while owning the slot's transition to IDLE, before storing IDLE.
/// Returns false for a slot outside the summary.
#[inline]
pub fn retire_pending<W: PendingSummaryWord>(words: &[W], slot: usize) -> bool {
    let Some(word) = words.get(slot / 64) else {
        return false;
    };
    word.fetch_and(!(1 << (slot % 64)), Ordering::AcqRel);
    true
}

/// Scanner half of the pending-refusal summary; see [`mark_pending`].
/// Read-only. `state` loads a slot's mailbox state with Acquire. `visit` sees
/// each marked slot observed in RESPONSE and returns `Some` to stop the scan.
#[inline]
pub fn visit_pending<W: PendingSummaryWord, T>(
    words: &[W],
    mut state: impl FnMut(usize) -> u32,
    mut visit: impl FnMut(usize) -> Option<T>,
) -> Option<T> {
    for (index, word) in words.iter().enumerate() {
        let mut bits = word.load(Ordering::Acquire);
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let slot = index * 64 + bit;
            if state(slot) == FRAME_GRANT_MAILBOX_RESPONSE
                && let Some(found) = visit(slot)
            {
                return Some(found);
            }
        }
    }
    None
}

/// One bit per persistent vCPU slot: set when that slot's mailbox may hold a
/// refusal (RESPONSE). See [`mark_pending`] for the protocol.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct FrameGrantPending {
    words: [AtomicU64; FRAME_GRANT_PENDING_WORDS],
}

impl FrameGrantPending {
    pub const fn new() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; FRAME_GRANT_PENDING_WORDS],
        }
    }

    /// Snapshot of the summary, for diagnostics and witnesses only.
    pub fn snapshot(&self) -> [u64; FRAME_GRANT_PENDING_WORDS] {
        core::array::from_fn(|index| self.words[index].load(Ordering::Acquire))
    }
}

impl Default for FrameGrantPending {
    fn default() -> Self {
        Self::new()
    }
}

/// One independent frame-grant transaction for every persistent vCPU slot.
///
/// A carrier-wide single-flight mailbox makes an unrelated runnable slot fall
/// back to page-granular host service while the owner of the outstanding
/// response is waiting to run. Slot-local mailboxes preserve the exact request
/// authentication while allowing independent address spaces to make progress.
/// `pending` summarizes which slots may hold a refusal, so a fault visits
/// O(outstanding refusals) mailboxes rather than every slot (#3797).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct FrameGrantMailboxes {
    slots: [FrameGrantMailbox; carrick_sched_core::ZONE_SLOTS],
    pending: FrameGrantPending,
}

impl FrameGrantMailboxes {
    pub const PENDING_OFFSET: usize = core::mem::offset_of!(Self, pending);

    pub const fn new() -> Self {
        Self {
            slots: [const { FrameGrantMailbox::new() }; carrick_sched_core::ZONE_SLOTS],
            pending: FrameGrantPending::new(),
        }
    }

    /// One slot's mailbox, for requests, claims and consumption. Publishing a
    /// refusal needs [`Self::housed`].
    pub fn slot(&self, slot: usize) -> Option<&FrameGrantMailbox> {
        self.slots.get(slot)
    }

    /// One slot's mailbox with the authority to publish a refusal, which
    /// marks the slot in the pending summary.
    pub fn housed(&self, slot: usize) -> Option<FrameGrantSlot<'_>> {
        let mailbox = self.slots.get(slot)?;
        Some(FrameGrantSlot {
            mailboxes: self,
            mailbox,
            slot,
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = &FrameGrantMailbox> {
        self.slots.iter()
    }

    pub fn pending(&self) -> &FrameGrantPending {
        &self.pending
    }

    /// The housed handle of `mailbox` when it is one of this arena's slots
    /// (by address), so its consumer retires the slot's pending bit.
    pub fn housing(&self, mailbox: &FrameGrantMailbox) -> Option<FrameGrantSlot<'_>> {
        let offset = (mailbox as *const FrameGrantMailbox as usize)
            .checked_sub(self.slots.as_ptr() as usize)?;
        let slot = offset / core::mem::size_of::<FrameGrantMailbox>();
        self.slots
            .get(slot)
            .filter(|housed| core::ptr::eq(*housed, mailbox))?;
        self.housed(slot)
    }

    /// Visit every mailbox the summary marks and that is in RESPONSE, in
    /// slot order, until `visit` returns `Some`. O(set bits), not O(slots),
    /// and read-only: a scan never hides a refusal from another scan.
    pub fn find_pending_response<'s, T>(
        &'s self,
        mut visit: impl FnMut(FrameGrantSlot<'s>) -> Option<T>,
    ) -> Option<T> {
        visit_pending(
            &self.pending.words,
            |slot| self.slots[slot].state.load(Ordering::Acquire),
            |slot| visit(self.housed(slot)?),
        )
    }
}

/// A mailbox inside a [`FrameGrantMailboxes`] arena, carrying its slot so a
/// refusal publication marks the pending summary. Derefs to the mailbox for
/// every other operation.
#[derive(Clone, Copy, Debug)]
pub struct FrameGrantSlot<'a> {
    mailboxes: &'a FrameGrantMailboxes,
    mailbox: &'a FrameGrantMailbox,
    slot: usize,
}

impl<'a> FrameGrantSlot<'a> {
    pub fn index(&self) -> usize {
        self.slot
    }

    pub fn mailbox(&self) -> &'a FrameGrantMailbox {
        self.mailbox
    }

    /// Host: refuse the claimed request (HOST_WORKING -> RESPONSE), marking
    /// the slot pending before RESPONSE is stored (see [`mark_pending`]).
    pub fn publish_refusal(&self, status: u64) -> bool {
        self.mailbox.publish_refusal(status, || {
            mark_pending(&self.mailboxes.pending.words, self.slot);
        })
    }

    /// Guest: release a claimed refusal, retiring its pending bit before the
    /// slot becomes IDLE (see [`mark_pending`]).
    pub fn finish_response(&self, mm_key: u64, request_generation: u64) -> bool {
        self.mailbox
            .finish_response_retiring(mm_key, request_generation, || self.retire())
    }

    /// Host: [`FrameGrantMailbox::withdraw_response_covering`], retiring the
    /// pending bit of a withdrawn refusal before the slot becomes IDLE.
    pub fn withdraw_response_covering(&self, mm_key: u64, start: u64, len: u64) -> bool {
        self.mailbox
            .withdraw_response_covering_retiring(mm_key, start, len, || self.retire())
    }

    /// Host: [`FrameGrantMailbox::withdraw_mm`], retiring the pending bit of
    /// a released slot before it becomes IDLE.
    pub fn withdraw_mm(&self, mm_key: u64) -> bool {
        self.mailbox.withdraw_mm_retiring(mm_key, || self.retire())
    }

    fn retire(&self) {
        retire_pending(&self.mailboxes.pending.words, self.slot);
    }
}

impl core::ops::Deref for FrameGrantSlot<'_> {
    type Target = FrameGrantMailbox;

    fn deref(&self) -> &FrameGrantMailbox {
        self.mailbox
    }
}

impl Default for FrameGrantMailboxes {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameGrantMailbox {
    pub const STATE_OFFSET: usize = core::mem::offset_of!(Self, state);
    pub const STATUS_OFFSET: usize = core::mem::offset_of!(Self, status);
    pub const MM_KEY_OFFSET: usize = core::mem::offset_of!(Self, mm_key);
    pub const RESERVATION_INCARNATION_OFFSET: usize =
        core::mem::offset_of!(Self, reservation_incarnation);
    pub const REQUEST_GENERATION_OFFSET: usize = core::mem::offset_of!(Self, request_generation);
    pub const FAULT_VA_OFFSET: usize = core::mem::offset_of!(Self, fault_va);
    pub const REQUESTED_LEN_OFFSET: usize = core::mem::offset_of!(Self, requested_len);
    pub const ACCESS_OFFSET: usize = core::mem::offset_of!(Self, access);
    pub const SEMANTIC_BASE_OFFSET: usize = core::mem::offset_of!(Self, semantic_base);
    pub const PHYSICAL_IPA_OFFSET: usize = core::mem::offset_of!(Self, physical_ipa);
    pub const GRANTED_LEN_OFFSET: usize = core::mem::offset_of!(Self, granted_len);
    pub const PERMISSIONS_OFFSET: usize = core::mem::offset_of!(Self, permissions);
    pub const FRAME_ID_OFFSET: usize = core::mem::offset_of!(Self, frame_id);
    pub const MAPPING_ID_OFFSET: usize = core::mem::offset_of!(Self, mapping_id);
    pub const OWNER_GENERATION_OFFSET: usize = core::mem::offset_of!(Self, owner_generation);
    pub const INVENTORY_REVISION_OFFSET: usize = core::mem::offset_of!(Self, inventory_revision);
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for FrameGrantMailbox {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                status: _,
                mm_key: _,
                reservation_incarnation: _,
                request_generation: _,
                fault_va: _,
                requested_len: _,
                access: _,
                semantic_base: _,
                physical_ipa: _,
                granted_len: _,
                permissions: _,
                frame_id: _,
                mapping_id: _,
                owner_generation: _,
                inventory_revision: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.status,
            base_offset + ::core::mem::offset_of!(Self, status) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm_key,
            base_offset + ::core::mem::offset_of!(Self, mm_key) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.reservation_incarnation,
            base_offset + ::core::mem::offset_of!(Self, reservation_incarnation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.request_generation,
            base_offset + ::core::mem::offset_of!(Self, request_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_va,
            base_offset + ::core::mem::offset_of!(Self, fault_va) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.requested_len,
            base_offset + ::core::mem::offset_of!(Self, requested_len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.access,
            base_offset + ::core::mem::offset_of!(Self, access) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.semantic_base,
            base_offset + ::core::mem::offset_of!(Self, semantic_base) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.physical_ipa,
            base_offset + ::core::mem::offset_of!(Self, physical_ipa) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.granted_len,
            base_offset + ::core::mem::offset_of!(Self, granted_len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.permissions,
            base_offset + ::core::mem::offset_of!(Self, permissions) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.frame_id,
            base_offset + ::core::mem::offset_of!(Self, frame_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mapping_id,
            base_offset + ::core::mem::offset_of!(Self, mapping_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.owner_generation,
            base_offset + ::core::mem::offset_of!(Self, owner_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.inventory_revision,
            base_offset + ::core::mem::offset_of!(Self, inventory_revision) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for FrameGrantPending {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self { words: _ } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.words,
            base_offset + ::core::mem::offset_of!(Self, words) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for FrameGrantMailboxes {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                slots: _,
                pending: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.slots,
            base_offset + ::core::mem::offset_of!(Self, slots) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.pending,
            base_offset + ::core::mem::offset_of!(Self, pending) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod layout_manifest {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    macro_rules! field {
        ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
            // Type-check the manifest's field type without constructing a record.
            let _ = |record: &$record| {
                let _: &$ty = &record.$field;
            };
            assert_eq!(
                (
                    offset_of!($record, $field),
                    size_of::<$ty>(),
                    align_of::<$ty>()
                ),
                ($offset, $size, $align),
                concat!(stringify!($record), "::", stringify!($field))
            );
        };
    }

    #[test]
    fn frame_grant_mailbox() {
        assert_eq!(
            (
                size_of::<FrameGrantMailbox>(),
                align_of::<FrameGrantMailbox>()
            ),
            (128, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |FrameGrantMailbox {
                     state: _,
                     status: _,
                     mm_key: _,
                     reservation_incarnation: _,
                     request_generation: _,
                     fault_va: _,
                     requested_len: _,
                     access: _,
                     semantic_base: _,
                     physical_ipa: _,
                     granted_len: _,
                     permissions: _,
                     frame_id: _,
                     mapping_id: _,
                     owner_generation: _,
                     inventory_revision: _,
                 }: FrameGrantMailbox| {};
        field!(FrameGrantMailbox, state, AtomicU32, 0, 4, 4);
        field!(FrameGrantMailbox, status, AtomicU64, 8, 8, 8);
        field!(FrameGrantMailbox, mm_key, AtomicU64, 16, 8, 8);
        field!(
            FrameGrantMailbox,
            reservation_incarnation,
            AtomicU64,
            24,
            8,
            8
        );
        field!(FrameGrantMailbox, request_generation, AtomicU64, 32, 8, 8);
        field!(FrameGrantMailbox, fault_va, AtomicU64, 40, 8, 8);
        field!(FrameGrantMailbox, requested_len, AtomicU64, 48, 8, 8);
        field!(FrameGrantMailbox, access, AtomicU64, 56, 8, 8);
        field!(FrameGrantMailbox, semantic_base, AtomicU64, 64, 8, 8);
        field!(FrameGrantMailbox, physical_ipa, AtomicU64, 72, 8, 8);
        field!(FrameGrantMailbox, granted_len, AtomicU64, 80, 8, 8);
        field!(FrameGrantMailbox, permissions, AtomicU64, 88, 8, 8);
        field!(FrameGrantMailbox, frame_id, AtomicU64, 96, 8, 8);
        field!(FrameGrantMailbox, mapping_id, AtomicU64, 104, 8, 8);
        field!(FrameGrantMailbox, owner_generation, AtomicU64, 112, 8, 8);
        field!(FrameGrantMailbox, inventory_revision, AtomicU64, 120, 8, 8);
    }

    #[test]
    fn frame_grant_mailboxes() {
        assert_eq!(
            (
                size_of::<FrameGrantMailboxes>(),
                align_of::<FrameGrantMailboxes>()
            ),
            (32832, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |FrameGrantMailboxes {
                     slots: _,
                     pending: _,
                 }: FrameGrantMailboxes| {};
        field!(
            FrameGrantMailboxes,
            slots,
            [FrameGrantMailbox; carrick_sched_core::ZONE_SLOTS],
            0,
            32768,
            64
        );
        field!(
            FrameGrantMailboxes,
            pending,
            FrameGrantPending,
            32768,
            64,
            64
        );
        assert_eq!(FrameGrantMailboxes::PENDING_OFFSET, 32768);
        assert_eq!(FRAME_GRANT_PENDING_WORDS, 4);
        let _ = |FrameGrantPending { words: _ }: FrameGrantPending| {};
        field!(FrameGrantPending, words, [AtomicU64; 4], 0, 32, 8);
    }
}

#[cfg(test)]
mod completion_tests {
    use super::*;

    #[test]
    fn frame_grant_completion_identifies_why_publication_did_not_run() {
        let mailbox = FrameGrantMailbox::new();
        let request = FrameGrantRequest {
            mm_key: 41,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 3118,
            fault_va: 0x0060_0304_1000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };
        let mut ready = FrameGrantReady {
            mm_key: request.mm_key,
            request_generation: request.request_generation,
            semantic_base: 0x0060_0301_0000,
            physical_ipa: 0x9000_0000,
            len: 306 * 4096,
            permissions: 3,
            frame_id: 1,
            mapping_id: 2,
            owner_generation: 3,
            inventory_revision: 4,
        };
        let without_publication = |ready| {
            mailbox.complete_grant_with_outcome::<()>(ready, |_| unreachable!(), || unreachable!())
        };
        assert_eq!(
            without_publication(ready),
            Ok(FrameGrantCompletion::SlotNotWorking)
        );
        assert!(mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));
        ready.request_generation += 1;
        assert_eq!(
            without_publication(ready),
            Ok(FrameGrantCompletion::StaleRequest)
        );
        ready.request_generation = request.request_generation;
        ready.owner_generation = 0;
        assert_eq!(
            without_publication(ready),
            Ok(FrameGrantCompletion::InvalidReady)
        );
        ready.owner_generation = 3;
        assert_eq!(
            mailbox.complete_grant_with_outcome(ready, |_| Ok::<_, ()>(false), || unreachable!()),
            Ok(FrameGrantCompletion::PublicationDeclined)
        );
        assert_eq!(
            mailbox.complete_grant_with_outcome(ready, |_| Ok::<_, ()>(true), || {}),
            Ok(FrameGrantCompletion::Published)
        );
        assert!(!mailbox.has_guest_work());
    }

    #[test]
    fn declined_publication_can_replan_after_rollback() {
        let mailbox = FrameGrantMailbox::new();
        let request = FrameGrantRequest {
            mm_key: 41,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 3118,
            fault_va: 0x0060_0304_1000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };
        let ready = FrameGrantReady {
            mm_key: request.mm_key,
            request_generation: request.request_generation,
            semantic_base: request.fault_va,
            physical_ipa: 0x9000_0000,
            len: 4096,
            permissions: 3,
            frame_id: 1,
            mapping_id: 2,
            owner_generation: 3,
            inventory_revision: 4,
        };
        assert!(mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));
        assert_eq!(
            mailbox.complete_grant_with_outcome(ready, |_| Ok::<_, ()>(false), || unreachable!()),
            Ok(FrameGrantCompletion::PublicationDeclined)
        );
        assert!(mailbox.release_declined_publication(request));
        assert!(!mailbox.has_guest_work());
    }
}

#[cfg(test)]
mod pending_summary_tests {
    extern crate std;
    use super::*;
    use std::boxed::Box;

    fn refuse(boxes: &FrameGrantMailboxes, slot: usize, generation: u64) {
        let housed = boxes.housed(slot).unwrap();
        assert!(housed.try_publish_request(FrameGrantRequest {
            mm_key: 0x8000_0000_0000_0041,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: generation,
            fault_va: 0xffff_0000_4000_5000,
            requested_len: 4096,
            access: 2,
        }));
        assert!(housed.claim_request().is_some());
        assert!(housed.publish_refusal(FRAME_GRANT_ERR_DENIED));
    }

    fn visits(boxes: &FrameGrantMailboxes) -> std::vec::Vec<usize> {
        let mut seen = std::vec::Vec::new();
        boxes.find_pending_response(|housed| {
            seen.push(housed.index());
            None::<()>
        });
        seen
    }

    const MM: u64 = 0x8000_0000_0000_0041;

    /// #3797: a scan visits only slots with an outstanding refusal, never all
    /// `ZONE_SLOTS`; consuming a refusal retires its bit, and a scan writes
    /// nothing.
    #[test]
    fn a_scan_visits_only_outstanding_refusals() {
        let boxes = Box::new(FrameGrantMailboxes::new());
        assert_eq!(visits(&boxes), [], "no refusal outstanding, no visit");
        refuse(&boxes, 0xc5, 0x8000_0000_0000_0007);
        refuse(&boxes, 0x3a, 0x8000_0000_0000_0009);
        assert_eq!(boxes.pending().snapshot(), [1 << 0x3a, 0, 0, 1 << 5]);
        assert_eq!(visits(&boxes), [0x3a, 0xc5]);
        assert_eq!(visits(&boxes), [0x3a, 0xc5], "unconsumed refusals stay");
        assert_eq!(
            boxes.pending().snapshot(),
            [1 << 0x3a, 0, 0, 1 << 5],
            "a scan writes nothing"
        );

        let housed = boxes.housing(boxes.slot(0xc5).unwrap()).unwrap();
        assert_eq!(housed.index(), 0xc5);
        let response = housed.claim_response(MM, 0x8000_0000_0000_0007).unwrap();
        assert!(housed.finish_response(MM, response.request.request_generation));
        assert_eq!(visits(&boxes), [0x3a], "the consumed slot's bit is retired");
        assert_eq!(boxes.pending().snapshot(), [1 << 0x3a, 0, 0, 0]);
    }

    /// Only the slot's owner retires its bit, and only on its way to IDLE: a
    /// claim that restores RESPONSE, a finish without a claim, and withdraws
    /// that do not match all leave the bit; matching withdraws retire it.
    #[test]
    fn only_a_retirement_to_idle_clears_the_bit() {
        let boxes = Box::new(FrameGrantMailboxes::new());
        refuse(&boxes, 0x81, 0x8000_0000_0000_0003);
        let housed = boxes.housed(0x81).unwrap();
        let marked = [0, 0, 1 << 1, 0];

        assert!(
            !housed.finish_response(MM, 0x8000_0000_0000_0003),
            "an unclaimed RESPONSE is not finished"
        );
        assert_eq!(boxes.pending().snapshot(), marked);
        assert!(housed.claim_response(MM, 0x8000_0000_0000_0004).is_none());
        assert!(!housed.withdraw_mm(MM + 1));
        assert!(!housed.withdraw_response_covering(MM, 0x1000, 0x1000));
        assert_eq!(boxes.pending().snapshot(), marked);
        assert_eq!(visits(&boxes), [0x81]);

        // Mid-claim the slot is GUEST_CONSUMING: not visited, bit kept.
        let response = housed.claim_response(MM, 0x8000_0000_0000_0003).unwrap();
        assert_eq!(visits(&boxes), [], "only RESPONSE is visited");
        assert_eq!(boxes.pending().snapshot(), marked);
        assert!(!housed.finish_response(MM, 0x8000_0000_0000_0005));
        assert_eq!(
            boxes.pending().snapshot(),
            marked,
            "a foreign finish keeps it"
        );
        assert!(housed.finish_response(MM, response.request.request_generation));
        assert_eq!(boxes.pending().snapshot(), [0; FRAME_GRANT_PENDING_WORDS]);

        refuse(&boxes, 0x81, 0x8000_0000_0000_0006);
        assert!(housed.withdraw_response_covering(MM, 0xffff_0000_4000_5000, 4096));
        assert_eq!(boxes.pending().snapshot(), [0; FRAME_GRANT_PENDING_WORDS]);
        refuse(&boxes, 0x81, 0x8000_0000_0000_0008);
        assert!(housed.withdraw_mm(MM));
        assert_eq!(boxes.pending().snapshot(), [0; FRAME_GRANT_PENDING_WORDS]);
        assert!(!housed.has_guest_work());
    }

    /// The production transitions run the summary hook inside the owned
    /// state: a publication marks while still HOST_WORKING (before
    /// RESPONSE), and every retirement clears while GUEST_CONSUMING or
    /// HOST_WORKING (before IDLE). Swapping either order lets a scan miss a
    /// live RESPONSE or a retirement erase the next cycle's bit (loom
    /// `frame_grant_pending`).
    #[test]
    fn summary_hooks_run_inside_the_owned_state() {
        let boxes = Box::new(FrameGrantMailboxes::new());
        let mailbox = boxes.slot(9).unwrap();
        let state = || mailbox.state.load(Ordering::Acquire);
        let request = |generation| FrameGrantRequest {
            mm_key: MM,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: generation,
            fault_va: 0xffff_0000_4000_5000,
            requested_len: 4096,
            access: 2,
        };
        let publish = |generation| {
            assert!(mailbox.try_publish_request(request(generation)));
            assert!(mailbox.claim_request().is_some());
            let mut marked = None;
            assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED, || marked = Some(state())));
            assert_eq!(
                marked,
                Some(FRAME_GRANT_MAILBOX_HOST_WORKING),
                "mark after RESPONSE"
            );
        };

        publish(0x8000_0000_0000_0011);
        assert!(mailbox.claim_response(MM, 0x8000_0000_0000_0011).is_some());
        let mut retired = None;
        assert!(
            mailbox.finish_response_retiring(MM, 0x8000_0000_0000_0011, || {
                retired = Some(state())
            })
        );
        assert_eq!(retired, Some(FRAME_GRANT_MAILBOX_GUEST_CONSUMING));

        publish(0x8000_0000_0000_0012);
        let mut retired = None;
        assert!(mailbox.withdraw_response_covering_retiring(
            MM,
            0xffff_0000_4000_5000,
            4096,
            || retired = Some(state())
        ));
        assert_eq!(retired, Some(FRAME_GRANT_MAILBOX_HOST_WORKING));

        publish(0x8000_0000_0000_0013);
        let mut retired = None;
        assert!(mailbox.withdraw_mm_retiring(MM, || retired = Some(state())));
        assert_eq!(retired, Some(FRAME_GRANT_MAILBOX_HOST_WORKING));
        assert_eq!(state(), FRAME_GRANT_MAILBOX_IDLE);
    }

    /// P0 on #3803 (`aa366ad65e`): a scan that cleared a live RESPONSE's bit,
    /// even transiently, hid it from a second scan running in that window.
    /// This word runs the second scan inside any write the first scan makes
    /// to the summary; the production scan makes none, and both scans find
    /// the published refusal.
    #[test]
    fn a_scan_never_hides_a_published_refusal_from_another_scan() {
        struct Interleaved<'a> {
            word: AtomicU64,
            states: &'a [AtomicU32; 64],
            nested: core::cell::RefCell<std::vec::Vec<std::vec::Vec<usize>>>,
        }
        impl Interleaved<'_> {
            fn scan(&self) -> std::vec::Vec<usize> {
                let mut seen = std::vec::Vec::new();
                visit_pending(
                    core::slice::from_ref(self),
                    |slot| self.states[slot].load(Ordering::Acquire),
                    |slot| {
                        seen.push(slot);
                        None::<()>
                    },
                );
                seen
            }
            fn second_scan(&self) {
                if let Ok(mut nested) = self.nested.try_borrow_mut() {
                    let words = [AtomicU64::new(self.word.load(Ordering::Acquire))];
                    let mut seen = std::vec::Vec::new();
                    visit_pending(
                        &words,
                        |slot| self.states[slot].load(Ordering::Acquire),
                        |slot| {
                            seen.push(slot);
                            None::<()>
                        },
                    );
                    nested.push(seen);
                }
            }
        }
        impl PendingSummaryWord for Interleaved<'_> {
            fn load(&self, order: Ordering) -> u64 {
                self.word.load(order)
            }
            fn fetch_or(&self, bits: u64, order: Ordering) -> u64 {
                let previous = self.word.fetch_or(bits, order);
                self.second_scan();
                previous
            }
            fn fetch_and(&self, bits: u64, order: Ordering) -> u64 {
                let previous = self.word.fetch_and(bits, order);
                self.second_scan();
                previous
            }
        }

        let states = [const { AtomicU32::new(FRAME_GRANT_MAILBOX_IDLE) }; 64];
        let summary = Interleaved {
            word: AtomicU64::new(0),
            states: &states,
            nested: core::cell::RefCell::new(std::vec::Vec::new()),
        };
        // Publish slot 0x2b in production order, outside any scan.
        states[0x2b].store(FRAME_GRANT_MAILBOX_HOST_WORKING, Ordering::Release);
        summary.word.fetch_or(1 << 0x2b, Ordering::AcqRel);
        states[0x2b].store(FRAME_GRANT_MAILBOX_RESPONSE, Ordering::Release);

        assert_eq!(summary.scan(), [0x2b]);
        for seen in summary.nested.borrow().iter() {
            assert_eq!(
                seen,
                &[0x2b],
                "a scan hid a published refusal from another scan"
            );
        }
        assert_eq!(summary.word.load(Ordering::Acquire), 1 << 0x2b);
    }

    /// `housing` resolves only this arena's own mailboxes.
    #[test]
    fn housing_refuses_a_foreign_mailbox() {
        let boxes = Box::new(FrameGrantMailboxes::new());
        let other = Box::new(FrameGrantMailboxes::new());
        let loose = FrameGrantMailbox::new();
        assert!(boxes.housing(&loose).is_none());
        assert!(boxes.housing(other.slot(3).unwrap()).is_none());
        let last = carrick_sched_core::ZONE_SLOTS - 1;
        assert_eq!(
            boxes.housing(boxes.slot(last).unwrap()).unwrap().index(),
            last
        );
    }

    /// Only a housed publication marks the summary; an out-of-range slot is
    /// refused and leaves it unchanged.
    #[test]
    fn mark_pending_refuses_a_slot_outside_the_summary() {
        let boxes = Box::new(FrameGrantMailboxes::new());
        assert!(!mark_pending(
            &boxes.pending.words,
            carrick_sched_core::ZONE_SLOTS
        ));
        assert!(!retire_pending(
            &boxes.pending.words,
            carrick_sched_core::ZONE_SLOTS
        ));
        assert!(boxes.housed(carrick_sched_core::ZONE_SLOTS).is_none());
        assert_eq!(boxes.pending().snapshot(), [0; FRAME_GRANT_PENDING_WORDS]);
    }
}
