//! Exact live residency and retained grant-window custody for either ISA.
use crate::{
    ExtentGrantReceipt, MetadataExtent, MetadataExtentResolver, MetadataResolutionError,
    PinnedMetadataExtent, ReservationMetadataAllocator,
};
use core::alloc::Layout;
use core::sync::atomic::{AtomicU64, Ordering, fence};

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for FrameGrantResidencyRecord {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                mm_key: _,
                semantic_base: _,
                physical_ipa: _,
                len: _,
                mapping_id: _,
                frame_id: _,
                owner_generation: _,
                inventory_revision: _,
                committed: _,
                transfer_pins: _,
                index: _,
                class_rows: _,
                _reserved: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm_key,
            base_offset + ::core::mem::offset_of!(Self, mm_key) as u64,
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
            |value: &Self| &value.len,
            base_offset + ::core::mem::offset_of!(Self, len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mapping_id,
            base_offset + ::core::mem::offset_of!(Self, mapping_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.frame_id,
            base_offset + ::core::mem::offset_of!(Self, frame_id) as u64,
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
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.committed,
            base_offset + ::core::mem::offset_of!(Self, committed) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.transfer_pins,
            base_offset + ::core::mem::offset_of!(Self, transfer_pins) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.index,
            base_offset + ::core::mem::offset_of!(Self, index) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.class_rows,
            base_offset + ::core::mem::offset_of!(Self, class_rows) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ResidencySegment {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self { slots: _, dirty: _ } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.slots,
            base_offset + ::core::mem::offset_of!(Self, slots) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.dirty,
            base_offset + ::core::mem::offset_of!(Self, dirty) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for SegmentLocationWire {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                guest_base: _,
                extent_base: _,
                extent_size: _,
                extent_token: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.guest_base,
            base_offset + ::core::mem::offset_of!(Self, guest_base) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.extent_base,
            base_offset + ::core::mem::offset_of!(Self, extent_base) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.extent_size,
            base_offset + ::core::mem::offset_of!(Self, extent_size) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.extent_token,
            base_offset + ::core::mem::offset_of!(Self, extent_token) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ResidencyDirectory {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                publishing: _,
                count: _,
                entries: _,
                retirement_epoch: _,
                transfer_ids: _,
                lease_releases: _,
                resplits: _,
                reserved: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.publishing,
            base_offset + ::core::mem::offset_of!(Self, publishing) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.count,
            base_offset + ::core::mem::offset_of!(Self, count) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entries,
            base_offset + ::core::mem::offset_of!(Self, entries) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retirement_epoch,
            base_offset + ::core::mem::offset_of!(Self, retirement_epoch) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.transfer_ids,
            base_offset + ::core::mem::offset_of!(Self, transfer_ids) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lease_releases,
            base_offset + ::core::mem::offset_of!(Self, lease_releases) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.resplits,
            base_offset + ::core::mem::offset_of!(Self, resplits) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ResidencyStorage {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                bootstrap: _,
                directory: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.bootstrap,
            base_offset + ::core::mem::offset_of!(Self, bootstrap) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.directory,
            base_offset + ::core::mem::offset_of!(Self, directory) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl<S: carrick_guest_arch::host_shared_abi::HostSharedAbiLayout>
    carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for FrameGrantResidencyTable<S>
{
    fn describe_host_shared_abi<
        K: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut K,
    ) {
        let _exhaustive = |value: &Self| {
            let Self { storage: _ } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.storage,
            base_offset + ::core::mem::offset_of!(Self, storage) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod interleaving_tests;
mod pause;
mod reservation;
mod transfer;
use pause::Point;
use reservation::Reservation;
pub use transfer::{
    FrameGrantResidencyTransfer, ResidencyTransferRefusal, TransferRange, TransferReceipt,
};

pub const FRAME_GRANT_RESIDENCY_SLOTS: usize = 4096;
const MAX_RESIDENCY_EXTENSIONS: usize = 256;
/// Requested bulk extent: 512 Linux pages, clamped by the supplying adapter
/// at the exact VMA or alignment edge.
pub const EL1_FRAME_GRANT_TARGET_SIZE: u64 = 2 * 1024 * 1024;

const GRANT_EMPTY: u64 = 0;
const GRANT_RETIRED: u64 = 1;
const GRANT_WRITING: u64 = 2;
const GRANT_LIVE: u64 = 3;
const GRANT_STATE_MASK: u64 = 3;
pub const GRANT_PAGE_SIZE: u64 = 4096;
const GRANT_PROBES: usize = 64;
pub const TRANSFER_PIN_RETIRED: u64 = 1 << 63;
const TRANSFER_PIN_RETIRING: u64 = TRANSFER_PIN_RETIRED | 1;

/// Exact frame ownership carried beside the residency bits. A slot cannot
/// authorize a reused mapping or frame with the same VA and IPA but a new
/// owner generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameGrantResidencyIdentity {
    pub mm_key: u64,
    pub semantic_base: u64,
    pub physical_ipa: u64,
    pub len: u64,
    pub mapping_id: u64,
    pub frame_id: u64,
    pub owner_generation: u64,
    pub inventory_revision: u64,
}

impl FrameGrantResidencyIdentity {
    fn valid(self) -> bool {
        let Some(end) = self.semantic_base.checked_add(self.len) else {
            return false;
        };
        self.mm_key != 0
            && self.mapping_id != 0
            && self.frame_id != 0
            && self.owner_generation != 0
            && self.inventory_revision != 0
            && self.len != 0
            && self.len <= EL1_FRAME_GRANT_TARGET_SIZE
            && self.semantic_base.is_multiple_of(GRANT_PAGE_SIZE)
            && self.physical_ipa.is_multiple_of(GRANT_PAGE_SIZE)
            && self.len.is_multiple_of(GRANT_PAGE_SIZE)
            && self.physical_ipa.checked_add(self.len).is_some()
            && (self.semantic_base / EL1_FRAME_GRANT_TARGET_SIZE)
                == ((end - 1) / EL1_FRAME_GRANT_TARGET_SIZE)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameGrantResidencyPage {
    pub slot: usize,
    pub identity: FrameGrantResidencyIdentity,
    pub expected_ipa: u64,
    epoch: u64,
    bit: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameGrantResidencyRefusal {
    InvalidIdentity,
    Overlap,
    Capacity,
}

/// One grant's identity and 512 per-page residency bits. `GRANT_LIVE` is
/// published last; retirement removes it first. All callers changing leaves
/// or bits hold the exact-MM editor, including the host mutation pause.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct FrameGrantResidencyRecord {
    state: AtomicU64,
    mm_key: AtomicU64,
    semantic_base: AtomicU64,
    physical_ipa: AtomicU64,
    len: AtomicU64,
    mapping_id: AtomicU64,
    frame_id: AtomicU64,
    owner_generation: AtomicU64,
    inventory_revision: AtomicU64,
    committed: [AtomicU64; 8],
    transfer_pins: AtomicU64,
    /// Not this row's: one word of its segment's [`SegmentIndex`], which is
    /// striped across the segment's records so the index costs no bytes
    /// beyond the frozen 192-byte record.
    index: AtomicU64,
    /// Not this row's either: in record `c`, the number of live rows of
    /// size class `c` its segment holds ([`SegmentIndex`]).
    class_rows: AtomicU64,
    // Keep the existing 192-byte wire record fully initialized. This occupies
    // the former tail padding without moving any published field.
    _reserved: [u64; 4],
}

impl FrameGrantResidencyRecord {
    pub const COMMITTED_OFFSET: usize = core::mem::offset_of!(Self, committed);
    pub const TRANSFER_PINS_OFFSET: usize = core::mem::offset_of!(Self, transfer_pins);
    /// The record's word of its segment's chain-counter index (see the `index` field).
    pub const INDEX_OFFSET: usize = core::mem::offset_of!(Self, index);
    /// The record's word of its segment's per-class live-row counts.
    pub const CLASS_ROWS_OFFSET: usize = core::mem::offset_of!(Self, class_rows);
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(GRANT_EMPTY),
            mm_key: AtomicU64::new(0),
            semantic_base: AtomicU64::new(0),
            physical_ipa: AtomicU64::new(0),
            len: AtomicU64::new(0),
            mapping_id: AtomicU64::new(0),
            frame_id: AtomicU64::new(0),
            owner_generation: AtomicU64::new(0),
            inventory_revision: AtomicU64::new(0),
            committed: [const { AtomicU64::new(0) }; 8],
            transfer_pins: AtomicU64::new(TRANSFER_PIN_RETIRED),
            index: AtomicU64::new(0),
            class_rows: AtomicU64::new(0),
            _reserved: [0; 4],
        }
    }

    fn identity(&self) -> FrameGrantResidencyIdentity {
        FrameGrantResidencyIdentity {
            mm_key: self.mm_key.load(Ordering::Relaxed),
            semantic_base: self.semantic_base.load(Ordering::Relaxed),
            physical_ipa: self.physical_ipa.load(Ordering::Relaxed),
            len: self.len.load(Ordering::Relaxed),
            mapping_id: self.mapping_id.load(Ordering::Relaxed),
            frame_id: self.frame_id.load(Ordering::Relaxed),
            owner_generation: self.owner_generation.load(Ordering::Relaxed),
            inventory_revision: self.inventory_revision.load(Ordering::Relaxed),
        }
    }

    /// Write `identity` into a slot its writer owns (a reservation, or a
    /// closed row being re-keyed in place by a seeded mutant). No state or
    /// pin changes.
    fn write_identity(&self, identity: FrameGrantResidencyIdentity) {
        self.mm_key.store(identity.mm_key, Ordering::Relaxed);
        self.semantic_base
            .store(identity.semantic_base, Ordering::Relaxed);
        self.physical_ipa
            .store(identity.physical_ipa, Ordering::Relaxed);
        self.len.store(identity.len, Ordering::Relaxed);
        self.mapping_id
            .store(identity.mapping_id, Ordering::Relaxed);
        self.frame_id.store(identity.frame_id, Ordering::Relaxed);
        self.owner_generation
            .store(identity.owner_generation, Ordering::Relaxed);
        self.inventory_revision
            .store(identity.inventory_revision, Ordering::Relaxed);
    }
}

/// Whether a retired row's pages keep their custody in rows already
/// published (a re-split: a replacement, a split retirement, a transfer), or
/// leave the table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Retired {
    KeepsCustody,
    Ends,
}

impl Default for FrameGrantResidencyRecord {
    fn default() -> Self {
        Self::new()
    }
}

/// An exact-generation grant-window residency lease. Retirement is refused
/// until every lease drops. This guards grant-window publication only; it
/// does not retain physical frames. Physical custody belongs to the host
/// CarrierVmCustody stage-2 pin and retirement protocol.
/// The shared table must outlive every lease, including canceled operations.
pub struct FrameGrantTransferPin<'a> {
    record: &'a FrameGrantResidencyRecord,
    releases: &'a AtomicU64,
}
impl Drop for FrameGrantTransferPin<'_> {
    fn drop(&mut self) {
        self.record.transfer_pins.fetch_sub(1, Ordering::AcqRel);
        // The release event a refused edit enrols on (see
        // [`FrameGrantResidencyTable::lease_released`]).
        self.releases.fetch_add(1, Ordering::Release);
    }
}

/// What a `Leased` refusal observed: the table's lease-release count before
/// it tried to close the rows. The refused caller enrols on the lease's
/// release, probes [`FrameGrantResidencyTable::lease_released`] once, and
/// reruns: contention is "not now", never an errno or a poll.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseRelease {
    observed: u64,
}

/// Exact-MM reservation of every residency row overlapping one descriptor
/// retirement. The caller either commits after the descriptor transaction or
/// drops this token to reopen transfer admission without changing residency.
pub struct FrameGrantResidencyRetirement<'a> {
    table: FrameGrantResidencyTable<ResidencyRows<'a>>,
    preclaim: Option<ResidencyRetirementPreclaim>,
}
impl FrameGrantResidencyRetirement<'_> {
    /// Retire the preclaimed rows after their stage-1 leaves are unreachable.
    /// Exact-MM exclusion makes a failed commit an invariant violation.
    #[must_use]
    pub fn commit(mut self) -> bool {
        self.preclaim
            .take()
            .is_some_and(|preclaim| self.table.commit_retirement(preclaim))
    }

    /// Transfer the active preclaim to an owned host guard that retains the
    /// same resolved residency view until [`FrameGrantResidencyTable::commit_preclaimed_retirement`]
    /// or [`FrameGrantResidencyTable::cancel_preclaimed_retirement`] spends it.
    /// `None` never happens: a token holds its preclaim until it is spent.
    #[must_use]
    pub fn into_preclaim(mut self) -> Option<ResidencyRetirementPreclaim> {
        self.preclaim.take()
    }
}
impl Drop for FrameGrantResidencyRetirement<'_> {
    fn drop(&mut self) {
        if let Some(preclaim) = self.preclaim.take() {
            self.table.cancel_retirement(preclaim);
        }
    }
}

/// One admitted retirement: its range, and the slots reserved for the parts
/// of the rows it splits. Only [`FrameGrantResidencyTable::begin_retire_overlapping`]
/// makes one. It is neither `Copy` nor `Clone`: it is spent once, by value,
/// on the same resolved view, by a commit or a cancel, and its reservations
/// are owned by their generation.
#[derive(Debug)]
#[must_use = "a preclaim is committed or cancelled"]
pub struct ResidencyRetirementPreclaim {
    mm_key: u64,
    start: u64,
    end: u64,
    /// The slot for the part below the range of the row that crosses its
    /// start, and for the part above the range of the row that crosses its
    /// end. Rows of one MM never overlap, so there is at most one of each.
    lower: Option<Reservation>,
    upper: Option<Reservation>,
}

/// What a retirement owes the parts of a split row that lie outside it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SplitRowCustody {
    /// The row is its pages' custody record (an MM whose owner serves its
    /// faults from this table). Each outside part has its slot reserved
    /// before anything changes, or the retirement is refused with
    /// [`ResidencyRetirementRefusal::Capacity`] and the caller grows the
    /// table and reruns (#2813).
    Reserved,
    /// The venue keeps its own ledger and cannot grow the table (the host
    /// venue): the row only accelerates. A part with no slot is declined, as
    /// an initial publication at capacity is.
    Declinable,
}

/// Why [`FrameGrantResidencyTable::begin_retire_overlapping`] changed nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidencyRetirementRefusal {
    InvalidRange,
    /// A grant-window lease holds a row the retirement would retire.
    Leased(LeaseRelease),
    /// No slot for a part of a split row that lies outside the retired
    /// range. The table needs a segment.
    Capacity,
}

/// Why [`FrameGrantResidencyTable::begin_replacement`] changed nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidencyReplacementRefusal {
    InvalidIdentity,
    /// A grant-window lease holds a row the replacement would retire.
    Leased(LeaseRelease),
    /// No slot for the replacement row, or for the part of a retired row
    /// that lies outside the replaced span. The table needs a segment.
    Capacity,
}

/// One copy-on-write's whole residency change, admitted before any leaf
/// changes: transfer admission is closed on every row the replacement
/// overlaps, and a slot is reserved for the replacement row and for each
/// part of those rows outside the replaced span. [`commit`](Self::commit)
/// therefore cannot run out of slots, and dropping the token restores the
/// table exactly (#2813). The caller holds the exact-MM editor throughout.
pub struct FrameGrantResidencyReplacement<'a> {
    table: FrameGrantResidencyTable<ResidencyRows<'a>>,
    replacement: FrameGrantResidencyIdentity,
    /// The replacement row's slot and the outside parts' slots, spent by
    /// the commit or released by the drop.
    reserved: Option<ReplacementSlots>,
}
#[derive(Debug)]
struct ReplacementSlots {
    replacement: Reservation,
    lower: Option<Reservation>,
    upper: Option<Reservation>,
}
impl FrameGrantResidencyReplacement<'_> {
    /// Publish the replacement row with every page committed and the
    /// overlapped rows' outside parts with their committed bits, then retire
    /// the overlapped rows. Call it once the replacement leaves are live.
    /// Exact-MM exclusion makes a failed commit an invariant violation.
    #[must_use]
    pub fn commit(mut self) -> bool {
        self.reserved
            .take()
            .is_some_and(|reserved| self.table.commit_replacement(self.replacement, reserved))
    }
}
impl Drop for FrameGrantResidencyReplacement<'_> {
    fn drop(&mut self) {
        if let Some(reserved) = self.reserved.take() {
            for reservation in [Some(reserved.replacement), reserved.lower, reserved.upper]
                .into_iter()
                .flatten()
            {
                self.table.release_reservation(reservation);
            }
            self.table.reopen_replaced_rows(
                self.replacement.mm_key,
                self.replacement.semantic_base,
                self.replacement.semantic_base + self.replacement.len,
            );
        }
    }
}

/// A shared open-addressed segment. Grants hash by their smallest power-of-two
/// page-count bucket. A page in a grant lies in its base bucket or the next
/// bucket, so lookups check those two buckets for each size class. Disjoint
/// short grants in one 2 MiB window no longer consume one 64-slot chain.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct ResidencySegment {
    slots: [FrameGrantResidencyRecord; FRAME_GRANT_RESIDENCY_SLOTS],
    dirty: [AtomicU64; FRAME_GRANT_RESIDENCY_SLOTS / 64],
}

impl ResidencySegment {
    const fn initial_slot() -> FrameGrantResidencyRecord {
        FrameGrantResidencyRecord::new()
    }

    const fn initial_dirty() -> AtomicU64 {
        AtomicU64::new(0)
    }

    const fn new() -> Self {
        Self {
            slots: [const { Self::initial_slot() }; FRAME_GRANT_RESIDENCY_SLOTS],
            dirty: [const { Self::initial_dirty() }; FRAME_GRANT_RESIDENCY_SLOTS / 64],
        }
    }

    /// Initialize in place without materializing a large stack temporary.
    ///
    /// # Safety
    /// `ptr` must be valid for writes, non-null, aligned to `align_of::<Self>()`,
    /// and point to storage of at least `size_of::<Self>()` bytes.
    unsafe fn init_in_place(ptr: *mut Self) {
        // SAFETY: caller guarantees aligned, writable storage for the table.
        // Each record constructor initializes its complete wire image; no
        // reference to partially initialized storage is formed.
        unsafe {
            let slots = core::ptr::addr_of_mut!((*ptr).slots).cast::<FrameGrantResidencyRecord>();
            for index in 0..FRAME_GRANT_RESIDENCY_SLOTS {
                slots.add(index).write(Self::initial_slot());
            }
            let dirty = core::ptr::addr_of_mut!((*ptr).dirty).cast::<AtomicU64>();
            for index in 0..FRAME_GRANT_RESIDENCY_SLOTS / 64 {
                dirty.add(index).write(Self::initial_dirty());
            }
        }
    }
}

/// The probe chain a row hashes to: its MM, its size class (the smallest
/// power-of-two page count holding it) and its bucket in that class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ChainKey {
    mm_key: u64,
    bucket: u64,
    class: u32,
}

impl ChainKey {
    fn of_row(mm_key: u64, semantic_base: u64, len: u64) -> Self {
        let class = (len / GRANT_PAGE_SIZE).next_power_of_two().trailing_zeros();
        Self {
            mm_key,
            bucket: semantic_base / (GRANT_PAGE_SIZE << class),
            class,
        }
    }

    /// The chain's counter in a segment's index: hashed independently of
    /// the chain's first slot, so rows crowding one probe window spread
    /// over the index.
    fn index_position(self) -> (usize, u32) {
        let [mm, bucket, class, finish, first_fold, second_fold] = SEGMENT_INDEX_HASH;
        let mut mixed = self.mm_key.wrapping_mul(mm)
            ^ self.bucket.wrapping_mul(bucket)
            ^ u64::from(self.class).wrapping_mul(class);
        mixed ^= mixed >> first_fold;
        mixed = mixed.wrapping_mul(finish);
        mixed ^= mixed >> second_fold;
        let counter = (mixed >> (64 - SEGMENT_INDEX_COUNTERS.trailing_zeros())) as usize;
        (
            counter / SEGMENT_INDEX_COUNTERS_PER_WORD,
            (counter % SEGMENT_INDEX_COUNTERS_PER_WORD) as u32 * SEGMENT_INDEX_COUNTER_BITS,
        )
    }
}

const SEGMENT_INDEX_COUNTER_BITS: u32 = 4;
const SEGMENT_INDEX_COUNTERS_PER_WORD: usize = 64 / SEGMENT_INDEX_COUNTER_BITS as usize;
const SEGMENT_INDEX_COUNTERS: usize = FRAME_GRANT_RESIDENCY_SLOTS * SEGMENT_INDEX_COUNTERS_PER_WORD;
const SEGMENT_INDEX_SATURATED: u64 = (1 << SEGMENT_INDEX_COUNTER_BITS) - 1;
/// The chain-counter hash: three key multipliers, the finishing multiplier
/// and the two fold shifts. Both sides of the boundary must place a chain on
/// the same counter, so the hash is a layout fact like the offsets.
const SEGMENT_INDEX_HASH: [u64; 6] = [
    0xd6e8_feb8_6659_fd93,
    0xa076_1d64_78bd_642f,
    0xe703_7ed1_a0b4_28db,
    0x9e37_79b9_7f4a_7c15,
    32,
    29,
];
/// The size classes a segment counts in its records' `class_rows` words:
/// one page up to a whole frame grant.
const SEGMENT_INDEX_CLASSES: usize = EL1_FRAME_GRANT_TARGET_SIZE
    .div_ceil(GRANT_PAGE_SIZE)
    .trailing_zeros() as usize
    + 1;

/// The residency segment index's shared layout and encoding (#3855), hashed
/// into the image ABI identity on both ISAs: the two words' offsets in a
/// record, the counter width and count, the saturation value, the number of
/// counted classes and the chain-counter hash. A host and an image that
/// disagree on any of them would miss each other's live rows, so they
/// refuse each other at boot instead.
pub const FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS: [u64; 12] = [
    FrameGrantResidencyRecord::INDEX_OFFSET as u64,
    FrameGrantResidencyRecord::CLASS_ROWS_OFFSET as u64,
    SEGMENT_INDEX_COUNTER_BITS as u64,
    SEGMENT_INDEX_COUNTERS as u64,
    SEGMENT_INDEX_SATURATED,
    SEGMENT_INDEX_CLASSES as u64,
    SEGMENT_INDEX_HASH[0],
    SEGMENT_INDEX_HASH[1],
    SEGMENT_INDEX_HASH[2],
    SEGMENT_INDEX_HASH[3],
    SEGMENT_INDEX_HASH[4],
    SEGMENT_INDEX_HASH[5],
];
const _: () = assert!(SEGMENT_INDEX_CLASSES <= FRAME_GRANT_RESIDENCY_SLOTS);

/// A segment's counting index of the live rows it holds, by [`ChainKey`]
/// (#3855). Every chain walk (a lookup, an overlap admission) reads one
/// counter first, so a segment holding no row on the chain costs one load
/// instead of a walk of up to [`GRANT_PROBES`] rows. Without it every
/// lookup walked every segment, and a fork child's COW rows fill one
/// segment after another: each fault cost more as the rows grew, and the
/// whole child cost grew with the square of its COW pages.
///
/// The index has two parts, striped over the segment's records so it adds
/// no byte to the frozen record or table layout. Record `c`'s `class_rows`
/// counts the segment's live rows of size class `c` exactly: a lookup
/// tries all ten classes, and a segment of one-page COW rows holds few
/// rows of any other class. And 65,536 four-bit chain counters, 16 to each
/// record's `index` word. A
/// counter that reaches 15 saturates and stays there: a false positive
/// costs one chain walk, never a miss. A row counts from before its
/// `GRANT_LIVE` CAS until after its `GRANT_RETIRED` CAS, so any reader that
/// observes a row live, or a re-split's count move after it, observes the
/// row's counter.
struct SegmentIndex<'a>(&'a ResidencySegment);

impl SegmentIndex<'_> {
    fn counter(&self, chain: ChainKey) -> (&AtomicU64, u32) {
        let (word, shift) = chain.index_position();
        (&self.0.slots[word].index, shift)
    }

    fn class_rows(&self, class: u32) -> &AtomicU64 {
        &self.0.slots[class as usize].class_rows
    }

    /// False only when no row on `chain` is live in this segment.
    fn may_hold(&self, chain: ChainKey) -> bool {
        if self.class_rows(chain.class).load(Ordering::Acquire) == 0 {
            return false;
        }
        pause::at(Point::Indexed { class: chain.class });
        let (word, shift) = self.counter(chain);
        (word.load(Ordering::Acquire) >> shift) & SEGMENT_INDEX_SATURATED != 0
    }

    /// Count a row before it can be seen live.
    fn insert(&self, chain: ChainKey) {
        self.class_rows(chain.class).fetch_add(1, Ordering::AcqRel);
        let (word, shift) = self.counter(chain);
        let _ = word.fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            ((value >> shift) & SEGMENT_INDEX_SATURATED != SEGMENT_INDEX_SATURATED)
                .then(|| value + (1 << shift))
        });
    }

    /// Uncount a row after it can no longer be seen live. A saturated
    /// counter keeps its count: it no longer knows how many rows it holds.
    fn remove(&self, chain: ChainKey) {
        let (word, shift) = self.counter(chain);
        let _ = word.fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            let count = (value >> shift) & SEGMENT_INDEX_SATURATED;
            debug_assert_ne!(count, 0, "residency index uncounted a row it never counted");
            (count != 0 && count != SEGMENT_INDEX_SATURATED).then(|| value - (1 << shift))
        });
        let rows = self.class_rows(chain.class).fetch_sub(1, Ordering::AcqRel);
        debug_assert_ne!(
            rows, 0,
            "residency index uncounted a class row it never counted"
        );
    }
}

/// The allocator's exact enclosing extent and the segment's address within it.
/// Both are guest addresses. Host venues must resolve their own retained alias.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidencySegmentLocation {
    pub guest_base: u64,
    pub extent: ExtentGrantReceipt,
}

#[derive(Debug)]
#[repr(C)]
struct SegmentLocationWire {
    guest_base: AtomicU64,
    extent_base: AtomicU64,
    extent_size: AtomicU64,
    extent_token: AtomicU64,
}

impl SegmentLocationWire {
    const fn new() -> Self {
        Self {
            guest_base: AtomicU64::new(0),
            extent_base: AtomicU64::new(0),
            extent_size: AtomicU64::new(0),
            extent_token: AtomicU64::new(0),
        }
    }

    fn write(&self, location: ResidencySegmentLocation) {
        self.guest_base
            .store(location.guest_base, Ordering::Relaxed);
        self.extent_base
            .store(location.extent.base_va, Ordering::Relaxed);
        self.extent_size
            .store(location.extent.size as u64, Ordering::Relaxed);
        self.extent_token
            .store(location.extent.token, Ordering::Relaxed);
    }

    fn read(&self) -> ResidencySegmentLocation {
        ResidencySegmentLocation {
            guest_base: self.guest_base.load(Ordering::Relaxed),
            extent: ExtentGrantReceipt {
                base_va: self.extent_base.load(Ordering::Relaxed),
                size: self.extent_size.load(Ordering::Relaxed) as usize,
                token: self.extent_token.load(Ordering::Relaxed),
            },
        }
    }
}

#[derive(Debug)]
#[repr(C)]
struct ResidencyDirectory {
    publishing: AtomicU64,
    count: AtomicU64,
    entries: [SegmentLocationWire; MAX_RESIDENCY_EXTENSIONS],
    retirement_epoch: AtomicU64,
    /// The last transfer id handed out: every transfer tags its
    /// reservations with an id no other transfer ever uses.
    transfer_ids: AtomicU64,
    /// Grant-window lease releases, the event a `Leased` refusal enrols on.
    lease_releases: AtomicU64,
    /// Re-splits that reached their retire step: every row keeping custody
    /// of the retired row's pages is already live. A lock-free lookup that
    /// misses while this moved rescans (see `find_row`).
    resplits: AtomicU64,
    reserved: [u64; 2],
}

impl ResidencyDirectory {
    const fn new() -> Self {
        Self {
            publishing: AtomicU64::new(0),
            count: AtomicU64::new(0),
            entries: [const { SegmentLocationWire::new() }; MAX_RESIDENCY_EXTENSIONS],
            retirement_epoch: AtomicU64::new(0),
            transfer_ids: AtomicU64::new(0),
            lease_releases: AtomicU64::new(0),
            resplits: AtomicU64::new(0),
            reserved: [0; 2],
        }
    }

    unsafe fn init_in_place(ptr: *mut Self) {
        // SAFETY: caller owns the uninitialized directory. Use field writes
        // to avoid putting the directory on the supervisor stack.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).publishing).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).count).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).retirement_epoch).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).transfer_ids).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).lease_releases).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).resplits).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).reserved).write([0; 2]);
            let entries = core::ptr::addr_of_mut!((*ptr).entries).cast::<SegmentLocationWire>();
            for index in 0..MAX_RESIDENCY_EXTENSIONS {
                entries.add(index).write(SegmentLocationWire::new());
            }
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct ResidencyStorage {
    bootstrap: ResidencySegment,
    directory: ResidencyDirectory,
}

/// The operation must release its MM editor before asking the carrier
/// allocator to grow. Allocation pressure is distinct from a permanently
/// full directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidencyGrowthRefusal {
    /// The allocator had no extent: a grant is in flight for this
    /// requester's boundary, or memory is exhausted.
    Metadata(crate::MetadataMiss),
    /// Another appender holds the directory's append window. Not now: its
    /// close wakes the space's Metadata cause (#3085), which the caller
    /// observed before it tried.
    Publishing,
    Full,
    InvalidExtent,
}

#[repr(transparent)]
#[derive(Debug)]
pub struct FrameGrantResidencyTable<S = ResidencyStorage> {
    storage: S,
}

impl FrameGrantResidencyTable {
    pub const fn new() -> Self {
        // Evaluate the empty table at compile time so debug callers copy one
        // value into their return slot instead of materializing separate
        // `ResidencySegment` and `ResidencyStorage` temporaries on the stack.
        const {
            FrameGrantResidencyTable {
                storage: ResidencyStorage {
                    bootstrap: ResidencySegment::new(),
                    directory: ResidencyDirectory::new(),
                },
            }
        }
    }

    /// Initialize in place without materializing a large stack temporary.
    ///
    /// # Safety
    /// `ptr` must be valid for writes, non-null, aligned to `align_of::<Self>()`,
    /// and point to storage of at least `size_of::<Self>()` bytes.
    pub unsafe fn init_in_place(ptr: *mut Self) {
        // SAFETY: the caller owns the table storage, including the bootstrap
        // segment and directory. No reference to uninitialized storage is formed.
        unsafe {
            ResidencySegment::init_in_place(core::ptr::addr_of_mut!((*ptr).storage.bootstrap));
            ResidencyDirectory::init_in_place(core::ptr::addr_of_mut!((*ptr).storage.directory));
        }
    }

    pub fn extension_count(&self) -> usize {
        self.storage.directory.count.load(Ordering::Acquire) as usize
    }

    pub fn extension_location(&self, index: usize) -> Option<ResidencySegmentLocation> {
        if index >= self.extension_count() {
            return None;
        }
        Some(self.storage.directory.entries.get(index)?.read())
    }

    /// Publish one segment through the carrier's metadata allocator after
    /// releasing the MM editor. Once published, the allocation belongs to the
    /// table for the carrier lifetime and each venue uses its own alias.
    ///
    /// Callers must refresh their residency view after this succeeds, even
    /// when another owner published the requested segment first.
    ///
    /// `waiters` are woken when this call's append window closes; a refused
    /// `Publishing` is woken by the holder's close.
    pub fn grow(
        &self,
        allocator: &impl ReservationMetadataAllocator,
        observed_extensions: usize,
        waiters: &impl crate::MetadataWaiters,
    ) -> Result<(), ResidencyGrowthRefusal> {
        let current = self.extension_count();
        if current > observed_extensions {
            return Ok(());
        }
        if current == MAX_RESIDENCY_EXTENSIONS {
            return Err(ResidencyGrowthRefusal::Full);
        }
        if current != observed_extensions {
            return Err(ResidencyGrowthRefusal::InvalidExtent);
        }

        let layout = Layout::new::<ResidencySegment>();
        let allocation = allocator
            .allocate_with_extent(layout)
            .map_err(ResidencyGrowthRefusal::Metadata);
        let (ptr, extent) = match allocation {
            Ok(allocation) => allocation,
            // A peer holding the window may have taken the last extent for
            // its segment: its close wakes the caller, never a false ENOMEM.
            // The flag is read before the count: a holder publishes the
            // count, then closes (#3085).
            Err(_) if self.storage.directory.publishing.load(Ordering::Acquire) != 0 => {
                return Err(ResidencyGrowthRefusal::Publishing);
            }
            // A peer's segment published while this allocation missed
            // serves the caller as well as this one would have.
            Err(_) if self.extension_count() > observed_extensions => return Ok(()),
            Err(refusal) => return Err(refusal),
        };
        let location = ResidencySegmentLocation {
            guest_base: ptr as u64,
            extent,
        };
        let result = self.append_segment(location, layout, observed_extensions, waiters);
        if !matches!(result, Ok(true)) {
            allocator.deallocate(ptr, layout);
        }
        result.map(|_| ())
    }

    fn append_segment(
        &self,
        location: ResidencySegmentLocation,
        layout: Layout,
        expected: usize,
        waiters: &impl crate::MetadataWaiters,
    ) -> Result<bool, ResidencyGrowthRefusal> {
        let address = location.guest_base;
        let extent = location.extent;
        if address == 0
            || !address.is_multiple_of(layout.align() as u64)
            || address < extent.base_va
            || !address
                .checked_add(layout.size() as u64)
                .is_some_and(|end| {
                    extent
                        .base_va
                        .checked_add(extent.size as u64)
                        .is_some_and(|limit| end <= limit)
                })
        {
            return Err(ResidencyGrowthRefusal::InvalidExtent);
        }

        // SAFETY: the allocator returned a fresh allocation with this layout.
        // Initialization happens before publication and outside the append lock.
        unsafe { ResidencySegment::init_in_place(address as *mut ResidencySegment) };
        let directory = &self.storage.directory;
        // A held window is "not now", never waited out here: its holder's
        // close wakes the Metadata cause the caller observed (#3085). Under
        // the window one read of `count` decides.
        let window = crate::MetadataPublicationWindow::open(&directory.publishing, waiters)
            .ok_or(ResidencyGrowthRefusal::Publishing)?;
        let installed = directory.count.load(Ordering::Relaxed) as usize == expected;
        if installed {
            directory.entries[expected].write(location);
            directory
                .count
                .store((expected + 1) as u64, Ordering::Release);
        }
        drop(window);
        Ok(installed)
    }

    /// Resolve published extensions in the allocator's own guest venue. A
    /// borrowed view sees a fixed prefix, so a caller that drops its editor
    /// and waits must open a fresh view upon re-entry.
    ///
    /// # Safety
    /// The caller must own the allocator venue that published the addresses.
    /// Every published allocation must be mapped at its named guest address
    /// for the entire borrow. Host callers must resolve pinned aliases instead.
    pub unsafe fn guest_view(&self) -> FrameGrantResidencyTable<ResidencyRows<'_>> {
        ResidencyRows {
            bootstrap: &self.storage.bootstrap,
            directory: &self.storage.directory,
            extensions: ResidencyExtensions::Guest(&self.storage.directory, self.extension_count()),
        }
        .as_table()
    }

    /// Resolve a dynamic extension through a pin on its exact retained
    /// extent. The alias may be unrelated to the guest address.
    ///
    /// # Safety
    /// The pin must come from this table's carrier and VM generation. Extent
    /// tokens identify allocations only within that carrier.
    pub unsafe fn resolve_extension<'a>(
        &'a self,
        index: usize,
        pin: &'a impl PinnedMetadataExtent,
    ) -> Option<ResolvedResidencySegment<'a>> {
        let location = self.extension_location(index)?;
        let extent = MetadataExtent::new(
            location.extent.base_va,
            location.extent.size as u64,
            location.extent.token,
        )?;
        if extent != pin.extent() {
            return None;
        }
        // SAFETY: pin retains this carrier allocator extent, and the directory
        // published the exact segment base after initialization.
        unsafe { self.resolve_alias(index, location, pin.host_base()) }
    }

    /// Resolve an extension inside the carrier's retained bootstrap extent.
    ///
    /// # Safety
    /// `host_base` must map the exact bootstrap extent of this table's carrier
    /// for the whole borrow.
    pub unsafe fn resolve_bootstrap_extension(
        &self,
        index: usize,
        guest_base: u64,
        extent_size: usize,
        host_base: core::ptr::NonNull<u8>,
    ) -> Option<ResolvedResidencySegment<'_>> {
        let location = self.extension_location(index)?;
        if location.extent
            != (ExtentGrantReceipt {
                base_va: guest_base,
                size: extent_size,
                token: 0,
            })
        {
            return None;
        }
        // SAFETY: caller retains this exact carrier's bootstrap backing.
        unsafe { self.resolve_alias(index, location, host_base) }
    }

    unsafe fn resolve_alias(
        &self,
        index: usize,
        location: ResidencySegmentLocation,
        host_base: core::ptr::NonNull<u8>,
    ) -> Option<ResolvedResidencySegment<'_>> {
        let layout = Layout::new::<ResidencySegment>();
        let offset = location.guest_base.checked_sub(location.extent.base_va)? as usize;
        if offset.checked_add(layout.size())? > location.extent.size {
            return None;
        }
        // SAFETY: caller retains the whole enclosing extent, and the preceding
        // bounds check covers the complete initialized segment.
        let alias = unsafe { host_base.as_ptr().add(offset).cast::<ResidencySegment>() };
        if !alias.is_aligned() {
            return None;
        }
        Some(ResolvedResidencySegment {
            table: self,
            index,
            // SAFETY: the published exact location is initialized and the
            // caller retains the matching aligned alias for this borrow.
            segment: unsafe { &*alias },
        })
    }

    /// Create a view from the complete, ordered prefix of retained aliases.
    /// Reject cross-carrier or out-of-order entries before looking at rows.
    pub fn resolved_view<'a>(
        &'a self,
        extensions: &'a [ResolvedResidencySegment<'a>],
    ) -> Option<FrameGrantResidencyTable<ResidencyRows<'a>>> {
        if extensions.len() != self.extension_count()
            || extensions
                .iter()
                .enumerate()
                .any(|(index, alias)| alias.index != index || !core::ptr::eq(alias.table, self))
        {
            return None;
        }
        Some(
            ResidencyRows {
                bootstrap: &self.storage.bootstrap,
                directory: &self.storage.directory,
                extensions: ResidencyExtensions::Aliases(extensions),
            }
            .as_table(),
        )
    }
}

pub struct ResolvedResidencySegment<'a> {
    table: &'a FrameGrantResidencyTable,
    index: usize,
    segment: &'a ResidencySegment,
}

/// Uninhabited pin for bootstrap-only host venues that have no dynamic
/// metadata extent resolver.
pub enum NoDynamicResidencyPin {}

// SAFETY: uninhabited; cannot be instantiated.
unsafe impl PinnedMetadataExtent for NoDynamicResidencyPin {
    fn extent(&self) -> MetadataExtent {
        match *self {}
    }

    fn host_base(&self) -> core::ptr::NonNull<u8> {
        match *self {}
    }
}

/// Resolver for bootstrap-only host venues: rejects dynamic (`token != 0`)
/// extensions fail-closed while allowing bootstrap (`token == 0`) aliases.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDynamicResidencyResolver;

impl MetadataExtentResolver for NoDynamicResidencyResolver {
    type Pin = NoDynamicResidencyPin;

    fn pin(&self, _extent: MetadataExtent) -> Result<Self::Pin, MetadataResolutionError> {
        Err(MetadataResolutionError::InvalidExtent)
    }
}

/// Host-owned retained aliases for every published residency extension.
/// Mirrors `ResolvedReservationNodes`: refresh before host retirement,
/// reconciliation, or census; an unchanged extension count does zero
/// resolution or allocation work. Construct on the host heap, never on an
/// EL1/CPL0 supervisor stack.
pub struct ResolvedResidencyTable<P: PinnedMetadataExtent> {
    table: *const FrameGrantResidencyTable,
    count: usize,
    segments: [*const ResidencySegment; MAX_RESIDENCY_EXTENSIONS],
    pins: [Option<P>; MAX_RESIDENCY_EXTENSIONS],
}

// SAFETY: once published in the carrier directory, each segment pointer is
// immutable and retained by either the carrier bootstrap region or `pins[i]`.
// Access to records uses atomics only; no `&mut` is ever exposed.
unsafe impl<P: PinnedMetadataExtent + Send> Send for ResolvedResidencyTable<P> {}
unsafe impl<P: PinnedMetadataExtent + Sync> Sync for ResolvedResidencyTable<P> {}

impl<P: PinnedMetadataExtent> Default for ResolvedResidencyTable<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: PinnedMetadataExtent> ResolvedResidencyTable<P> {
    pub fn new() -> Self {
        Self {
            table: core::ptr::null(),
            count: 0,
            segments: [core::ptr::null(); MAX_RESIDENCY_EXTENSIONS],
            pins: core::array::from_fn(|_| None),
        }
    }

    pub fn extension_count(&self) -> usize {
        self.count
    }

    pub fn table_ptr(&self) -> *const FrameGrantResidencyTable {
        self.table
    }

    /// Resolve any extensions published after the cached prefix. Bootstrap
    /// extensions (`token == 0`) resolve against `bootstrap` (`(guest_base,
    /// extent_size, host_base)`); dynamic extensions (`token != 0`) are pinned
    /// through `resolver`.
    ///
    /// # Safety
    /// `table` and (when provided) `bootstrap` must belong to the same live
    /// carrier as `resolver` and remain mapped for every borrow of `self`.
    pub unsafe fn refresh<R: MetadataExtentResolver<Pin = P>>(
        &mut self,
        table: &FrameGrantResidencyTable,
        resolver: &R,
        bootstrap: Option<(u64, usize, core::ptr::NonNull<u8>)>,
    ) -> Result<(), MetadataResolutionError> {
        if !self.table.is_null() && !core::ptr::eq(self.table, table) {
            return Err(MetadataResolutionError::StaleOwner);
        }
        let count = table.extension_count();
        if count > MAX_RESIDENCY_EXTENSIONS || self.count > count {
            return Err(MetadataResolutionError::StaleOwner);
        }
        while self.count < count {
            let index = self.count;
            let location = table
                .extension_location(index)
                .ok_or(MetadataResolutionError::StaleOwner)?;
            let (segment_ptr, pin) = if location.extent.token == 0 {
                let Some((guest_base, extent_size, host_base)) = bootstrap else {
                    return Err(MetadataResolutionError::InvalidExtent);
                };
                // SAFETY: caller retains the exact carrier bootstrap mapping.
                let resolved = unsafe {
                    table.resolve_bootstrap_extension(index, guest_base, extent_size, host_base)
                }
                .ok_or(MetadataResolutionError::InvalidExtent)?;
                (resolved.segment as *const ResidencySegment, None)
            } else {
                let extent = MetadataExtent::new(
                    location.extent.base_va,
                    location.extent.size as u64,
                    location.extent.token,
                )
                .ok_or(MetadataResolutionError::InvalidExtent)?;
                let pin = resolver.pin(extent)?;
                // SAFETY: `pin` retains the exact dynamic extent for `table`'s carrier.
                let resolved = unsafe { table.resolve_extension(index, &pin) }
                    .ok_or(MetadataResolutionError::InvalidExtent)?;
                (resolved.segment as *const ResidencySegment, Some(pin))
            };
            self.table = table;
            self.segments[index] = segment_ptr;
            self.pins[index] = pin;
            self.count += 1;
        }
        self.table = table;
        Ok(())
    }

    /// Borrow a view covering the bootstrap segment and every resolved
    /// extension prefix. Returns `None` before the first `refresh`.
    pub fn view(&self) -> Option<FrameGrantResidencyTable<ResidencyRows<'_>>> {
        if self.table.is_null() {
            return None;
        }
        // SAFETY: `refresh` verified `self.table` and every non-null segment
        // alias in `self.segments[..self.count]`, and caller/pins retain them
        // for the entire lifetime of `&self`.
        let table = unsafe { &*self.table };
        Some(
            ResidencyRows {
                bootstrap: &table.storage.bootstrap,
                directory: &table.storage.directory,
                extensions: ResidencyExtensions::Resolved(&self.segments[..self.count]),
            }
            .as_table(),
        )
    }

    /// Borrow a view covering every resolved extension prefix, falling back to
    /// `fallback`'s bootstrap storage only if `refresh` has never run.
    pub fn view_or_bootstrap<'a>(
        &'a self,
        fallback: &'a FrameGrantResidencyTable,
    ) -> FrameGrantResidencyTable<ResidencyRows<'a>> {
        self.view().unwrap_or_else(|| {
            ResidencyRows {
                bootstrap: &fallback.storage.bootstrap,
                directory: &fallback.storage.directory,
                extensions: ResidencyExtensions::Resolved(&[]),
            }
            .as_table()
        })
    }
}

/// Venue-local access to the bootstrap and extension storage.
#[derive(Clone, Copy)]
pub struct ResidencyRows<'a> {
    bootstrap: &'a ResidencySegment,
    directory: &'a ResidencyDirectory,
    extensions: ResidencyExtensions<'a>,
}

#[derive(Clone, Copy)]
enum ResidencyExtensions<'a> {
    Aliases(&'a [ResolvedResidencySegment<'a>]),
    Resolved(&'a [*const ResidencySegment]),
    Guest(&'a ResidencyDirectory, usize),
}

mod sealed {
    pub trait ResidencyStorage {
        fn rows(&self) -> super::ResidencyRows<'_>;
    }
}

/// Storage accepted by the shared descriptor and retirement owner. The
/// bootstrap wire record and each retained venue view use the same methods.
pub trait FrameGrantResidencyAccess: sealed::ResidencyStorage {}
impl<S: sealed::ResidencyStorage> FrameGrantResidencyAccess for S {}

impl sealed::ResidencyStorage for ResidencyStorage {
    fn rows(&self) -> ResidencyRows<'_> {
        #[cfg(target_os = "none")]
        {
            ResidencyRows {
                bootstrap: &self.bootstrap,
                directory: &self.directory,
                extensions: ResidencyExtensions::Guest(
                    &self.directory,
                    self.directory.count.load(Ordering::Acquire) as usize,
                ),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            ResidencyRows {
                bootstrap: &self.bootstrap,
                directory: &self.directory,
                extensions: ResidencyExtensions::Aliases(&[]),
            }
        }
    }
}

impl sealed::ResidencyStorage for ResidencyRows<'_> {
    fn rows(&self) -> ResidencyRows<'_> {
        *self
    }
}

impl<'a> ResidencyRows<'a> {
    fn segments(self) -> impl Iterator<Item = &'a ResidencySegment> {
        let count = match self.extensions {
            ResidencyExtensions::Aliases(entries) => entries.len(),
            ResidencyExtensions::Resolved(entries) => entries.len(),
            ResidencyExtensions::Guest(_, count) => count,
        };
        (0..=count).map_while(move |index| self.segment(index))
    }

    fn segment(self, index: usize) -> Option<&'a ResidencySegment> {
        let Some(index) = index.checked_sub(1) else {
            return Some(self.bootstrap);
        };
        match self.extensions {
            ResidencyExtensions::Aliases(entries) => entries.get(index).map(|alias| alias.segment),
            ResidencyExtensions::Resolved(entries) => entries.get(index).map(|&ptr| {
                // SAFETY: `ResolvedResidencyTable::refresh` validated each
                // non-null, aligned segment alias and pins retain it for `'a`.
                unsafe { &*ptr }
            }),
            ResidencyExtensions::Guest(directory, count) if index < count => {
                let location = directory.entries.get(index)?.read();
                // SAFETY: guest_view requires published allocations to remain
                // mapped in the allocator venue for the entire borrowed view.
                Some(unsafe { &*(location.guest_base as *const ResidencySegment) })
            }
            ResidencyExtensions::Guest(_, _) => None,
        }
    }

    fn as_table(self) -> FrameGrantResidencyTable<Self> {
        FrameGrantResidencyTable { storage: self }
    }
}

impl<S: sealed::ResidencyStorage> FrameGrantResidencyTable<S> {
    fn segments(&self) -> impl Iterator<Item = &ResidencySegment> {
        self.storage.rows().segments()
    }

    fn slots(&self) -> impl Iterator<Item = &FrameGrantResidencyRecord> {
        self.segments().flat_map(|segment| segment.slots.iter())
    }

    fn slot(&self, index: usize) -> Option<&FrameGrantResidencyRecord> {
        self.slot_entry(index).map(|(record, _)| record)
    }

    fn slot_entry(&self, index: usize) -> Option<(&FrameGrantResidencyRecord, &AtomicU64)> {
        let segment = self
            .storage
            .rows()
            .segment(index / FRAME_GRANT_RESIDENCY_SLOTS)?;
        let offset = index % FRAME_GRANT_RESIDENCY_SLOTS;
        Some((&segment.slots[offset], &segment.dirty[offset / 64]))
    }

    /// The index of the segment holding `slot`.
    fn index_of_slot(&self, slot: usize) -> Option<SegmentIndex<'_>> {
        self.storage
            .rows()
            .segment(slot / FRAME_GRANT_RESIDENCY_SLOTS)
            .map(SegmentIndex)
    }

    fn first_slot(mm_key: u64, bucket: u64, class: u32) -> usize {
        let mixed = mm_key.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ bucket.wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ u64::from(class).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed as usize) & (FRAME_GRANT_RESIDENCY_SLOTS - 1)
    }

    fn probe(mm_key: u64, bucket: u64, class: u32, offset: usize) -> usize {
        (Self::first_slot(mm_key, bucket, class) + offset) & (FRAME_GRANT_RESIDENCY_SLOTS - 1)
    }

    /// Host: publish an authenticated grant while the exact-MM mutation guard
    /// excludes a guest editor. Failure leaves ordinary host first touch live.
    pub fn publish(&self, identity: FrameGrantResidencyIdentity) -> Option<usize> {
        self.try_publish(identity).ok()
    }

    /// Publish without collapsing invalid identity, overlap and probe capacity
    /// into the same refusal. The caller holds this MM's editor.
    pub fn try_publish(
        &self,
        identity: FrameGrantResidencyIdentity,
    ) -> Result<usize, FrameGrantResidencyRefusal> {
        if !identity.valid() {
            return Err(FrameGrantResidencyRefusal::InvalidIdentity);
        }
        // All size classes share one table. Visit only the hash buckets
        // whose rows can overlap the proposed interval, once per class.
        // Looking up every covered page rescanned the same larger classes
        // up to 512 times. A one-page grant still inspects only its nearby
        // buckets rather than walking every row in the table.
        let end = identity.semantic_base + identity.len;
        for (segment_index, segment) in self.segments().enumerate() {
            for class in 0..=EL1_FRAME_GRANT_TARGET_SIZE
                .div_ceil(GRANT_PAGE_SIZE)
                .trailing_zeros()
            {
                let grain = GRANT_PAGE_SIZE << class;
                let first = identity.semantic_base / grain;
                let last = (end - 1) / grain;
                // A row's length is at most this class's grain. It can start
                // in the bucket before `first`, then extend into the grant.
                for bucket in first.saturating_sub(1)..=last {
                    if self
                        .scan_bucket(
                            segment,
                            segment_index,
                            identity.mm_key,
                            bucket,
                            class,
                            &|_, _, other, _| {
                                (identity.semantic_base < other.semantic_base + other.len
                                    && other.semantic_base < end)
                                    .then_some(())
                            },
                        )
                        .is_some()
                    {
                        return Err(FrameGrantResidencyRefusal::Overlap);
                    }
                }
            }
        }
        let reservation = self
            .reserve_slot(identity.mm_key, identity.semantic_base, identity.len)
            .ok_or(FrameGrantResidencyRefusal::Capacity)?;
        let slot = reservation.slot();
        if !self.publish_reservation(reservation, identity, [0; 8]) {
            return Err(FrameGrantResidencyRefusal::Capacity);
        }
        Ok(slot)
    }

    /// Claim a reusable slot on the probe chain of a row at `semantic_base`
    /// of `len` bytes. The slot reads as an in-flight publication, which no
    /// lookup sees and no other claim takes, until the returned reservation
    /// is published into or released.
    ///
    /// The newest segment is tried first (#3855). Segments are added only
    /// when every chain window is full, so the older ones are usually full:
    /// walking each one's whole window first cost every claim more as the
    /// table grew. Every segment is still tried before a capacity refusal.
    fn reserve_slot(&self, mm_key: u64, semantic_base: u64, len: u64) -> Option<Reservation> {
        let ChainKey { bucket, class, .. } = ChainKey::of_row(mm_key, semantic_base, len);
        let segments = self.segments().count();
        for segment_index in (0..segments).rev() {
            let segment = self.storage.rows().segment(segment_index)?;
            for probe in 0..GRANT_PROBES {
                pause::at(Point::Claim);
                let slot = Self::probe(mm_key, bucket, class, probe);
                let record = &segment.slots[slot];
                let state = record.state.load(Ordering::Acquire);
                // Claim the exact reusable epoch we observed, with a fresh
                // generation. Another MM can take this slot even while this
                // MM's editor is held.
                if let Some(reservation) = Reservation::claim(
                    record,
                    segment_index * FRAME_GRANT_RESIDENCY_SLOTS + slot,
                    state,
                ) {
                    return Some(reservation);
                }
            }
        }
        None
    }

    /// Return a reservation nothing was published into. The slot stays a
    /// tombstone so no probe chain through it is cut. False, changing
    /// nothing, if the slot no longer holds this exact claim.
    fn release_reservation(&self, reservation: Reservation) -> bool {
        let Some(record) = self.slot(reservation.slot()) else {
            return false;
        };
        if record.state.load(Ordering::Acquire) != reservation.claimed_state() {
            return false;
        }
        // A transfer's tag on the slot goes before the slot is reusable, so
        // its next claimant never carries it.
        if record.transfer_pins.load(Ordering::Acquire) >= TRANSFER_PIN_RETIRED {
            record
                .transfer_pins
                .store(TRANSFER_PIN_RETIRED, Ordering::Release);
        }
        let released = record
            .state
            .compare_exchange(
                reservation.claimed_state(),
                (reservation.claimed_state() & !GRANT_STATE_MASK) | GRANT_RETIRED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if released {
            // A released reservation is a reusable slot that was not one
            // while it was held: real capacity progress for a waiter that
            // refused for capacity.
            self.storage
                .rows()
                .directory
                .retirement_epoch
                .fetch_add(1, Ordering::Release);
        }
        released
    }

    /// Publish `identity` with `committed` into the slot `reservation`
    /// claimed: identity and bits first, then the pin word, then `GRANT_LIVE`
    /// by a CAS from the exact claim, so no reader sees the row live with a
    /// field or a commit missing. A row with a committed page is marked
    /// dirty for the host's walk. False, changing nothing, if the slot no
    /// longer holds this exact claim.
    fn publish_reservation(
        &self,
        reservation: Reservation,
        identity: FrameGrantResidencyIdentity,
        committed: [u64; 8],
    ) -> bool {
        let Some((record, dirty)) = self.slot_entry(reservation.slot()) else {
            return false;
        };
        if record.state.load(Ordering::Acquire) != reservation.claimed_state() {
            return false;
        }
        record.write_identity(identity);
        for (word, value) in record.committed.iter().zip(committed) {
            word.store(value, Ordering::Relaxed);
        }
        record.transfer_pins.store(0, Ordering::Release);
        let Some(index) = self.index_of_slot(reservation.slot()) else {
            return false;
        };
        // Counted before the row can be seen live. The reservation is this
        // caller's own claim, so the CAS fails only on a broken invariant;
        // the count it then leaves is a false positive, never a miss.
        index.insert(ChainKey::of_row(
            identity.mm_key,
            identity.semantic_base,
            identity.len,
        ));
        if record
            .state
            .compare_exchange(
                reservation.claimed_state(),
                (reservation.claimed_state() & !GRANT_STATE_MASK) | GRANT_LIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        if committed.iter().any(|word| *word != 0) {
            dirty.fetch_or(1 << (reservation.slot() % 64), Ordering::Release);
        }
        pause::at(Point::Published {
            slot: reservation.slot(),
        });
        true
    }

    /// Retire the live row in `slot`, whose state reads `state`, and return
    /// its committed bits. The one retire step every path shares. The caller
    /// has closed the row's transfer admission and published every row that
    /// keeps custody of any of its pages, so a lock-free reader finds each
    /// kept page in one row or the other at every step. The row's dirty bit
    /// is cleared while the row is still live and closed: nobody else can
    /// claim the slot yet, so the bit is still this row's, and the slot's
    /// next owner's bit can never be erased. `None`, changing nothing, if
    /// the row is no longer that generation.
    ///
    /// A re-split ([`Retired::KeepsCustody`]) moves the table's re-split
    /// count first: a lock-free lookup that misses the retired row, and
    /// started before the new rows went live, sees the count move and
    /// rescans, so it finds the new row (see `find_row`).
    fn retire_row(&self, slot: usize, state: u64, retired: Retired) -> Option<[u64; 8]> {
        let (record, dirty) = self.slot_entry(slot)?;
        if state & GRANT_STATE_MASK != GRANT_LIVE {
            return None;
        }
        let bits = core::array::from_fn(|index| record.committed[index].load(Ordering::Acquire));
        // This generation's identity: it is written only before the row
        // goes live, and the CAS below proves the row is still `state`.
        let retiring = record.identity();
        let index = self.index_of_slot(slot)?;
        if retired == Retired::KeepsCustody {
            self.storage
                .rows()
                .directory
                .resplits
                .fetch_add(1, Ordering::AcqRel);
        }
        let bit = 1 << (slot % 64);
        let was_dirty = dirty.fetch_and(!bit, Ordering::AcqRel) & bit != 0;
        if record
            .state
            .compare_exchange(
                state,
                (state & !GRANT_STATE_MASK) | GRANT_RETIRED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            if was_dirty {
                dirty.fetch_or(bit, Ordering::Release);
            }
            return None;
        }
        index.remove(ChainKey::of_row(
            retiring.mm_key,
            retiring.semantic_base,
            retiring.len,
        ));
        pause::at(Point::Retired { slot });
        self.storage
            .rows()
            .directory
            .retirement_epoch
            .fetch_add(1, Ordering::Release);
        Some(bits)
    }

    /// The lease-release count a `Leased` refusal reports.
    fn lease_release_point(&self) -> LeaseRelease {
        LeaseRelease {
            observed: self
                .storage
                .rows()
                .directory
                .lease_releases
                .load(Ordering::Acquire),
        }
    }

    /// The one probe after enrolling on a `Leased` refusal's release: true
    /// once any grant-window lease has dropped since the refusal observed
    /// the count, so the rerun can be admitted.
    pub fn lease_released(&self, refusal: LeaseRelease) -> bool {
        self.storage
            .rows()
            .directory
            .lease_releases
            .load(Ordering::Acquire)
            != refusal.observed
    }

    /// Admit one copy-on-write's residency change before any leaf changes:
    /// see [`FrameGrantResidencyReplacement`]. A refusal changes nothing.
    pub fn begin_replacement(
        &self,
        replacement: FrameGrantResidencyIdentity,
    ) -> Result<FrameGrantResidencyReplacement<'_>, ResidencyReplacementRefusal> {
        if !replacement.valid() {
            return Err(ResidencyReplacementRefusal::InvalidIdentity);
        }
        let mm_key = replacement.mm_key;
        let start = replacement.semantic_base;
        let end = start + replacement.len;
        let leases = self.lease_release_point();
        if !self.close_replaced_rows(mm_key, start, end) {
            return Err(ResidencyReplacementRefusal::Leased(leases));
        }
        // Rows of one MM never overlap: only the row holding the span's
        // first page can reach below it, and only the row holding its last
        // page can reach above it.
        let below = self.lookup_held(mm_key, start).and_then(|row| {
            let base = row.identity.semantic_base;
            (base < start).then(|| (base, start - base))
        });
        let above = self
            .lookup_held(mm_key, end - GRANT_PAGE_SIZE)
            .and_then(|row| {
                let row_end = row.identity.semantic_base + row.identity.len;
                (row_end > end).then(|| (end, row_end - end))
            });
        let refuse = |held: [Option<Reservation>; 3]| {
            for reservation in held.into_iter().flatten() {
                self.release_reservation(reservation);
            }
            self.reopen_replaced_rows(mm_key, start, end);
            Err(ResidencyReplacementRefusal::Capacity)
        };
        let Some(replacement_slot) = self.reserve_slot(mm_key, start, replacement.len) else {
            return refuse([None, None, None]);
        };
        let mut parts = [None, None];
        for (index, span) in [below, above].into_iter().enumerate() {
            let Some((base, len)) = span else {
                continue;
            };
            match self.reserve_slot(mm_key, base, len) {
                Some(reservation) => parts[index] = Some(reservation),
                None => {
                    let [lower, upper] = parts;
                    return refuse([Some(replacement_slot), lower, upper]);
                }
            }
        }
        let [lower, upper] = parts;
        Ok(FrameGrantResidencyReplacement {
            table: self.storage.rows().as_table(),
            replacement,
            reserved: Some(ReplacementSlots {
                replacement: replacement_slot,
                lower,
                upper,
            }),
        })
    }

    /// Close transfer admission on every row overlapping `[start, end)`,
    /// found by bounded lookups. False, with nothing closed, when a
    /// grant-window lease holds one.
    fn close_replaced_rows(&self, mm_key: u64, start: u64, end: u64) -> bool {
        for page in (start..end).step_by(GRANT_PAGE_SIZE as usize) {
            let Some(row) = self.lookup_held(mm_key, page) else {
                continue;
            };
            // A row that began on an earlier page of the span is closed.
            if page > start && row.identity.semantic_base < page {
                continue;
            }
            let closed = self.slot(row.slot).is_some_and(|record| {
                record
                    .transfer_pins
                    .compare_exchange(
                        0,
                        TRANSFER_PIN_RETIRING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            });
            if !closed {
                self.reopen_replaced_rows(mm_key, start, page);
                return false;
            }
        }
        true
    }

    fn reopen_replaced_rows(&self, mm_key: u64, start: u64, end: u64) {
        for page in (start..end).step_by(GRANT_PAGE_SIZE as usize) {
            if let Some(record) = self
                .lookup_held(mm_key, page)
                .and_then(|row| self.slot(row.slot))
            {
                let _ = record.transfer_pins.compare_exchange(
                    TRANSFER_PIN_RETIRING,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
    }

    /// Publish the replacement and every outside part first, then retire
    /// the closed rows: each page of the span and of the outside parts is
    /// found in a live row at every step.
    fn commit_replacement(
        &self,
        replacement: FrameGrantResidencyIdentity,
        reserved: ReplacementSlots,
    ) -> bool {
        let mm_key = replacement.mm_key;
        let start = replacement.semantic_base;
        let end = start + replacement.len;
        let ReplacementSlots {
            replacement: replacement_slot,
            mut lower,
            mut upper,
        } = reserved;
        let mut all = [0u64; 8];
        for bit in 0..(replacement.len / GRANT_PAGE_SIZE) as usize {
            all[bit / 64] |= 1 << (bit % 64);
        }
        let mut committed = self.publish_reservation(replacement_slot, replacement, all);
        for page in (start..end).step_by(GRANT_PAGE_SIZE as usize) {
            if !committed {
                break;
            }
            // Only a row this replacement closed: the replacement row, live
            // over the same pages, is open. A row retired on an earlier page
            // is no longer found.
            let Some(row) = self.scan_row(mm_key, page, &|record| {
                record.transfer_pins.load(Ordering::Acquire) == TRANSFER_PIN_RETIRING
            }) else {
                continue;
            };
            let bits = self
                .slot(row.slot)
                .map(|record| core::array::from_fn(|i| record.committed[i].load(Ordering::Acquire)))
                .unwrap_or([0; 8]);
            let base = row.identity.semantic_base;
            let row_end = base + row.identity.len;
            for (keep, from, to) in [
                (&mut lower, base, start.min(row_end)),
                (&mut upper, end.max(base), row_end),
            ] {
                if from >= to {
                    continue;
                }
                committed &= keep.take().is_some_and(|reservation| {
                    self.publish_part(reservation, row.identity, bits, from, to)
                });
            }
            committed &= self
                .retire_row(row.slot, row.epoch, Retired::KeepsCustody)
                .is_some();
        }
        for reservation in [lower, upper].into_iter().flatten() {
            self.release_reservation(reservation);
        }
        committed
    }

    /// Publish `[from, to)` of the row `identity` into `reservation`,
    /// carrying the row's committed bits for those pages.
    fn publish_part(
        &self,
        reservation: Reservation,
        identity: FrameGrantResidencyIdentity,
        bits: [u64; 8],
        from: u64,
        to: u64,
    ) -> bool {
        let base = identity.semantic_base;
        self.publish_reservation(
            reservation,
            FrameGrantResidencyIdentity {
                semantic_base: from,
                physical_ipa: identity.physical_ipa + (from - base),
                len: to - from,
                ..identity
            },
            shifted_bits(
                bits,
                ((from - base) / GRANT_PAGE_SIZE) as usize,
                ((to - from) / GRANT_PAGE_SIZE) as usize,
            ),
        )
    }

    /// Number of addressable records in this venue's resolved view.
    pub fn slot_capacity(&self) -> usize {
        self.segments().count() * FRAME_GRANT_RESIDENCY_SLOTS
    }

    /// Monotonic count of committed row retirements across every segment.
    /// Callers sample this before a refused growth or probe and check it once
    /// after enrolling on progress.
    pub fn retirement_epoch(&self) -> u64 {
        self.storage
            .rows()
            .directory
            .retirement_epoch
            .load(Ordering::Acquire)
    }

    /// True while another owner is installing a new extension segment.
    pub fn is_publishing(&self) -> bool {
        self.storage
            .rows()
            .directory
            .publishing
            .load(Ordering::Acquire)
            != 0
    }

    /// Number of extension segments published in the directory.
    pub fn published_extensions(&self) -> usize {
        self.storage.rows().directory.count.load(Ordering::Acquire) as usize
    }

    /// Diagnostic sample of occupied slots, including in-flight publishers.
    /// Other MMs can change the table during the scan.
    pub fn observed_slots_used(&self) -> usize {
        self.slots()
            .filter(|record| {
                matches!(
                    record.state.load(Ordering::Relaxed) & GRANT_STATE_MASK,
                    GRANT_WRITING | GRANT_LIVE
                )
            })
            .count()
    }

    /// Diagnose every observed occupied slot. A writing row or a row whose
    /// epoch changed during classification yields None. Diagnostic results
    /// must not be used to authorize descriptor or inventory mutations.
    pub fn inspect_occupied<T>(
        &self,
        mut classify: impl FnMut(FrameGrantResidencyIdentity, bool) -> T,
        mut observe: impl FnMut(Option<T>),
    ) {
        for record in self.slots() {
            let epoch = record.state.load(Ordering::Acquire);
            match epoch & GRANT_STATE_MASK {
                GRANT_WRITING => observe(None),
                GRANT_LIVE => {
                    let identity = record.identity();
                    let committed = record
                        .committed
                        .iter()
                        .any(|word| word.load(Ordering::Acquire) != 0);
                    if record.state.load(Ordering::Acquire) != epoch {
                        observe(None);
                        continue;
                    }
                    let class = classify(identity, committed);
                    observe((record.state.load(Ordering::Acquire) == epoch).then_some(class));
                }
                _ => {}
            }
        }
    }

    /// Guest: find the exact live grant covering a prepared leaf.
    ///
    /// A lookup holds no lock. Every edit that re-splits, replaces or moves
    /// rows publishes each row that keeps custody of a page before it
    /// retires the row it replaces, so this finds a page whose custody an
    /// edit keeps at every step of that edit: in the old row, or in the new
    /// one. A reader outside the exact-MM editor can therefore see a page in
    /// two rows of one MM for an instant (both name the same frame, or the
    /// old and new frames of a replacement), never in none.
    pub fn lookup(&self, mm_key: u64, va: u64) -> Option<FrameGrantResidencyPage> {
        self.find_row(mm_key, va, |_| true)
    }

    /// [`Self::lookup`] for a caller holding `mm_key`'s exact-MM editor:
    /// one pass. No re-split of this MM runs while the editor is held, and
    /// another MM's re-split never moves this MM's rows, so a miss is an
    /// answer, and a peer MM's re-splits cost this caller nothing.
    fn lookup_held(&self, mm_key: u64, va: u64) -> Option<FrameGrantResidencyPage> {
        self.scan_row(mm_key, va, &|_| true)
    }

    /// [`Self::lookup`], limited to rows `accept` takes.
    fn find_row(
        &self,
        mm_key: u64,
        va: u64,
        accept: impl Fn(&FrameGrantResidencyRecord) -> bool,
    ) -> Option<FrameGrantResidencyPage> {
        // One scan is not a snapshot: a re-split can publish its new row
        // where the scan has been and retire the old one where it has not
        // yet looked. A re-split moves `resplits` between those two steps,
        // so a miss is an answer only if the count held across the scan.
        // A rescan happens only because a re-split made progress.
        let resplits = &self.storage.rows().directory.resplits;
        loop {
            let seen = resplits.load(Ordering::Acquire);
            if let Some(found) = self.scan_row(mm_key, va, &accept) {
                return Some(found);
            }
            if resplits.load(Ordering::Acquire) == seen {
                return None;
            }
        }
    }

    /// One hash chain shared by page lookup and interval overlap admission.
    /// The state epoch authenticates the row after the predicate reads its
    /// identity; a peer MM may retire and reuse this slot concurrently.
    fn scan_bucket<T>(
        &self,
        segment: &ResidencySegment,
        segment_index: usize,
        mm_key: u64,
        bucket: u64,
        class: u32,
        accept: &impl Fn(
            usize,
            &FrameGrantResidencyRecord,
            FrameGrantResidencyIdentity,
            u64,
        ) -> Option<T>,
    ) -> Option<(usize, FrameGrantResidencyIdentity, u64, T)> {
        pause::at(Point::Chain { class });
        if !SegmentIndex(segment).may_hold(ChainKey {
            mm_key,
            bucket,
            class,
        }) {
            return None;
        }
        for probe in 0..GRANT_PROBES {
            let slot = Self::probe(mm_key, bucket, class, probe);
            let record = &segment.slots[slot];
            pause::at(Point::Probe { class });
            let epoch = record.state.load(Ordering::Acquire);
            match epoch & GRANT_STATE_MASK {
                GRANT_EMPTY => break,
                GRANT_LIVE => {
                    let identity = record.identity();
                    // This is a read sequence across separate relaxed
                    // fields. Keep them before the epoch recheck on ARM so
                    // a reused slot cannot authenticate a torn identity.
                    fence(Ordering::Acquire);
                    // The identity fields are separate relaxed atomics. A
                    // peer MM may reuse the slot between those loads; do not
                    // let a predicate perform arithmetic on a torn snapshot.
                    if identity.mm_key == mm_key
                        && record.state.load(Ordering::Acquire) == epoch
                        && let Some(found) = accept(
                            segment_index * FRAME_GRANT_RESIDENCY_SLOTS + slot,
                            record,
                            identity,
                            epoch,
                        )
                        && record.state.load(Ordering::Acquire) == epoch
                    {
                        return Some((
                            segment_index * FRAME_GRANT_RESIDENCY_SLOTS + slot,
                            identity,
                            epoch,
                            found,
                        ));
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// One pass of [`Self::find_row`].
    fn scan_row(
        &self,
        mm_key: u64,
        va: u64,
        accept: &impl Fn(&FrameGrantResidencyRecord) -> bool,
    ) -> Option<FrameGrantResidencyPage> {
        let page = va & !(GRANT_PAGE_SIZE - 1);
        for (segment_index, segment) in self.segments().enumerate() {
            for class in 0..=EL1_FRAME_GRANT_TARGET_SIZE
                .div_ceil(GRANT_PAGE_SIZE)
                .trailing_zeros()
            {
                let bucket = page / (GRANT_PAGE_SIZE << class);
                for candidate in [Some(bucket), (class > 0 && bucket > 0).then(|| bucket - 1)]
                    .into_iter()
                    .flatten()
                {
                    if let Some((slot, identity, epoch, bit)) = self.scan_bucket(
                        segment,
                        segment_index,
                        mm_key,
                        candidate,
                        class,
                        &|_, record, identity, _| {
                            if page >= identity.semantic_base
                                && page - identity.semantic_base < identity.len
                                && accept(record)
                            {
                                Some(((page - identity.semantic_base) / GRANT_PAGE_SIZE) as usize)
                            } else {
                                None
                            }
                        },
                    ) {
                        return Some(FrameGrantResidencyPage {
                            slot,
                            identity,
                            expected_ipa: identity.physical_ipa + bit as u64 * GRANT_PAGE_SIZE,
                            epoch,
                            bit,
                        });
                    }
                }
                pause::at(Point::Scanned { class });
            }
        }
        None
    }

    /// Retain an exact live residency generation independently of the MM
    /// editor. A racing retirement either closes admission first or observes
    /// this pin and refuses; stale page tokens cannot pin a successor.
    pub fn pin_transfer(&self, page: FrameGrantResidencyPage) -> Option<FrameGrantTransferPin<'_>> {
        let record = self.slot(page.slot)?;
        if record.state.load(Ordering::Acquire) != page.epoch || record.identity() != page.identity
        {
            return None;
        }
        record
            .transfer_pins
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |pins| {
                (pins < TRANSFER_PIN_RETIRED - 1).then_some(pins + 1)
            })
            .ok()?;
        let pin = FrameGrantTransferPin {
            record,
            releases: &self.storage.rows().directory.lease_releases,
        };
        if record.state.load(Ordering::Acquire) != page.epoch || record.identity() != page.identity
        {
            drop(pin);
            return None;
        }
        Some(pin)
    }

    /// Guest: record a committed VALID leaf before releasing the MM editor.
    pub fn record_commit(&self, page: FrameGrantResidencyPage) -> bool {
        let Some((record, dirty)) = self.slot_entry(page.slot) else {
            return false;
        };
        if record.state.load(Ordering::Acquire) != page.epoch
            || record.identity() != page.identity
            || page.bit >= (page.identity.len / GRANT_PAGE_SIZE) as usize
            || page.expected_ipa != page.identity.physical_ipa + page.bit as u64 * GRANT_PAGE_SIZE
        {
            return false;
        }
        record.committed[page.bit / 64].fetch_or(1 << (page.bit % 64), Ordering::Release);
        dirty.fetch_or(1 << (page.slot % 64), Ordering::Release);
        true
    }

    /// Host mincore view. The slot must still be live for this exact MM and
    /// grant; retirement removes visibility before backing can be reused.
    ///
    /// A row found and then retired before its bit is read was replaced by a
    /// re-split or retired outright: look again, and answer from the row the
    /// page is in now. Each retry follows a retirement.
    pub fn is_guest_committed(&self, mm_key: u64, va: u64) -> bool {
        loop {
            let Some(page) = self.lookup(mm_key, va) else {
                return false;
            };
            let Some(record) = self.slot(page.slot) else {
                return false;
            };
            pause::at(Point::Found { slot: page.slot });
            let committed = record.committed[page.bit / 64].load(Ordering::Acquire)
                & (1 << (page.bit % 64))
                != 0;
            if record.state.load(Ordering::Acquire) == page.epoch
                && record.identity() == page.identity
            {
                return committed;
            }
        }
    }

    /// Host: visit only records changed since their last reconciliation. The
    /// callback must validate the live leaf and update host residency before
    /// `ack_dirty` is called; exact-MM exclusion prevents same-MM new bits.
    pub fn for_each_dirty_mm<B>(
        &self,
        mm_key: u64,
        mut visit: impl FnMut(usize, FrameGrantResidencyIdentity, [u64; 8]) -> core::ops::ControlFlow<B>,
    ) -> core::ops::ControlFlow<B> {
        for (segment_index, segment) in self.segments().enumerate() {
            for (word_index, word) in segment.dirty.iter().enumerate() {
                let mut pending = word.load(Ordering::Acquire);
                while pending != 0 {
                    let bit = pending.trailing_zeros() as usize;
                    pending &= pending - 1;
                    let slot = word_index * 64 + bit;
                    let record = &segment.slots[slot];
                    let epoch = record.state.load(Ordering::Acquire);
                    if epoch & GRANT_STATE_MASK == GRANT_LIVE {
                        let identity = record.identity();
                        if identity.mm_key == mm_key
                            && record.state.load(Ordering::Acquire) == epoch
                        {
                            let bits = core::array::from_fn(|i| {
                                record.committed[i].load(Ordering::Acquire)
                            });
                            if record.state.load(Ordering::Acquire) == epoch {
                                visit(
                                    segment_index * FRAME_GRANT_RESIDENCY_SLOTS + slot,
                                    identity,
                                    bits,
                                )?;
                            }
                        }
                    }
                }
            }
        }
        core::ops::ControlFlow::Continue(())
    }

    pub fn ack_dirty(&self, slot: usize, identity: FrameGrantResidencyIdentity) -> bool {
        let Some((record, dirty)) = self.slot_entry(slot) else {
            return false;
        };
        if record.state.load(Ordering::Acquire) & GRANT_STATE_MASK != GRANT_LIVE
            || record.identity() != identity
        {
            return false;
        }
        dirty.fetch_and(!(1 << (slot % 64)), Ordering::AcqRel);
        true
    }

    /// Host: snapshot the guest commits while holding the exact-MM guard.
    pub fn committed_words(
        &self,
        slot: usize,
        identity: FrameGrantResidencyIdentity,
    ) -> Option<[u64; 8]> {
        let record = self.slot(slot)?;
        let epoch = record.state.load(Ordering::Acquire);
        if epoch & GRANT_STATE_MASK != GRANT_LIVE || record.identity() != identity {
            return None;
        }
        let bits = core::array::from_fn(|i| record.committed[i].load(Ordering::Acquire));
        (record.state.load(Ordering::Acquire) == epoch).then_some(bits)
    }

    /// Host: retire this exact grant before unmapping or reusing its owner.
    pub fn retire(&self, slot: usize, identity: FrameGrantResidencyIdentity) -> bool {
        let Some(record) = self.slot(slot) else {
            return false;
        };
        let epoch = record.state.load(Ordering::Acquire);
        if epoch & GRANT_STATE_MASK != GRANT_LIVE || record.identity() != identity {
            return false;
        }
        if record
            .transfer_pins
            .compare_exchange(0, TRANSFER_PIN_RETIRED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        if self.retire_row(slot, epoch, Retired::Ends).is_none() {
            record.transfer_pins.store(0, Ordering::Release);
            return false;
        }
        true
    }

    /// Host: visit `[base, end)` of every live grant of `mm_key` that
    /// overlaps `[start, start + len)`: backing already prepared for this
    /// exact MM, which no second grant may cover. One pass over the table.
    pub fn live_spans_overlapping(
        &self,
        mm_key: u64,
        start: u64,
        len: u64,
        mut visit: impl FnMut(u64, u64),
    ) {
        let end = start.saturating_add(len);
        for record in self.slots() {
            let state = record.state.load(Ordering::Acquire);
            if state & GRANT_STATE_MASK != GRANT_LIVE {
                continue;
            }
            let identity = record.identity();
            let grant_end = identity.semantic_base.saturating_add(identity.len);
            if identity.mm_key == mm_key
                && identity.semantic_base < end
                && start < grant_end
                && record.state.load(Ordering::Acquire) == state
            {
                visit(identity.semantic_base, grant_end);
            }
        }
    }

    /// Revoke only replaced pages. Preserve the exact owner and committed
    /// bits of each outside fragment, under the caller's exact-MM editor.
    /// Republished fragments have fresh epochs: no captured pre-edit page
    /// token can authorize a replaced or recycled page. Index saturation
    /// declines fragment acceleration, as it does initial publication.
    /// Returns false if a grant-window lease prevents revocation. Earlier
    /// revocations remain valid; callers must not replace leaves on refusal.
    pub fn retire_overlapping(&self, mm_key: u64, start: u64, len: u64) -> bool {
        let end = start.saturating_add(len);
        if start >= end {
            return true;
        }
        for (slot, record) in self.slots().enumerate() {
            if record.state.load(Ordering::Acquire) & GRANT_STATE_MASK != GRANT_LIVE {
                continue;
            }
            let identity = record.identity();
            if identity.mm_key == mm_key
                && identity.semantic_base < end
                && start < identity.semantic_base.saturating_add(identity.len)
                && !self.retire_fragment(slot, identity, start, end)
            {
                return false;
            }
        }
        true
    }

    /// Close transfer admission for every live row the descriptor retirement
    /// will replace. No row or committed bit changes until [`commit`](FrameGrantResidencyRetirement::commit),
    /// and dropping the token restores the exact preclaim state.
    ///
    /// A row the range splits keeps its parts outside the range: `custody`
    /// says whether their slots are reserved here, so that the commit cannot
    /// lose one, or whether a part without a slot is declined.
    pub fn begin_retire_overlapping(
        &self,
        mm_key: u64,
        start: u64,
        len: u64,
        custody: SplitRowCustody,
    ) -> Result<FrameGrantResidencyRetirement<'_>, ResidencyRetirementRefusal> {
        let Some(end) = start.checked_add(len) else {
            return Err(ResidencyRetirementRefusal::InvalidRange);
        };
        if mm_key == 0 || start >= end {
            return Err(ResidencyRetirementRefusal::InvalidRange);
        }
        let leases = self.lease_release_point();
        let mut preclaim = ResidencyRetirementPreclaim {
            mm_key,
            start,
            end,
            lower: None,
            upper: None,
        };
        let (cut_start, cut_end) = Self::retirement_cut(start, end);
        let (mut below, mut above) = (None, None);
        for record in self.slots() {
            let state = record.state.load(Ordering::Acquire);
            if state & GRANT_STATE_MASK != GRANT_LIVE {
                continue;
            }
            let identity = record.identity();
            if identity.mm_key != mm_key
                || identity.semantic_base >= end
                || start >= identity.semantic_base.saturating_add(identity.len)
                || record.state.load(Ordering::Acquire) != state
            {
                continue;
            }
            let same = |record: &FrameGrantResidencyRecord| {
                record.state.load(Ordering::Acquire) == state && record.identity() == identity
            };
            let closed = record
                .transfer_pins
                .compare_exchange(
                    0,
                    TRANSFER_PIN_RETIRING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok();
            // Contention counts only against the generation this scan read:
            // a row retired and its slot reused in between is not one of
            // this retirement's rows.
            if !same(record) {
                if closed {
                    let _ = record.transfer_pins.compare_exchange(
                        TRANSFER_PIN_RETIRING,
                        0,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
                continue;
            }
            if !closed {
                self.cancel_retirement(preclaim);
                return Err(ResidencyRetirementRefusal::Leased(leases));
            }
            let base = identity.semantic_base;
            let grant_end = base + identity.len;
            if base < cut_start.min(grant_end) {
                below = Some((base, cut_start.min(grant_end) - base));
            }
            if cut_end.max(base) < grant_end {
                above = Some((cut_end.max(base), grant_end - cut_end.max(base)));
            }
        }
        for (upper, part) in [(false, below), (true, above)] {
            let Some((base, len)) = part else {
                continue;
            };
            let reserved = self.reserve_slot(mm_key, base, len);
            if reserved.is_none() && custody == SplitRowCustody::Reserved {
                self.cancel_retirement(preclaim);
                return Err(ResidencyRetirementRefusal::Capacity);
            }
            if upper {
                preclaim.upper = reserved;
            } else {
                preclaim.lower = reserved;
            }
        }
        Ok(FrameGrantResidencyRetirement {
            table: self.storage.rows().as_table(),
            preclaim: Some(preclaim),
        })
    }

    /// The page-aligned range a retirement of `[start, end)` removes.
    fn retirement_cut(start: u64, end: u64) -> (u64, u64) {
        (
            start & !(GRANT_PAGE_SIZE - 1),
            end.saturating_add(GRANT_PAGE_SIZE - 1) & !(GRANT_PAGE_SIZE - 1),
        )
    }

    fn cancel_retirement(&self, preclaim: ResidencyRetirementPreclaim) {
        let ResidencyRetirementPreclaim {
            mm_key,
            start,
            end,
            lower,
            upper,
        } = preclaim;
        for reservation in [lower, upper].into_iter().flatten() {
            self.release_reservation(reservation);
        }
        for record in self.slots() {
            let state = record.state.load(Ordering::Acquire);
            if state & GRANT_STATE_MASK != GRANT_LIVE {
                continue;
            }
            let identity = record.identity();
            if identity.mm_key == mm_key
                && identity.semantic_base < end
                && start < identity.semantic_base.saturating_add(identity.len)
                && record.state.load(Ordering::Acquire) == state
            {
                let _ = record.transfer_pins.compare_exchange(
                    TRANSFER_PIN_RETIRING,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
    }

    /// Commit a preclaim transferred via [`FrameGrantResidencyRetirement::into_preclaim`]
    /// on the same resolved view.
    #[must_use]
    pub fn commit_preclaimed_retirement(&self, preclaim: ResidencyRetirementPreclaim) -> bool {
        self.commit_retirement(preclaim)
    }

    /// Cancel a preclaim transferred via [`FrameGrantResidencyRetirement::into_preclaim`]
    /// on the same resolved view.
    pub fn cancel_preclaimed_retirement(&self, preclaim: ResidencyRetirementPreclaim) {
        self.cancel_retirement(preclaim);
    }

    fn commit_retirement(&self, preclaim: ResidencyRetirementPreclaim) -> bool {
        let ResidencyRetirementPreclaim {
            mm_key,
            start,
            end,
            mut lower,
            mut upper,
        } = preclaim;
        let mut committed = true;
        for (slot, record) in self.slots().enumerate() {
            let state = record.state.load(Ordering::Acquire);
            if state & GRANT_STATE_MASK != GRANT_LIVE {
                continue;
            }
            let identity = record.identity();
            // A part this commit published lies outside the range, so the
            // scan never revisits one.
            if identity.mm_key == mm_key
                && identity.semantic_base < end
                && start < identity.semantic_base.saturating_add(identity.len)
                && !self.retire_claimed_fragment(
                    slot, state, identity, start, end, &mut lower, &mut upper,
                )
            {
                committed = false;
                break;
            }
        }
        for reservation in [lower, upper].into_iter().flatten() {
            self.release_reservation(reservation);
        }
        committed
    }

    /// Revoke a small page-aligned span using bounded grant lookups instead
    /// of scanning the carrier's index. Intended for one COW compound.
    /// The exact-MM editor excludes concurrent leaf/publication changes.
    pub fn retire_small_span(&self, mm_key: u64, start: u64, len: u64) -> bool {
        if !start.is_multiple_of(GRANT_PAGE_SIZE)
            || !len.is_multiple_of(GRANT_PAGE_SIZE)
            || len > crate::COW_GRANT_SIZE
        {
            return false;
        }
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        for page in (start..end).step_by(GRANT_PAGE_SIZE as usize) {
            if let Some(found) = self.lookup_held(mm_key, page)
                && !self.retire_fragment(found.slot, found.identity, start, end)
            {
                return false;
            }
        }
        true
    }

    /// Retire one unclaimed row overlapping `[start, end)`: close it, then
    /// as [`Self::retire_claimed_fragment`]. False, changing nothing, when a
    /// lease holds it or it is no longer `identity`.
    fn retire_fragment(
        &self,
        slot: usize,
        identity: FrameGrantResidencyIdentity,
        start: u64,
        end: u64,
    ) -> bool {
        let Some(record) = self.slot(slot) else {
            return false;
        };
        let state = record.state.load(Ordering::Acquire);
        if state & GRANT_STATE_MASK != GRANT_LIVE || record.identity() != identity {
            return false;
        }
        if record
            .transfer_pins
            .compare_exchange(
                0,
                TRANSFER_PIN_RETIRING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        if record.state.load(Ordering::Acquire) != state || record.identity() != identity {
            let _ = record.transfer_pins.compare_exchange(
                TRANSFER_PIN_RETIRING,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return false;
        }
        self.retire_claimed_fragment(slot, state, identity, start, end, &mut None, &mut None)
    }

    /// Retire the closed row `identity` in `slot` (state `state`): publish
    /// its parts outside `[start, end)` with their committed bits, each into
    /// the slot its admission reserved, then retire the row. A part with no
    /// reserved slot (a [`SplitRowCustody::Declinable`] admission, or a
    /// retirement that took none) takes one now, or is declined.
    #[allow(clippy::too_many_arguments)]
    fn retire_claimed_fragment(
        &self,
        slot: usize,
        state: u64,
        identity: FrameGrantResidencyIdentity,
        start: u64,
        end: u64,
        lower: &mut Option<Reservation>,
        upper: &mut Option<Reservation>,
    ) -> bool {
        let Some(record) = self.slot(slot) else {
            return false;
        };
        if record.state.load(Ordering::Acquire) != state
            || record.identity() != identity
            || record.transfer_pins.load(Ordering::Acquire) != TRANSFER_PIN_RETIRING
        {
            return false;
        }
        let bits = core::array::from_fn(|index| record.committed[index].load(Ordering::Acquire));
        let base = identity.semantic_base;
        let grant_end = base + identity.len;
        let (cut_start, cut_end) = Self::retirement_cut(start, end);
        let mut retired = Retired::Ends;
        for (from, to, reserved) in [
            (base, cut_start.min(grant_end), lower),
            (cut_end.max(base), grant_end, upper),
        ] {
            if from >= to {
                continue;
            }
            if let Some(reservation) = reserved
                .take()
                .or_else(|| self.reserve_slot(identity.mm_key, from, to - from))
            {
                if !self.publish_part(reservation, identity, bits, from, to) {
                    return false;
                }
                retired = Retired::KeepsCustody;
            }
        }
        self.retire_row(slot, state, retired).is_some()
    }
}

/// `count` of `bits` from bit `shift` on, moved down to bit 0.
fn shifted_bits(bits: [u64; 8], shift: usize, count: usize) -> [u64; 8] {
    let mut words = [0u64; 8];
    for bit in 0..count {
        let old = shift + bit;
        if bits[old / 64] & (1 << (old % 64)) != 0 {
            words[bit / 64] |= 1 << (bit % 64);
        }
    }
    words
}

impl Default for FrameGrantResidencyTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    fn table() -> std::boxed::Box<FrameGrantResidencyTable> {
        let layout = std::alloc::Layout::new::<FrameGrantResidencyTable>();
        // SAFETY: allocation uses the table layout and is initialized before
        // the owning Box is constructed.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<FrameGrantResidencyTable>();
            assert!(!ptr.is_null());
            FrameGrantResidencyTable::init_in_place(ptr);
            std::boxed::Box::from_raw(ptr)
        }
    }

    fn identity() -> FrameGrantResidencyIdentity {
        FrameGrantResidencyIdentity {
            mm_key: 7,
            semantic_base: 0x10_0000,
            physical_ipa: 0x20_0000,
            len: 16 * GRANT_PAGE_SIZE,
            mapping_id: 11,
            frame_id: 12,
            owner_generation: 13,
            inventory_revision: 14,
        }
    }

    /// A table the overlap witness publishes into: every size class holds
    /// rows of another MM over the grant's whole span, so every class count
    /// admits every chain the grant consults and only the chain counters
    /// can skip one, and the grant's own MM holds a row in the bucket before
    /// the grant in class 0 and in class 9, so two chains really are walked.
    /// Returns the table and its live row count.
    fn populated_overlap_table() -> (std::boxed::Box<FrameGrantResidencyTable>, usize) {
        let table = table();
        let span = 0x40_0000..0x60_0000_u64;
        let mut rows = 0;
        for class in 0..=EL1_FRAME_GRANT_TARGET_SIZE
            .div_ceil(GRANT_PAGE_SIZE)
            .trailing_zeros()
        {
            let len = GRANT_PAGE_SIZE << class;
            for semantic_base in span.clone().step_by(len as usize) {
                let row = FrameGrantResidencyIdentity {
                    mm_key: 0x100 + u64::from(class),
                    semantic_base,
                    physical_ipa: 0x1_0000_0000 + semantic_base,
                    len,
                    ..identity()
                };
                assert!(table.try_publish(row).is_ok(), "{row:?}");
                rows += 1;
            }
        }
        for (semantic_base, pages) in [(0x3f_f000, 1), (0x20_0000, 300)] {
            let row = FrameGrantResidencyIdentity {
                semantic_base,
                physical_ipa: 0x2_0000_0000 + semantic_base,
                len: pages * GRANT_PAGE_SIZE,
                ..identity()
            };
            assert!(table.try_publish(row).is_ok(), "{row:?}");
            rows += 1;
        }
        (table, rows)
    }

    /// A full grant is one admission, so overlap validation must not rescan
    /// every size class for each of its 512 pages: the chains it consults
    /// stay within two per covered page plus a constant. And on a populated
    /// table the segment index must skip the chains that hold none of the
    /// grant's MM's rows: the candidates it walks stay within a small bound,
    /// where walking every consulted chain inspects at least one candidate
    /// each. Count both through production `try_publish`; the hook only
    /// observes.
    #[test]
    fn full_grant_publication_has_bounded_overlap_work() {
        use std::{cell::Cell, rc::Rc};

        for pages in [1, 16, 512] {
            let (table, rows) = populated_overlap_table();
            assert_eq!(rows, 1025);
            let grant = FrameGrantResidencyIdentity {
                semantic_base: 0x40_0000,
                physical_ipa: 0x80_0000,
                len: pages * GRANT_PAGE_SIZE,
                ..identity()
            };
            let probes = Rc::new(Cell::new(0_usize));
            let chains = Rc::new(Cell::new(0_usize));
            let (observed, observed_chain) = (Rc::clone(&probes), Rc::clone(&chains));
            let slot = pause::with(
                move |point| match point {
                    Point::Probe { .. } => observed.set(observed.get() + 1),
                    Point::Chain { .. } => observed_chain.set(observed_chain.get() + 1),
                    _ => {}
                },
                || table.try_publish(grant),
            );
            assert!(slot.is_ok());
            std::eprintln!(
                "{pages} page grant: {} chains consulted, {} candidates walked",
                chains.get(),
                probes.get()
            );
            assert!(
                chains.get() <= 2 * pages as usize + 32,
                "{pages} page grant's overlap validation consulted {} chains",
                chains.get()
            );
            // Its own MM's two neighbour rows' chains are walked.
            assert!(probes.get() >= 2, "overlap work bypassed the measured scan");
            assert!(
                probes.get() <= pages as usize / 8 + 12,
                "{pages} page grant's overlap validation walked {} candidates of {} chains",
                probes.get(),
                chains.get()
            );
            for address in [
                grant.semantic_base,
                grant.semantic_base + grant.len - GRANT_PAGE_SIZE,
            ] {
                assert_eq!(table.lookup(grant.mm_key, address).unwrap().identity, grant);
            }
            let overlap = FrameGrantResidencyIdentity {
                semantic_base: grant.semantic_base + grant.len - GRANT_PAGE_SIZE,
                physical_ipa: 0x100_0000,
                len: GRANT_PAGE_SIZE,
                ..grant
            };
            assert_eq!(
                table.try_publish(overlap),
                Err(FrameGrantResidencyRefusal::Overlap)
            );
            let adjacent = FrameGrantResidencyIdentity {
                semantic_base: grant.semantic_base + grant.len,
                ..overlap
            };
            assert!(table.try_publish(adjacent).is_ok());

            let blocked = self::table();
            assert!(blocked.try_publish(overlap).is_ok());
            assert_eq!(
                blocked.try_publish(grant),
                Err(FrameGrantResidencyRefusal::Overlap),
                "the grant must see a one-page row at its final page"
            );
            if pages == 16 {
                let preceding = self::table();
                let span = FrameGrantResidencyIdentity {
                    semantic_base: grant.semantic_base + 3 * GRANT_PAGE_SIZE,
                    len: 2 * GRANT_PAGE_SIZE,
                    ..grant
                };
                assert!(preceding.try_publish(span).is_ok());
                let shifted = FrameGrantResidencyIdentity {
                    semantic_base: grant.semantic_base + 4 * GRANT_PAGE_SIZE,
                    ..grant
                };
                assert_ne!(
                    span.semantic_base / (2 * GRANT_PAGE_SIZE),
                    shifted.semantic_base / (2 * GRANT_PAGE_SIZE),
                    "the overlap must cross a class-one bucket boundary"
                );
                assert_eq!(
                    preceding.try_publish(shifted),
                    Err(FrameGrantResidencyRefusal::Overlap),
                    "a row from the preceding class bucket spans into the grant"
                );
            }
        }
    }

    #[test]
    fn full_residency_preserves_live_rows_and_reuses_retired_slots() {
        let table = table();
        let first = FrameGrantResidencyIdentity {
            semantic_base: 0x1000_0000,
            len: GRANT_PAGE_SIZE,
            ..identity()
        };
        let at = |index: usize| FrameGrantResidencyIdentity {
            semantic_base: first.semantic_base + index as u64 * GRANT_PAGE_SIZE,
            physical_ipa: first.physical_ipa + index as u64 * GRANT_PAGE_SIZE,
            ..first
        };
        for index in 0..FRAME_GRANT_RESIDENCY_SLOTS {
            let identity = at(index);
            table.try_publish(identity).unwrap();
            assert!(
                table.record_commit(
                    table
                        .lookup(identity.mm_key, identity.semantic_base)
                        .unwrap()
                )
            );
        }
        let wider = FrameGrantResidencyIdentity {
            len: 2 * GRANT_PAGE_SIZE,
            ..first
        };
        assert_eq!(
            table.try_publish(wider),
            Err(FrameGrantResidencyRefusal::Overlap)
        );
        let next = at(FRAME_GRANT_RESIDENCY_SLOTS);
        assert_eq!(
            table.try_publish(next),
            Err(FrameGrantResidencyRefusal::Capacity)
        );

        // These addresses hash to the same probe chain. Retiring the first
        // exact row makes its slot available to the next request.
        let stale = table.lookup(first.mm_key, first.semantic_base).unwrap();
        let retirement = table
            .begin_retire_overlapping(
                first.mm_key,
                first.semantic_base,
                first.len,
                SplitRowCustody::Reserved,
            )
            .unwrap();
        assert!(retirement.commit());
        assert_eq!(table.try_publish(next), Ok(stale.slot));
        assert!(!table.record_commit(stale));
        assert!(table.is_guest_committed(first.mm_key, first.semantic_base + GRANT_PAGE_SIZE));
        assert!(!table.is_guest_committed(next.mm_key, next.semantic_base));
    }

    /// #2813: a retirement that splits a row never loses the parts outside
    /// the retired range. A hole in the middle of a 16-page row needs two
    /// slots (the old row keeps its own until the commit) and the table has
    /// none: the admission refuses with `Capacity` and changes nothing. With
    /// room, the same retirement publishes both parts with their committed
    /// bits, and a dropped admission returns its reserved slots.
    #[test]
    fn retirement_reserves_a_split_rows_parts_or_changes_nothing() {
        let table = table();
        let row = identity();
        let pages = row.len / GRANT_PAGE_SIZE;
        table.publish(row).unwrap();
        for page in 0..pages {
            let page = table
                .lookup(row.mm_key, row.semantic_base + page * GRANT_PAGE_SIZE)
                .unwrap();
            assert!(table.record_commit(page));
        }
        // Every other slot holds a one-page row of the same MM.
        const FILLER_BASE: u64 = 0x1_0000_0000;
        for index in 0..64 * table.slot_capacity() as u64 {
            if table.observed_slots_used() == table.slot_capacity() {
                break;
            }
            let _ = table.publish(FrameGrantResidencyIdentity {
                semantic_base: FILLER_BASE + index * GRANT_PAGE_SIZE,
                physical_ipa: 0x00a0_0000_0000 + index * GRANT_PAGE_SIZE,
                len: GRANT_PAGE_SIZE,
                ..row
            });
        }
        assert_eq!(table.observed_slots_used(), table.slot_capacity());

        let hole = row.semantic_base + 4 * GRANT_PAGE_SIZE;
        let hole_len = 4 * GRANT_PAGE_SIZE;
        assert_eq!(
            table
                .begin_retire_overlapping(row.mm_key, hole, hole_len, SplitRowCustody::Reserved)
                .err(),
            Some(ResidencyRetirementRefusal::Capacity)
        );
        for page in 0..pages {
            assert!(
                table.is_guest_committed(row.mm_key, row.semantic_base + page * GRANT_PAGE_SIZE),
                "page {page} lost its row to a refused retirement"
            );
        }
        let whole = table.lookup(row.mm_key, row.semantic_base).unwrap();
        assert_eq!(whole.identity, row);
        assert!(table.pin_transfer(whole).is_some(), "admission reopened");
        assert_eq!(table.observed_slots_used(), table.slot_capacity());

        // Room: every filler retires. An admission that is dropped changes
        // nothing and keeps no slot.
        assert!(table.retire_overlapping(row.mm_key, FILLER_BASE, 1 << 40));
        let used = table.observed_slots_used();
        drop(
            table
                .begin_retire_overlapping(row.mm_key, hole, hole_len, SplitRowCustody::Reserved)
                .unwrap(),
        );
        assert_eq!(table.observed_slots_used(), used);
        assert_eq!(table.lookup(row.mm_key, hole).unwrap().identity, row);

        let retirement = table
            .begin_retire_overlapping(row.mm_key, hole, hole_len, SplitRowCustody::Reserved)
            .unwrap();
        assert!(retirement.commit());
        for page in 0..pages {
            let va = row.semantic_base + page * GRANT_PAGE_SIZE;
            if (4..8).contains(&page) {
                assert!(
                    table.lookup(row.mm_key, va).is_none(),
                    "page {page} retired"
                );
                continue;
            }
            let part = table.lookup(row.mm_key, va).unwrap();
            assert_eq!(part.expected_ipa, row.physical_ipa + page * GRANT_PAGE_SIZE);
            assert!(table.is_guest_committed(row.mm_key, va), "page {page}");
        }
        assert_eq!(table.observed_slots_used(), used + 1, "one row became two");
    }

    #[test]
    fn retirement_preclaim_refuses_pins_and_rolls_back_or_commits_whole() {
        let table = table();
        let identity = identity();
        assert!(table.publish(identity).is_some());
        let page = table
            .lookup(
                identity.mm_key,
                identity.semantic_base + 2 * GRANT_PAGE_SIZE,
            )
            .unwrap();
        let pin = table.pin_transfer(page).unwrap();
        assert!(
            table
                .begin_retire_overlapping(
                    identity.mm_key,
                    identity.semantic_base + GRANT_PAGE_SIZE,
                    2 * GRANT_PAGE_SIZE,
                    SplitRowCustody::Reserved,
                )
                .err()
                .is_some_and(|refusal| matches!(refusal, ResidencyRetirementRefusal::Leased(_))),
            "a live transfer must refuse before descriptor retirement"
        );
        drop(pin);

        let retirement = table
            .begin_retire_overlapping(
                identity.mm_key,
                identity.semantic_base + GRANT_PAGE_SIZE,
                2 * GRANT_PAGE_SIZE,
                SplitRowCustody::Reserved,
            )
            .unwrap();
        assert!(
            table.pin_transfer(page).is_none(),
            "preclaim closes admission"
        );
        drop(retirement);
        assert!(
            table.pin_transfer(page).is_some(),
            "dropping an uncommitted claim restores the row"
        );

        let retirement = table
            .begin_retire_overlapping(
                identity.mm_key,
                identity.semantic_base + GRANT_PAGE_SIZE,
                2 * GRANT_PAGE_SIZE,
                SplitRowCustody::Reserved,
            )
            .unwrap();
        assert!(retirement.commit());
        assert!(
            table
                .lookup(identity.mm_key, identity.semantic_base)
                .is_some(),
            "prefix survives"
        );
        assert!(
            table
                .lookup(identity.mm_key, identity.semantic_base + GRANT_PAGE_SIZE)
                .is_none(),
            "replaced pages are revoked"
        );
        assert!(
            table
                .lookup(
                    identity.mm_key,
                    identity.semantic_base + 3 * GRANT_PAGE_SIZE
                )
                .is_some(),
            "suffix survives"
        );
    }

    #[test]
    fn extension_slots_share_lookup_dirty_ack_and_retirement() {
        let bootstrap = table();
        let extension = table();
        let aliases = [ResolvedResidencySegment {
            table: &bootstrap,
            index: 0,
            segment: &extension.storage.bootstrap,
        }];
        let view = ResidencyRows {
            bootstrap: &bootstrap.storage.bootstrap,
            directory: &bootstrap.storage.directory,
            extensions: ResidencyExtensions::Aliases(&aliases),
        }
        .as_table();
        let first = identity();
        for page in 0..=FRAME_GRANT_RESIDENCY_SLOTS {
            let offset = page as u64 * GRANT_PAGE_SIZE;
            let row = FrameGrantResidencyIdentity {
                semantic_base: first.semantic_base + offset,
                physical_ipa: first.physical_ipa + offset,
                len: GRANT_PAGE_SIZE,
                ..first
            };
            let slot = view.try_publish(row).expect("space in either segment");
            let selected = view
                .lookup(row.mm_key, row.semantic_base)
                .expect("published");
            assert_eq!(selected.slot, slot);
            // The newest segment fills first; the last row spills back.
            assert_eq!(
                slot < FRAME_GRANT_RESIDENCY_SLOTS,
                page == FRAME_GRANT_RESIDENCY_SLOTS
            );
            assert!(view.record_commit(selected));
        }
        let mut count = 0;
        let _: core::ops::ControlFlow<()> =
            view.for_each_dirty_mm(first.mm_key, |slot, row, bits| {
                count += 1;
                assert_eq!(bits[0], 1);
                assert!(view.ack_dirty(slot, row));
                core::ops::ControlFlow::Continue(())
            });
        assert_eq!(count, FRAME_GRANT_RESIDENCY_SLOTS + 1);
        let last_va = first.semantic_base + FRAME_GRANT_RESIDENCY_SLOTS as u64 * GRANT_PAGE_SIZE;
        let last = view.lookup(first.mm_key, last_va).expect("extension row");
        let pin = view.pin_transfer(last).expect("exact extension pin");
        let len = (FRAME_GRANT_RESIDENCY_SLOTS + 1) as u64 * GRANT_PAGE_SIZE;
        assert!(
            view.begin_retire_overlapping(
                first.mm_key,
                first.semantic_base,
                len,
                SplitRowCustody::Reserved
            )
            .is_err()
        );
        drop(pin);
        assert!(
            view.begin_retire_overlapping(
                first.mm_key,
                first.semantic_base,
                len,
                SplitRowCustody::Reserved
            )
            .expect("pins released across both segments")
            .commit()
        );
        assert_eq!(view.observed_slots_used(), 0);
        assert!(view.pin_transfer(last).is_none());
    }

    /// Work per COW fault, counted through the pause points: chain counters
    /// read (a class count admitted the chain), chain candidates and claim
    /// probes.
    #[derive(Clone, Copy, Debug, Default)]
    struct FaultWork {
        indexed: usize,
        probes: usize,
        claims: usize,
    }

    /// A fork child's COW faults, one page at a time, through production
    /// `begin_replacement` and `lookup`: the child's 2 MiB grants are
    /// re-split into one-page rows, as the carrier's COW supply does. A
    /// capacity refusal adds one segment and retries, as the carrier's
    /// growth does, until the table holds `segments` segments. Returns the
    /// mean work of the last 512 faults, when the table is largest.
    fn cow_fault_work(segments: usize) -> FaultWork {
        use std::{cell::Cell, rc::Rc};

        const CHILD: u64 = 0x51;
        const PARENT: u64 = 0x52;
        let tables: std::vec::Vec<_> = (0..segments).map(|_| table()).collect();
        let aliases: std::vec::Vec<_> = tables[1..]
            .iter()
            .enumerate()
            .map(|(index, extension)| ResolvedResidencySegment {
                table: &tables[0],
                index,
                segment: &extension.storage.bootstrap,
            })
            .collect();
        let grown = Cell::new(0_usize);
        let view = || {
            ResidencyRows {
                bootstrap: &tables[0].storage.bootstrap,
                directory: &tables[0].storage.directory,
                extensions: ResidencyExtensions::Aliases(&aliases[..grown.get()]),
            }
            .as_table()
        };
        let grow = || {
            assert!(grown.get() < aliases.len(), "table outgrew the witness");
            grown.set(grown.get() + 1);
        };
        let base = 0x4000_0000_u64;
        let pages = (segments - 1) * FRAME_GRANT_RESIDENCY_SLOTS + 512;
        for grant in 0..pages.div_ceil(512) as u64 {
            for mm_key in [PARENT, CHILD] {
                let row = FrameGrantResidencyIdentity {
                    mm_key,
                    semantic_base: base + grant * EL1_FRAME_GRANT_TARGET_SIZE,
                    physical_ipa: 0x1_0000_0000 + grant * EL1_FRAME_GRANT_TARGET_SIZE,
                    len: EL1_FRAME_GRANT_TARGET_SIZE,
                    mapping_id: 3,
                    frame_id: 4,
                    owner_generation: 5,
                    inventory_revision: 6,
                };
                while view().try_publish(row) == Err(FrameGrantResidencyRefusal::Capacity) {
                    grow();
                }
            }
        }
        let work = Rc::new(Cell::new(FaultWork::default()));
        let observed = Rc::clone(&work);
        let mut last = FaultWork::default();
        pause::with(
            move |point| {
                let mut now = observed.get();
                match point {
                    Point::Indexed { .. } => now.indexed += 1,
                    Point::Probe { .. } => now.probes += 1,
                    Point::Claim => now.claims += 1,
                    _ => {}
                }
                observed.set(now);
            },
            || {
                for page in 0..pages as u64 {
                    if page as usize == pages - 512 {
                        work.set(FaultWork::default());
                    }
                    let va = base + page * GRANT_PAGE_SIZE;
                    let copy = FrameGrantResidencyIdentity {
                        mm_key: CHILD,
                        semantic_base: va,
                        physical_ipa: 0x8_0000_0000 + page * GRANT_PAGE_SIZE,
                        len: GRANT_PAGE_SIZE,
                        mapping_id: 3,
                        frame_id: 100 + page,
                        owner_generation: 5,
                        inventory_revision: 7,
                    };
                    let replaced = loop {
                        match view().begin_replacement(copy) {
                            Ok(replacement) => break replacement.commit(),
                            Err(ResidencyReplacementRefusal::Capacity) => grow(),
                            Err(refusal) => panic!("COW replacement refused: {refusal:?}"),
                        }
                    };
                    assert!(replaced, "COW replacement committed");
                    let view = view();
                    assert_eq!(view.lookup(CHILD, va).expect("COW row").identity, copy);
                    assert!(view.lookup(PARENT, va).is_some(), "parent row kept");
                }
                last = work.get();
            },
        );
        assert_eq!(grown.get() + 1, segments, "the rows filled every segment");
        FaultWork {
            indexed: last.indexed / 512,
            probes: last.probes / 512,
            claims: last.claims / 512,
        }
    }

    /// #3855: a fork child's COW faults cost bounded work per fault however
    /// many rows the table holds, so the child's whole cost grows linearly
    /// with its COW pages. Before, every chain walk visited every segment
    /// (up to 64 candidates per class and bucket) and every claim walked
    /// every full older segment first: the work per fault grew with the
    /// segment count, and the child's cost with the square of its pages.
    /// Bound, per fault at 9 segments (33,280 COW rows), the table's
    /// largest in the fault's mean: claim probes stay within one chain
    /// window (64) as at 2 segments, chain candidates within four windows
    /// (256), about one false-positive walk per lookup, never a walk per
    /// segment, and chain counters read within two windows (128). What
    /// still grows with the segment count is one class count per segment
    /// and class a lookup tries, the same few words on every lookup.
    #[test]
    fn cow_fault_work_stays_bounded_as_residency_rows_grow() {
        let small = cow_fault_work(2);
        let large = cow_fault_work(9);
        std::eprintln!("#3855 mean work per COW fault: 2 segments {small:?}, 9 segments {large:?}");
        assert!(small.claims <= GRANT_PROBES, "{small:?}");
        assert!(large.claims <= GRANT_PROBES, "{large:?}");
        assert!(large.probes <= 4 * GRANT_PROBES, "{large:?}");
        assert!(large.indexed <= 2 * GRANT_PROBES, "{large:?}");
    }

    /// The index's 4-bit chain counters saturate at 15 and stay there
    /// (#3855): a 16th row on one counter neither wraps it to zero nor
    /// carries into the next counter of its word, and retiring rows from a
    /// saturated counter never takes it down, so the rows still live on it
    /// are never skipped. Drives production `try_publish`, `retire`,
    /// `lookup` and `is_guest_committed` on 16 rows whose chains share one
    /// counter, plus one row on the next counter of the same word.
    #[test]
    fn saturated_chain_counter_never_wraps_and_never_undercounts() {
        const MM: u64 = 0x77;
        let page_row = |semantic_base: u64| FrameGrantResidencyIdentity {
            mm_key: MM,
            semantic_base,
            physical_ipa: 0x3_0000_0000 + semantic_base,
            len: GRANT_PAGE_SIZE,
            ..identity()
        };
        let chain = |row: &FrameGrantResidencyIdentity| {
            ChainKey::of_row(row.mm_key, row.semantic_base, row.len)
        };
        // Rows whose chains share the first row's counter, and one on the
        // counter above it in the same word, where a wrap would carry.
        let pages = (0..).map(|page| page_row(0x1000_0000 + page * GRANT_PAGE_SIZE));
        let (word, shift) = pages
            .clone()
            .map(|row| chain(&row).index_position())
            .find(|&(_, shift)| shift < 64 - SEGMENT_INDEX_COUNTER_BITS)
            .expect("a counter below its word's top");
        let mut colliding = std::vec::Vec::new();
        let mut neighbour = None;
        for row in pages {
            let position = chain(&row).index_position();
            if position == (word, shift) {
                colliding.push(row);
            } else if neighbour.is_none() && position == (word, shift + SEGMENT_INDEX_COUNTER_BITS)
            {
                neighbour = Some(row);
            }
            if colliding.len() == SEGMENT_INDEX_SATURATED as usize + 1 && neighbour.is_some() {
                break;
            }
        }
        let neighbour = neighbour.expect("a row on the next counter");
        assert!(colliding.iter().all(|row| chain(row) != chain(&neighbour)));

        let table = table();
        let segment = SegmentIndex(&table.storage.bootstrap);
        let counter = |shift: u32| {
            (segment.0.slots[word].index.load(Ordering::Acquire) >> shift) & SEGMENT_INDEX_SATURATED
        };
        let class_rows = || segment.class_rows(0).load(Ordering::Acquire);
        let neighbour_slot = table.try_publish(neighbour).expect("neighbour published");
        assert_eq!(counter(shift + SEGMENT_INDEX_COUNTER_BITS), 1);
        let mut slots = std::vec::Vec::new();
        for (count, row) in colliding.iter().enumerate() {
            slots.push(table.try_publish(*row).expect("colliding row published"));
            assert_eq!(
                counter(shift),
                (count as u64 + 1).min(SEGMENT_INDEX_SATURATED),
                "row {count} on the counter"
            );
            assert_eq!(
                counter(shift + SEGMENT_INDEX_COUNTER_BITS),
                1,
                "row {count} carried into the next counter"
            );
        }
        assert_eq!(class_rows(), 17);
        let last = *colliding.last().expect("16 rows");
        let page = table.lookup(MM, last.semantic_base).expect("last row live");
        assert!(table.record_commit(page));

        // Retire 15 of the 16: the saturated counter keeps its count, so
        // the 16th row is still found.
        for (row, slot) in colliding.iter().zip(&slots).take(colliding.len() - 1) {
            assert!(table.retire(*slot, *row));
            assert_eq!(counter(shift), SEGMENT_INDEX_SATURATED);
            assert!(table.lookup(MM, row.semantic_base).is_none());
            assert_eq!(
                table
                    .lookup(MM, last.semantic_base)
                    .map(|page| page.identity),
                Some(last),
                "a saturated counter undercounted the last live row"
            );
            assert!(table.is_guest_committed(MM, last.semantic_base));
        }
        assert_eq!(counter(shift + SEGMENT_INDEX_COUNTER_BITS), 1);
        assert_eq!(class_rows(), 2);

        // The last row retires; the counter stays conservative (saturated,
        // a false positive) while the class counts stay exact.
        assert!(table.retire(*slots.last().expect("16 slots"), last));
        assert_eq!(counter(shift), SEGMENT_INDEX_SATURATED);
        assert!(table.lookup(MM, last.semantic_base).is_none());
        assert!(!table.is_guest_committed(MM, last.semantic_base));
        assert_eq!(
            table
                .lookup(MM, neighbour.semantic_base)
                .map(|page| page.identity),
            Some(neighbour)
        );
        assert!(table.retire(neighbour_slot, neighbour));
        assert_eq!(counter(shift + SEGMENT_INDEX_COUNTER_BITS), 0);
        assert_eq!(class_rows(), 0);
    }

    #[test]
    fn allocator_refusal_preserves_rows_and_the_same_growth_can_succeed() {
        use core::cell::{Cell, RefCell};

        struct TestAllocator {
            refuse: Cell<bool>,
            allocations: RefCell<std::vec::Vec<(*mut u8, Layout)>>,
        }
        impl Drop for TestAllocator {
            fn drop(&mut self) {
                for (address, layout) in self.allocations.get_mut().drain(..) {
                    // SAFETY: all table views have been dropped. The test
                    // allocator owns each exact address and allocation layout.
                    unsafe { std::alloc::dealloc(address, layout) };
                }
            }
        }
        // SAFETY: each allocation is retained through test teardown and has
        // an exact enclosing extent receipt.
        unsafe impl ReservationMetadataAllocator for TestAllocator {
            fn allocate_with_extent(
                &self,
                layout: Layout,
            ) -> Result<(*mut u8, ExtentGrantReceipt), crate::MetadataMiss> {
                if self.refuse.replace(false) {
                    return Err(crate::MetadataMiss::Exhausted);
                }
                // SAFETY: layout is for a nonempty, aligned residency segment.
                let ptr = unsafe { std::alloc::alloc(layout) };
                if ptr.is_null() {
                    return Err(crate::MetadataMiss::Exhausted);
                }
                self.allocations.borrow_mut().push((ptr, layout));
                Ok((
                    ptr,
                    ExtentGrantReceipt {
                        base_va: ptr as u64,
                        size: layout.size(),
                        token: 1,
                    },
                ))
            }

            fn deallocate(&self, ptr: *mut u8, layout: Layout) {
                let mut allocations = self.allocations.borrow_mut();
                let index = allocations
                    .iter()
                    .position(|entry| *entry == (ptr, layout))
                    .unwrap();
                allocations.swap_remove(index);
                // SAFETY: the directory declined the allocation, and the
                // stored entry proves this allocator retained the same layout.
                unsafe { std::alloc::dealloc(ptr, layout) };
            }
        }

        let allocator = TestAllocator {
            refuse: Cell::new(true),
            allocations: RefCell::new(std::vec::Vec::new()),
        };
        let table = table();
        let first = identity();
        for page in 0..FRAME_GRANT_RESIDENCY_SLOTS {
            let offset = page as u64 * GRANT_PAGE_SIZE;
            let row = FrameGrantResidencyIdentity {
                semantic_base: first.semantic_base + offset,
                physical_ipa: first.physical_ipa + offset,
                len: GRANT_PAGE_SIZE,
                ..first
            };
            assert!(table.publish(row).is_some());
        }
        let offset = FRAME_GRANT_RESIDENCY_SLOTS as u64 * GRANT_PAGE_SIZE;
        let pending = FrameGrantResidencyIdentity {
            semantic_base: first.semantic_base + offset,
            physical_ipa: first.physical_ipa + offset,
            len: GRANT_PAGE_SIZE,
            ..first
        };
        assert_eq!(
            table.try_publish(pending),
            Err(FrameGrantResidencyRefusal::Capacity)
        );
        struct Wakes(Cell<usize>);
        impl crate::MetadataWaiters for Wakes {
            fn wake_metadata_waiters(&self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let wakes = Wakes(Cell::new(0));
        let observed = table.extension_count();
        assert_eq!(
            table.grow(&allocator, observed, &wakes),
            Err(ResidencyGrowthRefusal::Metadata(
                crate::MetadataMiss::Exhausted
            ))
        );
        assert_eq!(table.extension_count(), observed);
        assert_eq!(table.observed_slots_used(), FRAME_GRANT_RESIDENCY_SLOTS);
        assert_eq!(wakes.0.get(), 0);

        // #3085: a held append window is "not now", never waited out: the
        // allocation goes back, and only the holder's close wakes waiters.
        // The holder holds the production window guard; its drop is the
        // holder's real close, and it wakes the waiters the refused grower
        // parked on.
        let parked = Wakes(Cell::new(0));
        let holder =
            crate::MetadataPublicationWindow::open(&table.storage.directory.publishing, &parked)
                .unwrap();
        assert_eq!(
            table.grow(&allocator, observed, &wakes),
            Err(ResidencyGrowthRefusal::Publishing)
        );
        assert_eq!(table.extension_count(), observed);
        assert!(allocator.allocations.borrow().is_empty());
        assert_eq!(wakes.0.get(), 0);
        assert_eq!(parked.0.get(), 0);
        drop(holder);
        assert_eq!(
            parked.0.get(),
            1,
            "the holder's close woke the parked grower"
        );
        assert_eq!(
            table.storage.directory.publishing.load(Ordering::Acquire),
            0
        );

        assert_eq!(table.grow(&allocator, observed, &wakes), Ok(()));
        assert_eq!(wakes.0.get(), 1);
        assert_eq!(table.grow(&allocator, observed, &wakes), Ok(()));
        assert_eq!(table.extension_count(), observed + 1);
        assert_eq!(allocator.allocations.borrow().len(), 1);
        // SAFETY: the test allocator returned the same address used by the
        // guest view and retains its allocations through the last borrow.
        let view = unsafe { table.guest_view() };
        let slot = view
            .try_publish(pending)
            .expect("pending row fits the new segment");
        assert!(slot >= FRAME_GRANT_RESIDENCY_SLOTS);
        assert_eq!(
            view.lookup(pending.mm_key, pending.semantic_base)
                .unwrap()
                .slot,
            slot
        );

        // The host identifies the same allocator grant and must supply its
        // retained pin before it can acknowledge or retire this row.
        struct Pin(MetadataExtent);
        // SAFETY: TestAllocator retains the published extent throughout the
        // local pin and view. This fixture's two venues use the same mapping.
        unsafe impl PinnedMetadataExtent for Pin {
            fn extent(&self) -> MetadataExtent {
                self.0
            }
            fn host_base(&self) -> core::ptr::NonNull<u8> {
                core::ptr::NonNull::new(self.0.base() as *mut u8).unwrap()
            }
        }
        let location = table.extension_location(0).unwrap();
        let extent = location.extent;
        let pin =
            Pin(MetadataExtent::new(extent.base_va, extent.size as u64, extent.token).unwrap());
        let stale =
            Pin(MetadataExtent::new(extent.base_va, extent.size as u64, extent.token + 1).unwrap());
        // SAFETY: both pins use the exact test carrier's allocator venue.
        assert!(unsafe { table.resolve_extension(0, &stale) }.is_none());
        assert!(table.resolved_view(&[]).is_none());
        // SAFETY: pin uses the exact test carrier's allocator venue.
        let aliases = [unsafe { table.resolve_extension(0, &pin) }.unwrap()];
        let host = table.resolved_view(&aliases).unwrap();
        let epoch_before = table.retirement_epoch();
        assert!(host.retire(slot, pending));
        assert_eq!(table.retirement_epoch(), epoch_before + 1);
        assert!(view.lookup(pending.mm_key, pending.semantic_base).is_none());

        // ResolvedResidencyTable caches dynamic pins across refreshes and
        // retires rows across both bootstrap and dynamic segments.
        struct Resolver {
            expected: MetadataExtent,
            pin_calls: Cell<usize>,
        }
        impl MetadataExtentResolver for Resolver {
            type Pin = Pin;
            fn pin(&self, extent: MetadataExtent) -> Result<Pin, MetadataResolutionError> {
                self.pin_calls.set(self.pin_calls.get() + 1);
                if extent != self.expected {
                    return Err(MetadataResolutionError::InvalidExtent);
                }
                Ok(Pin(extent))
            }
        }
        let resolver = Resolver {
            expected: MetadataExtent::new(extent.base_va, extent.size as u64, extent.token)
                .unwrap(),
            pin_calls: Cell::new(0),
        };
        let mut resolved = std::boxed::Box::new(ResolvedResidencyTable::new());
        // SAFETY: table and resolver belong to this fixture for the whole test.
        unsafe { resolved.refresh(&table, &resolver, None).unwrap() };
        assert_eq!(resolved.extension_count(), 1);
        assert_eq!(resolver.pin_calls.get(), 1);
        // Unchanged generation performs zero re-pinning.
        unsafe { resolved.refresh(&table, &resolver, None).unwrap() };
        assert_eq!(resolver.pin_calls.get(), 1);
        let host_view = resolved.view().unwrap();
        let second_slot = view.try_publish(pending).expect("re-publish in extension");
        assert!(second_slot >= FRAME_GRANT_RESIDENCY_SLOTS);
        assert_eq!(
            host_view.observed_slots_used(),
            FRAME_GRANT_RESIDENCY_SLOTS + 1
        );
        let total_len = (FRAME_GRANT_RESIDENCY_SLOTS + 1) as u64 * GRANT_PAGE_SIZE;
        let epoch_before_bulk = host_view.retirement_epoch();
        assert!(
            host_view
                .begin_retire_overlapping(
                    first.mm_key,
                    first.semantic_base,
                    total_len,
                    SplitRowCustody::Reserved
                )
                .expect("retire across bootstrap and dynamic segments")
                .commit()
        );
        assert_eq!(host_view.observed_slots_used(), 0);
        assert_eq!(
            host_view.retirement_epoch(),
            epoch_before_bulk + (FRAME_GRANT_RESIDENCY_SLOTS + 1) as u64
        );
    }

    #[test]
    fn constructors_have_identical_wire_bytes_and_frozen_arm_layout() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(compare_constructors)
            .expect("spawn layout test")
            .join()
            .expect("compare constructors");
    }

    fn compare_constructors() {
        assert_eq!(core::mem::size_of::<FrameGrantResidencyRecord>(), 192);
        assert_eq!(core::mem::align_of::<FrameGrantResidencyRecord>(), 64);
        assert_eq!(FrameGrantResidencyRecord::COMMITTED_OFFSET, 72);
        assert_eq!(FrameGrantResidencyRecord::TRANSFER_PINS_OFFSET, 136);
        // The segment index lives in the record's former tail padding.
        assert_eq!(core::mem::offset_of!(FrameGrantResidencyRecord, index), 144);
        assert_eq!(
            core::mem::offset_of!(FrameGrantResidencyRecord, class_rows),
            152
        );
        assert_eq!(FrameGrantResidencyRecord::INDEX_OFFSET, 144);
        assert_eq!(FrameGrantResidencyRecord::CLASS_ROWS_OFFSET, 152);
        assert_eq!(SEGMENT_INDEX_CLASSES, 10);
        assert_eq!(core::mem::size_of::<FrameGrantResidencyTable>(), 795_200);
        assert_eq!(core::mem::align_of::<FrameGrantResidencyTable>(), 64);

        let layout = std::alloc::Layout::new::<FrameGrantResidencyTable>();
        // SAFETY: both allocations use the table layout, are checked for null,
        // initialized before reading, and deallocated using that same layout.
        unsafe {
            let ordinary = std::alloc::alloc(layout).cast::<FrameGrantResidencyTable>();
            let inplace = std::alloc::alloc(layout).cast::<FrameGrantResidencyTable>();
            assert!(!ordinary.is_null() && !inplace.is_null());
            ordinary.write(FrameGrantResidencyTable::new());
            FrameGrantResidencyTable::init_in_place(inplace);
            let ordinary_bytes = core::slice::from_raw_parts(ordinary.cast::<u8>(), layout.size());
            let inplace_bytes = core::slice::from_raw_parts(inplace.cast::<u8>(), layout.size());
            assert_eq!(ordinary_bytes, inplace_bytes);
            std::alloc::dealloc(ordinary.cast(), layout);
            std::alloc::dealloc(inplace.cast(), layout);
        }
    }
}
