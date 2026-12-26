//! The machine's memory as the engines see it: which there is ([`ExtentTable`]), and how a walk through the
//! guest's page tables reaches it ([`resolve_leaf`]).

use alloc::collections::BTreeMap;
use core::cell::Cell;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::code::Code;
use crate::count::Tally as _;
use crate::domains::{
    Access, AuthenticatedGpa, FrameGpa, GuestVa, HostVa, OwnerGeneration, PAGE_BASE_MASK_4K,
    PAGE_OFFSET_MASK_4K, PAGE_SIZE_4K, RootGpa, Stage1Gpa, X86Page4K,
};
use crate::invalidation::{DomainCompletion, InvalidationKind, ReclaimQueue, ReclaimTag};
use crate::memory::{Checked, Word};
use crate::placement::{LinearPlacement, PlacementError, X86HostPage4K};
use crate::retirement::{
    CommitRefused, PendingRetirement, SoftDomainHandle, SoftRequester, SoftSeatError, SoftVcpu,
    SoftVcpuSeat, commit_domain,
};
use crate::tables::{DescriptorRefusal, LiveDescriptorWords, Stage1Leaf, Stage1Walker, WalkError};
use crate::tlb::SoftTlb;

/// Committed physical extent record used to authenticate `(Stage1Gpa, len, OwnerGeneration) -> AuthenticatedGpa`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentRecord {
    /// Starting 4 KiB-aligned frame GPA of the extent.
    pub base: FrameGpa,
    /// Byte length of the extent (multiple of 4 KiB).
    pub len_bytes: u64,
    /// Active owner generation for this extent.
    pub generation: OwnerGeneration,
}

impl ExtentRecord {
    /// Construct a new 4 KiB-aligned extent record.
    pub const fn new(base: FrameGpa, len_bytes: u64, generation: OwnerGeneration) -> Self {
        Self {
            base,
            len_bytes,
            generation,
        }
    }

    /// Exclusive end GPA of the extent.
    pub const fn end_gpa(self) -> u64 {
        self.base.raw().saturating_add(self.len_bytes)
    }

    /// Return `true` if `[gpa, gpa + len_bytes)` lies wholly inside this extent.
    pub const fn contains_span(self, gpa: u64, len_bytes: u64) -> bool {
        let Some(span_end) = gpa.checked_add(len_bytes) else {
            return false;
        };
        gpa >= self.base.raw() && span_end <= self.end_gpa()
    }
}

/// One identity a retirement took out of use. It stays refused for reuse
/// until the retirement's [`DomainCompletion`] releases it through
/// [`ExtentTable::reclaim`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredIdentity {
    /// A retired extent: no install may overlap its span or reuse its
    /// generation until completion, so none of its frames is re-owned while
    /// a peer can still translate to it.
    Extent(ExtentRecord),
    Root(RootGpa),
    RootGeneration(OwnerGeneration),
}

/// A new owner a replacement publishes only once the retirement it waits
/// on completes. Its span (or root) is reserved meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Deferred {
    Extent(ExtentRecord),
    RootGeneration(RootGpa, OwnerGeneration),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReclaimItem {
    Retired(RetiredIdentity),
    Publish(Deferred),
}

/// Why an [`ExtentTable`] edit was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentEditError {
    /// Nothing changed: the record is malformed or overlaps a live extent,
    /// a pending retirement or a deferred publication.
    Refused,
    /// Nothing changed: the requester is a member of another inventory.
    ForeignRequester,
    /// The edit is in place but its invalidation could not be requested: the
    /// domain's generation counter is exhausted. The table is now terminal:
    /// every seated CPU refuses to translate and every later edit returns
    /// [`Self::Terminal`].
    Exhausted,
    /// Nothing changed: the table went terminal on an earlier exhaustion.
    Terminal,
    /// Nothing changed: the owner to remove is a replacement not yet
    /// published (its predecessor's retirement is pending). Reclaim first.
    PublicationPending,
}

/// A retired value and the invalidation every soft vCPU owes for it.
#[derive(Debug)]
pub struct Retirement<T> {
    pub retired: T,
    pub pending: PendingRetirement,
}

/// What [`ExtentTable::reclaim`] released.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reclaimed {
    /// Retired identities that became reusable.
    pub identities: usize,
    /// Deferred replacements that became live.
    pub published: usize,
}

/// Identity of the inventory that authorizes physical frame generations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentTableId(pub(crate) core::num::NonZeroU64);

/// Monotonic layout and invalidation epochs of one [`ExtentTable`], bound to
/// its [`ExtentTableId`].
///
/// External code cannot forge or mutate an epoch snapshot:
///
/// ```compile_fail,E0451
/// use carrick_soft::{ExtentEpoch, ExtentTable};
/// let table = ExtentTable::new();
/// let _ = ExtentEpoch {
///     table: table.identity(),
///     placement: 1,
///     retirement: 0,
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentEpoch {
    table: ExtentTableId,
    placement: u64,
    retirement: u64,
}

impl ExtentEpoch {
    /// Inventory identity that minted this epoch snapshot.
    #[must_use]
    pub const fn table_id(self) -> ExtentTableId {
        self.table
    }

    /// Monotonic count of extent additions, removals, and replacements.
    #[must_use]
    pub const fn placement_epoch(self) -> u64 {
        self.placement
    }

    /// Monotonic count of removals and replacements that may invalidate
    /// previously cached translations.
    #[must_use]
    pub const fn retirement_epoch(self) -> u64 {
        self.retirement
    }
}

/// Outcome of advancing an [`ExtentViewCursor`] to a newer [`ExtentEpoch`].
///
/// External code cannot forge a refresh verdict:
///
/// ```compile_fail,E0451
/// use carrick_soft::ExtentRefresh;
/// let _ = ExtentRefresh {
///     placement_changed: true,
///     invalidated_existing: false,
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentRefresh {
    placement_changed: bool,
    invalidated_existing: bool,
}

impl ExtentRefresh {
    /// Whether any extent addition, removal, or replacement occurred since the
    /// cursor's previous observation.
    #[must_use]
    pub const fn placement_changed(self) -> bool {
        self.placement_changed
    }

    /// Whether any removal or replacement occurred since the cursor's previous
    /// observation that could invalidate previously cached translations.
    #[must_use]
    pub const fn invalidated_existing(self) -> bool {
        self.invalidated_existing
    }
}

/// Why [`ExtentViewCursor::observe`] refused an [`ExtentEpoch`] without
/// modifying the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentCursorError {
    /// The observed epoch was minted by a different [`ExtentTable`].
    ForeignTable {
        expected: ExtentTableId,
        observed: ExtentTableId,
    },
    /// The observed epoch is older than what this cursor already saw.
    StaleEpoch,
}

/// Per-vCPU cursor over an [`ExtentTable`]'s [`ExtentEpoch`].
///
/// Each vCPU view owns its own non-`Copy`, non-`Clone` cursor so one vCPU
/// observing an extent publication can never consume or hide additions or
/// retirements from a sibling vCPU (#4117).
///
/// External code cannot forge a cursor:
///
/// ```compile_fail,E0451
/// use carrick_soft::{ExtentTable, ExtentViewCursor};
/// let table = ExtentTable::new();
/// let _ = ExtentViewCursor { seen: table.epoch() };
/// ```
///
/// Cursors are non-`Copy` so two views cannot accidentally alias one cursor:
///
/// ```compile_fail,E0382
/// use carrick_soft::ExtentTable;
/// let table = ExtentTable::new();
/// let cursor = table.view_cursor();
/// let _pair = (cursor, cursor);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ExtentViewCursor {
    seen: ExtentEpoch,
}

impl ExtentViewCursor {
    /// Initialize a per-view cursor at a snapshot returned by
    /// [`ExtentTable::epoch`].
    #[must_use]
    pub const fn at(epoch: ExtentEpoch) -> Self {
        Self { seen: epoch }
    }

    /// The last [`ExtentEpoch`] observed by this cursor.
    #[must_use]
    pub const fn seen(&self) -> ExtentEpoch {
        self.seen
    }

    /// Advance this cursor to `current`, reporting whether placement changed
    /// and whether any existing extent or root generation was retired since
    /// this cursor's last observation.
    ///
    /// Refuses epochs from a different [`ExtentTable`] or older than
    /// [`Self::seen`] without modifying cursor state.
    pub fn observe(&mut self, current: ExtentEpoch) -> Result<ExtentRefresh, ExtentCursorError> {
        if current.table != self.seen.table {
            return Err(ExtentCursorError::ForeignTable {
                expected: self.seen.table,
                observed: current.table,
            });
        }
        if current.placement < self.seen.placement || current.retirement < self.seen.retirement {
            return Err(ExtentCursorError::StaleEpoch);
        }
        let refresh = ExtentRefresh {
            placement_changed: current.placement > self.seen.placement,
            invalidated_existing: current.retirement > self.seen.retirement,
        };
        self.seen = current;
        Ok(refresh)
    }

    /// Observe `table`'s current [`ExtentEpoch`].
    pub fn sync_with(&mut self, table: &ExtentTable) -> Result<ExtentRefresh, ExtentCursorError> {
        self.observe(table.epoch())
    }
}

/// Physical extent inventory and frame-keyed code-page tracker
/// authenticating `(Stage1Gpa, len, OwnerGeneration) -> AuthenticatedGpa`.
///
/// It owns the invalidation domain of every soft vCPU translating through
/// it: extent and root-generation retirement is a domain-wide request
/// (`crate::retirement`), and the retired identities and deferred
/// replacements wait in a [`ReclaimQueue`] until the request completes.
#[derive(Debug)]
pub struct ExtentTable {
    by_base: BTreeMap<u64, ExtentRecord>,
    root_generations: BTreeMap<u64, OwnerGeneration>,
    extents_visited: AtomicU64,
    domain: SoftDomainHandle,
    reclaim: ReclaimQueue<ReclaimItem>,
    placement_epoch: u64,
    retirement_epoch: u64,
}

/// Why [`ExtentTable::try_clone`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentCloneError {
    /// A retirement is still pending: a copy would forget which identities
    /// must stay refused until its completion.
    Pending,
    /// The table is terminal.
    Terminal,
}

const fn spans_overlap(a: ExtentRecord, b: ExtentRecord) -> bool {
    a.base.raw() < b.end_gpa() && b.base.raw() < a.end_gpa()
}

fn retired_conflicts_with_extent(retired: RetiredIdentity, record: ExtentRecord) -> bool {
    match retired {
        RetiredIdentity::Extent(retired) => {
            spans_overlap(retired, record) || retired.generation == record.generation
        }
        RetiredIdentity::Root(root) => record.contains_span(root.address().raw(), PAGE_SIZE_4K),
        RetiredIdentity::RootGeneration(generation) => generation == record.generation,
    }
}

fn retired_conflicts_with_root(
    retired: RetiredIdentity,
    root: RootGpa,
    generation: OwnerGeneration,
) -> bool {
    match retired {
        RetiredIdentity::Extent(retired) => {
            retired.contains_span(root.address().raw(), PAGE_SIZE_4K)
                || retired.generation == generation
        }
        RetiredIdentity::Root(retired) => retired == root,
        RetiredIdentity::RootGeneration(retired) => retired == generation,
    }
}

impl ExtentTable {
    /// Create an empty extent table with no registered roots and a fresh
    /// invalidation domain.
    ///
    /// Code epochs cannot be forged or set to arbitrary values from outside
    /// this crate:
    /// ```compile_fail,E0599
    /// use carrick_soft::ExtentTable;
    /// let _ = ExtentTable::with_initial_code_epoch(0);
    /// ```
    #[expect(
        clippy::new_without_default,
        reason = "two of them aren't the same memory"
    )]
    pub fn new() -> Self {
        Self {
            by_base: BTreeMap::new(),
            root_generations: BTreeMap::new(),
            extents_visited: AtomicU64::new(0),
            domain: SoftDomainHandle::new(),
            reclaim: ReclaimQueue::new(),
            placement_epoch: 0,
            retirement_epoch: 0,
        }
    }

    /// Create an empty extent table whose invalidation domain starts at
    /// `u64::MAX - 1`, two real code-epoch bumps below saturation (`0`).
    ///
    /// Only tests use it. It is fixed to the two-writes-before-saturation
    /// boundary (no arbitrary epoch argument or live setter) so witnesses still
    /// drive real guest code writes through production paths to reach `0`.
    #[doc(hidden)]
    pub fn new_near_code_epoch_saturation() -> Self {
        Self {
            by_base: BTreeMap::new(),
            root_generations: BTreeMap::new(),
            extents_visited: AtomicU64::new(0),
            domain: SoftDomainHandle::with_code_epoch(u64::MAX - 1),
            reclaim: ReclaimQueue::new(),
            placement_epoch: 0,
            retirement_epoch: 0,
        }
    }

    /// Stable across edits and unique across inventories and their clones.
    pub fn identity(&self) -> ExtentTableId {
        ExtentTableId(self.domain.nonce())
    }

    /// Current code-invalidation epoch of this inventory's domain (`0` when
    /// terminal or exhausted, failing closed for persistent in-JIT chaining).
    pub fn code_epoch(&self) -> u64 {
        if self.is_terminal() {
            0
        } else {
            self.domain.code().epoch()
        }
    }

    /// Snapshot this inventory's current monotonic placement and retirement
    /// epochs, bound to [`Self::identity`].
    #[must_use]
    pub fn epoch(&self) -> ExtentEpoch {
        ExtentEpoch {
            table: self.identity(),
            placement: self.placement_epoch,
            retirement: self.retirement_epoch,
        }
    }

    /// Create a per-vCPU cursor initialized to this inventory's current
    /// [`ExtentEpoch`].
    #[must_use]
    pub fn view_cursor(&self) -> ExtentViewCursor {
        ExtentViewCursor::at(self.epoch())
    }

    fn bump_placement_epoch(&mut self) -> bool {
        let Some(next) = self.placement_epoch.checked_add(1) else {
            self.make_terminal();
            return false;
        };
        self.placement_epoch = next;
        true
    }

    fn bump_retirement_epoch(&mut self) -> bool {
        let (Some(next_placement), Some(next_retirement)) = (
            self.placement_epoch.checked_add(1),
            self.retirement_epoch.checked_add(1),
        ) else {
            self.make_terminal();
            return false;
        };
        self.placement_epoch = next_placement;
        self.retirement_epoch = next_retirement;
        true
    }

    /// An independent copy of the records in a fresh invalidation domain
    /// with no members. There is no `Clone`: a copy that shared this
    /// domain but not its reclaim queue could reuse an identity whose
    /// retirement is still in flight. Refused while any retirement is
    /// pending; soft vCPUs seated here are not members of the copy, so
    /// they refuse to translate through it.
    pub fn try_clone(&self) -> Result<Self, ExtentCloneError> {
        if self.is_terminal() {
            return Err(ExtentCloneError::Terminal);
        }
        if !self.reclaim.is_empty() {
            return Err(ExtentCloneError::Pending);
        }
        Ok(Self {
            by_base: self.by_base.clone(),
            root_generations: self.root_generations.clone(),
            extents_visited: AtomicU64::new(self.extents_visited.load(Ordering::Relaxed)),
            domain: SoftDomainHandle::new(),
            reclaim: ReclaimQueue::new(),
            placement_epoch: 0,
            retirement_epoch: 0,
        })
    }

    /// Seat a soft vCPU whose translation cache is `tlb` in this
    /// inventory's domain, returning a [`SoftVcpu`] that owns the seat and
    /// `tlb` together. The claim flushes `tlb` before adopting the member,
    /// and the CPU starts parked.
    pub fn register_vcpu(&self, tlb: SoftTlb) -> Result<SoftVcpu, SoftSeatError> {
        SoftVcpu::claim(&self.domain, tlb)
    }

    /// Split-field primitive for [`register_vcpu`](Self::register_vcpu) when a
    /// `#[repr(C)]` context stores `tlb` and [`SoftVcpuSeat`] in separate
    /// private fields.
    ///
    /// # Safety
    /// The caller must enforce a permanent 1:1 pairing between the returned
    /// [`SoftVcpuSeat`] and `tlb` and pass only `tlb` to that seat's
    /// `*_unguarded` methods.
    pub unsafe fn register_vcpu_unguarded(
        &self,
        tlb: &mut SoftTlb,
    ) -> Result<SoftVcpuSeat, SoftSeatError> {
        // SAFETY: the caller guarantees the 1:1 pairing between `tlb` and the
        // returned seat.
        unsafe { SoftVcpuSeat::claim_unguarded(&self.domain, tlb) }
    }

    /// Whether `seat` is a member of this inventory's domain.
    pub fn is_member(&self, seat: &SoftVcpuSeat) -> bool {
        seat.belongs_to(&self.domain)
    }

    /// Opaque handle to this inventory's invalidation domain for lock-free
    /// membership checks (`SoftDomainHandle::is_member`).
    pub fn domain_handle(&self) -> SoftDomainHandle {
        self.domain.clone()
    }

    /// Kicks issued by this domain's retirements so far.
    pub fn retirement_kicks(&self) -> u64 {
        self.domain.kicks()
    }

    /// Whether an exhausted retirement made this inventory terminal.
    pub fn is_terminal(&self) -> bool {
        self.domain.is_terminal()
    }

    /// Which of its frames hold code.
    pub fn code(&self) -> &Code {
        self.domain.code()
    }

    /// Retired identities and deferred replacements still waiting.
    pub fn pending_identities(&self) -> usize {
        self.reclaim.len()
    }

    /// Release what a completed retirement held back: its retired
    /// identities become reusable and its deferred replacements go live,
    /// unless a later still-pending retirement holds the deferred target's
    /// generation or span retired (in which case publication waits on that
    /// later retirement). A completion also covers every earlier retirement
    /// of this inventory (they are all domain-wide), including one whose
    /// pending request was dropped.
    ///
    /// A terminal inventory publishes nothing: its CPUs are stopped and no
    /// owner may go live through it.
    pub fn reclaim(&mut self, completion: &DomainCompletion) -> Reclaimed {
        let mut reclaimed = Reclaimed::default();
        for item in self.reclaim.drain_ready(completion) {
            match item {
                ReclaimItem::Retired(_) => reclaimed.identities.up(1),
                ReclaimItem::Publish(_) if self.is_terminal() => {}
                ReclaimItem::Publish(deferred) => {
                    if let Some(blocking) = self.deferred_blocked_by(deferred) {
                        self.reclaim.push(blocking, ReclaimItem::Publish(deferred));
                        continue;
                    }
                    match deferred {
                        Deferred::Extent(record) => {
                            // Its span stayed reserved, so nothing can overlap it.
                            if !self.bump_placement_epoch() {
                                continue;
                            }
                            self.by_base.insert(record.base.raw(), record);
                            reclaimed.published.up(1);
                        }
                        Deferred::RootGeneration(root, generation) => {
                            self.root_generations
                                .insert(root.address().raw(), generation);
                            reclaimed.published.up(1);
                        }
                    }
                }
            }
        }
        reclaimed
    }

    fn deferred_blocked_by(&self, deferred: Deferred) -> Option<ReclaimTag> {
        let mut blocker = None;
        for (tag, item) in self.reclaim.iter_tagged() {
            let ReclaimItem::Retired(retired) = *item else {
                continue;
            };
            let conflicts = match deferred {
                Deferred::Extent(record) => retired_conflicts_with_extent(retired, record),
                Deferred::RootGeneration(root, generation) => {
                    retired_conflicts_with_root(retired, root, generation)
                }
            };
            if conflicts {
                blocker = Some(tag);
            }
        }
        blocker
    }

    /// Recover from a dropped [`PendingRetirement`]: publish an empty
    /// domain-wide invalidation whose completion releases every earlier
    /// retirement's identities and deferred replacements.
    pub fn retire_abandoned(
        &mut self,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<PendingRetirement, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        self.publish(&[], requester)
    }

    fn extent_reserved(&self, record: ExtentRecord) -> bool {
        self.reclaim.iter().any(|item| match *item {
            ReclaimItem::Retired(retired) => retired_conflicts_with_extent(retired, record),
            ReclaimItem::Publish(Deferred::Extent(deferred)) => spans_overlap(deferred, record),
            ReclaimItem::Publish(Deferred::RootGeneration(deferred, _)) => {
                record.contains_span(deferred.address().raw(), PAGE_SIZE_4K)
            }
        })
    }

    /// Whether a deferred replacement at exactly this base awaits its
    /// predecessor's completion.
    fn extent_publication_pending(&self, base: FrameGpa) -> bool {
        self.reclaim.iter().any(|item| {
            matches!(item, ReclaimItem::Publish(Deferred::Extent(deferred)) if deferred.base == base)
        })
    }

    fn root_publication_pending(&self, root: RootGpa) -> bool {
        self.reclaim.iter().any(|item| {
            matches!(item, ReclaimItem::Publish(Deferred::RootGeneration(deferred, _)) if *deferred == root)
        })
    }

    fn root_reserved(&self, root: RootGpa, generation: OwnerGeneration) -> bool {
        self.reclaim.iter().any(|item| match *item {
            ReclaimItem::Retired(retired) => retired_conflicts_with_root(retired, root, generation),
            ReclaimItem::Publish(Deferred::RootGeneration(deferred, _)) => deferred == root,
            ReclaimItem::Publish(Deferred::Extent(deferred)) => {
                deferred.contains_span(root.address().raw(), PAGE_SIZE_4K)
            }
        })
    }

    fn admit_edit(&self, requester: Option<&SoftRequester<'_>>) -> Result<(), ExtentEditError> {
        if self.is_terminal() {
            return Err(ExtentEditError::Terminal);
        }
        if requester.is_some_and(|requester| !requester.seat.belongs_to(&self.domain)) {
            return Err(ExtentEditError::ForeignRequester);
        }
        Ok(())
    }

    /// Publish the domain-wide invalidation for an edit already in place and
    /// queue what it holds back.
    fn publish(
        &mut self,
        items: &[ReclaimItem],
        requester: Option<SoftRequester<'_>>,
    ) -> Result<PendingRetirement, ExtentEditError> {
        match commit_domain(&self.domain, InvalidationKind::Unmap, requester) {
            Ok(pending) => {
                for item in items {
                    self.reclaim.push(pending.reclaim_tag(), *item);
                }
                Ok(pending)
            }
            // The edit is in place and cannot be invalidated: stop every
            // CPU and refuse every later edit.
            Err(CommitRefused::Exhausted | CommitRefused::ForeignRequester) => {
                self.make_terminal();
                Err(ExtentEditError::Exhausted)
            }
        }
    }

    fn make_terminal(&mut self) {
        self.domain.make_terminal();
    }

    #[cfg(test)]
    pub(crate) fn exhaust_for_test(&mut self) {
        self.make_terminal();
    }

    #[cfg(test)]
    pub(crate) fn set_epochs_for_test(&mut self, placement: u64, retirement: u64) {
        self.placement_epoch = placement;
        self.retirement_epoch = retirement;
    }

    /// Register the expected [`OwnerGeneration`] for walks under an
    /// unregistered `root` (`false` if already registered, terminal, or if
    /// the root or generation is still held by a pending retirement).
    pub fn set_root_generation(&mut self, root: RootGpa, generation: OwnerGeneration) -> bool {
        if self.is_terminal()
            || self.root_generations.contains_key(&root.address().raw())
            || self.root_reserved(root, generation)
        {
            return false;
        }
        self.root_generations
            .insert(root.address().raw(), generation);
        true
    }
    /// Replace (or set) `root`'s [`OwnerGeneration`]. Replacing a live
    /// generation retires it and defers the new one: walks under `root` find
    /// no generation until the retirement completes and
    /// [`Self::reclaim`] publishes it, so the new owner never coexists with a
    /// peer's translation of the old one.
    pub fn replace_root_generation(
        &mut self,
        root: RootGpa,
        generation: OwnerGeneration,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<OwnerGeneration>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        if self.root_reserved(root, generation) {
            return Err(ExtentEditError::Refused);
        }
        let Some(previous) = self.root_generations.remove(&root.address().raw()) else {
            self.root_generations
                .insert(root.address().raw(), generation);
            return Ok(None);
        };
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Root(root)),
                ReclaimItem::Retired(RetiredIdentity::RootGeneration(previous)),
                ReclaimItem::Publish(Deferred::RootGeneration(root, generation)),
            ],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: previous,
            pending,
        }))
    }
    /// Remove `root`'s generation registration, retiring it.
    pub fn remove_root_generation(
        &mut self,
        root: RootGpa,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<OwnerGeneration>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        // Refuse rather than withdraw: the deferred generation was never
        // live, so there is nothing to retire, and withdrawing it would make
        // a removal silently cancel a replacement whose predecessor is still
        // in flight. The caller reclaims first and then removes a live owner.
        if self.root_publication_pending(root) {
            return Err(ExtentEditError::PublicationPending);
        }
        let Some(removed) = self.root_generations.remove(&root.address().raw()) else {
            return Ok(None);
        };
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Root(root)),
                ReclaimItem::Retired(RetiredIdentity::RootGeneration(removed)),
            ],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: removed,
            pending,
        }))
    }
    /// Return the registered [`OwnerGeneration`] for `root` (`None` if `root` is unregistered).
    pub fn expected_generation(&self, root: RootGpa) -> Option<OwnerGeneration> {
        self.root_generations.get(&root.address().raw()).copied()
    }
    pub fn extents_visited(&self) -> u64 {
        self.extents_visited.load(Ordering::Relaxed)
    }
    pub fn reset_extents_visited(&self) {
        self.extents_visited.store(0, Ordering::Relaxed);
    }

    fn validate_non_overlapping(&self, record: ExtentRecord, allow_replace_base: bool) -> bool {
        let base = record.base.raw();
        if record.len_bytes == 0
            || (base & PAGE_OFFSET_MASK_4K) != 0
            || (record.len_bytes & PAGE_OFFSET_MASK_4K) != 0
        {
            return false;
        }
        let Some(end) = base.checked_add(record.len_bytes) else {
            return false;
        };
        if let Some((_, prev)) = self.by_base.range(..=base).next_back() {
            if prev.base.raw() == base {
                if !allow_replace_base {
                    return false;
                }
            } else if prev.end_gpa() > base {
                return false;
            }
        }
        if let Some((&next_base, _)) = self.by_base.range(base..).find(|&(&k, _)| k != base)
            && next_base < end
        {
            return false;
        }
        true
    }

    /// Install a new, non-overlapping extent (`false` if unaligned, empty,
    /// terminal, overlapping any live extent, overlapping the span or reusing
    /// the generation of an extent whose retirement is pending, or
    /// overlapping a deferred replacement).
    pub fn install(&mut self, record: ExtentRecord) -> bool {
        if self.is_terminal()
            || !self.validate_non_overlapping(record, false)
            || self.extent_reserved(record)
        {
            return false;
        }
        if !self.bump_placement_epoch() {
            return false;
        }
        self.by_base.insert(record.base.raw(), record);
        true
    }
    /// Replace (or install) an extent at `record.base`. Replacing a live
    /// extent retires it and defers `record`: the frames have no owner until
    /// the retirement completes and [`Self::reclaim`] publishes `record`, so
    /// the new owner never coexists with a peer's translation of the old one
    /// (a walk in the window faults as unauthenticated, as hardware faults
    /// between unmap-plus-shootdown and remap).
    pub fn replace(
        &mut self,
        record: ExtentRecord,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<ExtentRecord>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        if !self.validate_non_overlapping(record, true) || self.extent_reserved(record) {
            return Err(ExtentEditError::Refused);
        }
        let Some(old) = self.by_base.remove(&record.base.raw()) else {
            if !self.bump_placement_epoch() {
                return Err(ExtentEditError::Exhausted);
            }
            self.by_base.insert(record.base.raw(), record);
            return Ok(None);
        };
        (self.domain.code()).forget(old.base.raw()..old.end_gpa());
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Extent(old)),
                ReclaimItem::Publish(Deferred::Extent(record)),
            ],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: old,
            pending,
        }))
    }
    /// Retire the extent starting at `base`: every soft vCPU owes the
    /// returned invalidation before any frame of its span or its generation
    /// is reusable.
    pub fn remove(
        &mut self,
        base: FrameGpa,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<ExtentRecord>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        // Refuse rather than withdraw (see `remove_root_generation`).
        if self.extent_publication_pending(base) {
            return Err(ExtentEditError::PublicationPending);
        }
        let Some(old) = self.by_base.remove(&base.raw()) else {
            return Ok(None);
        };
        (self.domain.code()).forget(old.base.raw()..old.end_gpa());
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[ReclaimItem::Retired(RetiredIdentity::Extent(old))],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: old,
            pending,
        }))
    }
    /// Look up the single predecessor extent covering `[gpa, gpa + len_bytes)`.
    pub fn lookup_span(&self, gpa: u64, len_bytes: u64) -> Option<ExtentRecord> {
        self.extents_visited.fetch_add(1, Ordering::Relaxed);
        let (_, record) = self.by_base.range(..=gpa).next_back()?;
        record.contains_span(gpa, len_bytes).then_some(*record)
    }

    pub(crate) fn authenticate(
        &self,
        stage1_gpa: Stage1Gpa,
        len_bytes: u64,
        expected_generation: OwnerGeneration,
    ) -> Option<AuthenticatedGpa> {
        let page_gpa = stage1_gpa.raw() & PAGE_BASE_MASK_4K;
        let record = self.lookup_span(page_gpa, len_bytes)?;
        (record.generation == expected_generation)
            .then_some(AuthenticatedGpa::from_authenticated_raw(page_gpa))
    }

    /// Authenticate a whole physical frame from the memory owner's inventory.
    pub fn authenticate_frame(
        &self,
        frame: FrameGpa,
        expected_generation: OwnerGeneration,
    ) -> Option<AuthenticatedGpa> {
        if self.is_terminal() || !frame.raw().is_multiple_of(PAGE_SIZE_4K) {
            return None;
        }
        self.authenticate(
            Stage1Gpa::new(frame.raw()),
            PAGE_SIZE_4K,
            expected_generation,
        )
    }

    pub(crate) fn authenticate_table_frame(
        &self,
        table: Stage1Gpa,
        expected_generation: OwnerGeneration,
    ) -> Option<AuthenticatedGpa> {
        self.authenticate(table, PAGE_SIZE_4K, expected_generation)
    }

    pub(crate) fn authenticate_leaf<L: Stage1Leaf>(
        &self,
        root: RootGpa,
        leaf: &L,
    ) -> Result<AuthenticatedGpa, Option<OwnerGeneration>> {
        let expected = self.expected_generation(root).ok_or(None)?;
        let span = leaf.span();
        let record = self
            .lookup_span(span.base().raw(), span.bytes())
            .ok_or(Some(expected))?;
        if record.generation != expected {
            return Err(Some(expected));
        }
        Ok(AuthenticatedGpa::from_authenticated_raw(
            leaf.output().raw() & PAGE_BASE_MASK_4K,
        ))
    }

    /// Copy host-owned bytes into authenticated physical memory, invalidating
    /// any code translations before publishing the bytes. The inventory borrow
    /// excludes edits; the caller retains exclusive access to its backing.
    /// Preflight every page so a range/owner/exhaustion refusal copies no bytes.
    ///
    /// # Safety
    /// `placement` must belong to this inventory and retain live writable
    /// backing throughout the call. The caller must exclude CPU/host accesses
    /// to the destination until this copy completes, including through aliases.
    pub unsafe fn write_host_bytes(
        &mut self,
        placement: &LinearPlacement,
        start: FrameGpa,
        owner: OwnerGeneration,
        bytes: &[u8],
    ) -> Result<(), HostWriteError> {
        if self.is_terminal() {
            return Err(HostWriteError::Terminal);
        }
        let end = start
            .raw()
            .checked_add(bytes.len() as u64)
            .ok_or(HostWriteError::Range)?;
        let mut pieces = alloc::vec::Vec::new();
        let mut current = start.raw();
        while current < end {
            let frame = self
                .authenticate(Stage1Gpa::new(current), PAGE_SIZE_4K, owner)
                .ok_or(HostWriteError::Owner)?;
            let offset = current & PAGE_OFFSET_MASK_4K;
            let in_page = PAGE_SIZE_4K.strict_sub(offset);
            let len = end.strict_sub(current).min(in_page) as usize;
            let host = placement
                .host_range(frame, len.strict_add(offset as usize))
                .map_err(|_| HostWriteError::Range)?;
            pieces.push((frame, host.raw().strict_add(offset as usize), len));
            current = current.strict_add(len as u64);
        }
        let mut left = bytes;
        for (frame, host, len) in pieces {
            let (piece, rest) = left.split_at(len);
            left = rest;
            let code = self.domain.code();
            let changing = code
                .is_code(frame)
                .then(|| code.change([Some(frame), None]));
            // SAFETY: the inventory has it, the placement says that it's there, and nobody else touches it.
            let place = unsafe { Checked::of_the_host(host as *mut u8, len) };
            place.store(piece);
            if let Some(changing) = changing {
                code.changed(changing, self.domain.everyone());
            }
        }
        Ok(())
    }

    /// Invalidate translated code for a page already written through stopped
    /// physical custody. Untouched code and data-only pages keep their stamps.
    pub fn invalidate_host_written_page(
        &mut self,
        page: FrameGpa,
        owner: OwnerGeneration,
    ) -> Result<(), HostWriteError> {
        if self.is_terminal() {
            return Err(HostWriteError::Terminal);
        }
        let frame = self
            .authenticate(Stage1Gpa::new(page.raw()), PAGE_SIZE_4K, owner)
            .ok_or(HostWriteError::Owner)?;
        let code = self.domain.code();
        if code.is_code(frame) {
            code.changed(code.change([Some(frame), None]), self.domain.everyone());
        }
        Ok(())
    }
}

/// A host physical write was refused before any backing bytes changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostWriteError {
    Terminal,
    Range,
    Owner,
}

/// Trait representing the guest-physical memory and extent inventory seen by `SoftWalker`.
///
/// # Safety
///
/// Implementors must uphold [`LinearPlacement::new`]'s host-memory contract for
/// every host range admitted by placement bounds and extent authentication;
/// extent metadata may describe ranges that placement rejects. Admitted
/// page-table words must support aligned `AtomicU64` accesses. Backing storage
/// must remain initialized, readable, writable and at a stable address while
/// borrowed for walks and native/JIT accesses, including callbacks. Consumers
/// of cached host addresses must retain the originating memory for every access
/// and discard stale translations before using a different placement. Shared
/// access must not introduce conflicting Rust references or data races; in
/// particular, page-table atomics must not race with non-atomic guest accesses.
/// A borrowed placement alone does not keep its backing alive.
/// Host mutations use [`write_host_bytes`], which authenticates physical
/// ownership and advances code generations. Raw backing writes are only valid
/// before publication or while no translations can exist.
///
/// # Panics
///
/// None of these should panic. A CPU calls them in the middle of a block as
/// well, and then its instruction is done by half and it can never go on. The
/// x86-64 engine catches that and says so. The process goes on, but the
/// machine is lost.
pub unsafe trait SoftMmuMemory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R;
    /// A running CPU asks for the table in the middle of a block. If there is a lock around it, nobody may hold that
    /// while waiting for a CPU, as [`PendingRetirement::wait`](crate::PendingRetirement::wait) does.
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R;
    /// `f` may edit the table, but must not wait for its own edit. See [`Self::with_extents`].
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R;
    /// Whether `seat` belongs to this memory's invalidation domain. It is asked before every block, so whoever has
    /// a lock around the table answers with a [`SoftDomainHandle`] of its own.
    fn is_seat_member(&self, seat: &SoftVcpuSeat) -> bool;
}

/// The host stores into the guest's memory, as [`ExtentTable::write_host_bytes`] says. Nobody else has `memory`
/// meanwhile.
pub fn write_host_bytes<M: SoftMmuMemory>(
    memory: &mut M,
    start: FrameGpa,
    owner: OwnerGeneration,
    bytes: &[u8],
) -> Result<(), HostWriteError> {
    let placement = memory.with_placement(|p| p.clone());
    // SAFETY: `SoftMmuMemory` promises that the placement and the table belong together and live. Nobody else
    // has `memory`.
    unsafe { memory.with_extents_mut(|e| e.write_host_bytes(&placement, start, owner, bytes)) }
}

/// Crate-owned [`LiveDescriptorWords`] adapter that authenticates every page-table frame load
/// and `ACCESSED`/`DIRTY` CAS against `root`'s registered [`OwnerGeneration`] and accesses the
/// authenticated [`AtomicU64`] at `placement.host(table_frame) + (pa & 0xfff)`.
pub struct AuthenticatedDescriptorWords<'a, M: SoftMmuMemory> {
    memory: &'a M,
    root: RootGpa,
    loads: Cell<u64>,
}

impl<'a, M: SoftMmuMemory> AuthenticatedDescriptorWords<'a, M> {
    pub const fn new(memory: &'a M, root: RootGpa) -> Self {
        Self {
            memory,
            root,
            loads: Cell::new(0),
        }
    }
    /// How many entries the walk has read.
    pub fn loads(&self) -> u64 {
        self.loads.get()
    }
    fn word(&self, pa: u64) -> Result<Word<'_>, DescriptorRefusal> {
        if (pa & 0x7) != 0 {
            return Err(DescriptorRefusal::BadRange);
        }
        let table_frame = self.memory.with_extents(|extents| {
            let expected_gen = extents
                .expected_generation(self.root)
                .ok_or(DescriptorRefusal::MissingTable)?;
            extents
                .authenticate_table_frame(Stage1Gpa::new(pa & PAGE_BASE_MASK_4K), expected_gen)
                .ok_or(DescriptorRefusal::MissingTable)
        })?;
        let host_page = self
            .memory
            .with_placement(|p| p.host(table_frame))
            .map_err(|_| DescriptorRefusal::MissingTable)?;
        let word_addr = (host_page.page_base()).strict_add((pa & PAGE_OFFSET_MASK_4K) as usize);
        // SAFETY: the frame is the guest's, `SoftMmuMemory` keeps it there, and `pa` is aligned.
        Ok(unsafe { Word::new(HostVa::new(word_addr)) })
    }
}

impl<M: SoftMmuMemory> LiveDescriptorWords for AuthenticatedDescriptorWords<'_, M> {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        let word = self.word(pa)?;
        self.loads.update(|n| n.saturating_add(1));
        Ok(word.load())
    }
    fn compare_exchange(&self, pa: u64, current: u64, new: u64) -> Result<bool, DescriptorRefusal> {
        Ok(self.word(pa)?.swap(current, new))
    }
}

/// The ISA-neutral result of resolving one access through any
/// [`Stage1Walker`]: an authenticated RAM page with its host address, or an
/// MMIO exit. The ISA's binding decides how to fill its TLB from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedLeaf<L> {
    Ram {
        leaf: L,
        frame_gpa: AuthenticatedGpa,
        host_page: HostVa,
    },
    Mmio {
        gpa: u64,
        leaf: L,
    },
}

/// Why [`resolve_leaf`] produced no translation. `Walk` carries the ISA's
/// own fault or a descriptor-memory refusal; the rest are inventory and
/// placement authority failures, never guest translation faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafResolveError<F, L> {
    Walk(WalkError<F>),
    UnauthenticatedExtent {
        stage1_gpa: Stage1Gpa,
        expected_generation: Option<OwnerGeneration>,
        leaf: L,
    },
    Placement {
        frame_gpa: AuthenticatedGpa,
        error: PlacementError,
    },
}

/// The outcome of [`resolve_leaf`] for walker `W`.
pub type LeafResolution<W> = Result<
    ResolvedLeaf<<W as Stage1Walker>::Leaf>,
    LeafResolveError<<W as Stage1Walker>::Fault, <W as Stage1Walker>::Leaf>,
>;

/// The one ISA-neutral slow path: walk `va` with `walker` through
/// `root`'s generation-authenticated descriptor words, screen the output
/// against the placement's MMIO holes, authenticate the leaf's whole span
/// against the extent inventory and convert the authenticated frame to its
/// host page. Each ISA binding (x86 `SoftWalker::walk_and_fill`, the
/// AArch64 soft CPU) calls this with its own walker and context, by static
/// dispatch.
pub fn resolve_leaf<W: Stage1Walker, M: SoftMmuMemory>(
    walker: &W,
    words: &AuthenticatedDescriptorWords<'_, M>,
    context: &W::Context,
    va: GuestVa,
    access: Access,
) -> LeafResolution<W> {
    let (memory, root) = (words.memory, words.root);
    let leaf = walker
        .walk(words, context, va, access)
        .map_err(LeafResolveError::Walk)?;
    let page_stage1 = Stage1Gpa::from_leaf_page(&leaf);
    let byte_gpa = leaf.output().raw();
    if memory.with_placement(|p| p.is_mmio_hole(page_stage1.raw()) || p.is_mmio_hole(byte_gpa)) {
        return Ok(ResolvedLeaf::Mmio {
            gpa: byte_gpa,
            leaf,
        });
    }
    let frame_gpa = memory
        .with_extents(|extents| extents.authenticate_leaf(root, &leaf))
        .map_err(
            |expected_generation| LeafResolveError::UnauthenticatedExtent {
                stage1_gpa: Stage1Gpa::from_leaf_base(&leaf),
                expected_generation,
                leaf,
            },
        )?;
    match memory.with_placement(|p| p.host(frame_gpa)) {
        Ok(host_page) => Ok(ResolvedLeaf::Ram {
            leaf,
            frame_gpa,
            host_page,
        }),
        Err(PlacementError::MmioHole { gpa }) => Ok(ResolvedLeaf::Mmio {
            gpa: gpa | (va.page_offset() as u64),
            leaf,
        }),
        Err(error) => Err(LeafResolveError::Placement { frame_gpa, error }),
    }
}
