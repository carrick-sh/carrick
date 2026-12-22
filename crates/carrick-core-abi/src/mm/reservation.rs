//! Exact range and proposal identities, independent of syscall lowering.
pub use carrick_guest_arch::{GuestLen, UserVa};
pub use carrick_mmu_core::HostBackingIdentity;

macro_rules! identity {
    ($(#[doc = $meta:expr])* $name:ident) => {
        $(#[doc = $meta])*
        #[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
        #[repr(transparent)]
        pub struct $name(u64);
        impl $name {
            pub const fn new(raw: u64) -> Option<Self> {
                if raw == 0 { None } else { Some(Self(raw)) }
            }
            pub const fn raw(self) -> u64 {
                self.0
            }
        }
    };
}

identity!(ReservationMm);
identity!(ReservationGeneration);
impl ReservationGeneration {
    pub const INITIAL: Self = Self(1);
    pub fn checked_next(self) -> Option<Self> {
        self.raw().checked_add(1).and_then(Self::new)
    }
}
identity!(ReservationSequence);
identity!(
    /// One incarnation of anonymous memory in one root: minted when a node is
    /// created over retired or never-mapped memory, kept across splits,
    /// protection and attribute edits, never reused within the root. A host
    /// residency fact tagged with it is live only while the page's node still
    /// carries it, so a guest-venue retire kills the fact without telling the
    /// host.
    ReservationIncarnation
);

/// Page-aligned half-open Linux 4 KiB virtual range; never an IPA/host VA.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(C)]
pub struct ReservationRange {
    start: u64,
    end: u64,
}
impl ReservationRange {
    pub const fn new(start: u64, end: u64) -> Option<Self> {
        if start < end && start.is_multiple_of(4096) && end.is_multiple_of(4096) {
            Some(Self { start, end })
        } else {
            None
        }
    }
    pub const fn start(self) -> u64 {
        self.start
    }
    pub const fn end(self) -> u64 {
        self.end
    }
    pub const fn len(self) -> u64 {
        self.end - self.start
    }
    pub const fn is_empty(self) -> bool {
        false
    }
    pub const fn contains(self, va: u64) -> bool {
        self.start <= va && va < self.end
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(transparent)]
pub struct ReservationProtection(u64);
impl ReservationProtection {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const EXECUTE: Self = Self(4);
    pub const READ_WRITE: Self = Self(3);
    pub const READ_EXECUTE: Self = Self(5);
    pub const READ_WRITE_EXECUTE: Self = Self(7);
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits & !7 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
    pub const fn bits(self) -> u64 {
        self.0
    }
    pub const fn permits(self, access: Self) -> bool {
        self.0 & access.0 == access.0
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(u64)]
pub enum ReservationOperation {
    Prepare = 1,
    Protect = 2,
    Retire = 3,
    /// `mremap(2)` relocation: retire `source`, prepare `range` with
    /// `protection`, and move the first `min(source, range)` bytes of
    /// contents (residency) from the source to the destination.
    Move = 4,
    /// Revoke access and return backing while preserving the reservation.
    Decommit = 5,
    /// Return backing while preserving every node, its protection and its
    /// attributes (`MADV_DONTNEED`): the next touch faults in fresh backing.
    Discard = 6,
    /// Set the proposed attributes on the covered nodes.
    SetAttributes = 7,
    /// Clear the proposed attributes on the covered nodes.
    ClearAttributes = 8,
}

/// The generation is the *current* committed root revision. The pending
/// sequence is never reused, including after refusal. Every successful edit
/// advances the revision; a stale fault grant cannot authorize a reused VA.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(C)]
pub struct ReservationRequest {
    pub mm: ReservationMm,
    pub generation: ReservationGeneration,
    pub sequence: ReservationSequence,
    pub range: ReservationRange,
    pub protection: ReservationProtection,
    pub operation: ReservationOperation,
    /// `Move` only: the retired source range, disjoint from `range`.
    pub source: Option<ReservationRange>,
}

/// Exact backing service accounting. Zero is valid for a lazy reservation or
/// permission-only transaction; it does not imply anonymous pages are resident.
/// `receipt` identifies the substrate transaction even when no frames moved.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(C)]
pub struct ReservationBackingReceipt {
    pub receipt: u64,
    pub granted_bytes: u64,
    pub returned_bytes: u64,
}

/// Created only by the admitted exact-MM descriptor/backing transaction owner.
/// Fields are private so policy cannot accidentally treat the request as done.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(C)]
pub struct ReservationCompletion {
    request: ReservationRequest,
    backing: ReservationBackingReceipt,
}
impl ReservationCompletion {
    /// # Safety
    /// The caller must hold the exact-MM transaction authority and prove:
    /// - `request` is still the pending proposal with these exact fields;
    /// - backing/inventory grant and return agree with `backing`;
    /// - all descriptor edits, invalidation and required zero-fill completed;
    /// - no observer can see a later descriptor edit before T1's commit.
    ///
    /// Never call this after partial failure or with a mere host syscall result.
    pub unsafe fn after_descriptor_and_backing_commit(
        request: ReservationRequest,
        backing: ReservationBackingReceipt,
    ) -> Option<Self> {
        (backing.receipt != 0
            && backing.granted_bytes.is_multiple_of(4096)
            && backing.returned_bytes.is_multiple_of(4096))
        .then_some(Self { request, backing })
    }
    pub const fn request(self) -> ReservationRequest {
        self.request
    }
    pub const fn backing(self) -> ReservationBackingReceipt {
        self.backing
    }
    pub fn authenticates(self, pending: ReservationRequest) -> bool {
        self.request == pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reservation_completion_is_exact_across_two_mms_and_reused_vas() {
        let request = ReservationRequest {
            mm: ReservationMm::new(17).unwrap(),
            generation: ReservationGeneration::new(2).unwrap(),
            sequence: ReservationSequence::new(3).unwrap(),
            range: ReservationRange::new(0x1000, 0x3000).unwrap(),
            protection: ReservationProtection::READ_WRITE,
            operation: ReservationOperation::Prepare,
            source: None,
        };
        // Mock substrate: no descriptors/backing exist in this ABI test.
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: 1,
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        assert!(completion.authenticates(request));
        let mut changed = request;
        changed.mm = ReservationMm::new(18).unwrap();
        assert!(!completion.authenticates(changed));
        changed = request;
        changed.generation = ReservationGeneration::new(3).unwrap();
        assert!(!completion.authenticates(changed));
        changed = request;
        changed.sequence = ReservationSequence::new(4).unwrap();
        assert!(!completion.authenticates(changed));
        changed = request;
        changed.protection = ReservationProtection::NONE;
        assert!(!completion.authenticates(changed));
        changed = request;
        changed.operation = ReservationOperation::Retire;
        assert!(!completion.authenticates(changed));
        changed = request;
        changed.range = ReservationRange::new(0x1000, 0x2000).unwrap();
        assert!(!completion.authenticates(changed));
        changed = request;
        changed.operation = ReservationOperation::Move;
        changed.source = ReservationRange::new(0x8000, 0xa000);
        assert!(!completion.authenticates(changed));
    }
}

/// How a file mapping served from a retained host byte source shares its
/// pages with the file.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum FileMapSharing {
    /// `MAP_PRIVATE`: stores stay in the mapping.
    Private,
    /// `MAP_SHARED` of a description that cannot write the file: the
    /// mapping may never hold a store ([`ReservationNodeFlags::SHARED_READ_ONLY`]).
    SharedReadOnly,
    /// `MAP_SHARED` served as a shared file window: the carrier maps the
    /// file's own pages, so the node is [`ReservationNodeFlags::FILE`]
    /// without [`ReservationNodeFlags::PRIVATE`], and its faults publish the
    /// window's pages rather than copying bytes (#1338).
    Shared,
}

/// Attributes of one reservation node, fixed when the node is inserted (host
/// import, host opaque insertion, or a host attribute edit). EL1 edits only
/// plain private anonymous nodes; any edit touching another node is a
/// host-served operation.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(transparent)]
pub struct ReservationNodeFlags(u32);
impl ReservationNodeFlags {
    pub const EMPTY: Self = Self(0);
    /// The root describes anonymous contents (faults may be planned from it).
    /// Absent: an opaque host mapping that is only a placement obstacle.
    pub const ANONYMOUS: Self = Self(1 << 0);
    /// `MAP_PRIVATE`; absent means `MAP_SHARED`.
    pub const PRIVATE: Self = Self(1 << 1);
    /// `MAP_GROWSDOWN`/stack mapping.
    pub const GROWSDOWN: Self = Self(1 << 2);
    /// `mlock(2)`/`MAP_LOCKED`.
    pub const LOCKED: Self = Self(1 << 3);
    /// `MADV_DONTFORK`: absent from a forked child.
    pub const DONTFORK: Self = Self(1 << 4);
    /// `MADV_WIPEONFORK`: copied to a forked child without contents.
    pub const WIPEONFORK: Self = Self(1 << 5);
    /// `MADV_DONTDUMP`.
    pub const DONTDUMP: Self = Self(1 << 6);
    /// File-backed mapping provenance; source custody remains in HostBacking.
    pub const FILE: Self = Self(1 << 7);
    /// Shared anonymous provenance without private anonymous edit authority.
    pub const SHARED_ANONYMOUS: Self = Self(1 << 8);
    /// An executable image the root's own import supplies outside heap and
    /// arena (a native exec successor's program or interpreter). Only an
    /// unadmitted root's import sets it; no admitted edit, host attribute or
    /// guest decision can, so it is the root's typed ownership of that span.
    pub const IMAGE: Self = Self(1 << 9);
    /// An anonymous range placed outside the allocation layout by the host's
    /// validated placement venue. Carried by splits and fork; never mintable
    /// by guest proposals or admitted host inserts. A fork import retains it.
    pub const PLACED_OUTSIDE_LAYOUT: Self = Self(1 << 10);
    /// A `MAP_SHARED` file mapping of a description that cannot write its
    /// file, held in private byte-source custody (`PRIVATE | FILE`): no
    /// store can reach it, so there is nothing to share back. It is shown
    /// as shared and can never be made writable. Minted only by a file
    /// mapping proposal ([`FileMapSharing::SharedReadOnly`]); carried by
    /// splits, moves and fork.
    pub const SHARED_READ_ONLY: Self = Self(1 << 11);
    /// A `MAP_SHARED` file mapping served as a shared file window (#1338):
    /// `FILE` without `PRIVATE`, its pages the file's own behind a carrier
    /// slot, so stores reach the file and every other mapping of it. The
    /// ring edits its node (unmap, replace) and unlinks its leaves; it never
    /// retires them into private custody. Minted only by a file mapping
    /// proposal ([`FileMapSharing::Shared`]); carried by splits and fork.
    pub const SHARED_WINDOW: Self = Self(1 << 12);
    pub const ANONYMOUS_PRIVATE: Self = Self(Self::ANONYMOUS.0 | Self::PRIVATE.0);
    /// Attributes the host sets with `set_flags` (`mlock`, `madvise`).
    pub const ATTRIBUTES: Self = Self(
        Self::GROWSDOWN.0
            | Self::LOCKED.0
            | Self::DONTFORK.0
            | Self::WIPEONFORK.0
            | Self::DONTDUMP.0,
    );
    /// Attributes a private anonymous VMA keeps across EL1 edits: they ride
    /// `mprotect` splits and `mremap` moves, and never make the node
    /// host-owned. `GROWSDOWN` is not one of them (a stack is host-owned).
    /// `IMAGE` rides them too: a split of an image node stays the root's.
    pub const CARRIED: Self = Self(
        Self::LOCKED.0
            | Self::DONTFORK.0
            | Self::WIPEONFORK.0
            | Self::DONTDUMP.0
            | Self::IMAGE.0
            | Self::PLACED_OUTSIDE_LAYOUT.0
            | Self::SHARED_READ_ONLY.0
            | Self::SHARED_WINDOW.0,
    );
    const ALL: u32 = Self::ANONYMOUS_PRIVATE.0
        | Self::ATTRIBUTES.0
        | Self::FILE.0
        | Self::SHARED_ANONYMOUS.0
        | Self::IMAGE.0
        | Self::PLACED_OUTSIDE_LAYOUT.0
        | Self::SHARED_READ_ONLY.0
        | Self::SHARED_WINDOW.0;

    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct Mapping {
    pub range: ReservationRange,
    pub protection: ReservationProtection,
    /// Non-anonymous mappings participate in placement but cannot be edited.
    pub anonymous: bool,
    /// Insertion-time attributes; anything but plain private anonymous is
    /// host-owned and every EL1 edit touching it forwards.
    pub flags: ReservationNodeFlags,
    pub generation: ReservationGeneration,
    pub host_backing: Option<crate::HostBackingIdentity>,
}

impl Mapping {
    /// Whether the mapping's own protection refuses `access`, whoever backs
    /// the page: Linux's `SEGV_ACCERR`. The host mirrors the protection of
    /// the rows it owns, so one record answers for every mapping. A
    /// host-backed page is refused a read only without any permission:
    /// `PROT_WRITE` or `PROT_EXEC` alone may imply `PROT_READ` (mmap(2)).
    pub const fn refuses(&self, access: ReservationProtection) -> bool {
        if !self.anonymous && access.bits() == ReservationProtection::READ.bits() {
            self.protection.bits() == ReservationProtection::NONE.bits()
        } else {
            !self.protection.permits(access)
        }
    }
}

/// Byte charges of committed nodes, whole-root or within one range: every
/// node (`RLIMIT_AS`), `RLIMIT_DATA` nodes, and `LOCKED` anonymous nodes.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct Charges {
    pub bytes: u64,
    pub data: u64,
    pub locked: u64,
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::default::Default)]
#[repr(C)]
pub struct ReservationNodeData {
    pub start: u64,
    pub end: u64,
    pub first: u64,
    pub last: u64,
    pub gap: u64,
    pub bytes: u64,
    pub data: u64,
    /// Subtree bytes of `LOCKED` anonymous nodes.
    pub locked: u64,
    /// This node's [`ReservationIncarnation`]; zero never names one.
    pub incarnation: u64,
    pub left: u32,
    pub right: u32,
    pub height: u32,
    /// [`ReservationProtection`] bits (three) and [`ReservationNodeFlags`]
    /// bits (seven), packed so the bootstrap table fits its region.
    pub prot: u16,
    pub flags: u16,
    pub host_backing: Option<crate::HostBackingIdentity>,
}
/// Placement authority available for a private anonymous advisory hint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnonymousHintVenue {
    /// A ring-only MM can use its allocation layout without a raw crossing.
    /// It edits its own stage-1 tables, so only apertures no carrier or
    /// HVPatch mapping touches are free to it.
    Ring,
    /// A host venue may still search its alias gaps when the layout is full,
    /// and checks its own VMA rows and carrier windows for a hint.
    Host,
}

/// ISA binding of the existing shared region. No owner logic belongs here.
pub trait ReservationGeometry {
    const RESERVATIONS_OFFSET: usize;
    const ZONE_OFFSET: usize;
    /// The guest address and size of the bootstrap metadata arena the
    /// ring's allocator carves token-0 reservation banks from.
    const BOOTSTRAP_BASE: u64;
    const BOOTSTRAP_SIZE: u64;
    /// The exclusive end of this ISA's user virtual address space.
    const USER_VA_END: u64;
    /// The venue a run root's (`ServiceOrigin::Initial`) out-of-layout hint
    /// may still reach: `Host` where a host VMA authority serves the run
    /// root, `Ring` where every MM is ring-only and a forward has no venue.
    const ROOT_HINT_VENUE: AnonymousHintVenue;
    fn authorizes_internal_read(address: u64, len: u64) -> bool;
    fn authorizes_identity_write(_address: u64, _len: u64) -> bool {
        false
    }
}

/// The Linux client interprets the neutral node; core owns its storage and work.
pub trait ReservationPolicy {
    fn validates_layout(layout: Layout) -> bool;
    /// Whether a private anonymous `range` outside `layout` lies in an
    /// aperture no carrier mapping occupies for `venue`, below the ISA's
    /// `user_end`.
    fn external_anonymous_aperture(
        layout: Layout,
        range: ReservationRange,
        user_end: u64,
        venue: AnonymousHintVenue,
    ) -> bool;
    fn active_value(policy: ReservationPolicyPayload) -> u64;
    fn apply_value(policy: &mut ReservationPolicyPayload, value: u64);
    fn admits_charges(
        policy: ReservationPolicyPayload,
        total: Charges,
        removed: Charges,
        added: Charges,
    ) -> Result<(), Refusal>;
    fn update_limits(policy: &mut ReservationPolicyPayload, address: u64, data: u64);
    fn update_external_charges(policy: &mut ReservationPolicyPayload, address: u64, data: u64);
    fn authenticates_maintenance(
        layout: Layout,
        request: ReservationRequest,
        pending_value: u64,
    ) -> bool;
    fn validates_attributes(node: &ReservationNodeData, set: ReservationNodeFlags) -> bool;
    fn inherits(node: &ReservationNodeData) -> bool;
    fn place<M: ReservationPolicyAccess>(
        root: &mut M,
        placement: Placement,
        len: GuestLen,
    ) -> Result<ReservationRange, Refusal>;
    fn mmap<M: ReservationPolicyAccess>(
        root: &mut M,
        placement: Placement,
        len: GuestLen,
        protection: ReservationProtection,
    ) -> Result<Decision, Refusal>;
    /// A file mapping in private custody whose bytes come from `backing` (a
    /// retained host byte source at the mapping's file offset), supplied on
    /// fault. `sharing` says what the caller asked for.
    fn mmap_private_file<M: ReservationPolicyAccess>(
        root: &mut M,
        placement: Placement,
        len: GuestLen,
        protection: ReservationProtection,
        backing: HostBackingIdentity,
        sharing: FileMapSharing,
    ) -> Result<Decision, Refusal>;
    fn mremap<M: ReservationPolicyAccess>(
        root: &mut M,
        source: ReservationRange,
        new_len: GuestLen,
        target: MoveTarget,
    ) -> Result<Decision, Refusal>;
    fn brk<M: ReservationPolicyAccess>(
        root: &mut M,
        requested: UserVa,
    ) -> Result<Decision, Refusal>;
    fn root_editable(node: &ReservationNodeData) -> bool;
    fn flags(node: &ReservationNodeData) -> ReservationNodeFlags;
    fn protection(node: &ReservationNodeData) -> ReservationProtection;
    fn protection_ceiling(node: &ReservationNodeData) -> ReservationProtection;
    fn charged_data(node: &ReservationNodeData) -> u64;
    fn charged_locked(node: &ReservationNodeData) -> u64;
    fn charges_within(node: &ReservationNodeData, start: u64, end: u64) -> Charges;
    fn mapping(
        node: &ReservationNodeData,
        generation: ReservationGeneration,
    ) -> Result<Mapping, Refusal>;
    fn same_mapping(node: &ReservationNodeData, other: &ReservationNodeData) -> bool;
    fn charges_data(flags: ReservationNodeFlags, protection: ReservationProtection) -> bool;
}

/// Borrowed policy access to the existing guarded store. This carries no MM
/// state, permit or cursor; proposals remain uncommitted owner transactions.
pub trait ReservationPolicyAccess {
    fn is_admitted(&self) -> bool;
    fn has_pending_edit(&self) -> bool;
    fn fork_pending(&self) -> bool;
    fn layout(&self) -> Layout;
    fn next_range(&mut self, address: UserVa) -> Option<ReservationRange>;
    /// The lowest free arena range of `len` bytes, skipping owed returns.
    fn first_fit(&mut self, len: GuestLen) -> Option<UserVa>;
    /// Whether an owed return (retired stage-1 leaves whose frames the
    /// owner has not settled) overlaps `range`: its VA is not placeable.
    fn return_owed_within(&self, range: ReservationRange) -> bool;
    fn in_layout(&self, range: ReservationRange) -> bool;
    fn mapping(&mut self, address: UserVa) -> Option<Mapping>;
    fn run_covering(&mut self, range: ReservationRange) -> Option<ReservationNodeData>;
    fn pending_result(&self) -> Option<UserVa>;
    fn write_pending_backing(&mut self, backing: HostBackingIdentity) -> Result<(), Refusal>;
    /// Decide a byte-break change to `requested`, uncommitted
    /// ([`Decision::Policy`]): this reads the root and writes nothing.
    fn byte_break_change(&self, requested: UserVa) -> PolicyChange;
    fn refuse(&mut self, request: ReservationRequest) -> Result<(), Refusal>;
    fn propose(&mut self, proposal: ReservationProposal) -> Result<Decision, Refusal>;
}

/// Native allocator adapter, called only after the root guard is consumed.
///
/// # Safety
/// Allocations must cover the returned receipt and remain live until freed.
/// Published allocations belong to the carrier store until carrier teardown.
pub unsafe trait ReservationMetadataAllocator {
    fn allocate_with_extent(
        &self,
        layout: core::alloc::Layout,
    ) -> Result<(*mut u8, crate::ExtentGrantReceipt), MetadataMiss>;
    fn deallocate(&self, ptr: *mut u8, layout: core::alloc::Layout);
}

/// Why a [`ReservationMetadataAllocator`] had no extent for a request
/// (#3085). The two answers mean opposite things to the caller, so they are
/// separate values, never one `None`.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum MetadataMiss {
    /// The allocator has a carrier grant request in flight for this
    /// requester (its own, or a peer's single-flight request it now also
    /// owes a boundary for), and marked the requester's boundary as owing
    /// host work. Not now: leave through that boundary, which serves the
    /// grant, then rerun the operation once against the granted extent.
    GrantPending,
    /// No extent can serve the request: the carrier denied the grant, or
    /// this venue has no grant source beyond its bootstrap arena. Memory
    /// is exhausted (Linux `ENOMEM`).
    Exhausted,
}

/// Who learns that a carrier metadata publication window closed: a node
/// bank or residency segment append (#3085). An appender that meets the
/// window held, or a metadata grant in flight, is "not now": it parks on
/// its space's `SpaceWaitCause::Metadata`, observed before it tried. Every
/// window close therefore wakes that cause, and every append takes its
/// waiters as a parameter, so a close without the wake cannot be written.
pub trait MetadataWaiters {
    fn wake_metadata_waiters(&self);
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> MetadataWaiters
    for carrick_sched_core::spaces::notification::SpaceReleaseVenue<'_, C>
{
    fn wake_metadata_waiters(&self) {
        self.zone.notify_metadata_waiters(*self);
    }
}

/// A venue with no zone has no notification source, so no task can be
/// parked on its Metadata cause: there is nobody to wake.
impl<W: MetadataWaiters> MetadataWaiters for Option<W> {
    fn wake_metadata_waiters(&self) {
        if let Some(waiters) = self {
            waiters.wake_metadata_waiters();
        }
    }
}

/// A zone-less venue (a host model or unit test): nobody to wake.
pub const NO_METADATA_WAITERS: Option<
    carrick_sched_core::spaces::notification::SpaceReleaseVenue<'static>,
> = None;

/// The append flag of one carrier metadata directory.
pub trait PublicationFlag {
    /// Take the window; `false` when another appender holds it.
    fn try_open(&self) -> bool;
    fn close(&self);
}
impl PublicationFlag for core::sync::atomic::AtomicU32 {
    fn try_open(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }
    fn close(&self) {
        self.store(0, core::sync::atomic::Ordering::Release);
    }
}
impl PublicationFlag for core::sync::atomic::AtomicU64 {
    fn try_open(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }
    fn close(&self) {
        self.store(0, core::sync::atomic::Ordering::Release);
    }
}

/// One held metadata append window (#3085). It never blocks: a held window
/// is refused at [`Self::open`], and its holder's close, on every exit
/// path, wakes the Metadata waiters the refused appender parked on.
#[must_use = "the window closes, and wakes its waiters, when dropped"]
pub struct MetadataPublicationWindow<'a, F: PublicationFlag, W: MetadataWaiters + ?Sized> {
    flag: &'a F,
    waiters: &'a W,
}
impl<'a, F: PublicationFlag, W: MetadataWaiters + ?Sized> MetadataPublicationWindow<'a, F, W> {
    pub fn open(flag: &'a F, waiters: &'a W) -> Option<Self> {
        // Lazily: a guard built for a refused open would close, in its
        // drop, the window its holder still owns.
        flag.try_open().then(|| Self { flag, waiters })
    }
}
impl<F: PublicationFlag, W: MetadataWaiters + ?Sized> Drop for MetadataPublicationWindow<'_, F, W> {
    fn drop(&mut self) {
        self.flag.close();
        self.waiters.wake_metadata_waiters();
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum Refusal {
    Busy,
    PreparedConflict,
    Stale,
    Invalid,
    Collision,
    Hole,
    ForeignMapping,
    Limit,
    MetadataRequired,
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
#[repr(C)]
pub struct Layout {
    pub heap: ReservationRange,
    pub arena: ReservationRange,
    /// Personality-owned wire payload. Core never interprets its words.
    pub policy: ReservationPolicyPayload,
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
#[repr(transparent)]
pub struct ReservationPolicyPayload([u64; 5]);
impl ReservationPolicyPayload {
    pub const fn new(words: [u64; 5]) -> Self {
        Self(words)
    }
    pub const fn words(self) -> [u64; 5] {
        self.0
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum Placement {
    Anywhere,
    Hint(u64),
    Fixed(u64),
    NoReplace(u64),
}

/// Destination intent interpreted by the selected reservation client.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum MoveTarget {
    /// No `MREMAP_MAYMOVE`: resize in place or fail with ENOMEM.
    InPlace,
    /// `MREMAP_MAYMOVE`: resize in place when the following range is free,
    /// otherwise relocate to a first-fit arena range.
    MayMove,
    /// `MREMAP_MAYMOVE | MREMAP_FIXED`: relocate to exactly this address,
    /// replacing root-editable anonymous nodes there.
    Fixed(u64),
    /// `MREMAP_MAYMOVE | MREMAP_DONTUNMAP` (with `MREMAP_FIXED` when
    /// `Some`): the source mapping stays, and a same-size destination is
    /// prepared with the source's protection and attributes.
    KeepSource(Option<u64>),
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum Decision {
    Complete(u64),
    Work(ReservationRequest),
    /// A change to the policy value alone (a same-page `brk`: the byte
    /// break moves, no mapping does), decided and not committed. A decision
    /// changes nothing (#3225): the caller that serves the call commits it
    /// under the guard that decided it; a reprobe drops it.
    Policy(PolicyChange),
}

/// An uncommitted policy-value change ([`Decision::Policy`]), stamped with
/// the root generation it was decided against. Committing it under a root
/// whose generation moved since is `Stale`, so a decision commits at most
/// once, and never over a newer change.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct PolicyChange {
    value: UserVa,
    result: u64,
    generation: ReservationGeneration,
}

impl PolicyChange {
    /// The root's own decision: `value` becomes the policy value and the
    /// call answers `result`, if the root is still at `generation`.
    pub const fn decided(value: UserVa, result: u64, generation: ReservationGeneration) -> Self {
        Self {
            value,
            result,
            generation,
        }
    }
    pub const fn value(&self) -> UserVa {
        self.value
    }
    pub const fn result(&self) -> u64 {
        self.result
    }
    pub const fn generation(&self) -> ReservationGeneration {
        self.generation
    }
}

/// Inputs to one uncommitted reservation edit; this record grants no authority.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct ReservationProposal {
    pub range: ReservationRange,
    pub protection: ReservationProtection,
    pub operation: ReservationOperation,
    pub result: UserVa,
    pub policy_value: UserVa,
    pub require_coverage: bool,
    pub source: Option<ReservationRange>,
    pub flags: ReservationNodeFlags,
}
