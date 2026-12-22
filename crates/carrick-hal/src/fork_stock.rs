//! Carrier custody of in-kernel fork stock, shared by every guest ISA.
//!
//! A guest kernel forks without a host process: a stopped CPU borrows
//! physical page-table pages and one lifecycle record from this custody
//! through the ISA-neutral fork-stock crossing (`HVC #6` on AArch64, port I/O
//! on x86), settles the loan (commit or abort), and later retires the child's
//! memory with [`NativeChildRetire`]. Retired stock enters QUARANTINE and only
//! returns to the reusable stock once
//!
//! 1. the retiring MM is not the MM of the CPU servicing the reclaim,
//! 2. the carrier proves no zone slot has that MM installed, and
//! 3. its tables and lifecycle record have been cleared and its address tag
//!    (the AArch64 ASID) retired with its TLB invalidation acknowledged.
//!
//! Every ISA and host shares this one state machine. A carrier supplies only
//! its mechanics: the child address tag ([`ChildAddressTags`]), the grant
//! accounting of loaned table pages ([`ForkTableLedger`]), and the physical
//! closures that check, clear and observe guest memory.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use carrick_core_abi::mm::{BrokenRelease, ReleaseOutcome, ReleaseWait};
use carrick_el1_abi::{
    ChildRetireRefusal, ExecutionBinding, ForkCapacityResource, ForkLifecycleLoan,
    ForkStockExchange, ForkStockLoan, ForkStockRefusal, ForkStockSettlement, MmReleaseReceipt,
    NativeChildRetire, ReservationMm, RetiredReturns,
};
use carrick_guest_arch::{AddressContext, Asid, CpuId, RootGpa};

use crate::asid::{AsidAllocator, AsidError, AsidGeneration};

/// The retained service does not serve this exact host-file request.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct NativeHostFileRefused;

/// A retained service's answer to one native host-file request.
pub enum NativeHostFileReply {
    /// The reply is written in the record. A private-mapping record also
    /// hands over its retained byte source, which the carrier registers for
    /// the caller's MM before acknowledging.
    Replied(Option<std::sync::Arc<dyn HostBackingRetention>>),
    /// No reply was written: the request would block on a host object
    /// (#231). The transport acknowledges an owner wait on the requesting
    /// member's host-readiness queue from this revision, sampled before the
    /// probe ([`carrick_core_abi::PortalWaitCause::HostReadiness`]).
    HostReadyWait { revision: u64 },
}

impl NativeHostFileReply {
    /// The owner wait the transport acknowledges for `requester`, or `None`
    /// for a written reply.
    pub fn owner_wait(
        &self,
        requester: carrick_core_abi::El1MmHandle,
    ) -> Option<carrick_core_abi::PortalOwnerWait> {
        match self {
            Self::Replied(_) => None,
            Self::HostReadyWait { revision } => Some(
                carrick_core_abi::PortalOwnerWait::host_readiness(requester, *revision),
            ),
        }
    }
}

/// Strong custody of an opaque byte source, independent of its original MM.
/// The implementing source owner authenticates the handle and generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostBackingRead {
    identity: carrick_el1_abi::HostBackingIdentity,
    length: usize,
}
impl HostBackingRead {
    pub fn new(identity: carrick_el1_abi::HostBackingIdentity, length: usize) -> Option<Self> {
        (length != 0
            && length as u64 <= carrick_el1_abi::EL1_FRAME_GRANT_TARGET_SIZE
            && identity.advance(length as u64).is_some())
        .then_some(Self { identity, length })
    }
    pub fn identity(self) -> carrick_el1_abi::HostBackingIdentity {
        self.identity
    }
    pub fn length(self) -> usize {
        self.length
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostBackingReadError {
    Inaccessible,
    Stale,
    Unavailable,
}

/// `(st_dev, st_ino, st_size)` read from a retained host file via `fstat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFileMetadata {
    pub device: u64,
    pub inode: u64,
    pub len: u64,
}

pub trait HostBackingRetention: Send + Sync {
    fn identity(&self) -> carrick_el1_abi::HostBackingIdentity;
    /// Returns a bounded readable prefix; no bytes beyond a backing fault are supplied.
    fn read(&self, request: HostBackingRead) -> Result<Vec<u8>, HostBackingReadError>;
    /// A duplicate of the retained host file's descriptor, for a carrier that
    /// maps the file's own pages as a shared file window (#1338). `None` for
    /// a source with no host file (a loaded image, an in-memory file, or host
    /// descriptor pressure).
    fn host_file(&self) -> Option<std::os::fd::OwnedFd> {
        None
    }
    /// Whether this retained source represents a live `MAP_SHARED` window
    /// rather than a private copy-on-write byte source.
    fn is_shared_window(&self) -> bool {
        false
    }
    /// Device, inode, and byte length read directly via `fstat` without
    /// duplicating the descriptor (#2975 Codex P0 #4).
    fn host_file_metadata(&self) -> Option<HostFileMetadata> {
        None
    }
}

/// The personality's live executable object retained by a memory owner.
/// Fork shares this identity; exec replaces it only in the successor MM.
pub trait ExecutableIdentity: core::fmt::Debug + Send + Sync {
    fn display_path(&self) -> String;
}

/// Sources inherited from an exact, live committed child. Source identities
/// belong to byte custody, never to the resident-frame inventory.
#[derive(Default, Clone)]
pub struct ForkHostBackingCustody {
    executable: Option<std::sync::Arc<dyn ExecutableIdentity>>,
    sources: BTreeMap<(NonZeroU64, NonZeroU64), std::sync::Arc<dyn HostBackingRetention>>,
    /// The sources retained for a shared file window
    /// ([`carrick_core_abi::host_file::HostFileOp::MapShared`], #1338): a
    /// fault maps the file's own pages for them and never copies bytes.
    windows: std::collections::BTreeSet<(NonZeroU64, NonZeroU64)>,
}
impl ForkHostBackingCustody {
    pub fn bind_executable(&mut self, executable: std::sync::Arc<dyn ExecutableIdentity>) {
        self.executable = Some(executable);
    }

    pub fn executable(&self) -> Option<std::sync::Arc<dyn ExecutableIdentity>> {
        self.executable.clone()
    }

    /// Retire the request's released sources before admitting one more private
    /// mapping. Exhaustion is a completed Linux ENOMEM reply, never a carrier
    /// invariant failure. Non-mapping records need no source admission.
    pub fn prepare_private_mapping(
        &mut self,
        record: &mut [u8],
    ) -> Result<bool, carrick_core_abi::host_file::HostFileRecordError> {
        use carrick_core_abi::host_file::{
            HostFileOp, HostFileRecordError, HostFileRequestView, MapSourceReply,
        };
        let view = HostFileRequestView::parse(record)?;
        if !matches!(
            view.header().op,
            HostFileOp::MapPrivate | HostFileOp::MapShared
        ) {
            return Ok(true);
        }
        let releases =
            MapSourceReply::decode_releases(view.input()).ok_or(HostFileRecordError::Invalid)?;
        for release in releases {
            self.release(release.handle, release.generation);
        }
        if self.len() >= 1024 {
            view.reply(carrick_abi::LINUX_ENOMEM.guest_retval(), &[])?;
            return Ok(false);
        }
        Ok(true)
    }

    pub fn inherit(&mut self, source: std::sync::Arc<dyn HostBackingRetention>) {
        let identity = source.identity();
        self.sources
            .insert((identity.handle(), identity.generation()), source);
    }

    /// Retain a source for a shared file window: [`Self::inherit`], marked
    /// so that [`Self::is_window`] answers for it.
    pub fn inherit_window(&mut self, source: std::sync::Arc<dyn HostBackingRetention>) {
        let identity = source.identity();
        self.windows
            .insert((identity.handle(), identity.generation()));
        self.inherit(source);
    }

    /// Whether `identity` names a source retained for a shared file window.
    pub fn is_window(&self, identity: carrick_el1_abi::HostBackingIdentity) -> bool {
        self.windows
            .contains(&(identity.handle(), identity.generation()))
    }

    /// Drop one source the MM's reservation owner retired. Unknown
    /// identities are ignored: release is idempotent.
    pub fn release(&mut self, handle: NonZeroU64, generation: NonZeroU64) -> bool {
        self.windows.remove(&(handle, generation));
        self.sources.remove(&(handle, generation)).is_some()
    }

    /// Sources this MM holds.
    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub fn retain(
        &self,
        identity: carrick_el1_abi::HostBackingIdentity,
        owner: impl FnOnce() -> Option<std::sync::Arc<dyn HostBackingRetention>>,
    ) -> Option<std::sync::Arc<dyn HostBackingRetention>> {
        let matches = |source: &std::sync::Arc<dyn HostBackingRetention>| {
            let retained = source.identity();
            retained.handle() == identity.handle() && retained.generation() == identity.generation()
        };
        self.sources
            .get(&(identity.handle(), identity.generation()))
            .cloned()
            .or_else(|| owner().filter(matches))
    }
}
pub use carrick_observability::compat::{ForkAdmissionRefusal, ForkQuarantineState};

#[derive(Debug, Default)]
struct QuarantinedChild {
    supply_indeterminate: bool,
    released: bool,
    absent: bool,
}

/// Bytes in one loaned page-table page.
const TABLE_PAGE_BYTES: u64 = 4096;
const CONTROL_WINDOW_BYTES: u64 = carrick_el1_abi::AARCH64_KERNEL_CONTROL_SIZE as u64;

/// Physical control capacity is exclusive when the ISA copies a supervisor
/// control window. x86 has no such alias; its nonzero wire base is unused by
/// the shared fork walk and therefore consumes no physical control stock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum ControlKind {
    Exclusive,
    Unused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ForkControlCapacity {
    base: u64,
    kind: ControlKind,
}

impl ForkControlCapacity {
    fn exclusive(base: u64) -> Option<Self> {
        (base != 0
            && base.is_multiple_of(CONTROL_WINDOW_BYTES)
            && base.checked_add(CONTROL_WINDOW_BYTES).is_some())
        .then_some(Self {
            base,
            kind: ControlKind::Exclusive,
        })
    }

    pub fn unused(wire_base: u64) -> Option<Self> {
        (wire_base != 0
            && wire_base.is_multiple_of(CONTROL_WINDOW_BYTES)
            && wire_base.checked_add(CONTROL_WINDOW_BYTES).is_some())
        .then_some(Self {
            base: wire_base,
            kind: ControlKind::Unused,
        })
    }

    pub fn base(self) -> u64 {
        self.base
    }

    fn is_exclusive(self) -> bool {
        self.kind == ControlKind::Exclusive
    }
}

/// Admitted CPU execution context for physical grant authentication.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GrantExecution {
    pub cpu: CpuId,
    pub binding: ExecutionBinding,
    pub context: AddressContext<RootGpa>,
}

impl GrantExecution {
    pub fn new(cpu: CpuId, binding: ExecutionBinding, context: AddressContext<RootGpa>) -> Self {
        Self {
            cpu,
            binding,
            context,
        }
    }

    /// Authenticate a stopped lane against its live installed MM and root.
    /// The caller reads the binding and root incarnation from the stopped
    /// lane's current-task atomics, and supplies the observed hardware root.
    /// A sibling vCPU's page-table pause of the same MM is contention, not
    /// a moved identity: the installed lane still runs that root (#1742).
    pub fn from_stopped_lane<C: Copy + Send + Sync + zerocopy::FromZeros>(
        cpu: CpuId,
        binding: ExecutionBinding,
        generation: Option<carrick_guest_arch::ContextGeneration>,
        zone: &carrick_sched_core::ZoneTables<C>,
        root: RootGpa,
    ) -> Option<Self> {
        let slot = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize)?;
        let index = zone.spaces.find(binding.mm.raw())?;
        let grant = zone.spaces.installed_grant(index, binding.mm.raw())?;
        if !binding.issued()
            || zone.installed_space(slot) != binding.mm.raw()
            || root.address().raw() != grant.ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK
        {
            return None;
        }
        Some(Self::new(
            cpu,
            binding,
            AddressContext {
                root,
                mm: carrick_guest_arch::MmGeneration::new(NonZeroU64::new(binding.mm.raw())?),
                generation: generation?,
            },
        ))
    }

    /// The same execution on the same CPU. Only per-CPU slot custody (the
    /// x86 owner file grants, which live in one CPU's portal slot) asks
    /// this; a fork loan belongs to its execution on any CPU and uses
    /// [`Self::is_execution`] (#3250).
    pub fn matches(self, current: Self) -> bool {
        self.cpu == current.cpu
            && self.binding == current.binding
            && self.context == current.context
    }

    /// The same execution, on any CPU: the binding and the address context,
    /// never the CPU. A fork loan belongs to the execution that borrowed it,
    /// so a fork rerun after a park returns it from whichever CPU runs it,
    /// and another task on the borrowing CPU can't (#3250; authority follows
    /// the execution lane).
    pub fn is_execution(self, current: Self) -> bool {
        self.binding == current.binding && self.context == current.context
    }
}

/// Errors returned by the fork-stock service.
#[derive(Debug, PartialEq, Eq)]
pub enum ForkStockServiceError {
    NoPendingLoan,
    StaleExecution,
    LoanMismatch,
    ExposedDirtyTable,
    InvalidRecord,
    MemoryAccessFailed,
    Asid(AsidError),
    /// Quarantined stock is waiting, but the carrier holds no zone
    /// occupancy authority to prove its MM runs nowhere.
    OccupancyUnavailable,
    /// The exact live child has no reusable authenticated table stock.
    DescriptorTableCapacity,
    /// The stock holds fewer table pages than an exec successor build needs.
    /// Not now, never fatal: the exec waits for stock to return.
    SuccessorTableCapacity,
    /// A retired MM's release found a broken invariant: the carrier ends.
    /// Never a deferral the next drain retries (#3132).
    BrokenRelease(BrokenRelease),
    /// A retired MM's release can't finish yet; the wait names what reruns
    /// it. The predecessor stays owed, with nothing else changed.
    ReleaseNotNow(ReleaseWait),
    /// The custody sink releases into another carrier's memory. Refused
    /// before anything moves: a broken invariant of the backend, never
    /// contention.
    ForeignCustodySink,
    /// The stock already holds a loan or a custody, each keyed to the carrier
    /// it was admitted under: its carrier no longer changes.
    CustodyHeld,
}

/// Per-child address-space tag. AArch64 tags every forked root with a
/// carrier ASID; x86 CPL0 runs without PCID and needs none.
pub trait ChildAddressTags {
    type Tag: Copy + core::fmt::Debug + Eq;
    /// `None` when every tag is live or awaiting invalidation.
    fn allocate(&mut self) -> Option<Self::Tag>;
    /// The architectural tag the guest installs with the child root.
    fn wire(tag: Self::Tag) -> Option<Asid>;
    /// Return a tag no translation was ever published under.
    fn release_unpublished(&mut self, tag: Self::Tag) -> Result<(), ForkStockServiceError>;
    /// Retire a published tag. `absence` proves no slot still has the MM
    /// installed, which (installers invalidate before publishing absence)
    /// is the TLB-invalidation acknowledgement for its tag.
    fn retire(
        &mut self,
        tag: ChildTag<Self::Tag>,
        absence: SlotAbsence,
    ) -> Result<(), ForkStockServiceError>;
}

/// A child's address tag bound to the MM it was committed for. Only the
/// stock mints one (at commit), so an absence proof for one MM can never
/// retire the tag of another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildTag<T> {
    tag: T,
    mm: ReservationMm,
}

impl<T: Copy> ChildTag<T> {
    pub(crate) fn bind(tag: T, mm: ReservationMm) -> Self {
        Self { tag, mm }
    }

    pub fn tag(&self) -> T {
        self.tag
    }

    pub fn mm(&self) -> ReservationMm {
        self.mm
    }

    /// The tag, when `absence` proves this tag's own MM absent.
    pub fn discharged_by(&self, absence: &SlotAbsence) -> Option<T> {
        (absence.mm() == self.mm).then_some(self.tag)
    }
}

impl ChildAddressTags for AsidAllocator {
    type Tag = AsidGeneration;

    fn allocate(&mut self) -> Option<AsidGeneration> {
        AsidAllocator::allocate(self).ok()
    }

    fn wire(tag: AsidGeneration) -> Option<Asid> {
        Some(tag.asid())
    }

    fn release_unpublished(&mut self, tag: AsidGeneration) -> Result<(), ForkStockServiceError> {
        AsidAllocator::release_unpublished(self, tag).map_err(ForkStockServiceError::Asid)
    }

    fn retire(
        &mut self,
        tag: ChildTag<AsidGeneration>,
        absence: SlotAbsence,
    ) -> Result<(), ForkStockServiceError> {
        self.retire_absent(tag, absence)
            .map_err(ForkStockServiceError::Asid)
    }
}

/// Address-space tags for a carrier whose roots carry none (x86 CPL0
/// without PCID: every CR3 load drains non-global translations).
#[derive(Clone, Copy, Debug, Default)]
pub struct UntaggedRoots;

impl ChildAddressTags for UntaggedRoots {
    type Tag = ();

    fn allocate(&mut self) -> Option<()> {
        Some(())
    }

    fn wire((): ()) -> Option<Asid> {
        None
    }

    fn release_unpublished(&mut self, (): ()) -> Result<(), ForkStockServiceError> {
        Ok(())
    }

    fn retire(
        &mut self,
        tag: ChildTag<()>,
        absence: SlotAbsence,
    ) -> Result<(), ForkStockServiceError> {
        tag.discharged_by(&absence)
            .ok_or(ForkStockServiceError::InvalidRecord)
    }
}

/// Proof, from the carrier's zone occupancy authority, that no execution
/// slot has an MM installed. Guest installers switch to the maintenance root
/// and invalidate before publishing absence, so this is also the TLB
/// acknowledgement a retired address tag needs. Only [`Self::scan`] mints it.
#[derive(Debug, Eq, PartialEq)]
pub struct SlotAbsence {
    mm: ReservationMm,
}

impl SlotAbsence {
    /// `installed` is every slot's installed space; `None` if any names `mm`.
    pub fn scan(mm: ReservationMm, installed: impl IntoIterator<Item = u64>) -> Option<Self> {
        installed
            .into_iter()
            .all(|space| space != mm.raw())
            .then_some(Self { mm })
    }

    pub fn mm(&self) -> ReservationMm {
        self.mm
    }
}

/// Execution venue for a quarantine drain. A maintenance venue has no active
/// guest MM; it is admitted only after the live hardware root matches the
/// carrier's retained maintenance root. All-slot absence is still required.
#[derive(Clone, Copy, Debug)]
pub struct ReclaimExecution {
    active: Option<ReservationMm>,
}
impl From<ReservationMm> for ReclaimExecution {
    fn from(active: ReservationMm) -> Self {
        Self {
            active: Some(active),
        }
    }
}
impl ReclaimExecution {
    pub fn maintenance_root(live: RootGpa, maintenance: RootGpa) -> Option<Self> {
        (maintenance.address().raw() != 0 && live == maintenance).then_some(Self { active: None })
    }
}

/// Grant accounting for loaned table pages, charged to the borrowing MM.
pub trait ForkTableLedger {
    /// False refuses the grant; nothing was charged for `page`.
    fn grant(&mut self, page: RootGpa, mm: ReservationMm) -> bool;
    fn give_back(&mut self, page: RootGpa, mm: ReservationMm);
}

/// A carrier that keeps no separate grant ledger for fork tables.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTableLedger;

impl ForkTableLedger for NoTableLedger {
    fn grant(&mut self, _: RootGpa, _: ReservationMm) -> bool {
        true
    }

    fn give_back(&mut self, _: RootGpa, _: ReservationMm) {}
}

use carrick_el1_abi::{LIFECYCLE_CONTROLS_OFFSET, LIFECYCLE_SLOT_STRIDE};

/// `count` lifecycle slots starting at `first_page` inside the metadata
/// aperture at `aperture`. Every carrier uses this one slot shape.
pub fn lifecycle_slots(
    aperture: u64,
    first_page: u64,
    count: u64,
) -> Option<Vec<ForkLifecycleLoan>> {
    (0..count)
        .map(|slot| {
            let page = first_page.checked_add(slot.checked_mul(LIFECYCLE_SLOT_STRIDE)?)?;
            ForkLifecycleLoan::new_for_base(
                aperture,
                carrick_guest_arch::KernelVa::new(page),
                carrick_guest_arch::KernelVa::new(page.checked_add(LIFECYCLE_CONTROLS_OFFSET)?),
            )
        })
        .collect()
}

/// Never-issued lifecycle slots behind the reusable records, drawn one at a
/// time when a fork finds none to reuse, so live tasks are not bounded by
/// the records installed at boot (#3012). The reserve is still a fixed run
/// of slots: once it is spent, a fork is a counted `Capacity(Lifecycle)`
/// refusal (records from carrier memory are #3207). Slots leave it in
/// address order and never return to it: a record that comes back joins
/// the reusable stock. Every drawn record is still proven cold at loan time.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LifecycleReserve {
    aperture: u64,
    next: u64,
    end: u64,
}

impl LifecycleReserve {
    /// No reserve: the stock holds only the records it was installed with.
    pub const EMPTY: Self = Self {
        aperture: 0,
        next: 0,
        end: 0,
    };

    /// `count` slots of the one [`lifecycle_slots`] shape from `first_page`
    /// inside the metadata aperture at `aperture`; `None` when any slot
    /// would not be a valid lifecycle loan.
    pub fn new(aperture: u64, first_page: u64, count: u64) -> Option<Self> {
        let end = first_page.checked_add(count.checked_mul(LIFECYCLE_SLOT_STRIDE)?)?;
        if count != 0 {
            // The first and the last slot bound every slot between them.
            lifecycle_slots(aperture, first_page, 1)?;
            lifecycle_slots(aperture, end - LIFECYCLE_SLOT_STRIDE, 1)?;
        }
        Some(Self {
            aperture,
            next: first_page,
            end,
        })
    }

    /// Slots not yet drawn.
    pub fn slots(&self) -> usize {
        usize::try_from((self.end - self.next) / LIFECYCLE_SLOT_STRIDE).unwrap_or(usize::MAX)
    }

    fn overlaps(&self, record: ForkLifecycleLoan) -> bool {
        (self.next..self.end).contains(&record.page.raw())
            || (self.next..self.end).contains(&record.controls.raw())
    }

    /// Take the next slot.
    fn take(&mut self) -> Option<ForkLifecycleLoan> {
        if self.next >= self.end {
            return None;
        }
        let record = lifecycle_slots(self.aperture, self.next, 1)?.pop()?;
        self.next += LIFECYCLE_SLOT_STRIDE;
        Some(record)
    }
}

/// What a carrier's clear of one lifecycle record came to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum LifecycleClear {
    /// The record is zero: it may be issued again.
    Cleared,
    /// A CPU still references one of its thread control slots. Nothing was
    /// written; the same clear succeeds once that reference drops.
    Referenced,
    /// No record this carrier keeps. Nothing was written, and no later
    /// clear succeeds.
    Foreign,
}

impl LifecycleClear {
    pub const fn is_cleared(self) -> bool {
        matches!(self, Self::Cleared)
    }
}

/// The metadata windows a carrier keeps lifecycle records in: its boot
/// stock's and its [`LifecycleReserve`]'s. Each record lies wholly in one.
#[derive(Clone, Copy, Debug)]
pub struct LifecycleWindows<const N: usize>(pub [LifecycleWindow; N]);

impl<const N: usize> LifecycleWindows<N> {
    fn holding(&self, lifecycle: ForkLifecycleLoan) -> Option<LifecycleWindow> {
        self.0
            .iter()
            .copied()
            .find(|window| window.ranges(lifecycle).is_some())
    }

    /// [`LifecycleWindow::prepare_affinity_aliases`] in the window holding
    /// the record.
    pub fn prepare_affinity_aliases(
        self,
        lifecycle: ForkLifecycleLoan,
    ) -> Option<PreparedLifecycleAffinity> {
        self.holding(lifecycle)?.prepare_affinity_aliases(lifecycle)
    }

    /// [`LifecycleWindow::is_zero`] in the window holding the record.
    pub fn is_zero(self, lifecycle: ForkLifecycleLoan) -> bool {
        self.holding(lifecycle)
            .is_some_and(|window| window.is_zero(lifecycle))
    }

    /// [`LifecycleWindow::clear`] in the window holding the record.
    pub fn clear(self, lifecycle: ForkLifecycleLoan) -> LifecycleClear {
        self.holding(lifecycle)
            .map_or(LifecycleClear::Foreign, |window| window.clear(lifecycle))
    }
}

impl<const N: usize> LifecycleHygiene for LifecycleWindows<N> {
    fn is_zero(&self, lifecycle: ForkLifecycleLoan) -> bool {
        LifecycleWindows::is_zero(*self, lifecycle)
    }
    fn clear(&self, lifecycle: ForkLifecycleLoan) -> bool {
        LifecycleWindows::clear(*self, lifecycle).is_cleared()
    }
}

mod lifecycle_hygiene_seal {
    pub trait Sealed {}
    impl Sealed for super::LifecycleWindow {}
    impl<const N: usize> Sealed for super::LifecycleWindows<N> {}
    impl Sealed for Option<super::LifecycleWindow> {}
    #[cfg(test)]
    impl<F: Fn(super::ForkLifecycleLoan) -> bool> Sealed for F {}
}

/// The one lifecycle hygiene policy every carrier implements: an issued
/// record must be proven cold (all zero) and a returned record is cleared
/// before it reenters the stock. A dirty record at loan time is withdrawn.
///
/// External callers cannot claim settlement with a no-op hygiene policy.
/// ```compile_fail,E0277
/// use carrick_el1_abi::ForkLifecycleLoan;
/// use carrick_hal::fork_stock::LifecycleHygiene;
/// struct NoOp;
/// impl LifecycleHygiene for NoOp {
///     fn is_zero(&self, _: ForkLifecycleLoan) -> bool { true }
///     fn clear(&self, _: ForkLifecycleLoan) -> bool { true }
/// }
/// ```
pub trait LifecycleHygiene: lifecycle_hygiene_seal::Sealed {
    fn is_zero(&self, lifecycle: ForkLifecycleLoan) -> bool;
    fn clear(&self, lifecycle: ForkLifecycleLoan) -> bool;
}

impl LifecycleHygiene for LifecycleWindow {
    fn is_zero(&self, lifecycle: ForkLifecycleLoan) -> bool {
        LifecycleWindow::is_zero(*self, lifecycle)
    }
    fn clear(&self, lifecycle: ForkLifecycleLoan) -> bool {
        LifecycleWindow::clear(*self, lifecycle).is_cleared()
    }
}

impl LifecycleHygiene for Option<LifecycleWindow> {
    fn is_zero(&self, lifecycle: ForkLifecycleLoan) -> bool {
        self.is_some_and(|window| window.is_zero(lifecycle))
    }
    fn clear(&self, lifecycle: ForkLifecycleLoan) -> bool {
        self.is_some_and(|window| window.clear(lifecycle).is_cleared())
    }
}

#[cfg(test)]
impl<F: Fn(ForkLifecycleLoan) -> bool> LifecycleHygiene for F {
    fn is_zero(&self, lifecycle: ForkLifecycleLoan) -> bool {
        self(lifecycle)
    }
    fn clear(&self, lifecycle: ForkLifecycleLoan) -> bool {
        self(lifecycle)
    }
}

/// Host view of a guest metadata window that holds lifecycle records, so a
/// carrier can prove an issued record is cold storage and clear a returned
/// one before it reenters the stock.
#[derive(Clone, Copy, Debug)]
pub struct LifecycleWindow {
    host: core::ptr::NonNull<u8>,
    va: u64,
    len: u64,
}

/// Prepared control aliases of one cold lifecycle loan. The carrier retains
/// the underlying metadata mapping through the loan and its eventual reclaim.
#[must_use = "publish aliases only after the matching loan is accepted"]
pub struct PreparedLifecycleAffinity {
    controls: core::ptr::NonNull<carrick_el1_abi::ThreadControlSlot>,
    guest_controls: carrick_guest_arch::GuestVa,
    count: usize,
}
impl PreparedLifecycleAffinity {
    /// Publish only after the owner accepted the matching loan. No fallible
    /// operation remains: preparation checked the entire retained array.
    pub fn publish(self) {
        let stride = core::mem::size_of::<carrick_el1_abi::ThreadControlSlot>();
        for index in 0..self.count {
            // SAFETY: preparation checked the complete aligned control array;
            // the carrier's stock custody retains its mapping through reclaim.
            let control = unsafe { &*self.controls.as_ptr().add(index) };
            let guest = carrick_guest_arch::GuestVa::new(
                self.guest_controls.raw() + (index * stride) as u64,
            );
            // SAFETY: LifecycleWindow licenses these host/guest aliases of the
            // same retained allocation, including the complete authority cell.
            unsafe {
                control.publish_affinity_aliases(guest);
            }
        }
    }
}

impl LifecycleWindow {
    /// # Safety
    /// `host` must remain valid for reads and writes of `len` bytes while
    /// this window or any derived alias-publication token/source is used,
    /// and must back guest kernel VAs `va..va + len`.
    pub unsafe fn new(host: core::ptr::NonNull<u8>, va: u64, len: u64) -> Self {
        Self { host, va, len }
    }

    fn ranges(self, lifecycle: ForkLifecycleLoan) -> Option<[(*mut u8, usize); 2]> {
        let range = |va: u64, len: usize| -> Option<(*mut u8, usize)> {
            let start = va.checked_sub(self.va)?;
            if start.checked_add(u64::try_from(len).ok()?)? > self.len {
                return None;
            }
            // SAFETY: the constructor licensed `len` host bytes at `host`.
            let ptr = unsafe { self.host.as_ptr().add(usize::try_from(start).ok()?) };
            Some((ptr, len))
        };
        let controls = core::mem::size_of::<carrick_el1_abi::ThreadControlSlot>()
            * (carrick_el1_abi::THREAD_POOL_ENTRIES + 1);
        Some([
            range(
                lifecycle.page.raw(),
                core::mem::size_of::<carrick_el1_abi::ThreadLifecyclePage>(),
            )?,
            range(lifecycle.controls.raw(), controls)?,
        ])
    }

    /// Prepare an infallible alias publication from cold retained storage.
    /// Preparation itself writes nothing, so a refused loan remains cold.
    pub fn prepare_affinity_aliases(
        self,
        lifecycle: ForkLifecycleLoan,
    ) -> Option<PreparedLifecycleAffinity> {
        let ranges = self.ranges(lifecycle)?;
        let (controls, len) = ranges[1];
        let stride = core::mem::size_of::<carrick_el1_abi::ThreadControlSlot>();
        if !controls
            .addr()
            .is_multiple_of(core::mem::align_of::<carrick_el1_abi::ThreadControlSlot>())
            || !len.is_multiple_of(stride)
            || lifecycle
                .page
                .raw()
                .checked_add(core::mem::size_of::<carrick_el1_abi::ThreadLifecyclePage>() as u64)?
                > lifecycle.controls.raw()
        {
            return None;
        }
        lifecycle.controls.raw().checked_add(len as u64)?;
        if !self.is_zero(lifecycle) {
            return None;
        }
        Some(PreparedLifecycleAffinity {
            controls: core::ptr::NonNull::new(controls.cast())?,
            guest_controls: carrick_guest_arch::GuestVa::new(lifecycle.controls.raw()),
            count: len / stride,
        })
    }

    /// True when the record's page and controls are all zero.
    pub fn is_zero(self, lifecycle: ForkLifecycleLoan) -> bool {
        self.ranges(lifecycle).is_some_and(|ranges| {
            ranges.iter().all(|(ptr, len)| {
                // SAFETY: in-window bytes; the record is unexposed while
                // its custody is decided by a stopped CPU.
                unsafe { core::slice::from_raw_parts(*ptr, *len) }
                    .iter()
                    .all(|byte| *byte == 0)
            })
        })
    }

    /// Zero the record when none of its thread control slots is still
    /// referenced by the process graph.
    pub fn clear(self, lifecycle: ForkLifecycleLoan) -> LifecycleClear {
        let Some(ranges) = self.ranges(lifecycle) else {
            return LifecycleClear::Foreign;
        };
        let (controls_ptr, controls_len) = ranges[1];
        let slot_size = core::mem::size_of::<carrick_el1_abi::ThreadControlSlot>();
        if !controls_ptr
            .addr()
            .is_multiple_of(core::mem::align_of::<carrick_el1_abi::ThreadControlSlot>())
            || !controls_len.is_multiple_of(slot_size)
        {
            return LifecycleClear::Foreign;
        }
        // SAFETY: `ranges` verified the control array lies within the
        // retained metadata window and the pointer is aligned for
        // `ThreadControlSlot`, whose fields are all atomic.
        let controls = unsafe {
            core::slice::from_raw_parts(
                controls_ptr.cast::<carrick_el1_abi::ThreadControlSlot>(),
                controls_len / slot_size,
            )
        };
        // Hold every exclusive reservation until the entire record has
        // been scrubbed. Any concurrent retain fails while these guards
        // exist; a failed reservation drops those already acquired.
        let Some(_resets) = controls
            .iter()
            .map(|control| control.reserve_reset_for_reclaim().ok())
            .collect::<Option<Vec<_>>>()
        else {
            return LifecycleClear::Referenced;
        };
        for (ptr, len) in ranges {
            // SAFETY: in-window bytes of a record no live task or graph
            // entry references.
            unsafe { core::ptr::write_bytes(ptr, 0, len) };
        }
        LifecycleClear::Cleared
    }
}

/// Release the carrier-wide per-MM state a fork child held once it leaves
/// quarantine: every frame-inventory mapping (frames no other MM maps
/// retire) and every COW residency row keyed by the MM. Root-registry and
/// memslot custody stay with the carrier's own memory owner.
///
/// The MM is the one whose editor `absent` proves excluded (a retired
/// child: no published entry names it). Only a successful release mints its
/// [`MmReleaseReceipt`], and the receipt is spent at once on the owed
/// returns the retired MM's root left in `returns`: those slots are freed
/// only now, after the frames they name returned with the MM's inventory.
/// "Not now" when a residency row could not retire yet, or when a root
/// still publishes the MM and owes returns; those returns stay owed, and the
/// next drain reruns this release (idempotent: an emptied MM retires nothing
/// again). `Broken` when the inventory refused ([`crate::MmRetireBroken`]:
/// no drain can repair that) or `absent` names no MM.
pub fn release_child_mm(
    inventory: &dyn crate::PhysicalFrameInventory,
    residency: &carrick_el1_abi::FrameGrantResidencyTable<
        impl carrick_el1_abi::FrameGrantResidencyAccess,
    >,
    returns: &dyn RetiredReturns,
    absent: &carrick_sched_core::ExcludedEditor<'_>,
) -> ReleaseOutcome {
    let mut memory = ReleaseOutcome::Broken(BrokenRelease::at(
        "release_child_mm: the excluded editor names no MM",
    ));
    match MmReleaseReceipt::released(absent, |mm| {
        memory = release_mm_memory(inventory, residency, mm);
        memory.is_done()
    }) {
        None => memory,
        Some(receipt) => ReleaseOutcome::done_or(
            returns.settle_whole_mm(receipt).is_ok(),
            ReleaseWait::OwedReturns,
        ),
    }
}

/// [`release_child_mm`] for a retired MM whose space the guest must first
/// unpublish: "not now" until it has, since only the unpublish proves no EL1
/// editor of the MM can exist.
pub fn release_unpublished_child_mm(
    spaces: &carrick_sched_core::AddressSpaces,
    inventory: &dyn crate::PhysicalFrameInventory,
    residency: &carrick_el1_abi::FrameGrantResidencyTable<
        impl carrick_el1_abi::FrameGrantResidencyAccess,
    >,
    returns: &dyn RetiredReturns,
    absence: &SlotAbsence,
) -> ReleaseOutcome {
    match spaces.unpublished(absence.mm().raw()) {
        Some(absent) => release_child_mm(inventory, residency, returns, &absent),
        None => ReleaseOutcome::NotNow(ReleaseWait::Unpublish),
    }
}

/// Roll back the carrier-wide per-MM state of a fork child that never ran:
/// its fork was refused or aborted before commit, so no EL1 editor ever
/// served it and its root journaled no owed return (fork never copies the
/// parent's owed returns). Only its inventory and residency rows go.
pub fn release_unrun_child_mm(
    inventory: &dyn crate::PhysicalFrameInventory,
    residency: &carrick_el1_abi::FrameGrantResidencyTable<
        impl carrick_el1_abi::FrameGrantResidencyAccess,
    >,
    mm: ReservationMm,
) -> ReleaseOutcome {
    release_mm_memory(inventory, residency, mm)
}

/// The inventory rows, then the residency rows, of one excluded MM. An
/// inventory refusal is `Broken` ([`crate::MmRetireBroken`]); a residency
/// row that can't retire yet (an outstanding transfer pin) is "not now"
/// until the next drain, and leaves the rest intact.
fn release_mm_memory(
    inventory: &dyn crate::PhysicalFrameInventory,
    residency: &carrick_el1_abi::FrameGrantResidencyTable<
        impl carrick_el1_abi::FrameGrantResidencyAccess,
    >,
    mm: ReservationMm,
) -> ReleaseOutcome {
    let Some(generation) = NonZeroU64::new(mm.raw()).map(carrick_guest_arch::MmGeneration::new)
    else {
        return ReleaseOutcome::Broken(BrokenRelease::at(
            "release_mm_memory: the MM's generation is zero",
        ));
    };
    if let Err(broken) = inventory.retire_mm(generation) {
        return ReleaseOutcome::Broken(BrokenRelease::at(broken.invariant()));
    }
    ReleaseOutcome::done_or(
        residency.retire_overlapping(mm.raw(), 0, u64::MAX),
        ReleaseWait::NextDrain,
    )
}

/// A teardown drain [`ForkStock::drain_custody`] refused: the stock, whole,
/// and why.
#[derive(Debug)]
pub struct RefusedDrain<T: ChildAddressTags, C> {
    pub stock: ForkStock<T, C>,
    pub error: ForkStockServiceError,
}

/// Insert a custody record under a key its caller proved vacant before it
/// moved anything. A live record, and the custody it holds, is never
/// overwritten: an occupied key is a broken invariant that ends the carrier.
fn insert_vacant<K: Ord + core::fmt::Debug, V>(map: &mut BTreeMap<K, V>, key: K, value: V) {
    match map.entry(key) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(value);
        }
        std::collections::btree_map::Entry::Occupied(live) => {
            unreachable!(
                "custody record {:?} is live; its caller proved it vacant",
                live.key()
            )
        }
    }
}

/// Ordered key of one MM in carrier custody.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct MmKey(NonZeroU64);

impl MmKey {
    fn of(mm: ReservationMm) -> Option<Self> {
        NonZeroU64::new(mm.raw()).map(Self)
    }

    fn mm(self) -> Option<ReservationMm> {
        ReservationMm::new(self.0.get())
    }
}

/// Authenticated MM execution identity decoded from a stopped
/// [`GrantExecution`]: `None` unless the binding is issued and binds the
/// exact MM its address context runs. This is the single place that rule is
/// enforced across `fork_stock` and `lifecycle_loan`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExecutionIdentity {
    key: MmKey,
    mm: ReservationMm,
    root: RootGpa,
    incarnation: NonZeroU64,
}

impl ExecutionIdentity {
    /// Decode `execution`: `None` unless its binding is issued and binds the
    /// MM its address context runs.
    fn of(execution: GrantExecution) -> Option<Self> {
        let raw = execution.context.mm.raw().get();
        if !execution.binding.issued() || execution.binding.mm.raw() != raw {
            return None;
        }
        let mm = ReservationMm::new(raw)?;
        Some(Self {
            key: MmKey::of(mm)?,
            mm,
            root: execution.context.root,
            incarnation: execution.context.generation.raw(),
        })
    }

    /// Whether a registered root row `(owner, root, context_generation)` of the
    /// stock bound to `carrier` is exactly this execution's MM, root, and
    /// execution `ContextGeneration`.
    fn matches_root(
        self,
        carrier: NonZeroU64,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        context_generation: carrick_guest_arch::ContextGeneration,
    ) -> bool {
        owner.carrier() == carrier
            && owner.mm() == self.mm
            && root == self.root
            && context_generation.raw() == self.incarnation
    }
}

/// Which child rows an authenticated [`ChildIncarnation`] entry accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChildCustodyAccess {
    /// Live child only: committed in `children` and not in `quarantine`.
    Live,
    /// Any committed child in `children`, including one already quarantined
    /// (for terminal supply settlement, indeterminate-supply quarantine, or
    /// idempotent exit).
    Committed,
}

/// The stock-minted full identity of one committed child MM: its carrier, MM,
/// physical root, and owner incarnation.
///
/// Only [`ForkStock`] constructs a `ChildIncarnation`, after authenticating
/// either a stopped [`GrantExecution`] (issued binding whose MM equals its
/// address context's MM, at that context's root and generation) or an
/// admitted [`carrick_el1_abi::El1MmHandle`] /
/// [`carrick_el1_abi::PortalOperation`] and [`RootGpa`] against an existing
/// row in `self.children` under `self.carrier`.
///
/// Every action on a child's custody inside [`ForkStock`] takes a
/// `ChildIncarnation` through one entry point (`child_custody_entry` /
/// `child_custody_entry_mut`), so every custody path refuses a stale
/// incarnation, a foreign context, an unissued binding or a foreign carrier
/// by construction (#4137 round 2 redesign).
///
/// All fields are private and there is no public constructor, so nothing
/// outside [`ForkStock`] can build one:
///
/// Unforgeable identity of one [`ForkStock`] instance: allocated once per
/// [`ForkStock::new`] from a process-wide monotonic counter and kept private so
/// no caller can copy or forge another stock's identity. Zero is permanent
/// exhaustion and never matches any stock (even itself). Every stock-minted
/// key ([`ChildIncarnation`], [`BorrowedExecCommit`], [`ExecPredecessorReceipt`])
/// Process-unique identity of one [`ForkStock`] instance. Every minted token
/// (`ChildIncarnation`, `ExecPredecessorReceipt`, `BorrowedExecCommit`,
/// `CommittedChildRetire`) carries its issuer's `StockId`, so a token minted
/// by stock A is refused by stock B even when both share carrier, MM, root,
/// incarnation, and sequence counters.
///
/// Private field: external code cannot forge a `StockId`:
/// ```compile_fail,E0451
/// let _forged = carrick_hal::fork_stock::StockId(1);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StockId(u64);

impl StockId {
    fn next() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        loop {
            let current = NEXT.load(Ordering::Relaxed);
            if current == 0 || current == u64::MAX {
                return Self(0);
            }
            if NEXT
                .compare_exchange_weak(current, current + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Self(current);
            }
        }
    }

    fn matches(self, other: Self) -> bool {
        self.0 != 0 && self.0 == other.0
    }
}

/// ```compile_fail,E0451
/// let mm = carrick_el1_abi::ReservationMm::new(7).unwrap();
/// let root = carrick_guest_arch::RootGpa::page_aligned(
///     carrick_guest_arch::FrameGpa::new(0x1000),
/// ).unwrap();
/// let _forged = carrick_hal::fork_stock::ChildIncarnation {
///     stock: unreachable!(),
///     key: unreachable!(),
///     carrier: core::num::NonZeroU64::MIN,
///     mm,
///     root,
///     incarnation: core::num::NonZeroU64::MIN,
/// };
/// ```
///
/// The stock's private minting methods are also unreachable outside the stock:
///
/// ```compile_fail,E0624
/// use carrick_hal::fork_stock::{ChildIncarnation, ForkStock, UntaggedRoots};
/// fn forge(
///     stock: &ForkStock<UntaggedRoots>,
///     owner: carrick_el1_abi::El1MmHandle,
///     root: carrick_guest_arch::RootGpa,
/// ) -> Option<ChildIncarnation> {
///     stock.authenticate_child_owner(owner, root, todo!())
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildIncarnation {
    stock: StockId,
    key: MmKey,
    carrier: NonZeroU64,
    mm: ReservationMm,
    root: RootGpa,
    incarnation: NonZeroU64,
}

impl ChildIncarnation {
    /// The one place a [`ChildIncarnation`] is compared with a committed
    /// child row under the issuing `stock` and its `carrier`.
    fn matches<Tag, C>(
        self,
        stock: StockId,
        carrier: NonZeroU64,
        row: &CommittedChild<Tag, C>,
    ) -> bool {
        self.stock.matches(stock)
            && self.carrier == carrier
            && row.owner.carrier() == carrier
            && row.owner.mm() == self.mm
            && row.root == self.root
            && row.owner.incarnation() == self.incarnation
    }
}

/// Admitted physical custody reserved for a pending fork loan during
/// preparation, before child publication. Consumed infallibly when the
/// child commits, or dropped on abort to release its physical pins.
#[derive(Debug)]
pub struct AdmittedForkCustody<C> {
    loan_id: NonZeroU64,
    child_key: MmKey,
    parent_key: MmKey,
    child_used: usize,
    parent_used: usize,
    completion: carrick_el1_abi::PortalForkCompletion,
    physical: C,
}

impl<C> AdmittedForkCustody<C> {
    pub fn completion(&self) -> carrick_el1_abi::PortalForkCompletion {
        self.completion
    }

    pub fn physical(&self) -> &C {
        &self.physical
    }
}

/// Outstanding physical loan held by one stopped CPU.
#[derive(Debug)]
pub struct PendingForkLoan<T, C = ()> {
    pub loan: ForkStockLoan,
    pub execution: GrantExecution,
    pub child_tables: Vec<RootGpa>,
    pub parent_tables: Vec<RootGpa>,
    pub lifecycle: ForkLifecycleLoan,
    pub control: ForkControlCapacity,
    pub tag: T,
    admitted: Option<AdmittedForkCustody<C>>,
}

impl<T, C> PendingForkLoan<T, C> {
    pub fn admitted_custody(&self) -> Option<&AdmittedForkCustody<C>> {
        self.admitted.as_ref()
    }
}

/// A settled child whose memory is live in the guest owner graph.
#[derive(Debug)]
struct CommittedChild<T, C> {
    owner: carrick_el1_abi::El1MmHandle,
    root: RootGpa,
    lifecycle: Option<ForkLifecycleLoan>,
    control: Option<ForkControlCapacity>,
    tag: ChildTag<T>,
    /// Carrier authenticated physical allocations inherited by this MM.
    /// They stay pinned through quarantine and drop only after neutral release.
    physical: C,
}

/// Exact predecessor custody retained after an exec owner atomically moves a
/// child to its successor MM.  The old tables, address tag, and physical pins
/// remain unavailable until the execution venue proves that no CPU still has
/// the predecessor installed.
#[derive(Debug)]
struct ExecPredecessor<T, C> {
    predecessor: ReservationMm,
    successor: ReservationMm,
    tag: Option<ChildTag<T>>,
    tables: Vec<RootGpa>,
    physical: ExecPredecessorPhysical<C>,
    released: bool,
}

#[derive(Debug)]
enum ExecPredecessorPhysical<C> {
    /// PID 1's original image never entered fork-stock child custody. The
    /// shared child-release closure must not see it; #874 tracks retaining
    /// and releasing its root frame/residency owner explicitly.
    Root,
    /// A stock child's custody, keyed by the owner it served.
    Child(carrick_el1_abi::El1MmHandle, C),
}

/// Which MM an exec replaces: one this stock holds (a fork child's, or a
/// run root's earlier exec successor), whose lifecycle and control rows and
/// tables move with it, or the carrier root's boot-built MM, which has none
/// and leaves no stock tables behind.
///
/// A borrowing vfork child's exec (#3799) is [`Self::Borrowed`]: its
/// predecessor is the lender's MM, which the lender still owns and runs on.
/// That commit moves only the child's lent lifecycle record and control
/// window to the successor, leaves every row of the lender's MM untouched
/// and owes no predecessor settlement ([`ExecCommit::Borrowed`]).
///
/// A lender whose MM a vfork borrower may still hold execs in a retained
/// form ([`Self::RetainedChild`], [`Self::RetainedRoot`]): its lifecycle
/// moves to the successor while the old MM stays live and serviceable, never
/// quarantined, until its last holder retires it through
/// [`ForkStock::retire_child`]. The ring's loan table decides that form
/// ([`carrick_el1_abi::ExecPredecessorCustody`]); the stock applies it and
/// refuses a replacing form for an MM its own records still lend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecPredecessorForm {
    Child,
    Root,
    /// A stock child the ring retained for its vfork borrowers.
    RetainedChild,
    /// The boot-built root MM the ring retained for its vfork borrowers.
    RetainedRoot,
    /// The borrowing child's loan, and the borrower it was lent to.
    Borrowed(LifecycleLoanId, carrick_el1_abi::VforkBorrower),
}

impl ExecPredecessorForm {
    /// The owned form `stock_child` selects, under the ring's `custody`
    /// decision for the predecessor.
    pub fn owned(stock_child: bool, custody: carrick_el1_abi::ExecPredecessorCustody) -> Self {
        use carrick_el1_abi::ExecPredecessorCustody::{Replace, Retain};
        match (stock_child, custody) {
            (true, Replace) => Self::Child,
            (true, Retain) => Self::RetainedChild,
            (false, Replace) => Self::Root,
            (false, Retain) => Self::RetainedRoot,
        }
    }
}

/// What an exec commit leaves the venue: a predecessor it must settle once
/// no slot has it installed, or nothing to settle because a vfork loan keeps
/// the predecessor live (the borrower execs away, or its lender does).
#[must_use = "record every exec commit in `ExecPredecessorCustody`"]
#[derive(Debug, Eq, PartialEq)]
pub enum ExecCommit<T> {
    Replaced(ExecPredecessorReceipt<T>),
    Borrowed(BorrowedExecCommit<T>),
}

impl<T: Copy> ExecCommit<T> {
    /// The successor MM the exec committed to.
    pub const fn successor(&self) -> ReservationMm {
        match self {
            Self::Replaced(receipt) => receipt.successor,
            Self::Borrowed(commit) => commit.successor,
        }
    }

    /// The successor's address-space tag.
    pub const fn successor_tag(&self) -> T {
        match self {
            Self::Replaced(receipt) => receipt.successor_tag,
            Self::Borrowed(commit) => commit.successor_tag,
        }
    }

    /// The predecessor settlement this commit owes, if any.
    pub fn owed_settlement(self) -> Option<ExecPredecessorReceipt<T>> {
        match self {
            Self::Replaced(receipt) => Some(receipt),
            Self::Borrowed(_) => None,
        }
    }
}

/// An exec commit whose predecessor stays live for a vfork loan (#3799): the
/// process lifecycle moved to the successor, and the lent MM was left intact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedExecCommit<T> {
    stock: StockId,
    lender: ReservationMm,
    successor: ReservationMm,
    successor_tag: T,
    /// The exact stock child the predecessor was at the commit (never the
    /// boot-built root MM), either retained by its own lender exec
    /// ([`ExecPredecessorForm::RetainedChild`]) or borrowed from a stock
    /// child ([`ExecPredecessorForm::Borrowed`]): only that incarnation's
    /// settlement may retire it with
    /// [`carrick_el1_abi::ExecCommitEffects::PREDECESSOR_RETIRED`], never a
    /// newer child that took the same MM after it was reclaimed.
    retained_child: Option<ChildIncarnation>,
}

impl<T: Copy> BorrowedExecCommit<T> {
    pub const fn lender(self) -> ReservationMm {
        self.lender
    }

    pub const fn successor(self) -> ReservationMm {
        self.successor
    }

    pub const fn successor_tag(self) -> T {
        self.successor_tag
    }
}

/// Neutral verdict returned by [`ForkStock::settle_borrowed_exec`] (#3799):
/// either the predecessor stayed open (`Kept`) or a retained stock child was
/// quarantined and the backend owes a quarantine drain (`DrainOwed`).
///
/// The rule "a borrowed exec settlement that quarantines a child owes a
/// quarantine drain, and a drain failure is never discarded" lives here once
/// for every backend: neither backend inspects
/// `ExecCommitEffects::PREDECESSOR_RETIRED` itself.
///
/// ```compile_fail,E0451
/// let _ = carrick_hal::fork_stock::BorrowedExecDrain {
///     quarantined: carrick_el1_abi::ReservationMm::new(1).unwrap(),
///     disarmed: true,
/// };
/// ```
#[must_use = "a borrowed exec settlement that quarantined a child owes a quarantine drain"]
#[derive(Debug)]
pub enum BorrowedExecSettlement {
    /// The predecessor stayed live for its remaining holders; no drain is owed.
    Kept,
    /// A retained stock child was quarantined; consume this token via
    /// [`BorrowedExecSettlement::finish_drain`] or [`BorrowedExecDrain::drain`].
    DrainOwed(BorrowedExecDrain),
}

impl BorrowedExecSettlement {
    /// Whether this settlement quarantined a child and owes a drain.
    pub const fn is_drain_owed(&self) -> bool {
        matches!(self, Self::DrainOwed(_))
    }

    /// Consume this settlement verdict under one neutral error policy:
    /// `Kept` returns `Ok(())` without running `drain`; `DrainOwed` disarms
    /// its token and runs `drain`, propagating any error verbatim.
    pub fn finish_drain<E>(self, drain: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        match self {
            Self::Kept => Ok(()),
            Self::DrainOwed(token) => token.drain(drain),
        }
    }
}

/// One-shot obligation to drain the fork quarantine after
/// [`ForkStock::settle_borrowed_exec`] quarantined a retained stock child.
///
/// Dropping this token without calling [`Self::drain`] (directly or via
/// [`BorrowedExecSettlement::finish_drain`]) is fatal (`carrick_fatal!`), so a
/// backend cannot silently skip the owed drain.
#[must_use = "consume a quarantined borrowed-exec drain token via `drain` or `finish_drain`"]
#[derive(Debug)]
pub struct BorrowedExecDrain {
    quarantined: ReservationMm,
    disarmed: bool,
}

impl BorrowedExecDrain {
    /// The quarantined stock child MM whose retirement triggered this drain.
    pub const fn quarantined(&self) -> ReservationMm {
        self.quarantined
    }

    /// Run the backend's quarantine drain mechanics once, disarming this token
    /// and propagating the drain's result without discarding errors.
    pub fn drain<E>(mut self, run: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        self.disarmed = true;
        run()
    }
}

impl Drop for BorrowedExecDrain {
    fn drop(&mut self) {
        if !self.disarmed && !std::thread::panicking() {
            carrick_fatal::carrick_fatal!(
                "hal::fork_stock",
                "borrowed exec settlement quarantined mm {} without running its owed quarantine drain",
                self.quarantined.raw()
            );
        }
    }
}

/// Linear one-shot identity for an adopted exec predecessor awaiting owner
/// settlement. Neither `Copy` nor `Clone`: adopting a receipt once consumes it
/// so it cannot be duplicated into [`ExecPredecessorCustody`] or settled twice.
/// Carries the issuing [`StockId`], exact [`ChildIncarnation`], and exact
/// [`carrick_el1_abi::El1MmHandle`] of the successor so retirement custody
/// matches the exact authenticated child identity rather than a bare MM number.
/// Only the issuing [`ForkStock`] can construct one:
///
/// ```compile_fail,E0451
/// let mm = carrick_el1_abi::ReservationMm::new(7).unwrap();
/// let _forged = carrick_hal::fork_stock::ExecPredecessorReceipt::<()> {
///     stock: unreachable!(),
///     sequence: core::num::NonZeroU64::MIN,
///     predecessor: mm,
///     successor: mm,
///     successor_child: unreachable!(),
///     successor_tag: (),
/// };
/// ```
///
/// Duplicating a receipt across two `adopt` calls is rejected at compile time:
///
/// ```compile_fail,E0382
/// use carrick_hal::exec_owner::AdoptedExecCustody;
/// use carrick_hal::fork_stock::{ExecPredecessorCustody, ExecPredecessorReceipt};
/// fn duplicate(
///     q: &mut ExecPredecessorCustody<()>,
///     a1: AdoptedExecCustody,
///     a2: AdoptedExecCustody,
///     r: ExecPredecessorReceipt<()>,
/// ) {
///     let _ = q.adopt(a1, r);
///     let _ = q.adopt(a2, r);
/// }
/// ```
#[must_use = "adopt an exec predecessor receipt into `ExecPredecessorCustody`"]
#[derive(Debug, Eq, PartialEq)]
pub struct ExecPredecessorReceipt<T> {
    stock: StockId,
    sequence: NonZeroU64,
    predecessor: ReservationMm,
    successor: ReservationMm,
    successor_child: ChildIncarnation,
    successor_tag: T,
}

impl<T: Copy> ExecPredecessorReceipt<T> {
    pub const fn predecessor(&self) -> ReservationMm {
        self.predecessor
    }

    pub const fn successor(&self) -> ReservationMm {
        self.successor
    }

    pub const fn successor_tag(&self) -> T {
        self.successor_tag
    }
}

/// Linear release-permitted exec predecessor proof. Neither `Copy` nor `Clone`
/// and opaque outside `carrick_hal::fork_stock`: can ONLY be minted by
/// [`ExecPredecessorCustody::permit_release`] (spending a linear, branded
/// [`crate::exec_owner::SettledExec`] from [`crate::exec_owner::ExecPreparations::settle`])
/// or [`ExecPredecessorCustody::permit_for_retiring_child`] (from a
/// [`CommittedChildRetire`] minted after retirement commits).
///
/// Safe external code cannot forge one:
///
/// ```compile_fail,E0451
/// use carrick_hal::fork_stock::{ExecPredecessorReceipt, PermittedExecPredecessor};
/// fn forge(receipt: ExecPredecessorReceipt<()>) -> PermittedExecPredecessor<()> {
///     PermittedExecPredecessor { receipt }
/// }
/// ```
///
/// An unsettled [`ExecPredecessorReceipt`] cannot be parked in
/// [`ExecPredecessorCustody::defer_permitted`] or passed to
/// [`ForkStock::settle_exec_predecessor`]:
///
/// ```compile_fail,E0308
/// use carrick_hal::fork_stock::{ExecPredecessorCustody, ExecPredecessorReceipt};
/// fn early_defer(
///     q: &mut ExecPredecessorCustody<()>,
///     r: ExecPredecessorReceipt<()>,
/// ) {
///     q.defer_permitted(r);
/// }
/// ```
#[must_use = "settle or defer a release-permitted exec predecessor"]
#[derive(Debug, Eq, PartialEq)]
pub struct PermittedExecPredecessor<T> {
    receipt: ExecPredecessorReceipt<T>,
}

impl<T: Copy> PermittedExecPredecessor<T> {
    pub const fn predecessor(&self) -> ReservationMm {
        self.receipt.predecessor
    }

    pub const fn successor(&self) -> ReservationMm {
        self.receipt.successor
    }

    pub const fn successor_tag(&self) -> T {
        self.receipt.successor_tag
    }

    #[cfg(test)]
    pub(crate) const fn from_receipt_for_test(receipt: ExecPredecessorReceipt<T>) -> Self {
        Self { receipt }
    }
}

/// One fork-stock predecessor receipt still owned by an adopted exec.
/// Its cross-carrier [`crate::exec_owner::ExecCustodyBrand`] binds physical
/// custody to the exact issuing exec owner, task, snapshot generation, and
/// successor generation that may authorize release.
#[derive(Debug)]
struct AdoptedExecPredecessor<T> {
    brand: crate::exec_owner::ExecCustodyBrand,
    stock: ExecPredecessorReceipt<T>,
}

/// One carrier-owned exec predecessor custody state shared by ARM (HVF, soft
/// A64) and x86 CPL0 (#4170 Round 3).
///
/// Bound at construction to its exact owning
/// [`crate::exec_owner::ExecOwnerId`] and [`StockId`] (no unbranded `Default`):
/// every adoption, settlement, and retirement transition authenticates the
/// cross-carrier brand / child incarnation rather than bare numeric receipts
/// or MM numbers.
///
/// Unbranded default construction is refused:
/// ```compile_fail,E0599
/// use carrick_hal::fork_stock::ExecPredecessorCustody;
/// let _q = ExecPredecessorCustody::<()>::default();
/// ```
///
/// Passing a bare numeric `ExecAdoptionReceipt` to `adopt` is refused:
/// ```compile_fail,E0308
/// use carrick_core_abi::service::ExecAdoptionReceipt;
/// use carrick_hal::fork_stock::{ExecPredecessorCustody, ExecPredecessorReceipt};
/// fn bare_receipt(
///     q: &mut ExecPredecessorCustody<()>,
///     r: ExecAdoptionReceipt,
///     s: ExecPredecessorReceipt<()>,
/// ) {
///     let _ = q.adopt(r, s);
/// }
/// ```
///
/// Passing an uncommitted `AuthenticatedChildRetire` to
/// `permit_for_retiring_child` is refused — retirement must commit first:
/// ```compile_fail,E0308
/// use carrick_hal::fork_stock::{AuthenticatedChildRetire, ExecPredecessorCustody};
/// fn before_commit(q: &mut ExecPredecessorCustody<()>, auth: &AuthenticatedChildRetire<'_>) {
///     let _ = q.permit_for_retiring_child(auth);
/// }
/// ```
#[derive(Debug)]
pub struct ExecPredecessorCustody<T> {
    exec_owner: crate::exec_owner::ExecOwnerId,
    stock: StockId,
    adopted: Vec<AdoptedExecPredecessor<T>>,
    release_permitted: Vec<PermittedExecPredecessor<T>>,
    borrowed: BorrowedExecSettlements<crate::exec_owner::ExecCustodyBrand, T>,
}

impl<T> ExecPredecessorCustody<T> {
    /// Construct one custody queue bound strictly to `exec_owner` and `stock`.
    pub const fn new(exec_owner: crate::exec_owner::ExecOwnerId, stock: StockId) -> Self {
        Self {
            exec_owner,
            stock,
            adopted: Vec::new(),
            release_permitted: Vec::new(),
            borrowed: BorrowedExecSettlements::new(),
        }
    }

    /// Record one adopted exec predecessor bound to its exact cross-carrier
    /// [`crate::exec_owner::AdoptedExecCustody`] proof and [`StockId`].
    /// Validates every owner brand, stock identity, MM/generation match, and
    /// uniqueness precondition BEFORE mutating; returns both linear proofs on
    /// refusal with custody byte-identical.
    pub fn adopt(
        &mut self,
        adoption: crate::exec_owner::AdoptedExecCustody,
        stock: ExecPredecessorReceipt<T>,
    ) -> Result<
        (),
        Box<(
            crate::exec_owner::AdoptedExecCustody,
            ExecPredecessorReceipt<T>,
        )>,
    >
    where
        T: Copy,
    {
        if !adoption.owner_id().matches(self.exec_owner)
            || !stock.stock.matches(self.stock)
            || adoption.predecessor() != stock.predecessor
            || adoption.successor() != stock.successor
            || adoption.successor_generation() != stock.successor_child.incarnation
        {
            return Err(Box::new((adoption, stock)));
        }
        let brand = adoption.brand();
        if self.adopted.iter().any(|owned| {
            owned.brand == brand
                || owned.brand.receipt() == brand.receipt()
                || owned.stock.predecessor == stock.predecessor
                || owned.stock.successor == stock.successor
        }) {
            return Err(Box::new((adoption, stock)));
        }
        self.adopted.push(AdoptedExecPredecessor { brand, stock });
        Ok(())
    }

    /// Record one adopted borrowed-vfork exec commit bound to its exact
    /// [`crate::exec_owner::AdoptedExecCustody`] proof and [`StockId`].
    /// Refuses cross-owner, cross-stock, or mismatched pairs before mutating.
    pub fn adopt_borrowed(
        &mut self,
        adoption: crate::exec_owner::AdoptedExecCustody,
        commit: BorrowedExecCommit<T>,
    ) -> Result<(), Box<(crate::exec_owner::AdoptedExecCustody, BorrowedExecCommit<T>)>>
    where
        T: Copy,
    {
        if !adoption.owner_id().matches(self.exec_owner)
            || !commit.stock.matches(self.stock)
            || adoption.predecessor() != commit.lender
            || adoption.successor() != commit.successor
        {
            return Err(Box::new((adoption, commit)));
        }
        let brand = adoption.brand();
        if self.borrowed.owes(&brand, commit.lender, commit.successor) {
            return Err(Box::new((adoption, commit)));
        }
        self.borrowed.adopt(brand, commit);
        Ok(())
    }

    /// Spend a borrowed exec's linear [`crate::exec_owner::SettledExec`] once,
    /// authenticating the owning `ExecOwnerId`, exact `ExecCustodyBrand`
    /// (receipt + `TaskKey` + snapshot generation + successor generation),
    /// lender, and successor. Returns `Err(settled)` with every row unchanged
    /// when `settled` does not name a borrowed commit in this queue.
    pub fn settle_borrowed(
        &mut self,
        settled: crate::exec_owner::SettledExec,
    ) -> Result<BorrowedExecCommit<T>, crate::exec_owner::SettledExec>
    where
        T: Copy,
    {
        if !settled.owner_id().matches(self.exec_owner) {
            return Err(settled);
        }
        let brand = settled.brand();
        match self
            .borrowed
            .settle(&brand, settled.predecessor(), settled.successor())
        {
            Some(commit) => Ok(commit),
            None => Err(settled),
        }
    }

    /// Whether an adopted predecessor exists for `(predecessor, successor)`
    /// without consuming it.
    pub fn has_adopted(&self, predecessor: ReservationMm, successor: ReservationMm) -> bool
    where
        T: Copy,
    {
        self.adopted.iter().any(|owned| {
            owned.stock.predecessor() == predecessor && owned.stock.successor() == successor
        })
    }

    /// Whether a borrowed exec exists for `(predecessor, successor)` without
    /// consuming it.
    pub fn has_borrowed(&self, predecessor: ReservationMm, successor: ReservationMm) -> bool
    where
        T: Copy,
    {
        self.borrowed.has_pair(predecessor, successor)
    }

    /// Spend the exact linear, owner-branded [`crate::exec_owner::SettledExec`]
    /// proof once, transitioning ONLY its matching adopted predecessor into an
    /// opaque linear [`PermittedExecPredecessor`]. Refuses any cross-owner
    /// `ExecOwnerId`, `ExecCustodyBrand` (`TaskKey`, snapshot generation,
    /// receipt, successor generation), predecessor, or successor mismatch with
    /// custody byte-identical.
    pub fn permit_release(
        &mut self,
        settled: crate::exec_owner::SettledExec,
    ) -> Option<PermittedExecPredecessor<T>>
    where
        T: Copy,
    {
        if !settled.owner_id().matches(self.exec_owner) {
            return None;
        }
        let brand = settled.brand();
        let idx = self.adopted.iter().position(|owned| {
            owned.brand == brand
                && owned.stock.predecessor == settled.predecessor()
                && owned.stock.successor == settled.successor()
        })?;
        let owned = self.adopted.swap_remove(idx);
        Some(PermittedExecPredecessor {
            receipt: owned.stock,
        })
    }

    /// Spend the exact linear [`crate::exec_owner::SettledExec`] proof once
    /// and enqueue the resulting [`PermittedExecPredecessor`] into
    /// `release_permitted` for drain-driven release (used by x86 CPL0).
    pub fn permit_release_queued(&mut self, settled: crate::exec_owner::SettledExec) -> bool
    where
        T: Copy,
    {
        let Some(permitted) = self.permit_release(settled) else {
            return false;
        };
        self.release_permitted.push(permitted);
        true
    }

    /// Transition any still-adopted predecessor for a committed retiring
    /// successor into [`PermittedExecPredecessor`] (op-5 child retire after an
    /// aborted exec adoption before op 12).
    ///
    /// Requires a [`CommittedChildRetire`] proof minted ONLY AFTER
    /// [`ForkStock::commit_authenticated_child_retire`] quarantined the child,
    /// and selects strictly by `(StockId, ChildIncarnation, El1MmHandle)` —
    /// never by bare successor MM number.
    pub fn permit_for_retiring_child(
        &mut self,
        committed: &CommittedChildRetire,
    ) -> Option<PermittedExecPredecessor<T>>
    where
        T: Copy,
    {
        if !committed.child.stock.matches(self.stock) {
            return None;
        }
        let idx = self.adopted.iter().position(|owned| {
            owned.stock.stock.matches(self.stock) && owned.stock.successor_child == committed.child
        })?;
        let owned = self.adopted.swap_remove(idx);
        Some(PermittedExecPredecessor {
            receipt: owned.stock,
        })
    }

    /// Park a release-permitted token whose physical release temporarily
    /// answered `NotNow` so the next drain retries it. Only an already
    /// permitted [`PermittedExecPredecessor`] is accepted; an unsettled
    /// [`ExecPredecessorReceipt`] does not typecheck.
    pub fn defer_permitted(&mut self, permitted: PermittedExecPredecessor<T>) {
        self.release_permitted.push(permitted);
    }

    /// Take all currently release-permitted tokens for a drain pass without
    /// holding this mutex across `ForkStock` operations.
    pub fn take_permitted(&mut self) -> Vec<PermittedExecPredecessor<T>> {
        core::mem::take(&mut self.release_permitted)
    }

    pub fn adopted_len(&self) -> usize {
        self.adopted.len()
    }

    pub fn release_permitted_len(&self) -> usize {
        self.release_permitted.len()
    }

    pub fn borrowed_len(&self) -> usize
    where
        T: Copy,
    {
        self.borrowed.len()
    }
}

/// Monotonic counters for diagnostics and the counted-`EAGAIN` contract.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ForkStockCounters {
    /// Loans granted.
    pub loans: u64,
    /// Loans refused for capacity (the guest lowers each to `EAGAIN`).
    pub capacity_refusals: u64,
    /// [`Self::capacity_refusals`] by the resource that refused (#3012).
    pub capacity_by_resource: ForkCapacityCounts,
    /// Loans or reservations refused because the carrier could not allocate
    /// the fork's kernel memory (the guest lowers each to `ENOMEM`, #3085).
    pub no_memory_refusals: u64,
    /// Native backing supplies refused because fewer than one bounded grant
    /// set remained; the carrier stays live and the stock is unchanged.
    pub descriptor_capacity_refusals: u64,
    /// Loans refused because the request named another execution or carrier.
    pub stale_refusals: u64,
    /// Loans refused for a malformed request or loan geometry.
    pub invalid_refusals: u64,
    /// Loans refused because the issued lifecycle record was not cold.
    pub inventory_refusals: u64,
    /// Reservations refused because the residency table could not hold the
    /// fork's rows; the guest grows the table and reruns the fork.
    pub residency_refusals: u64,
    /// Children retired into quarantine.
    pub quarantined_children: u64,
    /// Child retirements refused with a typed reply (stock stays charged).
    pub retire_refusals: u64,
    /// Lifecycle records found dirty at loan time and withdrawn for good.
    pub withdrawn_lifecycles: u64,
    /// Quarantined children whose stock returned to the reusable pool.
    pub returned_children: u64,
    /// Reclaim attempts that left a child quarantined because its release,
    /// clear or tag retirement failed; the next drain retries it.
    pub reclaim_deferrals: u64,
    /// Exec successor table reservations refused for capacity.
    pub successor_table_refusals: u64,
    /// Never-issued pages the stock drew from its [`TableReserve`], for
    /// every demand.
    pub reserve_tables_drawn: u64,
    /// The part of [`Self::reserve_tables_drawn`] a fork loan's own table
    /// arenas drew ([`ForkStock::loan`]).
    pub fork_loan_tables_drawn: u64,
    /// Never-issued lifecycle records the stock drew from its
    /// [`LifecycleReserve`] (#3012).
    pub reserve_lifecycles_drawn: u64,
    /// Lifecycle-only loans granted to borrowing vfork children (#3799).
    /// A vfork costs one of these and no [`Self::loans`].
    pub lifecycle_loans: u64,
    /// Lifecycle-only loans returned to the stock.
    pub lifecycle_loan_returns: u64,
    /// The part of [`Self::lifecycle_loan_returns`] whose record a CPU still
    /// referenced: it waited for a later drain (#4378).
    pub departed_lifecycles: u64,
    /// Lifecycle-only loans an exec commit moved to the borrowing child's
    /// successor MM (#3799). A vfork that execs costs one of these.
    pub lifecycle_loan_exec_commits: u64,
    /// Reclaim drains that left a quarantined MM in place because a live
    /// lifecycle-only loan still names it as the lender (#3799): the
    /// borrowing child still runs on it.
    pub lender_reclaim_deferrals: u64,
    /// The residency table at fork admission (#3231): the last check and
    /// the most rows any one fork asked for. `None` where the carrier
    /// checks no residency (the ARM carriers today).
    pub residency: Option<ForkResidencyAdmission>,
}

/// One fork's residency admission (#3231): the rows the fork needs (two
/// per inherited page outside a grant window, one per covered window),
/// against the slots the table holds and has occupied. A fork is admitted
/// while the table stays at most half full.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ForkResidencyAdmission {
    /// Admission checks made.
    pub checks: u64,
    /// Rows the last fork needed.
    pub rows: u64,
    /// Slots occupied at the last check, before that fork's rows.
    pub slots_used: u64,
    /// Slots the table held at the last check.
    pub slot_capacity: u64,
    /// Extension segments published at the last check.
    pub extensions: u64,
    /// The most rows any one fork needed.
    pub max_rows: u64,
    /// The most slots occupied at any check.
    pub max_slots_used: u64,
}

impl ForkResidencyAdmission {
    /// Record one check: the last check's values, and the largest seen.
    pub fn record(&mut self, rows: u64, slots_used: u64, slot_capacity: u64, extensions: u64) {
        self.checks = self.checks.saturating_add(1);
        self.rows = rows;
        self.slots_used = slots_used;
        self.slot_capacity = slot_capacity;
        self.extensions = extensions;
        self.max_rows = self.max_rows.max(rows);
        self.max_slots_used = self.max_slots_used.max(slots_used);
    }
}

impl ForkStockCounters {
    /// Nonzero counters by stable family name, for run reports: every
    /// refused fork is attributable to its typed reason.
    pub fn families(&self) -> Vec<(&'static str, u64)> {
        [
            ("loan", self.loans),
            ("capacity_refusal", self.capacity_refusals),
            ("no_memory_refusal", self.no_memory_refusals),
            (
                "descriptor_capacity_refusal",
                self.descriptor_capacity_refusals,
            ),
            ("stale_refusal", self.stale_refusals),
            ("invalid_refusal", self.invalid_refusals),
            ("inventory_refusal", self.inventory_refusals),
            ("residency_refusal", self.residency_refusals),
            ("withdrawn_lifecycle", self.withdrawn_lifecycles),
            ("quarantined_child", self.quarantined_children),
            ("retire_refusal", self.retire_refusals),
            ("returned_child", self.returned_children),
            ("reclaim_deferral", self.reclaim_deferrals),
            ("successor_table_refusal", self.successor_table_refusals),
            ("reserve_table_drawn", self.reserve_tables_drawn),
            ("fork_loan_table_drawn", self.fork_loan_tables_drawn),
            ("reserve_lifecycle_drawn", self.reserve_lifecycles_drawn),
            ("lifecycle_loan", self.lifecycle_loans),
            ("lifecycle_loan_return", self.lifecycle_loan_returns),
            ("departed_lifecycle", self.departed_lifecycles),
        ]
        .into_iter()
        .chain(ForkCapacityResource::ALL.into_iter().map(|resource| {
            (
                ForkCapacityCounts::family(resource),
                self.capacity_by_resource.get(resource),
            )
        }))
        .filter(|(_, count)| *count != 0)
        .collect()
    }
}

/// Capacity refusals by [`ForkCapacityResource`] (#3012).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ForkCapacityCounts([u64; ForkCapacityResource::ALL.len()]);

impl ForkCapacityCounts {
    fn count(&mut self, resource: ForkCapacityResource) {
        let slot = &mut self.0[resource.index()];
        *slot = slot.saturating_add(1);
    }

    #[must_use]
    pub fn get(&self, resource: ForkCapacityResource) -> u64 {
        self.0[resource.index()]
    }

    /// The run-report family of one resource's refusals.
    #[must_use]
    pub const fn family(resource: ForkCapacityResource) -> &'static str {
        match resource {
            ForkCapacityResource::Lifecycle => "capacity_refusal.Lifecycle",
            ForkCapacityResource::Tables => "capacity_refusal.Tables",
            ForkCapacityResource::LoanIdentity => "capacity_refusal.LoanIdentity",
            ForkCapacityResource::AddressTag => "capacity_refusal.AddressTag",
            ForkCapacityResource::Ledger => "capacity_refusal.Ledger",
            ForkCapacityResource::Control => "capacity_refusal.Control",
        }
    }
}

/// Deterministic table allocator: contiguous 4 KiB runs for child and parent.
pub fn take_fork_table_stock(
    stock: &mut Vec<RootGpa>,
    child_bytes: u64,
    parent_bytes: u64,
) -> Option<(Vec<RootGpa>, Vec<RootGpa>)> {
    if child_bytes == 0
        || parent_bytes == 0
        || !child_bytes.is_multiple_of(TABLE_PAGE_BYTES)
        || !parent_bytes.is_multiple_of(TABLE_PAGE_BYTES)
    {
        return None;
    }
    let child = usize::try_from(child_bytes / TABLE_PAGE_BYTES).ok()?;
    let parent = usize::try_from(parent_bytes / TABLE_PAGE_BYTES).ok()?;
    if stock.len() < child.checked_add(parent)? {
        return None;
    }
    // The stock is kept in address order: every success leaves it sorted,
    // and a return appends a short tail. The stable sort merges that tail
    // into the sorted run in place, so a loan costs a linear pass, never a
    // clone and full sort of the stock (#3079). Order is not custody: a
    // refusal below leaves the same pages, sorted.
    sort_table_stock(stock);
    if stock.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    // Both runs are found before either is taken, so a refusal takes
    // nothing. Removing the first run leaves no new contiguity (the stock
    // holds each page once, in address order), so the second run is the
    // first one wholly before or wholly after the first.
    let (first, second) = if child >= parent {
        (child, parent)
    } else {
        (parent, child)
    };
    let a = first_contiguous_run(stock, first, None)?;
    let b = first_contiguous_run(stock, second, Some(a..a + first))?;
    let (low, high) = if a < b {
        ((a, first), (b, second))
    } else {
        ((b, second), (a, first))
    };
    let high_run: Vec<RootGpa> = stock.drain(high.0..high.0 + high.1).collect();
    let low_run: Vec<RootGpa> = stock.drain(low.0..low.0 + low.1).collect();
    let (first_run, second_run) = if a < b {
        (low_run, high_run)
    } else {
        (high_run, low_run)
    };
    Some(if child >= parent {
        (first_run, second_run)
    } else {
        (second_run, first_run)
    })
}

/// Put the table stock in address order in place. Stable, so a sorted
/// stock with a short unsorted tail (pages returned since the last loan)
/// is merged in linear time.
fn sort_table_stock(stock: &mut [RootGpa]) {
    if !stock.is_sorted_by_key(|page| page.address().raw()) {
        stock.sort_by_key(|page| page.address().raw());
    }
}

/// The index of the first run of `count` address-contiguous pages in the
/// sorted `pages`, in one linear pass. A run never includes an index in
/// `skip`.
fn first_contiguous_run(
    pages: &[RootGpa],
    count: usize,
    skip: Option<core::ops::Range<usize>>,
) -> Option<usize> {
    if count == 0 {
        return None;
    }
    let mut start = 0;
    let mut len = 0usize;
    for (index, page) in pages.iter().enumerate() {
        if skip.as_ref().is_some_and(|skip| skip.contains(&index)) {
            len = 0;
            continue;
        }
        let joins = len != 0
            && pages[index - 1]
                .address()
                .raw()
                .checked_add(TABLE_PAGE_BYTES)
                == Some(page.address().raw());
        if joins {
            len += 1;
        } else {
            start = index;
            len = 1;
        }
        if len == count {
            return Some(start);
        }
    }
    None
}

/// Take `count` table pages for an exec successor build, all or nothing. The
/// editor links tables one at a time, so the pages need not be contiguous;
/// they come from as few runs as the stock allows, keeping long runs for
/// fork's contiguous arenas: the shortest run that holds them all, else the
/// longest runs first. Pages are returned in address order within each run.
pub fn take_successor_table_runs(stock: &mut Vec<RootGpa>, count: usize) -> Option<Vec<RootGpa>> {
    if count == 0 || stock.len() < count {
        return None;
    }
    // In place, as `take_fork_table_stock` does (#3079): a refusal below
    // leaves the same pages, sorted.
    sort_table_stock(stock);
    let available = stock;
    if available.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    // (first index, length) of each maximal contiguous run.
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (index, pair) in core::iter::once(None)
        .chain(available.windows(2).map(Some))
        .enumerate()
    {
        let joins = pair.is_some_and(|pair| {
            pair[0].address().raw().checked_add(TABLE_PAGE_BYTES) == Some(pair[1].address().raw())
        });
        match runs.last_mut() {
            Some(run) if joins => run.1 += 1,
            _ => runs.push((index, 1)),
        }
    }
    let chosen: Vec<(usize, usize)> = if let Some(&(start, _)) = runs
        .iter()
        .filter(|(_, len)| *len >= count)
        .min_by_key(|(start, len)| (*len, *start))
    {
        vec![(start, count)]
    } else {
        runs.sort_by_key(|&(start, len)| (core::cmp::Reverse(len), start));
        let mut remaining = count;
        let mut chosen = Vec::new();
        for (start, len) in runs {
            if remaining == 0 {
                break;
            }
            let take = len.min(remaining);
            chosen.push((start, take));
            remaining -= take;
        }
        chosen
    };
    let mut taken = Vec::with_capacity(count);
    let mut keep = vec![true; available.len()];
    for (start, len) in chosen {
        taken.extend_from_slice(&available[start..start + len]);
        keep[start..start + len].fill(false);
    }
    let mut kept = keep.into_iter();
    available.retain(|_| kept.next().unwrap_or(true));
    Some(taken)
}

/// What a table demand the stock and its reserve could not meet means
/// ([`ForkStock::table_shortage`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableShortage {
    /// Returnable custody (a successor reservation, a pending fork loan,
    /// unsettled descriptor or COW tables, an exec predecessor or a
    /// determinate quarantine) holds tables, or a return already landed:
    /// contention, "not now".
    Returnable,
    /// Every table is in live committed MM custody: the window is spent.
    Spent,
}

/// The revision of the fork stock's table returns. Every page that comes
/// back to the reusable stock (an aborted or partly used loan, a reclaimed
/// child, unused descriptor grants, a returned successor reservation)
/// advances it; taking pages never does. An exec successor reservation
/// refused for capacity observes it first, enrols a [`StockReleaseWake`]
/// on it ([`ForkStock::enrol_release`]) and reruns once woken: the stock's
/// release is the holder's release notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct StockRelease(u64);

/// A host waiter enrolled on the stock's [`StockRelease`]: the same owned
/// wake a physical memory dependency enrols (`PhysicalMemoryWait::enroll`).
/// It is delivered once, by the first table return after it enrolled (or
/// at enrolment, when a return already landed since the refusal), and runs
/// inside the stock's owner, so it must be bounded and never block.
#[derive(Clone)]
pub struct StockReleaseWake(std::sync::Arc<dyn Fn() + Send + Sync>);

impl StockReleaseWake {
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(wake))
    }

    fn deliver(&self) {
        (self.0)()
    }
}

impl core::fmt::Debug for StockReleaseWake {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("StockReleaseWake")
    }
}

/// Pages one draw from a [`TableReserve`] moves into the stock at least:
/// one 2 MiB run, so small demands do not fragment the reserve page by page
/// and a fork's contiguous arenas find their run in one draw.
pub const TABLE_RESERVE_DRAW_PAGES: usize = 512;

/// A contiguous run of never-issued, zero table pages in the carrier's
/// licensed table storage. The stock draws from it on demand, so table
/// capacity follows what the guest's address spaces use, the way Linux
/// takes page tables from ordinary memory, not a pool fixed at boot
/// (#3017). Pages leave it in address order and never return to it: a
/// drawn page that comes back joins the reusable stock.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TableReserve {
    next: u64,
    end: u64,
}

impl TableReserve {
    /// No reserve: the stock holds only what it was installed with.
    pub const EMPTY: Self = Self { next: 0, end: 0 };

    /// The page-aligned run `start..end` (empty when equal). The carrier
    /// proves every page zero, unissued and licensed as a table by the guest.
    pub fn new(
        start: carrick_guest_arch::FrameGpa,
        end: carrick_guest_arch::FrameGpa,
    ) -> Option<Self> {
        let (start, end) = (start.raw(), end.raw());
        (start.is_multiple_of(TABLE_PAGE_BYTES)
            && end.is_multiple_of(TABLE_PAGE_BYTES)
            && start <= end)
            .then_some(Self { next: start, end })
    }

    /// Pages not yet drawn.
    pub fn pages(&self) -> usize {
        usize::try_from((self.end - self.next) / TABLE_PAGE_BYTES).unwrap_or(usize::MAX)
    }

    fn contains(&self, page: RootGpa) -> bool {
        (self.next..self.end).contains(&page.address().raw())
    }

    /// Take the next `count` pages, all or nothing.
    fn take(&mut self, count: usize) -> Option<Vec<RootGpa>> {
        if count > self.pages() {
            return None;
        }
        let start = self.next;
        self.next = start.checked_add(u64::try_from(count).ok()? * TABLE_PAGE_BYTES)?;
        Some(
            (start..self.next)
                .step_by(TABLE_PAGE_BYTES as usize)
                .filter_map(|page| RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(page)))
                .collect(),
        )
    }
}

/// The reusable table pages, their [`StockRelease`] and the waiters
/// enrolled on it, and the never-issued [`TableReserve`] behind them. Reads
/// see the pages; adding pages goes through [`Extend`], which advances the
/// release and wakes every waiter; taking pages goes through
/// [`TableStock::taking`], which never does. A demand the pages cannot meet
/// first draws from the reserve ([`TableStock::draw`]).
#[derive(Debug, Default)]
struct TableStock {
    pages: Vec<RootGpa>,
    returns: u64,
    waiters: Vec<StockReleaseWake>,
    reserve: TableReserve,
}

impl TableStock {
    /// The pages, for removing some. Anything added here would bypass the
    /// release; return pages with `extend`.
    fn taking(&mut self) -> &mut Vec<RootGpa> {
        &mut self.pages
    }

    /// Move at least `pages` reserve pages into the stock as one contiguous
    /// run: [`TABLE_RESERVE_DRAW_PAGES`] or `pages`, whichever is larger,
    /// bounded by what the reserve holds. Nothing moves, and the count is
    /// zero, when the reserve holds fewer than `pages`. New stock is a
    /// release: it wakes the waiters enrolled on the stock's next return.
    fn draw(&mut self, pages: usize) -> usize {
        if pages == 0 || pages > self.reserve.pages() {
            return 0;
        }
        let count = pages
            .max(TABLE_RESERVE_DRAW_PAGES)
            .min(self.reserve.pages());
        let Some(drawn) = self.reserve.take(count) else {
            return 0;
        };
        self.extend(drawn);
        count
    }

    /// The fewest pages [`Self::draw`] can move with which `accepts`, run
    /// on a copy of the stock plus those pages, serves its demand. `None`:
    /// not even the whole reserve would. A draw moves at least
    /// [`TABLE_RESERVE_DRAW_PAGES`] (or the whole reserve if smaller), so
    /// that floor is tried first; a demand it cannot serve then doubles the
    /// count until one serves and bisects between the last two. Serving is
    /// monotone in the count (a larger draw holds every smaller one), and
    /// no probe exceeds twice the answer, so a small shortage never
    /// materializes far more than it needs. The doubling is capped at the
    /// whole reserve, so the whole reserve is probed whenever the answer
    /// exceeds the last doubled count below it (a 600-page reserve and a
    /// 513-page answer probe the floor of 512, then 600, then bisect down
    /// to 513, and 600 is still under twice 513), as well as when no draw
    /// serves at all.
    fn smallest_serving_draw(
        &self,
        mut accepts: impl FnMut(&mut Vec<RootGpa>) -> bool,
    ) -> Option<usize> {
        let full = self.reserve.pages();
        let mut serves = |count: usize| {
            let mut reserve = self.reserve;
            reserve.take(count).is_some_and(|drawn| {
                let mut pages = self.pages.clone();
                pages.extend(drawn);
                accepts(&mut pages)
            })
        };
        if full == 0 {
            return None;
        }
        let floor = TABLE_RESERVE_DRAW_PAGES.min(full);
        if serves(floor) {
            return Some(floor);
        }
        // `refused` never serves, `served` does.
        let mut refused = floor;
        let mut served = loop {
            if refused == full {
                return None;
            }
            let probe = refused.saturating_mul(2).min(full);
            if serves(probe) {
                break probe;
            }
            refused = probe;
        };
        while served - refused > 1 {
            let middle = refused + (served - refused) / 2;
            if serves(middle) {
                served = middle;
            } else {
                refused = middle;
            }
        }
        Some(served)
    }

    /// Pages the stock can issue: its reusable pages and its reserve.
    fn capacity(&self) -> usize {
        self.pages.len().saturating_add(self.reserve.pages())
    }

    fn release(&mut self) {
        self.returns = self.returns.saturating_add(1);
        for waiter in core::mem::take(&mut self.waiters) {
            waiter.deliver();
        }
    }
}

impl core::ops::Deref for TableStock {
    type Target = [RootGpa];
    fn deref(&self) -> &[RootGpa] {
        &self.pages
    }
}

impl Extend<RootGpa> for TableStock {
    fn extend<I: IntoIterator<Item = RootGpa>>(&mut self, pages: I) {
        let before = self.pages.len();
        self.pages.extend(pages);
        if self.pages.len() != before {
            self.release();
        }
    }
}

/// Whose demand a draw from the [`TableReserve`] serves, for its counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableDemand {
    /// A fork loan's child and parent table arenas.
    ForkLoan,
    /// An exec successor build's tables.
    ExecSuccessor,
    /// A native backing's descriptor tables.
    Descriptor,
}

/// Table pages reserved from the fork stock for one exec successor build.
/// They are out of the reusable stock until the build is committed to the
/// successor or returned with [`ForkStock::return_successor_tables`].
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct SuccessorTables {
    pages: Vec<RootGpa>,
}

impl SuccessorTables {
    pub fn pages(&self) -> &[RootGpa] {
        &self.pages
    }
}

/// Runtime reservation of root-table arenas from the carrier's existing
/// stage-1 slot allocator. Holding it excludes those arenas from host-created
/// address spaces; the backend retains it for the entire stock lifetime.
pub trait NativeForkTableReservation: core::fmt::Debug + Send + Sync {
    fn arenas(&self) -> &[RootGpa];
}

/// Existing runtime table reservation and physical inventory for one carrier.
/// The backend retains both until all fork stock and quarantined children end.
pub struct NativeForkStockResources {
    pub tables: std::sync::Arc<dyn NativeForkTableReservation>,
    pub inventory: std::sync::Arc<dyn crate::PhysicalFrameInventory>,
}

/// Authenticated table pages removed from reusable fork stock for one live
/// native child. Only [`ForkStock::reserve_native_descriptor_tables`] creates
/// this value, so a descriptor transaction cannot substitute data frames for
/// EL1-reachable page-table frames.
#[must_use = "submit and commit the reservation, or cancel it back to fork stock"]
pub struct NativeDescriptorTableReservation {
    key: MmKey,
    mm: ReservationMm,
    root: RootGpa,
    pages: Vec<RootGpa>,
    descriptor_tables: carrick_mmu_core::aarch64::descriptor_txn::TableGrants,
}

#[derive(Debug)]
struct PendingNativeDescriptorTables {
    mm: ReservationMm,
    root: RootGpa,
    pages: Vec<RootGpa>,
    txn: carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
}

#[derive(Debug)]
struct PendingNativeCowTables {
    mm: ReservationMm,
    root: RootGpa,
    pages: Vec<RootGpa>,
}

impl NativeDescriptorTableReservation {
    /// The descriptor executor's bounded table-grant record.
    pub fn descriptor_tables(&self) -> carrick_mmu_core::aarch64::descriptor_txn::TableGrants {
        self.descriptor_tables
    }

    pub fn pages(&self) -> &[RootGpa] {
        &self.pages
    }
}
impl NativeForkStockResources {
    /// True when both resource bundles name the same carrier's reserved
    /// fork-table arenas and physical frame inventory.
    pub fn matches(&self, other: &Self) -> bool {
        self.tables.arenas() == other.tables.arenas()
            && std::sync::Arc::ptr_eq(&self.inventory, &other.inventory)
    }
}
/// A carrier's installed native fork stock backing: the resources it was
/// installed from and each table arena's carrier backing owner, retained
/// until the stock ends. [`install_native_fork_stock`] builds it.
#[derive(Debug)]
pub struct NativeForkBacking<A> {
    resources: NativeForkStockResources,
    arenas: Vec<A>,
}

impl<A> NativeForkBacking<A> {
    /// A backing that retains `arenas` for `resources`. Only a carrier's
    /// own fixtures build one directly; production installs through
    /// [`install_native_fork_stock`].
    pub fn new(resources: NativeForkStockResources, arenas: Vec<A>) -> Self {
        Self { resources, arenas }
    }

    /// The resources the stock was installed from.
    pub fn resources(&self) -> &NativeForkStockResources {
        &self.resources
    }

    /// Retain one more arena the carrier backed for this stock (control
    /// capacity provided after install) until the stock ends.
    pub fn retain_arena(&mut self, arena: A) {
        self.arenas.push(arena);
    }
}

/// Install a carrier's native fork stock exactly once, the one install
/// every ARM carrier runs (#4102 L6a-2): an identical second install is a
/// no-op and a different one is refused, each arena is backed and sliced
/// into its table pages, and the lifecycle records are laid out in the
/// extent the carrier maps. A carrier supplies only the mechanics:
/// `back_arena` gives one `arena_bytes` arena its backing, and
/// `lifecycle_extent` maps the lifecycle extent and answers its kernel VA
/// base and length inside the aperture at `metadata_base`. Nothing is
/// installed unless every step succeeds; backed arenas drop with the error.
pub fn install_native_fork_stock<T: ChildAddressTags, C, A, E>(
    owner: &mut ForkStock<T, C>,
    installed: &mut Option<NativeForkBacking<A>>,
    resources: NativeForkStockResources,
    arena_bytes: usize,
    mut back_arena: impl FnMut(RootGpa) -> Result<A, E>,
    lifecycle_extent: impl FnOnce() -> Result<(u64, u64), E>,
    metadata_base: u64,
) -> Result<(), NativeForkInstallError<E>> {
    if let Some(existing) = installed.as_ref() {
        return if existing.resources.matches(&resources) {
            Ok(())
        } else {
            Err(NativeForkInstallError::AlreadyInstalled)
        };
    }
    // Slice every arena into whole table pages before backing any: a
    // malformed arena (empty, not a whole number of pages, or running past
    // the end of the address space) backs nothing.
    const TABLE_PAGE: usize = 4096;
    if arena_bytes == 0 || !arena_bytes.is_multiple_of(TABLE_PAGE) {
        return Err(NativeForkInstallError::Malformed);
    }
    let mut tables = Vec::new();
    for root in resources.tables.arenas() {
        for offset in (0..arena_bytes).step_by(TABLE_PAGE) {
            let page = root
                .address()
                .raw()
                .checked_add(offset as u64)
                .ok_or(NativeForkInstallError::Malformed)?;
            tables.push(
                RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(page))
                    .ok_or(NativeForkInstallError::Malformed)?,
            );
        }
    }
    let mut arenas = Vec::new();
    for root in resources.tables.arenas() {
        arenas.push(back_arena(*root).map_err(NativeForkInstallError::Backend)?);
    }
    let (base, len) = lifecycle_extent().map_err(NativeForkInstallError::Backend)?;
    // An extent too small for one record holds no well-formed record.
    let lifecycles = lifecycle_slots(metadata_base, base, len / LIFECYCLE_SLOT_STRIDE)
        .filter(|lifecycles| !lifecycles.is_empty())
        .ok_or(NativeForkInstallError::Malformed)?;
    owner
        .install(tables, TableReserve::EMPTY, lifecycles)
        .map_err(NativeForkInstallError::Stock)?;
    *installed = Some(NativeForkBacking::new(resources, arenas));
    Ok(())
}

/// Why [`install_native_fork_stock`] refused.
#[derive(Debug, PartialEq, Eq)]
pub enum NativeForkInstallError<E> {
    /// A different stock is already installed on this carrier.
    AlreadyInstalled,
    /// An arena or the lifecycle extent is malformed, and nothing was
    /// installed: an arena that is empty, not a whole number of table
    /// pages, or runs past the address space (refused before any arena is
    /// backed), or an extent that holds no well-formed record.
    Malformed,
    /// The carrier could not back an arena or map the lifecycle extent.
    Backend(E),
    /// The stock owner refused the tables or records.
    Stock(ForkStockServiceError),
}

impl core::fmt::Debug for NativeForkStockResources {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("NativeForkStockResources")
            .field("tables", &self.tables)
            .finish_non_exhaustive()
    }
}

/// Proof token minted ONLY by [`ForkStock::authenticate_child_retire`] after
/// authenticating both the stopped live child execution (carrier, MM, root,
/// incarnation, unquarantined) and its [`NativeChildRetire`] wire record.
///
/// Exclusively borrows the authenticated `&'r mut NativeChildRetire` for its
/// lifetime so [`ForkStock::commit_authenticated_child_retire`] can ONLY accept
/// that exact record — substituting another pending record at commit is
/// unrepresentable in the type system (#4145 P0-4).
///
/// Safe external code cannot forge a token:
/// ```compile_fail,E0451
/// use carrick_hal::fork_stock::AuthenticatedChildRetire;
/// fn forge<'r>() -> AuthenticatedChildRetire<'r> {
///     AuthenticatedChildRetire {
///         child: todo!(),
///         owner: todo!(),
///         execution: todo!(),
///         retire: todo!(),
///     }
/// }
/// ```
///
/// Safe external code cannot pass a second record to
/// [`ForkStock::commit_authenticated_child_retire`]:
/// ```compile_fail,E0061
/// use carrick_el1_abi::NativeChildRetire;
/// use carrick_hal::fork_stock::{AuthenticatedChildRetire, ChildAddressTags, ForkStock};
/// fn substitute<T: ChildAddressTags, C>(
///     stock: &mut ForkStock<T, C>,
///     auth: AuthenticatedChildRetire<'_>,
///     other: &mut NativeChildRetire,
/// ) {
///     let _ = stock.commit_authenticated_child_retire(auth, other);
/// }
/// ```
#[must_use]
pub struct AuthenticatedChildRetire<'r> {
    child: ChildIncarnation,
    owner: carrick_el1_abi::El1MmHandle,
    execution: GrantExecution,
    retire: &'r mut NativeChildRetire,
}

impl core::fmt::Debug for AuthenticatedChildRetire<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticatedChildRetire")
            .field("child", &self.child)
            .field("owner", &self.owner)
            .field("execution", &self.execution)
            .finish_non_exhaustive()
    }
}

impl<'r> AuthenticatedChildRetire<'r> {
    /// The authenticated stopped execution that owns this retirement.
    pub const fn execution(&self) -> GrantExecution {
        self.execution
    }

    /// The authenticated live child owner handle.
    pub const fn owner(&self) -> carrick_el1_abi::El1MmHandle {
        self.owner
    }

    /// Keep the bound wire record untouched (still pending) when a transient
    /// contention deferral (`Busy`) prevents committing right now so a retry
    /// can re-authenticate the exact pending record.
    pub fn defer(self) {}

    /// Write a stale refusal into the bound wire record when a non-transient
    /// post-authentication check refuses retirement before commit.
    pub fn refuse_stale(self) {
        self.retire.refuse(ChildRetireRefusal::Stale);
    }
}

/// Linear proof minted ONLY by [`ForkStock::commit_authenticated_child_retire`]
/// AFTER the retiring child has been quarantined in its owning [`ForkStock`]
/// and its wire record accepted.
///
/// Neither `Copy` nor `Clone`: post-commit COW pool release and
/// [`ExecPredecessorCustody::permit_for_retiring_child`] require this proof so
/// neither can execute on an uncommitted or refused retirement (#4170 Round 3).
///
/// Safe external code cannot forge a `CommittedChildRetire`:
/// ```compile_fail,E0451
/// use carrick_hal::fork_stock::CommittedChildRetire;
/// fn forge() -> CommittedChildRetire {
///     CommittedChildRetire {
///         child: todo!(),
///         owner: todo!(),
///         execution: todo!(),
///     }
/// }
/// ```
#[must_use = "use committed retirement proof for post-commit release and predecessor drain"]
#[derive(Debug, Eq, PartialEq)]
pub struct CommittedChildRetire {
    child: ChildIncarnation,
    owner: carrick_el1_abi::El1MmHandle,
    execution: GrantExecution,
}

impl CommittedChildRetire {
    /// The committed retiring child's owner handle (carrier, MM, incarnation).
    pub const fn owner(&self) -> carrick_el1_abi::El1MmHandle {
        self.owner
    }

    /// The stopped execution that committed this retirement.
    pub const fn execution(&self) -> GrantExecution {
        self.execution
    }
}

/// The carrier's bounded fork stock, pending loans and child quarantine.
#[derive(Debug)]
pub struct ForkStock<T: ChildAddressTags, C = ()> {
    stock: StockId,
    carrier: NonZeroU64,
    controls: Vec<ForkControlCapacity>,
    unused_control: Option<ForkControlCapacity>,
    tables: TableStock,
    lifecycles: Vec<ForkLifecycleLoan>,
    /// The never-issued slots [`Self::loan`] draws a record from when
    /// `lifecycles` holds none (#3012).
    lifecycle_reserve: LifecycleReserve,
    /// Outstanding loans, one per borrowing execution (by its binding),
    /// never per CPU (#3250).
    pending: Vec<PendingForkLoan<T::Tag, C>>,
    /// Lifecycle-only loans to borrowing vfork children (#3799), by id.
    lent_lifecycles: BTreeMap<lifecycle_loan::LifecycleLoanId, lifecycle_loan::LentLifecycle>,
    /// Records whose vfork loan ended while a CPU still referenced one of
    /// their control slots (#4378). Never lent; the next drain or lend after
    /// that reference drops clears each into `lifecycles`.
    departed_lifecycles: Vec<lifecycle_loan::DepartedLifecycle>,
    next_loan: NonZeroU64,
    next_exec_predecessor: NonZeroU64,
    children: BTreeMap<MmKey, CommittedChild<T::Tag, C>>,
    /// An initial root owns descriptor pages without a child lifecycle slot.
    /// Stores `(owner, root, context_generation)` so carriers whose EL1
    /// notification incarnation (`owner.incarnation()`) and execution
    /// `CurrentTask.root_generation()` (`context_generation`) differ across
    /// runs in one process authenticate both exactly.
    roots: BTreeMap<
        MmKey,
        (
            carrick_el1_abi::El1MmHandle,
            RootGpa,
            carrick_guest_arch::ContextGeneration,
        ),
    >,
    exec_predecessors: BTreeMap<NonZeroU64, ExecPredecessor<T::Tag, C>>,
    /// Table pages each live MM consumed, as a child or as a fork parent.
    committed_tables: BTreeMap<MmKey, Vec<RootGpa>>,
    /// Submitted native backing transactions awaiting their exact EL1 receipt.
    /// Unused grants are not terminal child custody and return to stock here.
    pending_descriptor_tables: BTreeMap<(MmKey, u64), PendingNativeDescriptorTables>,
    /// Split tables published with one live child's COW grant (keyed by the
    /// grant's IPA) until settlement learns how many its repoint linked.
    pending_cow_tables: BTreeMap<(MmKey, u64), PendingNativeCowTables>,
    /// Quarantined children; `true` once their carrier release succeeded,
    /// so a later reclaim never releases the same MM twice.
    quarantine: BTreeMap<MmKey, QuarantinedChild>,
    /// Table pages currently held in [`SuccessorTables`] reservations.
    reserved_successor_tables: usize,
    last_refusal: Option<ForkAdmissionRefusal>,
    tags: T,
    counters: ForkStockCounters,
}

impl<T: ChildAddressTags, C> ForkStock<T, C> {
    pub fn new(carrier: NonZeroU64, control: Option<ForkControlCapacity>, tags: T) -> Self {
        Self {
            stock: StockId::next(),
            carrier,
            controls: control
                .filter(|control| control.is_exclusive())
                .into_iter()
                .collect(),
            unused_control: control.filter(|control| !control.is_exclusive()),
            tables: TableStock::default(),
            lifecycles: Vec::new(),
            lifecycle_reserve: LifecycleReserve::EMPTY,
            pending: Vec::new(),
            lent_lifecycles: BTreeMap::new(),
            departed_lifecycles: Vec::new(),
            next_loan: NonZeroU64::MIN,
            next_exec_predecessor: NonZeroU64::MIN,
            children: BTreeMap::new(),
            roots: BTreeMap::new(),
            exec_predecessors: BTreeMap::new(),
            committed_tables: BTreeMap::new(),
            pending_descriptor_tables: BTreeMap::new(),
            pending_cow_tables: BTreeMap::new(),
            quarantine: BTreeMap::new(),
            reserved_successor_tables: 0,
            last_refusal: None,
            tags,
            counters: ForkStockCounters::default(),
        }
    }

    /// Process-unique identity of this stock for binding its paired
    /// [`ExecPredecessorCustody`] queue.
    pub const fn stock_id(&self) -> StockId {
        self.stock
    }

    pub fn carrier(&self) -> NonZeroU64 {
        self.carrier
    }

    /// Bind an empty stock to `carrier`. Every loan, owner row and custody
    /// the stock admits is keyed to its carrier, and the custody sink is
    /// admitted against it, so a stock that holds any of them
    /// (`holds_custody`) refuses
    /// ([`ForkStockServiceError::CustodyHeld`]) and keeps its carrier: its
    /// custody never reaches another carrier's sink, and no owner row it
    /// admitted under one carrier is compared under another.
    pub fn set_carrier(&mut self, carrier: NonZeroU64) -> Result<(), ForkStockServiceError> {
        if self.holds_custody() {
            return Err(ForkStockServiceError::CustodyHeld);
        }
        self.carrier = carrier;
        Ok(())
    }

    /// Whether the stock holds anything keyed to its carrier. Every field is
    /// named, so a new one must be classified here: carrier-keyed state
    /// (loans, owner rows, custody, tables bound to an MM) or stock that is
    /// carrier-neutral until a loan draws it (spare tables, records,
    /// controls, tags, counters).
    fn holds_custody(&self) -> bool {
        let Self {
            stock: _,
            carrier: _,
            controls: _,
            unused_control: _,
            tables: _,
            lifecycles: _,
            lifecycle_reserve: _,
            pending,
            lent_lifecycles,
            departed_lifecycles,
            next_loan: _,
            next_exec_predecessor: _,
            children,
            roots,
            exec_predecessors,
            committed_tables,
            pending_descriptor_tables,
            pending_cow_tables,
            quarantine,
            reserved_successor_tables,
            last_refusal: _,
            tags: _,
            counters: _,
        } = self;
        !pending.is_empty()
            || !lent_lifecycles.is_empty()
            || !departed_lifecycles.is_empty()
            || !children.is_empty()
            || !roots.is_empty()
            || !exec_predecessors.is_empty()
            || !committed_tables.is_empty()
            || !pending_descriptor_tables.is_empty()
            || !pending_cow_tables.is_empty()
            || !quarantine.is_empty()
            || *reserved_successor_tables != 0
    }

    pub fn tags(&self) -> &T {
        &self.tags
    }

    #[cfg(test)]
    pub(crate) fn tags_mut_for_tests(&mut self) -> &mut T {
        &mut self.tags
    }

    pub fn counters(&self) -> ForkStockCounters {
        self.counters
    }

    /// Record a fork's residency admission check (#3231).
    pub fn record_residency_admission(
        &mut self,
        rows: u64,
        slots_used: u64,
        slot_capacity: u64,
        extensions: u64,
    ) {
        self.counters
            .residency
            .get_or_insert_with(ForkResidencyAdmission::default)
            .record(rows, slots_used, slot_capacity, extensions);
    }

    /// Reusable table pages (excludes loaned, committed and quarantined,
    /// and the reserve not yet drawn).
    pub fn table_stock(&self) -> &[RootGpa] {
        &self.tables
    }

    /// Table pages the stock can issue: its reusable pages and its reserve.
    pub fn table_capacity(&self) -> usize {
        self.tables.capacity()
    }

    /// Table pages currently held in transient, unsettled or reclaimable
    /// custody that will either return to the reusable stock or settle into
    /// committed MM custody: staged exec successor reservations, in-flight
    /// fork loans, unsettled descriptor or COW table reservations, exec
    /// predecessors awaiting post-switch settlement, and retired MMs in
    /// determinate quarantine awaiting reclaim.
    pub fn returnable_tables(&self) -> usize {
        let pending_loans: usize = self
            .pending
            .iter()
            .map(|loan| {
                loan.child_tables
                    .len()
                    .saturating_add(loan.parent_tables.len())
            })
            .sum();
        let pending_descriptors: usize = self
            .pending_descriptor_tables
            .values()
            .map(|pending| pending.pages.len())
            .sum();
        let pending_cow: usize = self
            .pending_cow_tables
            .values()
            .map(|pending| pending.pages.len())
            .sum();
        let predecessors: usize = self
            .exec_predecessors
            .values()
            .map(|pending| pending.tables.len())
            .sum();
        let quarantined: usize = self
            .quarantine
            .iter()
            .filter(|(_, state)| !state.supply_indeterminate)
            .filter_map(|(key, _)| self.committed_tables.get(key))
            .map(Vec::len)
            .sum();
        self.reserved_successor_tables
            .saturating_add(pending_loans)
            .saturating_add(pending_descriptors)
            .saturating_add(pending_cow)
            .saturating_add(predecessors)
            .saturating_add(quarantined)
    }

    /// Classify a table demand the stock and its reserve could not meet,
    /// against the release epoch `observed` before that probe. A holder of
    /// returnable custody, or a return that landed since `observed`, makes
    /// it [`TableShortage::Returnable`]: the caller enrols on the release
    /// ([`Self::enrol_release`] with the same `observed`) and reruns. Only
    /// when nothing can come back is the window [`TableShortage::Spent`].
    pub fn table_shortage(&self, observed: StockRelease) -> TableShortage {
        if self.has_returnable_tables() || self.released_since(observed) {
            TableShortage::Returnable
        } else {
            TableShortage::Spent
        }
    }

    fn has_returnable_tables(&self) -> bool {
        self.returnable_tables() != 0
    }

    /// When the last returnable custody settles into committed or
    /// indeterminate state with zero unused pages returned, advance the
    /// release epoch so waiters parked on that transient holder wake once and
    /// observe terminal exhaustion instead of waiting forever.
    fn wake_if_exhausted(&mut self) {
        if !self.has_returnable_tables() {
            self.tables.release();
        }
    }

    /// Draw at least `pages` from the reserve into the reusable stock for
    /// `demand`, counted under it; false (nothing drawn) when the reserve
    /// holds fewer.
    fn draw_tables(&mut self, demand: TableDemand, pages: usize) -> bool {
        let drawn = self.tables.draw(pages) as u64;
        self.counters.reserve_tables_drawn =
            self.counters.reserve_tables_drawn.saturating_add(drawn);
        if demand == TableDemand::ForkLoan {
            self.counters.fork_loan_tables_drawn =
                self.counters.fork_loan_tables_drawn.saturating_add(drawn);
        }
        drawn != 0
    }

    /// Take with `take`, which leaves the stock unchanged when it cannot
    /// serve. When the stock alone cannot, draw the fewest reserve pages
    /// with which it can ([`TableStock::smallest_serving_draw`]: a run the
    /// stock lacks, a loose shortfall, or a fresh run holding everything)
    /// and take once more. It refuses, drawing nothing, only when the
    /// whole reserve would not serve it.
    fn take_tables<R>(
        &mut self,
        demand: TableDemand,
        mut take: impl FnMut(&mut Vec<RootGpa>) -> Option<R>,
    ) -> Option<R> {
        if let Some(taken) = take(self.tables.taking()) {
            return Some(taken);
        }
        let draw = self
            .tables
            .smallest_serving_draw(|pages| take(pages).is_some())?;
        if !self.draw_tables(demand, draw) {
            return None;
        }
        take(self.tables.taking())
    }

    /// Up to `MAX_TABLE_GRANTS` zero table pages for a read-only descriptor
    /// plan to link, drawing from the reserve when the stock holds fewer.
    /// They stay in the stock: the plan only counts what it would link, and
    /// [`Self::reserve_native_descriptor_tables`] takes that many.
    pub fn descriptor_table_candidates(&mut self) -> Vec<RootGpa> {
        use carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS;

        let short = MAX_TABLE_GRANTS.saturating_sub(self.tables.len());
        self.draw_tables(
            TableDemand::Descriptor,
            short.min(self.tables.reserve.pages()),
        );
        self.tables.iter().take(MAX_TABLE_GRANTS).copied().collect()
    }

    /// Count a native backing supply refused because the stock and its
    /// reserve together held fewer tables than its plan links.
    pub fn refuse_descriptor_capacity(&mut self) {
        self.counters.descriptor_capacity_refusals =
            self.counters.descriptor_capacity_refusals.saturating_add(1);
    }

    /// Reusable lifecycle records.
    pub fn lifecycle_stock(&self) -> &[ForkLifecycleLoan] {
        &self.lifecycles
    }

    /// Replace the initial capacity before a guest can borrow stock. The
    /// carrier retains the physical backing of every supplied window.
    #[cfg(test)]
    pub(crate) fn install_control_capacity(
        &mut self,
        controls: Vec<ForkControlCapacity>,
    ) -> Result<(), ForkStockServiceError> {
        let mut unique = controls.clone();
        unique.sort_unstable();
        unique.dedup();
        if controls.is_empty()
            || unique.len() != controls.len()
            || controls.iter().any(|control| !control.is_exclusive())
            || !self.tables.is_empty()
            || !self.lifecycles.is_empty()
            || !self.children.is_empty()
            || !self.exec_predecessors.is_empty()
            || !self.committed_tables.is_empty()
            || !self.pending_descriptor_tables.is_empty()
            || !self.pending_cow_tables.is_empty()
            || self.reserved_successor_tables != 0
            || !self.pending.is_empty()
            || !self.lent_lifecycles.is_empty()
            || !self.departed_lifecycles.is_empty()
        {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        self.controls = controls;
        self.unused_control = None;
        Ok(())
    }

    /// True when a fork can be admitted a lifecycle record right now.
    pub fn lifecycle_available(&self) -> bool {
        !self.lifecycles.is_empty() || self.lifecycle_reserve.slots() != 0
    }

    /// Whether the next loan needs another ISA control window.
    pub fn needs_control_capacity(&self) -> bool {
        self.controls.is_empty() && self.unused_control.is_none()
    }

    /// Whether a pending fork loan names `mm`: its forking execution runs
    /// `mm`, or its admitted custody names `mm` as parent or child. Owed
    /// returns of such an MM are not settled meanwhile
    /// ([`carrick_el1_abi::SkipReason::ForkLoanPending`]): the loan's child
    /// may still arm from the parent's leaves.
    pub fn loan_names(&self, mm: ReservationMm) -> bool {
        let Some(key) = MmKey::of(mm) else {
            return false;
        };
        self.pending.iter().any(|loan| {
            loan.execution.context.mm.raw() == key.0
                || loan
                    .admitted
                    .as_ref()
                    .is_some_and(|custody| custody.parent_key == key || custody.child_key == key)
        })
    }

    /// The outstanding loan `execution` borrowed, on any CPU: its binding
    /// and its address context. A moved context reads no loan here, and
    /// [`Self::settlement_loan`] names it `StaleExecution`.
    pub fn pending(&self, execution: GrantExecution) -> Option<&PendingForkLoan<T::Tag, C>> {
        self.pending
            .get(self.pending_index(execution)?)
            .filter(|pending| pending.execution.is_execution(execution))
    }

    fn pending_index(&self, execution: GrantExecution) -> Option<usize> {
        self.pending
            .iter()
            .position(|loan| loan.execution.binding == execution.binding)
    }

    /// Settled children whose memory is not yet reclaimed.
    pub fn live_children(&self) -> usize {
        self.children.len()
    }

    pub fn child_tag(&self, mm: ReservationMm) -> Option<T::Tag> {
        Some(self.children.get(&MmKey::of(mm)?)?.tag.tag())
    }

    /// Committed physical root, for authenticating a stopped child lane.
    pub fn child_root(&self, mm: ReservationMm) -> Option<RootGpa> {
        Some(self.children.get(&MmKey::of(mm)?)?.root)
    }

    /// Physical root of the live (non-quarantined) child authenticated by
    /// `owner`'s full `(carrier, mm, incarnation)` identity. Refuses foreign
    /// carriers, stale incarnations, and quarantined children.
    pub fn live_child_root(&self, owner: carrick_el1_abi::El1MmHandle) -> Option<RootGpa> {
        if owner.carrier() != self.carrier {
            return None;
        }
        let key = MmKey::of(owner.mm())?;
        if self.quarantine.contains_key(&key) {
            return None;
        }
        let row = self.children.get(&key)?;
        (row.owner == owner).then_some(row.root)
    }

    /// Whether `mm` names any committed or quarantined child in this stock
    /// (as opposed to the carrier's root MM).
    pub fn is_live_or_quarantined_child(&self, mm: ReservationMm) -> bool {
        MmKey::of(mm).is_some_and(|key| {
            self.children.contains_key(&key) || self.quarantine.contains_key(&key)
        })
    }

    /// Access the live child's retained host byte sources under its sealed
    /// `ChildIncarnation` (zero bare `child_physical_mut` lookup).
    pub fn with_live_child_sources<R>(
        &mut self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        f: impl FnOnce(&mut ForkHostBackingCustody) -> R,
    ) -> Option<R>
    where
        C: crate::physical_grants::NativePreparedSupplyCustody,
    {
        let child = self.authenticate_child_owner(owner, root, ChildCustodyAccess::Live)?;
        let row = self.child_custody_entry_mut(child, ChildCustodyAccess::Live)?;
        let sources = row.physical.host_backing_sources()?;
        Some(f(sources))
    }

    /// The one entry point to read a committed child's custody row from a
    /// stock-minted [`ChildIncarnation`]. Every custody action on a child
    /// (retire, exec, borrowed-exec settlement, vfork lending, inherited
    /// custody, descriptor/COW tables, prepared/backing reply settlement,
    /// indeterminate-supply quarantine) resolves its child only here.
    fn child_custody_entry(
        &self,
        child: ChildIncarnation,
        access: ChildCustodyAccess,
    ) -> Option<&CommittedChild<T::Tag, C>> {
        if access == ChildCustodyAccess::Live && self.quarantine.contains_key(&child.key) {
            return None;
        }
        self.children
            .get(&child.key)
            .filter(|row| child.matches(self.stock, self.carrier, row))
    }

    /// The one entry point to mutate a committed child's custody row from a
    /// stock-minted [`ChildIncarnation`].
    fn child_custody_entry_mut(
        &mut self,
        child: ChildIncarnation,
        access: ChildCustodyAccess,
    ) -> Option<&mut CommittedChild<T::Tag, C>> {
        if access == ChildCustodyAccess::Live && self.quarantine.contains_key(&child.key) {
            return None;
        }
        let stock = self.stock;
        let carrier = self.carrier;
        self.children
            .get_mut(&child.key)
            .filter(|row| child.matches(stock, carrier, row))
    }

    /// Mint a [`ChildIncarnation`] only when `(carrier, mm, incarnation,
    /// root)` matches an existing child row in `self.children` under
    /// `self.stock`, `self.carrier` and `access`. This is the ONLY constructor
    /// of [`ChildIncarnation`].
    fn mint_child_incarnation(
        &self,
        carrier: NonZeroU64,
        mm: ReservationMm,
        incarnation: NonZeroU64,
        root: RootGpa,
        access: ChildCustodyAccess,
    ) -> Option<ChildIncarnation> {
        let candidate = ChildIncarnation {
            stock: self.stock,
            key: MmKey::of(mm)?,
            carrier,
            mm,
            root,
            incarnation,
        };
        self.child_custody_entry(candidate, access)
            .map(|_| candidate)
    }

    /// Authenticate a stopped [`GrantExecution`] against a child row and mint
    /// its [`ChildIncarnation`].
    fn authenticate_child_execution(
        &self,
        execution: GrantExecution,
        access: ChildCustodyAccess,
    ) -> Option<ChildIncarnation> {
        let id = ExecutionIdentity::of(execution)?;
        self.mint_child_incarnation(self.carrier, id.mm, id.incarnation, id.root, access)
    }

    /// Authenticate an admitted [`carrick_el1_abi::El1MmHandle`] and root
    /// against a child row and mint its [`ChildIncarnation`].
    fn authenticate_child_owner(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        access: ChildCustodyAccess,
    ) -> Option<ChildIncarnation> {
        self.mint_child_incarnation(
            owner.carrier(),
            owner.mm(),
            owner.incarnation(),
            root,
            access,
        )
    }

    /// Authenticate a [`carrick_el1_abi::PortalOperation`] and root against a
    /// child row and mint its [`ChildIncarnation`].
    fn authenticate_child_operation(
        &self,
        operation: carrick_el1_abi::PortalOperation,
        root: RootGpa,
        access: ChildCustodyAccess,
    ) -> Option<ChildIncarnation> {
        self.mint_child_incarnation(
            operation.carrier,
            operation.mm,
            operation.incarnation,
            root,
            access,
        )
    }

    fn absorb_pending_tables_into_committed(&mut self, key: MmKey) {
        let pending_pages = self.take_pending_descriptor_tables(key);
        if !pending_pages.is_empty() {
            self.committed_tables
                .entry(key)
                .or_default()
                .extend(pending_pages);
        }
    }

    /// Quarantine one authenticated live child (used by both `retire_child`
    /// and `settle_borrowed_exec`), absorbing pending descriptor and COW
    /// split tables into its committed table custody.
    fn quarantine_live_child(&mut self, child: ChildIncarnation) -> bool {
        if self
            .child_custody_entry(child, ChildCustodyAccess::Live)
            .is_none()
        {
            return false;
        }
        self.absorb_pending_tables_into_committed(child.key);
        self.quarantine
            .insert(child.key, QuarantinedChild::default());
        self.counters.quarantined_children = self.counters.quarantined_children.saturating_add(1);
        true
    }

    /// Quarantine one authenticated committed child (idempotent when already
    /// quarantined, used by `retire_exited_execution`), absorbing pending
    /// descriptor and COW split tables into its committed table custody.
    fn quarantine_committed_child(&mut self, child: ChildIncarnation) -> bool {
        if self
            .child_custody_entry(child, ChildCustodyAccess::Committed)
            .is_none()
        {
            return false;
        }
        self.absorb_pending_tables_into_committed(child.key);
        self.quarantine.entry(child.key).or_default();
        true
    }

    /// Remove one authenticated live child row from `self.children` (used by
    /// `replace_for_exec_with_tag` when replacing a child predecessor).
    fn remove_live_child(&mut self, child: ChildIncarnation) -> Option<CommittedChild<T::Tag, C>> {
        self.child_custody_entry(child, ChildCustodyAccess::Live)?;
        self.children.remove(&child.key)
    }

    /// Whether a root (registered in `self.roots`, or the boot-built root
    /// which has no row in `self.roots`) matches `id` under `self.carrier`.
    fn matches_root_or_unregistered_execution(&self, id: ExecutionIdentity) -> bool {
        self.roots
            .get(&id.key)
            .is_none_or(|(owner, root, context_generation)| {
                id.matches_root(self.carrier, *owner, *root, *context_generation)
            })
    }

    fn matches_registered_root(&self, owner: carrick_el1_abi::El1MmHandle, root: RootGpa) -> bool {
        owner.carrier() == self.carrier
            && MmKey::of(owner.mm())
                .and_then(|key| self.roots.get(&key))
                .is_some_and(|&(stored_owner, stored_root, _)| {
                    stored_owner == owner && stored_root == root
                })
    }

    /// Positive root authentication: `true` iff `(owner, root)` matches a
    /// live registered root on this carrier (not quarantined, not a child).
    pub fn is_live_registered_root(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
    ) -> bool {
        self.matches_registered_root(owner, root)
            && MmKey::of(owner.mm()).is_some_and(|key| {
                !self.quarantine.contains_key(&key) && !self.children.contains_key(&key)
            })
    }

    /// Positive root execution authentication: `true` iff `owner` (carrier, MM,
    /// notification incarnation) AND `execution` (stopped lane's binding MM,
    /// context MM, live root GPA, and exact `ContextGeneration`) match a live
    /// registered root on this carrier (not quarantined, not a child).
    pub fn is_live_registered_root_execution(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        execution: GrantExecution,
    ) -> bool {
        let Some(key) = MmKey::of(owner.mm()) else {
            return false;
        };
        owner.carrier() == self.carrier
            && execution.binding.mm.raw() == owner.mm().raw()
            && execution.context.mm.raw().get() == owner.mm().raw()
            && !self.quarantine.contains_key(&key)
            && !self.children.contains_key(&key)
            && self.roots.get(&key)
                == Some(&(owner, execution.context.root, execution.context.generation))
    }

    /// Return the live registered root `(owner, root)` for `mm` when `mm` is
    /// registered as a root on this carrier (not quarantined, not a child).
    /// Private to `ForkStock` so external callers can never mint an
    /// [`carrick_el1_abi::El1MmHandle`] from a bare numeric `ReservationMm`.
    fn registered_root_owner(
        &self,
        mm: ReservationMm,
    ) -> Option<(carrick_el1_abi::El1MmHandle, RootGpa)> {
        let key = MmKey::of(mm)?;
        if self.quarantine.contains_key(&key) || self.children.contains_key(&key) {
            return None;
        }
        self.roots.get(&key).map(|&(owner, root, _)| (owner, root))
    }

    /// Borrow inherited custody only for the exact committed owner and root.
    /// Retired children retain pins for reclamation, but cannot admit births.
    pub fn child_custody(
        &self,
        operation: carrick_el1_abi::PortalOperation,
        root: RootGpa,
    ) -> Option<&C> {
        let child = self.authenticate_child_operation(operation, root, ChildCustodyAccess::Live)?;
        self.child_custody_entry(child, ChildCustodyAccess::Live)
            .map(|row| &row.physical)
    }

    /// Whether `mm` is currently tracked as a committed child or quarantined
    /// entry in this stock. Used by COW supply classification so a stale or
    /// quarantined child can never fall through to root authority (#4145 P0-2).
    pub fn has_child_or_quarantine(&self, mm: ReservationMm) -> bool {
        MmKey::of(mm).is_some_and(|key| {
            self.children.contains_key(&key) || self.quarantine.contains_key(&key)
        })
    }

    /// Borrow custody of the live child authenticated by a stopped
    /// [`GrantExecution`] (used by op-3 `Reserve` to inherit a child parent's
    /// byte sources and executable identity into a grandchild).
    pub fn live_execution_custody(&self, execution: GrantExecution) -> Option<&C> {
        let child = self.authenticate_child_execution(execution, ChildCustodyAccess::Live)?;
        self.child_custody_entry(child, ChildCustodyAccess::Live)
            .map(|row| &row.physical)
    }

    /// Physical access requires the committed root; this grants no new
    /// semantic admission. Terminal settlement may consume an existing receipt.
    pub fn child_physical_mut(&mut self, mm: ReservationMm, root: RootGpa) -> Option<&mut C> {
        let child = self.children.get_mut(&MmKey::of(mm)?)?;
        (child.root == root).then_some(&mut child.physical)
    }
    pub fn child_owner(&self, mm: ReservationMm) -> Option<carrick_el1_abi::El1MmHandle> {
        Some(self.children.get(&MmKey::of(mm)?)?.owner)
    }

    /// Admit an issued initial MM to the same table custody as children,
    /// binding its execution `ContextGeneration` to `owner.incarnation()`.
    /// A retired root cannot be reissued until its tables have been cleared.
    pub fn register_root(
        &mut self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
    ) -> Result<(), ForkStockServiceError> {
        self.register_root_with_context_generation(
            owner,
            root,
            carrick_guest_arch::ContextGeneration::new(owner.incarnation()),
        )
    }

    /// Admit an issued initial MM with an explicit execution
    /// [`carrick_guest_arch::ContextGeneration`] (used when a carrier's initial
    /// EL1 reservation incarnation differs from its `CurrentTask.root_generation()`).
    pub fn register_root_with_context_generation(
        &mut self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        context_generation: carrick_guest_arch::ContextGeneration,
    ) -> Result<(), ForkStockServiceError> {
        let key = MmKey::of(owner.mm()).ok_or(ForkStockServiceError::InvalidRecord)?;
        if owner.carrier() != self.carrier
            || self.roots.contains_key(&key)
            || self.children.contains_key(&key)
            || self.quarantine.contains_key(&key)
            || self.committed_tables.contains_key(&key)
        {
            return Err(ForkStockServiceError::StaleExecution);
        }
        self.roots.insert(key, (owner, root, context_generation));
        Ok(())
    }

    fn descriptor_owner_matches(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        access: ChildCustodyAccess,
    ) -> bool {
        let root_matches = self.matches_registered_root(owner, root)
            && (access == ChildCustodyAccess::Committed
                || MmKey::of(owner.mm()).is_some_and(|key| !self.quarantine.contains_key(&key)));
        root_matches || self.authenticate_child_owner(owner, root, access).is_some()
    }

    pub fn child_lifecycle(&self, mm: ReservationMm) -> Option<ForkLifecycleLoan> {
        self.children.get(&MmKey::of(mm)?)?.lifecycle
    }

    /// Preclaim authenticated EL1 table-pool pages for one exact live child.
    /// The caller submits only the typed result, then either commits it to the
    /// child's terminal custody or cancels it before the guest can execute.
    pub fn reserve_native_descriptor_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        count: usize,
    ) -> Result<NativeDescriptorTableReservation, ForkStockServiceError> {
        use carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS;

        let mm = owner.mm();
        let key = MmKey::of(mm).ok_or(ForkStockServiceError::StaleExecution)?;
        if count > MAX_TABLE_GRANTS
            || !self.descriptor_owner_matches(owner, root, ChildCustodyAccess::Live)
        {
            return Err(ForkStockServiceError::StaleExecution);
        }
        if count == 0 {
            // Publishing an inherited leaf needs no table storage. Do not
            // visit or reorder unrelated spare pages for each first touch.
            return Ok(NativeDescriptorTableReservation {
                key,
                mm,
                root,
                pages: Vec::new(),
                descriptor_tables: carrick_mmu_core::aarch64::descriptor_txn::TableGrants::NONE,
            });
        }
        if self.tables.len() < count
            && !self.draw_tables(TableDemand::Descriptor, count - self.tables.len())
        {
            self.refuse_descriptor_capacity();
            return Err(ForkStockServiceError::DescriptorTableCapacity);
        }
        let stock = self.tables.taking();
        stock.sort_unstable_by_key(|page| page.address().raw());
        let pages = stock.split_off(stock.len() - count);
        for (charged, page) in pages.iter().enumerate() {
            if !ledger.grant(*page, mm) {
                for page in pages.iter().take(charged) {
                    ledger.give_back(*page, mm);
                }
                self.tables.extend(pages);
                self.counters.descriptor_capacity_refusals =
                    self.counters.descriptor_capacity_refusals.saturating_add(1);
                return Err(ForkStockServiceError::DescriptorTableCapacity);
            }
        }
        let raw_pages: Vec<_> = pages
            .iter()
            .map(|page| carrick_mmu_core::aarch64::SubstrateGpa(page.address().raw()))
            .collect();
        let Some(descriptor_tables) =
            carrick_mmu_core::aarch64::descriptor_txn::TableGrants::new(&raw_pages)
        else {
            for page in &pages {
                ledger.give_back(*page, mm);
            }
            self.tables.extend(pages);
            return Err(ForkStockServiceError::InvalidRecord);
        };
        Ok(NativeDescriptorTableReservation {
            key,
            mm,
            root,
            pages,
            descriptor_tables,
        })
    }

    /// Bind a submitted reservation to its exact transaction until EL1
    /// reports which prefix it linked. Invalid or duplicate submissions return
    /// every grant immediately; they never consume shared stock.
    pub fn track_native_descriptor_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        reservation: NativeDescriptorTableReservation,
        txn: carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    ) -> Result<(), ForkStockServiceError> {
        let key = (reservation.key, txn.id.generation.get());
        if txn.id.mm_key != reservation.key.0
            || txn.tables != reservation.descriptor_tables
            || self.pending_descriptor_tables.contains_key(&key)
        {
            self.cancel_native_descriptor_tables(ledger, reservation);
            return Err(ForkStockServiceError::InvalidRecord);
        }
        self.pending_descriptor_tables.insert(
            key,
            PendingNativeDescriptorTables {
                mm: reservation.mm,
                root: reservation.root,
                pages: reservation.pages,
                txn,
            },
        );
        Ok(())
    }

    /// The exact transaction awaiting settlement for one live child.
    pub fn pending_native_descriptor_transaction(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        generation: core::num::NonZeroU64,
    ) -> Option<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn> {
        let key = MmKey::of(owner.mm())?;
        let pending = self
            .pending_descriptor_tables
            .get(&(key, generation.get()))?;
        (self.descriptor_owner_matches(owner, root, ChildCustodyAccess::Committed)
            && pending.root == root)
            .then_some(pending.txn)
    }

    /// Settle a submitted reservation from EL1's authenticated receipt. Only
    /// the linked prefix remains charged to child retirement; refused,
    /// rolled-back and unused grants return to the shared stock exactly once.
    pub fn settle_native_descriptor_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        receipt: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorReceipt,
    ) -> Result<(), ForkStockServiceError> {
        use carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome;

        let key = MmKey::of(owner.mm()).ok_or(ForkStockServiceError::StaleExecution)?;
        let pending_key = (key, receipt.id.generation.get());
        let pending = self
            .pending_descriptor_tables
            .get(&pending_key)
            .ok_or(ForkStockServiceError::StaleExecution)?;
        if !self.descriptor_owner_matches(owner, root, ChildCustodyAccess::Committed)
            || pending.root != root
            || receipt.id != pending.txn.id
            || receipt.digest != pending.txn.digest()
        {
            return Err(ForkStockServiceError::StaleExecution);
        }
        let linked = match receipt.outcome {
            DescriptorOutcome::Applied(_) => {
                let verified = pending
                    .txn
                    .verify_receipt(receipt)
                    .map_err(|_| ForkStockServiceError::InvalidRecord)?;
                pending
                    .pages
                    .len()
                    .checked_sub(verified.unused_table_grants().len())
                    .ok_or(ForkStockServiceError::InvalidRecord)?
            }
            DescriptorOutcome::Refused(_) | DescriptorOutcome::RolledBack(_) => 0,
            DescriptorOutcome::Indeterminate(_) => {
                return Err(ForkStockServiceError::InvalidRecord);
            }
        };
        let mut pending = self
            .pending_descriptor_tables
            .remove(&pending_key)
            .ok_or(ForkStockServiceError::InvalidRecord)?;
        let unused = pending.pages.split_off(linked);
        if !pending.pages.is_empty() {
            self.committed_tables
                .entry(key)
                .or_default()
                .extend(pending.pages);
        }
        for page in &unused {
            ledger.give_back(*page, pending.mm);
        }
        let returned = !unused.is_empty();
        self.tables.extend(unused);
        if !returned {
            self.wake_if_exhausted();
        }
        Ok(())
    }

    /// Reserve the split tables one live child's COW grant at `grant_ipa`
    /// carries for the first write into an armed block (#2276). They stay
    /// pending on that grant until [`Self::settle_native_cow_split_tables`]
    /// (or [`Self::cancel_native_cow_split_tables`] when the grant was never
    /// published); a retiring child absorbs them as possibly linked.
    pub fn reserve_native_cow_split_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        grant_ipa: u64,
        count: usize,
    ) -> Result<carrick_el1_abi::CowSplitTables, ForkStockServiceError> {
        let reservation = self.reserve_native_descriptor_tables(ledger, owner, root, count)?;
        let pending_key = (reservation.key, grant_ipa);
        let raw: Vec<u64> = reservation
            .pages
            .iter()
            .map(|page| page.address().raw())
            .collect();
        let Some(tables) = carrick_el1_abi::CowSplitTables::new(&raw)
            .filter(|_| !self.pending_cow_tables.contains_key(&pending_key))
        else {
            self.cancel_native_descriptor_tables(ledger, reservation);
            return Err(ForkStockServiceError::InvalidRecord);
        };
        self.pending_cow_tables.insert(
            pending_key,
            PendingNativeCowTables {
                mm: reservation.mm,
                root: reservation.root,
                pages: reservation.pages,
            },
        );
        Ok(tables)
    }

    /// Return the split tables of a grant that was never published.
    pub fn cancel_native_cow_split_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        grant_ipa: u64,
    ) -> Result<(), ForkStockServiceError> {
        self.release_native_cow_split_tables(ledger, owner, grant_ipa, 0)
    }

    /// Settle a completed grant's split tables: the prefix its repoint linked
    /// joins the child's table custody, the rest returns to stock once.
    pub fn settle_native_cow_split_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        completion: &carrick_el1_abi::CowGrantCompletion,
    ) -> Result<(), ForkStockServiceError> {
        if completion.grant.tables.is_empty() {
            return Ok(());
        }
        self.release_native_cow_split_tables(
            ledger,
            owner,
            completion.grant.physical_ipa,
            usize::from(completion.tables_linked),
        )
    }

    fn release_native_cow_split_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        grant_ipa: u64,
        linked: usize,
    ) -> Result<(), ForkStockServiceError> {
        let key = MmKey::of(owner.mm()).ok_or(ForkStockServiceError::StaleExecution)?;
        if let Some(pending) = self.pending_cow_tables.get(&(key, grant_ipa)) {
            let root = pending.root;
            if !self.descriptor_owner_matches(owner, root, ChildCustodyAccess::Committed) {
                return Err(ForkStockServiceError::StaleExecution);
            }
        } else {
            let owner_root = self
                .children
                .get(&key)
                .map(|row| row.root)
                .or_else(|| self.roots.get(&key).map(|&(_, root, _)| root))
                .ok_or(ForkStockServiceError::StaleExecution)?;
            if !self.descriptor_owner_matches(owner, owner_root, ChildCustodyAccess::Committed) {
                return Err(ForkStockServiceError::StaleExecution);
            }
            return Err(ForkStockServiceError::InvalidRecord);
        }
        let mut pending = self
            .pending_cow_tables
            .remove(&(key, grant_ipa))
            .ok_or(ForkStockServiceError::InvalidRecord)?;
        if linked > pending.pages.len() {
            self.pending_cow_tables.insert((key, grant_ipa), pending);
            return Err(ForkStockServiceError::InvalidRecord);
        }
        let unused = pending.pages.split_off(linked);
        if !pending.pages.is_empty() {
            self.committed_tables
                .entry(key)
                .or_default()
                .extend(pending.pages);
        }
        for page in &unused {
            ledger.give_back(*page, pending.mm);
        }
        let returned = !unused.is_empty();
        self.tables.extend(unused);
        if !returned {
            self.wake_if_exhausted();
        }
        Ok(())
    }

    /// Authenticate one inherited prepared-page request against the live
    /// fork owner. Backends provide only generation-pinned frame storage;
    /// this owner chooses and retains the one-page publication transaction.
    pub fn stage_native_prepared_reply(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        reply: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<Option<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn>, crate::TrapError>
    where
        C: crate::physical_grants::NativePreparedSupplyCustody,
    {
        let invalid =
            || crate::TrapError::Hypervisor("native inherited backing custody mismatch".into());
        let Some(child) = self.authenticate_child_owner(owner, root, ChildCustodyAccess::Live)
        else {
            return Ok(None);
        };
        if self.authenticate_child_operation(window.operation, root, ChildCustodyAccess::Live)
            != Some(child)
        {
            return Ok(None);
        }
        let physical = &mut self
            .child_custody_entry_mut(child, ChildCustodyAccess::Live)
            .ok_or_else(invalid)?
            .physical;
        let Some(selected) =
            physical.retained_prepared_frame(carrick_guest_arch::UserVa::new(window.fault_page))
        else {
            return Ok(None);
        };
        let frame_owner = crate::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(
                NonZeroU64::new(owner.mm().raw()).ok_or_else(invalid)?,
            ),
            root_generation: carrick_guest_arch::ContextGeneration::new(owner.incarnation()),
        };
        let (grants, rollback) = physical.prepared_supply(frame_owner);
        if grants.owner() != frame_owner || grants.failed() || rollback.failed() {
            return Err(invalid());
        }
        let txn = grants.stage_prepared_reply(reply, window, root, selected, rollback)?;
        // No tables or residency slots are consumed, but cancellation and
        // acknowledgment still settle through the same exact transaction.
        let tables = self
            .reserve_native_descriptor_tables(ledger, owner, root, 0)
            .map_err(|_| invalid())?;
        self.track_native_descriptor_tables(ledger, tables, txn)
            .map_err(|_| invalid())?;
        Ok(Some(txn))
    }

    /// Settle one live child's completed guest COW grants under its exclusion
    /// and sealed `ChildIncarnation`, then settle any split tables their
    /// repoints linked (#2276). Shared by HVF and soft A64.
    pub fn settle_native_cow_grants(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<usize, crate::TrapError>
    where
        C: crate::physical_grants::NativeSupplyCustody,
    {
        let stale = || crate::TrapError::Hypervisor("native COW grant settlement mismatch".into());
        let child = self
            .authenticate_child_owner(owner, root, ChildCustodyAccess::Live)
            .ok_or_else(stale)?;
        self.settle_native_cow_grants_authenticated(ledger, child, owner, pool, excluded)
    }

    /// Settle completed guest COW grants for the live child proven by
    /// [`AuthenticatedChildRetire`] under its page-table exclusion proof.
    /// Verifies `excluded.key() == auth.owner().mm().raw()` and routes
    /// through the sealed `ChildIncarnation` + `StockId`.
    pub fn settle_authenticated_child_cow(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        auth: &AuthenticatedChildRetire<'_>,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<usize, crate::TrapError>
    where
        C: crate::physical_grants::NativeSupplyCustody,
    {
        if excluded.key() != auth.owner.mm().raw() {
            return Err(crate::TrapError::Hypervisor(
                "authenticated child COW exclusion key mismatch".into(),
            ));
        }
        self.settle_native_cow_grants_authenticated(ledger, auth.child, auth.owner, pool, excluded)
    }

    /// Settle completed guest COW grants for the live child authenticated by
    /// `execution` (used by op 5 `GRANT_OP_CHILD_RETIRE` on `on_excluded`).
    /// Returns `Ok(None)` when `execution` does not name a live child in this
    /// stock.
    pub fn settle_native_cow_grants_for_execution(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        execution: GrantExecution,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<Option<usize>, crate::TrapError>
    where
        C: crate::physical_grants::NativeSupplyCustody,
    {
        let Some(child) = self.authenticate_child_execution(execution, ChildCustodyAccess::Live)
        else {
            return Ok(None);
        };
        let Some(owner) = self
            .child_custody_entry(child, ChildCustodyAccess::Live)
            .map(|row| row.owner)
        else {
            return Ok(None);
        };
        self.settle_native_cow_grants_authenticated(ledger, child, owner, pool, excluded)
            .map(Some)
    }

    fn settle_native_cow_grants_authenticated(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        child: ChildIncarnation,
        owner: carrick_el1_abi::El1MmHandle,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<usize, crate::TrapError>
    where
        C: crate::physical_grants::NativeSupplyCustody,
    {
        let stale = || crate::TrapError::Hypervisor("native COW grant settlement mismatch".into());
        let settled = {
            let row = self
                .child_custody_entry_mut(child, ChildCustodyAccess::Live)
                .ok_or_else(stale)?;
            let Some(grants) =
                crate::physical_grants::NativeSupplyCustody::supplied(&mut row.physical)
            else {
                return if pool.has_completions_for(owner.mm().raw()) {
                    Err(stale())
                } else {
                    Ok(0)
                };
            };
            grants.settle(pool, excluded)?
        };
        for completion in &settled {
            self.settle_native_cow_split_tables(ledger, owner, completion)
                .map_err(|_| stale())?;
        }
        Ok(settled.len())
    }

    /// Stage one freshly allocated backing-reply transaction for a live child
    /// under its sealed `ChildIncarnation`. Checks availability before invoking
    /// `allocate`; on table-reservation or staging failure, aborts the
    /// unpublished backing through `release_unused` and quarantines the child
    /// on uncertain release.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_native_backing_reply(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        reply: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
        publication_len: u64,
        allocate: impl FnOnce(
            crate::GuestFrameOwner,
            std::sync::Arc<crate::physical_grants::PhysicalGrantRollback>,
        ) -> Result<
            crate::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
            crate::TrapError,
        >,
        release_unused: impl FnOnce(
            &C::Backing,
        ) -> Result<
            crate::physical_grants::PhysicalGrantRelease,
            crate::TrapError,
        >,
    ) -> Result<Option<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn>, crate::TrapError>
    where
        C: crate::physical_grants::NativePreparedSupplyCustody,
    {
        self.stage_native_backing_reply_inner(
            ledger,
            owner,
            root,
            reply,
            window,
            publication_len,
            false,
            allocate,
            release_unused,
        )
    }

    /// Stage a `DescriptorOp::MapAlias` reply for a shared file window page
    /// (`GrantPages::SharedWindow`, #1338, #4275) instead of private `Prepare`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_native_window_backing_reply(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        reply: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
        publication_len: u64,
        allocate: impl FnOnce(
            crate::GuestFrameOwner,
            std::sync::Arc<crate::physical_grants::PhysicalGrantRollback>,
        ) -> Result<
            crate::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
            crate::TrapError,
        >,
        release_unused: impl FnOnce(
            &C::Backing,
        ) -> Result<
            crate::physical_grants::PhysicalGrantRelease,
            crate::TrapError,
        >,
    ) -> Result<Option<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn>, crate::TrapError>
    where
        C: crate::physical_grants::NativePreparedSupplyCustody,
    {
        self.stage_native_backing_reply_inner(
            ledger,
            owner,
            root,
            reply,
            window,
            publication_len,
            true,
            allocate,
            release_unused,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_native_backing_reply_inner(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        reply: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
        publication_len: u64,
        is_window: bool,
        allocate: impl FnOnce(
            crate::GuestFrameOwner,
            std::sync::Arc<crate::physical_grants::PhysicalGrantRollback>,
        ) -> Result<
            crate::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
            crate::TrapError,
        >,
        release_unused: impl FnOnce(
            &C::Backing,
        ) -> Result<
            crate::physical_grants::PhysicalGrantRelease,
            crate::TrapError,
        >,
    ) -> Result<Option<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn>, crate::TrapError>
    where
        C: crate::physical_grants::NativePreparedSupplyCustody,
    {
        use carrick_mmu_core::aarch64::descriptor_txn::{
            AliasAccess, DescriptorOp, DescriptorTxn, DescriptorTxnId, MAX_TABLE_GRANTS, PageSpan,
        };
        use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};

        let stale =
            || crate::TrapError::Hypervisor("native backing supply custody mismatch".into());
        let Some(child) = self.authenticate_child_owner(owner, root, ChildCustodyAccess::Live)
        else {
            return Ok(None);
        };
        if self.authenticate_child_operation(window.operation, root, ChildCustodyAccess::Live)
            != Some(child)
        {
            return Ok(None);
        }
        let frame_owner = crate::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(
                NonZeroU64::new(owner.mm().raw()).ok_or_else(stale)?,
            ),
            root_generation: carrick_guest_arch::ContextGeneration::new(owner.incarnation()),
        };
        let rollback = {
            let row = self
                .child_custody_entry_mut(child, ChildCustodyAccess::Live)
                .ok_or_else(stale)?;
            let (grants, rollback) = row.physical.prepared_supply(frame_owner);
            if grants.owner() != frame_owner || grants.failed() || rollback.failed() {
                return Err(stale());
            }
            if !grants.backing_reply_available(reply, window) {
                return Ok(None);
            }
            rollback
        };
        let unpublished = match allocate(frame_owner, std::sync::Arc::clone(&rollback)) {
            Ok(unpublished) => unpublished,
            Err(error) => {
                if rollback.failed() {
                    self.quarantine_native_supply(owner, root)
                        .map_err(|_| stale())?;
                }
                return Err(error);
            }
        };
        let data = *unpublished.grants().first().ok_or_else(stale)?;
        let table_reservation =
            match self.reserve_native_descriptor_tables(ledger, owner, root, MAX_TABLE_GRANTS) {
                Ok(reservation) => reservation,
                Err(_) => {
                    if let Err(error) = unpublished.abort_with_release(release_unused) {
                        self.quarantine_native_supply(owner, root)
                            .map_err(|_| stale())?;
                        return Err(error);
                    }
                    return Ok(None);
                }
            };
        let writable = window
            .protection
            .permits(carrick_el1_abi::ReservationProtection::WRITE);
        let executable = window
            .protection
            .permits(carrick_el1_abi::ReservationProtection::EXECUTE);
        let op = if is_window {
            let Some(offset) = window.fault_page.checked_sub(window.range.start()) else {
                let _ = unpublished.abort_with_release(release_unused);
                return Err(stale());
            };
            DescriptorOp::MapAlias {
                access: AliasAccess::User {
                    writable,
                    executable,
                },
                span: PageSpan::new(window.fault_page, 4096),
                target_ipa: SubstrateGpa(data.gpa.raw().wrapping_add(offset)),
                backing: data.identity,
            }
        } else {
            DescriptorOp::Prepare {
                publication: GuestLeafPublication {
                    va: window.range.start(),
                    ipa: data.gpa.raw(),
                    len: publication_len,
                    writable,
                    executable,
                },
                resident: PageSpan::new(window.fault_page, 4096),
                backing: data.identity,
            }
        };
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: NonZeroU64::new(owner.mm().raw()).ok_or_else(stale)?,
                generation: window.operation.sequence,
            },
            root: SubstrateGpa(root.address().raw()),
            op,
            tables: table_reservation.descriptor_tables(),
        };
        if self
            .track_native_descriptor_tables(ledger, table_reservation, txn)
            .is_err()
        {
            if let Err(error) = unpublished.abort_with_release(release_unused) {
                self.quarantine_native_supply(owner, root)
                    .map_err(|_| stale())?;
                return Err(error);
            }
            return Ok(None);
        }
        let staged = self
            .child_custody_entry_mut(child, ChildCustodyAccess::Live)
            .and_then(|row| {
                crate::physical_grants::NativeSupplyCustody::supplied(&mut row.physical)
            })
            .ok_or_else(stale)?
            .stage_backing_reply(reply, window, txn, unpublished, release_unused);
        if let Err(error) = staged {
            let _ = self.cancel_submitted_native_descriptor_tables(
                ledger,
                owner,
                root,
                txn.id.generation,
            );
            self.quarantine_native_supply(owner, root)
                .map_err(|_| stale())?;
            return Err(error);
        }
        Ok(Some(txn))
    }

    /// Shared split-table reservation + grant publication + failure cancellation
    /// transaction for both live native children ([`Self::publish_native_cow_grant`])
    /// and live registered roots ([`Self::publish_registered_root_cow_grant`]).
    #[allow(clippy::too_many_arguments)]
    fn reserve_and_publish_cow_grant<R: Send + 'static>(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        ipa: u64,
        unpublished: crate::physical_grants::UnpublishedPhysicalGrant<R>,
        split_tables: usize,
        publish: impl FnOnce(
            &mut Self,
            crate::physical_grants::UnpublishedPhysicalGrant<R>,
            carrick_el1_abi::CowSplitTables,
            &mut dyn FnMut(
                &R,
            )
                -> Result<crate::physical_grants::PhysicalGrantRelease, crate::TrapError>,
        ) -> Result<(), crate::TrapError>,
        mut release_unused: impl FnMut(
            &R,
        ) -> Result<
            crate::physical_grants::PhysicalGrantRelease,
            crate::TrapError,
        >,
    ) -> Result<(), crate::TrapError> {
        let stale = || crate::TrapError::Hypervisor("native COW supply custody mismatch".into());
        let tables = if split_tables == 0 {
            carrick_el1_abi::CowSplitTables::NONE
        } else {
            match self.reserve_native_cow_split_tables(ledger, owner, root, ipa, split_tables) {
                Ok(tables) => tables,
                Err(_) => {
                    unpublished.abort_with_release(&mut release_unused)?;
                    return Err(stale());
                }
            }
        };
        if let Err(error) = publish(self, unpublished, tables, &mut release_unused) {
            if !tables.is_empty() {
                let _ = self.cancel_native_cow_split_tables(ledger, owner, ipa);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Publish one guest COW grant (and any block-split tables) for a live
    /// child under its sealed `ChildIncarnation` and active `ExcludedEditor`.
    /// On failure, cancels any reserved split tables and releases the unused
    /// backing through `release_unused`.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_native_cow_grant(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        pool: &carrick_el1_abi::CowGrantPool,
        admission: carrick_el1_abi::CowSupplyAdmission,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
        split_tables: usize,
        allocate: impl FnOnce(
            crate::GuestFrameOwner,
            std::sync::Arc<crate::physical_grants::PhysicalGrantRollback>,
        ) -> Result<
            (
                u64,
                crate::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
            ),
            crate::TrapError,
        >,
        mut release_unused: impl FnMut(
            &C::Backing,
        ) -> Result<
            crate::physical_grants::PhysicalGrantRelease,
            crate::TrapError,
        >,
    ) -> Result<(), crate::TrapError>
    where
        C: crate::physical_grants::NativePreparedSupplyCustody,
    {
        let stale = || crate::TrapError::Hypervisor("native COW supply custody mismatch".into());
        let child = self
            .authenticate_child_owner(owner, root, ChildCustodyAccess::Live)
            .ok_or_else(stale)?;
        let frame_owner = crate::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(
                NonZeroU64::new(owner.mm().raw()).ok_or_else(stale)?,
            ),
            root_generation: carrick_guest_arch::ContextGeneration::new(owner.incarnation()),
        };
        let rollback = {
            let row = self
                .child_custody_entry_mut(child, ChildCustodyAccess::Live)
                .ok_or_else(stale)?;
            let (grants, rollback) = row.physical.prepared_supply(frame_owner);
            if grants.owner() != frame_owner || grants.failed() || rollback.failed() {
                return Err(stale());
            }
            rollback
        };
        let (ipa, unpublished) = match allocate(frame_owner, std::sync::Arc::clone(&rollback)) {
            Ok(allocated) => allocated,
            Err(error) => {
                if rollback.failed() {
                    self.quarantine_native_supply(owner, root)
                        .map_err(|_| stale())?;
                }
                return Err(error);
            }
        };
        let result = self.reserve_and_publish_cow_grant(
            ledger,
            owner,
            root,
            ipa,
            unpublished,
            split_tables,
            |stock, unpublished, tables, release| {
                let row = stock
                    .child_custody_entry_mut(child, ChildCustodyAccess::Live)
                    .ok_or_else(stale)?;
                let (grants, _) = row.physical.prepared_supply(frame_owner);
                grants.publish_cow_with_release(
                    unpublished,
                    pool,
                    admission,
                    excluded,
                    tables,
                    release,
                )
            },
            &mut release_unused,
        );
        if let Err(error) = result {
            if rollback.failed() {
                self.quarantine_native_supply(owner, root)
                    .map_err(|_| stale())?;
            }
            return Err(error);
        }
        Ok(())
    }

    /// Publish one guest COW grant (and any block-split tables for an armed
    /// L1/L2 block write, #4145 P0-3) for a positively authenticated live
    /// registered root MM under its active `ExcludedEditor`. Shares the exact
    /// split-table reserve/publish/cancel transaction with
    /// [`Self::publish_native_cow_grant`].
    ///
    /// Safe external code cannot forge an `El1MmHandle` or `CowSupplyAdmission`
    /// to call this method, nor extract an `El1MmHandle` from a bare MM number:
    /// ```compile_fail,E0624
    /// use carrick_el1_abi::ReservationMm;
    /// use carrick_hal::fork_stock::{ChildAddressTags, ForkStock};
    /// fn forge_root_handle<T: ChildAddressTags, C>(stock: &ForkStock<T, C>, mm: ReservationMm) {
    ///     let _ = stock.registered_root_owner(mm);
    /// }
    /// ```
    /// ```compile_fail,E0133
    /// use core::num::NonZeroU64;
    /// use carrick_el1_abi::{El1MmHandle, ReservationMm};
    /// fn forge_mm_handle(mm: ReservationMm) -> El1MmHandle {
    ///     El1MmHandle::from_admitted_owner(NonZeroU64::MIN, mm, NonZeroU64::MIN)
    /// }
    /// ```
    /// ```compile_fail,E0451
    /// use carrick_el1_abi::CowSupplyAdmission;
    /// fn forge_admission() -> CowSupplyAdmission {
    ///     CowSupplyAdmission { _row: () }
    /// }
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn publish_registered_root_cow_grant<R: Send + 'static>(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        grants: &mut crate::physical_grants::NativePhysicalGrants<R>,
        rollback: &std::sync::Arc<crate::physical_grants::PhysicalGrantRollback>,
        pool: &carrick_el1_abi::CowGrantPool,
        admission: carrick_el1_abi::CowSupplyAdmission,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
        split_tables: usize,
        allocate: impl FnOnce(
            crate::GuestFrameOwner,
            std::sync::Arc<crate::physical_grants::PhysicalGrantRollback>,
        ) -> Result<
            (u64, crate::physical_grants::UnpublishedPhysicalGrant<R>),
            crate::TrapError,
        >,
        release_unused: impl FnMut(
            &R,
        ) -> Result<
            crate::physical_grants::PhysicalGrantRelease,
            crate::TrapError,
        >,
    ) -> Result<(), crate::TrapError> {
        let stale = || crate::TrapError::Hypervisor("root COW supply custody mismatch".into());
        if excluded.key() != owner.mm().raw() || !self.is_live_registered_root(owner, root) {
            return Err(stale());
        }
        let frame_owner = crate::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(
                NonZeroU64::new(owner.mm().raw()).ok_or_else(stale)?,
            ),
            root_generation: carrick_guest_arch::ContextGeneration::new(owner.incarnation()),
        };
        if grants.owner() != frame_owner || grants.failed() || rollback.failed() {
            return Err(stale());
        }
        let (ipa, unpublished) = allocate(frame_owner, std::sync::Arc::clone(rollback))?;
        self.reserve_and_publish_cow_grant(
            ledger,
            owner,
            root,
            ipa,
            unpublished,
            split_tables,
            |_stock, unpublished, tables, release| {
                grants.publish_cow_with_release(
                    unpublished,
                    pool,
                    admission,
                    excluded,
                    tables,
                    release,
                )
            },
            release_unused,
        )
    }

    /// Settle one live registered root MM's completed guest COW grants under
    /// its active `ExcludedEditor`, committing the linked split-table prefix
    /// and returning any unused split tables to the shared fork stock once
    /// (#4145 P0-3). Refuses any `grants` whose `(native_mm, root_generation)`
    /// does not match `owner`'s exact live incarnation.
    ///
    /// Requires a live `&ExcludedEditor<'_>` proof rather than a raw MM number:
    /// ```compile_fail,E0308
    /// use carrick_el1_abi::{CowGrantPool, El1MmHandle};
    /// use carrick_guest_arch::RootGpa;
    /// use carrick_hal::fork_stock::{ChildAddressTags, ForkStock, NoTableLedger};
    /// use carrick_hal::physical_grants::NativePhysicalGrants;
    /// fn forge_exclusion<T: ChildAddressTags, C>(
    ///     stock: &mut ForkStock<T, C>,
    ///     owner: El1MmHandle,
    ///     root: RootGpa,
    ///     grants: &mut NativePhysicalGrants<()>,
    ///     pool: &CowGrantPool,
    /// ) {
    ///     let _ = stock.settle_registered_root_cow_grants(
    ///         &mut NoTableLedger,
    ///         owner,
    ///         root,
    ///         grants,
    ///         pool,
    ///         &1u64,
    ///     );
    /// }
    /// ```
    pub fn settle_registered_root_cow_grants<R: Send + 'static>(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        grants: &mut crate::physical_grants::NativePhysicalGrants<R>,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<usize, crate::TrapError> {
        let stale = || crate::TrapError::Hypervisor("root COW settlement custody mismatch".into());
        if excluded.key() != owner.mm().raw() || !self.is_live_registered_root(owner, root) {
            return Err(stale());
        }
        let frame_owner = crate::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(
                NonZeroU64::new(owner.mm().raw()).ok_or_else(stale)?,
            ),
            root_generation: carrick_guest_arch::ContextGeneration::new(owner.incarnation()),
        };
        if grants.owner() != frame_owner || grants.failed() {
            return Err(stale());
        }
        let settled = grants.settle(pool, excluded)?;
        for completion in &settled {
            self.settle_native_cow_split_tables(ledger, owner, completion)
                .map_err(|_| stale())?;
        }
        Ok(settled.len())
    }

    /// Settle completed guest COW grants for an excluded MM when that MM is
    /// registered as a live root in this stock, authenticating `grants.owner()`
    /// against both the root MM and its exact live incarnation without exposing
    /// [`carrick_el1_abi::El1MmHandle`].
    ///
    /// Returns `Ok(None)` when `excluded.key()` is not a live registered root
    /// in this stock; returns `Err` when the root is registered but `grants`
    /// belongs to a mismatched MM or stale incarnation.
    ///
    /// Requires `&ExcludedEditor<'_>`, never a bare MM number:
    /// ```compile_fail,E0308
    /// use carrick_el1_abi::CowGrantPool;
    /// use carrick_hal::fork_stock::{ChildAddressTags, ForkStock, NoTableLedger};
    /// use carrick_hal::physical_grants::NativePhysicalGrants;
    /// fn raw_mm_rejected<T: ChildAddressTags, C>(
    ///     stock: &mut ForkStock<T, C>,
    ///     grants: &mut NativePhysicalGrants<()>,
    ///     pool: &CowGrantPool,
    /// ) {
    ///     let _ = stock.settle_excluded_root_cow_grants(&mut NoTableLedger, grants, pool, &1u64);
    /// }
    /// ```
    pub fn settle_excluded_root_cow_grants<R: Send + 'static>(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        grants: &mut crate::physical_grants::NativePhysicalGrants<R>,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<Option<usize>, crate::TrapError> {
        let Some(mm) = ReservationMm::new(excluded.key()) else {
            return Ok(None);
        };
        let Some((owner, root)) = self.registered_root_owner(mm) else {
            return Ok(None);
        };
        self.settle_registered_root_cow_grants(ledger, owner, root, grants, pool, excluded)
            .map(Some)
    }

    /// Release all unused READY COW pool grants for the excluded MM; if that
    /// MM is a live registered root, also return any split tables carried by
    /// those unused grants to the shared fork stock before releasing the MM.
    ///
    /// Requires `&ExcludedEditor<'_>`, never a bare MM number:
    /// ```compile_fail,E0308
    /// use carrick_el1_abi::CowGrantPool;
    /// use carrick_hal::fork_stock::{ChildAddressTags, ForkStock, NoTableLedger};
    /// fn raw_mm_rejected<T: ChildAddressTags, C>(
    ///     stock: &mut ForkStock<T, C>,
    ///     pool: &CowGrantPool,
    /// ) {
    ///     let _ = stock.release_excluded_cow_pool(&mut NoTableLedger, pool, &1u64);
    /// }
    /// ```
    pub fn release_excluded_cow_pool(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> usize {
        let root_owner = ReservationMm::new(excluded.key())
            .and_then(|mm| self.registered_root_owner(mm))
            .map(|(owner, _)| owner);
        let unused_with_tables: Vec<u64> = if root_owner.is_some() {
            pool.ready(excluded.key())
                .filter(|grant| !grant.tables.is_empty())
                .map(|grant| grant.physical_ipa)
                .collect()
        } else {
            Vec::new()
        };
        pool.release_mm(excluded);
        let mut returned = 0usize;
        if let Some(owner) = root_owner {
            for grant_ipa in unused_with_tables {
                if self
                    .cancel_native_cow_split_tables(ledger, owner, grant_ipa)
                    .is_ok()
                {
                    returned += 1;
                }
            }
        }
        returned
    }

    /// Whether `operation` names the live committed child running under
    /// `execution`, authenticated through the sealed `ChildIncarnation`
    /// (`authenticate_child_operation` + `child_custody_entry` +
    /// `child_execution_matches`).
    pub fn is_live_child_operation(
        &self,
        execution: GrantExecution,
        operation: carrick_el1_abi::PortalOperation,
    ) -> bool {
        let Some(child) = self.authenticate_child_operation(
            operation,
            execution.context.root,
            ChildCustodyAccess::Live,
        ) else {
            return false;
        };
        self.child_custody_entry(child, ChildCustodyAccess::Live)
            .is_some_and(|row| self.child_execution_matches(execution, row.owner))
    }

    /// Publish a staged backing-reply descriptor transaction into `reply`
    /// under the child's sealed `ChildIncarnation` (zero `child_physical_mut`
    /// side path). Returns `false` if the child is not live or no matching
    /// staged reply exists.
    pub fn offer_native_backing_reply(
        &mut self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        reply: &carrick_el1_abi::PortalGrantSlot,
        txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    ) -> bool
    where
        C: crate::physical_grants::NativeSupplyCustody,
    {
        let Some(child) = self.authenticate_child_owner(owner, root, ChildCustodyAccess::Live)
        else {
            return false;
        };
        self.child_custody_entry_mut(child, ChildCustodyAccess::Live)
            .and_then(|row| {
                crate::physical_grants::NativeSupplyCustody::supplied(&mut row.physical)
            })
            .is_some_and(|grants| grants.offer_backing_reply(reply, txn))
    }

    /// Authenticate the stopped child execution against its committed
    /// `ChildIncarnation`, look up its exact pending backing-reply descriptor
    /// transaction, and settle physical + table custody through
    /// [`Self::settle_native_backing_reply`].
    ///
    /// Returns `Ok(false)` unchanged when `execution` or `owner` does not
    /// match a live committed child, or when no pending transaction matches
    /// `(reply, generation)`.
    pub fn settle_child_descriptor_reply(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        execution: GrantExecution,
        owner: carrick_el1_abi::El1MmHandle,
        generation: core::num::NonZeroU64,
        reply: &carrick_el1_abi::PortalGrantSlot,
        release: impl FnOnce(
            &<C as crate::physical_grants::NativeSupplyCustody>::Backing,
        )
            -> Result<crate::physical_grants::PhysicalGrantRelease, crate::TrapError>,
    ) -> Result<bool, crate::TrapError>
    where
        C: crate::physical_grants::NativeSupplyCustody,
    {
        if !self.child_execution_matches(execution, owner) {
            return Ok(false);
        }
        let Some(child) = self.authenticate_child_owner(
            owner,
            execution.context.root,
            ChildCustodyAccess::Committed,
        ) else {
            return Ok(false);
        };
        let Some(txn) = self
            .child_custody_entry_mut(child, ChildCustodyAccess::Committed)
            .and_then(|row| {
                crate::physical_grants::NativeSupplyCustody::supplied(&mut row.physical)
            })
            .and_then(|grants| grants.pending_backing_reply(reply, generation))
        else {
            return Ok(false);
        };
        self.settle_native_backing_reply(
            ledger,
            owner,
            execution.context.root,
            reply,
            &txn,
            release,
        )
    }

    /// One neutral physical/table/transport settlement owner. Guest candidates
    /// without an exact retained transaction return `Ok(false)` unchanged.
    /// Uncertain undo of an authenticated transaction retains the remaining
    /// journal and permanently closes this exact MM.
    pub fn settle_native_backing_reply(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        reply: &carrick_el1_abi::PortalGrantSlot,
        txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
        release: impl FnOnce(
            &<C as crate::physical_grants::NativeSupplyCustody>::Backing,
        )
            -> Result<crate::physical_grants::PhysicalGrantRelease, crate::TrapError>,
    ) -> Result<bool, crate::TrapError>
    where
        C: crate::physical_grants::NativeSupplyCustody,
    {
        use crate::physical_grants::{BackingReplySettlement, NativeSupplyCustody};
        let invalid =
            || crate::TrapError::Hypervisor("native physical/table settlement mismatch".into());
        // A stale predecessor cannot quarantine or mutate its live successor.
        let Some(child) = self.authenticate_child_owner(owner, root, ChildCustodyAccess::Committed)
        else {
            return Ok(false);
        };
        // Guest candidates carry no settlement authority. Authenticate the
        // retained physical transaction before interpreting a missing table
        // journal as an internal custody failure.
        if self
            .child_custody_entry_mut(child, ChildCustodyAccess::Committed)
            .and_then(|row| NativeSupplyCustody::supplied(&mut row.physical))
            .and_then(|grants| grants.pending_backing_reply(reply, txn.id.generation))
            != Some(*txn)
        {
            return Ok(false);
        }
        let result = (|| {
            // Validate table custody before any physical undo can release
            // bytes. Both owners retain this exact transaction under one lock.
            if self.pending_native_descriptor_transaction(owner, root, txn.id.generation)
                != Some(*txn)
            {
                return Err(invalid());
            }
            let outcome = self
                .child_custody_entry_mut(child, ChildCustodyAccess::Committed)
                .and_then(|row| NativeSupplyCustody::supplied(&mut row.physical))
                .ok_or_else(invalid)?
                .settle_backing_reply(reply, txn, release)?;
            match outcome {
                BackingReplySettlement::Receipt(receipt) => {
                    self.settle_native_descriptor_tables(ledger, owner, root, &receipt)
                }
                BackingReplySettlement::Withdrawn => self
                    .cancel_submitted_native_descriptor_tables(
                        ledger,
                        owner,
                        root,
                        txn.id.generation,
                    ),
            }
            .map_err(|_| invalid())?;
            self.child_custody_entry_mut(child, ChildCustodyAccess::Committed)
                .and_then(|row| NativeSupplyCustody::supplied(&mut row.physical))
                .ok_or_else(invalid)?
                .acknowledge_backing_reply(reply, txn)?;
            Ok(true)
        })();
        if result.is_err() {
            if let Some(grants) = self
                .child_custody_entry_mut(child, ChildCustodyAccess::Committed)
                .and_then(|row| NativeSupplyCustody::supplied(&mut row.physical))
            {
                grants.fail_backing_reply();
            }
            self.quarantine_native_supply(owner, root)
                .map_err(|_| invalid())?;
        }
        result
    }

    /// Return all grants after the guest withdrew an unclaimed submission.
    pub fn cancel_submitted_native_descriptor_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        generation: core::num::NonZeroU64,
    ) -> Result<(), ForkStockServiceError> {
        let key = MmKey::of(owner.mm()).ok_or(ForkStockServiceError::StaleExecution)?;
        let pending_key = (key, generation.get());
        let pending = self
            .pending_descriptor_tables
            .get(&pending_key)
            .ok_or(ForkStockServiceError::StaleExecution)?;
        if !self.descriptor_owner_matches(owner, root, ChildCustodyAccess::Committed)
            || pending.root != root
        {
            return Err(ForkStockServiceError::StaleExecution);
        }
        let pending = self
            .pending_descriptor_tables
            .remove(&pending_key)
            .ok_or(ForkStockServiceError::InvalidRecord)?;
        for page in &pending.pages {
            ledger.give_back(*page, pending.mm);
        }
        self.tables.extend(pending.pages);
        Ok(())
    }

    /// Return a reservation whose descriptor transaction was not submitted.
    pub fn cancel_native_descriptor_tables(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        reservation: NativeDescriptorTableReservation,
    ) {
        for page in &reservation.pages {
            ledger.give_back(*page, reservation.mm);
        }
        self.tables.extend(reservation.pages);
    }

    /// An unfinished descriptor supply may already have linked any of its
    /// grants. Transfer all of them to terminal MM custody before withdrawing
    /// the live child identity that authenticated receipt settlement.
    fn take_pending_descriptor_tables(&mut self, key: MmKey) -> Vec<RootGpa> {
        let pending: Vec<_> = self
            .pending_descriptor_tables
            .keys()
            .filter(|(pending, _)| *pending == key)
            .copied()
            .collect();
        let mut pending_pages = Vec::new();
        for pending_key in pending {
            if let Some(pending) = self.pending_descriptor_tables.remove(&pending_key) {
                pending_pages.extend(pending.pages);
            }
        }
        // A published COW grant's split tables may be linked too.
        let cow: Vec<_> = self
            .pending_cow_tables
            .keys()
            .filter(|(pending, _)| *pending == key)
            .copied()
            .collect();
        for pending_key in cow {
            if let Some(pending) = self.pending_cow_tables.remove(&pending_key) {
                pending_pages.extend(pending.pages);
            }
        }
        pending_pages
    }

    /// Move one exact live fork child to a prepared exec successor. Every
    /// refusing check precedes mutation. The lifecycle/control allocation is
    /// process custody and therefore follows the successor; predecessor table,
    /// tag, and physical custody move to a one-shot settlement receipt.
    pub fn replace_child_for_exec(
        &mut self,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: RootGpa,
        successor_physical: C,
    ) -> Result<ExecPredecessorReceipt<T::Tag>, (ForkStockServiceError, C)> {
        let Some(successor_tag) = self.tags.allocate() else {
            return Err((
                ForkStockServiceError::Asid(AsidError::Exhausted),
                successor_physical,
            ));
        };
        self.replace_child_for_exec_with_tag(
            execution,
            successor,
            successor_root,
            successor_tag,
            successor_physical,
            carrick_el1_abi::ExecPredecessorCustody::Replace,
        )
        .map(Self::replaced)
    }

    /// Pure read-only validation of every precondition checked by
    /// [`Self::replace_execution_for_exec_with_tag`] without mutating stock,
    /// tags, or loans. Callers run this before binding the successor root or
    /// adopting the sealed exec preparation so deterministic rejections leave
    /// all state byte-identical (#4145 P0-6).
    pub fn validate_exec_replacement(
        &self,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        predecessor_custody: carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<(), ForkStockServiceError> {
        let predecessor_mm = ReservationMm::new(execution.binding.mm.raw())
            .ok_or(ForkStockServiceError::StaleExecution)?;
        let predecessor_key =
            MmKey::of(predecessor_mm).ok_or(ForkStockServiceError::StaleExecution)?;
        let successor_mm = successor.mm();
        let successor_key = MmKey::of(successor_mm).ok_or(ForkStockServiceError::InvalidRecord)?;

        if let Some((id, borrower)) = self.lifecycle_loan_of(execution) {
            return self.validate_borrowed_exec(id, borrower, execution, predecessor_mm, successor);
        }

        let is_live_child = self
            .authenticate_child_execution(execution, ChildCustodyAccess::Live)
            .filter(|child| child.key == predecessor_key)
            .is_some();
        let retain = matches!(
            predecessor_custody,
            carrick_el1_abi::ExecPredecessorCustody::Retain
        );
        let exact_predecessor = if is_live_child {
            true
        } else {
            !self.children.contains_key(&predecessor_key)
                && ExecutionIdentity::of(execution).is_some_and(|id| {
                    id.key == predecessor_key && self.matches_root_or_unregistered_execution(id)
                })
        };
        if !exact_predecessor
            || successor.carrier() != self.carrier
            || successor_mm == predecessor_mm
            || self.children.contains_key(&successor_key)
            || self.committed_tables.contains_key(&successor_key)
            || self.quarantine.contains_key(&predecessor_key)
            || self.quarantine.contains_key(&successor_key)
            || self
                .exec_predecessors
                .values()
                .any(|pending| pending.predecessor == predecessor_mm)
        {
            return Err(ForkStockServiceError::StaleExecution);
        }
        if !retain && self.lends(predecessor_key) {
            return Err(ForkStockServiceError::StaleExecution);
        }
        if !retain
            && self
                .next_exec_predecessor
                .get()
                .checked_add(1)
                .and_then(NonZeroU64::new)
                .is_none()
        {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        Ok(())
    }

    /// Replace the stopped predecessor (`execution`) with a prepared exec
    /// successor under its already-authenticated address-space tag: handles
    /// borrowing vfork children, committed native children, and the carrier
    /// root through one authenticated entry (zero bare `child_owner` lookup).
    pub fn replace_execution_for_exec_with_tag(
        &mut self,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: RootGpa,
        successor_tag: T::Tag,
        successor_physical: C,
        predecessor_custody: carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<ExecCommit<T::Tag>, (ForkStockServiceError, C)> {
        if let Some((id, borrower)) = self.lifecycle_loan_of(execution) {
            return self
                .replace_borrowed_for_exec_with_tag(
                    id,
                    borrower,
                    execution,
                    successor,
                    successor_root,
                    successor_tag,
                    successor_physical,
                )
                .map(ExecCommit::Borrowed);
        }
        if self
            .authenticate_child_execution(execution, ChildCustodyAccess::Live)
            .is_some()
        {
            self.replace_child_for_exec_with_tag(
                execution,
                successor,
                successor_root,
                successor_tag,
                successor_physical,
                predecessor_custody,
            )
        } else {
            self.replace_root_for_exec_with_tag(
                execution,
                successor,
                successor_root,
                successor_tag,
                successor_physical,
                predecessor_custody,
            )
        }
    }

    /// Move one exact live fork child to a prepared exec successor using the
    /// address-space tag already authenticated by the successor preparation.
    /// Under [`carrick_el1_abi::ExecPredecessorCustody::Retain`] the returned
    /// commit retains the predecessor for its vfork borrowers instead of
    /// issuing a settlement receipt.
    /// This method consumes the unpublished tag on every path: refusal returns
    /// the physical custody but releases the tag through this stock's one tag
    /// owner, while success binds it to the successor MM.
    pub fn replace_child_for_exec_with_tag(
        &mut self,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: RootGpa,
        successor_tag: T::Tag,
        successor_physical: C,
        custody: carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<ExecCommit<T::Tag>, (ForkStockServiceError, C)> {
        self.replace_for_exec_with_tag(
            execution,
            successor,
            successor_root,
            successor_tag,
            successor_physical,
            ExecPredecessorForm::owned(true, custody),
            Vec::new(),
        )
    }

    /// Move one exact live fork child, or the authenticated carrier root
    /// (`predecessor`), to an exec successor whose tables the adopter built
    /// from this stock's reserved pages (x86). `tables` are the pages the
    /// build linked; they become the successor's committed tables, returned
    /// to the stock when it is reclaimed, exactly as a fork child's arena is.
    pub fn replace_for_exec_with_tables(
        &mut self,
        predecessor: ExecPredecessorForm,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: RootGpa,
        successor_physical: C,
        tables: Vec<RootGpa>,
    ) -> Result<ExecCommit<T::Tag>, (ForkStockServiceError, C)> {
        let Some(successor_tag) = self.tags.allocate() else {
            return Err((
                ForkStockServiceError::Asid(AsidError::Exhausted),
                successor_physical,
            ));
        };
        self.replace_for_exec_with_tag(
            execution,
            successor,
            successor_root,
            successor_tag,
            successor_physical,
            predecessor,
            tables,
        )
    }

    /// Commit a borrowing vfork child's exec (#3799) with the address-space
    /// tag its successor preparation authenticated (AArch64). `id` is the
    /// child's lifecycle loan, lent to `borrower`; `execution` must run on
    /// its lender's exact address context.
    /// Consumes the tag on every path, as
    /// [`Self::replace_child_for_exec_with_tag`] does.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_borrowed_for_exec_with_tag(
        &mut self,
        id: LifecycleLoanId,
        borrower: carrick_el1_abi::VforkBorrower,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: RootGpa,
        successor_tag: T::Tag,
        successor_physical: C,
    ) -> Result<BorrowedExecCommit<T::Tag>, (ForkStockServiceError, C)> {
        match self.replace_for_exec_with_tag(
            execution,
            successor,
            successor_root,
            successor_tag,
            successor_physical,
            ExecPredecessorForm::Borrowed(id, borrower),
            Vec::new(),
        )? {
            ExecCommit::Borrowed(commit) => Ok(commit),
            // The borrowed form never records a predecessor.
            ExecCommit::Replaced(_) => unreachable!("a borrowed exec commit replaced its lender"),
        }
    }

    /// Move the authenticated carrier root to an exec successor. The root has
    /// no fork lifecycle/control row, but after replacement its physical MM is
    /// represented in the same child stock used by faults and retirement.
    /// Under [`carrick_el1_abi::ExecPredecessorCustody::Retain`] the boot MM
    /// stays for its vfork borrowers.
    pub fn replace_root_for_exec_with_tag(
        &mut self,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: RootGpa,
        successor_tag: T::Tag,
        successor_physical: C,
        custody: carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<ExecCommit<T::Tag>, (ForkStockServiceError, C)> {
        self.replace_for_exec_with_tag(
            execution,
            successor,
            successor_root,
            successor_tag,
            successor_physical,
            ExecPredecessorForm::owned(false, custody),
            Vec::new(),
        )
    }

    /// The receipt of a child or root form, which always replaces.
    fn replaced(commit: ExecCommit<T::Tag>) -> ExecPredecessorReceipt<T::Tag> {
        match commit {
            ExecCommit::Replaced(receipt) => receipt,
            ExecCommit::Borrowed(_) => unreachable!("a child or root exec borrowed"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn replace_for_exec_with_tag(
        &mut self,
        execution: GrantExecution,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: RootGpa,
        successor_tag: T::Tag,
        successor_physical: C,
        form: ExecPredecessorForm,
        successor_tables: Vec<RootGpa>,
    ) -> Result<ExecCommit<T::Tag>, (ForkStockServiceError, C)> {
        let root_predecessor = matches!(
            form,
            ExecPredecessorForm::Root | ExecPredecessorForm::RetainedRoot
        );
        let retain = matches!(
            form,
            ExecPredecessorForm::RetainedChild | ExecPredecessorForm::RetainedRoot
        );
        let refuse = |tags: &mut T, error, physical| {
            let released = tags.release_unpublished(successor_tag);
            Err((released.err().unwrap_or(error), physical))
        };
        let Some(predecessor_mm) = ReservationMm::new(execution.binding.mm.raw()) else {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::StaleExecution,
                successor_physical,
            );
        };
        let Some(predecessor_key) = MmKey::of(predecessor_mm) else {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::StaleExecution,
                successor_physical,
            );
        };
        let successor_mm = successor.mm();
        let Some(successor_key) = MmKey::of(successor_mm) else {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::InvalidRecord,
                successor_physical,
            );
        };
        if let ExecPredecessorForm::Borrowed(id, borrower) = form {
            return self.commit_borrowed_exec(
                id,
                borrower,
                execution,
                predecessor_mm,
                successor,
                successor_root,
                successor_tag,
                successor_physical,
                successor_tables,
            );
        }
        // The predecessor is the MM the issued execution runs, by its whole
        // identity: a live stock child through the one entry, or the root
        // row (or the boot-built root, which has none).
        let authenticated_child = if root_predecessor {
            None
        } else {
            self.authenticate_child_execution(execution, ChildCustodyAccess::Live)
                .filter(|child| child.key == predecessor_key)
        };
        let exact_predecessor = if root_predecessor {
            !self.children.contains_key(&predecessor_key)
                && ExecutionIdentity::of(execution).is_some_and(|id| {
                    id.key == predecessor_key && self.matches_root_or_unregistered_execution(id)
                })
        } else {
            authenticated_child.is_some()
        };
        if !exact_predecessor
            || successor.carrier() != self.carrier
            || successor_mm == predecessor_mm
            || self.children.contains_key(&successor_key)
            || self.committed_tables.contains_key(&successor_key)
            || self.quarantine.contains_key(&predecessor_key)
            || self.quarantine.contains_key(&successor_key)
            || self
                .exec_predecessors
                .values()
                .any(|pending| pending.predecessor == predecessor_mm)
        {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::StaleExecution,
                successor_physical,
            );
        }
        // Linux permits a sibling of a suspended vfork lender to exec. The
        // successful exec destroys the other lender threads and installs a
        // fresh MM, while the child keeps running on the old one until its
        // own exit or exec. The ring's loan table decided that a borrower
        // may still hold the predecessor (#3799): move the lender's process
        // custody to the successor and leave the predecessor's mappings,
        // tag, tables and physical owner intact and live. It is never
        // quarantined here: a borrower's faults are served from it, and its
        // last holder retires it through `retire_child`. The stock's own
        // loan records trail the ring's, so they do not gate this form.
        if !retain && self.lends(predecessor_key) {
            // The ring's table says no loan holds this MM while the stock
            // still lends it: a broken invariant, never contention.
            return refuse(
                &mut self.tags,
                ForkStockServiceError::StaleExecution,
                successor_physical,
            );
        }
        if retain {
            let (lifecycle, control) = match authenticated_child {
                None => (None, None),
                Some(child) => {
                    let Some(predecessor) =
                        self.child_custody_entry_mut(child, ChildCustodyAccess::Live)
                    else {
                        return refuse(
                            &mut self.tags,
                            ForkStockServiceError::StaleExecution,
                            successor_physical,
                        );
                    };
                    (predecessor.lifecycle.take(), predecessor.control.take())
                }
            };
            let successor_child = CommittedChild {
                owner: successor,
                root: successor_root,
                lifecycle,
                control,
                tag: ChildTag::bind(successor_tag, successor_mm),
                physical: successor_physical,
            };
            insert_vacant(&mut self.children, successor_key, successor_child);
            if !successor_tables.is_empty() {
                self.committed_tables
                    .insert(successor_key, successor_tables);
            }
            return Ok(ExecCommit::Borrowed(BorrowedExecCommit {
                stock: self.stock,
                lender: predecessor_mm,
                successor: successor_mm,
                successor_tag,
                retained_child: authenticated_child,
            }));
        }
        let sequence = self.next_exec_predecessor;
        let Some(next) = sequence.get().checked_add(1).and_then(NonZeroU64::new) else {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::InvalidRecord,
                successor_physical,
            );
        };

        // All validation and fallible allocation completed. These removals
        // are exact by the checks above and the mutable owner excludes drift.
        let (lifecycle, control, predecessor_tag, predecessor_physical) = match authenticated_child
        {
            Some(child) => {
                let Some(predecessor) = self.remove_live_child(child) else {
                    return refuse(
                        &mut self.tags,
                        ForkStockServiceError::StaleExecution,
                        successor_physical,
                    );
                };
                (
                    predecessor.lifecycle,
                    predecessor.control,
                    Some(predecessor.tag),
                    ExecPredecessorPhysical::Child(predecessor.owner, predecessor.physical),
                )
            }
            None => {
                if !root_predecessor {
                    return refuse(
                        &mut self.tags,
                        ForkStockServiceError::StaleExecution,
                        successor_physical,
                    );
                }
                (None, None, None, ExecPredecessorPhysical::Root)
            }
        };
        let mut tables = self
            .committed_tables
            .remove(&predecessor_key)
            .unwrap_or_default();
        self.roots.remove(&predecessor_key);
        tables.extend(self.take_pending_descriptor_tables(predecessor_key));
        let successor_child = CommittedChild {
            owner: successor,
            root: successor_root,
            lifecycle,
            control,
            tag: ChildTag::bind(successor_tag, successor_mm),
            physical: successor_physical,
        };
        insert_vacant(&mut self.children, successor_key, successor_child);
        if !successor_tables.is_empty() {
            self.committed_tables
                .insert(successor_key, successor_tables);
        }
        let pending = ExecPredecessor {
            predecessor: predecessor_mm,
            successor: successor_mm,
            tag: predecessor_tag,
            tables,
            physical: predecessor_physical,
            released: false,
        };
        let successor_child_incarnation = ChildIncarnation {
            stock: self.stock,
            key: successor_key,
            carrier: self.carrier,
            mm: successor_mm,
            root: successor_root,
            incarnation: successor.incarnation(),
        };
        insert_vacant(&mut self.exec_predecessors, sequence, pending);
        self.next_exec_predecessor = next;
        Ok(ExecCommit::Replaced(ExecPredecessorReceipt {
            stock: self.stock,
            sequence,
            predecessor: predecessor_mm,
            successor: successor_mm,
            successor_child: successor_child_incarnation,
            successor_tag,
        }))
    }

    /// Apply the ring's settlement of a spent borrowed exec commit (#3799).
    ///
    /// Without [`carrick_el1_abi::ExecCommitEffects::PREDECESSOR_RETIRED`]
    /// the predecessor stays with its holders and nothing changes. With it,
    /// the ring's loan table decided that the exec's caller was the last
    /// holder of the stock child (a lender whose borrowers already left, or a
    /// borrower inheriting an orphaned lender's MM, #3861), and the caller has
    /// left it: the child is quarantined exactly as
    /// [`Self::retire_child`] quarantines an exited child's, and the next
    /// drain returns its stock. The stock verifies and never decides: the
    /// effect is refused, with nothing changed, for a commit whose predecessor
    /// is not a stock child (a retained or borrowed boot root), for an MM its
    /// own records still lend, and for one already quarantined.
    pub fn settle_borrowed_exec(
        &mut self,
        commit: BorrowedExecCommit<T::Tag>,
        effects: carrick_el1_abi::ExecCommitEffects,
    ) -> Result<BorrowedExecSettlement, ForkStockServiceError> {
        if !commit.stock.matches(self.stock) {
            self.counters.retire_refusals = self.counters.retire_refusals.saturating_add(1);
            return Err(ForkStockServiceError::StaleExecution);
        }
        if !effects.contains(carrick_el1_abi::ExecCommitEffects::PREDECESSOR_RETIRED) {
            return Ok(BorrowedExecSettlement::Kept);
        }
        let Some(_child) = commit
            .retained_child
            .filter(|child| child.mm == commit.lender && !self.lends(child.key))
            .filter(|child| self.quarantine_live_child(*child))
        else {
            self.counters.retire_refusals = self.counters.retire_refusals.saturating_add(1);
            return Err(ForkStockServiceError::StaleExecution);
        };
        Ok(BorrowedExecSettlement::DrainOwed(BorrowedExecDrain {
            quarantined: commit.lender,
            disarmed: false,
        }))
    }

    /// Consume an exact exec predecessor receipt after translation switch.
    /// Carrier release runs once; table clearing and tag retirement must both
    /// succeed before stock is reusable. A stale or duplicate receipt cannot
    /// act on a later MM that recycled either numeric identity. A release
    /// that answers "not now" keeps the receipt owed (`ReleaseNotNow`); a
    /// broken one is `BrokenRelease`, which the venue must make fatal.
    ///
    /// Once settled, the predecessor's custody goes to `sink`
    /// ([`CustodyRetirement::ExecPredecessor`]) and the linear
    /// [`PermittedExecPredecessor`] is consumed; any refusal returns the exact
    /// linear token back with the predecessor still owed.
    ///
    /// An unsettled [`ExecPredecessorReceipt`] cannot be settled directly:
    ///
    /// ```compile_fail,E0308
    /// use carrick_core_abi::mm::ReleaseOutcome;
    /// use carrick_hal::fork_stock::{
    ///     ChildAddressTags, ExecPredecessorReceipt, ForkCustodySink, ForkStock, ForkTableLedger,
    ///     SlotAbsence,
    /// };
    /// fn unsettled<T: ChildAddressTags, C, L: ForkTableLedger, S: ForkCustodySink<C>>(
    ///     stock: &mut ForkStock<T, C>,
    ///     ledger: &mut L,
    ///     receipt: ExecPredecessorReceipt<T::Tag>,
    ///     absence: SlotAbsence,
    ///     sink: &mut S,
    /// ) {
    ///     let _ = stock.settle_exec_predecessor(
    ///         ledger,
    ///         receipt,
    ///         absence,
    ///         |_| true,
    ///         |_, _| ReleaseOutcome::Done,
    ///         sink,
    ///     );
    /// }
    /// ```
    ///
    /// A consumed [`PermittedExecPredecessor`] cannot be settled twice:
    ///
    /// ```compile_fail,E0382
    /// use carrick_core_abi::mm::ReleaseOutcome;
    /// use carrick_hal::fork_stock::{
    ///     ChildAddressTags, ForkCustodySink, ForkStock, ForkTableLedger, PermittedExecPredecessor,
    ///     SlotAbsence,
    /// };
    /// fn settle_twice<T: ChildAddressTags, C, L: ForkTableLedger, S: ForkCustodySink<C>>(
    ///     stock: &mut ForkStock<T, C>,
    ///     ledger: &mut L,
    ///     permitted: PermittedExecPredecessor<T::Tag>,
    ///     a: SlotAbsence,
    ///     b: SlotAbsence,
    ///     sink: &mut S,
    /// ) {
    ///     let _ = stock.settle_exec_predecessor(
    ///         ledger,
    ///         permitted,
    ///         a,
    ///         |_| true,
    ///         |_, _| ReleaseOutcome::Done,
    ///         sink,
    ///     );
    ///     let _ = stock.settle_exec_predecessor(
    ///         ledger,
    ///         permitted,
    ///         b,
    ///         |_| true,
    ///         |_, _| ReleaseOutcome::Done,
    ///         sink,
    ///     );
    /// }
    /// ```
    pub fn settle_exec_predecessor(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        permitted: PermittedExecPredecessor<T::Tag>,
        absence: SlotAbsence,
        mut clear_tables: impl FnMut(&[RootGpa]) -> bool,
        mut release: impl FnMut(&C, &SlotAbsence) -> ReleaseOutcome,
        sink: &mut impl ForkCustodySink<C>,
    ) -> Result<(), (PermittedExecPredecessor<T::Tag>, ForkStockServiceError)> {
        if let Err(error) = self.admit_sink(sink) {
            return Err((permitted, error));
        }
        let receipt = &permitted.receipt;
        if !receipt.stock.matches(self.stock) {
            return Err((permitted, ForkStockServiceError::StaleExecution));
        }
        // Decoded before the record leaves the map: a malformed receipt
        // refuses with the predecessor still owed.
        let Some(successor_key) = MmKey::of(receipt.successor) else {
            return Err((permitted, ForkStockServiceError::InvalidRecord));
        };
        let Some(mut pending) = self.exec_predecessors.remove(&receipt.sequence) else {
            return Err((permitted, ForkStockServiceError::StaleExecution));
        };
        let exact = pending.predecessor == receipt.predecessor
            && pending.successor == receipt.successor
            && absence.mm() == receipt.predecessor
            && self
                .children
                .get(&successor_key)
                .is_some_and(|child| child.tag.tag() == receipt.successor_tag);
        if !exact {
            self.exec_predecessors.insert(receipt.sequence, pending);
            return Err((permitted, ForkStockServiceError::StaleExecution));
        }
        if !pending.released {
            if let ExecPredecessorPhysical::Child(_, physical) = &pending.physical {
                let stopped = match release(physical, &absence) {
                    ReleaseOutcome::Done => None,
                    ReleaseOutcome::NotNow(wait) => {
                        Some(ForkStockServiceError::ReleaseNotNow(wait))
                    }
                    ReleaseOutcome::Broken(broken) => {
                        Some(ForkStockServiceError::BrokenRelease(broken))
                    }
                };
                if let Some(error) = stopped {
                    self.exec_predecessors.insert(receipt.sequence, pending);
                    return Err((permitted, error));
                }
            }
            pending.released = true;
        }
        if !clear_tables(&pending.tables) {
            self.exec_predecessors.insert(receipt.sequence, pending);
            return Err((permitted, ForkStockServiceError::ExposedDirtyTable));
        }
        if let Some(tag) = pending.tag
            && let Err(error) = self.tags.retire(tag, absence)
        {
            self.exec_predecessors.insert(receipt.sequence, pending);
            return Err((permitted, error));
        }
        for page in &pending.tables {
            ledger.give_back(*page, pending.predecessor);
        }
        let returned = !pending.tables.is_empty();
        self.tables.extend(pending.tables);
        if !returned {
            self.wake_if_exhausted();
        }
        if let ExecPredecessorPhysical::Child(owner, physical) = pending.physical {
            Self::release_to_sink(
                self.carrier,
                sink,
                owner,
                CustodyRetirement::ExecPredecessor,
                physical,
            );
        }
        Ok(())
    }

    /// True when a retired child, or a departed vfork child's record, is
    /// waiting for reclaim.
    pub fn has_quarantine(&self) -> bool {
        !self.quarantine.is_empty() || !self.departed_lifecycles.is_empty()
    }

    pub fn is_quarantined(&self, mm: ReservationMm) -> bool {
        MmKey::of(mm).is_some_and(|key| self.quarantine.contains_key(&key))
    }

    /// The retired children waiting for reclaim, in key order.
    pub fn quarantined_mms(&self) -> Vec<ReservationMm> {
        self.quarantine.keys().filter_map(|key| key.mm()).collect()
    }

    /// A publication undo is unknown. Preserve all pending table and physical
    /// journals and close this exact incarnation before the carrier fails.
    /// This is not an ordinary retirement or permission to reclaim anything.
    pub fn quarantine_native_supply(
        &mut self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
    ) -> Result<(), ForkStockServiceError> {
        let child = self
            .authenticate_child_owner(owner, root, ChildCustodyAccess::Committed)
            .ok_or(ForkStockServiceError::StaleExecution)?;
        self.quarantine
            .entry(child.key)
            .or_default()
            .supply_indeterminate = true;
        self.wake_if_exhausted();
        Ok(())
    }

    /// Pages held by quarantined children (never in the reusable stock).
    pub fn quarantined_tables(&self) -> Vec<RootGpa> {
        self.quarantine
            .keys()
            .filter_map(|key| self.committed_tables.get(key))
            .flatten()
            .copied()
            .collect()
    }

    /// The current table-return revision; see [`StockRelease`].
    pub fn table_release(&self) -> StockRelease {
        StockRelease(self.tables.returns)
    }

    /// True once some table page has returned since `observed`.
    pub fn released_since(&self, observed: StockRelease) -> bool {
        self.table_release() > observed
    }

    /// Enrol `wake` on the table release a refused reservation observed,
    /// then probe once: if a return already landed since `observed`, the
    /// wake is delivered now instead of waiting for the next. Either way the
    /// waiter hears of the first return after `observed` exactly once, so
    /// nothing between the refusal and this enrolment is missed. True when
    /// the probe delivered it.
    pub fn enrol_release(&mut self, observed: StockRelease, wake: StockReleaseWake) -> bool {
        self.tables.waiters.push(wake);
        if !self.released_since(observed) {
            return false;
        }
        if let Some(wake) = self.tables.waiters.pop() {
            wake.deliver();
        }
        true
    }

    /// Waiters enrolled on the table release and not yet woken.
    pub fn release_waiters(&self) -> usize {
        self.tables.waiters.len()
    }

    /// Reserve `count` table pages for an exec successor build, in as many
    /// runs as the stock needs. A refusal leaves the stock unchanged.
    pub fn reserve_successor_tables(
        &mut self,
        count: usize,
    ) -> Result<SuccessorTables, ForkStockServiceError> {
        let Some(pages) = self.take_tables(TableDemand::ExecSuccessor, |stock| {
            take_successor_table_runs(stock, count)
        }) else {
            self.counters.successor_table_refusals =
                self.counters.successor_table_refusals.saturating_add(1);
            return Err(ForkStockServiceError::SuccessorTableCapacity);
        };
        self.reserved_successor_tables = self.reserved_successor_tables.saturating_add(pages.len());
        Ok(SuccessorTables { pages })
    }

    /// Return an unused successor reservation to the reusable stock.
    pub fn return_successor_tables(&mut self, tables: SuccessorTables) {
        self.reserved_successor_tables = self
            .reserved_successor_tables
            .saturating_sub(tables.pages.len());
        self.tables.extend(tables.pages);
    }

    /// Split an adopted successor's reservation: its build took pages in
    /// reservation order, so the first `used` are the pages it linked, and
    /// the rest return to the reusable stock untouched (still zero). A
    /// `used` past the reservation refuses, returning it whole.
    pub fn take_built_successor_tables(
        &mut self,
        mut tables: SuccessorTables,
        used: usize,
    ) -> Result<Vec<RootGpa>, SuccessorTables> {
        if used == 0 || used > tables.pages.len() {
            return Err(tables);
        }
        self.reserved_successor_tables = self
            .reserved_successor_tables
            .saturating_sub(tables.pages.len());
        let unused = tables.pages.split_off(used);
        if !unused.is_empty() {
            self.tables.extend(unused);
        } else {
            self.wake_if_exhausted();
        }
        Ok(tables.pages)
    }

    /// Seed the stock before any guest can request it: its reusable pages,
    /// the never-issued reserve it draws from on demand, and the lifecycle
    /// records. Pages and records must be distinct, no page may lie in the
    /// reserve, and nothing may be outstanding.
    pub fn install(
        &mut self,
        tables: Vec<RootGpa>,
        reserve: TableReserve,
        lifecycles: Vec<ForkLifecycleLoan>,
    ) -> Result<(), ForkStockServiceError> {
        let mut unique = tables.clone();
        unique.sort_unstable_by_key(|page| page.address().raw());
        unique.dedup();
        let mut records: Vec<u64> = lifecycles.iter().map(|life| life.page.raw()).collect();
        records.sort_unstable();
        records.dedup();
        if unique.len() != tables.len()
            || tables.iter().any(|page| reserve.contains(*page))
            || records.len() != lifecycles.len()
            || !self.tables.is_empty()
            || self.tables.reserve.pages() != 0
            || !self.lifecycles.is_empty()
            || !self.children.is_empty()
            || !self.committed_tables.is_empty()
            || !self.pending_descriptor_tables.is_empty()
            || !self.pending_cow_tables.is_empty()
            || self.reserved_successor_tables != 0
            || !self.pending.is_empty()
            || !self.lent_lifecycles.is_empty()
            || !self.departed_lifecycles.is_empty()
        {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        self.tables.extend(tables);
        self.tables.reserve = reserve;
        self.lifecycles = lifecycles;
        Ok(())
    }

    /// Put a never-issued [`LifecycleReserve`] behind the installed records,
    /// before any guest can request a loan. No reserve slot may overlap an
    /// installed record, and a stock holds at most one reserve.
    pub fn install_lifecycle_reserve(
        &mut self,
        reserve: LifecycleReserve,
    ) -> Result<(), ForkStockServiceError> {
        if self.lifecycle_reserve.slots() != 0
            || self.counters.loans != 0
            // A lifecycle-only loan is a loan too: once one was issued, the
            // stock's records are no longer all at rest (#3799).
            || self.counters.lifecycle_loans != 0
            || !self.pending.is_empty()
            || self
                .lifecycles
                .iter()
                .any(|record| reserve.overlaps(*record))
        {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        self.lifecycle_reserve = reserve;
        Ok(())
    }

    /// Draw one record from the reserve into the reusable records; false
    /// (nothing drawn) when the reserve is spent.
    fn draw_lifecycle(&mut self) -> bool {
        let Some(record) = self.lifecycle_reserve.take() else {
            return false;
        };
        self.lifecycles.push(record);
        self.counters.reserve_lifecycles_drawn =
            self.counters.reserve_lifecycles_drawn.saturating_add(1);
        true
    }

    /// Last refusal retained for a carrier's structured run report.
    pub fn admission_refusal(&self) -> Option<ForkAdmissionRefusal> {
        self.last_refusal.clone()
    }

    fn record_capacity(
        &mut self,
        exchange: &ForkStockExchange,
        resource: ForkCapacityResource,
        cpu: CpuId,
    ) {
        if let Some(request) = exchange.request() {
            let record = ForkAdmissionRefusal {
                carrier: request.operation.carrier.get(),
                mm: request.operation.mm.raw(),
                cpu: cpu.raw(),
                resource,
                child_pages: request.child_bytes / TABLE_PAGE_BYTES,
                parent_pages: request.parent_bytes / TABLE_PAGE_BYTES,
                available_pages: self.tables.len(),
                available_lifecycles: self.lifecycles.len() + self.lifecycle_reserve.slots(),
                quarantine: self
                    .quarantine
                    .iter()
                    .map(|(mm, state)| ForkQuarantineState {
                        mm: mm.0.get(),
                        absent: state.absent,
                        carrier_released: state.released,
                    })
                    .collect(),
            };
            carrick_observability::probes::fork_admission_identity(&record);
            carrick_observability::probes::fork_admission_refusal(&record);
            for child in &record.quarantine {
                carrick_observability::probes::fork_quarantine_state(&record, child);
            }
            self.last_refusal = Some(record);
        }
    }

    /// Refuse a loan for `resource`: count it, keep its values as the last
    /// refusal, and answer the guest's EAGAIN naming the resource (#3012).
    /// A carrier's own admission check (HVF's control capacity) refuses
    /// through here too, so no capacity refusal goes unnamed.
    pub fn refuse_capacity(
        &mut self,
        exchange: &mut ForkStockExchange,
        resource: ForkCapacityResource,
        cpu: CpuId,
    ) -> Result<ForkStockLoan, ForkStockRefusal> {
        self.record_capacity(exchange, resource, cpu);
        self.refuse(exchange, ForkStockRefusal::Capacity(resource))
    }

    fn refuse(
        &mut self,
        exchange: &mut ForkStockExchange,
        refusal: ForkStockRefusal,
    ) -> Result<ForkStockLoan, ForkStockRefusal> {
        self.count_refusal(refusal);
        exchange.refuse(refusal);
        Err(refusal)
    }

    /// Count one refusal under its typed family, for every stock request.
    fn count_refusal(&mut self, refusal: ForkStockRefusal) {
        let counter = match refusal {
            ForkStockRefusal::Capacity(resource) => {
                self.counters.capacity_by_resource.count(resource);
                &mut self.counters.capacity_refusals
            }
            ForkStockRefusal::Stale => &mut self.counters.stale_refusals,
            ForkStockRefusal::Invalid => &mut self.counters.invalid_refusals,
            ForkStockRefusal::Inventory => &mut self.counters.inventory_refusals,
            ForkStockRefusal::Residency => &mut self.counters.residency_refusals,
            ForkStockRefusal::NoMemory => &mut self.counters.no_memory_refusals,
        };
        *counter = counter.saturating_add(1);
    }

    fn refuse_settlement(
        &mut self,
        settlement: &mut ForkStockSettlement,
        refusal: ForkStockRefusal,
    ) -> ForkStockRefusal {
        self.count_refusal(refusal);
        settlement.refuse(refusal);
        refusal
    }

    /// Service a stopped-CPU loan request. `lifecycle_fresh` lets the host
    /// prove the issued record is cleared storage before the guest owns it;
    /// a stale record refuses with [`ForkStockRefusal::Inventory`].
    pub fn loan(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        execution: GrantExecution,
        exchange: &mut ForkStockExchange,
        lifecycle_fresh: impl FnOnce(ForkLifecycleLoan) -> bool,
    ) -> Result<ForkStockLoan, ForkStockRefusal> {
        let Some(request) = exchange.request() else {
            return self.refuse(exchange, ForkStockRefusal::Invalid);
        };
        if request.binding != execution.binding
            || request.context != execution.context
            || request.operation.carrier != self.carrier
        {
            return self.refuse(exchange, ForkStockRefusal::Stale);
        }
        // A fork settles or owes its loan before it asks for another: the
        // guest runs an owed abort first (#3250). A second loan for the same
        // execution is a broken invariant, never a capacity limit (EAGAIN).
        if self.pending_index(execution).is_some() {
            return self.refuse(exchange, ForkStockRefusal::Stale);
        }
        if self.lifecycles.is_empty() && !self.draw_lifecycle() {
            // The boot records and the reserve are a fixed number of live
            // tasks, a system-imposed limit: `fork(2)` answers EAGAIN, as
            // the fork live-children contract states (#3012). ENOMEM is for
            // kernel memory the carrier could not allocate; it becomes the
            // answer here once records come from carrier memory (#3207).
            return self.refuse_capacity(exchange, ForkCapacityResource::Lifecycle, execution.cpu);
        }
        if self.controls.is_empty() && self.unused_control.is_none() {
            return self.refuse_capacity(exchange, ForkCapacityResource::Control, execution.cpu);
        }
        let Some((child_tables, parent_tables)) = self
            .take_tables(TableDemand::ForkLoan, |stock| {
                take_fork_table_stock(stock, request.child_bytes, request.parent_bytes)
            })
        else {
            return self.refuse_capacity(exchange, ForkCapacityResource::Tables, execution.cpu);
        };
        let Some(next) = self.next_loan.checked_add(1) else {
            self.tables.extend(child_tables);
            self.tables.extend(parent_tables);
            return self.refuse_capacity(
                exchange,
                ForkCapacityResource::LoanIdentity,
                execution.cpu,
            );
        };
        let Some(tag) = self.tags.allocate() else {
            self.tables.extend(child_tables);
            self.tables.extend(parent_tables);
            return self.refuse_capacity(exchange, ForkCapacityResource::AddressTag, execution.cpu);
        };
        let Some(lifecycle) = self.lifecycles.pop() else {
            self.tables.extend(child_tables);
            self.tables.extend(parent_tables);
            // A failed tag release still answers the guest with a refusal.
            let released = self.tags.release_unpublished(tag);
            let refused =
                self.refuse_capacity(exchange, ForkCapacityResource::Lifecycle, execution.cpu);
            return released.map_err(|_| ForkStockRefusal::Invalid).and(refused);
        };
        let Some(control) = self.unused_control.or_else(|| self.controls.pop()) else {
            self.tables.extend(child_tables);
            self.tables.extend(parent_tables);
            self.lifecycles.push(lifecycle);
            let released = self.tags.release_unpublished(tag);
            let refused =
                self.refuse_capacity(exchange, ForkCapacityResource::Control, execution.cpu);
            return released.map_err(|_| ForkStockRefusal::Invalid).and(refused);
        };
        let id = self.next_loan;
        let child_base = child_tables[0].address().raw();
        let parent_base = parent_tables[0].address().raw();
        let reserved = ReservedLoan {
            child_mm: request.child_mm,
            parent_mm: request.operation.mm,
            child_tables,
            parent_tables,
            lifecycle,
            control,
            tag,
        };
        let fresh = lifecycle_fresh(lifecycle);
        let admitted = request
            .admit_loan(
                child_base,
                parent_base,
                control.base(),
                id,
                lifecycle,
                T::wire(tag),
            )
            .filter(|_| fresh);
        let Some(loan) = admitted else {
            if fresh {
                return self.restore_and_refuse(
                    ledger,
                    exchange,
                    reserved,
                    0,
                    ForkStockRefusal::Invalid,
                );
            }
            // One hygiene policy for every carrier: a dirty lifecycle record
            // is a custody fault in that record, not in the carrier. It is
            // withdrawn (never reissued) and the loan refused as Inventory.
            let result =
                self.restore_and_refuse(ledger, exchange, reserved, 0, ForkStockRefusal::Inventory);
            self.lifecycles.retain(|record| *record != lifecycle);
            self.counters.withdrawn_lifecycles =
                self.counters.withdrawn_lifecycles.saturating_add(1);
            return result;
        };
        let charges: Vec<_> = reserved.charges().collect();
        let mut charged = 0;
        for (page, mm) in charges {
            if !ledger.grant(page, mm) {
                self.record_capacity(exchange, ForkCapacityResource::Ledger, execution.cpu);
                return self.restore_and_refuse(
                    ledger,
                    exchange,
                    reserved,
                    charged,
                    ForkStockRefusal::Capacity(ForkCapacityResource::Ledger),
                );
            }
            charged += 1;
        }
        if !exchange.grant(
            child_base,
            parent_base,
            control.base(),
            id,
            lifecycle,
            T::wire(tag),
        ) {
            return self.restore_and_refuse(
                ledger,
                exchange,
                reserved,
                charged,
                ForkStockRefusal::Invalid,
            );
        }
        let ReservedLoan {
            child_tables,
            parent_tables,
            ..
        } = reserved;
        self.next_loan = next;
        self.counters.loans = self.counters.loans.saturating_add(1);
        self.pending.push(PendingForkLoan {
            loan,
            execution,
            child_tables,
            parent_tables,
            lifecycle,
            control,
            tag,
            admitted: None,
        });
        Ok(loan)
    }

    /// Undo a reservation and always answer the exchange with a refusal; a
    /// failed restore reports `Invalid` after the guest has its refusal.
    fn restore_and_refuse(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        exchange: &mut ForkStockExchange,
        reserved: ReservedLoan<T::Tag>,
        charged: usize,
        refusal: ForkStockRefusal,
    ) -> Result<ForkStockLoan, ForkStockRefusal> {
        let restored = self.restore(ledger, reserved, charged);
        let refused = self.refuse(exchange, refusal);
        restored.and(refused)
    }

    /// Undo a reservation whose first `charged` ledger grants were made.
    fn restore(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        reserved: ReservedLoan<T::Tag>,
        charged: usize,
    ) -> Result<(), ForkStockRefusal> {
        for (page, mm) in reserved.charges().take(charged) {
            ledger.give_back(page, mm);
        }
        self.tables.extend(reserved.child_tables);
        self.tables.extend(reserved.parent_tables);
        self.lifecycles.push(reserved.lifecycle);
        if reserved.control.is_exclusive() {
            self.controls.push(reserved.control);
        }
        self.tags
            .release_unpublished(reserved.tag)
            .map_err(|_| ForkStockRefusal::Invalid)
    }

    /// Match a stopped lane to the exact live child custody it may settle.
    pub fn child_execution_matches(
        &self,
        execution: GrantExecution,
        owner: carrick_el1_abi::El1MmHandle,
    ) -> bool {
        self.authenticate_child_execution(execution, ChildCustodyAccess::Committed)
            .and_then(|child| self.child_custody_entry(child, ChildCustodyAccess::Committed))
            .is_some_and(|row| row.owner == owner)
    }

    /// The outstanding loan of an authenticated stopped lane's execution,
    /// on whichever CPU it now runs.
    pub fn settlement_loan(
        &self,
        execution: GrantExecution,
    ) -> Result<ForkStockLoan, ForkStockServiceError> {
        let pending = self
            .pending_index(execution)
            .and_then(|index| self.pending.get(index))
            .ok_or(ForkStockServiceError::NoPendingLoan)?;
        if !pending.execution.is_execution(execution) {
            return Err(ForkStockServiceError::StaleExecution);
        }
        Ok(pending.loan)
    }

    /// Mutate the physical custody of an authenticated execution's already-
    /// reserved pending fork loan before `commit_admitted` consumes it. Used
    /// when `ROOT_FORK_SEED` supplies the root's executable identity after
    /// `prepare_mm` reserved the child's custody (#3079).
    pub fn pending_admitted_physical_mut(&mut self, execution: GrantExecution) -> Option<&mut C> {
        let index = self.pending_index(execution)?;
        let pending = self.pending.get_mut(index)?;
        if !pending.execution.is_execution(execution) {
            return None;
        }
        pending
            .admitted
            .as_mut()
            .map(|admitted| &mut admitted.physical)
    }

    fn validate_completion(
        &self,
        execution: GrantExecution,
        completion: carrick_el1_abi::PortalForkCompletion,
        is_resolvable: impl Fn(&[RootGpa]) -> bool,
        is_clean: impl Fn(&[RootGpa]) -> bool,
    ) -> Result<(MmKey, MmKey, usize, usize), ForkStockServiceError> {
        let loan = self.settlement_loan(execution)?;
        let pending = self
            .pending(execution)
            .ok_or(ForkStockServiceError::NoPendingLoan)?;
        if !is_resolvable(&pending.child_tables) || !is_resolvable(&pending.parent_tables) {
            return Err(ForkStockServiceError::MemoryAccessFailed);
        }
        let child_used = usize::try_from(completion.child_tables_used / TABLE_PAGE_BYTES)
            .map_err(|_| ForkStockServiceError::InvalidRecord)?;
        let parent_used = usize::try_from(completion.parent_tables_used / TABLE_PAGE_BYTES)
            .map_err(|_| ForkStockServiceError::InvalidRecord)?;
        if child_used == 0
            || child_used > pending.child_tables.len()
            || parent_used > pending.parent_tables.len()
        {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        if !is_clean(&pending.child_tables[child_used..])
            || !is_clean(&pending.parent_tables[parent_used..])
        {
            return Err(ForkStockServiceError::ExposedDirtyTable);
        }
        let child_key =
            MmKey::of(loan.request.child_mm).ok_or(ForkStockServiceError::InvalidRecord)?;
        let parent_key =
            MmKey::of(loan.request.operation.mm).ok_or(ForkStockServiceError::InvalidRecord)?;
        if self.children.contains_key(&child_key) || self.committed_tables.contains_key(&child_key)
        {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        Ok((child_key, parent_key, child_used, parent_used))
    }

    /// Validate a prepared child's table completion and retain its inherited
    /// physical custody into an [`AdmittedForkCustody`] token on the pending
    /// loan before child publication. Any refusal leaves the loan pending so
    /// the guest can scrub and abort it into a counted fork failure.
    pub fn reserve_custody(
        &mut self,
        execution: GrantExecution,
        settlement: &mut ForkStockSettlement,
        is_resolvable: impl Fn(&[RootGpa]) -> bool,
        is_clean: impl Fn(&[RootGpa]) -> bool,
        retain_physical: impl FnOnce(
            carrick_el1_abi::PortalForkRequest,
            carrick_guest_arch::KernelVa,
            u64,
        ) -> Result<C, ForkStockRefusal>,
        sink: &mut impl ForkCustodySink<C>,
    ) -> Result<&AdmittedForkCustody<C>, ForkStockRefusal> {
        if self.admit_sink(sink).is_err() {
            return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
        }
        let loan = match self.settlement_loan(execution) {
            Ok(loan) => loan,
            Err(ForkStockServiceError::StaleExecution) => {
                return Err(self.refuse_settlement(settlement, ForkStockRefusal::Stale));
            }
            Err(_) => {
                return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
            }
        };
        let Some(index) = self.pending_index(execution) else {
            return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
        };
        if self
            .pending
            .get(index)
            .is_none_or(|pending| pending.admitted.is_some())
        {
            return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
        }
        let Some((completion, custody_va, count)) = settlement.reservation(loan) else {
            return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
        };
        // Refused before retention: an answered record could not accept the
        // custody retained below.
        if settlement.is_answered() {
            return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
        }
        let (child_key, parent_key, child_used, parent_used) =
            match self.validate_completion(execution, completion, is_resolvable, is_clean) {
                Ok(validated) => validated,
                Err(ForkStockServiceError::MemoryAccessFailed) => {
                    return Err(self.refuse_settlement(settlement, ForkStockRefusal::Inventory));
                }
                Err(ForkStockServiceError::StaleExecution) => {
                    return Err(self.refuse_settlement(settlement, ForkStockRefusal::Stale));
                }
                Err(_) => {
                    return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
                }
            };
        let physical = match retain_physical(completion.request, custody_va, count) {
            Ok(physical) => physical,
            Err(refusal) => return Err(self.refuse_settlement(settlement, refusal)),
        };
        // Past retention every refusal hands the custody to the sink: the
        // checks above make these unreachable, and none may drop it.
        let vacant = self
            .pending
            .get(index)
            .is_some_and(|pending| pending.admitted.is_none());
        if !vacant || !settlement.accept(loan) {
            Self::release_to_sink(
                self.carrier,
                sink,
                completion.child,
                CustodyRetirement::Refused,
                physical,
            );
            return Err(self.refuse_settlement(settlement, ForkStockRefusal::Invalid));
        }
        match self.pending.get_mut(index) {
            Some(pending) if pending.admitted.is_none() => {
                Ok(pending.admitted.insert(AdmittedForkCustody {
                    loan_id: loan.id,
                    child_key,
                    parent_key,
                    child_used,
                    parent_used,
                    completion,
                    physical,
                }))
            }
            _ => {
                Self::release_to_sink(
                    self.carrier,
                    sink,
                    completion.child,
                    CustodyRetirement::Refused,
                    physical,
                );
                Err(ForkStockRefusal::Invalid)
            }
        }
    }

    /// Commit `admitted` into `children`. The caller proved its key vacant
    /// (`commit_admitted`), and the entry is taken vacant again here: a live
    /// child's custody is never overwritten.
    fn consume_admitted(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        mut pending: PendingForkLoan<T::Tag, C>,
        admitted: AdmittedForkCustody<C>,
    ) {
        let loan = pending.loan;
        let unused_child: Vec<_> = pending.child_tables.drain(admitted.child_used..).collect();
        let unused_parent: Vec<_> = pending
            .parent_tables
            .drain(admitted.parent_used..)
            .collect();
        insert_vacant(
            &mut self.children,
            admitted.child_key,
            CommittedChild {
                owner: admitted.completion.child,
                root: pending.child_tables[0],
                lifecycle: Some(pending.lifecycle),
                control: Some(pending.control),
                tag: ChildTag::bind(pending.tag, loan.request.child_mm),
                physical: admitted.physical,
            },
        );
        self.committed_tables
            .entry(admitted.child_key)
            .or_default()
            .extend(pending.child_tables);
        if !pending.parent_tables.is_empty() {
            self.committed_tables
                .entry(admitted.parent_key)
                .or_default()
                .extend(pending.parent_tables);
        }
        for page in &unused_child {
            ledger.give_back(*page, loan.request.child_mm);
        }
        for page in &unused_parent {
            ledger.give_back(*page, loan.request.operation.mm);
        }
        let returned = !unused_child.is_empty() || !unused_parent.is_empty();
        self.tables.extend(unused_child);
        self.tables.extend(unused_parent);
        if !returned {
            self.wake_if_exhausted();
        }
    }

    /// Consume the [`AdmittedForkCustody`] token reserved during preparation
    /// and commit the child into carrier custody.
    pub fn commit_admitted(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        execution: GrantExecution,
        settlement: &mut ForkStockSettlement,
    ) -> Result<(), ForkStockServiceError> {
        let loan = self.settlement_loan(execution)?;
        let index = self
            .pending_index(execution)
            .ok_or(ForkStockServiceError::NoPendingLoan)?;
        let (completion, _, count) = settlement
            .request(loan)
            .ok_or(ForkStockServiceError::LoanMismatch)?;
        if count != 0 {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        let admitted_matches = self
            .pending
            .get(index)
            .and_then(|pending| pending.admitted.as_ref())
            .is_some_and(|admitted| {
                admitted.loan_id == loan.id
                    && admitted.completion == completion
                    && !self.children.contains_key(&admitted.child_key)
            });
        if !admitted_matches || !settlement.accept(loan) {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        if index >= self.pending.len() {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        let mut pending = self.pending.swap_remove(index);
        let Some(admitted) = pending.admitted.take() else {
            self.pending.push(pending);
            return Err(ForkStockServiceError::InvalidRecord);
        };
        self.consume_admitted(ledger, pending, admitted);
        Ok(())
    }

    /// Settle an outstanding loan: an exact abort returns every untouched
    /// page and the lifecycle record; a commit consumes the admitted custody
    /// token reserved during preparation and returns the unused suffixes.
    ///
    /// `is_resolvable` proves the host can reach each loaned page,
    /// `is_clean` that pages returning to stock are zero, and
    /// `lifecycle_hygiene` clears an aborted lifecycle record the guest may
    /// already have initialized. An abort hands the admitted custody, if
    /// any, to `sink` ([`CustodyRetirement::Aborted`]).
    #[allow(clippy::too_many_arguments)]
    pub fn settle(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        execution: GrantExecution,
        settlement: &mut ForkStockSettlement,
        is_resolvable: impl Fn(&[RootGpa]) -> bool,
        is_clean: impl Fn(&[RootGpa]) -> bool,
        lifecycle_hygiene: impl LifecycleHygiene,
        sink: &mut impl ForkCustodySink<C>,
    ) -> Result<(), ForkStockServiceError> {
        self.admit_sink(sink)?;
        let loan = self.settlement_loan(execution)?;
        let index = self
            .pending_index(execution)
            .ok_or(ForkStockServiceError::NoPendingLoan)?;
        let pending = self
            .pending
            .get(index)
            .ok_or(ForkStockServiceError::NoPendingLoan)?;
        if !is_resolvable(&pending.child_tables) || !is_resolvable(&pending.parent_tables) {
            return Err(ForkStockServiceError::MemoryAccessFailed);
        }
        if settlement.abort_matches(loan) {
            // Refuse an answered record before anything moves: past this
            // point the loan's lifecycle, tag and pages are returned.
            if settlement.is_answered() {
                return Err(ForkStockServiceError::InvalidRecord);
            }
            if !is_clean(&pending.child_tables) || !is_clean(&pending.parent_tables) {
                return Err(ForkStockServiceError::ExposedDirtyTable);
            }
            if !lifecycle_hygiene.clear(pending.lifecycle) {
                return Err(ForkStockServiceError::MemoryAccessFailed);
            }
            self.tags.release_unpublished(pending.tag)?;
            if index >= self.pending.len() {
                return Err(ForkStockServiceError::NoPendingLoan);
            }
            let mut pending = self.pending.swap_remove(index);
            if let Some(admitted) = pending.admitted.take() {
                Self::release_to_sink(
                    self.carrier,
                    sink,
                    admitted.completion.child,
                    CustodyRetirement::Aborted,
                    admitted.physical,
                );
            }
            for page in &pending.child_tables {
                ledger.give_back(*page, loan.request.child_mm);
            }
            for page in &pending.parent_tables {
                ledger.give_back(*page, loan.request.operation.mm);
            }
            self.tables.extend(pending.child_tables);
            self.tables.extend(pending.parent_tables);
            self.lifecycles.push(pending.lifecycle);
            if pending.control.is_exclusive() {
                self.controls.push(pending.control);
            }
            if !settlement.accept(loan) {
                return Err(ForkStockServiceError::InvalidRecord);
            }
            Ok(())
        } else {
            self.commit_admitted(ledger, execution, settlement)
        }
    }

    /// Authenticate a stopped live child execution and its [`NativeChildRetire`]
    /// wire record BEFORE performing any destructive retirement step (COW grant
    /// release, exec-predecessor cleanup, or quarantine). On mismatch, writes
    /// [`ChildRetireRefusal::Stale`] to `retire` and leaves all custody
    /// untouched (#4145 P0-4).
    pub fn authenticate_child_retire<'r>(
        &mut self,
        execution: GrantExecution,
        retire: &'r mut NativeChildRetire,
    ) -> Result<AuthenticatedChildRetire<'r>, ForkStockServiceError> {
        let admitted = self
            .authenticate_child_execution(execution, ChildCustodyAccess::Live)
            .filter(|_| retire.request_matches(execution.binding, execution.context))
            .and_then(|child| {
                let owner = self
                    .child_custody_entry(child, ChildCustodyAccess::Live)?
                    .owner;
                Some((child, owner))
            });
        let Some((child, owner)) = admitted else {
            retire.refuse(ChildRetireRefusal::Stale);
            self.counters.retire_refusals = self.counters.retire_refusals.saturating_add(1);
            return Err(ForkStockServiceError::StaleExecution);
        };
        Ok(AuthenticatedChildRetire {
            child,
            owner,
            execution,
            retire,
        })
    }

    /// Consume an [`AuthenticatedChildRetire`] proof token linearly to accept
    /// its exclusively bound wire record and quarantine the authenticated live
    /// child, absorbing pending descriptor and COW split tables into committed
    /// custody.
    pub fn commit_authenticated_child_retire(
        &mut self,
        auth: AuthenticatedChildRetire<'_>,
    ) -> Result<CommittedChildRetire, ForkStockServiceError> {
        if !auth
            .retire
            .request_matches(auth.execution.binding, auth.execution.context)
        {
            return Err(ForkStockServiceError::StaleExecution);
        }
        if self
            .child_custody_entry(auth.child, ChildCustodyAccess::Live)
            .is_none()
        {
            auth.retire.refuse(ChildRetireRefusal::Stale);
            self.counters.retire_refusals = self.counters.retire_refusals.saturating_add(1);
            return Err(ForkStockServiceError::StaleExecution);
        }
        if !auth.retire.accept() {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        if !self.quarantine_live_child(auth.child) {
            return Err(ForkStockServiceError::StaleExecution);
        }
        Ok(CommittedChildRetire {
            child: auth.child,
            owner: auth.owner,
            execution: auth.execution,
        })
    }

    /// The executing child has left the shared owner graph: quarantine its
    /// stock. The record must name the executing binding and its exact root.
    /// Submitted descriptor grants without a final receipt may already be
    /// linked, so retirement absorbs every one into the child's committed
    /// table custody. Reclaim clears them before reuse. The typed reply is
    /// written into the record either way.
    pub fn retire_child(
        &mut self,
        execution: GrantExecution,
        retire: &mut NativeChildRetire,
    ) -> Result<(), ForkStockServiceError> {
        let auth = self.authenticate_child_retire(execution, retire)?;
        let _committed = self.commit_authenticated_child_retire(auth)?;
        Ok(())
    }

    /// Drain quarantine. A child MM is reclaimed only when it is not
    /// active in the authenticated execution venue and `occupancy` proves no zone slot has it installed.
    /// Its tables and lifecycle record are cleared and its tag retired
    /// before anything reenters the reusable stock. A child whose release
    /// answers "not now", or whose clear or tag retirement fails, is
    /// deferred (counted, still quarantined, retried at the next drain).
    /// Only a broken invariant is an error: a release that answers `Broken`
    /// (`BrokenRelease`), or a quarantined MM with neither a committed child
    /// nor borrowed parent tables. Each reclaimed child's custody goes to
    /// `sink` ([`CustodyRetirement::Reclaimed`]). Departed vfork children's
    /// records are cleared by the same drain, under the same rule. Returns
    /// how many children and records came back.
    #[allow(clippy::too_many_arguments)]
    pub fn reclaim(
        &mut self,
        ledger: &mut impl ForkTableLedger,
        execution: impl Into<ReclaimExecution>,
        occupancy: impl Fn(ReservationMm) -> Option<SlotAbsence>,
        mut clear_tables: impl FnMut(&[RootGpa]) -> bool,
        mut clear_lifecycle: impl FnMut(ForkLifecycleLoan) -> bool,
        mut release: impl FnMut(&SlotAbsence) -> ReleaseOutcome,
        sink: &mut impl ForkCustodySink<C>,
    ) -> Result<usize, ForkStockServiceError> {
        self.admit_sink(sink)?;
        let active = execution.into().active.and_then(MmKey::of);
        let lent_lenders = self.lent_lenders();
        let mut deferred_lenders = 0u64;
        let lender_deferrals = &mut deferred_lenders;
        let candidates: Vec<(MmKey, SlotAbsence)> = self
            .quarantine
            .iter_mut()
            .filter_map(|(key, state)| {
                if state.supply_indeterminate {
                    return None;
                }
                // A borrowing vfork child still runs on a lender's MM, on a
                // slot or parked off one: the lender's teardown waits for
                // the loan's end (its return, or its exec commit, #3799).
                if lent_lenders.contains(key) {
                    // Diagnostics read this flag: a lent MM is never absent.
                    state.absent = false;
                    *lender_deferrals += 1;
                    return None;
                }
                let absence = (Some(*key) != active)
                    .then(|| key.mm().and_then(&occupancy))
                    .flatten()
                    .filter(|absence| absence.mm().raw() == key.0.get());
                state.absent = absence.is_some();
                absence.map(|absence| (*key, absence))
            })
            .collect();
        self.counters.lender_reclaim_deferrals = self
            .counters
            .lender_reclaim_deferrals
            .saturating_add(deferred_lenders);
        let mut reclaimed = self.settle_departed_lifecycles(&mut clear_lifecycle);
        for (key, absence) in candidates {
            let mm = key.mm().ok_or(ForkStockServiceError::InvalidRecord)?;
            let child = self
                .children
                .get(&key)
                .map(|child| (child.lifecycle, child.tag));
            if child.is_none()
                && !self.committed_tables.contains_key(&key)
                && !self.roots.contains_key(&key)
            {
                return Err(ForkStockServiceError::InvalidRecord);
            }
            let pages = self
                .committed_tables
                .get(&key)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            // Carrier per-MM state (root registry, inventory, residency) is
            // released before any of the child's stock can be reissued. Each
            // step is idempotent on retry (release runs once, tracked by the
            // quarantine flag; clears and tag retirement are restartable), so
            // a failed step defers only this child: it stays quarantined, its
            // stock stays held, the deferral is counted, and the next drain
            // retries it. Guest behaviour never turns into a carrier fault.
            let deferred = if let Some((lifecycle, tag)) = child {
                let outcome = if self
                    .quarantine
                    .get(&key)
                    .is_some_and(|state| !state.released)
                {
                    release(&absence)
                } else {
                    ReleaseOutcome::Done
                };
                if let ReleaseOutcome::Broken(broken) = outcome {
                    return Err(ForkStockServiceError::BrokenRelease(broken));
                }
                if !outcome.is_done() {
                    true
                } else {
                    self.quarantine
                        .get_mut(&key)
                        .ok_or(ForkStockServiceError::InvalidRecord)?
                        .released = true;
                    !clear_tables(pages)
                        || lifecycle.is_some_and(|lifecycle| !clear_lifecycle(lifecycle))
                        || self.tags.retire(tag, absence).is_err()
                }
            } else {
                self.quarantine
                    .get_mut(&key)
                    .ok_or(ForkStockServiceError::InvalidRecord)?
                    .released = true;
                !clear_tables(pages)
            };
            if deferred {
                self.counters.reclaim_deferrals = self.counters.reclaim_deferrals.saturating_add(1);
                continue;
            }
            let child = self.children.remove(&key);
            self.roots.remove(&key);
            if let Some(pages) = self.committed_tables.remove(&key) {
                for page in &pages {
                    ledger.give_back(*page, mm);
                }
                self.tables.extend(pages);
            }
            if let Some(child) = child {
                if let Some(lifecycle) = child.lifecycle {
                    self.lifecycles.push(lifecycle);
                }
                if let Some(control) = child.control
                    && control.is_exclusive()
                {
                    self.controls.push(control);
                }
                self.counters.returned_children = self.counters.returned_children.saturating_add(1);
                Self::release_to_sink(
                    self.carrier,
                    sink,
                    child.owner,
                    CustodyRetirement::Reclaimed,
                    child.physical,
                );
            }
            self.quarantine.remove(&key);
            reclaimed += 1;
        }
        if reclaimed != 0 {
            self.wake_if_exhausted();
        }
        Ok(reclaimed)
    }

    /// Refuse a sink that releases into another carrier's memory, before
    /// anything moves.
    fn admit_sink(&self, sink: &impl ForkCustodySink<C>) -> Result<(), ForkStockServiceError> {
        if sink.carrier() == self.carrier {
            Ok(())
        } else {
            Err(ForkStockServiceError::ForeignCustodySink)
        }
    }

    /// Hand one retired custody to an already-admitted sink of `carrier`.
    fn release_to_sink(
        carrier: NonZeroU64,
        sink: &mut impl ForkCustodySink<C>,
        owner: carrick_el1_abi::El1MmHandle,
        cause: CustodyRetirement,
        physical: C,
    ) {
        debug_assert_eq!(sink.carrier(), carrier);
        debug_assert_eq!(owner.carrier(), carrier);
        sink.release(RetiredCustody::new(owner, cause, physical));
    }

    /// The carrier is ending: hand every custody the stock still holds to
    /// `sink` ([`CustodyRetirement::Teardown`]), each exactly once, and end
    /// the stock. Pending admissions, committed and quarantined children and
    /// owed exec predecessors all release. The stock is consumed, so it
    /// serves no crossing after its custody is gone. A backend whose custody
    /// holds linear pins calls this before its memory is destroyed. Returns
    /// how many custodies it released; another carrier's sink is refused and
    /// the stock handed back whole.
    pub fn drain_custody(
        mut self,
        sink: &mut impl ForkCustodySink<C>,
    ) -> Result<usize, Box<RefusedDrain<T, C>>> {
        if let Err(error) = self.admit_sink(sink) {
            return Err(Box::new(RefusedDrain { stock: self, error }));
        }
        let carrier = self.carrier;
        let mut released = 0;
        for pending in &mut self.pending {
            if let Some(admitted) = pending.admitted.take() {
                Self::release_to_sink(
                    carrier,
                    sink,
                    admitted.completion.child,
                    CustodyRetirement::Teardown,
                    admitted.physical,
                );
                released += 1;
            }
        }
        for child in core::mem::take(&mut self.children).into_values() {
            Self::release_to_sink(
                carrier,
                sink,
                child.owner,
                CustodyRetirement::Teardown,
                child.physical,
            );
            released += 1;
        }
        for predecessor in core::mem::take(&mut self.exec_predecessors).into_values() {
            if let ExecPredecessorPhysical::Child(owner, physical) = predecessor.physical {
                Self::release_to_sink(carrier, sink, owner, CustodyRetirement::Teardown, physical);
                released += 1;
            }
        }
        Ok(released)
    }

    /// The container root exited: retire any child entry and quarantine any
    /// borrowed parent fork tables so the next drain clears and returns them
    /// once the root leaves its execution slot. Its tag is owned by the host
    /// root MM rather than the fork stock.
    pub fn retire_exited_root(&mut self, mm: ReservationMm) {
        if let Some(key) = MmKey::of(mm) {
            if self.children.contains_key(&key)
                || self.roots.contains_key(&key)
                || self
                    .committed_tables
                    .get(&key)
                    .is_some_and(|pages| !pages.is_empty())
            {
                self.quarantine.entry(key).or_default();
            } else {
                self.quarantine.remove(&key);
            }
        }
    }

    /// Retire an exact issued root or exec successor. A stale generation may
    /// not quarantine a later owner that reused the same numeric MM. Any
    /// pending descriptor or COW split tables are absorbed into committed
    /// custody so the next reclaim clears and returns every page.
    pub fn retire_exited_execution(
        &mut self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
    ) -> Result<(), ForkStockServiceError> {
        if let Some(child) =
            self.authenticate_child_owner(owner, root, ChildCustodyAccess::Committed)
        {
            let quarantined = self.quarantine_committed_child(child);
            debug_assert!(quarantined);
            return Ok(());
        }
        if self.matches_registered_root(owner, root) {
            let key = MmKey::of(owner.mm()).ok_or(ForkStockServiceError::StaleExecution)?;
            self.absorb_pending_tables_into_committed(key);
            self.quarantine.entry(key).or_default();
            return Ok(());
        }
        Err(ForkStockServiceError::StaleExecution)
    }
}

impl<C> ForkStock<AsidAllocator, C> {
    /// Admit one newly mapped AArch64 control window before the next loan.
    /// The constructor is ISA-bound: `ForkStock<UntaggedRoots>` has no such
    /// method and cannot manufacture an exclusive capacity through `new`.
    pub fn provide_arm_control_capacity(&mut self, base: u64) -> Result<(), ForkStockServiceError> {
        let control =
            ForkControlCapacity::exclusive(base).ok_or(ForkStockServiceError::InvalidRecord)?;
        if self.controls.contains(&control)
            || self.pending.iter().any(|loan| loan.control == control)
            || self
                .children
                .values()
                .any(|child| child.control == Some(control))
            || self
                .lent_lifecycles
                .values()
                .any(|lent| lent.control == control)
            || self
                .departed_lifecycles
                .iter()
                .any(|departed| departed.control == control)
        {
            return Err(ForkStockServiceError::InvalidRecord);
        }
        self.controls.push(control);
        Ok(())
    }
}

/// Stock taken for one loan before it is granted.
struct ReservedLoan<T> {
    child_mm: ReservationMm,
    parent_mm: ReservationMm,
    child_tables: Vec<RootGpa>,
    parent_tables: Vec<RootGpa>,
    lifecycle: ForkLifecycleLoan,
    control: ForkControlCapacity,
    tag: T,
}

impl<T> ReservedLoan<T> {
    /// Each loaned page with the MM its grant is charged to, child first.
    fn charges(&self) -> impl Iterator<Item = (RootGpa, ReservationMm)> + '_ {
        let child = self.child_tables.iter().map(|page| (*page, self.child_mm));
        let parent = self
            .parent_tables
            .iter()
            .map(|page| (*page, self.parent_mm));
        child.chain(parent)
    }
}

/// Each stopped root's live executable identity, seeded at its root fork
/// seed and consumed by its fork's reserve or settlement (#4102 L6a-1,
/// moved from `carrick-vmm-hvf`'s fork stock).
///
/// Keyed by the root's execution binding, never its CPU: a fork that
/// parks and reruns settles on whichever CPU runs it, and another root may
/// have seeded that CPU (#3250).
#[derive(Debug, Default)]
pub struct RootExecutableSeeds(Vec<(GrantExecution, std::sync::Arc<dyn ExecutableIdentity>)>);

impl RootExecutableSeeds {
    /// Seed `execution`'s root executable, replacing any earlier seed of
    /// the same binding. `None` only clears it.
    pub fn seed(
        &mut self,
        execution: GrantExecution,
        executable: Option<std::sync::Arc<dyn ExecutableIdentity>>,
    ) {
        self.take(execution);
        if let Some(executable) = executable {
            self.0.push((execution, executable));
        }
    }

    /// The root executable `execution` seeded: the same binding and address
    /// context, on any CPU.
    pub fn of(&self, execution: GrantExecution) -> Option<&std::sync::Arc<dyn ExecutableIdentity>> {
        self.0
            .iter()
            .find(|(seed, _)| seed.is_execution(execution))
            .map(|(_, executable)| executable)
    }

    /// Consume `execution`'s seed (its binding's), leaving every other
    /// root's seed, whatever CPU it was seeded on.
    pub fn take(&mut self, execution: GrantExecution) {
        self.0.retain(|(seed, _)| seed.binding != execution.binding);
    }

    /// Release every seed of a root of `mm`, on its exit or image
    /// replacement.
    pub fn retire_mm(&mut self, mm: carrick_el1_abi::ReservationMm) {
        self.0.retain(|(seed, _)| seed.binding.mm.raw() != mm.raw());
    }

    /// No root holds a seed.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub mod crossing;
mod custody_sink;
pub mod frame_venue;
mod lifecycle_loan;
pub use custody_sink::{
    CustodyRetirement, DropReleases, ForkCustodySink, ReleasesOnDrop, RetiredCustody,
};
pub use lifecycle_loan::{BorrowedExecSettlements, LentLifecycleGrant, LifecycleLoanId};

#[cfg(test)]
mod tests;
