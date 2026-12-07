//! Owner-selected fork over live descriptors and the production reservation root.
#[cfg(target_os = "none")]
use super::MmPortal;
use super::{El1MmHandle, MmError};
#[cfg(target_os = "none")]
use crate::rust_alloc::vec::Vec;
use carrick_core::mm::transaction::{MmPortal as CoreMmPortal, OwnerVenue};
use carrick_el1_abi::{EntryContext, ReservationGeometry, ReservationPolicy};
use carrick_el1_abi::{
    PinnedMetadataExtent, PortalForkCompletion, PortalForkCustody, PortalForkRequest,
    ReservationNodeFlags,
};
use carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords;
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
use carrick_mmu_core::owner_mmu::Aarch64Mmu as NativeForkMmu;
use carrick_mmu_core::owner_mmu::OwnerForkMmu;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use carrick_mmu_core::x86::owner_mmu::X86Mmu as NativeForkMmu;
#[cfg(any(test, target_os = "none"))]
use carrick_personality_linux::mm::MmErrorLinux;
use core::num::NonZeroU64;
#[cfg(not(target_os = "none"))]
use std::vec::Vec;

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const PA: u64 = 0x0000_ffff_ffff_f000;

/// Check the supplied table arenas and choose the primary window that the
/// maintenance service can address. The ordinal is returned to the host only
/// on a stage-3 refusal.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn fork_table_window(
    request: PortalForkRequest,
    parent_ttbr0: u64,
) -> Result<carrick_mmu_core::aarch64::descriptor_txn::TableWindow, u64> {
    let pool = carrick_el1_abi::stage1_table_pool_window();
    for (check, arena) in [(1, request.child_tables), (2, request.parent_tables)] {
        if arena.base < pool.physical_base
            || arena.base + arena.len > pool.physical_base + pool.byte_len as u64
        {
            return Err(check);
        }
    }
    let base = parent_ttbr0 & PA;
    if base < pool.physical_base || base + 4096 > pool.physical_base + pool.byte_len as u64 {
        return Err(3);
    }
    Ok(carrick_mmu_core::aarch64::descriptor_txn::TableWindow {
        words: base as *mut core::sync::atomic::AtomicU64,
        physical_base: base,
        byte_len: 4096,
    })
}

/// The carrier's COW grant pool as this image sees it: the authority a
/// fork consults for its parent's unsettled completions
/// ([`NativeForkPortal::prepare_fork`]). A host build with no installed EL1
/// region has no guest COW lane, so it sees an empty pool.
pub fn carrier_cow_pool() -> Result<&'static carrick_el1_abi::CowGrantPool, MmError> {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        Ok(carrick_el1_abi::cow_grant_pool_guest())
    }
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let venues =
            carrick_el1_abi::KernelFaultVenues::derive(carrick_el1::isa::x86_kernel_layout())
                .and_then(carrick_el1_abi::KernelFaultVenues::require_upper_half)
                .ok_or(MmError::Stale)?;
        // SAFETY: boot retains the physical replacement pool at the kernel
        // layout's COW venue for the image's lifetime.
        Ok(unsafe { &*(venues.cow_pool.raw() as *const carrick_el1_abi::CowGrantPool) })
    }
    #[cfg(not(target_os = "none"))]
    {
        static NO_GUEST_COW_LANE: carrick_el1_abi::CowGrantPool =
            carrick_el1_abi::CowGrantPool::new();
        Ok(carrick_el1_abi::cow_grant_pool_host().unwrap_or(&NO_GUEST_COW_LANE))
    }
}

pub use carrick_core::mm::fork::ForkScratch;
pub type PreparedOwnerFork<B = NativeForkMmu> = carrick_core::mm::fork::PreparedOwnerFork<B>;

#[derive(Clone, Copy, Default)]
pub struct LinuxForkPolicy;

impl carrick_core::mm::fork::MappingInheritancePolicy for LinuxForkPolicy {
    fn inheritance_policy(
        &self,
        mapping: &carrick_core::mm::fork::Mapping,
    ) -> carrick_core::mm::fork::Policy {
        if mapping.flags.contains(ReservationNodeFlags::DONTFORK) {
            carrick_core::mm::fork::Policy::Omit
        } else if mapping.flags.contains(ReservationNodeFlags::WIPEONFORK) {
            carrick_core::mm::fork::Policy::Wipe
        } else if mapping.flags.contains(ReservationNodeFlags::PRIVATE) {
            carrick_core::mm::fork::Policy::Private
        } else {
            carrick_core::mm::fork::Policy::Keep
        }
    }

    fn is_shared(&self, mapping: &carrick_core::mm::fork::Mapping) -> bool {
        !mapping.flags.contains(ReservationNodeFlags::PRIVATE)
    }
}

/// An unpublished memory result. Task admission chooses commit or rollback;
/// the child gate is closed throughout, and its exact parent undo remains owned.
pub struct UnpublishedEl1Child<B: OwnerForkMmu = NativeForkMmu> {
    pub(crate) inner: carrick_core::mm::fork::UnpublishedChild<B>,
}

impl<B: OwnerForkMmu> core::ops::Deref for UnpublishedEl1Child<B> {
    type Target = carrick_core::mm::fork::UnpublishedChild<B>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<B: OwnerForkMmu> core::ops::DerefMut for UnpublishedEl1Child<B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<B: OwnerForkMmu> UnpublishedEl1Child<B> {
    /// Inherited physical custody rows selected during preparation.
    pub fn custody(&self) -> &[PortalForkCustody] {
        &self.inner.scratch.custody
    }

    pub fn commit<
        P: PinnedMetadataExtent,
        Policy: ReservationPolicy,
        Geometry: ReservationGeometry,
        Venue: OwnerVenue<Context>,
        Context: EntryContext,
    >(
        &mut self,
        portal: &CoreMmPortal<'_, P, Policy, Geometry, Venue, B, Context>,
        worker: u32,
    ) -> Result<PortalForkCompletion, MmError> {
        let request = self.inner.completion.request;
        let parent = portal.root(request.operation.mm, worker)?;
        let child = portal.child_root(request.child_mm, worker)?;
        self.inner.commit(parent, child).map_err(Into::into)
    }

    pub fn abort<
        P: PinnedMetadataExtent,
        W: LiveDescriptorWords + ?Sized,
        Policy: ReservationPolicy,
        Geometry: ReservationGeometry,
        Venue: OwnerVenue<Context>,
        Context: EntryContext,
    >(
        &mut self,
        portal: &CoreMmPortal<'_, P, Policy, Geometry, Venue, B, Context>,
        words: &W,
        worker: u32,
    ) -> Result<(), MmError> {
        let parent = self.inner.completion.request.operation.mm;
        let child = self.inner.completion.child.mm();
        let owner =
            carrick_sched_core::EditorHolder::from_worker(worker).ok_or(MmError::Invalid)?;
        let parent_handle = portal.admitted_handle(parent, worker)?;
        let editor_wait =
            portal.observe_wait(parent_handle, carrick_core_abi::PortalWaitCause::Editor)?;
        let gate_wait =
            portal.observe_wait(parent_handle, carrick_core_abi::PortalWaitCause::Gate)?;
        let parent_index = portal.spaces.find(parent.raw()).ok_or(MmError::Stale)?;
        // Fork abort is a Passing editor (#3633 section 3.1): it takes the
        // holder part only and passes any fork intent held by another forker on
        // the parent MM. Contention returns the observed editor/gate wait so
        // the forker enrols on the holder's release rather than bouncing (#3250).
        let _parent_editor = portal
            .space_access(worker)?
            .try_begin_passing_edit(parent_index, parent.raw(), owner)
            .map_err(|cause| match cause {
                carrick_sched_core::spaces::EditAdmissionRefusal::Editor => {
                    editor_wait.map_or(MmError::Busy, MmError::Wait)
                }
                carrick_sched_core::spaces::EditAdmissionRefusal::Gate => {
                    gate_wait.map_or(MmError::Busy, MmError::Wait)
                }
                carrick_sched_core::spaces::EditAdmissionRefusal::Stale
                | carrick_sched_core::spaces::EditAdmissionRefusal::Closed => MmError::Stale,
            })?;
        let child_index = portal.spaces.find(child.raw()).ok_or(MmError::Stale)?;
        // The never-published child has its own release source (#3708): a
        // holder of its editor or root releases there, so its refusals name
        // that wait, observed before each probe, rather than a bare `Busy`
        // nothing could enrol on.
        let child_handle = portal.closed_child_handle(child, worker)?;
        let child_editor_wait = child_handle
            .map(|handle| portal.observe_wait(handle, carrick_core_abi::PortalWaitCause::Editor))
            .transpose()?
            .flatten();
        let child_editor = portal
            .space_access(worker)?
            .try_begin_closed_child_edit_cause(child_index, child.raw(), owner)
            .map_err(|cause| match cause {
                carrick_sched_core::spaces::EditAdmissionRefusal::Editor => {
                    child_editor_wait.map_or(MmError::Busy, MmError::Wait)
                }
                carrick_sched_core::spaces::EditAdmissionRefusal::Gate
                | carrick_sched_core::spaces::EditAdmissionRefusal::Stale
                | carrick_sched_core::spaces::EditAdmissionRefusal::Closed => MmError::Stale,
            })?;
        let root = portal.root_for(parent_handle, worker)?;
        let child_root = portal.closed_child_root(child, child_handle, worker)?;
        // The child retires under the editor held since admission (#3708):
        // dropping it before the rollback would let another lane take it
        // after the parent rolled back, and retirement would then answer a
        // bare `Busy` with the parent already restored.
        self.inner
            .abort_retiring(words, root, child_root, move |child_root| {
                child_root
                    .retire_closed_child(child_editor)
                    .map_err(carrick_core::mm::fork::refusal_to_fork_error)
            })
            .map_err(Into::into)
    }
}

/// Whether a loaned fork may rebase its request when the parent moved
/// during the stock crossing (#3079).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ForkSnapshotRule {
    /// The request's snapshot must still hold: a change is `ParentChanged`.
    /// The portal fork service, whose host checks the exact request, uses it.
    Exact,
    /// The fork-stock loan path: rebase under the held editor and root.
    RebaseUnderEditor,
}

/// Which phase of [`NativeForkPortal::prepare_and_publish_loaned_fork`]
/// refused, so the venue keeps exact stage accounting and scrubs loaned
/// tables only after `publish` ran (#3079).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoanedForkError {
    Prepare(MmError),
    Publish(MmError),
}

enum ForkPrepareOutcome<B: OwnerForkMmu> {
    Prepared(PreparedOwnerFork<B>),
    Published(UnpublishedEl1Child<B>),
}

#[allow(clippy::too_many_arguments)]
fn run_owner_fork_prepare<
    P: PinnedMetadataExtent,
    B: OwnerForkMmu,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    Context: EntryContext,
    W: LiveDescriptorWords + ?Sized,
>(
    portal: &CoreMmPortal<'_, P, Policy, Geometry, Venue, B, Context>,
    mut request: PortalForkRequest,
    mut scratch: ForkScratch,
    words: &W,
    cow: &carrick_el1_abi::CowGrantPool,
    worker: u32,
    rule: ForkSnapshotRule,
    publish: bool,
    fork_intent: &mut carrick_sched_core::ForkIntentSlot,
) -> Result<ForkPrepareOutcome<B>, LoanedForkError> {
    if !request.valid() || request.operation.carrier != portal.carrier {
        return Err(LoanedForkError::Prepare(MmError::Invalid));
    }
    let handle = portal
        .admitted_handle(request.operation.mm, worker)
        .map_err(LoanedForkError::Prepare)?;
    if handle.incarnation() != request.operation.incarnation {
        return Err(LoanedForkError::Prepare(MmError::Stale));
    }
    let pending = portal
        .observe_wait(handle, carrick_core_abi::PortalWaitCause::PendingEdit)
        .map_err(LoanedForkError::Prepare)?;
    let selection = if publish {
        portal
            .observe_wait(handle, carrick_core_abi::PortalWaitCause::Selection)
            .map_err(LoanedForkError::Prepare)?
    } else {
        None
    };
    let owner = carrick_sched_core::EditorHolder::from_worker(worker)
        .ok_or(LoanedForkError::Prepare(MmError::Invalid))?;
    let parent_index = if publish {
        Some(
            portal
                .spaces
                .find(request.operation.mm.raw())
                .ok_or(LoanedForkError::Prepare(MmError::Stale))?,
        )
    } else {
        None
    };
    let mut editor = portal
        .editor_for_fork(handle, worker, fork_intent)
        .map_err(|refusal| {
            crate::native_fork_refusal::record_fork_editor_refusal(refusal);
            LoanedForkError::Prepare(refusal.error)
        })?;
    // The fork gate (#3422): check before copying tables when publishing under
    // this same held editor, so a bound selection parks immediately without
    // walking the page tables or leaving any gap between prepare and publish.
    if let Some(index) = parent_index
        && portal.spaces.bound_selections(index) != 0
    {
        return Err(LoanedForkError::Prepare(
            selection.map_or(MmError::Busy, MmError::Wait),
        ));
    }
    let grant = editor.grant();
    let child_index = portal
        .spaces
        .find(request.child_mm.raw())
        .ok_or(LoanedForkError::Prepare(MmError::Stale))?;
    let child_editor = portal
        .space_access(worker)
        .map_err(LoanedForkError::Prepare)?
        .try_begin_closed_child_edit(child_index, request.child_mm.raw(), owner)
        .ok_or(LoanedForkError::Prepare(MmError::Busy))?;
    if child_editor.grant().ttbr0 & B::ADDRESS_MASK != request.child_tables.base {
        return Err(LoanedForkError::Prepare(MmError::Stale));
    }
    let mut root = portal
        .root_for(handle, worker)
        .map_err(LoanedForkError::Prepare)?;
    if root.incarnation().raw() != request.operation.incarnation.get() {
        return Err(LoanedForkError::Prepare(MmError::Stale));
    }
    // The request's snapshot precedes the stock crossing, which ran
    // with this editor released, so a sibling may have edited the parent
    // since (#2890).
    let moved = root.generation() != request.parent_generation
        || root.operation_sequence() != request.operation.sequence.get();
    if moved && rule == ForkSnapshotRule::Exact {
        if editor.mark_fork_intent(fork_intent) {
            crate::native_fork_refusal::record_fork_intent_mark();
        }
        return Err(LoanedForkError::Prepare(MmError::ParentChanged));
    }
    if !root.fork_ready() {
        return Err(LoanedForkError::Prepare(
            pending.map_or(MmError::Busy, MmError::Wait),
        ));
    }
    let outgrown = |error: MmError, fork_intent: &mut carrick_sched_core::ForkIntentSlot| {
        LoanedForkError::Prepare(if moved && error == MmError::NoMemory {
            if editor.mark_fork_intent(fork_intent) {
                crate::native_fork_refusal::record_fork_intent_mark();
            }
            MmError::RebaseOutgrewLoan
        } else {
            error
        })
    };
    // A completed guest COW of the parent that the carrier has not yet
    // settled leaves a replacement leaf the carrier still has to
    // publish as present, writable and not COW. Arming it for this fork
    // would break that publication. Completions are claimed and
    // completed only under this editor, so with it held and none
    // outstanding none can appear; one outstanding is the settlement's
    // "not now": the venue asks its carrier for it and the fork reruns
    // after it (#2890, #2947).
    if cow.has_completions_for(request.operation.mm.raw()) {
        return Err(LoanedForkError::Prepare(MmError::CowUnsettled));
    }
    let child = portal
        .child_root(request.child_mm, worker)
        .map_err(LoanedForkError::Prepare)?;
    if child.is_admitted() {
        return Err(LoanedForkError::Prepare(MmError::Stale));
    }
    let mut capacity_refused = false;
    root.observe_mappings(&mut |mapping| {
        if scratch.mappings.len() == scratch.mappings.capacity() {
            capacity_refused = true;
            return;
        }
        scratch.mappings.push(mapping);
        if !mapping
            .flags
            .intersects(ReservationNodeFlags::DONTFORK.union(ReservationNodeFlags::WIPEONFORK))
            && let Some(source) = mapping.host_backing
        {
            if scratch.custody.len() == scratch.custody.capacity() {
                capacity_refused = true;
                return;
            }
            scratch.custody.push(PortalForkCustody::HostBacking {
                handle: source.handle(),
                generation: source.generation(),
            });
        }
    })
    .map_err(|e| LoanedForkError::Prepare(e.into()))?;
    if capacity_refused {
        return Err(outgrown(MmError::NoMemory, fork_intent));
    }
    let parent_root = grant.ttbr0 & B::ADDRESS_MASK;
    copy_table::<B, _, _>(
        &LinuxForkPolicy,
        words,
        request,
        &mut scratch,
        carrick_core::mm::fork::ForkTableCursor {
            table: parent_root,
            level: 0,
            base: 0,
            child_offset: 0,
        },
    )
    .map_err(|error| outgrown(error.into(), fork_intent))?;
    if scratch
        .reads
        .iter()
        .any(|(pa, _)| request.child_tables.contains(*pa) || request.parent_tables.contains(*pa))
    {
        return Err(LoanedForkError::Prepare(MmError::Stale));
    }
    // A loaned fork keeps its loan: with the parent's editor and root
    // held, nothing else can move the parent, so once the census-sized
    // scratch and loaned arenas fit, the fork adopts the parent's current
    // generation and claims a fresh operation sequence. Refusals above
    // return without advancing the parent's sequence (#3079).
    if moved {
        let sequence = root
            .next_transfer_sequence()
            .map_err(|e| LoanedForkError::Prepare(e.into()))?;
        request = request.rebased(carrick_core_abi::PortalForkSnapshot {
            generation: root.generation(),
            sequence,
        });
    }
    let plan = PreparedOwnerFork::new(request, parent_root, scratch);
    if !publish {
        drop(child);
        drop(root);
        drop(child_editor);
        drop(editor);
        return Ok(ForkPrepareOutcome::Prepared(plan));
    }
    let child_incarnation = NonZeroU64::new(child.incarnation().raw())
        .ok_or(LoanedForkError::Prepare(MmError::Stale))?;
    let child_handle = unsafe {
        El1MmHandle::from_admitted_owner(portal.carrier, request.child_mm, child_incarnation)
    };
    let mmap_next = editor.mmap_next();
    let brk = root.brk_current();
    let inner = match plan.publish(words, root, child, child_handle) {
        Ok(inner) => inner,
        Err(error) => {
            let mm_err: MmError = error.into();
            if mm_err == MmError::ParentChanged && editor.mark_fork_intent(fork_intent) {
                crate::native_fork_refusal::record_fork_intent_mark();
            }
            return Err(LoanedForkError::Publish(mm_err));
        }
    };
    child_editor.set_mmap_next(mmap_next);
    child_editor.set_brk_current(brk);
    // Clear the fork intent under this publish hold so the editor guard's one
    // release clears both holder and intent and publishes `Editor` once (#3633).
    if let Some(claim) = fork_intent.take_claim() {
        editor.clear_fork_intent(claim);
    }
    drop(child_editor);
    drop(editor);
    Ok(ForkPrepareOutcome::Published(UnpublishedEl1Child { inner }))
}

pub trait NativeForkPortal<P: PinnedMetadataExtent, B: OwnerForkMmu = NativeForkMmu> {
    fn observe_fork_wait(
        &self,
        request: PortalForkRequest,
        cause: carrick_core_abi::PortalWaitCause,
        worker: u32,
    ) -> Result<Option<carrick_core_abi::PortalOwnerWait>, MmError>;
    fn census_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        words: &W,
        worker: u32,
    ) -> Result<ForkScratch, MmError>;
    /// `cow` is the carrier's COW grant pool: the parent's unsettled
    /// completions are contention for the fork (see the implementation).
    fn prepare_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        scratch: ForkScratch,
        words: &W,
        cow: &carrick_el1_abi::CowGrantPool,
        worker: u32,
    ) -> Result<PreparedOwnerFork<B>, MmError>;
    /// Rebase a loaned request if the parent moved during the stock crossing,
    /// prepare, and publish under the same held parent editor and root (#3079).
    /// Because no host crossing occurs between prepare and publish on the
    /// loaned path, holding the editor across both eliminates every sibling
    /// `ParentChanged` and `Wait` refusal between prepare and publish. Only a
    /// parent that outgrew the loan's arenas or scratch falls back, as
    /// [`LoanedForkError::Prepare`]`(`[`MmError::RebaseOutgrewLoan`]`)`.
    fn prepare_and_publish_loaned_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        scratch: ForkScratch,
        words: &W,
        cow: &carrick_el1_abi::CowGrantPool,
        worker: u32,
    ) -> Result<UnpublishedEl1Child<B>, LoanedForkError>;
    /// Same as [`Self::prepare_and_publish_loaned_fork`], carrying the fork's
    /// [`carrick_sched_core::ForkIntentSlot`] through editor admission,
    /// parent-change marking, and publish-hold clearing (#3633).
    fn prepare_and_publish_loaned_fork_with_intent<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        scratch: ForkScratch,
        words: &W,
        cow: &carrick_el1_abi::CowGrantPool,
        worker: u32,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<UnpublishedEl1Child<B>, LoanedForkError>;
    fn publish_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        plan: PreparedOwnerFork<B>,
        words: &W,
        worker: u32,
    ) -> Result<UnpublishedEl1Child<B>, MmError>;
    fn publish_fork_with_intent<W: LiveDescriptorWords + ?Sized>(
        &self,
        plan: PreparedOwnerFork<B>,
        words: &W,
        worker: u32,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<UnpublishedEl1Child<B>, MmError>;
}
impl<
    P: PinnedMetadataExtent,
    B: OwnerForkMmu,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    Context: EntryContext,
> NativeForkPortal<P, B> for CoreMmPortal<'_, P, Policy, Geometry, Venue, B, Context>
{
    /// First census the reachable graph with fixed recursion and a bounded
    /// temporary owner reservation observation. Allocate undo/table storage
    /// only after releasing editors and metadata, proportional to actual work.
    fn observe_fork_wait(
        &self,
        request: PortalForkRequest,
        cause: carrick_core_abi::PortalWaitCause,
        worker: u32,
    ) -> Result<Option<carrick_core_abi::PortalOwnerWait>, MmError> {
        let handle = self.admitted_handle(request.operation.mm, worker)?;
        if handle.incarnation() != request.operation.incarnation {
            return Err(MmError::Stale);
        }
        self.observe_wait(handle, cause)
    }
    fn census_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        words: &W,
        worker: u32,
    ) -> Result<ForkScratch, MmError> {
        let handle = self.admitted_handle(request.operation.mm, worker)?;
        if handle.incarnation() != request.operation.incarnation {
            return Err(MmError::Stale);
        }
        let capacity = self.fork_mapping_count_for(handle, worker)?;
        let mut mappings = Vec::new();
        mappings
            .try_reserve_exact(capacity)
            .map_err(|_| MmError::NoMemory)?;
        let pending = self.observe_wait(handle, carrick_core_abi::PortalWaitCause::PendingEdit)?;
        let editor = self.editor_for(handle, worker)?;
        let grant = editor.grant();
        let mut root = self.root_for(handle, worker)?;
        if root.incarnation().raw() != request.operation.incarnation.get() {
            return Err(MmError::Stale);
        }
        if root.generation() != request.parent_generation
            || root.operation_sequence() != request.operation.sequence.get()
        {
            return Err(MmError::ParentChanged);
        }
        if !root.fork_ready() {
            return Err(pending.map_or(MmError::Busy, MmError::Wait));
        }
        let mut full = false;
        root.observe_mappings(&mut |mapping| {
            if mappings.len() == mappings.capacity() {
                full = true;
            } else {
                mappings.push(mapping);
            }
        })?;
        if full {
            return Err(MmError::NoMemory);
        }
        drop(root);
        let mut count = ForkCensus {
            child: 0,
            parent: 0,
            live: 0,
            custody: mappings
                .iter()
                .filter(|m| {
                    m.host_backing.is_some()
                        && !m.flags.intersects(
                            ReservationNodeFlags::DONTFORK.union(ReservationNodeFlags::WIPEONFORK),
                        )
                })
                .count(),
        };
        census_table::<B, _, _>(
            &LinuxForkPolicy,
            words,
            &mappings,
            grant.ttbr0 & B::ADDRESS_MASK,
            0,
            0,
            &mut count,
        )?;
        drop(editor);
        ForkScratch::bounded(
            request,
            mappings.len(),
            count.child,
            count.parent,
            count.live,
            count.custody,
        )
        .map_err(Into::into)
    }
    fn prepare_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        scratch: ForkScratch,
        words: &W,
        cow: &carrick_el1_abi::CowGrantPool,
        worker: u32,
    ) -> Result<PreparedOwnerFork<B>, MmError> {
        let mut none = carrick_sched_core::ForkIntentSlot::none();
        match run_owner_fork_prepare(
            self,
            request,
            scratch,
            words,
            cow,
            worker,
            ForkSnapshotRule::Exact,
            false,
            &mut none,
        ) {
            Ok(ForkPrepareOutcome::Prepared(plan)) => Ok(plan),
            Ok(ForkPrepareOutcome::Published(_)) => Err(MmError::Invalid),
            Err(LoanedForkError::Prepare(e) | LoanedForkError::Publish(e)) => Err(e),
        }
    }
    fn prepare_and_publish_loaned_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        scratch: ForkScratch,
        words: &W,
        cow: &carrick_el1_abi::CowGrantPool,
        worker: u32,
    ) -> Result<UnpublishedEl1Child<B>, LoanedForkError> {
        let mut none = carrick_sched_core::ForkIntentSlot::none();
        self.prepare_and_publish_loaned_fork_with_intent(
            request, scratch, words, cow, worker, &mut none,
        )
    }
    fn prepare_and_publish_loaned_fork_with_intent<W: LiveDescriptorWords + ?Sized>(
        &self,
        request: PortalForkRequest,
        scratch: ForkScratch,
        words: &W,
        cow: &carrick_el1_abi::CowGrantPool,
        worker: u32,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<UnpublishedEl1Child<B>, LoanedForkError> {
        match run_owner_fork_prepare(
            self,
            request,
            scratch,
            words,
            cow,
            worker,
            ForkSnapshotRule::RebaseUnderEditor,
            true,
            fork_intent,
        ) {
            Ok(ForkPrepareOutcome::Published(child)) => Ok(child),
            Ok(ForkPrepareOutcome::Prepared(_)) => Err(LoanedForkError::Prepare(MmError::Invalid)),
            Err(e) => Err(e),
        }
    }
    /// Physical custody is acquired from `plan.custody()` with no owner lock.
    /// After that effect, this phase revalidates every live parent word before
    /// linking any new table, then clones only the owner's reservation tree.
    fn publish_fork<W: LiveDescriptorWords + ?Sized>(
        &self,
        plan: PreparedOwnerFork<B>,
        words: &W,
        worker: u32,
    ) -> Result<UnpublishedEl1Child<B>, MmError> {
        let mut none = carrick_sched_core::ForkIntentSlot::none();
        self.publish_fork_with_intent(plan, words, worker, &mut none)
    }
    fn publish_fork_with_intent<W: LiveDescriptorWords + ?Sized>(
        &self,
        plan: PreparedOwnerFork<B>,
        words: &W,
        worker: u32,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<UnpublishedEl1Child<B>, MmError> {
        let request = plan.request;
        let owner =
            carrick_sched_core::EditorHolder::from_worker(worker).ok_or(MmError::Invalid)?;
        let index = self
            .spaces
            .find(request.operation.mm.raw())
            .ok_or(MmError::Stale)?;
        // The fork gate (#3422): a selection of this MM bound into a parked
        // request's reply waits for the host's intake, so the parent must
        // not fork under it. Observed before the count is read: the reply's
        // exit lowers the count, then publishes `Selection`, so a fork that
        // finds the count nonzero enrols at this revision and is woken.
        let handle = self.admitted_handle(request.operation.mm, worker)?;
        if handle.incarnation() != request.operation.incarnation {
            return Err(MmError::Stale);
        }
        let selection = self.observe_wait(handle, carrick_core_abi::PortalWaitCause::Selection)?;
        let mut editor = self
            .editor_for_fork(handle, worker, fork_intent)
            .map_err(|refusal| {
                crate::native_fork_refusal::record_fork_editor_refusal(refusal);
                refusal.error
            })?;
        if self.spaces.bound_selections(index) != 0 {
            return Err(selection.map_or(MmError::Busy, MmError::Wait));
        }
        let child_index = self
            .spaces
            .find(request.child_mm.raw())
            .ok_or(MmError::Stale)?;
        let child_editor = self
            .space_access(worker)?
            .try_begin_closed_child_edit(child_index, request.child_mm.raw(), owner)
            .ok_or(MmError::Busy)?;
        if child_editor.grant().ttbr0 & B::ADDRESS_MASK != request.child_tables.base {
            return Err(MmError::Stale);
        }
        let root = self.root_for(handle, worker)?;
        let child = self.child_root(request.child_mm, worker)?;
        let child_incarnation = NonZeroU64::new(child.incarnation().raw()).ok_or(MmError::Stale)?;
        let child_handle = unsafe {
            El1MmHandle::from_admitted_owner(self.carrier, request.child_mm, child_incarnation)
        };
        let mmap_next = editor.mmap_next();
        let brk = root.brk_current();
        let inner = match plan.publish(words, root, child, child_handle) {
            Ok(inner) => inner,
            Err(error) => {
                let mm_err: MmError = error.into();
                if mm_err == MmError::ParentChanged && editor.mark_fork_intent(fork_intent) {
                    crate::native_fork_refusal::record_fork_intent_mark();
                }
                return Err(mm_err);
            }
        };
        child_editor.set_mmap_next(mmap_next);
        child_editor.set_brk_current(brk);
        if let Some(claim) = fork_intent.take_claim() {
            editor.clear_fork_intent(claim);
        }
        drop(child_editor);
        drop(editor);
        Ok(UnpublishedEl1Child { inner })
    }
}

pub use carrick_core::mm::fork::{
    ForkCensus, Policy, census_entry, census_table, copy_entry, copy_table, policy, rollback,
};

// Only publication words live in the code image; the per-slot locks and
// unpublished children belong to the existing mapped metadata heap.
#[cfg(any(test, target_os = "none"))]
mod runtime_storage {
    use super::UnpublishedEl1Child;
    #[cfg(target_os = "none")]
    use crate::rust_alloc::boxed::Box;
    use carrick_el1::lock::SpinLock;
    use core::sync::atomic::{AtomicPtr, Ordering};
    #[cfg(not(target_os = "none"))]
    use std::boxed::Box;

    type PendingForkSlot = SpinLock<Option<UnpublishedEl1Child>>;
    type PendingForkTable = [PendingForkSlot; carrick_el1_abi::EL1_STACK_SLOTS as usize];

    struct PendingForkStorage {
        table: AtomicPtr<PendingForkTable>,
        init_lock: SpinLock<()>,
    }

    impl PendingForkStorage {
        const fn new() -> Self {
            Self {
                table: AtomicPtr::new(core::ptr::null_mut()),
                init_lock: SpinLock::new(()),
            }
        }

        fn get(&'static self) -> &'static PendingForkTable {
            let mut table = self.table.load(Ordering::Acquire);
            if table.is_null() {
                table = self.initialize();
            }
            // SAFETY: initialize publishes only a fully initialized, leaked
            // table. Acquire pairs with publication; slot locks own mutations.
            unsafe { &*table }
        }

        #[inline(never)]
        fn initialize(&'static self) -> *mut PendingForkTable {
            // A same-CPU interrupt must not wait on its own initializer.
            let _guard = self.init_lock.lock_irqsave();
            let mut table = self.table.load(Ordering::Acquire);
            if table.is_null() {
                let mut storage = Box::<PendingForkTable>::new_uninit();
                let slots = storage.as_mut_ptr().cast::<PendingForkSlot>();
                for slot in 0..carrick_el1_abi::EL1_STACK_SLOTS as usize {
                    // SAFETY: write each aligned slot directly in its final
                    // heap allocation, never materializing the array on stack.
                    unsafe { slots.add(slot).write(SpinLock::new(None)) };
                }
                // SAFETY: every element was initialized above. The table is
                // retained for the image lifetime, just like the old static.
                table = Box::into_raw(unsafe { storage.assume_init() });
                self.table.store(table, Ordering::Release);
            }
            table
        }
    }

    static PENDING_FORKS: PendingForkStorage = PendingForkStorage::new();

    #[cfg(target_os = "none")]
    pub(super) fn pending_forks() -> &'static PendingForkTable {
        PENDING_FORKS.get()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn pending_fork_image_storage_fits_one_page() {
            assert!(core::mem::size_of_val(&PENDING_FORKS) <= 4096);
        }

        #[test]
        fn concurrent_initialization_retains_one_table_and_slot_locks() {
            let storage = Box::leak(Box::new(PendingForkStorage::new()));
            let storage: &'static PendingForkStorage = storage;
            let tables = std::thread::scope(|scope| {
                let peers: Vec<_> = (0..8).map(|_| scope.spawn(|| storage.get())).collect();
                peers
                    .into_iter()
                    .map(|peer| peer.join().unwrap())
                    .collect::<Vec<_>>()
            });
            let table = tables[0];
            assert_eq!(table.len(), carrick_el1_abi::EL1_STACK_SLOTS as usize);
            for peer in tables {
                assert!(core::ptr::eq(table, peer));
            }
            for slot in table {
                assert!(slot.try_lock().unwrap().is_none());
            }
            let held = table[0].lock();
            assert!(core::ptr::eq(table, storage.get()));
            assert!(storage.get()[0].try_lock().is_none());
            assert!(storage.get()[1].try_lock().is_some());
            drop(held);
            assert!(storage.get()[0].try_lock().is_some());
        }
    }
}

#[cfg(target_os = "none")]
use runtime_storage::pending_forks;

/// Complete runtime-table bring-up before routing any ARM EL1 entry. Repeated
/// entries perform only an acquire load, retaining live unpublished children.
#[cfg(target_os = "none")]
pub fn initialize_pending_forks() {
    let _ = pending_forks();
}

/// Production service runs on the carrier maintenance root. The owner drops
/// both root/editor guards before requesting physical custody. Its unpublished
/// child capsule remains owned in EL1 until the separately scheduled FINISH.
#[cfg(target_os = "none")]
pub(crate) fn authenticate_pending_parent_write(
    slot: usize,
    handle: El1MmHandle,
    sequence: NonZeroU64,
) -> Result<(), MmError> {
    let pending = pending_forks().get(slot).ok_or(MmError::Invalid)?.lock();
    let child = pending.as_ref().ok_or(MmError::Stale)?;
    let operation = child.completion.request.operation;
    if operation.carrier != handle.carrier()
        || operation.mm != handle.mm()
        || operation.incarnation != handle.incarnation()
        || operation.sequence != sequence
    {
        return Err(MmError::Stale);
    }
    Ok(())
}
#[cfg(target_os = "none")]
pub(crate) fn reconcile_pending_parent_write<W: LiveDescriptorWords + ?Sized>(
    slot: usize,
    handle: El1MmHandle,
    sequence: NonZeroU64,
    completion: carrick_el1_abi::CowGrantCompletion,
    words: &W,
) -> Result<(), MmError> {
    authenticate_pending_parent_write(slot, handle, sequence)?;
    let mut pending = pending_forks().get(slot).ok_or(MmError::Invalid)?.lock();
    let child = pending.as_mut().ok_or(MmError::Stale)?;
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    let _ = words;
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    let fork_words = {
        let request = child.completion.request;
        // SAFETY: this COW completion still owns the exact parent editor;
        // the detached fork retains both physical table arenas through FINISH.
        unsafe {
            carrick_el1::isa::x86::ForkDescriptorWords::checked(
                child.parent_root,
                request.child_tables,
                request.parent_tables,
            )
        }
        .map_err(|_| MmError::Stale)?
    };
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    let words = &fork_words;
    child
        .reconcile_parent_write(words, completion)
        .map_err(Into::into)
}

#[cfg(any(test, target_os = "none"))]
pub(super) fn serve_fork_slot(
    frame: &mut carrick_el1_abi::TrapFrame,
    slot: &carrick_el1_abi::PortalForkSlot,
    run: impl FnOnce(
        &mut carrick_el1_abi::TrapFrame,
        &carrick_el1_abi::PortalForkService<'_>,
    ) -> Result<PortalForkCompletion, MmError>,
) {
    frame.x[1] = 0; // Slot claim.
    let Some(service) = slot.claim() else {
        frame.x[0] = 16;
        return;
    };
    match run(frame, &service).and_then(|completion| {
        frame.x[1] = 8; // Detached receipt publication.
        service.publish_detached(completion).ok_or(MmError::Stale)
    }) {
        Ok(()) => {
            frame.x[0] = 0;
        }
        Err(MmError::Wait(wait)) if service.complete_wait(wait) => frame.x[0] = 0,
        Err(error) => {
            // A wait for a foreign parent is a stale owner receipt.
            let error = if matches!(error, MmError::Wait(_)) {
                MmError::Stale
            } else {
                error
            };
            let errno = error.errno();
            service.complete(errno);
            frame.x[0] = u64::from(errno);
        }
    }
}

#[cfg(any(test, target_os = "none"))]
#[inline(never)]
pub(super) fn publish_fork_service<P: PinnedMetadataExtent, B: OwnerForkMmu>(
    frame: &mut carrick_el1_abi::TrapFrame,
    service: &carrick_el1_abi::PortalForkService<'_>,
    portal: &impl NativeForkPortal<P, B>,
    words: &impl LiveDescriptorWords,
    mut cross: impl FnMut(),
) -> Result<UnpublishedEl1Child<B>, MmError> {
    let request = service.request();
    frame.x[1] = 4; // Reachable graph census.
    let scratch = portal.census_fork(request, words, frame.slot as u32)?;
    frame.x[1] = 5; // Owner fork preparation.
    let plan = portal.prepare_fork(
        request,
        scratch,
        words,
        carrier_cow_pool()?,
        frame.slot as u32,
    )?;
    frame.x[1] = 6; // Exact physical custody.
    for (index, custody) in plan.custody().iter().copied().enumerate() {
        if !service.retain(index as u64, custody, &mut cross) {
            return Err(MmError::Stale);
        }
    }
    frame.x[1] = 7; // Parent and closed child publication.
    portal.publish_fork(plan, words, frame.slot as u32)
}

#[cfg(any(test, target_os = "none"))]
#[inline(never)]
pub(super) fn check_fork_admission<P: PinnedMetadataExtent, B: OwnerForkMmu>(
    frame: &mut carrick_el1_abi::TrapFrame,
    slots: &carrick_el1_abi::MmPortalSlots,
    portal: &impl NativeForkPortal<P, B>,
    zone: &carrick_el1_abi::ZoneTables,
    request: PortalForkRequest,
    pending_slot_occupied: impl FnOnce() -> Option<bool>,
) -> Result<carrick_sched_core::spaces::SpaceGrant, MmError> {
    frame.x[1] = 1; // Exact operation and outstanding work.
    if slots.carrier() != Some(request.operation.carrier) {
        return Err(MmError::Stale);
    }
    let transfer = portal.observe_fork_wait(
        request,
        carrick_core_abi::PortalWaitCause::Transfer,
        frame.slot as u32,
    )?;
    if slots.has_outstanding_transfer(request.operation.mm) {
        return Err(transfer.map_or(MmError::Busy, MmError::Wait));
    }
    let pending_wait = portal.observe_fork_wait(
        request,
        carrick_core_abi::PortalWaitCause::PendingEdit,
        frame.slot as u32,
    )?;
    let pending_occupied = pending_slot_occupied().ok_or(MmError::Invalid)?;
    if pending_occupied {
        return Err(pending_wait.map_or(MmError::Busy, MmError::Wait));
    }
    frame.x[1] = 2; // Parent space and grant.
    let gate = portal.observe_fork_wait(
        request,
        carrick_core_abi::PortalWaitCause::Gate,
        frame.slot as u32,
    )?;
    let index = zone
        .spaces
        .find(request.operation.mm.raw())
        .ok_or(MmError::Stale)?;
    zone.spaces
        .grant(index, request.operation.mm.raw())
        .ok_or_else(|| gate.map_or(MmError::Busy, MmError::Wait))
}

#[cfg(target_os = "none")]
pub fn serve_fork_hw(frame: &mut carrick_el1_abi::TrapFrame) {
    #[cfg(target_arch = "aarch64")]
    use carrick_mmu_core::aarch64::descriptor_txn::{CallerInvalidatesAsid, PrimaryTableWords};
    let slots =
        unsafe { &*(carrick_el1_abi::EL1_MM_PORTAL_BASE as *const carrick_el1_abi::MmPortalSlots) };
    let Some(slot) = slots.fork(frame.slot as usize) else {
        frame.x[1] = 0; // Slot claim.
        frame.x[0] = 22;
        return;
    };
    serve_fork_slot(frame, slot, |frame, service| {
        let request = service.request();
        let zone =
            unsafe { &*(carrick_el1_abi::EL1_ZONE_BASE as *const carrick_el1_abi::ZoneTables) };
        let portal = MmPortal::<super::production::GuestMetadataPin> {
            backend: core::marker::PhantomData,
            carrier: request.operation.carrier,
            roots: carrick_el1::memory::reservations::shared_guest(),
            spaces: &zone.spaces,
            nodes: None,
            zone: Some(zone),
        };
        let pending = pending_forks()
            .get(frame.slot as usize)
            .ok_or(MmError::Invalid)?;
        let grant = check_fork_admission(frame, slots, &portal, zone, request, || {
            Some(pending.lock().is_some())
        })?;
        frame.x[1] = 3; // Physical table pool and live word access.
        frame.x[3] = grant.ttbr0; // Failure-only host diagnostic.
        #[cfg(target_arch = "aarch64")]
        let pool = carrick_el1_abi::stage1_table_pool_window();
        #[cfg(target_arch = "aarch64")]
        let primary = fork_table_window(request, grant.ttbr0).map_err(|check| {
            frame.x[2] = check;
            MmError::Invalid
        })?;
        #[cfg(target_arch = "aarch64")]
        let maintenance = CallerInvalidatesAsid;
        #[cfg(target_arch = "aarch64")]
        let words = unsafe {
            PrimaryTableWords::new(
                primary.words,
                primary.physical_base,
                primary.byte_len,
                &maintenance,
            )
            .and_then(|words| words.with_window(pool))
        }
        .map_err(|_| MmError::Core)?;
        #[cfg(target_arch = "x86_64")]
        let words = {
            // SAFETY: the carrier retains the single upper direct window and
            // both granted arenas through the exact owner fork settlement.
            unsafe {
                carrick_el1::isa::x86::ForkDescriptorWords::checked(
                    grant.ttbr0,
                    request.child_tables,
                    request.parent_tables,
                )
            }
            .map_err(|_| MmError::Stale)?
        };
        let child = publish_fork_service(
            frame,
            service,
            &portal,
            &words,
            super::production::yield_host_effect,
        )?;
        #[cfg(target_arch = "aarch64")]
        crate::sched::ThreadCpu::invalidate_asid(&mut crate::sched::HardwareCpu, grant.ttbr0);
        #[cfg(target_arch = "x86_64")]
        if !words.drain_succeeded()
            || carrick_el1::isa::x86::portal_invalidate_root(grant.ttbr0).is_err()
        {
            carrick_el1::isa::x86::fatal_entry_binding();
        }
        let completion = child.completion();
        *pending.lock() = Some(child);
        Ok(completion)
    });
}

#[cfg(target_os = "none")]
pub fn finish_fork_hw(frame: &mut carrick_el1_abi::TrapFrame) {
    #[cfg(target_arch = "aarch64")]
    use carrick_mmu_core::aarch64::descriptor_txn::{CallerInvalidatesAsid, PrimaryTableWords};
    let result = (|| -> Result<(), MmError> {
        let slots = unsafe {
            &*(carrick_el1_abi::EL1_MM_PORTAL_BASE as *const carrick_el1_abi::MmPortalSlots)
        };
        let slot = slots.fork(frame.slot as usize).ok_or(MmError::Invalid)?;
        let (request, commit) = slot.finish_request().ok_or(MmError::Stale)?;
        if slots.carrier() != Some(request.operation.carrier) {
            return Err(MmError::Stale);
        }
        let pending = pending_forks()
            .get(frame.slot as usize)
            .ok_or(MmError::Invalid)?;
        let mut child = pending.lock().take().ok_or(MmError::Stale)?;
        if child.completion().request != request {
            *pending.lock() = Some(child);
            return Err(MmError::Stale);
        }
        let zone =
            unsafe { &*(carrick_el1_abi::EL1_ZONE_BASE as *const carrick_el1_abi::ZoneTables) };
        let portal = MmPortal::<super::production::GuestMetadataPin> {
            backend: core::marker::PhantomData,
            carrier: request.operation.carrier,
            roots: carrick_el1::memory::reservations::shared_guest(),
            spaces: &zone.spaces,
            nodes: None,
            zone: Some(zone),
        };
        let settlement = if commit {
            child.commit(&portal, frame.slot as u32).map(|_| ())
        } else {
            #[cfg(target_arch = "aarch64")]
            let maintenance = CallerInvalidatesAsid;
            let base = child.parent_root;
            #[cfg(target_arch = "aarch64")]
            let words = unsafe {
                PrimaryTableWords::new(
                    base as *mut core::sync::atomic::AtomicU64,
                    base,
                    4096,
                    &maintenance,
                )
                .and_then(|words| words.with_window(carrick_el1_abi::stage1_table_pool_window()))
            }
            .map_err(|_| MmError::Core);
            #[cfg(target_arch = "x86_64")]
            let words = {
                // SAFETY: the detached child retains both granted table
                // arenas, while FINISH owns the exact parent/child editors.
                unsafe {
                    carrick_el1::isa::x86::ForkDescriptorWords::checked(
                        base,
                        request.child_tables,
                        request.parent_tables,
                    )
                }
                .map_err(|_| MmError::Stale)
            };
            words.and_then(|words| {
                child.abort(&portal, &words, frame.slot as u32)?;
                #[cfg(target_arch = "x86_64")]
                if !words.drain_succeeded() {
                    carrick_el1::isa::x86::fatal_entry_binding();
                }
                Ok(())
            })
        };
        if let Err(error) = settlement {
            *pending.lock() = Some(child);
            return Err(error);
        }
        if !commit
            && let Some(index) = zone.spaces.find(request.operation.mm.raw())
            && let Some(grant) = zone.spaces.grant(index, request.operation.mm.raw())
        {
            #[cfg(target_arch = "aarch64")]
            crate::sched::ThreadCpu::invalidate_asid(&mut crate::sched::HardwareCpu, grant.ttbr0);
            #[cfg(target_arch = "x86_64")]
            if carrick_el1::isa::x86::portal_invalidate_root(grant.ttbr0).is_err() {
                carrick_el1::isa::x86::fatal_entry_binding();
            }
        }
        if !slot.complete_finish_receipt(child.completion()) {
            return Err(MmError::Stale);
        }
        Ok(())
    })();
    frame.x[0] = result.err().map_or(0, |error| u64::from(error.errno()));
}
