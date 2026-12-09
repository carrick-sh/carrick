//! Resident private-anonymous memory operations served inside guest EL1.

pub mod reservations;

use carrick_core::mm::reservation::{AnonymousHintVenue, ReservationGeometry};
use carrick_core_abi::service::ServiceOrigin;
use carrick_el1_abi::CurrentTask;
#[cfg(test)]
use carrick_el1_abi::TrapFrame;

mod call;
pub use call::{AnonymousCall, AnonymousCallView};
use carrick_mmu_core::aarch64::{
    GuestPermissionCeiling, GuestPermissionEdit, GuestPermissionEditError, GuestRetirementError,
};
use carrick_personality_linux::mm::LinuxReservationPolicy;
#[cfg(test)]
use carrick_sched_core::AddressSpaces;
use carrick_sched_core::spaces::notification::{SpaceAccess, SpaceWaitCause};
use core::num::NonZeroU64;
use core::sync::atomic::Ordering;

/// Execute the x86 anonymous editor's descriptor transaction on authenticated
/// live words. The caller retains exact-MM exclusion and validates the root.
/// Invalidation uses the supplied words' existing invalidate_range hook;
/// migration of InitialWords to ServedTable/StagedInvalidation is #681 slice 5
/// (<https://github.com/carrick-sh/carrick/issues/681>), still outstanding.
pub fn edit_x86_anonymous(
    words: &impl carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords,
    root: carrick_guest_arch::RootGpa,
    mm: NonZeroU64,
    generation: &AnonymousEditGeneration,
    range: carrick_guest_arch::UserRange,
    operation: carrick_guest_arch::EditOperation,
) -> Result<
    carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome,
    carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
> {
    use carrick_guest_arch::{EditIntent, EditOwner};
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
    use carrick_mmu_core::x86::descriptor_txn::{
        DescriptorTxn, InlineJournal, execute_descriptor_txn,
    };
    // SAFETY: caller holds the exact-MM editor and supplies its bound generation.
    let owner = unsafe { EditOwner::issue(root, mm, generation.nonzero()) };
    let intent =
        EditIntent::checked(owner, range, operation, &[]).ok_or(DescriptorRefusal::BadRange)?;
    let txn = DescriptorTxn::from_intent(&intent)?;
    Ok(execute_descriptor_txn(words, &txn, root, &mut InlineJournal::new()).outcome)
}

/// Unlink the shared file window leaves of `range` on x86 (#1338): a window
/// page is the file's own page behind a carrier slot kept for the run, so
/// the leaf is cleared, never retired into a private lease. The descriptor
/// step refuses a `PRIVATE` terminal, so this never drops private custody.
/// The caller classified the range as [`RangeBacking::Window`] under the
/// same exact-MM editor and journals it as an owed return, whose settlement
/// drops the carrier's alias edges for the span.
pub fn unmap_x86_window(
    words: &impl carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords,
    root: carrick_guest_arch::RootGpa,
    mm: NonZeroU64,
    generation: &AnonymousEditGeneration,
    range: carrick_guest_arch::UserRange,
) -> carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome {
    use carrick_mmu_core::x86::descriptor_txn::{
        DescriptorOp, DescriptorTxn, DescriptorTxnId, InlineJournal, PageSpan,
        execute_descriptor_txn,
    };
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: mm,
            generation: generation.nonzero(),
        },
        root,
        op: DescriptorOp::UnmapWindow(PageSpan::new(range.start().raw(), range.len().raw())),
        tables: &[],
    };
    execute_descriptor_txn(words, &txn, root, &mut InlineJournal::new()).outcome
}

/// Change the access of the shared file window leaves of `range` on x86
/// (mprotect(2), #1338): host-mapped leaves only, holes skipped (a lazy
/// window page faults in under the node's new protection). The caller
/// classified the range as [`RangeBacking::Window`] under the same exact-MM
/// editor and checked the mapping's ceiling. x86 has no present
/// inaccessible user leaf, so `PROT_NONE` is refused like the private
/// `Protect`'s.
pub fn protect_x86_window(
    words: &impl carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords,
    root: carrick_guest_arch::RootGpa,
    mm: NonZeroU64,
    generation: &AnonymousEditGeneration,
    range: carrick_guest_arch::UserRange,
    edit: &GuestPermissionEdit,
) -> carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome {
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
    use carrick_mmu_core::x86::descriptor_txn::{
        DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, InlineJournal, PageSpan,
        Permissions, execute_descriptor_txn,
    };
    if !edit.readable {
        return DescriptorOutcome::Refused(DescriptorRefusal::BadEncoding);
    }
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: mm,
            generation: generation.nonzero(),
        },
        root,
        op: DescriptorOp::ProtectWindow {
            span: PageSpan::new(range.start().raw(), range.len().raw()),
            permissions: Permissions {
                writable: edit.writable,
                executable: edit.executable,
                user: true,
            },
        },
        tables: &[],
    };
    execute_descriptor_txn(words, &txn, root, &mut InlineJournal::new()).outcome
}

const SYS_BRK: u64 = 214;
const SYS_MUNMAP: u64 = 215;
const SYS_MREMAP: u64 = 216;
const SYS_MMAP: u64 = 222;
const SYS_MPROTECT: u64 = 226;
const SYS_MADVISE: u64 = carrick_personality_linux::crossing::nr::MADVISE.raw();
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
#[cfg(test)]
const MAP_GROWSDOWN: u64 = 0x0100;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_POPULATE: u64 = 0x8000;
const MAP_STACK: u64 = 0x20000;
const MAP_FIXED_NOREPLACE: u64 = 0x100000;

// MAP_STACK, MAP_DENYWRITE and MAP_EXECUTABLE do not affect anonymous
// ownership. MAP_NORESERVE changes swap reservation and leaves backing lazy.
const DELEGATED_MMAP_FLAGS: u64 = MAP_PRIVATE
    | MAP_ANONYMOUS
    | MAP_FIXED
    | MAP_FIXED_NOREPLACE
    | MAP_STACK
    | MAP_NORESERVE
    | 0x0800 // MAP_DENYWRITE
    | 0x1000; // MAP_EXECUTABLE

/// Where an `mmap(2)` call's pages come from, decided once from its flags
/// (#3176). A private anonymous mapping is ring-owned zero fill; a file
/// mapping and a `MAP_SHARED|MAP_ANONYMOUS` mapping both map a host object
/// (the file, or the fresh shared object its venue creates), so both are
/// window sources that wait on the reservation root exactly alike.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MmapSource {
    /// `MAP_ANONYMOUS` without `MAP_SHARED`: no host object.
    Anonymous,
    /// `MAP_SHARED|MAP_ANONYMOUS`: a fresh shared object mapped from its
    /// first page; mmap(2) ignores the call's offset for it.
    SharedAnonymous,
    /// A descriptor's file at the call's offset.
    File,
}

impl MmapSource {
    fn of(flags: u64) -> Self {
        match flags & (MAP_ANONYMOUS | MAP_PRIVATE | MAP_SHARED) {
            sharing if sharing == MAP_ANONYMOUS | MAP_SHARED => Self::SharedAnonymous,
            sharing if sharing & MAP_ANONYMOUS != 0 => Self::Anonymous,
            _ => Self::File,
        }
    }

    /// Whether the call maps a host object, so a parked reprobe (which
    /// carries no source) must read the root as a file mapping's would.
    fn maps_host_object(self) -> bool {
        !matches!(self, Self::Anonymous)
    }

    /// The source offset of the call's first page.
    fn offset(self, args: [u64; 6]) -> u64 {
        match self {
            Self::File => args[5],
            Self::Anonymous | Self::SharedAnonymous => 0,
        }
    }
}

fn private_anonymous_mmap(flags: u64) -> bool {
    flags & (MAP_ANONYMOUS | MAP_PRIVATE | MAP_SHARED) == MAP_ANONYMOUS | MAP_PRIVATE
        && flags & !DELEGATED_MMAP_FLAGS == 0
}

/// An admitted ring child can complete a non-fixed anonymous reservation
/// before publishing unrelated completion work from its previous entry.
pub fn may_complete_advisory_mmap_before_work(flags: u64, protection: u64) -> bool {
    private_anonymous_mmap(flags)
        && flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) == 0
        && matches!(
            MmapProtectionRoute::decode(protection),
            MmapProtectionRoute::Reservation(_)
        )
}

fn delegated_file_mmap_sharing(
    window: bool,
    prot_raw: u64,
    flags: u64,
) -> Option<carrick_el1_abi::FileMapSharing> {
    use carrick_el1_abi::FileMapSharing;
    let sharing = match (window, flags & (MAP_ANONYMOUS | MAP_PRIVATE | MAP_SHARED)) {
        (false, MAP_PRIVATE) => FileMapSharing::Private,
        // The venue copies a source for a shared mapping only
        // when it asks for no write on a read-only description.
        (false, MAP_SHARED) if prot_raw & PROT_WRITE == 0 => FileMapSharing::SharedReadOnly,
        // A window maps the file's own pages, so the mapping may
        // store now or after an `mprotect` (#1338).
        (true, MAP_SHARED) => FileMapSharing::Shared,
        // A shared anonymous mapping is a window onto the fresh object its
        // venue created for this call (#3176): the same shared pages.
        (true, sharing) if sharing == MAP_SHARED | MAP_ANONYMOUS => FileMapSharing::Shared,
        _ => return None,
    };
    // MAP_POPULATE only prefaults (mmap(2)): a window page is the
    // file's page whenever it is touched, so a lazy window is
    // the same mapping. A copied source keeps the byte snapshot
    // a prefault would take at map time, so it leaves the ring.
    let populate = match sharing {
        FileMapSharing::Shared => MAP_POPULATE,
        _ => 0,
    };
    (flags & !(DELEGATED_MMAP_FLAGS | MAP_SHARED | populate) == 0).then_some(sharing)
}

fn mmap_placement(args: [u64; 6]) -> reservations::Placement {
    let flags = args[3];
    if flags & MAP_FIXED_NOREPLACE != 0 {
        reservations::Placement::NoReplace(args[0])
    } else if flags & MAP_FIXED != 0 {
        reservations::Placement::Fixed(args[0])
    } else if args[0] == 0 {
        reservations::Placement::Anywhere
    } else {
        reservations::Placement::Hint(args[0])
    }
}

/// Preflight reservation placement and offset invariants for a delegated file
/// `mmap` before forwarding to the host (which reserves carrier window slots for
/// `MapShared`), so `MAP_FIXED_NOREPLACE` over an occupied VA answers `-EEXIST`
/// and invalid lengths/offsets answer `-EINVAL` before window-slot exhaustion
/// Outcome of preflighting a delegated file `mmap(2)` against the reservation
/// root before staging a host source or consuming carrier window slots
/// (#2975 r30 P0 #2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileMmapPreflight {
    Proceed,
    Return(i64),
    Park(SpaceWaitCause),
    Settle,
}

fn check_file_mmap_root<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
    args: [u64; 6],
    model: &mut ReservationModel<'_, G, C>,
) -> FileMmapPreflight {
    if !model.is_admitted() {
        return FileMmapPreflight::Proceed;
    }
    if model.pending().is_some() || model.fork_pending() {
        return FileMmapPreflight::Park(SpaceWaitCause::PendingEdit);
    }
    let range = match model.place(mmap_placement(args), args[1]) {
        Ok(range) => range,
        Err(reservations::Refusal::Collision) => return FileMmapPreflight::Return(-17),
        Err(reservations::Refusal::Invalid) => return FileMmapPreflight::Return(-EINVAL),
        Err(reservations::Refusal::Hole | reservations::Refusal::Limit) => {
            return FileMmapPreflight::Return(-ENOMEM);
        }
        Err(reservations::Refusal::Busy) => {
            return FileMmapPreflight::Park(
                busy_root_cause(model).unwrap_or(SpaceWaitCause::Reservations),
            );
        }
        Err(reservations::Refusal::PreparedConflict) => {
            return FileMmapPreflight::Park(SpaceWaitCause::PreparedOverlap);
        }
        Err(
            reservations::Refusal::ForeignMapping
            | reservations::Refusal::Stale
            | reservations::Refusal::MetadataRequired,
        ) => return FileMmapPreflight::Proceed,
    };
    if model.has_prepared_conflict(range) {
        return FileMmapPreflight::Park(SpaceWaitCause::PreparedOverlap);
    }
    if model.has_owed_return_within(range) {
        return match busy_root_cause(model) {
            Some(cause) => FileMmapPreflight::Park(cause),
            None => FileMmapPreflight::Settle,
        };
    }
    FileMmapPreflight::Proceed
}

/// Preflight a delegated file `mmap(2)` against reservation placement, pending
/// edits, prepared overlaps, owed returns, and lock contention before staging
/// a host source or claiming carrier window slots (#2975 P0 #3, r30/r31 P0 #2).
#[inline(never)]
pub fn preflight_file_mmap<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
    frame: &(impl AnonymousCallView + ?Sized),
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    window: bool,
) -> FileMmapPreflight {
    let nr = frame.canonical().raw();
    if nr != SYS_MMAP {
        return FileMmapPreflight::Proceed;
    }
    let args = frame.arguments();
    if delegated_file_mmap_sharing(window, args[2], args[3]).is_none() {
        return FileMmapPreflight::Proceed;
    }
    if !matches!(
        MmapProtectionRoute::decode(args[2]),
        MmapProtectionRoute::Reservation(_)
    ) {
        return FileMmapPreflight::Proceed;
    }
    let offset = MmapSource::of(args[3]).offset(args);
    if !offset.is_multiple_of(PAGE_SIZE) || offset.checked_add(args[1]).is_none() {
        return FileMmapPreflight::Return(-EINVAL);
    }
    let Some((mm, index)) = delegated_anonymous_root(nr, current, spaces, table) else {
        return FileMmapPreflight::Proceed;
    };
    let slot = frame.slot().map_or(u32::MAX, |slot| slot.index() as u32);
    let mut model = match table.lock_in(spaces, index.index(), mm, slot) {
        Ok(model) => model,
        Err(reservations::Refusal::Busy) => {
            return FileMmapPreflight::Park(SpaceWaitCause::Reservations);
        }
        Err(_) => return FileMmapPreflight::Proceed,
    };
    check_file_mmap_root(args, &mut model)
}

const EINVAL: i64 = 22;
const EACCES: i64 = 13;
const ENOMEM: i64 = 12;
const PAGE_SIZE: u64 = 4096;
type ReservationModel<'a, G, C> =
    carrick_core::mm::reservation::Reservations<'a, LinuxReservationPolicy, G, C>;

/// Keep mmap protection outside EL1's vocabulary on the host decode route.
/// The memflagmatrix oracle records ignored bits; mprotect is separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MmapProtectionRoute {
    Reservation(carrick_el1_abi::ReservationProtection),
    HostUnrepresentedBits,
}

impl MmapProtectionRoute {
    fn decode(bits: u64) -> Self {
        if let Some(protection) = carrick_el1_abi::ReservationProtection::from_bits(bits) {
            Self::Reservation(protection)
        } else {
            Self::HostUnrepresentedBits
        }
    }
}

/// Decision before T2's descriptor/backing service. `Work` retains the exact
/// originating frame identity; it must survive the host boundary as an owned
/// continuation, never as a request to replay the Linux syscall.
pub enum ReservationDisposition {
    Forward,
    /// Admission/capacity service; never replay on a second VMA authority.
    Unavailable(reservations::Refusal),
    Return(i64),
    Work(PendingReservationSyscall),
    /// A same-page `brk`, decided and not committed (#3225). The caller
    /// serving the call commits it with `commit_policy` under the guard
    /// that decided it, and answers its result; a reprobe drops it, so a
    /// decision changes nothing.
    Policy(reservations::PolicyChange),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ReservationOrigin {
    task: carrick_el1_abi::El1TaskId,
    serial: NonZeroU64,
    mm: carrick_el1_abi::ReservationMm,
}
impl ReservationOrigin {
    fn capture(current: &CurrentTask) -> Option<Self> {
        let raw = current.execution.task.load(Ordering::Acquire);
        let tid = i32::try_from(raw).ok().filter(|tid| *tid > 0)?;
        Some(Self {
            task: carrick_el1_abi::El1TaskId::from_linux_tid(tid),
            serial: NonZeroU64::new(current.mm.thread_generation.load(Ordering::Acquire))?,
            mm: carrick_el1_abi::ReservationMm::new(current.mm.key.load(Ordering::Acquire))?,
        })
    }
}

pub struct PendingReservationSyscall {
    request: carrick_el1_abi::ReservationRequest,
    origin: ReservationOrigin,
    elr: u64,
    syscall: u64,
    args: [u64; 6],
}
impl PendingReservationSyscall {
    pub fn request(&self) -> carrick_el1_abi::ReservationRequest {
        self.request
    }
    /// Complete exactly once, on the saved originating frame after T2 completed
    /// descriptors and authenticated backing. Failed authentication keeps the
    /// pending proposal intact so its owner can explicitly refuse/settle it.
    pub fn complete<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &mut self,
        frame: &mut (impl AnonymousCallView + ?Sized),
        current: &CurrentTask,
        model: &mut ReservationModel<'_, G, C>,
        completion: carrick_el1_abi::ReservationCompletion,
    ) -> Result<(), reservations::Refusal> {
        self.complete_as(frame, current, model, completion, None)
    }
    /// [`Self::complete`] for a retirement whose stage-1 terminals the guest
    /// venue retired: the root commits and journals the range as an owed
    /// return ([`reservations::Reservations::complete_deferring_return`]);
    /// its frames stay unreusable until the host's inventory receipt.
    pub fn complete_deferring_return<
        G: ReservationGeometry,
        C: Copy + Send + Sync + zerocopy::FromZeros,
    >(
        &mut self,
        frame: &mut (impl AnonymousCallView + ?Sized),
        current: &CurrentTask,
        model: &mut ReservationModel<'_, G, C>,
        completion: carrick_el1_abi::ReservationCompletion,
        slot: reservations::ReturnSlot,
    ) -> Result<(), reservations::Refusal> {
        self.complete_as(frame, current, model, completion, Some(slot))
    }
    fn complete_as<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &mut self,
        frame: &mut (impl AnonymousCallView + ?Sized),
        current: &CurrentTask,
        model: &mut ReservationModel<'_, G, C>,
        completion: carrick_el1_abi::ReservationCompletion,
        owed_return: Option<reservations::ReturnSlot>,
    ) -> Result<(), reservations::Refusal> {
        if !self.owns_frame(frame, current) || !completion.authenticates(self.request) {
            if let Some(slot) = owed_return {
                model.release_return(slot);
            }
            return Err(reservations::Refusal::Stale);
        }
        let result = match owed_return {
            Some(slot) => model.complete_deferring_return(completion, slot)?,
            None => model.complete(completion)?,
        };
        frame.set_result(carrick_guest_arch::NativeReturnWord(result));
        Ok(())
    }
    fn owns_frame(&self, frame: &(impl AnonymousCallView + ?Sized), current: &CurrentTask) -> bool {
        ReservationOrigin::capture(current) == Some(self.origin)
            && frame.return_address().raw() == self.elr
            && frame.canonical().raw() == self.syscall
            && frame.arguments() == self.args
    }
    /// Finish a clean backing/descriptor refusal on the originating thread.
    /// The service must roll back before invoking this method.
    pub fn refuse<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &mut self,
        frame: &mut (impl AnonymousCallView + ?Sized),
        current: &CurrentTask,
        model: &mut ReservationModel<'_, G, C>,
    ) -> Result<(), reservations::Refusal> {
        if !self.owns_frame(frame, current) {
            return Err(reservations::Refusal::Stale);
        }
        model.refuse(self.request)?;
        frame.set_result(carrick_guest_arch::NativeReturnWord(
            if self.syscall == SYS_BRK {
                model.brk_current()
            } else {
                (-ENOMEM) as u64
            },
        ));
        Ok(())
    }
    /// Cancel after service rollback when the originating thread is gone.
    /// Cancellation delivers no syscall result and increments no served count.
    pub fn cancel<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
        self,
        model: &mut ReservationModel<'_, G, C>,
    ) -> Result<(), reservations::Refusal> {
        model.refuse(self.request)
    }
}

/// The Linux decoder used by both host and guest adapters. Caller owns the
/// exact-MM reservation guard. No descriptor operation occurs in this layer.
/// T2 integration replaces the existing dispatch fallback with this decision,
/// retaining `Work` until completion instead of forwarding the original SVC.
pub fn decide_anonymous_syscall<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &(impl AnonymousCallView + ?Sized),
    current: &CurrentTask,
    model: &mut ReservationModel<'_, G, C>,
) -> ReservationDisposition {
    decide_reservation_syscall(frame, current, model, None)
}

/// [`decide_anonymous_syscall`], plus a file `mmap` whose byte source the
/// native host-file venue already retained for exactly this call (`file`,
/// at file offset 0): a private mapping, or a read-only shared one the venue
/// proved can never write its file. Without a source a file mapping
/// forwards, as before.
pub fn decide_reservation_syscall<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &(impl AnonymousCallView + ?Sized),
    current: &CurrentTask,
    model: &mut ReservationModel<'_, G, C>,
    file: Option<NativeFileSource>,
) -> ReservationDisposition {
    decide_reservation_syscall_for_origin(frame, current, model, file, ServiceOrigin::Initial)
}

/// Decide against the same placement venue on initial dispatch and release reprobe.
pub fn decide_reservation_syscall_for_origin<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &(impl AnonymousCallView + ?Sized),
    current: &CurrentTask,
    model: &mut ReservationModel<'_, G, C>,
    file: Option<NativeFileSource>,
    service_origin: ServiceOrigin,
) -> ReservationDisposition {
    use carrick_el1_abi::{ReservationProtection, ReservationRange};
    use reservations::{Decision, Refusal};
    let Some(origin) = ReservationOrigin::capture(current) else {
        return ReservationDisposition::Unavailable(Refusal::Stale);
    };
    if origin.mm != model.mm() || !model.is_admitted() {
        return ReservationDisposition::Unavailable(Refusal::Stale);
    }
    let nr = frame.canonical().raw();
    let result = match nr {
        SYS_BRK => model.brk(frame.arguments()[0]),
        SYS_MMAP => {
            let args = frame.arguments();
            let flags = args[3];
            let file = file.and_then(|source| {
                let window = matches!(source, NativeFileSource::Window(_));
                let sharing = delegated_file_mmap_sharing(window, args[2], flags)?;
                Some((source.identity(), sharing))
            });
            if file.is_none() && !private_anonymous_mmap(flags) {
                return ReservationDisposition::Forward;
            }
            let prot = match MmapProtectionRoute::decode(args[2]) {
                MmapProtectionRoute::Reservation(protection) => protection,
                MmapProtectionRoute::HostUnrepresentedBits => {
                    return ReservationDisposition::Forward;
                }
            };
            if !args[5].is_multiple_of(PAGE_SIZE) {
                return ReservationDisposition::Return(-EINVAL);
            }
            let placement = mmap_placement(args);
            // A shared anonymous object starts at the mapping's first page:
            // mmap(2) gives it no file offset.
            let source_offset = MmapSource::of(flags).offset(frame.arguments());
            match file {
                Some((source, sharing)) => match source.advance(source_offset) {
                    Some(source) => model.mmap_private_file(
                        placement,
                        frame.arguments()[1],
                        prot,
                        source,
                        sharing,
                    ),
                    None => return ReservationDisposition::Return(-EINVAL),
                },
                // Linux places a free hint at the address asked for
                // (mmap(2)): inside the layout, or in an aperture free to the
                // ring (the token). Any other hint is advisory. A ring-only
                // MM relocates it into its layout; a run root whose geometry
                // keeps a host venue forwards it to that venue's VMA checks.
                None => {
                    let len = frame.arguments()[1];
                    let external = model.external_anonymous_hint(
                        placement,
                        len,
                        G::USER_VA_END,
                        AnonymousHintVenue::Ring,
                    );
                    let venue = match service_origin {
                        ServiceOrigin::Descendant => AnonymousHintVenue::Ring,
                        ServiceOrigin::Initial => G::ROOT_HINT_VENUE,
                    };
                    match venue {
                        AnonymousHintVenue::Ring => model.mmap_with_advisory_hint(
                            placement,
                            len,
                            prot,
                            AnonymousHintVenue::Ring,
                            external,
                        ),
                        AnonymousHintVenue::Host => {
                            match external.map(|hint| model.prepare_external_anonymous(hint, prot))
                            {
                                Some(Err(
                                    Refusal::Collision | Refusal::ForeignMapping | Refusal::Hole,
                                ))
                                | None => model.mmap(placement, len, prot),
                                Some(result) => result,
                            }
                        }
                    }
                }
            }
        }
        SYS_MUNMAP | SYS_MPROTECT => {
            if !frame.arguments()[0].is_multiple_of(PAGE_SIZE) {
                return ReservationDisposition::Return(-EINVAL);
            }
            let prot = if nr == SYS_MPROTECT {
                let Some(prot) = ReservationProtection::from_bits(frame.arguments()[2]) else {
                    return ReservationDisposition::Return(-EINVAL);
                };
                prot
            } else {
                ReservationProtection::NONE
            };
            if frame.arguments()[1] == 0 {
                return ReservationDisposition::Return(if nr == SYS_MUNMAP { -EINVAL } else { 0 });
            }
            let range = frame.arguments()[1]
                .checked_add(PAGE_SIZE - 1)
                .map(|v| v & !(PAGE_SIZE - 1))
                .and_then(|len| frame.arguments()[0].checked_add(len))
                .and_then(|end| ReservationRange::new(frame.arguments()[0], end));
            let Some(range) = range else {
                return ReservationDisposition::Return(-ENOMEM);
            };
            if nr == SYS_MUNMAP {
                model.munmap(range)
            } else {
                // mprotect(2): EACCES for write access to a shared mapping
                // of a file that is not open for writing.
                if prot.bits() & PROT_WRITE != 0 {
                    let mut read_only_shared = false;
                    let observed = model.observe_range(range, &mut |mapping| {
                        read_only_shared |= mapping
                            .flags
                            .contains(carrick_el1_abi::ReservationNodeFlags::SHARED_READ_ONLY);
                    });
                    if observed.is_ok() && read_only_shared {
                        return ReservationDisposition::Return(-EACCES);
                    }
                }
                model.mprotect(range, prot)
            }
        }
        SYS_MADVISE => match decide_madvise(frame.arguments(), model) {
            Ok(result) => result,
            Err(MadviseRefusal::Errno(errno)) => {
                return ReservationDisposition::Return(-i64::from(errno.get()));
            }
            Err(MadviseRefusal::Unrouted) => return ReservationDisposition::Forward,
        },
        SYS_MREMAP => match decide_mremap(frame.arguments(), model, service_origin) {
            Ok(decision) => Ok(decision),
            Err(MremapLeave::Return(value)) => return ReservationDisposition::Return(value),
            Err(MremapLeave::Forward) => return ReservationDisposition::Forward,
            Err(MremapLeave::Unavailable(refusal)) => {
                return ReservationDisposition::Unavailable(refusal);
            }
        },
        _ => return ReservationDisposition::Forward,
    };
    match result {
        Ok(Decision::Complete(value)) => ReservationDisposition::Return(value as i64),
        Ok(Decision::Policy(change)) => ReservationDisposition::Policy(change),
        Ok(Decision::Work(request)) => ReservationDisposition::Work(PendingReservationSyscall {
            request,
            origin,
            elr: frame.return_address().raw(),
            syscall: nr,
            args: frame.arguments(),
        }),
        Err(Refusal::Collision) => ReservationDisposition::Return(-17),
        Err(Refusal::Invalid) => ReservationDisposition::Return(-EINVAL),
        Err(Refusal::Hole | Refusal::Limit) => ReservationDisposition::Return(-ENOMEM),
        Err(Refusal::ForeignMapping) => ReservationDisposition::Forward,
        Err(
            error @ (Refusal::Busy
            | Refusal::PreparedConflict
            | Refusal::Stale
            | Refusal::MetadataRequired),
        ) => ReservationDisposition::Unavailable(error),
    }
}

/// `mremap(2)` against the caller's admitted root (#3152). The shared Linux
/// validator answers a malformed request first, then the same root policy
/// the host venue uses (`ReservationRoot::mremap`) decides the shape:
/// shrink (a `Retire` of the tail, across any mappings and holes, as
/// Linux shrinks), in-place growth (a `Prepare` of the extension) or a
/// `MREMAP_MAYMOVE` relocation (one `Move`).
///
/// Unrouted (the caller's counted refusal) until their owner lands:
/// `MREMAP_FIXED`, `MREMAP_DONTUNMAP`,
/// a zero `old_size`, growth of a
/// locked node (`RLIMIT_MEMLOCK` is the host venue's) and growth of a
/// private file node (its extension's bytes, #3141). A run root whose
/// geometry keeps a host VMA venue (AArch64) keeps its host `mremap`.
#[inline(never)]
fn decide_mremap<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
    args: [u64; 6],
    model: &mut ReservationModel<'_, G, C>,
    service_origin: ServiceOrigin,
) -> Result<reservations::Decision, MremapLeave> {
    use carrick_el1_abi::{ReservationNodeFlags, ReservationRange};
    use reservations::{MoveTarget, Refusal};
    const EFAULT: i64 = 14;
    if service_origin == ServiceOrigin::Initial
        && matches!(G::ROOT_HINT_VENUE, AnonymousHintVenue::Host)
    {
        return Err(MremapLeave::Forward);
    }
    let request = carrick_personality_linux::mm::mremap::request(
        PAGE_SIZE, args[0], args[1], args[2], args[3], args[4],
    )
    .map_err(|errno| MremapLeave::Return(-i64::from(errno.get())))?;
    if request.move_fixed || request.dontunmap || request.old_size == 0 {
        return Err(MremapLeave::Forward);
    }
    let source = request
        .old_address
        .checked_add(request.old_size)
        .and_then(|end| ReservationRange::new(request.old_address, end))
        .ok_or(MremapLeave::Forward)?;
    let mut growth_owned_elsewhere = false;
    if request.new_size > request.old_size {
        let _ = model.observe_range(source, &mut |mapping| {
            growth_owned_elsewhere |= mapping
                .flags
                .intersects(ReservationNodeFlags::LOCKED.union(ReservationNodeFlags::FILE));
        });
    }
    if growth_owned_elsewhere {
        return Err(MremapLeave::Forward);
    }
    let target = if request.may_move {
        MoveTarget::MayMove
    } else {
        MoveTarget::InPlace
    };
    model
        .mremap(source, request.new_size, target)
        .map_err(|refusal| match refusal {
            // mremap(2) EFAULT: `old_address` is unmapped, or a growing old
            // range is not one mapping (a shrink spans any mappings and
            // holes, #3171). Only the allocation layout is this root's to
            // answer for; a source outside it is not proven unmapped. A
            // shrink is decided by its `old_address` page alone.
            Refusal::Hole => {
                let layout = model.layout();
                let decided = if request.new_size <= request.old_size {
                    source.start() + PAGE_SIZE
                } else {
                    source.end()
                };
                let within =
                    |r: ReservationRange| r.start() <= source.start() && decided <= r.end();
                if within(layout.heap) || within(layout.arena) {
                    MremapLeave::Return(-EFAULT)
                } else {
                    MremapLeave::Forward
                }
            }
            // Growth over a limit, or nothing in place and no room.
            Refusal::Limit => MremapLeave::Return(-ENOMEM),
            Refusal::Invalid => MremapLeave::Return(-EINVAL),
            // A host-owned node in the way, or in a shrink's tail (as for
            // munmap, #3171): a counted refusal on a ring-only MM.
            Refusal::ForeignMapping | Refusal::Collision => MremapLeave::Forward,
            error @ (Refusal::Busy
            | Refusal::PreparedConflict
            | Refusal::Stale
            | Refusal::MetadataRequired) => MremapLeave::Unavailable(error),
        })
}

/// How [`decide_mremap`] leaves the call when no proposal is made: small,
/// so the decoder's frame never carries a second pending syscall.
enum MremapLeave {
    Return(i64),
    Forward,
    Unavailable(reservations::Refusal),
}

/// One root mapping clipped to a `madvise` range, classified for the shared
/// Linux plan.
struct MadviseSegment {
    range: carrick_personality_linux::mm::madvise::Range,
    class: carrick_personality_linux::mm::madvise::Class,
}
impl carrick_personality_linux::mm::madvise::Segment for MadviseSegment {
    fn range(&self) -> carrick_personality_linux::mm::madvise::Range {
        self.range
    }
    fn class(&self) -> carrick_personality_linux::mm::madvise::Class {
        self.class
    }
    fn droppable(&self) -> bool {
        false
    }
}

/// The admitted root as the plan's coverage. It records whether every byte
/// of the observed range lies in a node this root edits (private anonymous,
/// or private file with its retained source): a hole or a host-owned node
/// leaves the whole call to the refusal path, never to a ring errno.
struct MadviseCoverage<'r, 'm, G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>
{
    model: core::cell::RefCell<&'r mut ReservationModel<'m, G, C>>,
    owned: core::cell::Cell<bool>,
}
impl<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>
    carrick_personality_linux::mm::madvise::Coverage for MadviseCoverage<'_, '_, G, C>
{
    type Segment = MadviseSegment;

    fn check_range(
        &self,
        _: carrick_personality_linux::mm::madvise::Range,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        // Ring-owned nodes never hold a venue-reserved page: anything else
        // is not owned and refuses below.
        Ok(())
    }
    fn snapshot(
        &self,
        range: carrick_personality_linux::mm::madvise::Range,
    ) -> carrick_personality_linux::mm::madvise::Snapshot<MadviseSegment> {
        use carrick_el1_abi::{ReservationNodeFlags, ReservationRange};
        use carrick_personality_linux::mm::NodeFlagsPolicy;
        use carrick_personality_linux::mm::madvise::{Class, Range, Snapshot};
        #[cfg(target_os = "none")]
        use rust_alloc::vec::Vec;
        let mut covered = Vec::new();
        let mut locked = false;
        let mut cursor = range.start.raw();
        let mut owned = true;
        let observed = ReservationRange::new(range.start.raw(), range.end.raw()).map(|observed| {
            self.model
                .borrow_mut()
                .observe_range(observed, &mut |mapping| {
                    let start = mapping.range.start().max(range.start.raw());
                    let end = mapping.range.end().min(range.end.raw());
                    if start >= end {
                        return;
                    }
                    let file = mapping.flags.contains(ReservationNodeFlags::FILE);
                    owned &= start == cursor
                        && mapping.flags.root_editable()
                        && (!file || mapping.host_backing.is_some());
                    cursor = end;
                    locked |= mapping.flags.contains(ReservationNodeFlags::LOCKED);
                    covered.push(MadviseSegment {
                        range: Range {
                            start: carrick_guest_arch::GuestVa::new(start),
                            end: carrick_guest_arch::GuestVa::new(end),
                        },
                        class: if file {
                            Class::PrivateFile
                        } else {
                            Class::PrivateAnonymous
                        },
                    });
                })
        });
        self.owned
            .set(owned && cursor == range.end.raw() && matches!(observed, Some(Ok(()))));
        Snapshot::new(range, covered, locked)
    }
}

enum MadviseRefusal {
    Errno(carrick_syscall_abi::LinuxErrno),
    Unrouted,
}

/// `madvise(2)` against the caller's admitted root. The shared Linux plan
/// validates the arguments and classifies the advice. The ring serves a
/// range only when its own nodes cover all of it: hint advice validates and
/// returns 0, and `MADV_DONTNEED` retires the range's residency while every
/// node keeps its protection and attributes. DONTFORK and DOFORK edit only
/// fork inheritance. Other attribute advice and unowned coverage leave the
/// whole call unserved: a counted refusal in a native child.
#[inline(never)]
fn decide_madvise<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
    arguments: [u64; 6],
    model: &mut ReservationModel<'_, G, C>,
) -> Result<Result<reservations::Decision, reservations::Refusal>, MadviseRefusal> {
    use carrick_personality_linux::mm::madvise::{self, Action, Advice};
    let advice = Advice::from_guest_arg(arguments[2]);
    let attribute = advice.fork_attribute_edit();
    if advice == Advice::Unsupported || (advice.requires_host_attributes() && attribute.is_none()) {
        return Err(MadviseRefusal::Unrouted);
    }
    let coverage = MadviseCoverage {
        model: core::cell::RefCell::new(model),
        owned: core::cell::Cell::new(true),
    };
    let plan = madvise::plan(
        &coverage,
        carrick_guest_arch::GuestVa::new(arguments[0]),
        carrick_guest_arch::GuestLen::new(arguments[1]),
        advice,
        carrick_guest_arch::GuestLen::new(PAGE_SIZE),
    );
    if !coverage.owned.get() {
        return Err(MadviseRefusal::Unrouted);
    }
    let plan = plan.map_err(MadviseRefusal::Errno)?;
    plan.result.map_err(MadviseRefusal::Errno)?;
    if plan.steps.iter().all(|step| step.action == Action::None) {
        return Ok(Ok(reservations::Decision::Complete(0)));
    }
    let Some(range) =
        carrick_el1_abi::ReservationRange::new(plan.range.start.raw(), plan.range.end.raw())
    else {
        return Err(MadviseRefusal::Errno(carrick_syscall_abi::LINUX_ENOMEM));
    };
    let model = coverage.model.into_inner();
    Ok(match attribute {
        Some((flags, set)) => model.change_attributes(range, flags, set),
        None => model.discard_range(range),
    })
}

/// Result of attempting the bounded EL1 `mprotect` vertical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MprotectDisposition {
    Forward,
    Return(i64),
    /// Served, but the space's VMA journal was full, so the edit is not
    /// recorded: the original syscall must cross once (back-pressure) so the
    /// host commits the metadata after applying the journal. Only this case
    /// costs a host exit; an edit is never dropped.
    ReturnWithWork,
}

/// Result of attempting the bounded EL1 `munmap` vertical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MunmapDisposition {
    Forward,
    Return(i64),
    /// Stage-1 is retired. The original syscall must cross once so the host
    /// can authenticate and return the physical extent and commit VMA metadata.
    Retired,
}

/// Synchronous descriptor-operation identity. Issued only after acquiring the
/// exact-MM editor; it never authorizes an invalidation or a physical return.
pub struct AnonymousEditGeneration(NonZeroU64);
impl AnonymousEditGeneration {
    pub fn reservation(sequence: carrick_el1_abi::ReservationSequence) -> Option<Self> {
        NonZeroU64::new(sequence.raw()).map(Self)
    }
    pub fn nonzero(&self) -> NonZeroU64 {
        self.0
    }
    fn resident() -> Option<Self> {
        static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
        NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()
            .and_then(NonZeroU64::new)
            .map(Self)
    }
}

/// Exact-MM live-leaf operation behind the syscall policy.
pub trait AnonymousPermissionEditor {
    fn bind_resident_edit(&mut self, _generation: AnonymousEditGeneration) {}

    fn protect_and_invalidate(
        &mut self,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        edit: GuestPermissionEdit,
    ) -> Result<(), GuestPermissionEditError>;

    /// Change the access of the shared file window leaves of `edit`'s range
    /// (a [`RangeBacking::Window`] range, mprotect(2), #1338) and invalidate
    /// them. Only a carrier that installs windows serves this; the others
    /// refuse, and the call leaves the ring (ARM's window installs are the
    /// A2 seam).
    fn protect_window_and_invalidate(
        &mut self,
        _ttbr0: carrick_guest_arch::AddressSpaceRegister,
        _edit: GuestPermissionEdit,
    ) -> Result<(), GuestPermissionEditError> {
        Err(GuestPermissionEditError::NotPrivateAnonymous)
    }
}

/// Exact-MM live-terminal retirement behind the syscall policy.
pub trait AnonymousRetirementEditor {
    fn bind_resident_edit(&mut self, _generation: AnonymousEditGeneration) {}

    /// Grow the residency table by one segment after a retirement answered
    /// [`GuestRetirementError::ResidencyCapacity`]. The caller holds no MM
    /// editor. `true` means rerun the retirement: a segment was published,
    /// or another CPU is publishing one.
    fn grow_residency(&mut self) -> bool {
        false
    }

    fn retire_and_invalidate(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        address: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<(), GuestRetirementError>;

    /// Clear the shared file window leaves of `[address, address + len)`
    /// (a [`RangeBacking::Window`] range) and invalidate them (#1338). Only
    /// a carrier that installs windows serves this; the others refuse, and
    /// the call leaves the ring (ARM's window installs are the A2 seam).
    fn unmap_window_and_invalidate(
        &mut self,
        _ttbr0: carrick_guest_arch::AddressSpaceRegister,
        _address: carrick_guest_arch::UserVa,
        _len: carrick_guest_arch::GuestLen,
    ) -> Result<(), GuestRetirementError> {
        Err(GuestRetirementError::NotPrivateAnonymous)
    }
}

#[cfg(target_os = "none")]
pub struct HardwareAnonymousPermissionEditor;

#[cfg(target_os = "none")]
impl AnonymousPermissionEditor for HardwareAnonymousPermissionEditor {
    fn protect_and_invalidate(
        &mut self,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        edit: GuestPermissionEdit,
    ) -> Result<(), GuestPermissionEditError> {
        let ttbr0 = ttbr0.raw();
        const TTBR_BADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
        let physical_base = ttbr0 & TTBR_BADDR_MASK;
        let words =
            carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE as *mut core::sync::atomic::AtomicU64;
        let byte_len = carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE as usize;
        unsafe {
            carrick_mmu_core::aarch64::protect_existing_el1_private_pages(
                words,
                physical_base,
                byte_len,
                Some(carrick_el1_abi::stage1_table_pool_window()),
                edit,
            )?;
        }
        let mut cpu = crate::substrate::sched::HardwareCpu;
        crate::substrate::sched::ThreadCpu::invalidate_asid(&mut cpu, ttbr0);
        Ok(())
    }
}

/// Why a retirement's residency admission refused, as its editor reports it.
pub fn residency_retirement_error(
    refusal: carrick_core_abi::mm::residency::ResidencyRetirementRefusal,
) -> GuestRetirementError {
    use carrick_core_abi::mm::residency::ResidencyRetirementRefusal as Refusal;
    match refusal {
        Refusal::Capacity => GuestRetirementError::ResidencyCapacity,
        Refusal::InvalidRange | Refusal::Leased(_) => GuestRetirementError::ResidencyBusy,
    }
}

/// Admit an in-ring retirement of `[address, address + len)` on the guest's
/// residency table. The MM's owner serves its faults from these rows, so the
/// parts of a split row are reserved before any leaf changes.
#[cfg(target_os = "none")]
pub fn begin_guest_residency_retirement(
    mm: carrick_el1_abi::ReservationMm,
    address: u64,
    len: u64,
) -> Result<
    carrick_core_abi::mm::residency::FrameGrantResidencyRetirement<'static>,
    GuestRetirementError,
> {
    crate::isa::frame_grant_residency_guest()
        .begin_retire_overlapping(
            mm.raw(),
            address,
            len,
            carrick_core_abi::mm::residency::SplitRowCustody::Reserved,
        )
        .map_err(residency_retirement_error)
}

/// Grow the guest's residency table by one segment, outside any MM editor.
#[cfg(target_os = "none")]
pub fn grow_guest_residency() -> bool {
    carrick_core::mm::frames::grow_residency_for_cow(
        crate::isa::frame_grant_residency_guest(),
        &crate::alloc::GLOBAL_ALLOCATOR,
        &crate::alloc::guest_metadata_waiters(),
    )
}

#[cfg(target_os = "none")]
pub struct HardwareAnonymousRetirementEditor;

#[cfg(target_os = "none")]
impl AnonymousRetirementEditor for HardwareAnonymousRetirementEditor {
    fn retire_and_invalidate(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        address: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<(), GuestRetirementError> {
        let ttbr0 = ttbr0.raw();
        let address = address.raw();
        let len = len.raw();
        let residency = begin_guest_residency_retirement(mm, address, len)?;
        const TTBR_BADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
        let physical_base = ttbr0 & TTBR_BADDR_MASK;
        let words =
            carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE as *mut core::sync::atomic::AtomicU64;
        let byte_len = carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE as usize;
        let retired = unsafe {
            carrick_mmu_core::aarch64::retire_existing_el1_private_pages(
                words,
                physical_base,
                byte_len,
                Some(carrick_el1_abi::stage1_table_pool_window()),
                address,
                len,
            )
        };
        retired?;
        if !residency.commit() {
            return Err(GuestRetirementError::RollbackFailed);
        }
        let mut cpu = crate::substrate::sched::HardwareCpu;
        crate::substrate::sched::ThreadCpu::invalidate_asid(&mut cpu, ttbr0);
        Ok(())
    }
    fn grow_residency(&mut self) -> bool {
        grow_guest_residency()
    }
}

/// What the exact MM's live stage-1 graph holds under one edit range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeBacking {
    /// No terminal: nothing was ever backed there (a lazy reservation).
    Empty,
    /// Only EL1-private grants and holes, and some page is resident (its
    /// contents may be anything).
    Private,
    /// Only EL1-private prepared grants EL1 never committed (such as
    /// first-touch stock) and holes.
    Prepared,
    /// Some terminal is a retired lease whose inventory return is owed.
    Retired,
    /// Only shared file window leaves and holes, every leaf inside a window
    /// node the caller named (#1338): host-mapped pages of the file (never
    /// `PRIVATE`) that an edit unlinks rather than retires.
    Window,
    /// A host-owned terminal, a malformed one, or a table outside the
    /// primary arena.
    Foreign,
}

/// Shared file window nodes one mprotect or unmap names to the classifier.
pub const MAX_WINDOW_NODES: usize = 8;

/// One range's classification and the span its backed terminals cover:
/// `[start, end)` from the first backed page to the end of the last. An
/// editor step covers that span in one transaction, however many holes it
/// holds: every descriptor planner skips a page with no terminal, which is a
/// lazy reservation the root model's metadata alone describes (#3073).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage1Backing {
    pub summary: RangeBacking,
    /// Why a `Foreign` summary is foreign (the leave EL1 counts).
    pub foreign: ForeignBacking,
    backed: Option<(u64, u64)>,
}

/// Which [`RangeBacking::Foreign`] a range is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForeignBacking {
    /// A terminal the host owns: a page leaf without EL1 tags.
    HostOwnedLeaf,
    /// An L1/L2 block terminal.
    Block,
    /// A malformed terminal, a table outside the primary arena, or a range
    /// that wraps.
    Malformed,
}

impl ForeignBacking {
    pub const fn leave(self) -> carrick_el1_abi::AnonymousLeave {
        match self {
            Self::HostOwnedLeaf => carrick_el1_abi::AnonymousLeave::BackingHostOwnedLeaf,
            Self::Block => carrick_el1_abi::AnonymousLeave::BackingBlock,
            Self::Malformed => carrick_el1_abi::AnonymousLeave::BackingMalformed,
        }
    }
}

impl Stage1Backing {
    pub const fn of(summary: RangeBacking) -> Self {
        Self {
            summary,
            foreign: ForeignBacking::Malformed,
            backed: None,
        }
    }
    /// A `Foreign` range, for `why`.
    pub const fn foreign(why: ForeignBacking) -> Self {
        let mut backing = Self::of(RangeBacking::Foreign);
        backing.foreign = why;
        backing
    }
    /// `summary` over these backed runs (`[start, end)`, in address order).
    pub fn with_runs(summary: RangeBacking, runs: &[(u64, u64)]) -> Self {
        let mut backing = Self::of(summary);
        for &(start, end) in runs {
            backing.push(start, end);
        }
        backing
    }
    fn push(&mut self, start: u64, end: u64) {
        self.backed = Some(match self.backed {
            Some((first, _)) => (first, end),
            None => (start, end),
        });
    }
    /// `[start, end)` from the first backed page to the end of the last;
    /// `None` when no page has a terminal.
    pub fn backed(&self) -> Option<(u64, u64)> {
        self.backed
    }
}

use carrick_guest_arch::{AnonymousDescriptorDecode, FrameGpa, UserVa};

pub struct ArmAnonymousDecode;
impl AnonymousDescriptorDecode for ArmAnonymousDecode {
    fn indices(va: UserVa) -> [usize; 4] {
        carrick_mmu_core::aarch64::indices(va.raw())
    }
    fn next_table(descriptor: u64, level: usize) -> Option<FrameGpa> {
        const VALID: u64 = 1;
        const TABLE: u64 = 0b11;
        const TABLE_PA: u64 = 0x0000_FFFF_FFFF_F000;
        (level < 3 && descriptor & (VALID | TABLE) == VALID | TABLE)
            .then_some(FrameGpa::new(descriptor & TABLE_PA))
    }
    fn private_state(descriptor: u64) -> carrick_mmu_core::aarch64::El1PrivateLeafState {
        carrick_mmu_core::aarch64::el1_private_leaf_state(descriptor)
    }
}

pub struct X86AnonymousDecode;
impl AnonymousDescriptorDecode for X86AnonymousDecode {
    fn indices(va: UserVa) -> [usize; 4] {
        [39, 30, 21, 12].map(|shift| ((va.raw() >> shift) & 511) as usize)
    }
    fn next_table(descriptor: u64, level: usize) -> Option<FrameGpa> {
        use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, HUGE, PRESENT};
        (level < 3 && descriptor & PRESENT != 0 && descriptor & HUGE == 0)
            .then_some(FrameGpa::new(descriptor & ADDRESS))
    }
    fn private_state(descriptor: u64) -> carrick_mmu_core::aarch64::El1PrivateLeafState {
        carrick_mmu_core::x86::descriptor_txn::private_leaf_state(descriptor)
    }
}

/// ARM binding retained for existing callers of the shared classifier.
pub fn classify_stage1_range(
    read: &dyn Fn(u64) -> Option<u64>,
    root: u64,
    va: u64,
    len: u64,
) -> Stage1Backing {
    classify_anonymous_range::<ArmAnonymousDecode>(read, root, va, len)
}

/// Classify `[va, va + len)` by walking the live graph rooted at `root`.
/// `read` loads the descriptor word at a table PA, `None` outside the
/// primary arena. Absent tables skip their whole span, so the walk is
/// proportional to the populated terminals, not to `len`.
pub fn classify_anonymous_range<A: AnonymousDescriptorDecode>(
    read: &dyn Fn(u64) -> Option<u64>,
    root: u64,
    va: u64,
    len: u64,
) -> Stage1Backing {
    classify_window_range::<A>(read, root, va, len, &[])
}

/// [`classify_anonymous_range`], where a host-owned page leaf inside one of
/// `windows` (`[start, end)` spans of shared file window nodes, #1338) is a
/// window page rather than foreign. A range of window pages and holes is
/// [`RangeBacking::Window`]; window pages beside private terminals are
/// foreign, since no one edit step covers both.
pub fn classify_window_range<A: AnonymousDescriptorDecode>(
    read: &dyn Fn(u64) -> Option<u64>,
    root: u64,
    va: u64,
    len: u64,
    windows: &[(u64, u64)],
) -> Stage1Backing {
    use carrick_mmu_core::aarch64::El1PrivateLeafState;
    let mut window = false;
    const SPANS: [u64; 4] = [1 << 39, 1 << 30, 1 << 21, PAGE_SIZE];
    let malformed = Stage1Backing::foreign(ForeignBacking::Malformed);
    let Some(end) = va.checked_add(len) else {
        return malformed;
    };
    let mut backing = Stage1Backing::of(RangeBacking::Empty);
    let (mut private, mut resident) = (false, false);
    let mut cursor = va;
    while cursor < end {
        let index = A::indices(UserVa::new(cursor));
        let mut table = root;
        let mut level = 0;
        let descriptor = loop {
            let Some(descriptor) = read(table + index[level] as u64 * 8) else {
                return malformed;
            };
            if let Some(next_table) = A::next_table(descriptor, level) {
                table = next_table.raw();
                level += 1;
                continue;
            }
            break descriptor;
        };
        let span = SPANS[level];
        let next = (cursor & !(span - 1)).saturating_add(span);
        if descriptor != 0 {
            match A::private_state(descriptor) {
                El1PrivateLeafState::Prepared => private = true,
                El1PrivateLeafState::Resident => {
                    private = true;
                    resident = true;
                }
                El1PrivateLeafState::Retired => {
                    return Stage1Backing::of(RangeBacking::Retired);
                }
                El1PrivateLeafState::Unowned if level < 3 => {
                    return Stage1Backing::foreign(ForeignBacking::Block);
                }
                El1PrivateLeafState::Unowned
                    if windows
                        .iter()
                        .any(|&(start, stop)| start <= cursor && next <= stop) =>
                {
                    window = true;
                }
                El1PrivateLeafState::Unowned => {
                    return Stage1Backing::foreign(ForeignBacking::HostOwnedLeaf);
                }
                El1PrivateLeafState::Malformed => return malformed,
            }
            if window && private {
                return Stage1Backing::foreign(ForeignBacking::HostOwnedLeaf);
            }
            backing.push(cursor, next.min(end));
        }
        if next <= cursor {
            break;
        }
        cursor = next;
    }
    backing.summary = match (private, resident, window) {
        (_, _, true) => RangeBacking::Window,
        (true, true, _) => RangeBacking::Private,
        (true, false, _) => RangeBacking::Prepared,
        _ => RangeBacking::Empty,
    };
    backing
}

/// One retired private terminal inside an owed return: its descriptor word's
/// physical address, its value, and the VA span it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetiredTerminal {
    pub slot: u64,
    pub descriptor: u64,
    pub va: u64,
    pub span: u64,
}

/// Why an owed return's terminals could not be observed: a broken
/// invariant, since its root refused every reuse while it was owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwedTerminalRefusal {
    /// The range is not page-aligned or overflows.
    BadRange,
    /// A word could not be read.
    Unreadable,
    /// A live, prepared or foreign terminal, or a retired one straddling the
    /// range, sits inside the owed range. It names the owed range and the
    /// terminal that refused it, so the fatal that reports it reads real
    /// values: the walk's cursor, the terminal's level (0 = 512 GiB .. 3 =
    /// page) and its descriptor word.
    LiveTerminal {
        owed_va: u64,
        owed_len: u64,
        at: u64,
        level: u8,
        descriptor: u64,
    },
}

impl OwedTerminalRefusal {
    /// The broken invariant this refusal reports: every arm is one, never
    /// contention or a guest answer (#3312).
    pub const fn broken(self) -> carrick_core_abi::service::refusal::BrokenReason {
        use carrick_core_abi::service::refusal::BrokenReason;
        match self {
            Self::BadRange => BrokenReason::OwedReturnBadRange,
            Self::Unreadable => BrokenReason::OwedReturnUnreadable,
            Self::LiveTerminal { .. } => BrokenReason::OwedReturnLiveTerminal,
        }
    }
}

/// The retired terminals of one owed return `[va, va + len)` in `root`, for
/// either ISA: the observation half of its settlement at an exclusion of the
/// MM (#1369 slice 3), shared by every carrier. An owed range holds only
/// retired private terminals (their retirement left them invalid, with
/// their output kept) and holes. Anything else refuses before anything is
/// visited.
pub fn owed_retired_terminals<A: AnonymousDescriptorDecode>(
    read: &dyn Fn(u64) -> Option<u64>,
    root: u64,
    va: u64,
    len: u64,
    visit: &mut dyn FnMut(RetiredTerminal),
) -> Result<(), OwedTerminalRefusal> {
    use carrick_mmu_core::aarch64::El1PrivateLeafState;
    const SPANS: [u64; 4] = [1 << 39, 1 << 30, 1 << 21, PAGE_SIZE];
    let end = va.checked_add(len).ok_or(OwedTerminalRefusal::BadRange)?;
    if !va.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
        return Err(OwedTerminalRefusal::BadRange);
    }
    // Two passes, so a refusal visits nothing.
    for pass in 0..2 {
        let mut cursor = va;
        while cursor < end {
            let index = A::indices(UserVa::new(cursor));
            let mut table = root;
            let mut level = 0;
            let (slot, descriptor) = loop {
                let slot = table + index[level] as u64 * 8;
                let descriptor = read(slot).ok_or(OwedTerminalRefusal::Unreadable)?;
                if let Some(next_table) = A::next_table(descriptor, level) {
                    table = next_table.raw();
                    level += 1;
                    continue;
                }
                break (slot, descriptor);
            };
            let span = SPANS[level];
            let base = cursor & !(span - 1);
            if descriptor != 0 {
                if A::private_state(descriptor) != El1PrivateLeafState::Retired
                    || base < va
                    || base + span > end
                {
                    return Err(OwedTerminalRefusal::LiveTerminal {
                        owed_va: va,
                        owed_len: len,
                        at: cursor,
                        level: level as u8,
                        descriptor,
                    });
                }
                if pass == 1 {
                    visit(RetiredTerminal {
                        slot,
                        descriptor,
                        va: base,
                        span,
                    });
                }
            }
            cursor = base
                .checked_add(span)
                .ok_or(OwedTerminalRefusal::BadRange)?;
        }
    }
    Ok(())
}

/// The edit half of an owed return's settlement: clear each observed retired
/// terminal ([`owed_retired_terminals`]) by compare-and-swap from its exact
/// retired word. The caller holds the MM's editor exclusion, so no ring
/// editor races it, and a retired terminal is invalid, so no hardware walker
/// writes it or caches it. `false`: a word changed under that exclusion, a
/// broken invariant; the terminals cleared before it stay cleared (each was
/// already invalid).
pub fn clear_retired_terminals(
    compare_exchange: &dyn Fn(u64, u64, u64) -> Option<bool>,
    terminals: &[RetiredTerminal],
) -> bool {
    terminals
        .iter()
        .all(|terminal| compare_exchange(terminal.slot, terminal.descriptor, 0) == Some(true))
}

#[cfg(test)]
mod owed_terminal_tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// A four-level graph rooted at 0x1000 with one L3 table at 0x4000
    /// covering VA 0..2 MiB, and the words `leaf(page)` at pages 4..7.
    fn graph(table: u64, leaf: &dyn Fn(u64) -> u64) -> RefCell<BTreeMap<u64, u64>> {
        let mut words = BTreeMap::new();
        words.insert(0x1000, 0x2000 | table);
        words.insert(0x2000, 0x3000 | table);
        words.insert(0x3000, 0x4000 | table);
        for page in 4..8 {
            words.insert(0x4000 + page * 8, leaf(page));
        }
        RefCell::new(words)
    }

    fn settle<A: AnonymousDescriptorDecode>(
        words: &RefCell<BTreeMap<u64, u64>>,
        va: u64,
        len: u64,
    ) -> Result<Vec<RetiredTerminal>, OwedTerminalRefusal> {
        let read = |pa: u64| Some(words.borrow().get(&pa).copied().unwrap_or(0));
        let mut seen = Vec::new();
        owed_retired_terminals::<A>(&read, 0x1000, va, len, &mut |t| seen.push(t))?;
        Ok(seen)
    }

    fn cas(words: &RefCell<BTreeMap<u64, u64>>) -> impl Fn(u64, u64, u64) -> Option<bool> + '_ {
        move |pa, current, new| {
            let mut words = words.borrow_mut();
            let word = words.entry(pa).or_insert(0);
            Some(
                *word == current && {
                    *word = new;
                    true
                },
            )
        }
    }

    /// #1482, both ISAs through the one shared walker: an owed return's
    /// settlement observes exactly its retired private terminals (holes
    /// skipped), refuses without visiting anything when a live terminal sits
    /// inside, and clears only from the exact observed words.
    #[test]
    fn owed_return_settlement_clears_only_its_retired_terminals() {
        use carrick_mmu_core::x86::descriptor_txn as x86;
        const ARM_RETIRED: u64 = (1 << 55) | (1 << 56);
        const ARM_RESIDENT: u64 = (1 << 56) | 0b11;
        let x86_leaf = |page: u64| {
            let output = 0x80_0000 + page * 0x1000;
            if page < 6 {
                output | x86::RETIRED | x86::PRIVATE | x86::USER
            } else {
                output | x86::PRESENT | x86::PRIVATE | x86::USER
            }
        };
        let arm_leaf = |page: u64| {
            let output = 0x80_0000 + page * 0x1000;
            output | if page < 6 { ARM_RETIRED } else { ARM_RESIDENT }
        };
        fn check<A: AnonymousDescriptorDecode>(words: RefCell<BTreeMap<u64, u64>>) {
            assert!(
                matches!(
                    settle::<A>(&words, 0x4000, 0x3000),
                    Err(OwedTerminalRefusal::LiveTerminal {
                        owed_va: 0x4000,
                        owed_len: 0x3000,
                        at: 0x6000,
                        level: 3,
                        ..
                    })
                ),
                "a live terminal in an owed range is a broken invariant, named by its page"
            );
            // A hole below the mapping is skipped; the owed range may cover it.
            let seen = settle::<A>(&words, 0x2000, 0x4000).unwrap();
            assert_eq!(
                seen.iter().map(|t| (t.va, t.span)).collect::<Vec<_>>(),
                vec![(0x4000, 0x1000), (0x5000, 0x1000)]
            );
            assert!(clear_retired_terminals(&cas(&words), &seen));
            assert_eq!(settle::<A>(&words, 0x2000, 0x4000), Ok(Vec::new()));
            assert_ne!(
                words.borrow()[&(0x4000 + 6 * 8)],
                0,
                "the live neighbour is untouched"
            );
            assert!(
                !clear_retired_terminals(&cas(&words), &seen),
                "only the exact observed word clears"
            );
        }
        check::<X86AnonymousDecode>(graph(x86::PRESENT | x86::WRITE | x86::USER, &x86_leaf));
        check::<ArmAnonymousDecode>(graph(0b11, &arm_leaf));
    }
}

/// Exact-MM read of the live stage-1 graph behind the syscall policy.
///
/// A raw integer is not an authenticated root register or a user range.
/// ```compile_fail
/// use carrick_el1::memory::AnonymousBackingProbe;
/// fn untyped<E: AnonymousBackingProbe>(editor: &mut E) {
///     editor.backing(0_u64, 0_u64, 4096_u64);
/// }
/// ```
pub trait AnonymousBackingProbe {
    /// Bind the reservation owner's unique operation identity before edits.
    fn bind_operation(&mut self, _sequence: carrick_el1_abi::ReservationSequence) {}
    fn backing(
        &mut self,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        va: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Stage1Backing;
    /// [`Self::backing`], with the host-owned leaves inside `windows` (the
    /// shared file window nodes over the range, #1338) read as window pages
    /// ([`classify_window_range`]). A carrier that installs no windows keeps
    /// them foreign.
    fn window_backing(
        &mut self,
        _ttbr0: carrick_guest_arch::AddressSpaceRegister,
        _va: carrick_guest_arch::UserVa,
        _len: carrick_guest_arch::GuestLen,
        _windows: &[(u64, u64)],
    ) -> Stage1Backing {
        Stage1Backing::foreign(ForeignBacking::HostOwnedLeaf)
    }
    /// `[start, end)` of the live first-touch grant of exactly `mm_key`
    /// that prepared `va`, if any: stock this MM may hand to a new mapping.
    fn stock_span(
        &mut self,
        mm_key: carrick_el1_abi::ReservationMm,
        va: carrick_guest_arch::UserVa,
    ) -> Option<carrick_guest_arch::UserRange>;
}

/// Every descriptor step of a delegated anonymous transaction.
pub trait AnonymousDescriptorEditor:
    AnonymousBackingProbe + AnonymousPermissionEditor + AnonymousRetirementEditor
{
}
impl<T> AnonymousDescriptorEditor for T where
    T: AnonymousBackingProbe + AnonymousPermissionEditor + AnonymousRetirementEditor
{
}

/// Hardware descriptor steps for a delegated MM's root transaction.
#[cfg(target_os = "none")]
pub struct HardwareAnonymousEditor;

#[cfg(target_os = "none")]
impl AnonymousBackingProbe for HardwareAnonymousEditor {
    fn backing(
        &mut self,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        va: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Stage1Backing {
        let ttbr0 = ttbr0.raw();
        let va = va.raw();
        let len = len.raw();
        const TTBR_BADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
        let root = ttbr0 & TTBR_BADDR_MASK;
        let primary = carrick_mmu_core::aarch64::descriptor_txn::TableWindow {
            words: carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE
                as *mut core::sync::atomic::AtomicU64,
            physical_base: root,
            byte_len: carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE as usize,
        };
        let pool = carrick_el1_abi::stage1_table_pool_window();
        let read = |pa: u64| {
            [primary, pool].iter().find_map(|window| {
                let offset = pa.checked_sub(window.physical_base)?;
                (offset.is_multiple_of(8) && offset.checked_add(8)? <= window.byte_len as u64).then(
                    || {
                        // SAFETY: the primary alias maps this MM's primary
                        // arena at `root`, and the pool window every arena at
                        // its own address; the caller holds the MM's exact
                        // editor, and the offset was bounds-checked above.
                        unsafe {
                            (*window.words.add((offset / 8) as usize)).load(Ordering::Acquire)
                        }
                    },
                )
            })
        };
        classify_stage1_range(&read, root, va, len)
    }

    fn stock_span(
        &mut self,
        mm_key: carrick_el1_abi::ReservationMm,
        va: carrick_guest_arch::UserVa,
    ) -> Option<carrick_guest_arch::UserRange> {
        let mm_key = mm_key.raw();
        let va = va.raw();
        let page = crate::isa::frame_grant_residency_guest().lookup(mm_key, va)?;
        carrick_guest_arch::UserRange::checked(
            carrick_guest_arch::UserVa::new(page.identity.semantic_base),
            carrick_guest_arch::GuestLen::new(page.identity.len),
        )
    }
}

#[cfg(target_os = "none")]
impl AnonymousPermissionEditor for HardwareAnonymousEditor {
    fn protect_and_invalidate(
        &mut self,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        edit: GuestPermissionEdit,
    ) -> Result<(), GuestPermissionEditError> {
        HardwareAnonymousPermissionEditor.protect_and_invalidate(ttbr0, edit)
    }
}

#[cfg(target_os = "none")]
impl AnonymousRetirementEditor for HardwareAnonymousEditor {
    fn retire_and_invalidate(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
        ttbr0: carrick_guest_arch::AddressSpaceRegister,
        address: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<(), GuestRetirementError> {
        HardwareAnonymousRetirementEditor.retire_and_invalidate(mm, ttbr0, address, len)
    }
    fn grow_residency(&mut self) -> bool {
        grow_guest_residency()
    }
}

/// Where a delegated MM's anonymous syscall went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegatedAnonymous {
    /// No effect occurred; park the unchanged syscall on its exact MM queue.
    Contended(SpaceWaitCause),
    /// No admitted root owns this MM's anonymous memory: the caller keeps its
    /// pre-delegation path, unchanged.
    NotDelegated,
    /// Served in EL1; the result is in `x0`.
    Served,
    /// The host venue runs the same root for the unchanged syscall. Any
    /// proposal was refused first, so the root is exactly as before.
    Forward,
    /// Only a settlement of owed returns lets this call proceed: it overlaps
    /// an owed extent, retires over one, or found the owed-return journal
    /// full. No effect occurred and every guard is released; the venue rings
    /// the settlement doorbell (a ring-owned MM) or forwards (a host-served
    /// one, whose host venue settles first), then reruns the call.
    Settle(SettlementNeed),
}

/// A delegated call that needs its MM's owed returns settled first
/// (#1369 slice 3). Built only from the root and editor guards it consumes,
/// so the doorbell is never rung while the caller holds either: the
/// carrier's exclusion of this MM would otherwise wait on the caller itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementNeed {
    _released: (),
}
impl SettlementNeed {
    fn after_release<R, E>(root: R, editor: E) -> Self {
        // The reverse of the one lock order (#3225): root, then editor.
        drop(root);
        drop(editor);
        Self { _released: () }
    }
}

/// One reprobe of a parked anonymous call, shared by the ARM and x86
/// venues, in the call's own lock order (#3225): its page-table editor
/// admission, then, under that editor, the exact MM's reservation root and
/// the call's decision. A held editor parks the call without touching the
/// root. The reprobe reads and decides; only the replayed call commits: a
/// decision commits nothing (a same-page `brk` is an uncommitted
/// `ReservationDisposition::Policy`, dropped here), and a proposal is
/// refused under the same guard. `Some(None)` reruns the call,
/// `Some(Some(cause))` parks it on that release source, and `None` refuses
/// it (nothing a release could change). The caller has taken any owed
/// settlement doorbell first.
#[allow(clippy::too_many_arguments)]
pub fn probe_parked_anonymous_edit<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &(impl AnonymousCallView + ?Sized),
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    index: carrick_sched_core::spaces::SpaceIndex,
    mm: carrick_el1_abi::ReservationMm,
    slot: u32,
    origin: ServiceOrigin,
    metadata: &impl carrick_core::mm::reservation::ReservationMetadataAllocator,
) -> Option<Option<SpaceWaitCause>> {
    // A settlement in flight on this MM parks the call before it takes the
    // editor or the root (#3260): both guards publish their release when
    // they drop, and the root's is the `Reservations` the coordinator
    // observed before this probe, so classifying a held claim under the
    // root would rerun the call on its own release until the settlement
    // ends, waking every other waiter of the MM on each lap. The claim's
    // epilogue clears the word and then publishes `Reservations`: a call
    // that reads it held here sleeps on an observation that release moves.
    if table.return_settlement_claimed_at(index.index()) {
        return Some(Some(SpaceWaitCause::Reservations));
    }
    // The editor word names the executing slot, as every admission does.
    let owner = carrick_sched_core::EditorHolder::from_worker(slot)?;
    let editor = match spaces
        .table()
        .try_begin_edit_cause(index, mm.raw(), owner, spaces.venue())
    {
        Ok(editor) => editor,
        Err(refusal) => return refusal.wait_cause().map(Some),
    };
    if editor.key() != mm.raw() {
        return None;
    }
    let mut root = match table.lock_root(spaces, &editor, slot) {
        Ok(root) => root,
        Err(reservations::Refusal::Busy) => return Some(Some(SpaceWaitCause::Reservations)),
        Err(_) => return None,
    };
    // Parked file `mmap` probes omit the host source (`file = None`), so run the
    // root preflight checks (`PendingEdit`, `PreparedOverlap`, and active return
    // settlement) directly rather than letting `decide_reservation_syscall_for_origin`
    // treat the call as `Forward` (#2975 r30/r31 P0 #2).
    // A shared anonymous mapping is a window onto a host object too, so it
    // parks here exactly as a file mapping does (#3176).
    if frame.canonical().raw() == SYS_MMAP
        && MmapSource::of(frame.arguments()[3]).maps_host_object()
    {
        let args = frame.arguments();
        if matches!(
            MmapProtectionRoute::decode(args[2]),
            MmapProtectionRoute::Reservation(_)
        ) {
            match check_file_mmap_root(args, &mut root) {
                FileMmapPreflight::Park(cause) => return Some(Some(cause)),
                FileMmapPreflight::Settle if root.return_settlement_claimed() => {
                    return Some(Some(SpaceWaitCause::Reservations));
                }
                // Without its source this probe can't decide, so it can't
                // tell whether the call needs a bank. A held bank window is
                // the one state in which its rerun meets `WindowHeld` again
                // (#3259), so it waits for that window's close instead of
                // rerunning into it; the close is bounded by the holder's
                // install.
                FileMmapPreflight::Proceed if table.bank_window_held() => {
                    return Some(Some(SpaceWaitCause::Metadata));
                }
                FileMmapPreflight::Proceed
                | FileMmapPreflight::Return(_)
                | FileMmapPreflight::Settle => {}
            }
        } else if root.pending().is_some() || root.fork_pending() {
            return Some(Some(SpaceWaitCause::PendingEdit));
        } else if root.return_settlement_claimed() {
            return Some(Some(SpaceWaitCause::Reservations));
        }
    }
    match decide_reservation_syscall_for_origin(frame, current, &mut root, None, origin) {
        ReservationDisposition::Unavailable(reservations::Refusal::PreparedConflict) => {
            return Some(Some(SpaceWaitCause::PreparedOverlap));
        }
        ReservationDisposition::Unavailable(reservations::Refusal::Busy) => {
            // An owed overlap with no settlement in flight reruns (behind
            // the editor probe) and drives one itself.
            if let Some(cause) = busy_root_cause(&root) {
                return Some(Some(cause));
            }
        }
        ReservationDisposition::Unavailable(reservations::Refusal::MetadataRequired) => {
            // Provisioning releases the root itself before it allocates,
            // and must hold no editor while it does.
            drop(editor);
            // A refusal that names a release parks the call on it (a held
            // bank window: `Metadata`, #3259); any other refuses it.
            return match root.provision_metadata(metadata) {
                Ok(()) => Some(None),
                Err(refusal) => refusal.wait_cause().map(Some),
            };
        }
        ReservationDisposition::Unavailable(_) => return None,
        ReservationDisposition::Work(pending) => {
            if pending.cancel(&mut root).is_err() {
                return None;
            }
        }
        // Dropped uncommitted: the replay decides and commits it.
        ReservationDisposition::Policy(_)
        | ReservationDisposition::Return(_)
        | ReservationDisposition::Forward => {}
    }
    drop(root);
    drop(editor);
    Some(None)
}

/// How a parked anonymous call's reprobe reads a `Busy` root: a pending edit
/// or fork waits for `PendingEdit`; an owed overlap waits for the in-flight
/// settlement's `Reservations` release, or, with no settlement in flight,
/// `None`: the call reruns and drives one itself.
pub fn busy_root_cause<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
    root: &ReservationModel<'_, G, C>,
) -> Option<SpaceWaitCause> {
    if root.pending().is_some() || root.fork_pending() || !root.owes_returns() {
        Some(SpaceWaitCause::PendingEdit)
    } else if root.return_settlement_claimed() {
        Some(SpaceWaitCause::Reservations)
    } else {
        None
    }
}

/// What one owed-return settlement doorbell left a parked call's reprobe
/// (#1369 slice 3, #1482 P0-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementProbe {
    /// The MM settled and the table has room: rerun the call now.
    Rerun,
    /// The caller's own MM refused: park on its `cause`, observed before
    /// the doorbell rang.
    Park(SpaceWaitCause),
    /// The shared table is full of other MMs' slots and no holder could free
    /// one: wait on that holder's release
    /// ([`carrick_core::wait::coordinate_holder_release_wait`]), never rerun.
    Holder(carrick_el1_abi::HolderWait),
    /// The MM is gone.
    Stale,
}

impl SettlementProbe {
    /// The probe answer of an anonymous-edit wait for this outcome. A
    /// holder wait is not the caller's own cause: it is stored in `holder`
    /// for the venue to park on after the own-source wait returns
    /// `NoConflict`.
    pub fn edit_probe(
        self,
        holder: &mut Option<carrick_el1_abi::HolderWait>,
    ) -> Option<Option<SpaceWaitCause>> {
        match self {
            Self::Rerun => Some(None),
            Self::Park(cause) => Some(Some(cause)),
            Self::Holder(wait) => {
                *holder = Some(wait);
                Some(None)
            }
            Self::Stale => None,
        }
    }
}

/// Drive one owed-return settlement for the calling MM (#1369 slice 3), from
/// inside a parked call's reprobe: the caller observed every wait cause
/// before this probe, so a refusal parks at a revision that precedes the
/// carrier's decision, and a release in between wakes it. Claims the
/// single flight under the root guard, releases the guard, and `ring`s the
/// ISA's doorbell with the record (the carrier settles at an exclusion of
/// the MM, releases the claim in its epilogue and answers). A full table the
/// carrier could not drain answers the holder's wait authority (#1482 P0-1).
pub fn drive_return_settlement<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    slot: u32,
    ring: impl FnOnce(&mut carrick_el1_abi::ReturnSettlementDoorbell),
) -> SettlementProbe {
    let Some((mm, index)) = native_reservation_root(current, spaces, table) else {
        return SettlementProbe::Stale;
    };
    // A sibling's doorbell in flight parks the call without the root, whose
    // drop would publish the `Reservations` this park cites (#3260); that
    // doorbell's epilogue publishes it.
    if table.return_settlement_claimed_at(index.index()) {
        return SettlementProbe::Park(SpaceWaitCause::Reservations);
    }
    let claim = {
        let mut root = match table.lock_in(spaces, index.index(), mm, slot) {
            Ok(root) => root,
            Err(reservations::Refusal::Busy) => {
                return SettlementProbe::Park(SpaceWaitCause::Reservations);
            }
            Err(_) => return SettlementProbe::Stale,
        };
        match root.claim_return_settlement(slot) {
            Some(claim) => claim,
            // A sibling's doorbell is in flight; its epilogue publishes
            // Reservations.
            None => return SettlementProbe::Park(SpaceWaitCause::Reservations),
        }
    };
    let mut record = carrick_el1_abi::ReturnSettlementDoorbell::request(
        mm,
        claim,
        current.execution.task.load(Ordering::Acquire),
    );
    ring(&mut record);
    match record.outcome() {
        carrick_el1_abi::SettlementDoorbellAnswer::Holder(wait) => SettlementProbe::Holder(wait),
        carrick_el1_abi::SettlementDoorbellAnswer::Own(reply) => match reply {
            carrick_el1_abi::SettlementDoorbellReply::Settled => SettlementProbe::Rerun,
            carrick_el1_abi::SettlementDoorbellReply::Stale => SettlementProbe::Stale,
            refused => refused
                .wait_cause()
                .map_or(SettlementProbe::Stale, SettlementProbe::Park),
        },
    }
}

/// Settle the caller's MM's owed returns for a user-memory transfer whose
/// next page lies in one (#3312), on either ISA: `ring` is the venue's
/// settlement doorbell. The caller observed the MM's releases before this
/// rings, so a [`carrick_core::mm::transaction::OwedSettlement::NotNow`]
/// parks on a release it cannot miss. A holder answer means this MM's own
/// returns settled; only a call that journals a return needs the shared
/// table's other slots, and a transfer journals none.
pub fn settle_owed_for_transfer<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    slot: u32,
    ring: impl FnOnce(&mut carrick_el1_abi::ReturnSettlementDoorbell),
) -> carrick_core::mm::transaction::OwedSettlement {
    use carrick_core::mm::transaction::OwedSettlement;
    use carrick_el1_abi::PortalWaitCause as Wire;
    match drive_return_settlement(current, spaces, table, slot, ring) {
        SettlementProbe::Rerun | SettlementProbe::Holder(_) => OwedSettlement::Settled,
        SettlementProbe::Park(cause) => OwedSettlement::NotNow(match cause {
            SpaceWaitCause::Editor => Wire::Editor,
            SpaceWaitCause::Reservations => Wire::Reservations,
            SpaceWaitCause::PendingEdit => Wire::PendingEdit,
            SpaceWaitCause::Gate => Wire::Gate,
            SpaceWaitCause::Metadata => Wire::Metadata,
            // The doorbell answers no prepared overlap or fault selection.
            SpaceWaitCause::PreparedOverlap
            | SpaceWaitCause::Selection
            | SpaceWaitCause::Transfer => {
                return OwedSettlement::Unavailable;
            }
        }),
        SettlementProbe::Stale => OwedSettlement::Unavailable,
    }
}

/// A file source a venue retained for one `mmap`, by the pages it gives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeFileSource {
    /// Bytes copied into the mapping on first touch: `MAP_PRIVATE`, or a
    /// `MAP_SHARED` mapping that can never write the file.
    Copied(carrick_el1_abi::HostBackingIdentity),
    /// A shared file window: the carrier maps the host file's own pages, so
    /// a store reaches the file and every other mapping of it (#1338).
    Window(carrick_el1_abi::HostBackingIdentity),
}

impl NativeFileSource {
    pub const fn identity(self) -> carrick_el1_abi::HostBackingIdentity {
        match self {
            Self::Copied(identity) | Self::Window(identity) => identity,
        }
    }
}

/// Mapping inputs carried by the native adapter across one in-ring attempt.
#[derive(Clone, Copy)]
pub struct NativeMapping {
    pub file: Option<NativeFileSource>,
    pub origin: ServiceOrigin,
}

/// brk/mmap/munmap/mprotect for an MM whose shared reservation root is
/// admitted. The root decides; a `Work` proposal completes in EL1 as one
/// transaction under the MM's exact editor: a range with no stage-1 backing
/// completes root-only (zero-backing receipt), a fully EL1-private backed
/// range takes the permission or retirement editor step first, and a
/// retirement's frames are journaled as an owed return for the host's bulk
/// receipt at its next boundary. Everything else refuses the proposal and
/// forwards. The Linux entry owner publishes the completion/refusal counter.
/// Serve a delegated anonymous-memory syscall in ring. `file` is a retained
/// file source (`Copied` private bytes or `Window` shared file window) for
/// this exact `mmap` (see [`decide_reservation_syscall`]); `None` everywhere
/// else. An unconsumed `Copied` source is queued onto the MM retirement
/// stream for the carrier to release; an unconsumed `Window` rolls back
/// synchronously via `HostFileOp::ReleaseWindow`.
pub fn serve_delegated_mapping<
    E: AnonymousDescriptorEditor,
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &mut (impl AnonymousCallView + ?Sized),
    counters: &carrick_el1_abi::Counters,
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    editor: &mut E,
    mapping: NativeMapping,
) -> DelegatedAnonymous {
    let slot = frame.slot().map_or(u32::MAX, |slot| slot.index() as u32);
    let served = serve_delegated_anonymous_for_origin(
        frame,
        counters,
        current,
        spaces,
        table,
        editor,
        mapping,
        &crate::alloc::GLOBAL_ALLOCATOR,
    );
    // A retained private-copy source this call did not consume (an errno, a
    // refusal or a forward) is retired now; one a committed node holds is
    // unchanged. Shared file windows (`Window`) never queue onto the MM
    // batch retirement stream here: unplaced calls roll back synchronously via
    // `HostFileOp::ReleaseWindow`, preventing a peer `decode_releases` from
    // falsely marking unplaced carrier window slots committed (#2975 r33 P0 #2).
    if let Some(NativeFileSource::Copied(identity)) = mapping.file {
        retire_native_sources(current, spaces, table, slot, &[identity]);
    }
    served
}

/// Retire byte sources the calling MM's reservation owner holds no node
/// for, so the carrier releases them with its next private-mapping request.
/// A busy or absent root keeps them until the MM is torn down, where its
/// whole custody is released.
pub fn retire_native_sources<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    slot: u32,
    sources: &[carrick_el1_abi::HostBackingIdentity],
) {
    let Some((mm, index)) = native_reservation_root(current, spaces, table) else {
        return;
    };
    let Ok(mut model) = table.lock_in(spaces, index.index(), mm, slot) else {
        return;
    };
    for source in sources {
        let _ = model.retire_unused_source(*source);
    }
}

/// Pop up to `out.len()` byte sources the calling MM's reservation owner
/// retired (last node unmapped, or never consumed), for the carrier to
/// release. Returns how many were written.
pub fn take_native_source_releases<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    slot: u32,
    out: &mut [(NonZeroU64, NonZeroU64)],
) -> usize {
    let Some((mm, index)) = native_reservation_root(current, spaces, table) else {
        return 0;
    };
    let Ok(mut model) = table.lock_in(spaces, index.index(), mm, slot) else {
        return 0;
    };
    let mut taken = 0;
    for slot in out.iter_mut() {
        match model.take_retired_host_backing() {
            Ok(Some(identity)) => {
                *slot = identity;
                taken += 1;
            }
            _ => break,
        }
    }
    taken
}

fn native_reservation_root<G: ReservationGeometry, C: Copy + Send + Sync + zerocopy::FromZeros>(
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
) -> Option<(
    carrick_el1_abi::ReservationMm,
    carrick_sched_core::spaces::SpaceIndex,
)> {
    let mm_key = current.mm.key.load(Ordering::Acquire);
    let mm = carrick_el1_abi::ReservationMm::new(mm_key)?;
    let index = spaces.find(mm_key)?;
    table.admitted(index.index(), mm).then_some((mm, index))
}

#[inline(never)]
pub fn serve_delegated_anonymous<
    E: AnonymousDescriptorEditor,
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &mut (impl AnonymousCallView + ?Sized),
    counters: &carrick_el1_abi::Counters,
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    editor: &mut E,
    file: Option<carrick_el1_abi::HostBackingIdentity>,
) -> DelegatedAnonymous {
    serve_delegated_anonymous_for_origin(
        frame,
        counters,
        current,
        spaces,
        table,
        editor,
        NativeMapping {
            file: file.map(NativeFileSource::Copied),
            origin: ServiceOrigin::Initial,
        },
        &crate::alloc::GLOBAL_ALLOCATOR,
    )
}

/// Whether one delegated attempt may ask for a larger residency table.
enum ResidencyGrowth {
    /// A retirement with no slot for a split row's part asks, changing
    /// nothing.
    Available,
    /// The attempt released every guard and asks for one segment.
    Needed,
    /// The table cannot grow: the retirement is refused through the root.
    Refused,
}

/// `metadata` supplies a bank when the root answers `MetadataRequired`
/// (the EL1 image's global allocator; a host witness passes its own).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn serve_delegated_anonymous_for_origin<
    E: AnonymousDescriptorEditor,
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &mut (impl AnonymousCallView + ?Sized),
    counters: &carrick_el1_abi::Counters,
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    editor: &mut E,
    mapping: NativeMapping,
    metadata: &impl carrick_core::mm::reservation::ReservationMetadataAllocator,
) -> DelegatedAnonymous {
    let mut growth = ResidencyGrowth::Available;
    loop {
        let outcome = serve_delegated_anonymous_attempt(
            frame,
            counters,
            current,
            spaces,
            table,
            editor,
            mapping,
            metadata,
            &mut growth,
        );
        // The attempt changed nothing and holds no guard (its outcome is
        // not an answer): grow outside the MM editor and rerun against the
        // larger table. A table that cannot grow reruns once to refuse.
        if !matches!(growth, ResidencyGrowth::Needed) {
            return outcome;
        }
        growth = if editor.grow_residency() {
            ResidencyGrowth::Available
        } else {
            ResidencyGrowth::Refused
        };
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn serve_delegated_anonymous_attempt<
    E: AnonymousDescriptorEditor,
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    frame: &mut (impl AnonymousCallView + ?Sized),
    counters: &carrick_el1_abi::Counters,
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
    editor: &mut E,
    mapping: NativeMapping,
    metadata: &impl carrick_core::mm::reservation::ReservationMetadataAllocator,
    growth: &mut ResidencyGrowth,
) -> DelegatedAnonymous {
    let nr = frame.canonical().raw();
    let Some((mm, index)) = delegated_anonymous_root(nr, current, spaces, table) else {
        return DelegatedAnonymous::NotDelegated;
    };
    let mm_key = mm.raw();
    let forward = |why: carrick_el1_abi::AnonymousLeave| {
        counters.anonymous_leaves[why as usize].fetch_add(1, Ordering::Relaxed);
        DelegatedAnonymous::Forward
    };
    use carrick_el1_abi::AnonymousLeave as Leave;
    use carrick_sched_core::spaces::EditAdmissionRefusal;
    // The editor word names the executing slot, as every admission does. A
    // call with no slot can hold no editor, so it takes no root either.
    let Some(slot) = frame.slot() else {
        return forward(Leave::NoGrant);
    };
    let owner = carrick_sched_core::EditorHolder::from_slot(slot);
    let slot = slot.index() as u32;
    // One lock order (#3225): the exact-MM editor, then its reservation
    // root, as fault supply, transfer and maintenance take them. The editor
    // admission is the one classifier of the space's gate: a counted pause
    // (or another editor) is "not now" and parks on its release; a closed
    // (retiring) space is refused like a missing grant. The admitted editor
    // supplies the grant it holds for these edits.
    let admit = || match spaces
        .table()
        .try_begin_edit_cause(index, mm_key, owner, spaces.venue())
    {
        Ok(editor_guard) => Ok(editor_guard),
        Err(refusal) => Err(match refusal.wait_cause() {
            Some(cause) => DelegatedAnonymous::Contended(cause),
            None => forward(match refusal {
                EditAdmissionRefusal::Closed => Leave::NoGrant,
                _ => Leave::RootUnavailableStale,
            }),
        }),
    };
    // Reassigned on the metadata path.
    let mut editor_guard = match admit() {
        Ok(editor_guard) => editor_guard,
        Err(refused) => return refused,
    };
    // A competing owner holds the root. Retain the syscall for this MM's
    // release notification; a native child has no host venue to forward to.
    let mut model = match table.lock_root(spaces, &editor_guard, slot) {
        Ok(model) => model,
        Err(reservations::Refusal::Busy) => {
            return DelegatedAnonymous::Contended(SpaceWaitCause::Reservations);
        }
        Err(_) => return forward(Leave::RootUnavailableStale),
    };
    let decision = decide_reservation_syscall_for_origin(
        frame,
        current,
        &mut model,
        mapping.file,
        mapping.origin,
    );
    // Node exhaustion is a metadata-capacity request, not a refusal of the
    // Linux operation. Both ISAs use the same allocator and reservation bank
    // publisher. Drop MM custody before allocating, then decide against the
    // newly published bank with the original frame and retained file source.
    // One bank supplies more than the maximum nodes any one proposal needs;
    // a further refusal follows the existing host-service path, without a
    // retry loop or a second file-source staging operation.
    let decision = if matches!(
        decision,
        ReservationDisposition::Unavailable(reservations::Refusal::MetadataRequired)
    ) {
        // Provisioning releases the root itself before it allocates, and
        // must hold no editor while it does: release the editor, then
        // admit it again and retake the root under it, in the one order.
        drop(editor_guard);
        if let Err(refusal) = model.provision_metadata(metadata) {
            use carrick_core::mm::reservation::MetadataProvisionRefusal;
            // Contention is "not now" on the release the refusal names: a
            // pending edit's commit or cancel, or a held bank window's close,
            // which publishes Metadata to every live space (#3259). The venue
            // parks on it, observed before its reprobe tries again.
            return match refusal.wait_cause() {
                Some(cause) => DelegatedAnonymous::Contended(cause),
                None => forward(match refusal {
                    MetadataProvisionRefusal::Required => Leave::RootUnavailableMetadataRequired,
                    MetadataProvisionRefusal::PendingEdit
                    | MetadataProvisionRefusal::WindowHeld
                    | MetadataProvisionRefusal::Invalid => Leave::RootUnavailableStale,
                }),
            };
        }
        editor_guard = match admit() {
            Ok(editor_guard) => editor_guard,
            Err(refused) => return refused,
        };
        model = match table.lock_root(spaces, &editor_guard, slot) {
            Ok(model) => model,
            Err(reservations::Refusal::Busy) => {
                return DelegatedAnonymous::Contended(SpaceWaitCause::Reservations);
            }
            Err(_) => return forward(Leave::RootUnavailableStale),
        };
        decide_reservation_syscall_for_origin(
            frame,
            current,
            &mut model,
            mapping.file,
            mapping.origin,
        )
    } else {
        decision
    };
    let mut pending = match decision {
        ReservationDisposition::Return(value) => {
            frame.set_result(carrick_guest_arch::NativeReturnWord(value as u64));
            return DelegatedAnonymous::Served;
        }
        // The serving call commits its own decision, under the guard that
        // made it.
        ReservationDisposition::Policy(change) => {
            return match model.commit_policy(change) {
                Ok(value) => {
                    frame.set_result(carrick_guest_arch::NativeReturnWord(value));
                    DelegatedAnonymous::Served
                }
                Err(_) => forward(Leave::RootUnavailableStale),
            };
        }
        ReservationDisposition::Forward => return forward(Leave::RootDeclined),
        ReservationDisposition::Unavailable(reservations::Refusal::PreparedConflict) => {
            return DelegatedAnonymous::Contended(SpaceWaitCause::PreparedOverlap);
        }
        ReservationDisposition::Unavailable(refusal) => {
            return match refusal {
                // Busy is shared by live edits/forks and host-owned physical
                // returns. Only an actual pending edit has a PendingEdit
                // release producer. Inspect it under this same root guard;
                // owed returns must reach the host acknowledgement boundary.
                reservations::Refusal::Busy
                    if model.pending().is_some() || model.fork_pending() =>
                {
                    DelegatedAnonymous::Contended(SpaceWaitCause::PendingEdit)
                }
                // An owed overlap clears only by settling those returns.
                reservations::Refusal::Busy if model.owes_returns() => {
                    DelegatedAnonymous::Settle(SettlementNeed::after_release(model, ()))
                }
                reservations::Refusal::Busy => forward(Leave::RootUnavailableBusy),
                reservations::Refusal::MetadataRequired => {
                    forward(Leave::RootUnavailableMetadataRequired)
                }
                _ => forward(Leave::RootUnavailableStale),
            };
        }
        ReservationDisposition::Work(pending) => pending,
    };
    let request = pending.request();
    let refuse =
        |pending: PendingReservationSyscall, model: &mut ReservationModel<'_, G, C>, why: Leave| {
            // The proposal is this guard's own; refusing it cannot be stale.
            let _ = pending.cancel(model);
            forward(why)
        };
    let grant = editor_guard.grant();
    if grant.ttbr0 == 0 {
        return refuse(pending, &mut model, Leave::NoGrant);
    }
    editor.bind_operation(request.sequence);
    let (va, len) = (request.range.start(), request.range.len());
    use carrick_el1_abi::ReservationOperation::{
        ClearAttributes, Decommit, Discard, Move, Prepare, Protect, Retire, SetAttributes,
    };
    // An `mremap` relocation (#3152) moves no page here: moving a resident
    // source is one custody transfer of its frames (#2611). A source with
    // no terminal retires without a descriptor edit, so the relocation is
    // the destination's fresh mapping, and the commit retires the source
    // node with it.
    let moving = request.operation == Move;
    if moving {
        let unbacked = request.source.is_some_and(|source| {
            editor
                .backing(
                    carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
                    carrick_guest_arch::UserVa::new(source.start()),
                    carrick_guest_arch::GuestLen::new(source.len()),
                )
                .summary
                == RangeBacking::Empty
        });
        if !unbacked {
            return refuse(pending, &mut model, Leave::RootDeclined);
        }
    }
    let operation = if moving { Prepare } else { request.operation };
    let backing = if matches!(operation, SetAttributes | ClearAttributes) {
        // Attributes are a root metadata edit. The parent keeps its live
        // descriptors and residency.
        Stage1Backing::of(RangeBacking::Empty)
    } else {
        editor.backing(
            carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
            carrick_guest_arch::UserVa::new(va),
            carrick_guest_arch::GuestLen::new(len),
        )
    };
    if operation == Discard && backing.summary == RangeBacking::Empty {
        if pending.cancel(&mut model).is_err() {
            return forward(Leave::RootUnavailable);
        }
        frame.set_result(carrick_guest_arch::NativeReturnWord(0));
        return DelegatedAnonymous::Served;
    }
    // A munmap, a replacing map or an mprotect over shared file window
    // pages (#1338): the host-owned leaves inside the window nodes of the
    // range are the file's pages, which the edit unlinks or re-permissions.
    // Any other host-owned leaf stays foreign.
    let backing = if backing.summary == RangeBacking::Foreign
        && backing.foreign == ForeignBacking::HostOwnedLeaf
        && matches!(operation, Retire | Prepare | Protect)
    {
        let mut windows = [(0u64, 0u64); MAX_WINDOW_NODES];
        let mut count = 0usize;
        let observed = model.observe_range(request.range, &mut |mapping| {
            use carrick_el1_abi::ReservationNodeFlags as F;
            let flags = mapping.flags;
            if flags.contains(F::SHARED_WINDOW)
                && !flags.intersects(F::PRIVATE.union(F::SHARED_ANONYMOUS))
                && let Some(slot) = windows.get_mut(count)
            {
                *slot = (mapping.range.start(), mapping.range.end());
                count += 1;
            }
        });
        if observed.is_ok() && count > 0 {
            editor.window_backing(
                carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
                carrick_guest_arch::UserVa::new(va),
                carrick_guest_arch::GuestLen::new(len),
                &windows[..count],
            )
        } else {
            backing
        }
    } else {
        backing
    };
    // One descriptor transaction covers the backed span, holes and all:
    // every planner (retire, protect, window unlink and window protect)
    // skips an absent entry and validates every populated terminal before
    // its first store, so the edit applies to every run or to none (#3073).
    let run = backing.backed().map(|(start, end)| (start, end - start));
    // A fresh mapping into a root hole over this MM's first-touch stock
    // adopts it: zero backing EL1 never exposed, re-permissioned for the
    // mapping and committed on first touch; any rest of the range has no
    // terminal and stays lazy. Anything else prepared is a replaced
    // mapping's backing and is retired as an owed return.
    let adopts_stock = operation == Prepare
        && backing.summary == RangeBacking::Prepared
        && run.is_some_and(|(start, run_len)| {
            editor
                .stock_span(mm, carrick_guest_arch::UserVa::new(start))
                .is_some_and(|span| {
                    span.start().raw() <= start
                        && start + run_len <= span.start().raw() + span.len().raw()
                })
        })
        && {
            let mut nodes = 0usize;
            model
                .observe_range(request.range, &mut |_| nodes += 1)
                .is_ok()
                && nodes == 0
        };
    let owed_return = match (operation, backing.summary, run) {
        (_, RangeBacking::Foreign, _) => {
            return refuse(pending, &mut model, backing.foreign.leave());
        }
        // A relocation's destination is a fresh mapping or nothing: a
        // replaced mapping's backing there would be an owed return, which a
        // `Move` commit does not journal.
        (_, RangeBacking::Private | RangeBacking::Prepared | RangeBacking::Window, Some(_))
            if moving && !adopts_stock =>
        {
            return refuse(pending, &mut model, Leave::RootDeclined);
        }
        // The root refused overlapping proposals while this retirement was
        // owed. Reaching Prepare means the host acknowledged its stage-2 and
        // inventory return. A retained invalid retired terminal exposes no
        // bytes: keep it invalid and publish only the fresh lazy reservation.
        // First touch obtains new zero backing under the new incarnation.
        (Prepare, RangeBacking::Retired, None) => None,
        // Retiring over an owed extent (a munmap or brk shrink Linux
        // allows): settle it first, then rerun.
        (_, RangeBacking::Retired, _) => {
            let _ = pending.cancel(&mut model);
            return DelegatedAnonymous::Settle(SettlementNeed::after_release(model, editor_guard));
        }
        (_, RangeBacking::Empty, _) | (_, _, None) => None,
        // Shared file window pages (#1338): unlink the leaves now and owe
        // the range, so the carrier's settlement drops its alias edges for
        // it before any overlapping proposal or fault reuses the range. No
        // frame or residency row is returned: the slot is the file's.
        (Retire | Prepare, RangeBacking::Window, Some((start, run_len))) => {
            let Ok(slot) = model.reserve_return(request.range) else {
                let _ = pending.cancel(&mut model);
                return DelegatedAnonymous::Settle(SettlementNeed::after_release(
                    model,
                    editor_guard,
                ));
            };
            match editor.unmap_window_and_invalidate(
                carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
                carrick_guest_arch::UserVa::new(start),
                carrick_guest_arch::GuestLen::new(run_len),
            ) {
                Ok(()) => Some(slot),
                Err(GuestRetirementError::RollbackFailed) => crate::substrate::ring_fatal!(
                    carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
                    "el1::memory",
                    "EL1 shared file window unlink rollback failed"
                ),
                Err(_) => {
                    model.release_return(slot);
                    return refuse(pending, &mut model, Leave::EditRefused);
                }
            }
        }
        // mprotect over shared file window pages (#1338): the window leaves
        // change access in place, within the mapping's ceiling; nothing is
        // owed (the slot stays the file's).
        (Protect, RangeBacking::Window, Some((start, run_len))) => {
            let Some(ceiling) = model.protection_ceiling(request.range) else {
                return refuse(pending, &mut model, Leave::RootUnavailable);
            };
            if request.protection.bits() & !ceiling.bits() != 0 {
                return refuse(pending, &mut model, Leave::EditRefused);
            }
            let edit = GuestPermissionEdit {
                va: start,
                len: run_len,
                readable: request.protection.bits() & PROT_READ != 0,
                writable: request.protection.bits() & PROT_WRITE != 0,
                executable: request.protection.bits() & PROT_EXEC != 0,
                cow_ceiling: None,
                absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
            };
            match editor.protect_window_and_invalidate(
                carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
                edit,
            ) {
                Ok(()) => None,
                Err(GuestPermissionEditError::RollbackFailed) => crate::substrate::ring_fatal!(
                    carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
                    "el1::memory",
                    "EL1 shared file window permission rollback failed"
                ),
                Err(_) => return refuse(pending, &mut model, Leave::EditRefused),
            }
        }
        // The permission editor is the descriptor step of an mprotect and
        // of a stock adoption alike (prepared leaves stay invalid).
        (Protect, RangeBacking::Private | RangeBacking::Prepared, Some((start, run_len)))
        | (Prepare, RangeBacking::Prepared, Some((start, run_len)))
            if operation == Protect || adopts_stock =>
        {
            // An mprotect's request covers mapped VA only (the root refused an
            // unmapped page), and the root commits its protection for every
            // page, so a page with no descriptor is a lazy page (#3073). A
            // stock adoption has no such proof and stays exact.
            let (cow_ceiling, absent) = if operation == Protect {
                let Some(ceiling) = model.protection_ceiling(request.range) else {
                    return refuse(pending, &mut model, Leave::RootUnavailable);
                };
                let ceiling = GuestPermissionCeiling {
                    readable: ceiling.bits() & PROT_READ != 0,
                    writable: ceiling.bits() & PROT_WRITE != 0,
                    executable: ceiling.bits() & PROT_EXEC != 0,
                };
                (Some(ceiling), carrick_mmu_core::aarch64::AbsentLeaves::Lazy)
            } else {
                (None, carrick_mmu_core::aarch64::AbsentLeaves::Refuse)
            };
            let edit = GuestPermissionEdit {
                va: start,
                len: run_len,
                readable: request.protection.bits() & PROT_READ != 0,
                writable: request.protection.bits() & PROT_WRITE != 0,
                executable: request.protection.bits() & PROT_EXEC != 0,
                cow_ceiling,
                absent,
            };
            match editor.protect_and_invalidate(
                carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
                edit,
            ) {
                Ok(()) => None,
                Err(GuestPermissionEditError::RollbackFailed) => crate::substrate::ring_fatal!(
                    carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
                    "el1::memory",
                    "EL1 anonymous permission rollback failed"
                ),
                Err(_) => return refuse(pending, &mut model, Leave::EditRefused),
            }
        }
        (
            Retire | Prepare | Decommit | Discard,
            RangeBacking::Private | RangeBacking::Prepared,
            Some((start, run_len)),
        ) => {
            // The journal slot first: after the descriptor step the commit
            // must not fail for lack of room. The whole range is owed; its
            // pages without a terminal have nothing to return.
            let Ok(slot) = model.reserve_return(request.range) else {
                // This root's share or the shared table is full: settling
                // (and, for a full table, draining its holders) makes room.
                let _ = pending.cancel(&mut model);
                return DelegatedAnonymous::Settle(SettlementNeed::after_release(
                    model,
                    editor_guard,
                ));
            };
            match editor.retire_and_invalidate(
                mm,
                carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
                carrick_guest_arch::UserVa::new(start),
                carrick_guest_arch::GuestLen::new(run_len),
            ) {
                Ok(()) => Some(slot),
                Err(GuestRetirementError::RollbackFailed) => crate::substrate::ring_fatal!(
                    carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
                    "el1::memory",
                    "EL1 anonymous retirement rollback failed"
                ),
                // No leaf and no row changed. Undo this attempt's proposal
                // and release both guards before the table grows.
                Err(GuestRetirementError::ResidencyCapacity)
                    if matches!(growth, ResidencyGrowth::Available) =>
                {
                    model.release_return(slot);
                    let _ = pending.cancel(&mut model);
                    drop(model);
                    drop(editor_guard);
                    *growth = ResidencyGrowth::Needed;
                    return DelegatedAnonymous::Forward;
                }
                Err(_) => {
                    model.release_return(slot);
                    return refuse(pending, &mut model, Leave::EditRefused);
                }
            }
        }
        _ => return refuse(pending, &mut model, Leave::RootDeclined),
    };
    // SAFETY: this guard holds the exact MM's root with `request` pending and
    // its exact descriptor editor. Every descriptor edit and its ASID
    // invalidation completed above; no frame was granted, and none was
    // returned yet: a retirement's frames stay in the inventory as an owed
    // return, journaled in its reserved slot by the commit. The pending sequence names
    // this substrate transaction.
    let completion = unsafe {
        carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
            request,
            carrick_el1_abi::ReservationBackingReceipt {
                receipt: request.sequence.raw(),
                granted_bytes: 0,
                returned_bytes: 0,
            },
        )
    };
    let retired = owed_return.is_some();
    let completed = match (completion, owed_return) {
        (Some(completion), Some(slot)) => {
            pending.complete_deferring_return(frame, current, &mut model, completion, slot)
        }
        (Some(completion), None) => pending.complete(frame, current, &mut model, completion),
        (None, slot) => {
            if let Some(slot) = slot {
                model.release_return(slot);
            }
            Err(reservations::Refusal::Invalid)
        }
    };
    match completed {
        Ok(()) => DelegatedAnonymous::Served,
        // The descriptor edit is live but the root refused to commit it.
        Err(refusal) if retired => crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::memory",
            "EL1 anonymous retirement commit refused: {refusal:?}"
        ),
        Err(_) => refuse(pending, &mut model, Leave::RootUnavailable),
    }
}

/// The admitted root that owns syscall `nr` when it is a delegated MM's
/// anonymous `brk`/`mmap`/`munmap`/`mremap`/`mprotect`/`madvise` (`None`: the MM keeps the
/// paths it had before admission).
pub fn delegated_anonymous_root<
    G: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    nr: u64,
    current: &CurrentTask,
    spaces: SpaceAccess<'_, C>,
    table: &carrick_core::mm::reservation::SharedReservations<LinuxReservationPolicy, G>,
) -> Option<(
    carrick_el1_abi::ReservationMm,
    carrick_sched_core::spaces::SpaceIndex,
)> {
    if !matches!(
        nr,
        SYS_BRK | SYS_MUNMAP | SYS_MREMAP | SYS_MMAP | SYS_MPROTECT | SYS_MADVISE
    ) {
        return None;
    }
    let mm_key = current.mm.key.load(Ordering::Acquire);
    let mm = carrick_el1_abi::ReservationMm::new(mm_key)?;
    let index = spaces.find(mm_key)?;
    table.admitted(index.index(), mm).then_some((mm, index))
}

/// Try to retire a complete resident private-anonymous `munmap(2)` range in
/// EL1. Policy and backing retirement still cross one host boundary after a
/// successful edit; every mapping shape that is not proven by live tagged
/// terminals stays on the existing host path without mutation.
pub fn try_serve_munmap<E: AnonymousRetirementEditor>(
    frame: &(impl AnonymousCallView + ?Sized),
    current_tasks: &[CurrentTask],
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    editor: &mut E,
) -> MunmapDisposition {
    if frame.canonical().raw() != SYS_MUNMAP {
        return MunmapDisposition::Forward;
    }
    let address = frame.arguments()[0];
    let requested_len = frame.arguments()[1];
    if !address.is_multiple_of(PAGE_SIZE) || requested_len == 0 {
        return MunmapDisposition::Return(-EINVAL);
    }
    let Some(len) = requested_len
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value & !(PAGE_SIZE - 1))
    else {
        return MunmapDisposition::Return(-ENOMEM);
    };
    if address.checked_add(len).is_none() {
        return MunmapDisposition::Return(-ENOMEM);
    }
    let Some(task) = current_tasks.get(frame.task_index()) else {
        return MunmapDisposition::Forward;
    };
    let mm_key = task.mm.key.load(Ordering::Acquire);
    let Some(index) = spaces.find(mm_key) else {
        return MunmapDisposition::Forward;
    };
    let Some(grant) = spaces.grant(index, mm_key) else {
        return MunmapDisposition::Forward;
    };
    let Some(owner) = frame
        .slot()
        .map(carrick_sched_core::EditorHolder::from_slot)
    else {
        return MunmapDisposition::Forward;
    };
    let Some(_guard) = spaces.try_begin_edit(index, mm_key, owner) else {
        return MunmapDisposition::Forward;
    };
    let Some(generation) = AnonymousEditGeneration::resident() else {
        return MunmapDisposition::Forward;
    };
    let Some(mm) = carrick_el1_abi::ReservationMm::new(mm_key) else {
        return MunmapDisposition::Forward;
    };
    editor.bind_resident_edit(generation);
    match editor.retire_and_invalidate(
        mm,
        carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
        carrick_guest_arch::UserVa::new(address),
        carrick_guest_arch::GuestLen::new(len),
    ) {
        Ok(()) => MunmapDisposition::Retired,
        Err(GuestRetirementError::BadRange) => MunmapDisposition::Return(-EINVAL),
        Err(
            GuestRetirementError::TableOutsidePrimary
            | GuestRetirementError::MissingTable
            | GuestRetirementError::NotPrivateAnonymous
            | GuestRetirementError::ResidencyBusy
            // The host venue retires the range on its own ledger.
            | GuestRetirementError::ResidencyCapacity,
        ) => MunmapDisposition::Forward,
        Err(GuestRetirementError::RollbackFailed) => crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::memory",
            "EL1 anonymous retirement rollback failed"
        ),
    }
}

/// Try to serve canonical AArch64 `mprotect(2)` for a fully resident
/// private-anonymous range. Every other mapping shape remains on the host path.
pub fn try_serve_mprotect<E: AnonymousPermissionEditor>(
    frame: &(impl AnonymousCallView + ?Sized),
    current_tasks: &[CurrentTask],
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    editor: &mut E,
) -> MprotectDisposition {
    if frame.canonical().raw() != SYS_MPROTECT {
        return MprotectDisposition::Forward;
    }
    let address = frame.arguments()[0];
    let requested_len = frame.arguments()[1];
    let prot = frame.arguments()[2];
    if !address.is_multiple_of(PAGE_SIZE) || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return MprotectDisposition::Return(-EINVAL);
    }
    if requested_len == 0 {
        return MprotectDisposition::Forward;
    }
    let Some(len) = requested_len
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value & !(PAGE_SIZE - 1))
    else {
        return MprotectDisposition::Return(-EINVAL);
    };
    if address.checked_add(len).is_none() {
        return MprotectDisposition::Return(-EINVAL);
    }
    let Some(task) = current_tasks.get(frame.task_index()) else {
        return MprotectDisposition::Forward;
    };
    let mm_key = task.mm.key.load(Ordering::Acquire);
    let Some(index) = spaces.find(mm_key) else {
        return MprotectDisposition::Forward;
    };
    let Some(grant) = spaces.grant(index, mm_key) else {
        return MprotectDisposition::Forward;
    };
    let Some(owner) = frame
        .slot()
        .map(carrick_sched_core::EditorHolder::from_slot)
    else {
        return MprotectDisposition::Forward;
    };
    let Some(guard) = spaces.try_begin_edit(index, mm_key, owner) else {
        return MprotectDisposition::Forward;
    };
    // Decided before the tables change: this editor is the only producer, so
    // room now is room when the edit is recorded.
    let journal_room = guard.journal_has_room();
    let edit = GuestPermissionEdit {
        va: address,
        len,
        readable: prot & PROT_READ != 0,
        writable: prot & PROT_WRITE != 0,
        executable: prot & PROT_EXEC != 0,
        cow_ceiling: None,
        absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
    };
    let Some(generation) = AnonymousEditGeneration::resident() else {
        return MprotectDisposition::Forward;
    };
    editor.bind_resident_edit(generation);
    match editor.protect_and_invalidate(
        carrick_guest_arch::AddressSpaceRegister::from_register(grant.ttbr0),
        edit,
    ) {
        Ok(()) if journal_room => {
            // The host applies this, in order, before it next reads the
            // MM's VMA rows; no exit now.
            let recorded = guard.journal_protect(address, address + len, (prot & 7) as u8);
            debug_assert!(recorded.is_ok());
            MprotectDisposition::Return(0)
        }
        Ok(()) => MprotectDisposition::ReturnWithWork,
        Err(GuestPermissionEditError::BadRange) => MprotectDisposition::Return(-EINVAL),
        Err(GuestPermissionEditError::PermissionWidening) => MprotectDisposition::Forward,
        Err(
            GuestPermissionEditError::TableOutsidePrimary
            | GuestPermissionEditError::MissingTable
            | GuestPermissionEditError::NotPrivateAnonymous
            | GuestPermissionEditError::Manager(_),
        ) => MprotectDisposition::Forward,
        Err(GuestPermissionEditError::RollbackFailed) => crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::memory",
            "EL1 anonymous permission rollback failed"
        ),
    }
}

#[cfg(test)]
mod tests {
    /// #3312: every refusal an owed return's settlement can meet is a
    /// broken invariant with its own stable code, never contention or a
    /// guest answer: both venues end the run with it.
    #[test]
    fn owed_terminal_refusals_are_broken_invariants() {
        use carrick_core_abi::service::refusal::{BrokenReason, ServiceRefusal};
        for (refusal, reason, code) in [
            (
                OwedTerminalRefusal::BadRange,
                BrokenReason::OwedReturnBadRange,
                12,
            ),
            (
                OwedTerminalRefusal::Unreadable,
                BrokenReason::OwedReturnUnreadable,
                11,
            ),
            (
                OwedTerminalRefusal::LiveTerminal {
                    owed_va: 0x60_0000_0000,
                    owed_len: 0x1_0000,
                    at: 0x60_0000_0000,
                    level: 3,
                    descriptor: 0x0360_009b_4021_0f43,
                },
                BrokenReason::OwedReturnLiveTerminal,
                10,
            ),
        ] {
            assert_eq!(refusal.broken(), reason);
            assert_eq!(refusal.broken().code(), code);
            assert!(ServiceRefusal::Broken(refusal.broken()).is_fatal());
        }
        assert_eq!(BrokenReason::OwedReturnChangedUnderExclusion.code(), 13);
    }

    #[test]
    fn x86_private_classifier_regression() {
        use carrick_mmu_core::x86::descriptor_txn::{PREPARED, PRESENT, PRIVATE, RETIRED};
        let root = 0x1000;
        for (leaf, expected) in [
            (0x5000 | PRIVATE | PRESENT, RangeBacking::Private),
            (0x5000 | PRIVATE | PREPARED, RangeBacking::Prepared),
            (0x5000 | PRIVATE | RETIRED, RangeBacking::Retired),
            (0x5000 | PRESENT, RangeBacking::Foreign),
            (PRIVATE, RangeBacking::Foreign),
            (0, RangeBacking::Empty),
        ] {
            let read = |pa| match pa {
                0x1000 => Some(0x2000 | 7),
                0x2000 => Some(0x3000 | 7),
                0x3000 => Some(0x4000 | 7),
                0x4000 => Some(leaf),
                _ => None,
            };
            assert_eq!(
                classify_anonymous_range::<X86AnonymousDecode>(&read, root, 0, 4096).summary,
                expected
            );
        }
    }

    /// #1338: a host-mapped leaf is a window page only inside a window node
    /// the caller named; anywhere else, or beside a private terminal, it
    /// stays foreign, so a munmap never unlinks a leaf it cannot account.
    #[test]
    fn x86_window_classifier_names_only_window_node_leaves() {
        use carrick_mmu_core::x86::descriptor_txn::{PRESENT, PRIVATE, WRITE};
        let root = 0x1000;
        let window_leaf = 0x9000 | PRESENT | WRITE;
        for (leaves, windows, expected) in [
            (
                [window_leaf, 0],
                &[(0u64, 0x2000u64)][..],
                RangeBacking::Window,
            ),
            (
                [window_leaf, window_leaf],
                &[(0, 0x2000)][..],
                RangeBacking::Window,
            ),
            ([window_leaf, 0], &[][..], RangeBacking::Foreign),
            ([0, window_leaf], &[(0, 0x1000)][..], RangeBacking::Foreign),
            (
                [window_leaf, 0x5000 | PRIVATE | PRESENT],
                &[(0, 0x1000)][..],
                RangeBacking::Foreign,
            ),
            ([0, 0], &[(0, 0x2000)][..], RangeBacking::Empty),
        ] {
            let read = |pa| match pa {
                0x1000 => Some(0x2000 | 7),
                0x2000 => Some(0x3000 | 7),
                0x3000 => Some(0x4000 | 7),
                0x4000 => Some(leaves[0]),
                0x4008 => Some(leaves[1]),
                _ => None,
            };
            let backing =
                classify_window_range::<X86AnonymousDecode>(&read, root, 0, 0x2000, windows);
            assert_eq!(backing.summary, expected, "{leaves:x?} in {windows:x?}");
            if expected == RangeBacking::Foreign {
                assert_eq!(backing.foreign, ForeignBacking::HostOwnedLeaf);
            }
        }
    }

    #[test]
    fn x86_classifier_skips_absent_subtrees() {
        use core::cell::Cell;
        let reads = Cell::new(0);
        let read = |pa| {
            reads.set(reads.get() + 1);
            (pa == 0x1000).then_some(0)
        };
        let backing = classify_anonymous_range::<X86AnonymousDecode>(&read, 0x1000, 0, 1 << 39);
        assert_eq!(backing.summary, RangeBacking::Empty);
        assert_eq!(reads.get(), 1);
    }

    use super::*;

    #[derive(Default)]
    struct RecordingEditor<'a> {
        owner_probe: Option<(&'a AddressSpaces, NonZeroU64)>,
        generation: Option<AnonymousEditGeneration>,
        calls: Vec<(u64, GuestPermissionEdit)>,
        result: Option<GuestPermissionEditError>,
    }

    impl AnonymousPermissionEditor for RecordingEditor<'_> {
        fn bind_resident_edit(&mut self, generation: AnonymousEditGeneration) {
            self.generation = Some(generation);
        }
        fn protect_and_invalidate(
            &mut self,
            ttbr0: carrick_guest_arch::AddressSpaceRegister,
            edit: GuestPermissionEdit,
        ) -> Result<(), GuestPermissionEditError> {
            let ttbr0 = ttbr0.raw();
            assert!(
                self.generation.is_some(),
                "resident edit must own an operation generation"
            );
            if let Some((spaces, owner)) = self.owner_probe {
                assert_eq!(
                    spaces.active_editor(spaces.find(17).unwrap()),
                    carrick_sched_core::EditorHolder::from_owner_u64(owner)
                );
            }
            self.calls.push((ttbr0, edit));
            self.result.map_or(Ok(()), Err)
        }
    }

    fn fixture(prot: u64) -> (TrapFrame, [CurrentTask; 1], AddressSpaces, u64) {
        let mm = 17;
        let ttbr0 = (9_u64 << 48) | 0x8800_0000_0000;
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(mm, ttbr0, ttbr0).unwrap();
        spaces.open(index);
        let mut frame = TrapFrame::default();
        frame.x[8] = SYS_MPROTECT;
        frame.x[0] = 0x6000_0000;
        frame.x[1] = 0x2001;
        frame.x[2] = prot;
        (frame, [task], spaces, ttbr0)
    }

    #[test]
    fn native_memory_call_uses_projected_task_and_actual_editor_slot() {
        use carrick_guest_arch::UserVa;
        use carrick_sched_core::SlotId;
        let (frame, [task], spaces, ttbr0) = fixture(PROT_READ);
        let tasks = [CurrentTask::new(), task];
        let args = [frame.x[0], frame.x[1], frame.x[2], 0, 0, 0];
        let ordinal = carrick_core::CallOrdinal::from_raw(SYS_MPROTECT);
        let call = AnonymousCall::new(
            ordinal,
            args,
            1,
            SlotId::from_index(7).unwrap(),
            UserVa::new(0x40004),
        );
        let mut editor = RecordingEditor {
            owner_probe: Some((&spaces, NonZeroU64::new(8).unwrap())),
            ..RecordingEditor::default()
        };
        assert_eq!(
            try_serve_mprotect(
                &call,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor,
            ),
            MprotectDisposition::Return(0),
        );
        assert_eq!(editor.calls.len(), 1);
        assert_eq!(editor.calls[0].0, ttbr0);
        assert_eq!(spaces.active_editor(spaces.find(17).unwrap()), None);
        let ordinal = carrick_core::CallOrdinal::from_raw(SYS_MUNMAP);
        let call = AnonymousCall::new(
            ordinal,
            args,
            1,
            SlotId::from_index(7).unwrap(),
            UserVa::new(0x40004),
        );
        let mut editor = RecordingRetirementEditor {
            owner_probe: Some((&spaces, NonZeroU64::new(8).unwrap())),
            ..RecordingRetirementEditor::default()
        };
        assert_eq!(
            try_serve_munmap(
                &call,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor,
            ),
            MunmapDisposition::Retired,
        );
        assert_eq!(editor.calls, vec![(ttbr0, args[0], 0x3000)]);
    }
    #[test]
    fn invalid_arm_slot_refuses_mprotect_before_editing() {
        let (mut frame, tasks, spaces, _) = fixture(PROT_READ);
        frame.slot = u64::MAX;
        let mut editor = RecordingEditor::default();
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                SpaceAccess::source_free(&spaces),
                &mut editor,
            ),
            MprotectDisposition::Forward,
        );
        assert!(editor.calls.is_empty());
        assert_eq!(spaces.active_editor(spaces.find(17).unwrap()), None);
    }

    #[test]
    fn resident_anonymous_mprotect_rounds_and_edits_under_exact_mm_guard() {
        let (frame, tasks, spaces, ttbr0) = fixture(PROT_READ);
        let mut editor = RecordingEditor::default();
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor
            ),
            MprotectDisposition::Return(0)
        );
        assert_eq!(
            editor.calls,
            vec![(
                ttbr0,
                GuestPermissionEdit {
                    va: frame.x[0],
                    len: 0x3000,
                    readable: true,
                    writable: false,
                    executable: false,
                    cow_ceiling: None,
                    absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
                }
            )]
        );
        assert_eq!(spaces.active_editor(spaces.find(17).unwrap()), None);
        // The host learns of the edit from the journal, not from an exit.
        let mut seen = Vec::new();
        assert_eq!(spaces.drain_vma_journal(17, |edit| seen.push(edit)), 1);
        assert_eq!(
            seen,
            vec![carrick_sched_core::VmaEdit {
                start: frame.x[0],
                end: frame.x[0] + 0x3000,
                prot: PROT_READ as u8,
            }]
        );
    }

    #[test]
    fn a_full_journal_leaves_with_work_and_never_loses_an_edit() {
        let (frame, tasks, spaces, _) = fixture(PROT_READ);
        for _ in 0..carrick_sched_core::VMA_JOURNAL_ENTRIES {
            let mut editor = RecordingEditor::default();
            assert_eq!(
                try_serve_mprotect(
                    &frame,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &mut editor
                ),
                MprotectDisposition::Return(0)
            );
        }
        // Full: the hardware edit still happens, but the host must cross.
        let mut editor = RecordingEditor::default();
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor
            ),
            MprotectDisposition::ReturnWithWork
        );
        assert_eq!(editor.calls.len(), 1);
        assert_eq!(
            spaces.pending_vma_edits(17),
            carrick_sched_core::VMA_JOURNAL_ENTRIES as u64
        );
        // The host drains, and EL1 journals again.
        assert_eq!(
            spaces.drain_vma_journal(17, |_| {}),
            carrick_sched_core::VMA_JOURNAL_ENTRIES
        );
        let mut editor = RecordingEditor::default();
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor
            ),
            MprotectDisposition::Return(0)
        );
    }

    #[test]
    fn a_refused_or_forwarded_mprotect_journals_nothing() {
        let (frame, tasks, spaces, _) = fixture(PROT_READ);
        let mut refused = RecordingEditor {
            result: Some(GuestPermissionEditError::BadRange),
            ..RecordingEditor::default()
        };
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut refused
            ),
            MprotectDisposition::Return(-EINVAL)
        );
        let mut widening = RecordingEditor {
            result: Some(GuestPermissionEditError::PermissionWidening),
            ..RecordingEditor::default()
        };
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut widening
            ),
            MprotectDisposition::Forward
        );
        assert_eq!(spaces.pending_vma_edits(17), 0);
    }

    #[test]
    fn ineligible_mapping_and_permission_widening_forward() {
        let (frame, tasks, spaces, _) = fixture(PROT_READ | PROT_WRITE);
        let mut ineligible = RecordingEditor {
            result: Some(GuestPermissionEditError::NotPrivateAnonymous),
            ..RecordingEditor::default()
        };
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut ineligible
            ),
            MprotectDisposition::Forward
        );

        let mut widening = RecordingEditor {
            result: Some(GuestPermissionEditError::PermissionWidening),
            ..RecordingEditor::default()
        };
        assert_eq!(
            try_serve_mprotect(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut widening
            ),
            MprotectDisposition::Forward
        );
    }

    #[derive(Default)]
    struct RecordingRetirementEditor<'a> {
        owner_probe: Option<(&'a AddressSpaces, NonZeroU64)>,
        generation: Option<AnonymousEditGeneration>,
        calls: Vec<(u64, u64, u64)>,
        result: Option<GuestRetirementError>,
    }

    impl AnonymousRetirementEditor for RecordingRetirementEditor<'_> {
        fn bind_resident_edit(&mut self, generation: AnonymousEditGeneration) {
            self.generation = Some(generation);
        }
        fn retire_and_invalidate(
            &mut self,
            _mm: carrick_el1_abi::ReservationMm,
            ttbr0: carrick_guest_arch::AddressSpaceRegister,
            address: carrick_guest_arch::UserVa,
            len: carrick_guest_arch::GuestLen,
        ) -> Result<(), GuestRetirementError> {
            let ttbr0 = ttbr0.raw();
            let address = address.raw();
            let len = len.raw();
            assert!(
                self.generation.is_some(),
                "resident retirement must own an operation generation"
            );
            if let Some((spaces, owner)) = self.owner_probe {
                assert_eq!(
                    spaces.active_editor(spaces.find(17).unwrap()),
                    carrick_sched_core::EditorHolder::from_owner_u64(owner)
                );
            }
            self.calls.push((ttbr0, address, len));
            self.result.map_or(Ok(()), Err)
        }
    }

    #[test]
    fn resident_anonymous_munmap_retires_under_exact_mm_guard() {
        let (mut frame, tasks, spaces, ttbr0) = fixture(PROT_READ | PROT_WRITE);
        frame.x[8] = SYS_MUNMAP;
        frame.x[1] = 0x2001;
        let mut editor = RecordingRetirementEditor::default();
        assert_eq!(
            try_serve_munmap(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor
            ),
            MunmapDisposition::Retired
        );
        assert_eq!(editor.calls, vec![(ttbr0, frame.x[0], 0x3000)]);
        assert_eq!(spaces.active_editor(spaces.find(17).unwrap()), None);
    }

    #[test]
    fn malformed_or_ineligible_munmap_preserves_linux_fallback() {
        let (mut frame, tasks, spaces, _) = fixture(PROT_READ | PROT_WRITE);
        frame.x[8] = SYS_MUNMAP;
        frame.x[0] += 1;
        let mut editor = RecordingRetirementEditor::default();
        assert_eq!(
            try_serve_munmap(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor
            ),
            MunmapDisposition::Return(-EINVAL)
        );
        assert!(editor.calls.is_empty());

        frame.x[0] -= 1;
        editor.result = Some(GuestRetirementError::NotPrivateAnonymous);
        assert_eq!(
            try_serve_munmap(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor
            ),
            MunmapDisposition::Forward
        );

        frame.x[1] = 0;
        editor.result = None;
        assert_eq!(
            try_serve_munmap(
                &frame,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &mut editor
            ),
            MunmapDisposition::Return(-EINVAL)
        );
    }

    mod delegated {
        use super::super::reservations::{
            DEFERRED_RETURNS, DeferredReturn, Layout, Refusal, SharedReservations,
        };
        use super::super::*;
        use carrick_el1_abi::{
            Counters, ReservationMm, ReservationProtection, ReservationRange, ReservationSequence,
        };
        use std::boxed::Box;

        include!("memory/live_peer_tests.rs");
        const ARENA: u64 = 0x100000;

        fn table() -> Box<SharedReservations> {
            // Every atomic and node is zero-valid; root state is MaybeUninit.
            let ptr = unsafe {
                std::alloc::alloc_zeroed(std::alloc::Layout::new::<SharedReservations>())
            };
            assert!(!ptr.is_null());
            unsafe { Box::from_raw(ptr.cast()) }
        }
        fn layout() -> Layout {
            Layout {
                heap: ReservationRange::new(0x1000, ARENA).unwrap(),
                arena: ReservationRange::new(ARENA, 0x1000000).unwrap(),
                brk: 0x1000,
                address_limit: u64::MAX,
                data_limit: u64::MAX,
                external_address_bytes: 0,
                external_data_bytes: 0,
            }
        }

        /// One MM: its published address space, its root (admitted or
        /// not) in the same slot, and a task running in it.
        struct Mm {
            key: u64,
            ttbr0: u64,
            task: CurrentTask,
        }
        fn mm(spaces: &AddressSpaces, table: &SharedReservations, key: u64, admit: bool) -> Mm {
            mm_at_root(spaces, table, key, admit, (key << 48) | 0x8800_0000_0000)
        }
        fn mm_at_root(
            spaces: &AddressSpaces,
            table: &SharedReservations,
            key: u64,
            admit: bool,
            ttbr0: u64,
        ) -> Mm {
            let index = spaces.publish_closed(key, ttbr0, ttbr0).unwrap();
            spaces.open(index);
            let raw = ReservationMm::new(key).unwrap();
            table.publish(index.index(), raw, layout()).unwrap();
            if admit {
                table
                    .lock(index.index(), raw)
                    .unwrap()
                    .finish_import()
                    .unwrap();
            }
            let task = CurrentTask::new();
            task.execution.task.store(key + 100, Ordering::Relaxed);
            task.mm.thread_generation.store(11, Ordering::Relaxed);
            task.mm.key.store(key, Ordering::Relaxed);
            Mm { key, ttbr0, task }
        }
        fn root<'a>(
            spaces: &AddressSpaces,
            table: &'a SharedReservations,
            mm: &Mm,
        ) -> reservations::Reservations<'a> {
            table
                .lock_with_context(
                    spaces.find(mm.key).unwrap().index(),
                    ReservationMm::new(mm.key).unwrap(),
                )
                .unwrap()
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Call {
            Probe(u64, u64, u64),
            Protect(u64, GuestPermissionEdit),
            Retire(u64, u64, u64),
        }
        struct Editor {
            live: Option<Arc<LiveTables>>,
            backing: RangeBacking,
            protect: Option<GuestPermissionEditError>,
            /// `(mm, start, end)` of this MM's live first-touch stock.
            stock: Option<(u64, u64, u64)>,
            /// Backed runs to report; `None`: the whole queried range.
            runs: Option<&'static [(u64, u64)]>,
            calls: Vec<Call>,
            sequences: Vec<ReservationSequence>,
            /// How many retirements still answer `ResidencyCapacity`.
            retire_capacity: usize,
            grow_refused: bool,
            growths: usize,
        }
        impl Editor {
            fn over(backing: RangeBacking) -> Self {
                Self {
                    live: None,
                    backing,
                    protect: None,
                    stock: None,
                    runs: None,
                    calls: Vec::new(),
                    sequences: Vec::new(),
                    retire_capacity: 0,
                    grow_refused: false,
                    growths: 0,
                }
            }
        }
        impl AnonymousBackingProbe for Editor {
            fn bind_operation(&mut self, sequence: ReservationSequence) {
                self.sequences.push(sequence);
            }
            fn backing(
                &mut self,
                ttbr0: carrick_guest_arch::AddressSpaceRegister,
                va: carrick_guest_arch::UserVa,
                len: carrick_guest_arch::GuestLen,
            ) -> Stage1Backing {
                let ttbr0 = ttbr0.raw();
                let va = va.raw();
                let len = len.raw();
                self.calls.push(Call::Probe(ttbr0, va, len));
                match self.runs {
                    Some(runs) => Stage1Backing::with_runs(self.backing, runs),
                    None if matches!(
                        self.backing,
                        RangeBacking::Private | RangeBacking::Prepared
                    ) =>
                    {
                        Stage1Backing::with_runs(self.backing, &[(va, va + len)])
                    }
                    None => Stage1Backing::of(self.backing),
                }
            }
            fn stock_span(
                &mut self,
                mm_key: carrick_el1_abi::ReservationMm,
                va: carrick_guest_arch::UserVa,
            ) -> Option<carrick_guest_arch::UserRange> {
                let mm_key = mm_key.raw();
                let va = va.raw();
                let raw_span = self
                    .stock
                    .filter(|&(mm, start, end)| mm == mm_key && start <= va && va < end)
                    .map(|(_, start, end)| (start, end));
                raw_span.and_then(|(start, end)| {
                    carrick_guest_arch::UserRange::checked(
                        carrick_guest_arch::UserVa::new(start),
                        carrick_guest_arch::GuestLen::new(end.checked_sub(start)?),
                    )
                })
            }
        }
        impl AnonymousPermissionEditor for Editor {
            fn protect_and_invalidate(
                &mut self,
                ttbr0: carrick_guest_arch::AddressSpaceRegister,
                edit: GuestPermissionEdit,
            ) -> Result<(), GuestPermissionEditError> {
                let ttbr0 = ttbr0.raw();
                self.calls.push(Call::Protect(ttbr0, edit));
                if let Some(live) = &self.live {
                    live.protect(*self.sequences.last().unwrap(), edit);
                }
                self.protect.map_or(Ok(()), Err)
            }
        }
        impl AnonymousRetirementEditor for Editor {
            fn retire_and_invalidate(
                &mut self,
                _mm: carrick_el1_abi::ReservationMm,
                ttbr0: carrick_guest_arch::AddressSpaceRegister,
                address: carrick_guest_arch::UserVa,
                len: carrick_guest_arch::GuestLen,
            ) -> Result<(), GuestRetirementError> {
                let ttbr0 = ttbr0.raw();
                let address = address.raw();
                let len = len.raw();
                self.calls.push(Call::Retire(ttbr0, address, len));
                if self.retire_capacity > 0 {
                    self.retire_capacity -= 1;
                    return Err(GuestRetirementError::ResidencyCapacity);
                }
                if let Some(live) = &self.live {
                    live.retire(*self.sequences.last().unwrap(), address, len);
                }
                Ok(())
            }
            fn grow_residency(&mut self) -> bool {
                self.growths += 1;
                !self.grow_refused
            }
        }

        fn syscall(
            mm: &Mm,
            spaces: &AddressSpaces,
            table: &SharedReservations,
            counters: &Counters,
            editor: &mut Editor,
            nr: u64,
            args: [u64; 6],
        ) -> (DelegatedAnonymous, i64) {
            syscall_with_file(mm, spaces, table, counters, editor, nr, args, None)
        }

        #[allow(clippy::too_many_arguments)]
        fn syscall_with_file(
            mm: &Mm,
            spaces: &AddressSpaces,
            table: &SharedReservations,
            counters: &Counters,
            editor: &mut Editor,
            nr: u64,
            args: [u64; 6],
            file: Option<carrick_el1_abi::HostBackingIdentity>,
        ) -> (DelegatedAnonymous, i64) {
            let mut frame = TrapFrame {
                elr: 0x40004,
                ..TrapFrame::default()
            };
            frame.x[8] = nr;
            frame.x[..6].copy_from_slice(&args);
            let served_before = counters.served[nr as usize].load(Ordering::Relaxed);
            let forwarded_before = counters.forwarded[nr as usize].load(Ordering::Relaxed);
            let route = serve_delegated_mapping(
                &mut frame,
                counters,
                &mm.task,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(spaces),
                table,
                editor,
                NativeMapping {
                    file: file.map(NativeFileSource::Copied),
                    origin: ServiceOrigin::Initial,
                },
            );
            assert_eq!(
                counters.served[nr as usize].load(Ordering::Relaxed),
                served_before,
                "resource primitive cannot publish entry completion"
            );
            assert_eq!(
                counters.forwarded[nr as usize].load(Ordering::Relaxed),
                forwarded_before,
                "resource primitive cannot publish entry refusal"
            );
            // This fixture models the caller's Linux boundary after the actual
            // resource primitive, keeping all historical final-count assertions.
            match route {
                DelegatedAnonymous::Served => {
                    counters.served[nr as usize].fetch_add(1, Ordering::Relaxed);
                }
                DelegatedAnonymous::Forward => {
                    counters.forwarded[nr as usize].fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            (route, frame.x[0] as i64)
        }
        /// V8 reserves its code range with MAP_NORESERVE before granting RWX.
        /// No untouched page needs backing or a host publication for this edit.
        #[test]
        fn two_isa_noreserve_code_range_stays_owner_admitted() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            const LENGTH: u64 = 256 * 1024 * 1024;
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                let spaces = AddressSpaces::new();
                let table = table();
                let key = 17;
                let index = spaces.publish_closed(key, LIVE_ROOT, LIVE_ROOT).unwrap();
                spaces.open(index);
                let mm = ReservationMm::new(key).unwrap();
                let mut geometry = layout();
                geometry.arena = ReservationRange::new(ARENA, ARENA + LENGTH).unwrap();
                table.publish(index.index(), mm, geometry).unwrap();
                table
                    .lock(index.index(), mm)
                    .unwrap()
                    .finish_import()
                    .unwrap();
                let task = CurrentTask::new();
                task.execution.task.store(117, Ordering::Relaxed);
                task.mm.thread_generation.store(11, Ordering::Relaxed);
                task.mm.key.store(key, Ordering::Relaxed);
                let counters = Counters::new();
                let mut editor = Editor::over(RangeBacking::Empty);
                let mut invoke = |nr, args| {
                    let mut native = AnonymousCall::new(
                        carrick_core::CallOrdinal::from_raw(nr),
                        args,
                        0,
                        SlotId::from_index(7).unwrap(),
                        UserVa::new(0x40004),
                    );
                    let mut arm = TrapFrame::default();
                    arm.x[8] = nr;
                    arm.x[..6].copy_from_slice(&args);
                    let call: &mut dyn AnonymousCallView = match isa {
                        GuestIsa::Aarch64 => &mut arm,
                        GuestIsa::X86_64 => &mut native,
                    };
                    assert_eq!(
                        serve_delegated_anonymous(
                            call,
                            &counters,
                            &task,
                            carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                                &spaces
                            ),
                            &*table,
                            &mut editor,
                            None,
                        ),
                        DelegatedAnonymous::Served,
                        "{isa:?} nr={nr}"
                    );
                    call.result().0 as i64
                };
                assert_eq!(
                    invoke(
                        SYS_MMAP,
                        [
                            ARENA,
                            LENGTH,
                            0,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                            u64::MAX,
                            0
                        ]
                    ),
                    ARENA as i64
                );
                assert_eq!(
                    invoke(SYS_MPROTECT, [ARENA + 4096, LENGTH - 8192, 7, 0, 0, 0]),
                    0
                );
                let mut model = table.lock(index.index(), mm).unwrap();
                assert!(model.is_admitted());
                let mut rows = Vec::new();
                model
                    .observe_range(
                        ReservationRange::new(ARENA, ARENA + LENGTH).unwrap(),
                        &mut |row| rows.push(row),
                    )
                    .unwrap();
                assert_eq!(rows.len(), 3);
                assert_eq!(rows[0].protection, ReservationProtection::NONE);
                assert_eq!(
                    rows[1].protection,
                    ReservationProtection::READ_WRITE_EXECUTE
                );
                assert_eq!(rows[2].protection, ReservationProtection::NONE);
                drop(model);
                assert_eq!(invoke(SYS_MUNMAP, [ARENA, LENGTH, 0, 0, 0, 0]), 0);
                assert_eq!(editor.calls.len(), 3, "one backing probe per operation");
                assert!(
                    editor
                        .calls
                        .iter()
                        .all(|call| matches!(call, Call::Probe(..))),
                    "hidden reservations allocate no backing and edit no descriptors"
                );
            }
        }

        /// V8's large reserve-only shapes (mmap(2): `PROT_NONE | MAP_NORESERVE`)
        /// at 2 GiB and 4 GiB: the reservation, an RW sub-range commit and its
        /// alignment trims stay in the owner on both ISAs. No page is backed.
        #[test]
        fn two_isa_large_noreserve_reservation_commits_and_trims_in_owner() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            const GIB: u64 = 1024 * 1024 * 1024;
            const TRIM: u64 = 16 * 4096;
            for length in [2 * GIB, 4 * GIB] {
                for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                    let spaces = AddressSpaces::new();
                    let table = table();
                    let key = 17;
                    let index = spaces.publish_closed(key, LIVE_ROOT, LIVE_ROOT).unwrap();
                    spaces.open(index);
                    let mm = ReservationMm::new(key).unwrap();
                    let mut geometry = layout();
                    geometry.arena = ReservationRange::new(ARENA, ARENA + length).unwrap();
                    table.publish(index.index(), mm, geometry).unwrap();
                    table
                        .lock(index.index(), mm)
                        .unwrap()
                        .finish_import()
                        .unwrap();
                    let task = CurrentTask::new();
                    task.execution.task.store(117, Ordering::Relaxed);
                    task.mm.thread_generation.store(11, Ordering::Relaxed);
                    task.mm.key.store(key, Ordering::Relaxed);
                    let counters = Counters::new();
                    let mut editor = Editor::over(RangeBacking::Empty);
                    let mut invoke = |nr, args| {
                        let mut native = AnonymousCall::new(
                            carrick_core::CallOrdinal::from_raw(nr),
                            args,
                            0,
                            SlotId::from_index(7).unwrap(),
                            UserVa::new(0x40004),
                        );
                        let mut arm = TrapFrame::default();
                        arm.x[8] = nr;
                        arm.x[..6].copy_from_slice(&args);
                        let call: &mut dyn AnonymousCallView = match isa {
                            GuestIsa::Aarch64 => &mut arm,
                            GuestIsa::X86_64 => &mut native,
                        };
                        assert_eq!(
                            serve_delegated_anonymous(
                                call,
                                &counters,
                                &task,
                                carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                                    &spaces
                                ),
                                &*table,
                                &mut editor,
                                None,
                            ),
                            DelegatedAnonymous::Served,
                            "{isa:?} len={length:#x} nr={nr}"
                        );
                        call.result().0 as i64
                    };
                    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
                    assert_eq!(
                        invoke(SYS_MMAP, [0, length, 0, flags, u64::MAX, 0]),
                        ARENA as i64
                    );
                    assert_eq!(invoke(SYS_MPROTECT, [ARENA + TRIM, TRIM, 3, 0, 0, 0]), 0);
                    assert_eq!(invoke(SYS_MUNMAP, [ARENA, TRIM, 0, 0, 0, 0]), 0);
                    assert_eq!(
                        invoke(SYS_MUNMAP, [ARENA + length - TRIM, TRIM, 0, 0, 0, 0]),
                        0
                    );
                    let mut model = table.lock(index.index(), mm).unwrap();
                    assert!(model.is_admitted());
                    let mut rows = Vec::new();
                    model
                        .observe_range(
                            ReservationRange::new(ARENA, ARENA + length).unwrap(),
                            &mut |row| {
                                rows.push((row.range.start(), row.range.end(), row.protection))
                            },
                        )
                        .unwrap();
                    assert_eq!(
                        rows,
                        [
                            (
                                ARENA + TRIM,
                                ARENA + 2 * TRIM,
                                ReservationProtection::READ_WRITE
                            ),
                            (
                                ARENA + 2 * TRIM,
                                ARENA + length - TRIM,
                                ReservationProtection::NONE
                            ),
                        ],
                        "{isa:?} len={length:#x}"
                    );
                    drop(model);
                    assert!(
                        editor
                            .calls
                            .iter()
                            .all(|call| matches!(call, Call::Probe(..))),
                        "{isa:?} len={length:#x}: a reservation allocates no backing"
                    );
                }
            }
        }

        /// #3225: the delegated anonymous path takes the exact-MM editor, then
        /// the reservation root, the one order every other path uses. A live
        /// peer thread holds both: the call answers "not now" on the editor
        /// (the first lock in the order), not on the root. Once the peer
        /// drops its editor, the root is the remaining hold (Busy once), and
        /// once it drops the root the call is served. Both ISAs' call views.
        #[test]
        fn two_isa_anonymous_edit_takes_the_editor_before_the_root() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            use std::sync::mpsc::channel;
            use std::time::Duration;
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                let spaces = AddressSpaces::new();
                let table = table();
                let task = mm(&spaces, &table, 19, true);
                let counters = Counters::new();
                let (held_tx, held_rx) = channel();
                let (go_tx, go_rx) = channel::<()>();
                std::thread::scope(|scope| {
                    let spaces = &spaces;
                    let table = &*table;
                    let key = task.key;
                    scope.spawn(move || {
                        let index = spaces.find(key).unwrap();
                        let editor = spaces
                            .try_begin_edit(
                                index,
                                key,
                                carrick_sched_core::EditorHolder::from_worker(98).unwrap(),
                            )
                            .expect("the peer admits its editor");
                        let root = table
                            .lock_with_context::<carrick_sched_core::ThreadCtx>(
                                index.index(),
                                ReservationMm::new(key).unwrap(),
                            )
                            .expect("the peer takes the root under its editor");
                        held_tx.send("both").unwrap();
                        go_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        drop(editor);
                        held_tx.send("root").unwrap();
                        go_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        drop(root);
                        held_tx.send("none").unwrap();
                    });
                    let invoke = || {
                        let args = mmap_fixed(ARENA, 0x1000);
                        let mut native = AnonymousCall::new(
                            carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                            args,
                            0,
                            SlotId::from_index(7).unwrap(),
                            UserVa::new(0x40004),
                        );
                        let mut arm = TrapFrame {
                            elr: 0x40004,
                            ..TrapFrame::default()
                        };
                        arm.x[8] = SYS_MMAP;
                        arm.x[..6].copy_from_slice(&args);
                        let call: &mut dyn AnonymousCallView = match isa {
                            GuestIsa::Aarch64 => &mut arm,
                            GuestIsa::X86_64 => &mut native,
                        };
                        serve_delegated_anonymous(
                            call,
                            &counters,
                            &task.task,
                            carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                                spaces,
                            ),
                            table,
                            &mut Editor::over(RangeBacking::Empty),
                            None,
                        )
                    };
                    // The parked call's reprobe, in the same order: it names
                    // the release the call waits on, and touches no root
                    // while the editor is held.
                    let reprobe = || {
                        let args = mmap_fixed(ARENA, 0x1000);
                        let native = AnonymousCall::new(
                            carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                            args,
                            0,
                            SlotId::from_index(7).unwrap(),
                            UserVa::new(0x40004),
                        );
                        let mut arm = TrapFrame {
                            elr: 0x40004,
                            ..TrapFrame::default()
                        };
                        arm.x[8] = SYS_MMAP;
                        arm.x[..6].copy_from_slice(&args);
                        let call: &dyn AnonymousCallView = match isa {
                            GuestIsa::Aarch64 => &arm,
                            GuestIsa::X86_64 => &native,
                        };
                        probe_parked_anonymous_edit(
                            call,
                            &task.task,
                            carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                                spaces,
                            ),
                            table,
                            spaces.find(key).unwrap(),
                            ReservationMm::new(key).unwrap(),
                            7,
                            ServiceOrigin::Initial,
                            &crate::alloc::GLOBAL_ALLOCATOR,
                        )
                    };
                    let held = || held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    assert_eq!(held(), "both");
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Contended(SpaceWaitCause::Editor),
                        "{isa:?}: the editor is the first lock in the order"
                    );
                    assert_eq!(
                        reprobe(),
                        Some(Some(SpaceWaitCause::Editor)),
                        "{isa:?}: the reprobe parks on the editor, as the call did"
                    );
                    go_tx.send(()).unwrap();
                    assert_eq!(held(), "root");
                    assert_eq!(
                        reprobe(),
                        Some(Some(SpaceWaitCause::Reservations)),
                        "{isa:?}: the editor's release reruns the probe onto the held root"
                    );
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Contended(SpaceWaitCause::Reservations),
                        "{isa:?}: Busy once, on the root the peer still holds"
                    );
                    go_tx.send(()).unwrap();
                    assert_eq!(held(), "none");
                    assert_eq!(reprobe(), Some(None), "{isa:?}: both free: rerun");
                    assert_eq!(invoke(), DelegatedAnonymous::Served, "{isa:?}");
                });
            }
        }

        /// #3225 pre-review 2's P0: a parked call's reprobe decides, and only
        /// the replayed call commits. A live peer thread holds the editor, so
        /// a same-page `brk` answers "not now" on it. The peer releases it,
        /// and the reprobe (both locks free) must change nothing: a peer's
        /// `brk(0)` still reads the old break. Only the replay sets it. Both
        /// ISAs' call views.
        #[test]
        fn two_isa_parked_brk_reprobe_commits_nothing_before_its_replay() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            use std::sync::mpsc::channel;
            use std::time::Duration;
            const GROWN: u64 = 0x1800;
            const SAME_PAGE: u64 = 0x1900;
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                let spaces = AddressSpaces::new();
                let table = table();
                let task = mm(&spaces, &table, 23, true);
                let counters = Counters::new();
                let frame = |args: [u64; 6]| {
                    let native = AnonymousCall::new(
                        carrick_core::CallOrdinal::from_raw(SYS_BRK),
                        args,
                        0,
                        SlotId::from_index(7).unwrap(),
                        UserVa::new(0x40004),
                    );
                    let mut arm = TrapFrame {
                        elr: 0x40004,
                        ..TrapFrame::default()
                    };
                    arm.x[8] = SYS_BRK;
                    arm.x[..6].copy_from_slice(&args);
                    (native, arm)
                };
                let invoke = |requested: u64| {
                    let (mut native, mut arm) = frame([requested, 0, 0, 0, 0, 0]);
                    let call: &mut dyn AnonymousCallView = match isa {
                        GuestIsa::Aarch64 => &mut arm,
                        GuestIsa::X86_64 => &mut native,
                    };
                    let served = serve_delegated_anonymous(
                        call,
                        &counters,
                        &task.task,
                        carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                        &*table,
                        &mut Editor::over(RangeBacking::Empty),
                        None,
                    );
                    (served, call.result().0)
                };
                // The break leaves its page boundary, so the next request is
                // a same-page change.
                assert_eq!(
                    invoke(GROWN),
                    (DelegatedAnonymous::Served, GROWN),
                    "{isa:?}"
                );
                let (held_tx, held_rx) = channel();
                let (go_tx, go_rx) = channel::<()>();
                std::thread::scope(|scope| {
                    let spaces = &spaces;
                    let key = task.key;
                    scope.spawn(move || {
                        let index = spaces.find(key).unwrap();
                        let editor = spaces
                            .try_begin_edit(
                                index,
                                key,
                                carrick_sched_core::EditorHolder::from_worker(98).unwrap(),
                            )
                            .expect("the peer admits its editor");
                        held_tx.send(()).unwrap();
                        go_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        drop(editor);
                        held_tx.send(()).unwrap();
                    });
                    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    assert_eq!(
                        invoke(SAME_PAGE).0,
                        DelegatedAnonymous::Contended(SpaceWaitCause::Editor),
                        "{isa:?}: the same-page brk parks on the held editor"
                    );
                    go_tx.send(()).unwrap();
                    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                });
                let (native, arm) = frame([SAME_PAGE, 0, 0, 0, 0, 0]);
                let call: &dyn AnonymousCallView = match isa {
                    GuestIsa::Aarch64 => &arm,
                    GuestIsa::X86_64 => &native,
                };
                assert_eq!(
                    probe_parked_anonymous_edit(
                        call,
                        &task.task,
                        carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                        &*table,
                        spaces.find(task.key).unwrap(),
                        ReservationMm::new(task.key).unwrap(),
                        7,
                        ServiceOrigin::Initial,
                        &crate::alloc::GLOBAL_ALLOCATOR,
                    ),
                    Some(None),
                    "{isa:?}: both locks free: the reprobe reruns the call"
                );
                assert_eq!(
                    invoke(0),
                    (DelegatedAnonymous::Served, GROWN),
                    "{isa:?}: the reprobe committed nothing: the break is still the old one"
                );
                assert_eq!(
                    invoke(SAME_PAGE),
                    (DelegatedAnonymous::Served, SAME_PAGE),
                    "{isa:?}: the replay commits the change, once"
                );
                assert_eq!(
                    invoke(0),
                    (DelegatedAnonymous::Served, SAME_PAGE),
                    "{isa:?}"
                );
            }
        }

        /// A metadata allocator that runs `inside` before each allocation of
        /// the production allocator it wraps: the window in which
        /// provisioning must hold no editor and no root.
        struct Window<'a, F: Fn()> {
            inner: &'a crate::alloc::MetadataStorage,
            inside: F,
        }
        // SAFETY: allocation is the inner storage's, unchanged.
        unsafe impl<F: Fn()> carrick_core::mm::reservation::ReservationMetadataAllocator for Window<'_, F> {
            fn allocate_with_extent(
                &self,
                layout: core::alloc::Layout,
            ) -> Result<
                (*mut u8, carrick_core_abi::ExtentGrantReceipt),
                carrick_core::mm::reservation::MetadataMiss,
            > {
                (self.inside)();
                carrick_core::mm::reservation::ReservationMetadataAllocator::allocate_with_extent(
                    self.inner, layout,
                )
            }
            fn deallocate(&self, ptr: *mut u8, layout: core::alloc::Layout) {
                carrick_core::mm::reservation::ReservationMetadataAllocator::deallocate(
                    self.inner, ptr, layout,
                )
            }
        }

        /// The production metadata allocator over a host extent with room
        /// for one bank, so provisioning publishes a real bank. The extent
        /// outlives the table that publishes it.
        fn one_bank_storage() -> crate::alloc::MetadataStorage {
            let bank = SharedReservations::metadata_bank_layout();
            let extent: &'static mut [u128] =
                std::vec![0u128; (2 * bank.size()).div_ceil(16)].leak();
            let storage = crate::alloc::MetadataStorage::new();
            storage
                .admit_bootstrap_region(extent.as_mut_ptr() as u64, extent.len() * 16)
                .unwrap();
            storage
        }

        /// #3225 (witness audit P0): a parked call's reprobe that meets
        /// `MetadataRequired` provisions holding neither its editor nor its
        /// root. Inside the allocator, a check admits the exact-MM editor and
        /// takes the root (both must succeed: nothing of the reprobe's is
        /// held), and then a live peer thread takes the editor and keeps it.
        /// The reprobe reruns the call (`Some(None)`); the replay meets the
        /// peer's editor once (`Contended(Editor)`), then is served once the
        /// peer lets go. Both ISAs' call views.
        #[test]
        fn two_isa_parked_reprobe_provisions_metadata_holding_no_guard() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            use std::sync::mpsc::channel;
            use std::time::Duration;
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                let spaces = AddressSpaces::new();
                let table = table();
                let task = mm(&spaces, &table, 29, true);
                let counters = Counters::new();
                let key = task.key;
                let args = mmap_fixed(ARENA, 0x1000);
                let frame = || {
                    let native = AnonymousCall::new(
                        carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                        args,
                        0,
                        SlotId::from_index(7).unwrap(),
                        UserVa::new(0x40004),
                    );
                    let mut arm = TrapFrame {
                        elr: 0x40004,
                        ..TrapFrame::default()
                    };
                    arm.x[8] = SYS_MMAP;
                    arm.x[..6].copy_from_slice(&args);
                    (native, arm)
                };
                let invoke = || {
                    let (mut native, mut arm) = frame();
                    let call: &mut dyn AnonymousCallView = match isa {
                        GuestIsa::Aarch64 => &mut arm,
                        GuestIsa::X86_64 => &mut native,
                    };
                    serve_delegated_anonymous(
                        call,
                        &counters,
                        &task.task,
                        carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                        &*table,
                        &mut Editor::over(RangeBacking::Empty),
                        None,
                    )
                };
                let (take_tx, take_rx) = channel::<()>();
                let (held_tx, held_rx) = channel::<()>();
                let (go_tx, go_rx) = channel::<()>();
                let windows = core::cell::Cell::new(0);
                // The reprobe's provisioning publishes a real bank, so the
                // table grows and the call reruns.
                let storage = one_bank_storage();
                std::thread::scope(|scope| {
                    let peer_spaces = &spaces;
                    scope.spawn(move || {
                        take_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        let index = peer_spaces.find(key).unwrap();
                        let editor = peer_spaces
                            .try_begin_edit(
                                index,
                                key,
                                carrick_sched_core::EditorHolder::from_worker(98).unwrap(),
                            )
                            .expect("the peer admits the editor inside the window");
                        held_tx.send(()).unwrap();
                        go_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        drop(editor);
                        held_tx.send(()).unwrap();
                    });
                    let window = Window {
                        inner: &storage,
                        inside: || {
                            windows.set(windows.get() + 1);
                            let index = spaces.find(key).unwrap();
                            drop(
                                spaces
                                    .try_begin_edit(
                                        index,
                                        key,
                                        carrick_sched_core::EditorHolder::from_worker(97).unwrap(),
                                    )
                                    .expect("provisioning holds no editor"),
                            );
                            drop(
                                table
                                    .lock_with_context::<carrick_sched_core::ThreadCtx>(
                                        index.index(),
                                        ReservationMm::new(key).unwrap(),
                                    )
                                    .expect("provisioning holds no root"),
                            );
                            if windows.get() == 1 {
                                take_tx.send(()).unwrap();
                                held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                            }
                        },
                    };
                    assert!(carrick_core::mm::reservation::inject_metadata_required_once());
                    let (native, arm) = frame();
                    let call: &dyn AnonymousCallView = match isa {
                        GuestIsa::Aarch64 => &arm,
                        GuestIsa::X86_64 => &native,
                    };
                    assert_eq!(
                        probe_parked_anonymous_edit(
                            call,
                            &task.task,
                            carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                                &spaces
                            ),
                            &*table,
                            spaces.find(key).unwrap(),
                            ReservationMm::new(key).unwrap(),
                            7,
                            ServiceOrigin::Initial,
                            &window,
                        ),
                        Some(None),
                        "{isa:?}: provisioned, the call reruns"
                    );
                    assert!(windows.get() >= 1, "{isa:?}: the reprobe provisioned");
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Contended(SpaceWaitCause::Editor),
                        "{isa:?}: the replay meets the peer's editor once"
                    );
                    go_tx.send(()).unwrap();
                    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Served,
                        "{isa:?} leaves={:?}",
                        counters
                            .anonymous_leaves
                            .iter()
                            .map(|leaf| leaf.load(Ordering::Relaxed))
                            .collect::<std::vec::Vec<_>>()
                    );
                });
            }
        }

        /// #3225 (witness audit P0): a serving call that meets
        /// `MetadataRequired` provisions holding neither its editor nor its
        /// root, then retakes them in the one order. Inside the allocator a
        /// check admits the exact-MM editor and takes the root (both must
        /// succeed), and then a live peer thread takes both and keeps them.
        /// After provisioning the call meets the peer's editor first
        /// (`Contended(Editor)`, not the root); its replay meets the root once
        /// the editor is free (Busy once), and is served once the root is.
        /// Both ISAs' call views.
        #[test]
        fn two_isa_serving_call_provisions_metadata_then_retakes_in_order() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            use std::sync::mpsc::channel;
            use std::time::Duration;
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                let spaces = AddressSpaces::new();
                let table = table();
                let task = mm(&spaces, &table, 31, true);
                let counters = Counters::new();
                let key = task.key;
                let storage = one_bank_storage();
                let windows = core::cell::Cell::new(0);
                let (take_tx, take_rx) = channel::<()>();
                let (held_tx, held_rx) = channel::<&str>();
                let (go_tx, go_rx) = channel::<()>();
                std::thread::scope(|scope| {
                    let peer_spaces = &spaces;
                    let peer_table = &*table;
                    scope.spawn(move || {
                        take_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        let index = peer_spaces.find(key).unwrap();
                        let editor = peer_spaces
                            .try_begin_edit(
                                index,
                                key,
                                carrick_sched_core::EditorHolder::from_worker(98).unwrap(),
                            )
                            .expect("the peer admits the editor inside the window");
                        let root = peer_table
                            .lock_with_context::<carrick_sched_core::ThreadCtx>(
                                index.index(),
                                ReservationMm::new(key).unwrap(),
                            )
                            .expect("the peer takes the root inside the window");
                        held_tx.send("both").unwrap();
                        go_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        drop(editor);
                        held_tx.send("root").unwrap();
                        go_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        drop(root);
                        held_tx.send("none").unwrap();
                    });
                    let window = Window {
                        inner: &storage,
                        inside: || {
                            windows.set(windows.get() + 1);
                            let index = spaces.find(key).unwrap();
                            drop(
                                spaces
                                    .try_begin_edit(
                                        index,
                                        key,
                                        carrick_sched_core::EditorHolder::from_worker(97).unwrap(),
                                    )
                                    .expect("provisioning holds no editor"),
                            );
                            drop(
                                table
                                    .lock_with_context::<carrick_sched_core::ThreadCtx>(
                                        index.index(),
                                        ReservationMm::new(key).unwrap(),
                                    )
                                    .expect("provisioning holds no root"),
                            );
                            if windows.get() == 1 {
                                take_tx.send(()).unwrap();
                                assert_eq!(
                                    held_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                                    "both"
                                );
                            }
                        },
                    };
                    let invoke = || {
                        let args = mmap_fixed(ARENA, 0x1000);
                        let mut native = AnonymousCall::new(
                            carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                            args,
                            0,
                            SlotId::from_index(7).unwrap(),
                            UserVa::new(0x40004),
                        );
                        let mut arm = TrapFrame {
                            elr: 0x40004,
                            ..TrapFrame::default()
                        };
                        arm.x[8] = SYS_MMAP;
                        arm.x[..6].copy_from_slice(&args);
                        let call: &mut dyn AnonymousCallView = match isa {
                            GuestIsa::Aarch64 => &mut arm,
                            GuestIsa::X86_64 => &mut native,
                        };
                        serve_delegated_anonymous_for_origin(
                            call,
                            &counters,
                            &task.task,
                            carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                                &spaces,
                            ),
                            &*table,
                            &mut Editor::over(RangeBacking::Empty),
                            NativeMapping {
                                file: None,
                                origin: ServiceOrigin::Initial,
                            },
                            &window,
                        )
                    };
                    assert!(carrick_core::mm::reservation::inject_metadata_required_once());
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Contended(SpaceWaitCause::Editor),
                        "{isa:?}: provisioned, the call retakes the editor first"
                    );
                    assert_eq!(windows.get(), 1, "{isa:?}: the call provisioned once");
                    go_tx.send(()).unwrap();
                    assert_eq!(
                        held_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                        "root"
                    );
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Contended(SpaceWaitCause::Reservations),
                        "{isa:?}: the replay meets the peer's root once"
                    );
                    go_tx.send(()).unwrap();
                    assert_eq!(
                        held_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                        "none"
                    );
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Served,
                        "{isa:?} leaves={:?}",
                        counters
                            .anonymous_leaves
                            .iter()
                            .map(|leaf| leaf.load(Ordering::Relaxed))
                            .collect::<std::vec::Vec<_>>()
                    );
                    assert_eq!(windows.get(), 1, "{isa:?}: one bank served the replay");
                });
            }
        }

        /// #3259: a delegated anonymous call whose metadata provisioning
        /// meets a live peer thread holding the bank publication window is
        /// "not now" on that window: the serving call answers
        /// `Contended(Metadata)` and the parked call's reprobe names the same
        /// cause, never a forward (which the x86 staged-file adapter answers
        /// as ENOSYS) or a refusal. Once the peer closes the window, the
        /// call provisions a bank and is served. Both ISAs' call views.
        #[test]
        fn two_isa_held_bank_window_parks_the_call_on_metadata() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            use std::sync::mpsc::channel;
            use std::time::Duration;
            // The x86 staged-file `mmap` is the case that answered ENOSYS: its
            // adapter turns any forward of a call with a retained source into
            // that errno. A private file mapping with its source retained,
            // beside the anonymous mapping.
            let staged = NativeFileSource::Copied(carrick_el1_abi::HostBackingIdentity::new(
                NonZeroU64::new(99).unwrap(),
                NonZeroU64::new(1).unwrap(),
                0,
            ));
            let cases = [
                ("anonymous", None, mmap_fixed(ARENA, 0x1000)),
                (
                    "staged file",
                    Some(staged),
                    [ARENA, 0x1000, RW, MAP_PRIVATE | MAP_FIXED, 3, 0],
                ),
            ];
            for (isa, (what, file, args)) in [GuestIsa::Aarch64, GuestIsa::X86_64]
                .into_iter()
                .flat_map(|isa| cases.into_iter().map(move |case| (isa, case)))
            {
                let spaces = AddressSpaces::new();
                let table = table();
                let task = mm(&spaces, &table, 33, true);
                let counters = Counters::new();
                let key = task.key;
                let storage = one_bank_storage();
                let leaves = || {
                    counters
                        .anonymous_leaves
                        .iter()
                        .map(|leaf| leaf.load(Ordering::Relaxed))
                        .collect::<std::vec::Vec<_>>()
                };
                let frame = || {
                    let native = AnonymousCall::new(
                        carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                        args,
                        0,
                        SlotId::from_index(7).unwrap(),
                        UserVa::new(0x40004),
                    );
                    let mut arm = TrapFrame {
                        elr: 0x40004,
                        ..TrapFrame::default()
                    };
                    arm.x[8] = SYS_MMAP;
                    arm.x[..6].copy_from_slice(&args);
                    (native, arm)
                };
                let invoke = || {
                    let (mut native, mut arm) = frame();
                    let call: &mut dyn AnonymousCallView = match isa {
                        GuestIsa::Aarch64 => &mut arm,
                        GuestIsa::X86_64 => &mut native,
                    };
                    serve_delegated_anonymous_for_origin(
                        call,
                        &counters,
                        &task.task,
                        carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                        &*table,
                        &mut Editor::over(RangeBacking::Empty),
                        NativeMapping {
                            file,
                            origin: ServiceOrigin::Initial,
                        },
                        &storage,
                    )
                };
                let reprobe = || {
                    let (native, arm) = frame();
                    let call: &dyn AnonymousCallView = match isa {
                        GuestIsa::Aarch64 => &arm,
                        GuestIsa::X86_64 => &native,
                    };
                    probe_parked_anonymous_edit(
                        call,
                        &task.task,
                        carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                        &*table,
                        spaces.find(key).unwrap(),
                        ReservationMm::new(key).unwrap(),
                        7,
                        ServiceOrigin::Initial,
                        &storage,
                    )
                };
                let (held_tx, held_rx) = channel::<()>();
                let (close_tx, close_rx) = channel::<()>();
                std::thread::scope(|scope| {
                    let peer_table = &*table;
                    let peer = scope.spawn(move || {
                        let waiters = None::<
                            carrick_sched_core::spaces::notification::SpaceReleaseVenue<
                                '_,
                                carrick_sched_core::ThreadCtx,
                            >,
                        >;
                        let window = peer_table
                            .open_bank_window_for_test(&waiters)
                            .expect("the peer opens the bank window");
                        held_tx.send(()).unwrap();
                        close_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        drop(window);
                    });
                    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    assert!(carrick_core::mm::reservation::inject_metadata_required_once());
                    assert_eq!(
                        invoke(),
                        DelegatedAnonymous::Contended(SpaceWaitCause::Metadata),
                        "{isa:?} {what}: a held window is not now, leaves={:?}",
                        leaves()
                    );
                    // The anonymous reprobe decides, and meets MetadataRequired
                    // again; the staged file's can't decide without its source,
                    // and reads the held window instead.
                    if file.is_none() {
                        assert!(carrick_core::mm::reservation::inject_metadata_required_once());
                    }
                    assert_eq!(
                        reprobe(),
                        Some(Some(SpaceWaitCause::Metadata)),
                        "{isa:?} {what}: the reprobe parks on the window too"
                    );
                    close_tx.send(()).unwrap();
                    peer.join().unwrap();
                });
                assert!(carrick_core::mm::reservation::inject_metadata_required_once());
                assert_eq!(
                    invoke(),
                    DelegatedAnonymous::Served,
                    "{isa:?} {what}: provisioned once the window closed, leaves={:?}",
                    leaves()
                );
                assert_eq!(
                    leaves().iter().sum::<u64>(),
                    0,
                    "{isa:?} {what}: nothing left the ring"
                );
            }
        }

        /// Both native call views enter the same reservation transaction. The
        /// peer observes committed permissions/ranges, not a copied VMA model.
        #[test]
        fn two_isa_anonymous_edits_publish_to_a_live_peer() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            use std::sync::mpsc::channel;
            use std::time::Duration;
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                let spaces = AddressSpaces::new();
                let table = table();
                let task = mm_at_root(&spaces, &table, 17, true, LIVE_ROOT);
                let live = Arc::new(LiveTables::new(isa));
                let peer = CurrentTask::new();
                peer.execution.task.store(118, Ordering::Release);
                peer.mm.thread_generation.store(12, Ordering::Release);
                peer.mm.key.store(task.key, Ordering::Release);
                let counters = Counters::new();
                let (edited_tx, edited_rx) = channel();
                let (seen_tx, seen_rx) = channel();
                std::thread::scope(|scope| {
                    let spaces = &spaces;
                    let table = &*table;
                    let peer = &peer;
                    let peer_live = Arc::clone(&live);
                    scope.spawn(move || {
                        for step in 0..2 {
                            edited_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                            assert_eq!(peer_live.touch(ARENA, false), Some(0x35));
                            assert_eq!(peer_live.touch(ARENA, true), None);
                            assert_eq!(peer_live.touch(ARENA + 0x2000, false), Some(0x35));
                            assert_eq!(
                                peer_live.touch(ARENA + 0x1000, false),
                                if step == 0 { Some(0x35) } else { None }
                            );
                            let key = peer.mm.key.load(Ordering::Acquire);
                            let mut model = table
                                .lock_with_context::<carrick_sched_core::ThreadCtx>(
                                    spaces.find(key).unwrap().index(),
                                    ReservationMm::new(key).unwrap(),
                                )
                                .unwrap();
                            let mut rows = Vec::new();
                            model
                                .observe_range(
                                    ReservationRange::new(ARENA, ARENA + 0x3000).unwrap(),
                                    &mut |row| rows.push(row),
                                )
                                .unwrap();
                            drop(model);
                            seen_tx.send(rows).unwrap();
                        }
                    });
                    let invoke = |nr, args, editor: &mut Editor| {
                        let mut native = AnonymousCall::new(
                            carrick_core::CallOrdinal::from_raw(nr),
                            args,
                            0,
                            SlotId::from_index(7).unwrap(),
                            UserVa::new(0x40004),
                        );
                        let mut arm = TrapFrame {
                            elr: 0x40004,
                            ..TrapFrame::default()
                        };
                        arm.x[8] = nr;
                        arm.x[..6].copy_from_slice(&args);
                        let call: &mut dyn AnonymousCallView = match isa {
                            GuestIsa::Aarch64 => &mut arm,
                            GuestIsa::X86_64 => &mut native,
                        };
                        let disposition = serve_delegated_anonymous(
                            call,
                            &counters,
                            &task.task,
                            carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                                spaces,
                            ),
                            table,
                            editor,
                            None,
                        );
                        assert_eq!(
                            disposition,
                            DelegatedAnonymous::Served,
                            "{isa:?} nr={nr} args={args:?} leaves={:?}",
                            counters
                                .anonymous_leaves
                                .each_ref()
                                .map(|n| n.load(Ordering::Relaxed))
                        );
                        call.result().0 as i64
                    };
                    assert_eq!(
                        invoke(
                            SYS_MMAP,
                            mmap_fixed(ARENA, 0x3000),
                            &mut Editor::over(RangeBacking::Empty)
                        ),
                        ARENA as i64
                    );
                    live.populate();
                    let mut editor = Editor::over(RangeBacking::Private);
                    editor.live = Some(Arc::clone(&live));
                    assert_eq!(
                        invoke(
                            SYS_MPROTECT,
                            [ARENA, 0x3000, PROT_READ, 0, 0, 0],
                            &mut editor
                        ),
                        0
                    );
                    assert_eq!(editor.sequences.len(), 1);
                    assert!(
                        matches!(&editor.calls[..], [Call::Probe(_, _, _), Call::Protect(_, edit)] if edit.readable && !edit.writable && edit.len == 0x3000)
                    );
                    edited_tx.send(()).unwrap();
                    let rows = seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    assert_eq!(rows.len(), 1);
                    assert_eq!(rows[0].protection.bits(), PROT_READ);
                    editor.calls.clear();
                    assert_eq!(
                        invoke(
                            SYS_MUNMAP,
                            [ARENA + 0x1000, 0x1000, 0, 0, 0, 0],
                            &mut editor
                        ),
                        0
                    );
                    assert!(
                        matches!(&editor.calls[..], [Call::Probe(_, _, 0x1000), Call::Retire(_, address, 0x1000)] if *address == ARENA + 0x1000)
                    );
                    edited_tx.send(()).unwrap();
                    let rows = seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    assert_eq!(rows.len(), 2);
                    assert_eq!(rows[0].range.end(), ARENA + 0x1000);
                    assert_eq!(rows[1].range.start(), ARENA + 0x2000);
                    let mut invalid = Editor::over(RangeBacking::Private);
                    assert_eq!(
                        invoke(SYS_MPROTECT, [ARENA + 1, 4096, 1, 0, 0, 0], &mut invalid),
                        -EINVAL
                    );
                    assert_eq!(
                        invoke(
                            SYS_MPROTECT,
                            [ARENA + 0x5000, 4096, 1, 0, 0, 0],
                            &mut invalid
                        ),
                        -ENOMEM
                    );
                    assert_eq!(
                        invoke(SYS_MUNMAP, [ARENA, 0, 0, 0, 0, 0], &mut invalid),
                        -EINVAL
                    );
                    assert!(invalid.calls.is_empty());
                    assert_eq!(live.drains.load(Ordering::Acquire), 2);
                });
            }
        }
        const RW: u64 = PROT_READ | PROT_WRITE;
        const ANON: u64 = MAP_PRIVATE | MAP_ANONYMOUS;
        fn mmap_fixed(address: u64, len: u64) -> [u64; 6] {
            [address, len, RW, ANON | MAP_FIXED, u64::MAX, 0]
        }
        fn owed_returns(model: &reservations::Reservations<'_>) -> Vec<DeferredReturn> {
            let mut owed = Vec::new();
            model.observe_deferred_returns(&mut |entry| owed.push(entry));
            owed
        }
        /// The host venue's settlement of every extent `model` owes, minus
        /// its physical work: the only mint of acknowledgement authority.
        fn settled(model: &reservations::Reservations<'_>) -> Vec<carrick_el1_abi::SettledChunk> {
            struct NoBacking;
            impl carrick_el1_abi::OwedReturnRetirement for NoBacking {
                type Prepared = ();
                type Error = core::convert::Infallible;
                fn prepare(
                    &mut self,
                    _: &carrick_el1_abi::ReturnSettlementRequest,
                ) -> Result<(), Self::Error> {
                    Ok(())
                }
                fn apply(&mut self, (): ()) {}
            }
            let venue = Box::new(AddressSpaces::new());
            let request = carrick_el1_abi::ReturnJournal::owed_returns(model).unwrap();
            let excluded = venue.unpublished(request.mm().raw()).unwrap();
            match request.retire_and_apply(
                &excluded,
                carrick_el1_abi::SettlementBound::WholeRequest,
                &mut NoBacking,
            ) {
                Ok(settled) => settled.unwrap().into_chunks().collect(),
                Err(never) => match never {},
            }
        }

        #[test]
        fn delegated_descriptor_steps_bind_distinct_owner_operations() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            for address in [ARENA, ARENA + 0x1000] {
                assert_eq!(
                    syscall(
                        &delegated,
                        &spaces,
                        &table,
                        &counters,
                        &mut editor,
                        SYS_MMAP,
                        mmap_fixed(address, 0x1000)
                    )
                    .0,
                    DelegatedAnonymous::Served
                );
            }
            assert_eq!(editor.sequences.len(), 2);
            assert!(editor.sequences[0].raw() < editor.sequences[1].raw());
        }

        #[test]
        fn mmap_unrepresented_protection_preserves_host_linux_decoder() {
            assert_eq!(
                MmapProtectionRoute::decode(1 << 28),
                MmapProtectionRoute::HostUnrepresentedBits
            );
            assert_eq!(
                MmapProtectionRoute::decode(1 << 27),
                MmapProtectionRoute::HostUnrepresentedBits
            );
            for bits in 0..8 {
                assert!(matches!(
                    MmapProtectionRoute::decode(bits),
                    MmapProtectionRoute::Reservation(_)
                ));
            }
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let (route, _) = syscall(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [0, 0x1000, 1 << 28, ANON, u64::MAX, 0],
            );
            assert_eq!(route, DelegatedAnonymous::Forward);
            assert!(editor.calls.is_empty());
        }

        /// `ld.so` maps libc `MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE` over its
        /// own PROT_NONE reservation. With the byte source the host-file venue
        /// retained for that exact call, the ring maps it as a private file
        /// node whose faults supply from the source at the file offset;
        /// without one the call keeps its old route. The node stays
        /// ring-editable (munmap/mprotect), like an inherited file mapping.
        #[test]
        fn private_file_mmap_with_a_retained_source_is_a_ring_file_node() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let source = carrick_el1_abi::HostBackingIdentity::new(
                core::num::NonZeroU64::new(7).unwrap(),
                core::num::NonZeroU64::MIN,
                0,
            );
            const DENYWRITE: u64 = 0x0800;
            let file_fixed = [
                ARENA,
                0x2000,
                PROT_READ,
                MAP_PRIVATE | MAP_FIXED | DENYWRITE,
                3,
                0x1000,
            ];
            let reservation = [ARENA, 0x4000, 0, ANON, u64::MAX, 0];
            assert_eq!(
                syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MMAP,
                    reservation
                )
                .0,
                DelegatedAnonymous::Served
            );
            assert_eq!(
                syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MMAP,
                    file_fixed
                )
                .0,
                DelegatedAnonymous::Forward,
                "no retained source: the old route"
            );
            let (route, address) = syscall_with_file(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                file_fixed,
                Some(source),
            );
            assert_eq!((route, address), (DelegatedAnonymous::Served, ARENA as i64));
            {
                let mut model = root(&spaces, &table, &delegated);
                let mapping = model.mapping(ARENA).unwrap();
                assert!(!mapping.anonymous);
                assert_eq!(mapping.protection, ReservationProtection::READ);
                assert_eq!(
                    mapping.host_backing,
                    Some(source.advance(0x1000).unwrap()),
                    "faults supply from the file offset"
                );
                assert!(model.mapping(ARENA + 0x2000).unwrap().anonymous);
            }
            // RELRO-style mprotect and a partial munmap stay in ring.
            assert_eq!(
                syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MPROTECT,
                    [ARENA, 0x1000, 0, 0, 0, 0]
                )
                .0,
                DelegatedAnonymous::Served
            );
            assert_eq!(
                syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MUNMAP,
                    [ARENA + 0x1000, 0x1000, 0, 0, 0, 0]
                )
                .0,
                DelegatedAnonymous::Served
            );
            // A writable shared file mapping is never served from a private
            // source (the read-only one is: see
            // `read_only_shared_file_mapping_is_served_and_stays_unwritable`).
            let (route, _) = syscall_with_file(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [0, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, 3, 0],
                Some(source),
            );
            assert_eq!(route, DelegatedAnonymous::Forward);
        }

        /// Each private file mapping's source leaves custody exactly once:
        /// when its last node unmaps, or at once when the call did not
        /// consume it (here an EINVAL for an unaligned offset). A thousand
        /// map/unmap and refused-map cycles leave nothing retained.
        #[test]
        fn retained_sources_are_released_after_unmap_or_refusal() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let access =
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces);
            let drain = || {
                let mut out = [(core::num::NonZeroU64::MIN, core::num::NonZeroU64::MIN); 8];
                let taken =
                    take_native_source_releases(&delegated.task, access, &table, 0, &mut out);
                out[..taken]
                    .iter()
                    .map(|(handle, _)| handle.get())
                    .collect::<Vec<_>>()
            };
            for cycle in 0..1000u64 {
                let source = |token: u64| {
                    carrick_el1_abi::HostBackingIdentity::new(
                        core::num::NonZeroU64::new(token).unwrap(),
                        core::num::NonZeroU64::MIN,
                        0,
                    )
                };
                let (mapped, refused) = (source(2 * cycle + 1), source(2 * cycle + 2));
                let (route, address) = syscall_with_file(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MMAP,
                    [0, 0x2000, PROT_READ, MAP_PRIVATE, 3, 0],
                    Some(mapped),
                );
                assert_eq!(route, DelegatedAnonymous::Served, "cycle {cycle}");
                assert!(address > 0, "cycle {cycle}: {address}");
                assert!(drain().is_empty(), "a mapped source stays held");
                let (route, result) = syscall_with_file(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MMAP,
                    [0, 0x2000, PROT_READ, MAP_PRIVATE, 3, 0x123],
                    Some(refused),
                );
                assert_eq!((route, result), (DelegatedAnonymous::Served, -22));
                assert_eq!(drain(), [refused.handle().get()], "never consumed");
                let (route, result) = syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MUNMAP,
                    [address as u64, 0x2000, 0, 0, 0, 0],
                );
                assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
                assert_eq!(drain(), [mapped.handle().get()], "last node unmapped");
            }
        }

        /// #1338 C1, the ring half: a `MAP_SHARED` file mapping that can
        /// store to its file is never served in ring from a private source,
        /// on any route (admitted root with or without a retained source,
        /// `MAP_FIXED`, `MAP_POPULATE|MAP_FIXED`, or an MM with no admitted
        /// root). Each leaves the root without a node and goes to the host
        /// dispatcher, whose description-kind fence decides it
        /// (`shared_file_mmap_without_a_live_view_is_fenced_by_description_kind`).
        #[test]
        fn writable_shared_file_mmap_leaves_the_ring_on_every_route() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let admitted = mm(&spaces, &table, 17, true);
            let unadmitted = mm(&spaces, &table, 18, false);
            let mut editor = Editor::over(RangeBacking::Empty);
            let source = carrick_el1_abi::HostBackingIdentity::new(
                core::num::NonZeroU64::new(9).unwrap(),
                core::num::NonZeroU64::MIN,
                0,
            );
            let rw = PROT_READ | PROT_WRITE;
            let rows: [(&str, &Mm, [u64; 6], Option<_>, DelegatedAnonymous); 6] = [
                (
                    "admitted, plain",
                    &admitted,
                    [0, 0x2000, rw, MAP_SHARED, 3, 0],
                    None,
                    DelegatedAnonymous::Forward,
                ),
                (
                    "admitted, plain, retained source",
                    &admitted,
                    [0, 0x2000, rw, MAP_SHARED, 3, 0],
                    Some(source),
                    DelegatedAnonymous::Forward,
                ),
                (
                    "admitted, MAP_FIXED",
                    &admitted,
                    [ARENA, 0x2000, rw, MAP_SHARED | MAP_FIXED, 3, 0],
                    None,
                    DelegatedAnonymous::Forward,
                ),
                (
                    "admitted, MAP_POPULATE|MAP_FIXED, retained source",
                    &admitted,
                    [
                        ARENA,
                        0x2000,
                        rw,
                        MAP_SHARED | MAP_POPULATE | MAP_FIXED,
                        3,
                        0,
                    ],
                    Some(source),
                    DelegatedAnonymous::Forward,
                ),
                (
                    "no admitted root, plain",
                    &unadmitted,
                    [0, 0x2000, rw, MAP_SHARED, 3, 0],
                    None,
                    DelegatedAnonymous::NotDelegated,
                ),
                (
                    "no admitted root, MAP_FIXED",
                    &unadmitted,
                    [ARENA, 0x2000, rw, MAP_SHARED | MAP_FIXED, 3, 0],
                    None,
                    DelegatedAnonymous::NotDelegated,
                ),
            ];
            for (row, mm, args, file, expected) in rows {
                let (route, _) = syscall_with_file(
                    mm,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MMAP,
                    args,
                    file,
                );
                assert_eq!(route, expected, "{row}");
            }
            let mut model = root(&spaces, &table, &admitted);
            assert!(
                model.mapping(ARENA).is_none(),
                "no writable shared file node was committed in ring"
            );
        }

        /// A read-only `MAP_SHARED` file mapping whose byte source the
        /// host-file venue retained is served in ring like a private one.
        /// It never becomes writable: `mprotect` asking for `PROT_WRITE` is
        /// EACCES (mprotect(2)), while read and execute edits succeed. Its
        /// source leaves custody when the mapping is unmapped.
        #[test]
        fn read_only_shared_file_mapping_is_served_and_stays_unwritable() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let access =
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces);
            let source = carrick_el1_abi::HostBackingIdentity::new(
                core::num::NonZeroU64::new(7).unwrap(),
                core::num::NonZeroU64::MIN,
                0,
            );
            let (route, address) = syscall_with_file(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [0, 0x2000, PROT_READ, MAP_SHARED, 3, 0],
                Some(source),
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            assert!(address > 0, "{address}");
            let address = address as u64;
            for (prot, expected) in [
                (PROT_READ | PROT_WRITE, -13),
                (PROT_READ | PROT_EXEC, 0),
                (PROT_READ | PROT_WRITE | PROT_EXEC, -13),
                (PROT_WRITE, -13),
                (0, 0),
                (PROT_READ, 0),
            ] {
                // The second page too: a split node keeps the ceiling.
                let (route, result) = syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MPROTECT,
                    [address + 0x1000, 0x1000, prot, 0, 0, 0],
                );
                assert_eq!(
                    (route, result),
                    (DelegatedAnonymous::Served, expected),
                    "prot {prot}"
                );
            }
            let (route, result) = syscall(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MUNMAP,
                [address, 0x2000, 0, 0, 0, 0],
            );
            assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
            let mut out = [(core::num::NonZeroU64::MIN, core::num::NonZeroU64::MIN); 8];
            let taken = take_native_source_releases(&delegated.task, access, &table, 0, &mut out);
            assert_eq!(taken, 1);
            assert_eq!(out[0].0, source.handle());
        }

        /// The glibc loader's exact sequence for libc.so.6 (Docker oracle
        /// strace): reserve the image PROT_NONE, map text and data over it
        /// from the file, trim, guard the gap, map bss, then make RELRO
        /// read-only. Every step stays in ring for a native process.
        #[test]
        fn loader_maps_libc_with_retained_sources_entirely_in_ring() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let source = carrick_el1_abi::HostBackingIdentity::new(
                core::num::NonZeroU64::new(9).unwrap(),
                core::num::NonZeroU64::MIN,
                0,
            );
            const DENYWRITE: u64 = 0x0800;
            let mut call = |nr: u64, args: [u64; 6], file: bool| {
                syscall_with_file(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    nr,
                    args,
                    file.then_some(source),
                )
            };
            let (route, base) = call(
                SYS_MMAP,
                [0, 1892240, 0, ANON | DENYWRITE, u64::MAX, 0],
                false,
            );
            assert_eq!(route, DelegatedAnonymous::Served, "image reservation");
            let base = base as u64;
            let text = base + 0x2000;
            let steps: [(&str, u64, [u64; 6], bool); 7] = [
                (
                    "text",
                    SYS_MMAP,
                    [
                        text,
                        1826704,
                        PROT_READ | 4,
                        MAP_PRIVATE | MAP_FIXED | DENYWRITE,
                        3,
                        0,
                    ],
                    true,
                ),
                ("trim head", SYS_MUNMAP, [base, 0x2000, 0, 0, 0, 0], false),
                (
                    "trim tail",
                    SYS_MUNMAP,
                    [text + 0x1be000, 57232, 0, 0, 0, 0],
                    false,
                ),
                (
                    "guard gap",
                    SYS_MPROTECT,
                    [text + 0x19a000, 77824, 0, 0, 0, 0],
                    false,
                ),
                (
                    "data",
                    SYS_MMAP,
                    [
                        text + 0x1ad000,
                        20480,
                        RW,
                        MAP_PRIVATE | MAP_FIXED | DENYWRITE,
                        3,
                        0x19d000,
                    ],
                    true,
                ),
                (
                    "bss",
                    SYS_MMAP,
                    [text + 0x1b2000, 49040, RW, ANON | MAP_FIXED, u64::MAX, 0],
                    false,
                ),
                (
                    "relro",
                    SYS_MPROTECT,
                    [text + 0x1ad000, 12288, PROT_READ, 0, 0, 0],
                    false,
                ),
            ];
            for (name, nr, args, file) in steps {
                let (route, result) = call(nr, args, file);
                assert_eq!(route, DelegatedAnonymous::Served, "{name}: {result}");
                assert!(result >= 0, "{name}: {result}");
            }
        }

        /// Rust std maps its sigaltstack `MAP_PRIVATE|MAP_ANONYMOUS|MAP_STACK`
        /// before `main`. Linux treats `MAP_STACK` as a hint with no effect on
        /// the mapping, so the root serves it. A native process has no host
        /// fallback: forwarding the hint became ENOSYS, std aborted, and the
        /// exec successor died with SIGSEGV. `MAP_GROWSDOWN` changes the
        /// mapping and keeps the host decoder.
        #[test]
        fn mmap_stack_hint_is_served_like_private_anonymous() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let (route, address) = syscall(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [
                    0,
                    0x4000,
                    PROT_READ | PROT_WRITE,
                    ANON | MAP_STACK,
                    u64::MAX,
                    0,
                ],
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            assert!(address > 0 && (address as u64).is_multiple_of(PAGE_SIZE));
            let (route, _) = syscall(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [
                    0,
                    0x4000,
                    PROT_READ | PROT_WRITE,
                    ANON | MAP_GROWSDOWN,
                    u64::MAX,
                    0,
                ],
            );
            assert_eq!(route, DelegatedAnonymous::Forward);
        }

        #[test]
        fn delegated_route_serves_admitted_root_and_leaves_unadmitted_mm_unchanged() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 17, true);
            let host = mm(&spaces, &table, 18, false);
            let mut editor = Editor::over(RangeBacking::Empty);
            for nr in [SYS_BRK, SYS_MMAP, SYS_MPROTECT, SYS_MUNMAP] {
                let args = if nr == SYS_MMAP {
                    mmap_fixed(ARENA, 0x2000)
                } else if nr == SYS_BRK {
                    [0x3000, 0, 0, 0, 0, 0]
                } else {
                    [ARENA, 0x2000, PROT_READ, 0, 0, 0]
                };
                assert_eq!(
                    syscall(&host, &spaces, &table, &counters, &mut editor, nr, args).0,
                    DelegatedAnonymous::NotDelegated,
                    "unadmitted MM, syscall {nr}"
                );
                let (route, result) = syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    nr,
                    args,
                );
                assert_eq!(
                    route,
                    DelegatedAnonymous::Served,
                    "admitted MM, syscall {nr}"
                );
                assert!(result >= 0, "syscall {nr}: {result}");
            }
            // Only the admitted MM's exact space was probed, and only its root
            // changed: brk moved, the mapping came and went.
            assert!(
                editor.calls.iter().all(
                    |call| matches!(call, Call::Probe(ttbr0, ..) if *ttbr0 == delegated.ttbr0)
                )
            );
            let mut model = root(&spaces, &table, &delegated);
            assert_eq!(model.brk_current(), 0x3000);
            assert_eq!(model.mapping(ARENA), None);
            let untouched = root(&spaces, &table, &host);
            assert!(!untouched.is_admitted());
            assert_eq!(untouched.brk_current(), 0x1000);
            for nr in [SYS_BRK, SYS_MMAP, SYS_MPROTECT, SYS_MUNMAP] {
                assert_eq!(counters.served[nr as usize].load(Ordering::Relaxed), 1);
                assert_eq!(counters.forwarded[nr as usize].load(Ordering::Relaxed), 0);
            }
        }

        #[test]
        fn delegated_lazy_edits_complete_in_guest_with_a_zero_backing_receipt() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let (route, address) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [0, 0x3000, RW, ANON, u64::MAX, 0],
            );
            assert_eq!((route, address as u64), (DelegatedAnonymous::Served, ARENA));
            let address = address as u64;
            let (route, result) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MPROTECT,
                [address, 0x1000, PROT_READ, 0, 0, 0],
            );
            assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
            assert_eq!(
                root(&spaces, &table, &task)
                    .mapping(address)
                    .unwrap()
                    .protection,
                ReservationProtection::from_bits(PROT_READ).unwrap()
            );
            let (route, result) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MUNMAP,
                [address, 0x3000, 0, 0, 0, 0],
            );
            assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
            // Nothing was backed: no descriptor step ran and no return is owed.
            assert!(
                editor
                    .calls
                    .iter()
                    .all(|call| matches!(call, Call::Probe(..)))
            );
            let mut model = root(&spaces, &table, &task);
            assert_eq!(model.mapping(address), None);
            assert!(model.pending().is_none());
            assert!(owed_returns(&model).is_empty());
        }

        #[test]
        fn delegated_resident_edits_take_the_editor_step_of_the_root_transaction() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                mmap_fixed(ARENA, 0x4000),
            );
            // The pages were touched since.
            let mut editor = Editor::over(RangeBacking::Private);
            let (route, result) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MPROTECT,
                [ARENA, 0x1001, PROT_READ, 0, 0, 0],
            );
            assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
            let (route, result) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MUNMAP,
                [ARENA + 0x2000, 0x2000, 0, 0, 0, 0],
            );
            assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
            assert_eq!(
                editor.calls,
                vec![
                    Call::Probe(task.ttbr0, ARENA, 0x2000),
                    Call::Protect(
                        task.ttbr0,
                        GuestPermissionEdit {
                            va: ARENA,
                            len: 0x2000,
                            readable: true,
                            writable: false,
                            executable: false,
                            cow_ceiling: Some(GuestPermissionCeiling {
                                readable: true,
                                writable: true,
                                executable: true,
                            }),
                            absent: carrick_mmu_core::aarch64::AbsentLeaves::Lazy,
                        }
                    ),
                    Call::Probe(task.ttbr0, ARENA + 0x2000, 0x2000),
                    Call::Retire(task.ttbr0, ARENA + 0x2000, 0x2000),
                ]
            );
            let mut model = root(&spaces, &table, &task);
            assert_eq!(model.mapping(ARENA + 0x2000), None);
            assert_eq!(
                model.mapping(ARENA).unwrap().protection,
                ReservationProtection::from_bits(PROT_READ).unwrap()
            );
            // The munmap crossed no boundary: its frames are an owed return.
            let owed = owed_returns(&model);
            assert_eq!(owed.len(), 1);
            assert_eq!(
                owed[0].range,
                ReservationRange::new(ARENA + 0x2000, ARENA + 0x4000).unwrap()
            );
            assert_eq!(
                counters.served[SYS_MUNMAP as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(
                counters.forwarded[SYS_MUNMAP as usize].load(Ordering::Relaxed),
                0
            );
        }

        /// #2813: a resident retirement that splits a residency row, with no
        /// slot for a part that stays, changes nothing: the table grows and
        /// the same call reruns (capacity once, then success). A table that
        /// cannot grow refuses through the root, which is unchanged.
        #[test]
        fn delegated_retirement_without_a_residency_slot_grows_the_table_and_reruns() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                mmap_fixed(ARENA, 0x4000),
            );
            let mut editor = Editor::over(RangeBacking::Private);
            editor.retire_capacity = 1;
            let (route, result) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MUNMAP,
                [ARENA + 0x1000, 0x1000, 0, 0, 0, 0],
            );
            assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
            assert_eq!(editor.growths, 1);
            let retire = Call::Retire(task.ttbr0, ARENA + 0x1000, 0x1000);
            assert_eq!(
                editor.calls.iter().filter(|call| **call == retire).count(),
                2,
                "the refused retirement reran once"
            );
            {
                let mut model = root(&spaces, &table, &task);
                assert_eq!(model.mapping(ARENA + 0x1000), None);
                assert_eq!(owed_returns(&model).len(), 1, "one retirement, one return");
            }
            assert_eq!(
                counters.served[SYS_MUNMAP as usize].load(Ordering::Relaxed),
                1
            );

            let mut stuck = Editor::over(RangeBacking::Private);
            stuck.retire_capacity = usize::MAX;
            stuck.grow_refused = true;
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut stuck,
                SYS_MUNMAP,
                [ARENA + 0x3000, 0x1000, 0, 0, 0, 0],
            );
            assert_eq!(route, DelegatedAnonymous::Forward);
            assert_eq!(stuck.growths, 1, "a refused growth is not asked again");
            let mut model = root(&spaces, &table, &task);
            assert!(model.mapping(ARENA + 0x3000).is_some());
            assert_eq!(owed_returns(&model).len(), 1);
        }

        /// #2783 / #2832 record B2: a host page-table pause (a raised gate)
        /// is "not now". The call parks on the gate's release with the root
        /// and the descriptors unchanged, and the rerun after the host lowers
        /// it is served: Busy once, then success, never a Forward.
        #[test]
        fn delegated_raised_gate_parks_then_the_rerun_is_served() {
            use carrick_el1_abi::AnonymousLeave;
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                mmap_fixed(ARENA, 0x2000),
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            editor.calls.clear();
            let index = spaces.find(task.key).unwrap();
            let generation = root(&spaces, &table, &task).generation();
            for (nr, args) in [
                (SYS_MUNMAP, [ARENA, 0x1000, 0, 0, 0, 0]),
                (SYS_MPROTECT, [ARENA + 0x1000, 0x1000, PROT_READ, 0, 0, 0]),
                (SYS_MMAP, mmap_fixed(ARENA + 0x4000, 0x1000)),
            ] {
                spaces.raise(index);
                let (route, _) = syscall(&task, &spaces, &table, &counters, &mut editor, nr, args);
                assert_eq!(
                    route,
                    DelegatedAnonymous::Contended(SpaceWaitCause::Gate),
                    "syscall {nr} under a raised gate"
                );
                assert_eq!(
                    root(&spaces, &table, &task).generation(),
                    generation,
                    "syscall {nr}: a parked call proposes nothing"
                );
                assert!(editor.calls.is_empty(), "syscall {nr}: no descriptor step");
                spaces.lower(index);
            }
            assert_eq!(
                counters.anonymous_leaves[AnonymousLeave::NoGrant as usize].load(Ordering::Relaxed),
                0
            );
            for (nr, args) in [
                (SYS_MUNMAP, [ARENA, 0x1000, 0, 0, 0, 0]),
                (SYS_MPROTECT, [ARENA + 0x1000, 0x1000, PROT_READ, 0, 0, 0]),
                (SYS_MMAP, mmap_fixed(ARENA + 0x4000, 0x1000)),
            ] {
                let (route, result) =
                    syscall(&task, &spaces, &table, &counters, &mut editor, nr, args);
                assert_eq!(route, DelegatedAnonymous::Served, "syscall {nr} rerun");
                assert!(result >= 0, "syscall {nr} rerun: {result}");
            }
            let mut model = root(&spaces, &table, &task);
            assert_eq!(model.mapping(ARENA), None);
            assert!(model.mapping(ARENA + 0x1000).is_some());
            assert!(model.mapping(ARENA + 0x4000).is_some());
            for nr in [SYS_MMAP, SYS_MPROTECT, SYS_MUNMAP] {
                assert_eq!(counters.forwarded[nr as usize].load(Ordering::Relaxed), 0);
            }
        }

        /// #2986: a parked call's reprobe tells a counted page-table pause
        /// from a closed (retiring) space. A raised pause is "not now": the
        /// call waits on the gate and reruns once the host lowers it. A
        /// closed gate never opens again for this MM, so the reprobe refuses
        /// instead of enrolling on a release that never comes, even with a
        /// pause still counted under it. Both ISA call views reach the one
        /// shared reprobe and the one delegated admission.
        #[test]
        fn two_isa_parked_reprobe_refuses_a_closed_space_and_waits_out_a_counted_pause() {
            use carrick_guest_arch::{GuestIsa, UserVa};
            use carrick_sched_core::SlotId;
            use carrick_sched_core::spaces::notification::SpaceAccess;
            const SLOT: u32 = 7;
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                let (spaces, table, counters) =
                    (AddressSpaces::new(), table(), Counters::default());
                let task = mm(&spaces, &table, 17, true);
                let mut editor = Editor::over(RangeBacking::Empty);
                let (route, _) = syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MMAP,
                    mmap_fixed(ARENA, 0x2000),
                );
                assert_eq!(route, DelegatedAnonymous::Served);
                editor.calls.clear();
                let index = spaces.find(task.key).unwrap();
                let mm_key = ReservationMm::new(task.key).unwrap();
                let generation = root(&spaces, &table, &task).generation();
                let args = [ARENA, 0x1000, 0, 0, 0, 0];
                let mut native = AnonymousCall::new(
                    carrick_core::CallOrdinal::from_raw(SYS_MUNMAP),
                    args,
                    0,
                    SlotId::from_index(SLOT as usize).unwrap(),
                    UserVa::new(0x40004),
                );
                let mut arm = TrapFrame {
                    slot: u64::from(SLOT),
                    elr: 0x40004,
                    ..TrapFrame::default()
                };
                arm.x[8] = SYS_MUNMAP;
                arm.x[..6].copy_from_slice(&args);
                let call: &mut dyn AnonymousCallView = match isa {
                    GuestIsa::Aarch64 => &mut arm,
                    GuestIsa::X86_64 => &mut native,
                };
                let probe = |call: &dyn AnonymousCallView| {
                    probe_parked_anonymous_edit(
                        call,
                        &task.task,
                        SpaceAccess::source_free(&spaces),
                        &*table,
                        index,
                        mm_key,
                        SLOT,
                        ServiceOrigin::Initial,
                        &crate::alloc::GLOBAL_ALLOCATOR,
                    )
                };
                let delegated = |call: &mut dyn AnonymousCallView, editor: &mut Editor| {
                    serve_delegated_anonymous(
                        call,
                        &counters,
                        &task.task,
                        SpaceAccess::source_free(&spaces),
                        &*table,
                        editor,
                        None,
                    )
                };

                // A counted pause: the call parks on the gate, its reprobe
                // keeps waiting while the pause holds, and reruns after it
                // lowers.
                spaces.raise(index);
                assert_eq!(
                    delegated(call, &mut editor),
                    DelegatedAnonymous::Contended(SpaceWaitCause::Gate),
                    "{isa:?}: a raised pause is contention"
                );
                assert_eq!(
                    probe(call),
                    Some(Some(SpaceWaitCause::Gate)),
                    "{isa:?}: the reprobe waits out a raised pause"
                );
                spaces.lower(index);
                assert_eq!(
                    probe(call),
                    Some(None),
                    "{isa:?}: a lowered pause reruns the call"
                );

                // Permanent closure, with a pause still counted under it and
                // the entry still naming the MM: no release reopens it.
                spaces.raise(index);
                spaces.close(index);
                assert_eq!(
                    probe(call),
                    None,
                    "{isa:?}: a closed space refuses the parked call, never a gate wait"
                );
                spaces.lower(index);
                assert_eq!(
                    probe(call),
                    None,
                    "{isa:?}: lowering the pause leaves the space closed"
                );
                assert_eq!(
                    delegated(call, &mut editor),
                    DelegatedAnonymous::Forward,
                    "{isa:?}: a closed space is a refusal, not contention"
                );
                assert_eq!(
                    counters.anonymous_leaves[carrick_el1_abi::AnonymousLeave::NoGrant as usize]
                        .load(Ordering::Relaxed),
                    1,
                    "{isa:?}: the closed space leaves as NoGrant"
                );
                assert!(editor.calls.is_empty(), "{isa:?}: no descriptor step");
                assert_eq!(
                    root(&spaces, &table, &task).generation(),
                    generation,
                    "{isa:?}: neither refusal nor wait proposes an edit"
                );
                assert!(root(&spaces, &table, &task).mapping(ARENA).is_some());
            }
        }

        #[test]
        fn delegated_busy_root_replays_and_unservable_steps_leave_the_root_unchanged() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                mmap_fixed(ARENA, 0x2000),
            );
            editor.calls.clear();
            // A held root retains the in-ring replay without forwarding.
            {
                let mut held = root(&spaces, &table, &task);
                let generation = held.generation();
                let (route, _) = syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MUNMAP,
                    [ARENA, 0x2000, 0, 0, 0, 0],
                );
                assert_eq!(
                    route,
                    DelegatedAnonymous::Contended(SpaceWaitCause::Reservations)
                );
                assert_eq!(held.generation(), generation);
                assert_eq!(
                    held.mapping(ARENA).unwrap().range,
                    ReservationRange::new(ARENA, ARENA + 0x2000).unwrap()
                );
                assert!(editor.calls.is_empty());
                assert_eq!(
                    counters.forwarded[SYS_MUNMAP as usize].load(Ordering::Relaxed),
                    0
                );
            }
            // A step EL1 cannot take refuses the proposal, then forwards.
            let mut widening = Editor::over(RangeBacking::Private);
            widening.protect = Some(GuestPermissionEditError::PermissionWidening);
            let cases: [(Editor, u64, [u64; 6]); 4] = [
                (
                    widening,
                    SYS_MPROTECT,
                    [ARENA, 0x2000, RW | PROT_EXEC, 0, 0, 0],
                ),
                (
                    Editor::over(RangeBacking::Foreign),
                    SYS_MUNMAP,
                    [ARENA, 0x2000, 0, 0, 0, 0],
                ),
                (
                    Editor::over(RangeBacking::Retired),
                    SYS_MPROTECT,
                    [ARENA, 0x2000, PROT_READ, 0, 0, 0],
                ),
                (
                    Editor::over(RangeBacking::Foreign),
                    SYS_MMAP,
                    mmap_fixed(ARENA, 0x2000),
                ),
            ];
            let generation = root(&spaces, &table, &task).generation();
            for (mut editor, nr, args) in cases {
                let retired = editor.backing == RangeBacking::Retired;
                let (route, _) = syscall(&task, &spaces, &table, &counters, &mut editor, nr, args);
                // An edit over a retired (owed) range needs its settlement
                // first (#1482); the rest forward.
                let expected = if retired {
                    DelegatedAnonymous::Settle(SettlementNeed { _released: () })
                } else {
                    DelegatedAnonymous::Forward
                };
                assert_eq!(route, expected, "syscall {nr}");
                assert!(
                    !editor
                        .calls
                        .iter()
                        .any(|call| matches!(call, Call::Retire(..)))
                );
                let mut model = root(&spaces, &table, &task);
                assert!(model.pending().is_none());
                assert_eq!(model.generation(), generation);
                assert_eq!(
                    model.mapping(ARENA).unwrap().range,
                    ReservationRange::new(ARENA, ARENA + 0x2000).unwrap()
                );
            }
            assert_eq!(
                counters.forwarded[SYS_MUNMAP as usize].load(Ordering::Relaxed),
                1
            );
            // The retired-range mprotect settles; it is not forwarded.
            assert_eq!(
                counters.forwarded[SYS_MPROTECT as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(
                counters.forwarded[SYS_MMAP as usize].load(Ordering::Relaxed),
                1
            );
            // Once the owner releases the root, the original operation completes.
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MUNMAP,
                [ARENA, 0x2000, 0, 0, 0, 0],
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            assert!(root(&spaces, &table, &task).mapping(ARENA).is_none());
            assert_eq!(
                counters.served[SYS_MUNMAP as usize].load(Ordering::Relaxed),
                1
            );
        }

        #[test]
        fn delegated_retired_frames_stay_unreusable_until_the_inventory_receipt() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let child = mm(&spaces, &table, 19, false);
            let mut lazy = Editor::over(RangeBacking::Empty);
            let mut resident = Editor::over(RangeBacking::Private);
            syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut lazy,
                SYS_MMAP,
                mmap_fixed(ARENA, 0x2000),
            );
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut resident,
                SYS_MUNMAP,
                [ARENA, 0x2000, 0, 0, 0, 0],
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            // The VA holding the unreconciled frames is not handed out again,
            // not even as fresh lazy memory: the call needs its settlement.
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut lazy,
                SYS_MMAP,
                mmap_fixed(ARENA + 0x1000, 0x1000),
            );
            assert_eq!(
                route,
                DelegatedAnonymous::Settle(SettlementNeed { _released: () })
            );
            let owed = {
                let mut model = root(&spaces, &table, &task);
                assert_eq!(
                    model.mmap(
                        reservations::Placement::Fixed(ARENA),
                        0x1000,
                        ReservationProtection::READ_WRITE
                    ),
                    Err(Refusal::Busy)
                );
                // Fork inherits live memory; owed physical returns stay on parent.
                let mut child_root = root(&spaces, &table, &child);
                model.clone_into(&mut child_root).unwrap();
                assert!(owed_returns(&child_root).is_empty());
                let owed = owed_returns(&model);
                assert_eq!(owed.len(), 1);
                assert_eq!(
                    owed[0].range,
                    ReservationRange::new(ARENA, ARENA + 0x2000).unwrap()
                );
                owed[0]
            };
            // Two settlements observe the extent; only the first frees it.
            let (settled_once, replayed) = {
                let model = root(&spaces, &table, &task);
                (settled(&model), settled(&model))
            };
            assert_eq!(settled_once.len(), 1);
            assert_eq!(
                root(&spaces, &table, &task).retire().err(),
                Some(Refusal::Busy)
            );
            // The host reconciled stage-2 and the inventory: its receipt
            // releases the frames and the VA.
            let mut model = root(&spaces, &table, &task);
            for chunk in settled_once {
                assert_eq!((chunk.slot(), chunk.epoch()), (owed.slot, owed.epoch));
                assert_eq!(
                    model.acknowledge_chunk(chunk),
                    Ok(carrick_el1_abi::ChunkAcknowledgement::Freed)
                );
            }
            // A replay from the same slot lifetime releases nothing.
            for chunk in replayed {
                assert_eq!(
                    model.acknowledge_chunk(chunk),
                    Ok(carrick_el1_abi::ChunkAcknowledgement::Stale)
                );
            }
            drop(model);
            let mut returned_backing = Editor::over(RangeBacking::Retired);
            let (route, address) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut returned_backing,
                SYS_MMAP,
                mmap_fixed(ARENA + 0x1000, 0x1000),
            );
            assert_eq!(
                (route, address as u64),
                (DelegatedAnonymous::Served, ARENA + 0x1000)
            );
            assert_eq!(
                returned_backing.calls,
                vec![Call::Probe(task.ttbr0, ARENA + 0x1000, 0x1000)]
            );
            assert!(owed_returns(&root(&spaces, &table, &task)).is_empty());
        }

        // Keep the historical receipt identity while asserting ring settlement.
        #[test]
        fn delegated_owed_return_forwards_until_ack_then_completes() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut lazy = Editor::over(RangeBacking::Empty);
            let mut resident = Editor::over(RangeBacking::Private);
            assert_eq!(
                syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut lazy,
                    SYS_MMAP,
                    mmap_fixed(ARENA, 0x2000),
                )
                .0,
                DelegatedAnonymous::Served
            );
            assert_eq!(
                syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut resident,
                    SYS_MUNMAP,
                    [ARENA, 0x2000, 0, 0, 0, 0],
                )
                .0,
                DelegatedAnonymous::Served
            );
            let owed = owed_returns(&root(&spaces, &table, &task));
            assert_eq!(owed.len(), 1);

            let (before_ack, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut lazy,
                SYS_MMAP,
                mmap_fixed(ARENA + 0x1000, 0x1000),
            );
            assert_eq!(
                before_ack,
                DelegatedAnonymous::Settle(SettlementNeed { _released: () })
            );

            let mut model = root(&spaces, &table, &task);
            let chunks = settled(&model);
            assert_eq!(
                (chunks[0].slot(), chunks[0].epoch()),
                (owed[0].slot, owed[0].epoch)
            );
            for chunk in chunks {
                assert_eq!(
                    model.acknowledge_chunk(chunk),
                    Ok(carrick_el1_abi::ChunkAcknowledgement::Freed)
                );
            }
            drop(model);
            let mut returned = Editor::over(RangeBacking::Retired);
            let (after_ack, address) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut returned,
                SYS_MMAP,
                mmap_fixed(ARENA + 0x1000, 0x1000),
            );
            assert_eq!(
                (after_ack, address as u64),
                (DelegatedAnonymous::Served, ARENA + 0x1000)
            );
        }

        // Keep the historical receipt identity while asserting ring settlement.
        #[test]
        fn delegated_full_return_journal_forwards_the_next_resident_retirement() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut lazy = Editor::over(RangeBacking::Empty);
            let pages = DEFERRED_RETURNS as u64 + 1;
            syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut lazy,
                SYS_MMAP,
                mmap_fixed(ARENA, pages * 0x2000),
            );
            // Disjoint extents: every other page, so none merge.
            let mut resident = Editor::over(RangeBacking::Private);
            for extent in 0..pages {
                let (route, _) = syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut resident,
                    SYS_MUNMAP,
                    [ARENA + extent * 0x2000, 0x1000, 0, 0, 0, 0],
                );
                let expected = if extent < DEFERRED_RETURNS as u64 {
                    DelegatedAnonymous::Served
                } else {
                    DelegatedAnonymous::Settle(SettlementNeed { _released: () })
                };
                assert_eq!(route, expected, "extent {extent}");
            }
            let retires = resident
                .calls
                .iter()
                .filter(|call| matches!(call, Call::Retire(..)))
                .count();
            assert_eq!(retires, DEFERRED_RETURNS);
            let mut model = root(&spaces, &table, &task);
            assert_eq!(owed_returns(&model).len(), DEFERRED_RETURNS);
            assert!(model.mapping(ARENA + (pages - 1) * 0x2000).is_some());
        }

        /// Contract `kernel.el1.anonymous-reservations` (first-touch stock):
        /// a fresh mapping into a root hole this MM's stock already backs
        /// adopts it with the permission editor alone: no retirement, no
        /// owed return, no host crossing. A replaced mapping's prepared
        /// backing, or prepared backing that is not this MM's live stock,
        /// is retired as an owed return.
        #[test]
        fn delegated_mmap_into_first_touch_stock_adopts_it() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let window = (ARENA, ARENA + 0x20_0000);
            let mut stock = Editor::over(RangeBacking::Prepared);
            stock.stock = Some((task.key, window.0, window.1));
            let (route, address) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut stock,
                SYS_MMAP,
                [0, 0x2000, PROT_READ, ANON, u64::MAX, 0],
            );
            assert_eq!((route, address as u64), (DelegatedAnonymous::Served, ARENA));
            assert_eq!(
                stock.calls,
                vec![
                    Call::Probe(task.ttbr0, ARENA, 0x2000),
                    Call::Protect(
                        task.ttbr0,
                        GuestPermissionEdit {
                            va: ARENA,
                            len: 0x2000,
                            readable: true,
                            writable: false,
                            executable: false,
                            cow_ceiling: None,
                            absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
                        }
                    ),
                ]
            );
            assert!(owed_returns(&root(&spaces, &table, &task)).is_empty());

            // MAP_FIXED over that mapping: its prepared backing may hold
            // bytes the host wrote; it is retired, never adopted.
            stock.calls.clear();
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut stock,
                SYS_MMAP,
                mmap_fixed(ARENA, 0x2000),
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            assert!(
                stock
                    .calls
                    .iter()
                    .any(|call| matches!(call, Call::Retire(..)))
            );
            assert_eq!(owed_returns(&root(&spaces, &table, &task)).len(), 1);

            // Prepared leaves that are not this MM's live stock: retired.
            let mut foreign = Editor::over(RangeBacking::Prepared);
            foreign.stock = Some((task.key + 1, window.0, window.1));
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut foreign,
                SYS_MMAP,
                mmap_fixed(ARENA + 0x10_0000, 0x1000),
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            assert!(
                foreign
                    .calls
                    .iter()
                    .any(|call| matches!(call, Call::Retire(..)))
            );
            assert_eq!(owed_returns(&root(&spaces, &table, &task)).len(), 2);
        }

        /// A fresh mapping that straddles the end of this MM's stock adopts
        /// the stocked part and leaves the rest lazy, still without a host
        /// crossing. Stock split into several runs is adopted as one span:
        /// its holes stay lazy (#3073).
        #[test]
        fn delegated_mmap_straddling_first_touch_stock_adopts_the_stocked_part() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let task = mm(&spaces, &table, 17, true);
            let mut straddle = Editor::over(RangeBacking::Prepared);
            straddle.stock = Some((task.key, ARENA - 0x1000, ARENA + 0x1000));
            straddle.runs = Some(&[(ARENA, ARENA + 0x1000)]);
            let (route, address) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut straddle,
                SYS_MMAP,
                [0, 0x3000, RW, ANON, u64::MAX, 0],
            );
            assert_eq!((route, address as u64), (DelegatedAnonymous::Served, ARENA));
            assert_eq!(
                straddle.calls[1..],
                [Call::Protect(
                    task.ttbr0,
                    GuestPermissionEdit {
                        va: ARENA,
                        len: 0x1000,
                        readable: true,
                        writable: true,
                        executable: false,
                        cow_ceiling: None,
                        absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
                    }
                )]
            );
            assert!(owed_returns(&root(&spaces, &table, &task)).is_empty());

            let mut split = Editor::over(RangeBacking::Prepared);
            split.stock = Some((task.key, ARENA, ARENA + 0x10_0000));
            split.runs = Some(&[
                (ARENA + 0x8000, ARENA + 0x9000),
                (ARENA + 0xa000, ARENA + 0xb000),
            ]);
            let (route, _) = syscall(
                &task,
                &spaces,
                &table,
                &counters,
                &mut split,
                SYS_MMAP,
                mmap_fixed(ARENA + 0x8000, 0x3000),
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            assert_eq!(
                split.calls[1..],
                [Call::Protect(
                    task.ttbr0,
                    GuestPermissionEdit {
                        va: ARENA + 0x8000,
                        len: 0x3000,
                        readable: true,
                        writable: true,
                        executable: false,
                        cow_ceiling: None,
                        absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
                    }
                )]
            );
            assert!(root(&spaces, &table, &task).pending().is_none());
        }

        /// #3073: an mprotect, or a munmap, over a private range resident in
        /// separate runs (V8 frees a 256 KiB page with `mprotect(PROT_NONE)`)
        /// is one descriptor step over the backed span, served in the ring,
        /// however many runs the span holds. It never leaves the ring.
        #[test]
        fn delegated_edit_over_sparse_residency_is_one_step_over_the_backed_span() {
            static TWO: [(u64, u64); 2] =
                [(ARENA, ARENA + 0x1000), (ARENA + 0x2000, ARENA + 0x3000)];
            static MANY: [(u64, u64); 32] = {
                let mut runs = [(0, 0); 32];
                let mut page = 0;
                while page < 32 {
                    let start = ARENA + page as u64 * 0x2000;
                    runs[page] = (start, start + 0x1000);
                    page += 1;
                }
                runs
            };
            for runs in [&TWO[..], &MANY[..]] {
                let (spaces, table, counters) =
                    (AddressSpaces::new(), table(), Counters::default());
                let task = mm(&spaces, &table, 17, true);
                let mut lazy = Editor::over(RangeBacking::Empty);
                syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut lazy,
                    SYS_MMAP,
                    mmap_fixed(ARENA, 0x40000),
                );
                let end = runs.last().unwrap().1;
                let mut sparse = Editor::over(RangeBacking::Private);
                sparse.runs = Some(runs);
                let (route, result) = syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut sparse,
                    SYS_MPROTECT,
                    [ARENA, 0x40000, 0, 0, 0, 0],
                );
                assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
                assert_eq!(
                    sparse.calls[1..],
                    [Call::Protect(
                        task.ttbr0,
                        GuestPermissionEdit {
                            va: ARENA,
                            len: end - ARENA,
                            readable: false,
                            writable: false,
                            executable: false,
                            cow_ceiling: Some(GuestPermissionCeiling {
                                readable: true,
                                writable: true,
                                executable: true,
                            }),
                            absent: carrick_mmu_core::aarch64::AbsentLeaves::Lazy,
                        }
                    )]
                );
                let mut model = root(&spaces, &table, &task);
                assert!(model.pending().is_none());
                assert_eq!(
                    model.mapping(ARENA + 0x1000).map(|m| m.protection.bits()),
                    Some(0),
                    "the hole takes the new protection from the root model"
                );
                drop(model);

                let mut sparse = Editor::over(RangeBacking::Private);
                sparse.runs = Some(runs);
                let (route, result) = syscall(
                    &task,
                    &spaces,
                    &table,
                    &counters,
                    &mut sparse,
                    SYS_MUNMAP,
                    [ARENA, 0x40000, 0, 0, 0, 0],
                );
                assert_eq!((route, result), (DelegatedAnonymous::Served, 0));
                assert_eq!(
                    sparse
                        .calls
                        .iter()
                        .filter(|call| matches!(call, Call::Retire(..)))
                        .count(),
                    1
                );
            }
            assert_eq!(
                Counters::default().anonymous_leaves.len(),
                carrick_el1_abi::AnonymousLeave::COUNT
            );
        }

        #[test]
        fn stage1_range_classification_follows_the_live_terminals() {
            const VALID: u64 = 1;
            const TABLE: u64 = 0b11;
            const PRIVATE: u64 = 1 << 56;
            const RETIRED: u64 = 1 << 55;
            let root = 0x8000_0000u64;
            // Four table pages: L0, L1, L2, L3.
            let mut words = vec![0u64; 4 * 512];
            let va = 0x4000_0000u64; // L0[0], L1[1], L2[0]
            words[0] = (root + 0x1000) | VALID | TABLE;
            words[512 + 1] = (root + 0x2000) | VALID | TABLE;
            words[1024] = (root + 0x3000) | VALID | TABLE;
            let leaf = |page: usize| 1536 + page;
            words[leaf(0)] = 0x9000_0000 | PRIVATE | VALID | TABLE; // resident
            words[leaf(1)] = 0x9000_1000 | PRIVATE | 0b10; // prepared (invalid)
            words[leaf(3)] = 0x9000_3000 | VALID | TABLE; // host-owned
            words[leaf(4)] = 0x9000_4000 | PRIVATE | RETIRED | 0b10; // retired (invalid)
            let classify = |words: &Vec<u64>, va: u64, len: u64| {
                let read = |pa: u64| {
                    let offset = pa.checked_sub(root)?;
                    words.get((offset / 8) as usize).copied()
                };
                classify_stage1_range(&read, root, va, len).summary
            };
            let backed = |words: &Vec<u64>, va: u64, len: u64| {
                let read = |pa: u64| {
                    let offset = pa.checked_sub(root)?;
                    words.get((offset / 8) as usize).copied()
                };
                classify_stage1_range(&read, root, va, len).backed()
            };
            assert_eq!(classify(&words, va, 0x2000), RangeBacking::Private);
            assert_eq!(
                classify(&words, va + 0x1000, 0x1000),
                RangeBacking::Prepared
            );
            assert_eq!(classify(&words, va + 0x2000, 0x1000), RangeBacking::Empty);
            // A hole beside backed pages: the backed span alone is the step.
            assert_eq!(classify(&words, va, 0x3000), RangeBacking::Private);
            assert_eq!(backed(&words, va, 0x3000), Some((va, va + 0x2000)));
            assert_eq!(
                backed(&words, va + 0x1000, 0x2000),
                Some((va + 0x1000, va + 0x2000))
            );
            assert_eq!(classify(&words, va + 0x3000, 0x1000), RangeBacking::Foreign);
            assert_eq!(classify(&words, va + 0x4000, 0x1000), RangeBacking::Retired);
            // An absent L2 table is one empty span, whatever its length.
            assert_eq!(
                classify(&words, va + (1 << 21), 1 << 30),
                RangeBacking::Empty
            );
            // A table outside the primary arena is never taken as empty.
            words[1024 + 1] = (root + 0x10_0000) | VALID | TABLE;
            assert_eq!(
                classify(&words, va + (1 << 21), 0x1000),
                RangeBacking::Foreign
            );
            // Each foreign range names its cause (the leave EL1 counts).
            let cause = |words: &Vec<u64>, va: u64, len: u64| {
                let read = |pa: u64| {
                    let offset = pa.checked_sub(root)?;
                    words.get((offset / 8) as usize).copied()
                };
                let backing = classify_stage1_range(&read, root, va, len);
                assert_eq!(backing.summary, RangeBacking::Foreign);
                backing.foreign
            };
            assert_eq!(
                cause(&words, va + 0x3000, 0x1000),
                ForeignBacking::HostOwnedLeaf
            );
            assert_eq!(
                cause(&words, va + (1 << 21), 0x1000),
                ForeignBacking::Malformed
            );
            // An L2 block without EL1 tags.
            words[1024 + 2] = 0x9040_0000 | VALID;
            assert_eq!(cause(&words, va + (2 << 21), 0x1000), ForeignBacking::Block);
            // Nine private runs separated by holes: one private span, from
            // the first run's start to the last one's end (#3073).
            for page in 0..9 {
                words[leaf(16 + 2 * page)] =
                    (0x9001_0000 + page as u64 * 0x2000) | PRIVATE | VALID | TABLE;
            }
            assert_eq!(
                classify(&words, va + 0x10000, 0x12000),
                RangeBacking::Private
            );
            assert_eq!(
                backed(&words, va + 0x10000, 0x12000),
                Some((va + 0x10000, va + 0x21000))
            );
        }

        /// r30 P0 #2 (#2975): when an MM reservation root has a pending edit
        /// or fork, a parked `MAP_SHARED` file mmap reprobe must stay parked
        /// (`SpaceWaitCause::PendingEdit`) instead of immediately returning
        /// `Some(None)` because `probe_parked_anonymous_edit` passes `file = None`.
        #[test]
        fn probe_parked_file_mmap_keeps_pending_edit_parked() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 27, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let (route, addr) = syscall(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [
                    ARENA,
                    0x1000,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                    u64::MAX,
                    0,
                ],
            );
            assert_eq!((route, addr), (DelegatedAnonymous::Served, ARENA as i64));
            let mut guard = root(&spaces, &table, &delegated);
            let request = match guard.munmap(ReservationRange::new(ARENA, ARENA + 0x1000).unwrap())
            {
                Ok(reservations::Decision::Work(req)) => req,
                other => panic!("expected pending munmap Work, got {other:?}"),
            };
            assert!(guard.pending().is_some());
            drop(guard);
            let access =
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces);
            let index = spaces
                .find(delegated.task.mm.key.load(Ordering::Acquire))
                .unwrap();
            let mm_id =
                carrick_el1_abi::ReservationMm::new(delegated.task.mm.key.load(Ordering::Acquire))
                    .unwrap();
            // A shared anonymous mapping is a window too (#3176): it parks
            // exactly as the file mapping does, never reruns into the edit.
            for (flags, fd) in [
                (MAP_SHARED | MAP_FIXED_NOREPLACE, 3),
                (MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, u64::MAX),
            ] {
                let shared_frame = AnonymousCall::new(
                    carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                    [ARENA, 0x1000, PROT_READ | PROT_WRITE, flags, fd, 0],
                    0,
                    carrick_sched_core::SlotId::from_index(0).unwrap(),
                    UserVa::new(0x4000),
                );
                let probe = probe_parked_anonymous_edit(
                    &shared_frame,
                    &delegated.task,
                    access,
                    &table,
                    index,
                    mm_id,
                    0,
                    ServiceOrigin::Initial,
                    &crate::alloc::GLOBAL_ALLOCATOR,
                );
                assert_eq!(
                    probe,
                    Some(Some(SpaceWaitCause::PendingEdit)),
                    "parked MAP_SHARED mmap (flags {flags:#x}) must stay parked while pending edit is unsettled (#2975 r30 P0 #2, #3176)"
                );
            }
            let _ = request;
        }

        /// r30 P0 #2 (#2975): under reservation contention (`Busy` or an unsettled
        /// pending edit), `preflight_file_mmap` for a `MAP_SHARED | MAP_FIXED_NOREPLACE`
        /// window mapping must return `Contended` (never `Proceed`), and once
        /// settled over an occupied address must return `-EEXIST` without touching
        /// host window slot reservation.
        #[test]
        fn preflight_file_mmap_contended_parks_and_rechecks_eexist() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 28, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            for va in [ARENA, ARENA + 0x2000] {
                let (route, addr) = syscall(
                    &delegated,
                    &spaces,
                    &table,
                    &counters,
                    &mut editor,
                    SYS_MMAP,
                    [
                        va,
                        0x1000,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                        u64::MAX,
                        0,
                    ],
                );
                assert_eq!((route, addr), (DelegatedAnonymous::Served, va as i64));
            }
            let mut guard = root(&spaces, &table, &delegated);
            let request = match guard
                .munmap(ReservationRange::new(ARENA + 0x2000, ARENA + 0x3000).unwrap())
            {
                Ok(reservations::Decision::Work(req)) => req,
                other => panic!("expected pending munmap Work, got {other:?}"),
            };
            drop(guard);

            let access =
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces);
            let index = spaces
                .find(delegated.task.mm.key.load(Ordering::Acquire))
                .unwrap();
            let mm_id =
                carrick_el1_abi::ReservationMm::new(delegated.task.mm.key.load(Ordering::Acquire))
                    .unwrap();
            let shared_frame = AnonymousCall::new(
                carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                [
                    ARENA,
                    0x1000,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_FIXED_NOREPLACE,
                    3,
                    0,
                ],
                0,
                carrick_sched_core::SlotId::from_index(0).unwrap(),
                UserVa::new(0x4000),
            );

            // Contended root lock (held by another slot) parks on Reservations.
            let busy_lock = table.lock_in(access, index.index(), mm_id, 1).unwrap();
            assert_eq!(
                preflight_file_mmap(&shared_frame, &delegated.task, access, &table, true),
                FileMmapPreflight::Park(SpaceWaitCause::Reservations)
            );
            drop(busy_lock);

            // Unsettled pending edit parks on PendingEdit.
            assert_eq!(
                preflight_file_mmap(&shared_frame, &delegated.task, access, &table, true),
                FileMmapPreflight::Park(SpaceWaitCause::PendingEdit)
            );

            // Once settled, occupied ARENA immediately returns -EEXIST before MapShared.
            let mut guard = root(&spaces, &table, &delegated);
            let completion = unsafe {
                carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                    request,
                    carrick_el1_abi::ReservationBackingReceipt {
                        receipt: request.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            };
            guard.complete(completion.unwrap()).unwrap();
            drop(guard);

            assert_eq!(
                preflight_file_mmap(&shared_frame, &delegated.task, access, &table, true),
                FileMmapPreflight::Return(-17)
            );
        }

        /// Codex r31 P0 #2 (#2975): an overlapping prepared copy must keep a
        /// parked file `mmap` (`file = None` in `probe_parked_anonymous_edit`)
        /// parked on `PreparedOverlap` rather than cycling through `Forward`
        /// restarts, and preflight must catch it before host `MapShared`.
        #[test]
        fn probe_parked_file_mmap_keeps_prepared_overlap_parked() {
            use carrick_core_abi::mm::transfer::{
                PortalByteRange, PortalOperation, PortalRetainedData, PortalSelectedData,
                PortalTransferIntent, PortalTransferRequest,
            };

            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 29, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let (route, addr) = syscall(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [
                    ARENA,
                    0x1000,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                    u64::MAX,
                    0,
                ],
            );
            assert_eq!((route, addr), (DelegatedAnonymous::Served, ARENA as i64));

            let access =
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces);
            let index = spaces
                .find(delegated.task.mm.key.load(Ordering::Acquire))
                .unwrap();
            let mm_id =
                carrick_el1_abi::ReservationMm::new(delegated.task.mm.key.load(Ordering::Acquire))
                    .unwrap();

            let mut guard = root(&spaces, &table, &delegated);
            let request = PortalTransferRequest::new(
                PortalOperation {
                    carrier: NonZeroU64::MIN,
                    mm: mm_id,
                    incarnation: NonZeroU64::new(guard.incarnation().raw()).unwrap(),
                    sequence: NonZeroU64::MIN,
                },
                PortalByteRange::new(ARENA, 0x1000).unwrap(),
                PortalTransferIntent::UserWrite,
                PortalSelectedData {
                    ipa: 0x2000,
                    executable: false,
                    root_generation: NonZeroU64::MIN,
                    offset: 0,
                },
                PortalRetainedData {
                    record: NonZeroU64::MIN,
                    vm_generation: NonZeroU64::MIN,
                    owner: None,
                },
            )
            .unwrap();
            let permit = unsafe { guard.prepare_copy_for_fixture(request, None) }.unwrap();
            drop(guard);

            // The file mapping and the shared anonymous one (#3176): both
            // map a host object, so both wait on the prepared copy.
            let frames = [
                (MAP_SHARED | MAP_FIXED, 3),
                (MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, u64::MAX),
            ]
            .map(|(flags, fd)| {
                AnonymousCall::new(
                    carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                    [ARENA, 0x1000, PROT_READ | PROT_WRITE, flags, fd, 0],
                    0,
                    carrick_sched_core::SlotId::from_index(0).unwrap(),
                    UserVa::new(0x4000),
                )
            });

            for frame in &frames {
                assert_eq!(
                    preflight_file_mmap(frame, &delegated.task, access, &table, true),
                    FileMmapPreflight::Park(SpaceWaitCause::PreparedOverlap)
                );
                assert_eq!(
                    probe_parked_anonymous_edit(
                        frame,
                        &delegated.task,
                        access,
                        &table,
                        index,
                        mm_id,
                        0,
                        ServiceOrigin::Initial,
                        &crate::alloc::GLOBAL_ALLOCATOR,
                    ),
                    Some(Some(SpaceWaitCause::PreparedOverlap)),
                    "parked shared mmap overlapping prepared copy must stay parked (#2975 r31 P0 #2, #3176)"
                );
            }

            assert!(
                table
                    .claim_prepared::<carrick_core_abi::mm::residency::NoDynamicResidencyPin>(
                        None, permit, request
                    )
                    .unwrap()
                    .release()
            );
            for frame in &frames {
                assert_eq!(
                    probe_parked_anonymous_edit(
                        frame,
                        &delegated.task,
                        access,
                        &table,
                        index,
                        mm_id,
                        0,
                        ServiceOrigin::Initial,
                        &crate::alloc::GLOBAL_ALLOCATOR,
                    ),
                    Some(None)
                );
                assert_eq!(
                    preflight_file_mmap(frame, &delegated.task, access, &table, true),
                    FileMmapPreflight::Proceed
                );
            }
        }

        /// Codex r33 P0 2 (#2975): when `serve_delegated_mapping` rejects a
        /// `NativeFileSource::Window` `mmap` (for instance `MAP_FIXED_NOREPLACE`
        /// `EEXIST`), it must not queue that source onto the MM's batch
        /// retirement stream (where a peer `decode_releases` would mark the
        /// carrier window slot committed before `ReleaseWindow` runs).
        #[test]
        fn serve_delegated_mapping_rejected_window_does_not_queue_retirement() {
            let (spaces, table, counters) = (AddressSpaces::new(), table(), Counters::default());
            let delegated = mm(&spaces, &table, 30, true);
            let mut editor = Editor::over(RangeBacking::Empty);
            let (route, addr) = syscall(
                &delegated,
                &spaces,
                &table,
                &counters,
                &mut editor,
                SYS_MMAP,
                [
                    ARENA,
                    0x1000,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                    u64::MAX,
                    0,
                ],
            );
            assert_eq!((route, addr), (DelegatedAnonymous::Served, ARENA as i64));

            let mut frame = TrapFrame {
                elr: 0x40004,
                ..TrapFrame::default()
            };
            frame.x[8] = SYS_MMAP;
            frame.x[..6].copy_from_slice(&[
                ARENA,
                0x1000,
                PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_FIXED_NOREPLACE,
                3,
                0,
            ]);
            let window_id = carrick_el1_abi::HostBackingIdentity::new(
                NonZeroU64::new(99).unwrap(),
                NonZeroU64::new(1).unwrap(),
                0,
            );
            let access =
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces);
            let route = serve_delegated_mapping(
                &mut frame,
                &counters,
                &delegated.task,
                access,
                &table,
                &mut editor,
                NativeMapping {
                    file: Some(NativeFileSource::Window(window_id)),
                    origin: ServiceOrigin::Initial,
                },
            );
            assert_eq!(route, DelegatedAnonymous::Served);
            assert_eq!(frame.x[0] as i64, -17);

            let mut guard = root(&spaces, &table, &delegated);
            assert_eq!(
                guard.take_retired_host_backing(),
                Ok(None),
                "rejected Window mmap must rely on synchronous ReleaseWindow rather than batch retirement (#2975 r33 P0 #2)"
            );
        }
    }
}
