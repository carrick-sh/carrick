//! The native user-write protocol, moved from the x86 process adapter.
//! Selection, physical supply and completion retain the same MM continuation.
use super::{MmError, MmPortal, OwnerVenue, SelectionVenues, TransferStep};
use crate::mm::reservation::{ReservationGeometry, ReservationPolicy};
use crate::mm::transfer::resolver::{CowResolver, PreparedPageResolver};
use crate::mm::transfer::{GuestVa, TransferContinuation};
use carrick_core_abi::{
    El1MmHandle, PinnedMetadataExtent, PortalGrantWindow, PortalTransferIntent,
};
use carrick_guest_arch::{SlotId, UserVa};
use carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords;
use carrick_mmu_core::owner_mmu::OwnerMmu;

/// One exact-owner write; the existing transfer owns its byte position.
pub struct UserWriteRequest<'a> {
    pub handle: El1MmHandle,
    pub address: UserVa,
    pub bytes: &'a [u8],
    pub slot: SlotId,
}

/// The output range a direct copy was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyoutRequest {
    pub address: UserVa,
    pub len: carrick_guest_arch::GuestLen,
}

impl CopyoutRequest {
    /// Whether `address` lies in this range.
    pub fn covers(&self, address: UserVa) -> bool {
        address
            .raw()
            .checked_sub(self.address.raw())
            .is_some_and(|offset| offset < self.len.raw())
    }
}

/// The longest output one hold covers: at most two pages, so a value or an
/// event that straddles a page boundary is delivered whole.
pub const HELD_OUTPUT_MAX: u64 = 4096;

/// A destination the running write holds. Every page of it is writable, and
/// stays writable until this borrow ends: the MM's editor is held, and
/// whatever arms, protects or retires a page needs that editor first (#4374).
///
/// Only the shared write protocol lends one, to a source it calls once, so a
/// copy cannot be told "ready" and then run after the hold is gone.
#[derive(Debug)]
pub struct HeldOutput<'h> {
    address: UserVa,
    len: carrick_guest_arch::GuestLen,
    _hold: core::marker::PhantomData<&'h mut ()>,
}

impl HeldOutput<'_> {
    /// # Safety
    /// The caller holds the exact MM's editor, or (a host fixture) is the
    /// only user of its memory, and selected every page of the range for
    /// writing under that hold. The borrow must end before the hold does.
    pub unsafe fn under_editor(address: UserVa, len: carrick_guest_arch::GuestLen) -> Self {
        Self {
            address,
            len,
            _hold: core::marker::PhantomData,
        }
    }
    pub fn address(&self) -> UserVa {
        self.address
    }
    pub fn len(&self) -> carrick_guest_arch::GuestLen {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len.raw() == 0
    }
    /// Whether all of `output` is held.
    pub fn holds(&self, output: CopyoutRequest) -> bool {
        output
            .address
            .raw()
            .checked_sub(self.address.raw())
            .and_then(|offset| offset.checked_add(output.len.raw()))
            .is_some_and(|end| end <= self.len.raw())
    }
}

/// What a write does with its destination while the MM's editor holds it.
pub enum HeldWrite<'a> {
    /// Nothing: make the pages writable for a later copy, which can still
    /// find them taken again.
    Prepare,
    /// Copy these bytes, a page to a hold.
    Bytes(&'a [u8]),
    /// Call this source once, with the whole destination held. It consumes
    /// its object only by what it copies, takes no lock a page-table editor
    /// may be waited for under, and never parks.
    Source(&'a mut dyn FnMut(&HeldOutput<'_>)),
}

/// Whether a write may select a page for the fault service. Only a caller
/// that begins that service with the selection may: otherwise the selection
/// stays published with no service to take it, and the CPU's next one (a
/// later write's, or a COW fault's) finds the slot taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Supply {
    Selects,
    Refuses,
}

/// One access to the caller's own user memory through its MM's owner.
pub enum UserAccess<'a> {
    /// Make the range readable; the fault service serves a missing page.
    PrepareRead,
    Write(HeldWrite<'a>, Supply),
}

impl UserAccess<'_> {
    pub fn supply(&self) -> Supply {
        match self {
            Self::PrepareRead => Supply::Selects,
            Self::Write(_, supply) => *supply,
        }
    }
    /// What a diagnostic calls this access.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::PrepareRead => "prepare-read",
            Self::Write(HeldWrite::Prepare, _) => "prepare-write",
            Self::Write(HeldWrite::Bytes(_), _) => "write",
            Self::Write(HeldWrite::Source(_), _) => "write-from-source",
        }
    }
}

/// One endpoint/cursor token changes wait source, never completion owner.
#[derive(Debug)]
pub enum CopyoutDelivery {
    /// The source ran once, with the destination held.
    Delivered(carrick_sched_core::object_wait::OperationToken),
    /// Transient admission contention without an enrollable owner dependency.
    Busy(carrick_sched_core::object_wait::OperationToken),
    Wait {
        operation: carrick_sched_core::object_wait::OperationToken,
        wait: carrick_core_abi::PortalOwnerWait,
    },
    Fault(carrick_sched_core::object_wait::OperationToken),
    Unrouted(carrick_sched_core::object_wait::OperationToken),
    Suspended,
}

/// An owned execution yield cannot request another delivery.
/// Keeping this reply distinct prevents Busy from becoming a retry loop in
/// the yield venue itself; a native owner suspends through CarrierWork.
#[derive(Debug)]
pub enum OwnedOperationYield {
    Ready(carrick_sched_core::object_wait::OperationToken),
    Unrouted(carrick_sched_core::object_wait::OperationToken),
    Complete(i64),
    Suspended,
}

#[derive(Clone, Copy, Debug)]
pub struct UserWriteTarget {
    pub handle: El1MmHandle,
    pub address: UserVa,
    pub len: carrick_guest_arch::GuestLen,
    pub slot: SlotId,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum UserWriteError<E> {
    Owner(MmError),
    Mechanics(E),
    Busy,
    InvalidSource,
    Fault,
    UnsupportedSupply,
}
impl<E> From<MmError> for UserWriteError<E> {
    fn from(error: MmError) -> Self {
        Self::Owner(error)
    }
}
impl<E> From<crate::mm::transfer::TransferError> for UserWriteError<E> {
    fn from(error: crate::mm::transfer::TransferError) -> Self {
        Self::Owner(error.into())
    }
}

/// Why a venue's physical crossing did nothing. `EditorHeld` is contention
/// ("not now"): the carrier met this MM's editor held on another CPU. It
/// names no wait of its own, because only the protocol observes the
/// editor's release source, before the crossing that met the holder, so
/// the caller enrols on that release instead of rerunning a bare `Busy`
/// (#3082). `Failed` is the mechanics' own refusal, kept as it is.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum VenueRefusal<E> {
    EditorHeld,
    Failed(E),
}
impl<E> From<E> for VenueRefusal<E> {
    fn from(error: E) -> Self {
        Self::Failed(error)
    }
}

/// ISA copy mechanics and the existing physical supply crossing. This owns
/// neither grants nor a pool. Supply must publish or return a refusal; it
/// cannot report progress merely because the producer was notified.
pub trait UserWriteVenue<Context: Copy + Send + Sync + zerocopy::FromZeros> {
    type Prepared: PreparedPageResolver;
    type Cow: CowResolver;
    type Error;

    fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow>;
    /// The caller's turn at the editor, for a caller that keeps it across the
    /// park a refusal leads to (#4374). The venue takes the editor for a
    /// selection of its own in the same turn.
    fn turn(&mut self) -> Option<&mut carrick_sched_core::ForkIntentSlot> {
        None
    }
    /// Settle the MM's copy-on-write completions with the carrier. The
    /// protocol calls it after every hold, whatever the hold did (#2716).
    fn settle_completions(&mut self, handle: El1MmHandle) -> Result<(), VenueRefusal<Self::Error>>;
    fn supply_cow(&mut self, window: PortalGrantWindow) -> Result<(), VenueRefusal<Self::Error>>;
    fn supply_backing(
        &mut self,
        _window: PortalGrantWindow,
    ) -> Option<Result<(), VenueRefusal<Self::Error>>> {
        None
    }
    /// Settle the MM's owed returns through the carrier (#3312): the next
    /// page lies in one, and only its settlement makes it suppliable. A venue
    /// with no settlement doorbell answers that it cannot.
    fn settle_owed_returns(&mut self) -> OwedSettlement {
        OwedSettlement::Unavailable
    }

    /// Copy `bytes` over all of `held`; they are the selected slice of the
    /// original kernel source, never a replayed prefix.
    fn copy(&mut self, held: &HeldOutput<'_>, bytes: &[u8]) -> bool;
}

/// A venue's answer to [`UserWriteVenue::settle_owed_returns`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwedSettlement {
    /// The MM's own returns settled (a holder answer included: the shared
    /// table's other slots matter only to a call that journals a return):
    /// select again.
    Settled,
    /// Not now: the release of `cause` on the MM, observed before the
    /// doorbell rang, ends it.
    NotNow(carrick_core_abi::PortalWaitCause),
    /// The MM is gone, or this venue has no doorbell.
    Unavailable,
}

impl<
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> MmPortal<'_, P, Policy, Geometry, Venue, B, Context>
{
    /// Run the existing native-copy protocol. Every CowSupply releases the
    /// MM editor before crossing and then reselects the same continuation.
    /// A suspended owner returns Busy; this path never polls a gate/editor.
    pub fn write_user_bytes<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        request: UserWriteRequest<'_>,
        words: &W,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        let target = UserWriteTarget {
            handle: request.handle,
            address: request.address,
            len: carrick_guest_arch::GuestLen::new(request.bytes.len() as u64),
            slot: request.slot,
        };
        self.write_user(target, HeldWrite::Bytes(request.bytes), words, venue)
    }

    pub fn prepare_user_write<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: UserWriteTarget,
        words: &W,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        self.write_user(target, HeldWrite::Prepare, words, venue)
    }

    /// Write `target`, or call its source, under the MM editor hold that
    /// made each page writable. A sibling's fork, `mprotect` or `munmap`
    /// needs the same editor, so none can take a page back before the bytes
    /// are in it (#4374).
    pub fn write_user<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: UserWriteTarget,
        write: HeldWrite<'_>,
        words: &W,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        self.step_user_target(target, write, PortalTransferIntent::UserWrite, words, venue)
    }

    /// Materialize readable memory using the same exact-owner transfer and
    /// physical supply protocol as output preparation. Read-only mappings
    /// remain read-only and never enter COW write preparation.
    pub fn prepare_user_read<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: UserWriteTarget,
        words: &W,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        self.step_user_target(
            target,
            HeldWrite::Prepare,
            PortalTransferIntent::UserRead,
            words,
            venue,
        )
    }

    /// The venue settles the MM's owed returns for the continuation's next
    /// page (#3312). Out of line: its observations stay off the copy's
    /// stack chain, which the EL1 frame budget bounds.
    #[inline(never)]
    fn settle_owed_step<V: UserWriteVenue<Context>>(
        &self,
        handle: El1MmHandle,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        use carrick_core_abi::PortalWaitCause as Cause;
        // Observed before the doorbell rings, so a release in between
        // wakes the park instead of being missed.
        let observed = [Cause::Editor, Cause::Reservations, Cause::PendingEdit]
            .map(|cause| self.observe_wait(handle, cause));
        match venue.settle_owed_returns() {
            OwedSettlement::Settled => Ok(()),
            OwedSettlement::NotNow(cause) => {
                let wait = match cause {
                    Cause::Editor => observed[0],
                    Cause::Reservations => observed[1],
                    Cause::PendingEdit => observed[2],
                    _ => Ok(None),
                }?;
                Err(wait.map_or(UserWriteError::Busy, |wait| {
                    UserWriteError::Owner(MmError::Wait(wait))
                }))
            }
            OwedSettlement::Unavailable => Err(UserWriteError::Busy),
        }
    }

    /// Settle the MM's completions once its hold ended. Out of line for the
    /// same reason as [`Self::settle_owed_step`].
    #[inline(never)]
    fn settle_hold<V: UserWriteVenue<Context>>(
        &self,
        handle: El1MmHandle,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        self.cross(handle, || venue.settle_completions(handle))
    }

    /// One editor hold, which is one turn of a caller that has them: make the
    /// continuation's next window writable, and write it before the editor is
    /// released. A longer copy asks again for its next window, so a fork that
    /// waits gets in between. A `step` left behind is what
    /// must happen first; nothing was written and the continuation did not
    /// move. It is the caller's, so no frame beneath a source holds a copy.
    #[inline(never)]
    fn write_held<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: &UserWriteTarget,
        continuation: &mut TransferContinuation,
        write: &mut HeldWrite<'_>,
        words: &W,
        venue: &mut V,
        step: &mut Option<TransferStep>,
    ) -> Result<(), UserWriteError<V::Error>> {
        let mut editor = match self.editor_for_write(
            target.handle,
            u32::from(target.slot.raw()),
            venue.turn(),
        ) {
            Err(MmError::Busy) => {
                *step = Some(TransferStep::Suspended);
                return Ok(());
            }
            result => result?,
        };
        let from = continuation.offset();
        let whole = matches!(write, HeldWrite::Source(_));
        self.select_window(
            &editor,
            continuation,
            (target.slot, whole),
            words,
            venue,
            step,
        )?;
        if let Some(step) = step {
            // The supply is this turn's: a fork let in before it is used
            // could make every hold need another. Nothing else is waited for
            // with the editor reserved.
            if let (TransferStep::CowSupply(_) | TransferStep::Supply(_), Some(turn)) =
                (step, venue.turn())
            {
                editor.keep_copy_turn(turn);
            }
            return Ok(());
        }
        let len = continuation.offset() - from;
        // SAFETY: `editor` is this MM's, it selected every page of this
        // window for the write, and it outlives the borrow.
        let held = unsafe {
            HeldOutput::under_editor(
                UserVa::new(target.address.raw() + from),
                carrick_guest_arch::GuestLen::new(len),
            )
        };
        match write {
            HeldWrite::Prepare => {}
            HeldWrite::Bytes(source) => {
                let bytes = usize::try_from(from)
                    .ok()
                    .zip(usize::try_from(len).ok())
                    .and_then(|(at, len)| source.get(at..at.checked_add(len)?))
                    .ok_or(UserWriteError::InvalidSource)?;
                if !venue.copy(&held, bytes) {
                    return Err(UserWriteError::Fault);
                }
            }
            HeldWrite::Source(source) => source(&held),
        }
        Ok(())
    }

    /// Select the next page under `editor`, or every page left when the write
    /// needs the `whole` window at once. A page that needs something first
    /// ends the hold, so the window then starts over. Out of line: a source
    /// runs deep below its hold, after this frame is gone.
    #[inline(never)]
    fn select_window<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        editor: &carrick_sched_core::spaces::SpaceEditor<'_, Context>,
        continuation: &mut TransferContinuation,
        (slot, whole): (SlotId, bool),
        words: &W,
        venue: &mut V,
        step: &mut Option<TransferStep>,
    ) -> Result<(), UserWriteError<V::Error>> {
        loop {
            let venues = venue.selection_venues();
            if venues.slot != u32::from(slot.raw()) {
                return Err(MmError::Stale.into());
            }
            *step = Some(self.select_held(editor, continuation, words, venues)?);
            let Some(TransferStep::Selected(selected)) = step else {
                if whole {
                    continuation.rewind();
                }
                return Ok(());
            };
            continuation.advance(selected)?;
            if !whole || continuation.is_complete() {
                *step = None;
                return Ok(());
            }
        }
    }

    /// Do what a hold found must happen first. Every CowSupply crossing runs
    /// with the MM editor released; the caller then selects again.
    #[inline(never)]
    fn serve_step<V: UserWriteVenue<Context>>(
        &self,
        handle: El1MmHandle,
        step: &TransferStep,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        match step {
            TransferStep::CowSupply(window) => self.cross(handle, || venue.supply_cow(*window)),
            TransferStep::Supply(window) => {
                let mut unsupported = false;
                self.cross(handle, || {
                    venue.supply_backing(*window).unwrap_or_else(|| {
                        unsupported = true;
                        Ok(())
                    })
                })?;
                if unsupported {
                    return Err(UserWriteError::UnsupportedSupply);
                }
                Ok(())
            }
            TransferStep::GrowResidency => {
                if !venue.selection_venues().cow.grow_residency() {
                    return Err(UserWriteError::Owner(MmError::NoMemory));
                }
                Ok(())
            }
            TransferStep::Suspended => Err(UserWriteError::Busy),
            TransferStep::SettleOwed => self.settle_owed_step(handle, venue),
            // A selection is finished inside its hold, and a complete
            // continuation is never held.
            TransferStep::Selected(_) | TransferStep::Complete => Err(MmError::Core.into()),
        }
    }

    /// [`Self::prepare_user_read`] or [`Self::write_user`], as `access` asks.
    /// The venue answers a missing page as [`UserAccess::supply`] says.
    pub fn access_user<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: UserWriteTarget,
        access: UserAccess<'_>,
        words: &W,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        match access {
            UserAccess::PrepareRead => self.prepare_user_read(target, words, venue),
            UserAccess::Write(write, _) => self.write_user(target, write, words, venue),
        }
    }

    fn step_user_target<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: UserWriteTarget,
        mut write: HeldWrite<'_>,
        intent: PortalTransferIntent,
        words: &W,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        let slot = u32::from(target.slot.raw());
        let mut continuation = self.begin(
            target.handle,
            GuestVa::new(target.address.raw()),
            target.len.raw(),
            intent,
            slot,
        )?;
        // The pages one hold must finish together, so the supplies it may
        // need before it can: a source's window, or one page.
        let pages = if matches!(write, HeldWrite::Source(_)) {
            if continuation.is_empty() || target.len.raw() > HELD_OUTPUT_MAX {
                return Err(UserWriteError::InvalidSource);
            }
            1 + u8::from((target.address.raw() & 4095) + target.len.raw() > 4096)
        } else {
            1
        };
        // Each supply must make a later hold finish. A venue that merely
        // acknowledges the crossing may not keep an EL1 worker inside an
        // unbounded selection loop.
        let mut supplies = pages;
        // One owed-return settlement per hold's progress: a page still owed
        // after its MM settled is not this call's progress to make (#3312).
        let mut settled_owed = false;
        let mut step: Option<TransferStep> = None;
        while !continuation.is_complete() {
            step.take();
            let held = self.write_held(
                &target,
                &mut continuation,
                &mut write,
                words,
                venue,
                &mut step,
            );
            // The settlement follows every hold, one that failed included:
            // an earlier supply of this call may still be owed to the venue
            // (#2716). The hold's own error is the one reported.
            let settled = self.settle_hold(target.handle, venue);
            held?;
            let Some(step) = &step else {
                // The bytes are delivered, so a settlement another CPU's
                // editor put off cannot rerun them. It stays the MM's, in
                // its pool: every exclusion settles it, and a fork that
                // meets one rings for it (#2749, #2947).
                if let Err(UserWriteError::Mechanics(error)) = settled {
                    return Err(UserWriteError::Mechanics(error));
                }
                supplies = pages;
                settled_owed = false;
                continue;
            };
            settled?;
            match step {
                TransferStep::CowSupply(_) | TransferStep::Supply(_) => {
                    supplies = supplies.checked_sub(1).ok_or(UserWriteError::Busy)?;
                }
                TransferStep::SettleOwed if settled_owed => return Err(UserWriteError::Busy),
                TransferStep::SettleOwed => settled_owed = true,
                _ => {}
            }
            self.serve_step(target.handle, step, venue)?;
        }
        Ok(())
    }

    /// The one reading of a venue crossing's contention, for every venue and
    /// every caller of the protocol (#3082). The MM's editor release is
    /// observed after the protocol's own selection released the editor and
    /// before the crossing that may meet another holder, so a crossing that
    /// met it returns that exact wait: a release in between moves the
    /// revision, and the caller's enrolment reruns at once ("Busy once, then
    /// success"); otherwise the holder's release wakes it. The observation
    /// is `None` only for a source-free model fixture.
    fn cross<E>(
        &self,
        handle: El1MmHandle,
        crossing: impl FnOnce() -> Result<(), VenueRefusal<E>>,
    ) -> Result<(), UserWriteError<E>> {
        let editor = self.observe_wait(handle, carrick_core_abi::PortalWaitCause::Editor)?;
        crossing().map_err(|refusal| match refusal {
            VenueRefusal::EditorHeld => editor.map_or(UserWriteError::Busy, |wait| {
                UserWriteError::Owner(MmError::Wait(wait))
            }),
            VenueRefusal::Failed(error) => UserWriteError::Mechanics(error),
        })
    }
}
