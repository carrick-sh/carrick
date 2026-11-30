//! The native user-write protocol, moved from the x86 process adapter.
//! Selection, physical supply and completion retain the same MM continuation.
use super::{MmError, MmPortal, OwnerVenue, SelectionVenues, TransferStep};
use crate::mm::reservation::{ReservationGeometry, ReservationPolicy};
use crate::mm::transfer::resolver::{CowResolver, PreparedPageResolver};
use crate::mm::transfer::{GuestVa, ValidatedChunk};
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

/// Mapping preparation never writes guest bytes or consumes an I/O source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyoutRequest {
    pub address: UserVa,
    pub len: carrick_guest_arch::GuestLen,
}

/// One endpoint/cursor token changes wait source, never completion owner.
#[derive(Debug)]
pub enum CopyoutPreparation {
    Ready(carrick_sched_core::object_wait::OperationToken),
    /// Transient admission contention without an enrollable owner dependency.
    Busy(carrick_sched_core::object_wait::OperationToken),
    Wait {
        operation: carrick_sched_core::object_wait::OperationToken,
        wait: carrick_core_abi::PortalOwnerWait,
    },
    Fault(carrick_sched_core::object_wait::OperationToken),
    Unrouted(carrick_sched_core::object_wait::OperationToken),
    Complete(i64),
    Suspended,
}

/// An owned execution yield cannot request another memory preparation.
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
    fn settle_completions(
        &mut self,
        request: &UserWriteRequest<'_>,
    ) -> Result<(), VenueRefusal<Self::Error>>;
    fn supply_cow(&mut self, window: PortalGrantWindow) -> Result<(), VenueRefusal<Self::Error>>;
    fn supply_backing(
        &mut self,
        _window: PortalGrantWindow,
    ) -> Option<Result<(), VenueRefusal<Self::Error>>> {
        None
    }
    fn settle_preparation(
        &mut self,
        _target: &UserWriteTarget,
    ) -> Result<(), VenueRefusal<Self::Error>> {
        Ok(())
    }

    /// Settle the MM's owed returns through the carrier (#3312): the next
    /// page lies in one, and only its settlement makes it suppliable. A venue
    /// with no settlement doorbell answers that it cannot.
    fn settle_owed_returns(&mut self) -> OwedSettlement {
        OwedSettlement::Unavailable
    }

    /// Copy only while the exact owner fence is live; the bytes are the
    /// selected slice of the original kernel source, never a replayed prefix.
    fn copy(&mut self, fence: &ValidatedChunk<'_, Context>, bytes: &[u8]) -> bool;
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
        self.write_user_target(
            target,
            Some(request),
            PortalTransferIntent::UserWrite,
            words,
            venue,
        )
    }

    pub fn prepare_user_write<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: UserWriteTarget,
        words: &W,
        venue: &mut V,
    ) -> Result<(), UserWriteError<V::Error>> {
        self.write_user_target(target, None, PortalTransferIntent::UserWrite, words, venue)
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
        self.write_user_target(target, None, PortalTransferIntent::UserRead, words, venue)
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

    fn write_user_target<W: LiveDescriptorWords + ?Sized, V: UserWriteVenue<Context>>(
        &self,
        target: UserWriteTarget,
        request: Option<UserWriteRequest<'_>>,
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
        // One successful supply must make the next selection advance this
        // continuation. A venue that merely acknowledges the crossing may
        // not keep an EL1 worker inside an unbounded selection loop.
        let mut awaiting_supply_progress = false;
        // One owed-return settlement per page: a page still owed after its
        // MM settled is not this call's progress to make (#3312).
        let mut settled_owed = false;
        while !continuation.is_complete() {
            let venues = venue.selection_venues();
            if venues.slot != slot {
                return Err(MmError::Stale.into());
            }
            let step = self.select(&continuation, words, venues);
            // The settlement follows every selection, a failed one included:
            // an earlier supply of this call may still be owed to the venue
            // (#2716). The selection's own error is the one reported.
            let settled = self.cross(target.handle, || match request.as_ref() {
                Some(request) => venue.settle_completions(request),
                None => venue.settle_preparation(&target),
            });
            let step = step?;
            settled?;
            match step {
                TransferStep::CowSupply(window) => {
                    if awaiting_supply_progress {
                        return Err(UserWriteError::Busy);
                    }
                    self.cross(target.handle, || venue.supply_cow(window))?;
                    awaiting_supply_progress = true;
                }
                TransferStep::Selected(selected) => {
                    let fence = self
                        .revalidate(&continuation, selected, words, slot)?
                        .ok_or_else(|| {
                            selected.retry().map_or(UserWriteError::Busy, |wait| {
                                UserWriteError::Owner(MmError::Wait(wait))
                            })
                        })?;
                    if let Some(request) = request.as_ref() {
                        let offset = usize::try_from(continuation.offset())
                            .map_err(|_| UserWriteError::InvalidSource)?;
                        let count = usize::try_from(selected.len)
                            .map_err(|_| UserWriteError::InvalidSource)?;
                        let end = offset
                            .checked_add(count)
                            .ok_or(UserWriteError::InvalidSource)?;
                        let bytes = request
                            .bytes
                            .get(offset..end)
                            .ok_or(UserWriteError::InvalidSource)?;
                        if !venue.copy(&fence, bytes) {
                            return Err(UserWriteError::Fault);
                        }
                    }
                    fence.complete(&mut continuation)?;
                    awaiting_supply_progress = false;
                    settled_owed = false;
                }
                TransferStep::Supply(window) => {
                    if awaiting_supply_progress {
                        return Err(UserWriteError::Busy);
                    }
                    let mut unsupported = false;
                    self.cross(target.handle, || {
                        venue.supply_backing(window).unwrap_or_else(|| {
                            unsupported = true;
                            Ok(())
                        })
                    })?;
                    if unsupported {
                        return Err(UserWriteError::UnsupportedSupply);
                    }
                    awaiting_supply_progress = true;
                }
                TransferStep::GrowResidency => {
                    if !venue.selection_venues().cow.grow_residency() {
                        return Err(UserWriteError::Owner(MmError::NoMemory));
                    }
                }
                TransferStep::Suspended => return Err(UserWriteError::Busy),
                TransferStep::SettleOwed => {
                    if settled_owed {
                        return Err(UserWriteError::Busy);
                    }
                    self.settle_owed_step(target.handle, venue)?;
                    settled_owed = true;
                }
                TransferStep::Complete => break,
            }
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
