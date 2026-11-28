//! The residency table's owned slot claim.
//!
//! A [`Reservation`] is made in exactly two places, both in this module, so
//! the type enforces what the table relies on: [`Reservation::claim`], by a
//! CAS that moves a reusable slot to a fresh `GRANT_WRITING` generation, and
//! [`Reservation::retake`], which takes back a claim a transfer recorded in
//! its slot under the transfer's own tag. No other code can build one from
//! a slot index and a state it read.

use core::sync::atomic::Ordering;

use super::{
    FrameGrantResidencyIdentity, FrameGrantResidencyRecord, GRANT_EMPTY, GRANT_RETIRED,
    GRANT_STATE_MASK, GRANT_WRITING,
};

/// One claimed slot: its index and the exact `GRANT_WRITING` state the
/// claim wrote, whose generation no other claim of the slot ever repeats.
/// It is neither `Copy` nor `Clone`: it is spent once, by value, by
/// `FrameGrantResidencyTable::publish_reservation` or
/// `FrameGrantResidencyTable::release_reservation`, and each checks the
/// slot still holds this exact claim before it changes anything. A stale or
/// replayed spend therefore cannot touch another owner's reservation. Every
/// holder (a replacement, a retirement, a transfer) releases the ones it
/// still holds when it is dropped.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "a reservation is published into or released"]
pub(crate) struct Reservation {
    slot: usize,
    claimed_state: u64,
}

impl Reservation {
    /// Claim `record`, table slot `slot`, which read as reusable `state`
    /// (`GRANT_EMPTY` or `GRANT_RETIRED`), with a fresh generation. `None`
    /// if the slot is not reusable or another claim took it first.
    pub(super) fn claim(
        record: &FrameGrantResidencyRecord,
        slot: usize,
        state: u64,
    ) -> Option<Self> {
        if !matches!(state & GRANT_STATE_MASK, GRANT_EMPTY | GRANT_RETIRED) {
            return None;
        }
        let claimed_state = (state & !GRANT_STATE_MASK).wrapping_add(4) | GRANT_WRITING;
        record
            .state
            .compare_exchange(state, claimed_state, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(Self {
            slot,
            claimed_state,
        })
    }

    /// Take back the claim a transfer recorded in `record`, table slot
    /// `slot`, under `tag` (and, when given, for `identity`). A transfer
    /// writes its tag only into slots it claimed and clears it before the
    /// slot is reusable, and no other transfer uses the tag, so a slot
    /// still `GRANT_WRITING` with the tag holds that transfer's claim, and
    /// the state read here is the claim's own.
    pub(super) fn retake(
        record: &FrameGrantResidencyRecord,
        slot: usize,
        tag: u64,
        identity: Option<FrameGrantResidencyIdentity>,
    ) -> Option<Self> {
        let state = record.state.load(Ordering::Acquire);
        (state & GRANT_STATE_MASK == GRANT_WRITING
            && record.transfer_pins.load(Ordering::Acquire) == tag
            && identity.is_none_or(|identity| record.identity() == identity)
            && record.state.load(Ordering::Acquire) == state)
            .then_some(Self {
                slot,
                claimed_state: state,
            })
    }

    pub(super) fn slot(&self) -> usize {
        self.slot
    }

    pub(super) fn claimed_state(&self) -> u64 {
        self.claimed_state
    }

    /// The claim is now recorded in its slot (a transfer's tag) and is
    /// taken back by [`Self::retake`].
    pub(super) fn recorded_in_slot(self) {}
}
