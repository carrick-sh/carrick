//! The service-park model's invariants, checked on production state (#3368
//! P2). `service_park_slot` explores its own copy of the link-only park
//! protocol; this module is the half that production reaches: a
//! [`ParkView`] the shared runtime reads at a named [`ParkStop`], and
//! [`check_view`], which answers the model invariant a view breaks.
//!
//! **The snapshot rule.** A stop is placed where every field of its view is
//! stable for the reader: the lane owns the record (OnCpu, unlinked), or, at
//! [`ParkStop::Cancelled`], the canceller holds the record's service queue,
//! which every waker of that record also takes. A field another party may
//! write concurrently is never read at that stop, so a violation is a
//! defect, never a race in the harness.
//!
//! `no_std`, no alloc: the vocabulary is always compiled; only the hook that
//! reads production state (carrick-el1-linux, `host-test`) calls it.

use crate::StopPoint;

/// The named stops of the link-only service park, in protocol order.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ParkStop {
    /// The service begins, before its request is published (the model's
    /// `Publish`): the owner's slot and handback are captured as [`Found`].
    Began,
    /// A park that a host request or a ready completion closed is held
    /// unlinked (the model's `Take` then its wake).
    Held,
    /// The service's resume consumed its park (the model's `Resume`).
    Resumed,
    /// The resume discharged the row's one obligation (the model's `Finish`).
    Discharged,
    /// A closing owner settled the owner's slot (`settle_closing_slot`).
    Settled,
    /// The record retired: a terminal retire, or an exec adopting its
    /// successor (`adopt`).
    Retired { adopt: bool },
    /// `cancel_service` finished (the model's `Cancel`).
    Cancelled,
}

impl ParkStop {
    pub const fn point(self) -> StopPoint {
        StopPoint(match self {
            Self::Began => "began",
            Self::Held => "held",
            Self::Resumed => "resumed",
            Self::Discharged => "discharged",
            Self::Settled => "settled",
            Self::Retired { .. } => "retired",
            Self::Cancelled => "cancelled",
        })
    }
}

/// The owner's slot and wake state when the service began. Until the
/// service has resumed, they must be exactly these (the model's
/// `owner-untouched`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Found {
    /// The owner's operation token (index and generation; 0 for none).
    pub operation: u64,
    pub operation_generation: u64,
    /// An anonymous-edit replay token paired with the record's queue
    /// generation.
    pub generation_paired: bool,
    /// The record's raw handback (0 for none).
    pub handback: u8,
    /// The owner's `OBJECT_EXPIRED`.
    pub owner_expired: bool,
}

/// The service's row in the runtime graph, read under the graph lock.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RowView {
    /// The row records a pending service link.
    pub link: bool,
}

/// One record's park state, read at a stop.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ParkView {
    /// `SERVICE_PARK` is set.
    pub service_park: bool,
    /// The record is linked on a queue.
    pub linked: bool,
    pub operation: u64,
    pub operation_generation: u64,
    pub generation_paired: bool,
    /// The installed operation is an IPC adapter's.
    pub adapter: bool,
    pub handback: u8,
    /// The handback is the host's terminal `Cancelled`.
    pub handback_cancelled: bool,
    /// The group's cancellation is published (the model's one exception to
    /// owner-untouched: a terminal `Cancelled` over the owner's value).
    pub cancellation_published: bool,
    pub owner_expired: bool,
    /// This record's service row, if any.
    pub row: Option<RowView>,
}

impl ParkView {
    /// What the owner's slot and wake state are now, as a [`Found`].
    pub const fn found(&self) -> Found {
        Found {
            operation: self.operation,
            operation_generation: self.operation_generation,
            generation_paired: self.generation_paired,
            handback: self.handback,
            owner_expired: self.owner_expired,
        }
    }
}

/// A model invariant a production view broke, by the model's own name
/// (`service_park_slot`'s `Protocol::invariant`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ParkViolation {
    pub invariant: &'static str,
    pub stop: ParkStop,
    /// What the check found, in a word.
    pub why: &'static str,
}

fn broke(invariant: &'static str, stop: ParkStop, why: &'static str) -> Result<(), ParkViolation> {
    Err(ParkViolation {
        invariant,
        stop,
        why,
    })
}

/// The model's owner-untouched, before the service's finish: the owner's
/// exact slot, its replay token's pairing, its expiry and its handback,
/// except a terminal `Cancelled` under a published cancellation.
fn owner_untouched(found: &Found, view: &ParkView, stop: ParkStop) -> Result<(), ParkViolation> {
    if (view.operation, view.operation_generation) != (found.operation, found.operation_generation)
    {
        return broke("owner-untouched", stop, "the owner's operation changed");
    }
    // While `SERVICE_PARK` is set, `object.generation` holds the service
    // queue's generation; the owner's `(operation, operation_generation)` is
    // checked above, and `generation_paired` must be restored once consumed.
    if !view.service_park && found.generation_paired && !view.generation_paired {
        return broke(
            "owner-untouched",
            stop,
            "the owner's replay token lost its generation",
        );
    }
    if view.owner_expired && !found.owner_expired {
        return broke(
            "owner-untouched",
            stop,
            "the owner's OBJECT_EXPIRED was set",
        );
    }
    if view.handback != found.handback && !(view.cancellation_published && view.handback_cancelled)
    {
        return broke("owner-untouched", stop, "the owner's handback was written");
    }
    Ok(())
}

/// Check `view` at `stop` against the model's invariants that are
/// lane-stable there. `found` is the owner's state when this service began;
/// `None` (a park a test built by hand) checks only the stop's own
/// preconditions.
pub fn check_view(
    found: Option<&Found>,
    view: &ParkView,
    stop: ParkStop,
) -> Result<(), ParkViolation> {
    match stop {
        ParkStop::Began => {
            if view.service_park {
                return broke("link-owner", stop, "a service began under SERVICE_PARK");
            }
        }
        ParkStop::Held => {
            if !view.service_park || view.linked {
                return broke(
                    "link-owner",
                    stop,
                    "a held park must be SERVICE_PARK, unlinked",
                );
            }
            if !view.row.is_some_and(|row| row.link) {
                return broke("one-discharge", stop, "a held park has no row link");
            }
        }
        ParkStop::Resumed => {
            if view.service_park {
                return broke("link-owner", stop, "the resume left SERVICE_PARK set");
            }
            if view.row.is_some_and(|row| row.link) {
                return broke(
                    "link-owner",
                    stop,
                    "the resume left the consumed link in the row",
                );
            }
        }
        ParkStop::Discharged => {}
        ParkStop::Settled => {
            if view.service_park || view.row.is_some() {
                return broke(
                    "service-ends-first",
                    stop,
                    "the slot was settled while the service owns the record",
                );
            }
        }
        ParkStop::Retired { adopt } => {
            let invariant = if adopt {
                "successor-clean"
            } else {
                "terminal-release"
            };
            if view.service_park || view.linked {
                return broke(invariant, stop, "the record retired with its park");
            }
            if view.row.is_some() {
                return broke(invariant, stop, "the record retired with its service row");
            }
            // The terminal checkpoint cancels an installed adapter as it
            // retires; an exec's successor must find none (its close settled it).
            if adopt && view.adapter {
                return broke(
                    invariant,
                    stop,
                    "the successor inherits an adapter operation",
                );
            }
        }
        ParkStop::Cancelled => {}
    }
    // A cancel reaching a record with no live service (an owner's own edit
    // park) is the owner's interruption, not the service's write.
    let live = match stop {
        ParkStop::Held | ParkStop::Resumed => true,
        ParkStop::Cancelled => view.service_park,
        _ => false,
    };
    if let Some(found) = found
        && live
    {
        owner_untouched(found, view, stop)?;
    }
    Ok(())
}

/// How each of the service-park model's seeded mutants stands against
/// production (P2's row table), keyed by the mutant's name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProductionRow {
    /// A production site whose mutant a stop catches with this invariant.
    Model(&'static str),
    /// A production site no stop observes (sched-core, a waker or a
    /// reader): killed by its bespoke witness, never counted as a model kill.
    Blind,
    /// The mutant breaks progress, not a state a stop can see; killed by its
    /// bespoke witness.
    BlindLiveness,
    /// The site is gone; the ruling names the replacement guarantee.
    Structural,
    /// Unobservable from production; the ruling names its invariant and probe.
    Equivalent,
    /// Production does not yet keep this invariant: the mutant's behaviour
    /// is live, filed as the named issue. Retired only by that issue's fix
    /// (which turns the row into a site) or by a ruling.
    Gap(u32),
    /// Not yet decided: the coverage test fails while any row is here.
    Unsited,
}

/// Every model mutant's production row. Name-keyed, never line-pinned; the
/// sites and witnesses are in `scripts/mutants/p1-model.sh`.
pub const PRODUCTION_ROWS: &[(&str, ProductionRow)] = &[
    (
        "ParkTakesOwnerSlot",
        ProductionRow::Model("owner-untouched"),
    ),
    ("ParkRefusesOccupiedOwner", ProductionRow::Blind),
    ("WakerReadsOwnerSlot", ProductionRow::Blind),
    (
        "ResumeConsumesOwner",
        ProductionRow::Model("owner-untouched"),
    ),
    ("DischargeAuthenticatesOwner", ProductionRow::Blind),
    // The row is removed (`remove_service_wait`) before any close handoff
    // (`park_exec_closing`, `retire_lost_exec_race`), and the obligation's
    // one discharge only checks that row under the graph lock: no discharge
    // follows a handoff to reorder.
    ("ExecDischargesAfterHandoff", ProductionRow::Structural),
    // R7a quarantines first; R7b returns Quarantined before `retired`.
    ("ExecSkipsSettle", ProductionRow::Blind),
    // R8a and R8c return NativeStale, and R8b reports duplicate custody,
    // before any terminal-retire stop can inspect the surviving row.
    ("PreparedSurvivesExit", ProductionRow::Blind),
    // As `ExecDischargesAfterHandoff`, for a cancelled exec.
    (
        "CancelledExecDischargesAfterHandoff",
        ProductionRow::Structural,
    ),
    ("CancelledExecNeverDischarges", ProductionRow::Structural),
    // A losing concurrent exec's `resume_checkpoint` hits
    // `ExecClosingOwner::OtherMember => return None` in `resume_exec_closing`
    // (#3436); mutating that arm to `NativeProcessError::Stale` is killed
    // directly by the concurrent-exec loser witness before any model stop runs.
    ("LoserStaleAtCheckpoint", ProductionRow::Blind),
    // The closing adapter cancel waits on the endpoint's backing lock with
    // the short-section `Finish` spin (`ipc.rs`); the model's not-now park
    // is stricter. A liveness property no stop observes.
    ("OwnerCancelSpins", ProductionRow::BlindLiveness),
    ("FollowOnBeforeDischarge", ProductionRow::Structural),
    ("ReparkWithoutRow", ProductionRow::Model("one-discharge")),
    ("ErrorDropsObligation", ProductionRow::Blind),
    // `abort_unpublished_service`'s row removal (R8b's site), killed by
    // `native_service_duplicate_custody_is_an_invariant_at_bridge_settlement`.
    ("AbortBypassesObligation", ProductionRow::Blind),
    ("ClosedGateKeepsReceipt", ProductionRow::Structural),
    ("ReparkKeepsLink", ProductionRow::Model("link-owner")),
    // R19 shares R8b's site and fails at the duplicate-custody bridge.
    ("ErrorLeavesRow", ProductionRow::Blind),
    ("WakeWritesOwnerHandback", ProductionRow::Blind),
    ("RetainedWakeEndsService", ProductionRow::Blind),
    ("CancelReaderMissesService", ProductionRow::Blind),
    ("SettleUnderLiveService", ProductionRow::Equivalent),
    // Y1 writes from sched-core's yield path; no resumed stop sees it
    // before the interrupted-poll witness rejects the wrong handback.
    ("YieldWritesOwnerHandback", ProductionRow::Blind),
    (
        "FlagClearKeepsParkGeneration",
        ProductionRow::Model("owner-untouched"),
    ),
    // No production service park carries a deadline (every
    // `ServiceParkRequest` constructor passes `None`, and the link park arms
    // no timer), so a service park never expires: `expiry_flag`'s service
    // arm is unreachable today. The model's `Timed` service is ahead of it.
    ("ExpireSetsOwnerExpired", ProductionRow::Equivalent),
    ("RetireIgnoresServicePark", ProductionRow::Blind),
    // R28's cancellation witness rejects the owner's overwritten handback;
    // the cancelled stop has no captured live-service baseline there.
    ("CancelPairsOwnerTokenWithLink", ProductionRow::Blind),
    ("NativeEntryMissesServicePark", ProductionRow::Blind),
    ("HostClaimTakesServicePark", ProductionRow::Blind),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet() -> ParkView {
        ParkView {
            service_park: false,
            linked: false,
            operation: 0,
            operation_generation: 0,
            generation_paired: false,
            adapter: false,
            handback: 0,
            handback_cancelled: false,
            cancellation_published: false,
            owner_expired: false,
            row: None,
        }
    }

    #[test]
    fn a_resume_that_leaves_the_owners_slot_passes() {
        let mut view = quiet();
        view.operation = 0x41;
        view.operation_generation = 3;
        let found = view.found();
        assert_eq!(check_view(Some(&found), &view, ParkStop::Resumed), Ok(()));
    }

    #[test]
    fn each_stop_names_its_invariant() {
        let mut view = quiet();
        let found = view.found();
        view.owner_expired = true;
        assert_eq!(
            check_view(Some(&found), &view, ParkStop::Resumed).map_err(|v| v.invariant),
            Err("owner-untouched")
        );
        let mut held = quiet();
        held.service_park = true;
        assert_eq!(
            check_view(None, &held, ParkStop::Held).map_err(|v| v.invariant),
            Err("one-discharge")
        );
        let mut settled = quiet();
        settled.row = Some(RowView { link: false });
        assert_eq!(
            check_view(None, &settled, ParkStop::Settled).map_err(|v| v.invariant),
            Err("service-ends-first")
        );
        let mut adopted = quiet();
        adopted.adapter = true;
        assert_eq!(
            check_view(None, &adopted, ParkStop::Retired { adopt: false }),
            Ok(())
        );
        assert_eq!(
            check_view(None, &adopted, ParkStop::Retired { adopt: true }).map_err(|v| v.invariant),
            Err("successor-clean")
        );
        let mut cancelled = quiet();
        cancelled.service_park = true;
        let found = cancelled.found();
        cancelled.handback = 6;
        cancelled.handback_cancelled = true;
        cancelled.cancellation_published = true;
        assert_eq!(
            check_view(Some(&found), &cancelled, ParkStop::Cancelled),
            Ok(())
        );
        cancelled.cancellation_published = false;
        assert!(check_view(Some(&found), &cancelled, ParkStop::Cancelled).is_err());

        // While parked, `object.generation` holds the service queue's
        // generation (`generation_paired == false`); after consume, it must be
        // restored.
        let mut edit = quiet();
        edit.operation = 1;
        edit.operation_generation = 9;
        edit.generation_paired = true;
        let edit_found = edit.found();
        let mut parked_edit = edit.clone();
        parked_edit.service_park = true;
        parked_edit.generation_paired = false;
        parked_edit.row = Some(RowView { link: true });
        assert_eq!(
            check_view(Some(&edit_found), &parked_edit, ParkStop::Held),
            Ok(())
        );
        let mut resumed_unpaired = edit;
        resumed_unpaired.generation_paired = false;
        assert_eq!(
            check_view(Some(&edit_found), &resumed_unpaired, ParkStop::Resumed)
                .map_err(|v| v.invariant),
            Err("owner-untouched")
        );
    }
}
