//! The editor handoff for a starved fork (#3633, the design slice of #3079).
//!
//! A guest fork needs its parent MM's editor (`SpaceEntry::active_editor`)
//! at its census and again at its prepare, with the editor released for the
//! `FORK_STOCK` crossing in between. Under continuous guest editors every
//! step already enrols correctly, and the fork still loses the race after
//! each release: 590 to 840 reruns per vfork at 8 CPUs.
//!
//! The design under check is one editor word in two parts: the holder (the
//! running editor, `slot + 1`) and a fork intent. The ops, with the
//! production call each stands for:
//!
//! - **`ForkProbe`** (`MmPortal::editor_for` from `census_fork` and
//!   `prepare_fork`): observe the `Editor` and `Gate` releases, then probe
//!   once. A held word refuses and the fork marks its intent on the word. A
//!   raised gate refuses on `Gate`. At prepare, a parent that a guest edit
//!   changed since the census is a bare Busy that marks too.
//! - **`ForkPark`, `EdPark`, `MaintPark`** (`park_owner_wait`, then the
//!   park's recheck): enrol at the revision the probe observed, then probe
//!   the cited holder once. A revision that moved reruns; a holder that
//!   left with no publication is caught here (I1); otherwise "not now".
//! - **`ForkRelease`** (the census's editor guard dropped before the stock
//!   crossing): the holder part clears and the intent part stays, so the
//!   word is reserved. It publishes `Editor` all the same: a maintenance
//!   borrow may be enrolled on it.
//! - **`ForkCross`** (the `FORK_STOCK` crossing): no editor is held.
//! - **`ForkPublish*`** (`publish_fork`, then the guard's drop): the holder
//!   and the intent clear together, and `Editor` is published once.
//! - **`ForkDie*`** (the forking task's terminal: a fatal signal, a
//!   sibling's `exit_group` or exec, an `ENOMEM` abort): the task's
//!   retirement clears an intent it still owns and publishes `Editor`.
//! - **`EdProbe` / `EdRelease`** (an ordinary guest editor: a fault supply,
//!   `mprotect`, `munmap`, a delegated anonymous edit): admitted only from a
//!   word that is wholly clear, so it defers to an intent and enrols on
//!   `Editor`, which the fork's release publishes.
//! - **`HostRaise` / `HostExclude` / `HostLower`**
//!   (`AddressSpaces::raise_and_wait_for_editor`, then the gate's release):
//!   the host waits on the holder part only. `HostExclude` is not enabled
//!   while a holder remains: that is the host's spin.
//! - **`MaintProbe` / `MaintRelease`** (`try_begin_maintenance_edit`, the
//!   borrow a paused MM's owner makes for the host's pending maintenance):
//!   the host waits for it under its pause, so it passes an intent and takes
//!   only the holder part.
//!
//! What the correct protocol must show:
//!
//! - the fork is refused by an ordinary guest editor at most once, whatever
//!   the editors do (`handoff-wins`), and reruns for guest reasons at most
//!   twice (`fork-bounded`: one refusal, one changed parent);
//! - no waiter is stranded (I4) and no wake is lost (I1): deferral ends at
//!   the fork's release, on success and on death alike;
//! - the host is never held up by the marker.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `NoMarker` (today's protocol): a refused fork only enrols. Editors
//!   re-take the word before the woken fork probes: `handoff-wins`. The
//!   refusals grow with the editors' work (the scaling test below).
//! - `ChangedParentDoesNotMark`: only a held editor marks, so a parent
//!   changed during every crossing reruns the fork again: `fork-bounded`.
//! - `HostSpinsOnMarker`: the host's wait reads the whole word. The fork
//!   waits for the gate and the host waits for the fork: I4.
//! - `MaintenanceDefers`: the maintenance borrow defers like an ordinary
//!   editor. The host waits for it, it waits for the fork, and the fork
//!   waits for the gate: I4.
//! - `ExitLeaksMarker`: a dying fork leaves its intent. Every later editor
//!   defers to nobody: I4.
//! - `ClearWithoutPublish`: the intent clears with no `Editor` publication.
//!   A deferred editor's park finds the word clear with no wake: I1.
//! - `ReservedReleaseSkipsPublish`: the fork's release to a reserved word
//!   publishes nothing, on the theory that nobody could take the word. A
//!   maintenance borrow enrolled on it is never woken: I1.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    NoMarker,
    ChangedParentDoesNotMark,
    HostSpinsOnMarker,
    MaintenanceDefers,
    ExitLeaksMarker,
    ClearWithoutPublish,
    ReservedReleaseSkipsPublish,
}
crate::mutants!(Mutant {
    NoMarker,
    ChangedParentDoesNotMark,
    HostSpinsOnMarker,
    MaintenanceDefers,
    ExitLeaksMarker,
    ClearWithoutPublish,
    ReservedReleaseSkipsPublish,
});
use crate::Mutant as _;

/// The space's `Editor` release (`SpaceWaitCause::Editor`).
const EDITOR: WaitId = WaitId::software(1);
/// The space's `Gate` release (`SpaceWaitCause::Gate`).
const GATE: WaitId = WaitId::software(2);

const FORK: usize = 0;
const HOST: usize = 1;
const MAINT: usize = 2;
const FIRST_EDITOR: usize = 3;
const EDITORS: usize = 2;

/// The release a refused probe observed, kept for its park.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Cite {
    gate: bool,
    at: u64,
}

impl Cite {
    fn wait(self) -> WaitId {
        if self.gate { GATE } else { EDITOR }
    }
}

/// The holder part of the editor word.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Holder {
    None,
    Editor(u8),
    Fork,
    Maintenance,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Fork {
    Census,
    CensusHeld,
    Crossing,
    Prepare,
    PrepareHeld,
    Published,
    Dead,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Editor {
    /// Edits still to make.
    left: u8,
    holding: bool,
    cite: Option<Cite>,
    /// Whether an intent with no holder ever refused it (coverage only).
    deferred: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Host {
    Idle,
    /// The gate is raised; the host waits for the holder part to clear.
    Raised,
    /// Excluded, and waiting for the owner's maintenance borrow to return.
    AwaitMaintenance,
    Excluded,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Maintenance {
    Idle,
    Wanted,
    Holding,
    Done,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    holder: Holder,
    /// The intent part of the editor word. Only the fork owns one here.
    intent: bool,
    /// Raised page-table pauses.
    gate: u8,
    fork: Fork,
    fork_cite: Option<Cite>,
    maintenance_cite: Option<Cite>,
    /// A guest edit landed since the fork's census snapshot.
    changed: bool,
    /// Refusals of the fork by an ordinary guest editor's hold.
    editor_refusals: u8,
    /// Reruns of the fork for a parent changed across the crossing.
    parent_changed: u8,
    /// Refusals of the fork by a maintenance borrow's hold.
    maintenance_refusals: u8,
    gate_refusals: u8,
    editors: [Editor; EDITORS],
    host: Host,
    pauses_left: u8,
    maintenance: Maintenance,
    editor_revision: u64,
    gate_revision: u64,
    /// The host excluded the editor while an intent was set (coverage only).
    excluded_under_intent: bool,
    /// The fork died owning an intent (coverage only).
    died_marked: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    ForkProbe,
    ForkPark,
    ForkRelease,
    /// The `ReservedReleaseSkipsPublish` mutant's release of a marked fork.
    ForkReleaseSilent,
    ForkCross,
    ForkPublish,
    ForkPublishMarked,
    ForkDie,
    ForkDieMarked,
    EdProbe(u8),
    EdPark(u8),
    EdRelease(u8),
    HostRaise,
    HostExclude,
    HostLower,
    MaintProbe,
    MaintPark,
    MaintRelease,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// An ordinary editor refused the fork more often than the bound.
    HandoffLost(#[allow(dead_code)] u8),
    /// The fork reran for guest reasons more often than the bound allows.
    Unbounded(#[allow(dead_code)] u8),
    /// A maintenance borrow refused the fork more often than there were pauses.
    MaintenanceUnbounded(#[allow(dead_code)] u8),
    /// The host excluded the editor while a holder remained.
    HostBesideHolder,
    RevisionOverflow,
}

/// One fork, two ordinary editors, one host and its maintenance borrow.
#[derive(Clone, Copy, Debug)]
pub(super) struct Handoff {
    /// Edits each ordinary editor makes.
    edits: u8,
    /// Host pauses of the parent MM.
    pauses: u8,
    /// Whether each pause asks the owner for a maintenance borrow.
    maintenance: bool,
    /// Whether the forking task may die at a boundary.
    mortal: bool,
    /// The most refusals by an ordinary editor's hold the fork may see.
    editor_bound: u8,
}

impl Handoff {
    const fn new(edits: u8, pauses: u8, maintenance: bool, mortal: bool) -> Self {
        Self {
            edits,
            pauses,
            maintenance,
            mortal,
            editor_bound: 1,
        }
    }

    fn publish(
        revision: &mut u64,
        wait: WaitId,
        ledger: &mut WaitLedger,
    ) -> Result<(), Violation> {
        let next = revision.checked_add(1).ok_or(Violation::RevisionOverflow)?;
        *revision = next;
        ledger.advance_to(wait, next);
        ledger.wake(wait);
        Ok(())
    }

    /// Enrol at the cited revision, then probe the cited holder once.
    fn park(slot: &mut Option<Cite>, blocked: bool, ledger: &WaitLedger) -> Class {
        let cite = slot.expect("a park follows a refused probe");
        if ledger.epoch(cite.wait()) > cite.at {
            *slot = None;
            Class::Rerun(cite.wait().at(cite.at))
        } else if blocked {
            Class::NotNow(cite.wait().at(cite.at))
        } else {
            // The holder left with no publication: the probe proceeds, and
            // the checker's re-run of a parked op reports the lost wake.
            *slot = None;
            Class::Done
        }
    }

    fn blocked(cite: Option<Cite>, gate: u8, editor_blocked: bool) -> bool {
        match cite {
            Some(Cite { gate: true, .. }) => gate != 0,
            Some(Cite { gate: false, .. }) => editor_blocked,
            None => false,
        }
    }

    fn fork_probe(s: &mut World, ledger: &WaitLedger) {
        // Observe both releases, then probe once (`editor_for`).
        let editor = Cite {
            gate: false,
            at: ledger.epoch(EDITOR),
        };
        let gate = Cite {
            gate: true,
            at: ledger.epoch(GATE),
        };
        let marks = !mutant::is(Mutant::NoMarker);
        match s.holder {
            Holder::None => {}
            Holder::Editor(_) => {
                s.editor_refusals = s.editor_refusals.saturating_add(1);
                s.intent |= marks;
                s.fork_cite = Some(editor);
                return;
            }
            Holder::Maintenance => {
                s.maintenance_refusals = s.maintenance_refusals.saturating_add(1);
                s.intent |= marks;
                s.fork_cite = Some(editor);
                return;
            }
            Holder::Fork => unreachable!("the fork probes only between its holds"),
        }
        if s.gate != 0 {
            s.gate_refusals = s.gate_refusals.saturating_add(1);
            s.fork_cite = Some(gate);
            return;
        }
        if s.fork == Fork::Prepare && s.changed {
            // `ParentChanged`: a bare Busy, and the attempt starts over.
            s.parent_changed = s.parent_changed.saturating_add(1);
            s.intent |= marks && !mutant::is(Mutant::ChangedParentDoesNotMark);
            s.fork = Fork::Census;
            return;
        }
        s.holder = Holder::Fork;
        if s.fork == Fork::Census {
            s.changed = false;
            s.fork = Fork::CensusHeld;
        } else {
            s.fork = Fork::PrepareHeld;
        }
    }

    fn editor_probe(s: &mut World, which: usize, ledger: &WaitLedger) {
        // One compare-exchange from a wholly clear word: a holder or an
        // intent refuses alike, with no transient hold.
        if s.holder != Holder::None || s.intent {
            s.editors[which].deferred |= s.intent && s.holder == Holder::None;
            s.editors[which].cite = Some(Cite {
                gate: false,
                at: ledger.epoch(EDITOR),
            });
        } else if s.gate != 0 {
            s.editors[which].cite = Some(Cite {
                gate: true,
                at: ledger.epoch(GATE),
            });
        } else {
            s.holder = Holder::Editor(which as u8);
            s.editors[which].holding = true;
        }
    }
}

impl Protocol for Handoff {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "fork-intent-handoff";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            holder: Holder::None,
            intent: false,
            gate: 0,
            fork: Fork::Census,
            fork_cite: None,
            maintenance_cite: None,
            changed: false,
            editor_refusals: 0,
            parent_changed: 0,
            maintenance_refusals: 0,
            gate_refusals: 0,
            editors: [Editor {
                left: self.edits,
                holding: false,
                cite: None,
                deferred: false,
            }; EDITORS],
            host: Host::Idle,
            pauses_left: self.pauses,
            maintenance: Maintenance::Idle,
            editor_revision: 0,
            gate_revision: 0,
            excluded_under_intent: false,
            died_marked: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        let die = if s.intent {
            Op::ForkDieMarked
        } else {
            Op::ForkDie
        };
        match s.fork {
            Fork::Census | Fork::Prepare => {
                out.push(if s.fork_cite.is_some() {
                    Op::ForkPark
                } else {
                    Op::ForkProbe
                });
                if self.mortal {
                    out.push(die);
                }
            }
            Fork::CensusHeld => {
                out.push(
                    if s.intent && mutant::is(Mutant::ReservedReleaseSkipsPublish) {
                        Op::ForkReleaseSilent
                    } else {
                        Op::ForkRelease
                    },
                );
            }
            Fork::Crossing => {
                out.push(Op::ForkCross);
                if self.mortal {
                    out.push(die);
                }
            }
            Fork::PrepareHeld => out.push(if s.intent {
                Op::ForkPublishMarked
            } else {
                Op::ForkPublish
            }),
            Fork::Published | Fork::Dead => {}
        }
        for (which, editor) in s.editors.iter().enumerate() {
            if editor.holding {
                out.push(Op::EdRelease(which as u8));
            } else if editor.cite.is_some() {
                out.push(Op::EdPark(which as u8));
            } else if editor.left != 0 {
                out.push(Op::EdProbe(which as u8));
            }
        }
        match s.host {
            Host::Idle if s.pauses_left != 0 => out.push(Op::HostRaise),
            Host::Idle => {}
            // The host's spin: it proceeds once the holder part is clear,
            // and never reads the intent.
            Host::Raised => {
                let marker_blocks = s.intent && mutant::is(Mutant::HostSpinsOnMarker);
                if s.holder == Holder::None && !marker_blocks {
                    out.push(Op::HostExclude);
                }
            }
            Host::AwaitMaintenance => {
                if s.maintenance == Maintenance::Done {
                    out.push(Op::HostLower);
                }
            }
            Host::Excluded => out.push(Op::HostLower),
        }
        match s.maintenance {
            Maintenance::Wanted if s.maintenance_cite.is_some() => out.push(Op::MaintPark),
            Maintenance::Wanted => out.push(Op::MaintProbe),
            Maintenance::Holding => out.push(Op::MaintRelease),
            Maintenance::Idle | Maintenance::Done => {}
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::ForkProbe
            | Op::ForkPark
            | Op::ForkRelease
            | Op::ForkReleaseSilent
            | Op::ForkCross
            | Op::ForkPublish
            | Op::ForkPublishMarked
            | Op::ForkDie
            | Op::ForkDieMarked => FORK,
            Op::EdProbe(which) | Op::EdPark(which) | Op::EdRelease(which) => FIRST_EDITOR + usize::from(which),
            Op::HostRaise | Op::HostExclude | Op::HostLower => HOST,
            Op::MaintProbe | Op::MaintPark | Op::MaintRelease => MAINT,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::ForkProbe
            | Op::ForkPark
            | Op::ForkCross
            | Op::ForkDie
            | Op::EdProbe(_)
            | Op::EdPark(_)
            | Op::HostRaise
            | Op::HostExclude
            | Op::MaintProbe
            | Op::MaintPark => OpKind::Begin,
            Op::ForkReleaseSilent => OpKind::Finish(Effects::NONE),
            Op::ForkPublishMarked | Op::ForkDieMarked
                if mutant::is(Mutant::ClearWithoutPublish) =>
            {
                OpKind::Finish(Effects::NONE)
            }
            Op::ForkRelease
            | Op::ForkPublish
            | Op::ForkPublishMarked
            | Op::ForkDieMarked
            | Op::EdRelease(_)
            | Op::MaintRelease => OpKind::Finish(Effects::publish(EDITOR)),
            Op::HostLower => OpKind::Finish(Effects::publish(GATE)),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::ForkProbe => {
                Self::fork_probe(s, ledger);
                Class::Done
            }
            Op::ForkPark => {
                // The fork's probe reads the holder part only.
                let blocked = Self::blocked(s.fork_cite, s.gate, s.holder != Holder::None);
                Self::park(&mut s.fork_cite, blocked, ledger)
            }
            Op::ForkRelease | Op::ForkReleaseSilent => {
                s.holder = Holder::None;
                s.fork = Fork::Crossing;
                if op == Op::ForkRelease {
                    Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                }
                Class::Done
            }
            Op::ForkCross => {
                s.fork = Fork::Prepare;
                Class::Done
            }
            Op::ForkPublish | Op::ForkPublishMarked => {
                s.holder = Holder::None;
                s.intent = false;
                s.fork = Fork::Published;
                if !(op == Op::ForkPublishMarked && mutant::is(Mutant::ClearWithoutPublish)) {
                    Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                }
                Class::Done
            }
            Op::ForkDie => {
                s.fork = Fork::Dead;
                s.fork_cite = None;
                Class::Done
            }
            Op::ForkDieMarked => {
                s.fork = Fork::Dead;
                s.fork_cite = None;
                s.died_marked = true;
                if !mutant::is(Mutant::ExitLeaksMarker) {
                    s.intent = false;
                }
                if !mutant::is(Mutant::ClearWithoutPublish) {
                    Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                }
                Class::Done
            }
            Op::EdProbe(which) => {
                Self::editor_probe(s, usize::from(which), ledger);
                Class::Done
            }
            Op::EdPark(which) => {
                // An ordinary editor's probe reads the whole word.
                let word = s.holder != Holder::None || s.intent;
                let editor = &mut s.editors[usize::from(which)];
                let blocked = Self::blocked(editor.cite, s.gate, word);
                Self::park(&mut editor.cite, blocked, ledger)
            }
            Op::EdRelease(which) => {
                let editor = &mut s.editors[usize::from(which)];
                editor.holding = false;
                editor.left -= 1;
                s.holder = Holder::None;
                s.changed = true;
                Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                Class::Done
            }
            Op::HostRaise => {
                s.gate += 1;
                s.pauses_left -= 1;
                s.host = Host::Raised;
                Class::Done
            }
            Op::HostExclude => {
                if s.holder != Holder::None {
                    return Err(Violation::HostBesideHolder);
                }
                s.excluded_under_intent |= s.intent;
                if self.maintenance {
                    s.maintenance = Maintenance::Wanted;
                    s.host = Host::AwaitMaintenance;
                } else {
                    s.host = Host::Excluded;
                }
                Class::Done
            }
            Op::HostLower => {
                s.gate -= 1;
                s.host = Host::Idle;
                s.maintenance = Maintenance::Idle;
                Self::publish(&mut s.gate_revision, GATE, ledger)?;
                Class::Done
            }
            Op::MaintProbe => {
                let defers = s.intent && mutant::is(Mutant::MaintenanceDefers);
                if s.holder != Holder::None || defers {
                    s.maintenance_cite = Some(Cite {
                        gate: false,
                        at: ledger.epoch(EDITOR),
                    });
                } else {
                    // Takes the holder part and leaves the intent part.
                    s.holder = Holder::Maintenance;
                    s.maintenance = Maintenance::Holding;
                }
                Class::Done
            }
            Op::MaintPark => {
                let defers = s.intent && mutant::is(Mutant::MaintenanceDefers);
                let blocked = s.holder != Holder::None || defers;
                Self::park(&mut s.maintenance_cite, blocked, ledger)
            }
            Op::MaintRelease => {
                s.holder = Holder::None;
                s.maintenance = Maintenance::Done;
                Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.editor_refusals > self.editor_bound {
            return Err(Violation::HandoffLost(s.editor_refusals));
        }
        let guest = s.editor_refusals.saturating_add(s.parent_changed);
        if guest > self.editor_bound.saturating_add(1) {
            return Err(Violation::Unbounded(guest));
        }
        if s.maintenance_refusals > self.pauses {
            return Err(Violation::MaintenanceUnbounded(s.maintenance_refusals));
        }
        Ok(())
    }

    #[allow(clippy::match_same_arms)]
    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::HandoffLost(_) => "handoff-wins",
            Violation::Unbounded(_) => "fork-bounded",
            Violation::MaintenanceUnbounded(_) => "maintenance-bounded",
            Violation::HostBesideHolder => "host-excludes-holder",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _: &WaitLedger, coverage: &mut Coverage) {
        let editors_done = s.editors.iter().all(|e| e.left == 0);
        if s.fork == Fork::Published {
            match (s.editor_refusals, s.parent_changed) {
                (0, 0) => coverage.note("fork: never refused by a guest"),
                (1, 0) => coverage.note("fork: busy once, then success"),
                (0, 1) => coverage.note("fork: parent changed once, then success"),
                (1, 1) => coverage.note("fork: busy once, changed once, then success"),
                _ => {}
            }
            if s.gate_refusals != 0 && s.editor_refusals != 0 {
                coverage.note("fork: refused by an editor and by the gate, then success");
            }
            if s.maintenance_refusals != 0 {
                coverage.note("fork: refused by a maintenance borrow, then success");
            }
        }
        if editors_done && s.editors.iter().any(|e| e.deferred) {
            coverage.note("an editor deferred to the intent, then finished");
        }
        if s.excluded_under_intent {
            coverage.note("the host excluded the editor under a set intent");
        }
        if s.died_marked && editors_done {
            coverage.note("the fork died owning the intent, and the editors finished");
        }
        if s.intent && s.holder == Holder::Maintenance {
            coverage.note("a maintenance borrow held the word through the intent");
        }
    }
}

/// Past the longest trace of every configuration below.
const DEPTH: usize = 96;

/// The configurations the correct protocol is checked in: two edits per
/// editor with one plain pause; one edit per editor with a pause that asks
/// for maintenance; and a mortal fork with one edit per editor and a pause.
const CONFIGURATIONS: [Handoff; 3] = [
    Handoff::new(2, 1, false, false),
    Handoff::new(1, 1, true, false),
    Handoff::new(1, 1, false, true),
];

fn report(handoff: &Handoff) -> crate::explore::Report {
    let report = explore(handoff, Bound::depth(DEPTH))
        .unwrap_or_else(|why| panic!("{handoff:?} must hold: {why:?}"));
    std::println!(
        "fork-intent-handoff {handoff:?}: {} states, {} transitions, {} quiescent, {} truncated; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.truncated,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    report
}

#[test]
fn the_handoff_bounds_the_fork_and_strands_nobody() {
    let [plain, maintained, mortal] = CONFIGURATIONS.map(|handoff| report(&handoff));
    for shape in [
        "fork: never refused by a guest",
        "fork: busy once, then success",
        "fork: parent changed once, then success",
        "fork: busy once, changed once, then success",
        "fork: refused by an editor and by the gate, then success",
        "an editor deferred to the intent, then finished",
        "the host excluded the editor under a set intent",
    ] {
        assert!(plain.coverage.has(shape), "missing coverage: {shape}");
    }
    for shape in [
        "fork: refused by a maintenance borrow, then success",
        "a maintenance borrow held the word through the intent",
        "the host excluded the editor under a set intent",
    ] {
        assert!(maintained.coverage.has(shape), "missing coverage: {shape}");
    }
    assert!(
        mortal
            .coverage
            .has("the fork died owning the intent, and the editors finished")
    );
}

/// The handoff's bound does not move with the editors' work, and today's
/// protocol has none: with `edits` edits per editor the unmarked fork is
/// refused `2 * edits` times, so it breaks a bound of `2 * edits - 1`.
#[test]
fn without_the_marker_the_refusals_grow_with_the_editors_work() {
    for edits in 1..=3 {
        let handoff = Handoff::new(edits, 0, false, false);
        let held = explore(&handoff, Bound::depth(DEPTH))
            .unwrap_or_else(|why| panic!("bound 1 must hold at {edits} edits: {why:?}"));
        assert!(held.liveness_judged(), "{held:?}");
        let loose = Handoff {
            editor_bound: 2 * edits - 1,
            ..handoff
        };
        let found = mutant::with(Mutant::NoMarker, || explore(&loose, Bound::depth(DEPTH)))
            .expect_err("the unmarked fork must exceed any bound the editors' work reaches");
        assert_eq!(
            found.invariant,
            InvariantId::Protocol("handoff-wins"),
            "{found:?}"
        );
        std::println!(
            "{edits} edits per editor: unmarked fork refused {} times",
            2 * edits
        );
    }
}

fn mutant_configuration(which: Mutant) -> Handoff {
    match which {
        Mutant::NoMarker | Mutant::ChangedParentDoesNotMark => Handoff::new(2, 0, false, false),
        Mutant::HostSpinsOnMarker => Handoff::new(1, 1, false, false),
        Mutant::MaintenanceDefers | Mutant::ReservedReleaseSkipsPublish => {
            Handoff::new(1, 1, true, false)
        }
        Mutant::ExitLeaksMarker => Handoff::new(1, 0, false, true),
        Mutant::ClearWithoutPublish => Handoff::new(1, 0, false, false),
    }
}

#[test]
fn each_handoff_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::NoMarker,
            Mutant::NoMarker.name(),
            InvariantId::Protocol("handoff-wins"),
        ),
        (
            Mutant::ChangedParentDoesNotMark,
            Mutant::ChangedParentDoesNotMark.name(),
            InvariantId::Protocol("fork-bounded"),
        ),
        (
            Mutant::HostSpinsOnMarker,
            Mutant::HostSpinsOnMarker.name(),
            InvariantId::I4,
        ),
        (
            Mutant::MaintenanceDefers,
            Mutant::MaintenanceDefers.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ExitLeaksMarker,
            Mutant::ExitLeaksMarker.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ClearWithoutPublish,
            Mutant::ClearWithoutPublish.name(),
            InvariantId::I1,
        ),
        (
            Mutant::ReservedReleaseSkipsPublish,
            Mutant::ReservedReleaseSkipsPublish.name(),
            InvariantId::I1,
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        let handoff = mutant_configuration(which);
        // Each mutant's configuration holds without it.
        let clean = explore(&handoff, Bound::depth(DEPTH))
            .unwrap_or_else(|why| panic!("{handoff:?} must hold unmutated: {why:?}"));
        assert!(clean.liveness_judged(), "{clean:?}");
        mutant::with(which, || explore(&handoff, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
