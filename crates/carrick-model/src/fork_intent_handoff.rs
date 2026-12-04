//! The editor handoff for a starved fork (#3633, the design slice of #3079).
//!
//! A guest fork needs its parent MM's editor (`SpaceEntry::active_editor`)
//! once for its census and again after each gap in which the editor is
//! released: the `FORK_STOCK` crossing, and on main the step from prepare
//! to publish (#3629 closes that one). Under continuous guest editors every
//! step already enrols correctly, and the fork still loses the race after
//! each release: 590 to 840 reruns per vfork at 8 CPUs.
//!
//! The design under check is one editor word in two parts: the holder (the
//! running editor, `slot + 1`) and a fork intent. The ops, with the
//! production call each stands for:
//!
//! - **`ForkTake`** (`MmPortal::editor_for` from the fork's census, prepare
//!   and publish): observe the `Editor` release, then compare-exchange the
//!   holder part. A held word refuses, and the fork marks its intent on the
//!   word. Nothing of a refused attempt is kept, so its rerun is a census.
//! - **`ForkAdmit` / `ForkYield`** (the checks under the hold, in
//!   production order): the gate re-read after the exchange (`Gate`: the
//!   hold is given back and the fork cites the gate's release); the parent
//!   changed across a gap (`Changed`: a bare Busy that marks too); the
//!   root's pending edit (`Pending`: the fork gives its intent up, then
//!   cites `PendingEdit`); or admission. `Yield::Gap` is the release before
//!   a crossing: the holder part clears and the intent part stays, so the
//!   word is reserved. Every yield publishes `Editor`: a passing editor may
//!   be enrolled on it.
//! - **`ForkPark`, `EdPark`, `PassPark`** (`park_owner_wait`, then the
//!   park's recheck): enrol at the revision the probe observed, then probe
//!   the cited holder once. A revision that moved reruns; a holder that
//!   left with no publication is caught here (I1); otherwise "not now".
//! - **`ForkCross`** (a gap): no editor is held.
//! - **`ForkPublish`** (`publish_fork`, then the guard's drop): the holder
//!   and the intent clear together, and `Editor` is published once.
//! - **`ForkDie*`** (the forking task's terminal: a fatal signal, a
//!   sibling's `exit_group` or exec, an `ENOMEM` abort): the task's
//!   retirement clears an intent it still owns and publishes `Editor`.
//! - **`EdTake` / `EdAdmit` / `EdBounce` / `EdRelease`** (an ordinary guest
//!   editor: a fault supply, a user copy, a delegated anonymous edit): one
//!   compare-exchange from a word that is wholly clear, so it defers to an
//!   intent and enrols on `Editor`. With the word taken it re-reads the
//!   gate, and a raised gate gives the word back. `EdComplete` completes a
//!   pending edit and publishes `PendingEdit` as well.
//! - **`HostRaise` / `HostExclude` / `HostLower`**
//!   (`AddressSpaces::raise_and_wait_for_editor`, then the gate's release):
//!   the host waits on the holder part only. `HostExclude` is not enabled
//!   while a holder remains: that is the host's spin.
//! - **`PassTake` / `PassRelease`** (a passing editor: the borrow of
//!   `try_begin_maintenance_edit`, which the host waits for under its pause,
//!   and the descriptor drain, which spins and never enrols): it takes the
//!   holder part and leaves the intent part.
//!
//! What the correct protocol must show:
//!
//! - the fork reruns for a guest reason (an ordinary editor's hold, or a
//!   changed parent) at most once per intent it takes, whatever the editors
//!   do (`fork-bounded`); it gives an intent up only to wait for a release
//!   that needs an ordinary editor. The intent does not stop the host or a
//!   passing editor, so each pause and each drain may cost one more rerun
//!   of each kind (`gate-bounded`, `passer-bounded`);
//! - no waiter is stranded (I4) and no wake is lost (I1): deferral ends at
//!   the fork's release, on success and on death alike;
//! - the host is never held up by the marker, and no editor is admitted
//!   beside the host's exclusion (`host-excludes-editor`).
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `NoMarker` (today's protocol): a refused fork only enrols. Editors
//!   re-take the word before the woken fork probes: `fork-bounded`. The
//!   reruns grow with the editors' work (the scaling test below).
//! - `ChangedParentDoesNotMark`: only a held editor marks, so a parent
//!   changed during every crossing reruns the fork again: `fork-bounded`.
//! - `HostSpinsOnMarker`: the host's wait reads the whole word. The fork
//!   waits for the gate and the host waits for the fork: I4.
//! - `PassingEditorDefers`: the maintenance borrow defers like an ordinary
//!   editor. The host waits for it, it waits for the fork, and the fork
//!   waits for the gate: I4.
//! - `ExitLeaksMarker`: a dying fork leaves its intent. Every later editor
//!   defers to nobody: I4.
//! - `ClearWithoutPublish`: the intent clears with no `Editor` publication.
//!   A deferred editor's park finds the word clear with no wake: I1.
//! - `ReservedReleaseSkipsPublish`: a release that leaves the word reserved
//!   publishes nothing, on the theory that nobody could take the word. A
//!   passing editor enrolled on it is never woken: I1.
//! - `KeepsIntentAcrossOtherWait`: the fork keeps its intent while it waits
//!   for the pending edit. The edit's completion defers to the fork: I4.
//! - `IntentSkipsGate`: a fork that owns the intent takes the reserved word
//!   as admission and does not re-read the gate. It edits beside the host:
//!   `host-excludes-editor`.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effect, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    NoMarker,
    ChangedParentDoesNotMark,
    HostSpinsOnMarker,
    PassingEditorDefers,
    ExitLeaksMarker,
    ClearWithoutPublish,
    ReservedReleaseSkipsPublish,
    KeepsIntentAcrossOtherWait,
    IntentSkipsGate,
}
crate::mutants!(Mutant {
    NoMarker,
    ChangedParentDoesNotMark,
    HostSpinsOnMarker,
    PassingEditorDefers,
    ExitLeaksMarker,
    ClearWithoutPublish,
    ReservedReleaseSkipsPublish,
    KeepsIntentAcrossOtherWait,
    IntentSkipsGate,
});
use crate::Mutant as _;

/// The space's `Editor` release (`SpaceWaitCause::Editor`).
const EDITOR: WaitId = WaitId::software(1);
/// The space's `Gate` release (`SpaceWaitCause::Gate`).
const GATE: WaitId = WaitId::software(2);
/// The space's `PendingEdit` release (`SpaceWaitCause::PendingEdit`): the
/// one cause here whose release needs an ordinary editor.
const PENDING: WaitId = WaitId::software(3);

const FORK: usize = 0;
const HOST: usize = 1;
const PASSER: usize = 2;
const FIRST_EDITOR: usize = 3;
const EDITORS: usize = 2;

/// The release a refused probe observed, kept for its park.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Cite {
    wait: WaitId,
    at: u64,
}

impl Cite {
    fn observe(wait: WaitId, ledger: &WaitLedger) -> Option<Self> {
        Some(Self {
            wait,
            at: ledger.epoch(wait),
        })
    }
}

/// The holder part of the editor word.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Holder {
    None,
    Editor(u8),
    Fork,
    Passer,
}

/// The fork attempt. The number is the hold the attempt is at: hold 0 is
/// the census, and each later hold follows a gap with the editor released.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Fork {
    Probe(u8),
    /// The holder part is taken and the gate is not yet re-read.
    Taken(u8),
    Held(u8),
    Gap(u8),
    Published,
    Dead,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Stage {
    Idle,
    /// The word is taken and the gate is not yet re-read.
    Taken,
    Holding,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Editor {
    /// Edits still to make.
    left: u8,
    stage: Stage,
    cite: Option<Cite>,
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
pub(super) enum Passer {
    Idle,
    /// A borrow is owed. `true`: the host waits for it under its pause.
    Wanted(bool),
    Holding(bool),
    /// The host's borrow returned; the host may lower.
    Returned,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    holder: Holder,
    /// The intent part of the editor word. Only the fork owns one here.
    intent: bool,
    /// Raised page-table pauses.
    gate: u8,
    /// The root has an edit begun and not completed (`!fork_ready`).
    pending: bool,
    fork: Fork,
    fork_cite: Option<Cite>,
    passer_cite: Option<Cite>,
    /// A guest edit landed since the fork's census snapshot.
    changed: bool,
    /// Refusals of the fork by an ordinary guest editor's hold.
    editor_refusals: u8,
    /// Reruns of the fork for a parent changed across a gap.
    parent_changed: u8,
    /// Refusals of the fork by a passing editor's hold.
    passer_refusals: u8,
    /// Refusals of the fork by the pending edit.
    pending_refusals: u8,
    editors: [Editor; EDITORS],
    host: Host,
    pauses_left: u8,
    drains_left: u8,
    passer: Passer,
    editor_revision: u64,
    gate_revision: u64,
    pending_revision: u64,
    /// Refusals of the fork by a raised gate.
    gate_refusals: u8,
    /// Coverage only, from here down.
    /// An intent with no holder refused an ordinary editor.
    deferred: bool,
    /// The host excluded the editor while an intent was set.
    excluded_under_intent: bool,
    /// The fork died owning an intent.
    died_marked: bool,
    /// The fork gave its intent up to wait for the pending edit.
    gave_up_intent: bool,
}

/// Why the fork gives the holder part back without an edit.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Yield {
    /// The gate was raised when it was re-read under the hold.
    Gate,
    /// `ParentChanged`: the parent moved across a gap.
    Changed,
    /// The root has a pending edit.
    Pending,
    /// The hold's work is done and a gap follows.
    Gap,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    ForkTake,
    ForkPark,
    ForkAdmit,
    /// The fork's release of the holder part; `false` publishes nothing
    /// (the `ReservedReleaseSkipsPublish` mutant).
    ForkYield(Yield, bool),
    ForkCross,
    /// `false` publishes nothing (the `ClearWithoutPublish` mutant).
    ForkPublish(bool),
    ForkDie,
    ForkDieMarked(bool),
    EdTake(u8),
    EdPark(u8),
    EdAdmit(u8),
    EdBounce(u8),
    EdRelease(u8),
    /// The release that completes the pending edit.
    EdComplete(u8),
    HostRaise,
    HostExclude,
    HostLower,
    PassTake,
    PassPark,
    PassRelease,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// The fork reran for guest reasons more often than the bound allows.
    Unbounded(#[allow(dead_code)] u8),
    /// A passing editor refused the fork more often than it was asked for.
    PasserUnbounded(#[allow(dead_code)] u8),
    /// The gate refused the fork more often than the host paused.
    GateUnbounded(#[allow(dead_code)] u8),
    /// An editor was admitted while the host had excluded the editor.
    EditorBesideHost,
    RevisionOverflow,
}

/// One fork, two ordinary editors, one host and one passing editor.
#[derive(Clone, Copy, Debug)]
pub(super) struct Handoff {
    /// Edits each ordinary editor makes.
    edits: [u8; EDITORS],
    /// Editor 0's edits are pending edits: begun under one hold and
    /// completed under a second, with the root not fork-ready in between.
    pending: bool,
    /// Host pauses of the parent MM.
    pauses: u8,
    /// Whether each pause asks the owner for a maintenance borrow.
    maintenance: bool,
    /// Passing holds nobody waits for (a descriptor drain).
    drains: u8,
    /// Whether the forking task may die at a boundary.
    mortal: bool,
    /// Gaps in one attempt with the editor released: 2 on main (the stock
    /// crossing, and prepare to publish), 1 with #3629.
    gaps: u8,
    /// The most reruns for guest reasons (an ordinary editor's hold, or a
    /// changed parent) the fork may see per intent it takes.
    guest_bound: u8,
}

impl Handoff {
    const fn new(edits: [u8; EDITORS], pauses: u8) -> Self {
        Self {
            edits,
            pending: false,
            pauses,
            maintenance: false,
            drains: 0,
            mortal: false,
            gaps: 1,
            guest_bound: 1,
        }
    }

    fn publish(revision: &mut u64, wait: WaitId, ledger: &mut WaitLedger) -> Result<(), Violation> {
        let next = revision.checked_add(1).ok_or(Violation::RevisionOverflow)?;
        *revision = next;
        ledger.advance_to(wait, next);
        ledger.wake(wait);
        Ok(())
    }

    /// Enrol at the cited revision, then probe the cited holder once.
    fn park(slot: &mut Option<Cite>, blocked: bool, ledger: &WaitLedger) -> Class {
        let cite = slot.expect("a park follows a refused probe");
        if ledger.epoch(cite.wait) > cite.at {
            *slot = None;
            Class::Rerun(cite.wait.at(cite.at))
        } else if blocked {
            Class::NotNow(cite.wait.at(cite.at))
        } else {
            // The holder left with no publication: the probe proceeds, and
            // the checker's re-run of a parked op reports the lost wake.
            *slot = None;
            Class::Done
        }
    }

    /// Whether the release `cite` names is still owed. `word` is what the
    /// citing probe reads of the editor word.
    fn blocked(s: &World, cite: Option<Cite>, word: bool) -> bool {
        match cite.map(|cite| cite.wait) {
            Some(GATE) => s.gate != 0,
            Some(PENDING) => s.pending,
            Some(_) => word,
            None => false,
        }
    }

    /// The fork's compare-exchange of the holder part (`editor_for`): the
    /// releases are observed first, and a held word refuses and marks.
    fn fork_take(s: &mut World, at: u8, ledger: &WaitLedger) {
        match s.holder {
            Holder::None => {
                s.holder = Holder::Fork;
                s.fork = Fork::Taken(at);
                return;
            }
            Holder::Editor(_) => s.editor_refusals = s.editor_refusals.saturating_add(1),
            Holder::Passer => s.passer_refusals = s.passer_refusals.saturating_add(1),
            Holder::Fork => unreachable!("the fork probes only between its holds"),
        }
        s.intent |= !mutant::is(Mutant::NoMarker);
        s.fork_cite = Cite::observe(EDITOR, ledger);
        // Nothing of a refused attempt is kept: the rerun starts over.
        s.fork = Fork::Probe(0);
    }

    /// What the fork does with the holder part it took: the first of the
    /// production checks that refuses, or admission.
    fn fork_taken(&self, s: &World, at: u8) -> Op {
        let quiet = s.intent && mutant::is(Mutant::ReservedReleaseSkipsPublish);
        let skips_gate = s.intent && mutant::is(Mutant::IntentSkipsGate);
        if s.gate != 0 && !skips_gate {
            Op::ForkYield(Yield::Gate, !quiet)
        } else if at != 0 && s.changed {
            Op::ForkYield(Yield::Changed, !quiet)
        } else if s.pending {
            Op::ForkYield(Yield::Pending, true)
        } else {
            Op::ForkAdmit
        }
    }

    fn fork_yield(
        s: &mut World,
        why: Yield,
        loud: bool,
        ledger: &mut WaitLedger,
    ) -> Result<(), Violation> {
        let (Fork::Taken(at) | Fork::Held(at)) = s.fork else {
            unreachable!("only a hold yields");
        };
        s.holder = Holder::None;
        s.fork = Fork::Probe(0);
        match why {
            Yield::Gate => {
                s.gate_refusals = s.gate_refusals.saturating_add(1);
                s.fork_cite = Cite::observe(GATE, ledger);
            }
            Yield::Changed => {
                // A bare Busy: no release to cite, and the rerun is at once.
                s.parent_changed = s.parent_changed.saturating_add(1);
                s.intent |=
                    !mutant::is(Mutant::NoMarker) && !mutant::is(Mutant::ChangedParentDoesNotMark);
            }
            Yield::Pending => {
                // The pending edit's completion is an ordinary edit: the
                // fork must not make it defer, so the intent goes first.
                s.pending_refusals = s.pending_refusals.saturating_add(1);
                if s.intent && !mutant::is(Mutant::KeepsIntentAcrossOtherWait) {
                    s.intent = false;
                    s.gave_up_intent = true;
                }
                s.fork_cite = Cite::observe(PENDING, ledger);
            }
            Yield::Gap => s.fork = Fork::Gap(at),
        }
        if loud {
            Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
        }
        Ok(())
    }

    fn editor_take(s: &mut World, which: usize, ledger: &WaitLedger) {
        // One compare-exchange from a wholly clear word: a holder or an
        // intent refuses alike, and an intent leaves no transient hold.
        if s.holder != Holder::None || s.intent {
            s.deferred |= s.intent && s.holder == Holder::None;
            s.editors[which].cite = Cite::observe(EDITOR, ledger);
        } else {
            s.holder = Holder::Editor(which as u8);
            s.editors[which].stage = Stage::Taken;
        }
    }

    fn passer_blocked(s: &World) -> bool {
        s.holder != Holder::None || (s.intent && mutant::is(Mutant::PassingEditorDefers))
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
            pending: false,
            fork: Fork::Probe(0),
            fork_cite: None,
            passer_cite: None,
            changed: false,
            editor_refusals: 0,
            parent_changed: 0,
            passer_refusals: 0,
            pending_refusals: 0,
            editors: self.edits.map(|left| Editor {
                left,
                stage: Stage::Idle,
                cite: None,
            }),
            host: Host::Idle,
            pauses_left: self.pauses,
            drains_left: self.drains,
            passer: Passer::Idle,
            editor_revision: 0,
            gate_revision: 0,
            pending_revision: 0,
            gate_refusals: 0,
            deferred: false,
            excluded_under_intent: false,
            died_marked: false,
            gave_up_intent: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        let die = if s.intent {
            Op::ForkDieMarked(!mutant::is(Mutant::ClearWithoutPublish))
        } else {
            Op::ForkDie
        };
        match s.fork {
            Fork::Probe(_) => {
                out.push(if s.fork_cite.is_some() {
                    Op::ForkPark
                } else {
                    Op::ForkTake
                });
                if self.mortal {
                    out.push(die);
                }
            }
            Fork::Taken(at) => out.push(self.fork_taken(s, at)),
            Fork::Held(at) if at < self.gaps => {
                let quiet = s.intent && mutant::is(Mutant::ReservedReleaseSkipsPublish);
                out.push(Op::ForkYield(Yield::Gap, !quiet));
            }
            Fork::Held(_) => out.push(Op::ForkPublish(
                !(s.intent && mutant::is(Mutant::ClearWithoutPublish)),
            )),
            Fork::Gap(_) => {
                out.push(Op::ForkCross);
                if self.mortal {
                    out.push(die);
                }
            }
            Fork::Published | Fork::Dead => {}
        }
        for (which, editor) in s.editors.iter().enumerate() {
            let which = which as u8;
            match editor.stage {
                Stage::Holding if self.pending && which == 0 && s.pending => {
                    out.push(Op::EdComplete(which));
                }
                Stage::Holding => out.push(Op::EdRelease(which)),
                Stage::Taken if s.gate != 0 => out.push(Op::EdBounce(which)),
                Stage::Taken => out.push(Op::EdAdmit(which)),
                Stage::Idle if editor.cite.is_some() => out.push(Op::EdPark(which)),
                Stage::Idle if editor.left != 0 => out.push(Op::EdTake(which)),
                Stage::Idle => {}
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
                if s.passer == Passer::Returned {
                    out.push(Op::HostLower);
                }
            }
            Host::Excluded => out.push(Op::HostLower),
        }
        match s.passer {
            Passer::Wanted(_) if s.passer_cite.is_some() => out.push(Op::PassPark),
            Passer::Wanted(_) => out.push(Op::PassTake),
            Passer::Holding(_) => out.push(Op::PassRelease),
            // A drain is not delegated under a pause: it starts by itself.
            Passer::Idle if s.drains_left != 0 && s.gate == 0 => out.push(Op::PassTake),
            Passer::Idle | Passer::Returned => {}
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::ForkTake
            | Op::ForkPark
            | Op::ForkAdmit
            | Op::ForkYield(..)
            | Op::ForkCross
            | Op::ForkPublish(_)
            | Op::ForkDie
            | Op::ForkDieMarked(_) => FORK,
            Op::EdTake(which)
            | Op::EdPark(which)
            | Op::EdAdmit(which)
            | Op::EdBounce(which)
            | Op::EdRelease(which)
            | Op::EdComplete(which) => FIRST_EDITOR + usize::from(which),
            Op::HostRaise | Op::HostExclude | Op::HostLower => HOST,
            Op::PassTake | Op::PassPark | Op::PassRelease => PASSER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::ForkTake
            | Op::ForkPark
            | Op::ForkAdmit
            | Op::ForkCross
            | Op::ForkDie
            | Op::EdTake(_)
            | Op::EdPark(_)
            | Op::EdAdmit(_)
            | Op::HostRaise
            | Op::HostExclude
            | Op::PassTake
            | Op::PassPark => OpKind::Begin,
            Op::ForkYield(_, false) | Op::ForkPublish(false) | Op::ForkDieMarked(false) => {
                OpKind::Finish(Effects::NONE)
            }
            Op::ForkYield(_, true)
            | Op::ForkPublish(true)
            | Op::ForkDieMarked(true)
            | Op::EdBounce(_)
            | Op::EdRelease(_)
            | Op::PassRelease => OpKind::Finish(Effects::publish(EDITOR)),
            Op::EdComplete(_) => OpKind::Finish(
                Effects::publish(EDITOR)
                    .try_push(Effect::Publish(PENDING))
                    .expect("two effects fit"),
            ),
            Op::HostLower => OpKind::Finish(Effects::publish(GATE)),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::ForkTake => {
                let Fork::Probe(at) = s.fork else {
                    unreachable!("only a probe takes");
                };
                Self::fork_take(s, at, ledger);
                Class::Done
            }
            Op::ForkPark => {
                // The fork's probe reads the holder part only.
                let blocked = Self::blocked(s, s.fork_cite, s.holder != Holder::None);
                Self::park(&mut s.fork_cite, blocked, ledger)
            }
            Op::ForkAdmit => {
                let Fork::Taken(at) = s.fork else {
                    unreachable!("only a taken word admits");
                };
                if at == 0 {
                    s.changed = false;
                }
                s.fork = Fork::Held(at);
                Class::Done
            }
            Op::ForkYield(why, loud) => {
                Self::fork_yield(s, why, loud, ledger)?;
                Class::Done
            }
            Op::ForkCross => {
                let Fork::Gap(at) = s.fork else {
                    unreachable!("only a gap crosses");
                };
                s.fork = Fork::Probe(at + 1);
                Class::Done
            }
            Op::ForkPublish(loud) => {
                s.holder = Holder::None;
                s.intent = false;
                s.fork = Fork::Published;
                if loud {
                    Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                }
                Class::Done
            }
            Op::ForkDie => {
                s.fork = Fork::Dead;
                s.fork_cite = None;
                Class::Done
            }
            Op::ForkDieMarked(loud) => {
                s.fork = Fork::Dead;
                s.fork_cite = None;
                s.died_marked = true;
                if !mutant::is(Mutant::ExitLeaksMarker) {
                    s.intent = false;
                }
                if loud {
                    Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                }
                Class::Done
            }
            Op::EdTake(which) => {
                Self::editor_take(s, usize::from(which), ledger);
                Class::Done
            }
            Op::EdPark(which) => {
                // An ordinary editor's probe reads the whole word.
                let word = s.holder != Holder::None || s.intent;
                let blocked = Self::blocked(s, s.editors[usize::from(which)].cite, word);
                Self::park(&mut s.editors[usize::from(which)].cite, blocked, ledger)
            }
            Op::EdAdmit(which) => {
                s.editors[usize::from(which)].stage = Stage::Holding;
                Class::Done
            }
            Op::EdBounce(which) => {
                s.holder = Holder::None;
                s.editors[usize::from(which)].stage = Stage::Idle;
                s.editors[usize::from(which)].cite = Cite::observe(GATE, ledger);
                Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                Class::Done
            }
            Op::EdRelease(which) | Op::EdComplete(which) => {
                let begins = self.pending && which == 0 && !s.pending;
                let editor = &mut s.editors[usize::from(which)];
                editor.stage = Stage::Idle;
                s.holder = Holder::None;
                s.changed = true;
                if begins {
                    s.pending = true;
                } else {
                    editor.left -= 1;
                }
                if matches!(op, Op::EdComplete(_)) {
                    s.pending = false;
                    Self::publish(&mut s.pending_revision, PENDING, ledger)?;
                }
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
                s.excluded_under_intent |= s.intent;
                if self.maintenance {
                    s.passer = Passer::Wanted(true);
                    s.host = Host::AwaitMaintenance;
                } else {
                    s.host = Host::Excluded;
                }
                Class::Done
            }
            Op::HostLower => {
                s.gate -= 1;
                s.host = Host::Idle;
                // The pause was for a host edit of the same tables.
                s.changed = true;
                if s.passer == Passer::Returned {
                    s.passer = Passer::Idle;
                }
                Self::publish(&mut s.gate_revision, GATE, ledger)?;
                Class::Done
            }
            Op::PassTake => {
                let hosted = match s.passer {
                    Passer::Wanted(hosted) => hosted,
                    _ => {
                        s.drains_left -= 1;
                        s.passer = Passer::Wanted(false);
                        false
                    }
                };
                if Self::passer_blocked(s) {
                    s.passer_cite = Cite::observe(EDITOR, ledger);
                } else {
                    // Takes the holder part and leaves the intent part.
                    s.holder = Holder::Passer;
                    s.passer = Passer::Holding(hosted);
                }
                Class::Done
            }
            Op::PassPark => {
                let blocked = Self::passer_blocked(s);
                Self::park(&mut s.passer_cite, blocked, ledger)
            }
            Op::PassRelease => {
                s.holder = Holder::None;
                s.changed = true;
                s.passer = if s.passer == Passer::Holding(true) {
                    Passer::Returned
                } else {
                    Passer::Idle
                };
                Self::publish(&mut s.editor_revision, EDITOR, ledger)?;
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        // Each intent the fork takes buys it the word. It gives one up only
        // to wait for a pending edit, and may then be refused once more.
        // The intent does not stop the host or a passing editor: each
        // pause and each drain may change the parent across a gap once.
        let passes = self.pauses.saturating_add(self.drains);
        let guest = s.editor_refusals.saturating_add(s.parent_changed);
        let allowed = self
            .guest_bound
            .saturating_add(s.pending_refusals)
            .saturating_add(passes);
        if guest > allowed {
            return Err(Violation::Unbounded(guest));
        }
        if s.passer_refusals > passes {
            return Err(Violation::PasserUnbounded(s.passer_refusals));
        }
        if s.gate_refusals > self.pauses {
            return Err(Violation::GateUnbounded(s.gate_refusals));
        }
        let excluded = matches!(s.host, Host::Excluded | Host::AwaitMaintenance);
        let admitted = matches!(s.fork, Fork::Held(_))
            || s.editors
                .iter()
                .any(|editor| editor.stage == Stage::Holding);
        if excluded && admitted {
            return Err(Violation::EditorBesideHost);
        }
        Ok(())
    }

    #[allow(clippy::match_same_arms)]
    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::Unbounded(_) => "fork-bounded",
            Violation::PasserUnbounded(_) => "passer-bounded",
            Violation::GateUnbounded(_) => "gate-bounded",
            Violation::EditorBesideHost => "host-excludes-editor",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _: &WaitLedger, coverage: &mut Coverage) {
        let editors_done = s.editors.iter().all(|e| e.left == 0);
        if s.fork == Fork::Published {
            match (s.editor_refusals, s.parent_changed, s.pending_refusals) {
                (0, 0, 0) => coverage.note("fork: never refused by a guest"),
                (1, 0, 0) => coverage.note("fork: busy once, then success"),
                (0, 1, 0) => coverage.note("fork: parent changed once, then success"),
                _ => {}
            }
            if s.gate_refusals != 0 && s.editor_refusals != 0 {
                coverage.note("fork: refused by an editor and by the gate, then success");
            }
            if s.passer_refusals != 0 {
                coverage.note("fork: refused by a passing editor, then success");
            }
            if s.gave_up_intent {
                coverage.note("fork: gave its intent up for a pending edit, then success");
            }
        }
        if editors_done && s.deferred {
            coverage.note("an editor deferred to the intent, then finished");
        }
        if s.excluded_under_intent {
            coverage.note("the host excluded the editor under a set intent");
        }
        if s.died_marked && editors_done {
            coverage.note("the fork died owning the intent, and the editors finished");
        }
        if s.intent && s.holder == Holder::Passer {
            coverage.note("a passing editor held the word through the intent");
        }
    }
}

/// Past the longest trace of every configuration below.
const DEPTH: usize = 128;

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

fn covers(report: &crate::explore::Report, shapes: &[&'static str]) {
    for shape in shapes {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
}

/// Two editors against the fork, with #3629's one gap and with main's two.
#[test]
fn the_handoff_bounds_the_fork_against_guest_editors() {
    for gaps in [1, 2] {
        let handoff = Handoff {
            gaps,
            ..Handoff::new([1, 1], 0)
        };
        covers(
            &report(&handoff),
            &[
                "fork: never refused by a guest",
                "fork: busy once, then success",
                "fork: parent changed once, then success",
                "an editor deferred to the intent, then finished",
            ],
        );
    }
}

/// A host pause beside the handoff: plain, and asking for a maintenance
/// borrow. A drain passes the intent with no pause at all.
#[test]
fn the_host_and_passing_editors_never_wait_on_the_marker() {
    covers(
        &report(&Handoff::new([2, 0], 1)),
        &[
            "fork: refused by an editor and by the gate, then success",
            "an editor deferred to the intent, then finished",
            "the host excluded the editor under a set intent",
        ],
    );
    let maintained = Handoff {
        maintenance: true,
        ..Handoff::new([1, 0], 1)
    };
    covers(
        &report(&maintained),
        &[
            "fork: refused by a passing editor, then success",
            "a passing editor held the word through the intent",
            "the host excluded the editor under a set intent",
        ],
    );
    let drained = Handoff {
        drains: 1,
        ..Handoff::new([1, 0], 0)
    };
    covers(
        &report(&drained),
        &[
            "fork: refused by a passing editor, then success",
            "a passing editor held the word through the intent",
        ],
    );
}

/// The forking task dies at any boundary, and nobody is left deferring.
#[test]
fn a_dying_fork_strands_no_editor() {
    let mortal = Handoff {
        mortal: true,
        ..Handoff::new([1, 1], 0)
    };
    covers(
        &report(&mortal),
        &["the fork died owning the intent, and the editors finished"],
    );
    let paused = Handoff {
        mortal: true,
        ..Handoff::new([1, 0], 1)
    };
    report(&paused);
}

/// The fork gives its intent up before it waits for a release that needs
/// an ordinary editor, so the pending edit completes.
#[test]
fn the_fork_gives_its_intent_up_for_a_pending_edit() {
    let pending = Handoff {
        pending: true,
        ..Handoff::new([1, 1], 0)
    };
    covers(
        &report(&pending),
        &["fork: gave its intent up for a pending edit, then success"],
    );
}

/// The handoff's bound does not move with the editors' work, and today's
/// protocol has none: against one editor making `edits` edits the unmarked
/// fork reruns `edits` times, so it breaks a bound of `edits - 1`.
#[test]
fn without_the_marker_the_reruns_grow_with_the_editors_work() {
    for edits in 1..=4 {
        let handoff = Handoff::new([edits, 0], 0);
        let held = explore(&handoff, Bound::depth(DEPTH))
            .unwrap_or_else(|why| panic!("bound 1 must hold at {edits} edits: {why:?}"));
        assert!(held.liveness_judged(), "{held:?}");
        let loose = Handoff {
            guest_bound: edits - 1,
            ..handoff
        };
        let found = mutant::with(Mutant::NoMarker, || explore(&loose, Bound::depth(DEPTH)))
            .expect_err("the unmarked fork must exceed any bound the editors' work reaches");
        assert_eq!(
            found.invariant,
            InvariantId::Protocol("fork-bounded"),
            "{found:?}"
        );
        std::println!(
            "{edits} edits: {} states hold bound 1 with the marker; the unmarked fork reruns {edits} times",
            held.states
        );
    }
}

fn mutant_configuration(which: Mutant) -> Handoff {
    match which {
        Mutant::NoMarker | Mutant::ChangedParentDoesNotMark => Handoff::new([2, 1], 0),
        Mutant::HostSpinsOnMarker | Mutant::IntentSkipsGate => Handoff::new([1, 0], 1),
        Mutant::PassingEditorDefers | Mutant::ReservedReleaseSkipsPublish => Handoff {
            maintenance: true,
            ..Handoff::new([1, 0], 1)
        },
        Mutant::ExitLeaksMarker => Handoff {
            mortal: true,
            ..Handoff::new([1, 1], 0)
        },
        Mutant::ClearWithoutPublish => Handoff::new([1, 1], 0),
        Mutant::KeepsIntentAcrossOtherWait => Handoff {
            pending: true,
            ..Handoff::new([1, 0], 0)
        },
    }
}

#[test]
fn each_handoff_mutant_dies_on_its_invariant() {
    let bounded = InvariantId::Protocol("fork-bounded");
    let cases = [
        (Mutant::NoMarker, bounded),
        (Mutant::ChangedParentDoesNotMark, bounded),
        (Mutant::HostSpinsOnMarker, InvariantId::I4),
        (Mutant::PassingEditorDefers, InvariantId::I4),
        (Mutant::ExitLeaksMarker, InvariantId::I4),
        (Mutant::ClearWithoutPublish, InvariantId::I1),
        (Mutant::ReservedReleaseSkipsPublish, InvariantId::I1),
        (Mutant::KeepsIntentAcrossOtherWait, InvariantId::I4),
        (
            Mutant::IntentSkipsGate,
            InvariantId::Protocol("host-excludes-editor"),
        ),
    ]
    .map(|(which, invariant)| (which, which.name(), invariant));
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
