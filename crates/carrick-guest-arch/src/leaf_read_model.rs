//! The model of a leaf read across a relink in flight (#3232), on the
//! `carrick-model` harness (#3061 H0).
//!
//! A mover relinks a private leaf into a destination: it stages the leaf
//! (non-present, tagged), then either exposes it (the custody commit) or
//! rolls it back to absent, and each finish publishes the exact-MM
//! editor's release. Two readers outside the editor read the destination
//! through [`LeafRead`]: a settled present leaf is their answer, a settled
//! absent leaf is a settled answer (an EFAULT), and a leaf in flight hands
//! the read up to its owner with the [`LeafMoveRelease`] token. The owner
//! snapshots the release, probes the leaf once, and either parks on that
//! snapshot or reruns the read. Two moves (a rollback, then a second
//! stage) let a token outlive the move that minted it.
//!
//! The known answers are the constructions the #3232 ruling rejects, each
//! killed by its own invariant:
//! - `ErasesInFlight`: the reader reads a move in flight as an absent leaf
//!   (`settled() -> None`), and answers EFAULT that the commit would have
//!   changed (I2, a false refusal);
//! - `LostReleaseWake`: the commit or rollback advances the release
//!   without waking it (I1, a lost wakeup);
//! - `StaleTokenParks`: the owner parks on a revision copied at the read
//!   instead of one it snapshots before its probe, after the move already
//!   completed (I1: a park on a stale observation);
//! - `StaleTokenDecides`: the owner treats a token whose move completed as
//!   proof that the move exposed, and answers with the moved word without
//!   rereading, though the move rolled back (`exact-read`).
//!
//! The correct protocol accepts "in flight once, then settled": a reader
//! that met the move parks, is woken by its commit, and reads the exposed
//! word exactly.

extern crate std;

use std::vec::Vec;

use carrick_model::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use carrick_model::ledger::WaitLedger;
use carrick_model::{Answer, Class, Effects, InvariantId, Mutant as _, ObjectId, OpKind, WaitId};
use carrick_model::{mutant, mutants};

use crate::{LeafMoveRelease, LeafRead};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mutant {
    ErasesInFlight,
    LostReleaseWake,
    StaleTokenParks,
    StaleTokenDecides,
}
mutants!(Mutant {
    ErasesInFlight,
    LostReleaseWake,
    StaleTokenParks,
    StaleTokenDecides
});

/// The exact-MM editor's release of the destination's MM.
const EDITOR: WaitId = WaitId::software(1);
const MOVER: usize = 0;
const MOVES: u8 = 2;

/// The destination leaf. A move's word is its number: the exposed word is
/// exactly the move's source word.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Leaf {
    Absent,
    Staged(u8),
    Present(u8),
}

/// What a reader's leaf read decodes a settled leaf to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Settled {
    Absent,
    Present(u8),
}

/// The read a reader outside the editor makes: the model's `StableLeaf::read`.
fn read(leaf: Leaf) -> LeafRead<Settled> {
    match leaf {
        Leaf::Absent => LeafRead::Settled(Settled::Absent),
        Leaf::Present(word) => LeafRead::Settled(Settled::Present(word)),
        Leaf::Staged(_) => LeafRead::InFlight(LeafMoveRelease::of_staged_leaf()),
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Reader {
    Reading,
    /// The read met a move in flight and handed it to the owner. `copied`
    /// and `moving` are what a token holding a revision and a move would
    /// carry; only the stale-token mutants read them.
    Owed {
        copied: u64,
        moving: u8,
    },
    Answered(u8),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    leaf: Leaf,
    moves_left: u8,
    /// The editor release's revision: every commit or rollback advances it.
    revision: u64,
    readers: [Reader; 2],
    /// A reader answered with a word the leaf doesn't hold.
    misread: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Op {
    Stage,
    Expose,
    Rollback,
    Read(usize),
    Owner(usize),
}

#[derive(Debug)]
enum Violation {
    /// A reader's answer is not the word the leaf holds.
    ExactRead,
}

struct LeafReadModel;

impl LeafReadModel {
    fn finish(s: &mut World, leaf: Leaf, ledger: &mut WaitLedger) -> Class {
        s.leaf = leaf;
        s.revision += 1;
        ledger.advance_to(EDITOR, s.revision);
        if !mutant::is(Mutant::LostReleaseWake) {
            ledger.wake(EDITOR);
        }
        Class::Done
    }
}

impl Protocol for LeafReadModel {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "leaf-read-in-flight";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            leaf: Leaf::Absent,
            moves_left: MOVES,
            revision: 0,
            readers: [Reader::Reading; 2],
            misread: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        match s.leaf {
            Leaf::Absent if s.moves_left > 0 => out.push(Op::Stage),
            Leaf::Staged(_) => {
                out.push(Op::Expose);
                out.push(Op::Rollback);
            }
            _ => {}
        }
        for (index, reader) in s.readers.iter().enumerate() {
            match reader {
                Reader::Reading => out.push(Op::Read(index + 1)),
                Reader::Owed { .. } => out.push(Op::Owner(index + 1)),
                Reader::Answered(_) => {}
            }
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Stage | Op::Expose | Op::Rollback => MOVER,
            Op::Read(reader) | Op::Owner(reader) => reader,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Stage | Op::Read(_) | Op::Owner(_) => OpKind::Begin,
            Op::Expose | Op::Rollback => OpKind::Finish(Effects::publish(EDITOR)),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Stage => {
                s.moves_left -= 1;
                s.leaf = Leaf::Staged(MOVES - s.moves_left);
                Class::Done
            }
            Op::Expose => {
                let Leaf::Staged(word) = s.leaf else {
                    unreachable!("enabled only while staged")
                };
                Self::finish(s, Leaf::Present(word), ledger)
            }
            Op::Rollback => Self::finish(s, Leaf::Absent, ledger),
            Op::Read(reader) => match read(s.leaf) {
                LeafRead::Settled(Settled::Present(word)) => {
                    s.readers[reader - 1] = Reader::Answered(word);
                    Class::Done
                }
                LeafRead::Settled(Settled::Absent) => Class::Answer(Answer::Settled),
                LeafRead::InFlight(_) if mutant::is(Mutant::ErasesInFlight) => {
                    Class::Answer(Answer::Settled)
                }
                LeafRead::InFlight(_release) => {
                    let Leaf::Staged(moving) = s.leaf else {
                        unreachable!("only a staged leaf reads in flight")
                    };
                    s.readers[reader - 1] = Reader::Owed {
                        copied: s.revision,
                        moving,
                    };
                    Class::Done
                }
            },
            Op::Owner(reader) => {
                let Reader::Owed { copied, moving } = s.readers[reader - 1] else {
                    unreachable!("enabled only while owed")
                };
                if mutant::is(Mutant::StaleTokenParks) {
                    return Ok(Class::NotNow(EDITOR.at(copied)));
                }
                if mutant::is(Mutant::StaleTokenDecides) && copied < s.revision {
                    s.readers[reader - 1] = Reader::Answered(moving);
                    s.misread |= s.leaf != Leaf::Present(moving);
                    return Ok(Class::Done);
                }
                // Snapshot the release, then probe the leaf once.
                let observed = ledger.epoch(EDITOR);
                match read(s.leaf) {
                    LeafRead::InFlight(_) => Class::NotNow(EDITOR.at(observed)),
                    LeafRead::Settled(_) => {
                        s.readers[reader - 1] = Reader::Reading;
                        Class::Done
                    }
                }
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        let held = |word: u8| s.leaf == Leaf::Present(word);
        let answered_wrong = s
            .readers
            .iter()
            .any(|reader| matches!(reader, Reader::Answered(word) if !held(*word)));
        if s.misread || answered_wrong {
            return Err(Violation::ExactRead);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::ExactRead => "exact-read",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, ledger: &WaitLedger, coverage: &mut Coverage) {
        for (index, reader) in s.readers.iter().enumerate() {
            let woken = ledger.parked(index + 1).and_then(|park| park.woken);
            if woken.is_some() {
                coverage.note("parked on the release, then woken");
            }
            if let Reader::Answered(word) = reader
                && s.moves_left == 0
                && *word == MOVES
            {
                coverage.note("answered the second move's word after a rollback");
            }
        }
        if s.readers
            .iter()
            .all(|reader| matches!(reader, Reader::Answered(_)))
        {
            coverage.note("both readers answered");
        }
    }
}

/// Past the model's longest trace: two stages, a rollback, an expose, and
/// each reader's read, owner probe and reread twice over.
const DEPTH: usize = 24;

/// The correct protocol's distinct states and quiescent states, explored to
/// closure. A pin: a change that moves either must say why.
const STATES: usize = 156;
const QUIESCENT: usize = 2;

#[test]
fn in_flight_once_then_settled_is_live_and_exact() {
    let report = explore(&LeafReadModel, Bound::depth(DEPTH)).expect("the correct read is live");
    std::println!(
        "leaf-read-in-flight: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "parked on the release, then woken",
        "answered the second move's word after a rollback",
        "both readers answered",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(
        (report.states, report.quiescent),
        (STATES, QUIESCENT),
        "the known answer moved"
    );
    // The bound is not what closed it: one step less is still closed.
    let shorter = explore(&LeafReadModel, Bound::depth(DEPTH - 1)).expect("still live");
    assert!(shorter.liveness_judged(), "{shorter:?}");
    assert_eq!(shorter.states, report.states);
}

#[test]
fn each_rejected_construction_is_killed_by_its_invariant() {
    let cases = [
        (
            Mutant::ErasesInFlight,
            Mutant::ErasesInFlight.name(),
            InvariantId::I2,
        ),
        (
            Mutant::LostReleaseWake,
            Mutant::LostReleaseWake.name(),
            InvariantId::I1,
        ),
        (
            Mutant::StaleTokenParks,
            Mutant::StaleTokenParks.name(),
            InvariantId::I1,
        ),
        (
            Mutant::StaleTokenDecides,
            Mutant::StaleTokenDecides.name(),
            InvariantId::Protocol("exact-read"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&LeafReadModel, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    let lengths: Vec<usize> = found.iter().map(|c| c.trace.len()).collect();
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
    assert_eq!(lengths, KILL_LENGTHS, "the shortest kills moved");
}

/// Each kill's shortest trace, derived by hand before the first run:
/// - ErasesInFlight: stage, read answers EFAULT (the drain's expose makes
///   the retry read the word): 2;
/// - LostReleaseWake: stage, read, owner parks, expose without a wake: 4;
/// - StaleTokenParks: stage, read, expose, owner parks on the copied
///   revision: 4;
/// - StaleTokenDecides: stage, read, rollback, owner answers the rolled
///   back word: 4.
const KILL_LENGTHS: [usize; 4] = [2, 4, 4, 4];
