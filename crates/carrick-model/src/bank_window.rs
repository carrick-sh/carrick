//! The reservation-node bank append window, against the delegated calls
//! that need a bank (#3259).
//!
//! One shared table grows by node banks, and one append window at a time
//! installs one (`SharedReservations::install_bank`). Its holder's close
//! (`MetadataPublicationWindow`'s drop) clears the flag and then publishes
//! every live space's `Metadata` cause. A delegated call that needs a bank
//! while another supplier holds the window is "not now" on that cause:
//!
//! - **The serving call** (`serve_delegated_anonymous_attempt`) meets the
//!   held window through `provision_metadata`'s `WindowHeld` and answers
//!   `Contended(Metadata)`, never a forward (which the x86 staged-file
//!   adapter turns into `ENOSYS`).
//! - **The venue's coordinator** (`coordinate_anonymous_edit_wait`)
//!   observes `Metadata` with the other causes, then reprobes
//!   (`probe_parked_anonymous_edit`) and parks on what it observed.
//! - **The anonymous reprobe** re-decides: a grown pool serves the replay,
//!   a held window parks, a free one reruns the call into its own install.
//! - **The file reprobe** has no source, so it can't decide whether the
//!   call needs a bank: it parks while `bank_window_held()`, and reruns
//!   otherwise.
//!
//! The model's steps are those production calls. A peer supplier (the
//! holder) opens the window twice at most, and closes it with a bank
//! appended or without one (its install found the pool grown, or its
//! allocation missed). Each call's own install opens the window and closes
//! it in its finish. A woken call replays from its serving attempt, as the
//! production record resumes at its syscall restart.
//!
//! Five seeded mutants each restore one bad construction, and each is
//! killed by its invariant at a known shortest depth. The correct protocol
//! is explored to closure, so its liveness is judged, and its state count is
//! pinned.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed, replay_line};
use crate::ledger::WaitLedger;
use crate::{Answer, Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    /// The window's close clears the flag and publishes nothing (a close
    /// with no `MetadataWaiters`).
    SilentClose,
    /// The serving call forwards a held window (main's `MetadataBankBusy`).
    ServingForwards,
    /// The reprobe refuses a held window: main's reprobe, a coordinator that
    /// doesn't observe `Metadata`, or a token family without its lanes. The
    /// park answers instead of parking.
    ParkRefused,
    /// The file reprobe reruns whatever the window, so it reruns straight
    /// into the held window it met (the `bank_window_held()` arm deleted).
    FileReprobeReruns,
    /// The file reprobe parks on `Metadata` whatever the window, so a call
    /// whose window already closed waits for a close nobody owes it.
    FileReprobeUnconditional,
}
crate::mutants!(Mutant {
    SilentClose,
    ServingForwards,
    ParkRefused,
    FileReprobeReruns,
    FileReprobeUnconditional,
});

use crate::Mutant as _;
use crate::mutant;

/// The `Metadata` cause, as one wait: the close publishes every live
/// space's, and both calls share the one table.
const METADATA: WaitId = WaitId::software(1);
const HOLDER: usize = 0;
/// Call 0 is an anonymous `mmap`, call 1 a private file `mmap`.
const CALLS: usize = 2;
const FILE: usize = 1;
const HOLDS: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Window {
    Free,
    Holder,
    Call(usize),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    /// Its serving attempt is next (a first call, or a replay).
    Serve,
    /// The serving attempt met the held window at this `Metadata` epoch;
    /// the venue's coordinator is next.
    Contended { seen: u64 },
    /// It holds the window for its own bank.
    Installing,
    /// Served with its mapping.
    Served,
    /// Answered without a mapping: a forward (only a mutant does; I2
    /// judges it).
    Forwarded,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Table {
    window: Window,
    holds_left: u8,
    banks: u8,
    revision: u64,
    calls: [Phase; CALLS],
    /// Calls served after they parked once.
    served_after_park: [bool; CALLS],
    parked_once: [bool; CALLS],
    /// A call that provisioned its own bank after a park.
    own_bank_after_park: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Open,
    CloseAppended,
    CloseEmpty,
    Serve(usize),
    Coordinate(usize),
    Install(usize),
}

#[derive(Debug)]
pub(super) enum Violation {
    /// The window's holder and the installing call disagree.
    WindowOwner,
    /// The revision counter overflowed.
    RevisionOverflow,
}

pub(super) struct BankWindow;

impl BankWindow {
    /// The holder's close: the flag clears, then `Metadata` is published,
    /// and a parked call replays from its serving attempt.
    fn close(s: &mut Table, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.window = Window::Free;
        if mutant::is(Mutant::SilentClose) {
            return Ok(());
        }
        let next = s
            .revision
            .checked_add(1)
            .ok_or(Violation::RevisionOverflow)?;
        s.revision = next;
        ledger.advance_to(METADATA, next);
        for call in 0..CALLS {
            if ledger.parked(call + 1).is_some() {
                s.calls[call] = Phase::Serve;
                s.parked_once[call] = true;
            }
        }
        ledger.wake(METADATA);
        Ok(())
    }

    fn serve(s: &mut Table, call: usize, ledger: &WaitLedger) -> Class {
        // Every call needed a bank against the pool it first locked: an
        // empty one.
        if s.banks > 0 {
            s.calls[call] = Phase::Served;
            s.served_after_park[call] |= s.parked_once[call];
            return Class::Done;
        }
        match s.window {
            Window::Free => {
                s.window = Window::Call(call);
                s.calls[call] = Phase::Installing;
                Class::Done
            }
            Window::Holder | Window::Call(_) if mutant::is(Mutant::ServingForwards) => {
                s.calls[call] = Phase::Forwarded;
                Class::Answer(Answer::Settled)
            }
            Window::Holder | Window::Call(_) => {
                s.calls[call] = Phase::Contended {
                    seen: ledger.epoch(METADATA),
                };
                Class::Done
            }
        }
    }

    /// The coordinator's observation, then the reprobe, in one step: what
    /// the park cites is read before the reprobe reads the window.
    fn coordinate(s: &mut Table, call: usize, seen: u64, ledger: &WaitLedger) -> Class {
        let observed = ledger.epoch(METADATA);
        let held = s.window != Window::Free;
        let park = if call == FILE {
            // No source: the window is all the file reprobe can read.
            if mutant::is(Mutant::FileReprobeUnconditional) {
                true
            } else if mutant::is(Mutant::FileReprobeReruns) {
                false
            } else {
                held
            }
        } else if s.banks > 0 {
            // The anonymous reprobe decides on the grown pool, and the
            // replay is served.
            s.calls[call] = Phase::Served;
            s.served_after_park[call] |= s.parked_once[call];
            return Class::Done;
        } else {
            held
        };
        if !park {
            // The window closed since the serving attempt met it: that
            // close moved `Metadata` past what the attempt saw.
            s.calls[call] = Phase::Serve;
            return Class::Rerun(METADATA.at(seen));
        }
        if mutant::is(Mutant::ParkRefused) {
            s.calls[call] = Phase::Forwarded;
            return Class::Answer(Answer::Settled);
        }
        Class::NotNow(METADATA.at(observed))
    }
}

impl Protocol for BankWindow {
    type State = Table;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "bank-window";

    fn nonblocking(&self, _: Op) -> bool {
        // A delegated mmap's caller never asked not to wait.
        false
    }

    fn init(&self) -> Table {
        Table {
            window: Window::Free,
            holds_left: HOLDS,
            banks: 0,
            revision: 0,
            calls: [Phase::Serve; CALLS],
            served_after_park: [false; CALLS],
            parked_once: [false; CALLS],
            own_bank_after_park: false,
        }
    }

    fn enabled(&self, s: &Table, out: &mut Vec<Op>) {
        if s.window == Window::Free && s.holds_left > 0 {
            out.push(Op::Open);
        }
        if s.window == Window::Holder {
            out.push(Op::CloseAppended);
            out.push(Op::CloseEmpty);
        }
        for (call, phase) in s.calls.iter().enumerate() {
            match phase {
                Phase::Serve => out.push(Op::Serve(call)),
                Phase::Contended { .. } => out.push(Op::Coordinate(call)),
                Phase::Installing => out.push(Op::Install(call)),
                Phase::Served | Phase::Forwarded => {}
            }
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Open | Op::CloseAppended | Op::CloseEmpty => HOLDER,
            Op::Serve(call) | Op::Coordinate(call) | Op::Install(call) => call + 1,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Open | Op::Serve(_) | Op::Coordinate(_) => OpKind::Begin,
            Op::CloseAppended | Op::CloseEmpty | Op::Install(_)
                if mutant::is(Mutant::SilentClose) =>
            {
                OpKind::Finish(Effects::NONE)
            }
            Op::CloseAppended | Op::CloseEmpty | Op::Install(_) => {
                OpKind::Finish(Effects::publish(METADATA))
            }
        }
    }

    fn step(&self, s: &mut Table, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Open => {
                s.window = Window::Holder;
                s.holds_left -= 1;
                Class::Done
            }
            Op::CloseAppended => {
                s.banks += 1;
                Self::close(s, ledger)?;
                Class::Done
            }
            Op::CloseEmpty => {
                Self::close(s, ledger)?;
                Class::Done
            }
            Op::Serve(call) => Self::serve(s, call, ledger),
            Op::Coordinate(call) => {
                let Phase::Contended { seen } = s.calls[call] else {
                    unreachable!("a coordinator runs only after a contended serve");
                };
                Self::coordinate(s, call, seen, ledger)
            }
            Op::Install(call) => {
                s.banks += 1;
                s.calls[call] = Phase::Served;
                s.own_bank_after_park |= s.parked_once[call];
                s.served_after_park[call] |= s.parked_once[call];
                Self::close(s, ledger)?;
                Class::Done
            }
        })
    }

    fn check(&self, s: &Table) -> Result<(), Violation> {
        for (call, phase) in s.calls.iter().enumerate() {
            if (*phase == Phase::Installing) != (s.window == Window::Call(call)) {
                return Err(Violation::WindowOwner);
            }
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::WindowOwner => "window-owner",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &Table, _: Op, _: ObjectId) -> bool {
        // No adversarial corruption in this model.
        false
    }

    fn reached(&self, s: &Table, ledger: &WaitLedger, coverage: &mut Coverage) {
        for call in 0..CALLS {
            if ledger
                .parked(call + 1)
                .is_some_and(|park| park.woken.is_some())
            {
                coverage.note("parked on Metadata, then woken by a close");
            }
            if s.served_after_park[call] {
                coverage.note(if call == FILE {
                    "the file call served after its park"
                } else {
                    "the anonymous call served after its park"
                });
            }
        }
        if s.own_bank_after_park {
            coverage.note("a woken call provisioned its own bank");
        }
        if s.calls.iter().all(|phase| *phase == Phase::Served) {
            coverage.note("both calls served");
        }
        if s.holds_left == 0
            && s.calls
                .iter()
                .any(|phase| matches!(phase, Phase::Contended { .. }))
        {
            coverage.note("contended on the second hold");
        }
    }
}

/// Past the longest trace: two holds and both calls, each through a park.
const CLOSED_DEPTH: usize = 40;

#[test]
fn the_bank_window_closes_live_with_its_known_state_count_and_coverage() {
    let report = explore(&BankWindow, Bound::depth(CLOSED_DEPTH))
        .expect("the bank-window protocol keeps I1 to I5");
    std::println!(
        "bank-window: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "parked on Metadata, then woken by a close",
        "the file call served after its park",
        "the anonymous call served after its park",
        "a woken call provisioned its own bank",
        "both calls served",
        "contended on the second hold",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(
        (report.states, report.quiescent),
        (BANK_WINDOW_STATES, BANK_WINDOW_QUIESCENT),
        "the known answer moved"
    );
}

/// The closed protocol's distinct states and quiescent states. A pin: a
/// change that moves either must say why.
const BANK_WINDOW_STATES: usize = 2206;
const BANK_WINDOW_QUIESCENT: usize = 276;

#[test]
fn each_bank_window_mutant_is_killed_by_its_invariant_at_its_shortest_depth() {
    let cases = [
        (
            Mutant::SilentClose,
            Mutant::SilentClose.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ServingForwards,
            Mutant::ServingForwards.name(),
            InvariantId::I2,
        ),
        (
            Mutant::ParkRefused,
            Mutant::ParkRefused.name(),
            InvariantId::I2,
        ),
        (
            Mutant::FileReprobeReruns,
            Mutant::FileReprobeReruns.name(),
            InvariantId::I4,
        ),
        (
            Mutant::FileReprobeUnconditional,
            Mutant::FileReprobeUnconditional.name(),
            InvariantId::I4,
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&BankWindow, Bound::depth(CLOSED_DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
        let line = counterexample.replay_line();
        let replayed = replay_line::<BankWindow, Mutant>(&BankWindow, &line);
        if let Err(replayed) = replayed {
            assert_eq!(replayed.invariant, counterexample.invariant);
        }
    }
    let lengths: Vec<usize> = found.iter().map(|c| c.trace.len()).collect();
    assert_eq!(
        lengths, BANK_WINDOW_KILL_LENGTHS,
        "the shortest kills moved"
    );
}

/// Each mutant's shortest kill, derived by hand before the first run:
/// - SilentClose: open, serve meets it, the close clears the flag with no
///   publication, and the reprobe reruns on an observation nothing moved:
///   4 (I4; derived as I1 at 4, the parked reprobe left unwoken, but the
///   unpaid rerun is as short and comes first in the search);
/// - ServingForwards: open, serve forwards (a drain's close then serves
///   it): 2 (I2);
/// - ParkRefused: open, serve, the reprobe refuses: 3 (I2);
/// - FileReprobeReruns: open, the file serve meets it, its reprobe reruns
///   on an observation nothing moved: 3 (I4);
/// - FileReprobeUnconditional: derived as 6 (R3: the file call parks on
///   a free window after both holds, and the anonymous call is served on
///   the grown pool with no close), measured 7: the shortest kill is the
///   quiescent check one step later, both holds spent, the anonymous call
///   served, and the file call parked on a window nobody will close again
///   (I4).
const BANK_WINDOW_KILL_LENGTHS: [usize; 5] = [4, 2, 3, 3, 7];
