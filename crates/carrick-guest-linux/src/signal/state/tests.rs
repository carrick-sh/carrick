//! What a process has said about its signals, and what waits for it, without a kernel and without a process.
extern crate std;

use super::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Setup},
    native::record_of,
    one_each::own_errands,
    programs::{TargetArch, slice_2},
};
use std::vec::Vec;

/// One thing that the program `signals` does, as it says it, and what it finds waiting after that. `None` if it doesn't live to
/// say so.
struct Step<'a> {
    does: char,
    number: &'a str,
    waits: Option<SignalSet>,
}
impl<'a> Step<'a> {
    fn read(word: &'a str) -> Step<'a> {
        let (what, waits) = match word.split_once(':') {
            Some((what, waits)) => (what, Some(set(waits))),
            None => (word, None),
        };
        let mut rest = what.chars();
        Step {
            does: rest.next().unwrap_or(' '),
            number: rest.as_str(),
            waits,
        }
    }
    fn signal(&self) -> Signal {
        Signal::new(self.number.parse().expect("a number")).expect("a signal")
    }
}
fn set(hex: &str) -> SignalSet {
    let bits = u64::from_str_radix(hex, 16).expect("a set");
    let has = |one: &Signal| bits >> (one.get() - 1) & 1 != 0;
    Signal::all().filter(has).collect()
}
/// What of this ends the process.
fn does(at: &mut At<'_, Top>, it: &OfProcess<Fake>, step: &Step<'_>) -> Option<Signal> {
    it.all.with(at, |all, _| {
        let mut budget = Budget::ONE_HOLD;
        let now = match step.does {
            '=' | '+' | '-' => {
                let how = match step.does {
                    '=' => MaskChange::Set,
                    '+' => MaskChange::Block,
                    _ => MaskChange::Unblock,
                };
                let for_process = all.for_process;
                let one = all.one_mut(Tid::FIRST);
                one.held_back = how.of(one.held_back, set(step.number));
                if one.has_any_after_mask(for_process) && !wrong!(UnblockDoesntLook) {
                    Now::TakeIt(None)
                } else {
                    Now::Nothing
                }
            }
            'i' | 'd' => {
                let handler = match step.does {
                    'i' => SigAction::IGNORE,
                    _ => SigAction::DEFAULT,
                };
                let new = SigAction {
                    handler,
                    ..SigAction::NONE
                };
                let _ = all.wants_first(step.signal(), new);
                Now::Nothing
            }
            'k' => all.gets_portion(step.signal(), To::Process, None, &mut budget).0,
            't' => all.gets_portion(step.signal(), To::Thread(Tid::FIRST), None, &mut budget).0,
            ' ' => Now::Nothing,
            other => panic!("nobody does {other}"),
        };
        match now {
            Now::Nothing => None,
            Now::Ends(signal) => Some(signal),
            Now::TakeIt(_) => match all.takes(Tid::FIRST) {
                Next::Ends(signal) => Some(signal),
                Next::Nothing => None,
                Next::Runs { .. } => panic!("nobody has a handler"),
            },
            Now::Stops => panic!("it stops"),
        }
    })
}
const SETUP: Setup = Setup {
    cpus: 1,
    ram: 32 << 20,
    drain: own_errands,
};
/// What a fork has to know of SIGQUIT, which its process takes itself. The signal comes before the fork begins, or meanwhile.
#[test]
fn a_fork_looks_for_signals_to_many() {
    const IT: Signal = Signal::SIGQUIT;
    alone("signal::state::tests::a_fork_looks_for_signals_to_many", || {
        Fake::run(SETUP, |_, at, _| {
            for (to, stops) in [
                (To::Many, true),
                (To::Process, false),
                (To::Thread(Tid::FIRST), false),
            ] {
                let it = OfProcess::<Fake>::new(at, Whose::Another, Tid::FIRST).expect("memory");
                assert!(it.first_thread(at).is_none());
                let begins = |at: &mut At<'_, Top>| {
                    it.copy(at, Tid::FIRST)
                        .expect("memory")
                        .map(|(copied, since)| (copied.for_first(Tid::FIRST), since))
                };
                let hold = |at: &mut At<'_, Top>, how: MaskChange| {
                    it.all.with(at, |all, _| {
                        let one = all.one_mut(Tid::FIRST);
                        one.held_back = how.of(one.held_back, IT.into());
                    })
                };
                let gets = |at: &mut At<'_, Top>| {
                    it.all.with(at, |all, _| {
                        let mut budget = Budget::ONE_HOLD;
                        let (now, _) = all.gets_portion(IT, to, None, &mut budget);
                        matches!(now, Now::TakeIt(_))
                    })
                };
                // It isn't there for the child, and the process has nothing to do first.
                hold(at, MaskChange::Block);
                let (_, since) = begins(at).expect("nothing waits");
                assert!(!gets(at));
                assert_eq!(it.sent_to_many(at), since, "{to:?}, and it's held back");
                assert!(begins(at).is_some(), "{to:?}, and it's held back");
                it.wants(
                    at,
                    IT,
                    SigAction {
                        handler: SigAction::IGNORE,
                        ..SigAction::NONE
                    },
                );
                it.wants(at, IT, SigAction::NONE);
                hold(at, MaskChange::Unblock);
                let (_, since) = begins(at).expect("nothing waits");
                assert!(gets(at));
                assert_eq!(it.sent_to_many(at) != since, stops, "{to:?}, meanwhile");
                assert!(begins(at).is_none(), "{to:?}, before it begins");
                drop(it);
                own_errands(&mut at.lend())
            }
        });
    })
}
impl OfProcess<Fake> {
    /// From now on, so that it waits.
    pub(crate) fn holds_back(&self, at: &mut At<'_, Top>, signal: Signal) {
        (self.all).with(at, |all, _| {
            let first = *all
                .each
                .starting_at(&Tid::FIRST)
                .expect("a process has a thread")
                .0;
            let one = all.one_mut(first);
            one.held_back = one.held_back.with(signal.into());
        })
    }
    /// Whether this signal has come since the last time. From now on it's held back, so that it waits.
    pub(crate) fn has_come(&self, at: &mut At<'_, Top>, signal: Signal) -> bool {
        self.all.with(at, |all, _| {
            let first = *all
                .each
                .starting_at(&Tid::FIRST)
                .expect("a process has a thread")
                .0;
            let one = all.one_mut(first);
            one.held_back = one.held_back.with(signal.into());
            let has_come = all.for_process.has(signal);
            all.for_process = all.for_process.without(signal.into());
            has_come
        })
    }
}
/// Real Linux has said what waits after each of thousands of random steps, and which signal ended whom. The table says the same.
///
/// `random_signals_do_what_linux_says` in the ladder runs the whole program.
#[test]
fn random_steps_do_what_linux_says() {
    alone("signal::state::tests::random_steps_do_what_linux_says", || {
        // Both CPUs say the same, and the ladder checks that.
        let arch = TargetArch::X86_64;
        let case = slice_2(arch).find(|case| case.name == "signals");
        let record = record_of(case.expect("one of ours"), arch);
        let said = record.expect("its record").stdout.expect("text");
        Fake::run(SETUP, |_, at, _| {
            let first = OfProcess::<Fake>::new(at, Whose::First, Tid::FIRST).expect("memory");
            let stops = Step::read("i20");
            assert_eq!(does(at, &first, &stops), None);
            let (mut steps, mut ends) = (0, 0);
            for (n, line) in said.lines().enumerate() {
                let (own, childs) = line.split_once("| ").expect("a child");
                let mut goes = |at: &mut At<'_, Top>, it: &OfProcess<Fake>, word| {
                    let step = Step::read(word);
                    let end = does(at, it, &step);
                    let waits = it.waiting(at, Tid::FIRST);
                    let waits = end.is_none().then_some(waits);
                    assert_eq!(
                        waits, step.waits,
                        "what waits after {word} in line {n}: {line}"
                    );
                    steps += 1;
                    end
                };
                assert_eq!(goes(at, &first, own.trim()), None, "process 1 has ended");
                let child = first.copy(at, Tid::FIRST).expect("memory");
                let (copied, _) = child.expect("process 1 has none to take");
                let child = copied.for_first(Tid::FIRST);
                // Its last two words are process 1's again: how the child ended, and what waits then.
                let words: Vec<_> = childs.split_whitespace().collect();
                let [words @ .., by, after] = &words[..] else {
                    panic!("it is cut off: {line}")
                };
                let mut end = None;
                for word in words {
                    assert_eq!(end, None, "it goes on with {word} in line {n}: {line}");
                    end = goes(at, &child, word)
                }
                let by = by.strip_prefix('!').map(|by| by.parse().expect("a number"));
                assert_eq!(
                    end,
                    by.and_then(Signal::new),
                    "what has ended it in line {n}: {line}"
                );
                ends += u32::from(end.is_some());
                first
                    .all
                    .with(at, |all, _| all.child_has_ended_portion(None));
                assert_eq!(goes(at, &first, after), None, "process 1 has ended");
                drop(child);
                own_errands(&mut at.lend())
            }
            assert!(
                steps > 3_000 && ends > 300,
                "only {steps} steps, and {ends} ends"
            );
            drop(first);
            own_errands(&mut at.lend())
        });
    })
}
