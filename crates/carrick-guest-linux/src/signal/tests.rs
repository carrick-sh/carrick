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
        let now = match step.does {
            '=' => all.changes_mask(MaskChange::Set, set(step.number)),
            '+' => all.changes_mask(MaskChange::Block, set(step.number)),
            '-' => all.changes_mask(MaskChange::Unblock, set(step.number)),
            'i' | 'd' => {
                let handler = match step.does {
                    'i' => SigAction::IGNORE,
                    _ => SigAction::DEFAULT,
                };
                let new = SigAction {
                    handler,
                    ..SigAction::NONE
                };
                all.wants(step.signal(), new);
                Now::Nothing
            }
            'k' => all.gets(step.signal(), To::Process),
            't' => all.gets(step.signal(), To::Thread),
            ' ' => Now::Nothing,
            other => panic!("nobody does {other}"),
        };
        match now {
            Now::Nothing => None,
            Now::Ends(signal) => Some(signal),
            Now::TakeIt => all.takes(),
            Now::Stops => panic!("it stops"),
        }
    })
}
/// Real Linux has said what waits after each of thousands of random steps, and which signal ended whom. The table says the same.
///
/// `random_signals_do_what_linux_says` in the ladder runs the whole program.
#[test]
fn random_steps_do_what_linux_says() {
    alone("signal::tests::random_steps_do_what_linux_says", || {
        // Both CPUs say the same, and the ladder checks that.
        let arch = TargetArch::X86_64;
        let case = slice_2(arch).find(|case| case.name == "signals");
        let record = record_of(case.expect("one of ours"), arch);
        let said = record.expect("its record").stdout.expect("text");
        let setup = Setup {
            cpus: 1,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, _| {
            let first = OfProcess::<Fake>::new(at, Whose::First).expect("memory");
            let stops = Step::read("i20");
            assert_eq!(does(at, &first, &stops), None);
            let (mut steps, mut ends) = (0, 0);
            for (n, line) in said.lines().enumerate() {
                let (own, childs) = line.split_once("| ").expect("a child");
                let mut goes = |at: &mut At<'_, Top>, it: &OfProcess<Fake>, word| {
                    let step = Step::read(word);
                    let end = does(at, it, &step);
                    let waits = it.all.with(at, |all, _| all.waiting());
                    let waits = end.is_none().then_some(waits);
                    assert_eq!(
                        waits, step.waits,
                        "what waits after {word} in line {n}: {line}"
                    );
                    steps += 1;
                    end
                };
                assert_eq!(goes(at, &first, own.trim()), None, "process 1 has ended");
                let child = first.copy(at).expect("memory");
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
                first.all.with(at, |all, _| all.child_has_ended());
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
