//! What a process has said about its signals, and what waits for it, without a kernel and without a process.
extern crate std;

use super::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Setup},
    hosted::Dice,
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
    let mut family = alone_in_the_family();
    it.all.with(at, |all, at| {
        let mut budget = Budget::of_one_hold();
        let now = match step.does {
            '=' | '+' | '-' => {
                let how = match step.does {
                    '=' => MaskChange::Set,
                    '+' => MaskChange::Block,
                    _ => MaskChange::Unblock,
                };
                let for_process = all.for_process;
                let one = all.one_mut(Nth::FIRST);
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
                let (_, phase) = all.wants(step.signal(), new);
                all.goes(at, phase, &mut budget).0
            }
            'k' => {
                let what = Message::of_process_1(step.signal(), To::Process);
                all.is_told(at, what, (&mut budget, &mut family)).0
            }
            't' => {
                let to = To::Thread(Nth::FIRST);
                all.is_told(at, Message::of_process_1(step.signal(), to), (&mut budget, &mut family)).0
            }
            ' ' => Now::Nothing,
            other => panic!("nobody does {other}"),
        };
        match now {
            Now::Nothing => None,
            Now::Ends(signal) => Some(signal),
            Now::TakeIt(_) => match all.takes(Nth::FIRST).0 {
                Next::Ends(signal) => Some(signal),
                Next::Nothing => None,
                Next::Runs { .. } => panic!("nobody has a handler"),
                Next::Stops | Next::HasToStand | Next::Stands => panic!("it stops"),
            },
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
                (To::Thread(Nth::FIRST), false),
            ] {
                let it = OfProcess::<Fake>::new(at, Whose::Another).expect("memory");
                assert!(it.first_thread(at).is_none());
                let begins = |at: &mut At<'_, Top>| {
                    it.copy(at, Nth::FIRST)
                        .expect("memory")
                        .map(|(child, mask, name, since)| {
                            let place = ThreadPlace::new(at).expect("memory");
                            child.seed_first(at, place, mask, name);
                            (child, since)
                        })
                };
                let hold = |at: &mut At<'_, Top>, how: MaskChange| {
                    it.all.with(at, |all, _| {
                        let one = all.one_mut(Nth::FIRST);
                        one.held_back = how.of(one.held_back, IT.into());
                    })
                };
                let gets = |at: &mut At<'_, Top>| {
                    it.all.with(at, |all, at| {
                        let (now, _) = all.is_told(at, Message::of_process_1(IT, to), (&mut Budget::of_one_hold(), &mut alone_in_the_family()));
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
                .starting_at(&Nth::FIRST)
                .expect("a process has a thread")
                .0;
            let one = all.one_mut(first);
            one.held_back = one.held_back.with(signal.into());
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
            let first = OfProcess::<Fake>::new(at, Whose::First).expect("memory");
            let stops = Step::read("i20");
            assert_eq!(does(at, &first, &stops), None);
            let (mut steps, mut ends) = (0, 0);
            for (n, line) in said.lines().enumerate() {
                let (own, childs) = line.split_once("| ").expect("a child");
                let mut goes = |at: &mut At<'_, Top>, it: &OfProcess<Fake>, word| {
                    let step = Step::read(word);
                    let end = does(at, it, &step);
                    let waits = it.waiting(at, Nth::FIRST);
                    let waits = end.is_none().then_some(waits);
                    assert_eq!(
                        waits, step.waits,
                        "what waits after {word} in line {n}: {line}"
                    );
                    steps += 1;
                    end
                };
                assert_eq!(goes(at, &first, own.trim()), None, "process 1 has ended");
                let child = first.copy(at, Nth::FIRST).expect("memory");
                let (child, mask, name, _) = child.expect("process 1 has none to take");
                let place = ThreadPlace::new(at).expect("memory");
                child.seed_first(at, place, mask, name);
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
                first.all.with(at, |all, at| {
                    let _ = all.child_has_news(at, an_end(), (&mut Budget::of_one_hold(), &mut alone_in_the_family()));
                });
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
/// What a test says of a process by hand.
impl OfProcess<Fake> {
    /// This thread holds back these, and nothing else.
    pub(crate) fn holds_back_only(&self, at: &mut At<'_, Top>, nth: Nth, these: SignalSet) {
        (self.all).with(at, |all, _| all.one_mut(nth).held_back = these)
    }
    /// The first hold of a call that sends this. It does nothing yet that a process has to be there for.
    fn is_sent_one(&self, at: &mut At<'_, Top>, signal: Signal, to: To) -> Walk {
        let budget = &mut Budget::of_one_hold();
        self.is_sent_by_1(at, Message::of_process_1(signal, to), budget)
    }
    /// The same with so many looks. Nobody has stood, so there are no news.
    fn is_sent_by_1(&self, at: &mut At<'_, Top>, what: Message, budget: &mut Budget<Fake>) -> Walk {
        let family: Locked<Known, FamilyL, Fake> = Locked::new(Known);
        let (walk, news) = family.with(at, |_, at| self.is_told(at, None, what, budget));
        assert!(news.is_none(), "nobody has stood");
        walk
    }
    /// One more hold.
    fn has_a_hold(&self, at: &mut At<'_, Top>, walk: Walk) -> Walk {
        self.goes_on(at, None, walk, &mut Budget::of_one_hold())
    }
    /// Each signal that somebody can hold back waits for each of these threads and for the process, and brings a value. SIGCONT doesn't.
    pub(crate) fn fills_all_queues(&self, at: &mut At<'_, Top>, threads: &[Nth]) {
        let never = SignalSet::unstoppable().with(Signal::SIGCONT.into());
        for &nth in threads {
            self.holds_back_only(at, nth, SignalSet::EVERY)
        }
        for to in threads.iter().map(|&nth| To::Thread(nth)).chain([To::Process]) {
            for signal in Signal::all().filter(|signal| !never.has(*signal)) {
                assert!(queues(at, self, signal, to, a_value(), Limit::INFINITY))
            }
        }
    }
    pub(crate) fn a_value() -> Brings {
        a_value()
    }
    /// This one waits for the process, and brings what a program said.
    pub(crate) fn has_something_said(&self, at: &mut At<'_, Top>, signal: Signal) -> bool {
        self.all.with(at, |all, _| all.for_process.has(signal) && all.rows.has(&signal))
    }
    /// The same for this thread alone.
    pub(crate) fn has_something_said_to(&self, at: &mut At<'_, Top>, nth: Nth, signal: Signal) -> bool {
        self.all.with(at, |all, _| {
            let one = all.one(nth);
            one.for_thread.has(signal) && one.rows.has(&signal)
        })
    }
    /// The first thread begins with a stop that it has seen, and tells everybody.
    fn begins_to_stop_alone(&self, at: &mut At<'_, Top>) {
        self.begins_to_stop_as(at, Nth::FIRST)
    }
    fn begins_to_stop_as(&self, at: &mut At<'_, Top>, nth: Nth) {
        let budget = &mut Budget::of_one_hold();
        let phase = self.all.with(at, |all, at| all.begins_to_stop(at, nth, budget));
        self.finishes_alone(at, self.walk(phase), others_go_first::<Fake>)
    }
    /// Nothing waits for anybody any more.
    fn forgets_all(&self, at: &mut At<'_, Top>) {
        self.all.with(at, |all, _| {
            all.for_process = SignalSet::EMPTY;
            let mut next = Some(all.everybody());
            while let Some(from) = next {
                next = all.clears_one(from, Signal::all().collect())
            }
        })
    }
}
/// Its lock is around it, as far as a test without a family goes.
fn alone_in_the_family() -> InTheFamily {
    InTheFamily { news: None }
}
/// Of a child that has the number 1 in these tests.
fn an_end() -> Sender {
    let how = Status::Signalled(Signal::SIGTERM);
    Sender::AChild {
        child: Pid::FIRST,
        did: how.into(),
    }
}
fn nth(n: u64) -> Nth {
    Nth(n)
}
/// A process with threads 1 to `threads`, and all of them hold back these.
fn with_threads(at: &mut At<'_, Top>, threads: u64, these: SignalSet) -> OfProcess<Fake> {
    let it = OfProcess::<Fake>::new(at, Whose::Another).expect("memory");
    it.holds_back_only(at, Nth::FIRST, these);
    for n in 2..=threads {
        assert_eq!(it.adds_an_entry(at, these), nth(n))
    }
    it
}
fn catches() -> SigAction {
    SigAction {
        handler: 0x1000.into(),
        ..SigAction::NONE
    }
}
fn ignores() -> SigAction {
    SigAction {
        handler: SigAction::IGNORE,
        ..SigAction::NONE
    }
}
/// Everything that goes through a process's threads comes to its end, with any number of threads from none to 200, and it takes no more
/// holds than [`Walk`] says. All the threads hold everything back, so each of them is looked at. What was sent waits in the end.
///
/// Once a SIGCONT for a process with exactly 64 threads began again and again.
#[test]
fn each_walk_comes_to_its_end() {
    const THREADS: u64 = 200;
    #[derive(Clone, Copy, Debug)]
    enum What {
        Sends(Signal, To),
        /// A child has ended.
        Child,
        Ignores(Signal),
        PassesOn(Signal),
    }
    alone("signal::state::tests::each_walk_comes_to_its_end", || {
        Fake::run(SETUP, |_, at, _| {
            let all: SignalSet = Signal::all().collect();
            let it = with_threads(at, 1, all);
            // Without a thread there is nobody to look at. A process is like that while its last one goes.
            let first = it.all.with(at, |all, _| all.each.remove(&Nth::FIRST));
            assert!(first.is_some());
            drop(first);
            for threads in 0..=THREADS {
                // The first one has gone, so the count is one more.
                let last = nth(threads + 1);
                if threads > 0 {
                    assert_eq!(it.adds_an_entry(at, all), last)
                }
                let sends = [Signal::SIGUSR1, Signal::SIGCONT, Signal::SIGTSTP, Signal::SIGCHLD]
                    .into_iter()
                    .flat_map(|signal| {
                        [To::Process, To::Many, To::Thread(last)]
                            .map(|to| What::Sends(signal, to))
                    });
                let others = [
                    What::Child,
                    What::Ignores(Signal::SIGUSR2),
                    What::PassesOn(Signal::SIGUSR1),
                ];
                for what in sends.chain(others) {
                    let mut walk = match what {
                        What::Sends(signal, to) => it.is_sent_one(at, signal, to),
                        What::Child => it.all.with(at, |all, at| {
                            let budget = &mut Budget::of_one_hold();
                            it.walk(all.child_has_news(at, an_end(), (budget, &mut alone_in_the_family())).1)
                        }),
                        What::Ignores(signal) => it.all.with(at, |all, at| {
                            let (_, phase) = all.wants(signal, ignores());
                            it.walk(all.goes(at, phase, &mut Budget::of_one_hold()).1)
                        }),
                        What::PassesOn(signal) => {
                            it.all.with(at, |all, _| all.for_process = signal.into());
                            let budget = &mut Budget::of_one_hold();
                            it.begins_to_pass_on(at, Nth::FIRST, signal.into(), budget)
                        }
                    };
                    let mut holds = 1;
                    let at_most = 2 * threads / 64 + 2;
                    while !walk.is_over() {
                        holds += 1;
                        assert!(
                            holds <= at_most,
                            "{what:?} with {threads} threads takes more than {at_most} holds"
                        );
                        walk = it.has_a_hold(at, walk)
                    }
                    let (sent, waits_for) = match what {
                        What::Sends(signal, To::Thread(nth)) => (signal, Some(nth)),
                        What::Sends(signal, _) | What::PassesOn(signal) => (signal, None),
                        What::Child => (Signal::SIGCHLD, None),
                        What::Ignores(_) => continue,
                    };
                    let waits = it.all.with(at, |all, _| match waits_for {
                        None => all.for_process,
                        Some(nth) => {
                            (all.each.get(&nth)).map_or(sent.into(), |one| one.for_thread)
                        }
                    });
                    assert_eq!(waits, sent.into(), "what waits after {what:?}, {threads} threads");
                    it.forgets_all(at)
                }
            }
            drop(it);
            own_errands(&mut at.lend())
        });
    })
}
/// A signal is on its way through 150 threads, and another one comes after each number of its holds. In the end the same waits as on
/// real Linux, where they come one after the other (record: `stops_and_conts`). A stop signal and SIGCONT take each other back, and the
/// newer one is there. Two stop signals both wait, and so do two SIGCONT.
#[test]
fn what_crosses_is_as_on_linux() {
    const THREADS: u64 = 150;
    const STOP: Signal = Signal::SIGTSTP;
    const INPUT: Signal = Signal::SIGTTIN;
    const CONT: Signal = Signal::SIGCONT;
    alone("signal::state::tests::what_crosses_is_as_on_linux", || {
        Fake::run(SETUP, |_, at, _| {
            let three = SignalSet::from(STOP).with(INPUT.into()).with(CONT.into());
            let it = with_threads(at, THREADS, three);
            let places = [To::Process, To::Thread(nth(70)), To::Thread(nth(THREADS))];
            let waits_at = |at: &mut At<'_, Top>, to| {
                it.all.with(at, |all, _| match to {
                    To::Thread(nth) => all.one(nth).for_thread,
                    To::Process | To::Many => all.for_process,
                })
            };
            for (older, newer) in [
                (STOP, INPUT),
                (INPUT, STOP),
                (CONT, CONT),
                (STOP, CONT),
                (INPUT, CONT),
                (CONT, STOP),
                (CONT, INPUT),
            ] {
                let takes_back = (older == CONT) != (newer == CONT);
                for older_to in places {
                    for newer_to in places {
                        // With 0, the older one is over first.
                        for holds in 0..6 {
                            let mut walk = it.is_sent_one(at, older, older_to);
                            let mut left = holds;
                            while !walk.is_over() && left != 1 {
                                walk = it.has_a_hold(at, walk);
                                left = left.max(1) - 1
                            }
                            let mut comes = it.is_sent_one(at, newer, newer_to);
                            while !comes.is_over() {
                                comes = it.has_a_hold(at, comes)
                            }
                            while !walk.is_over() {
                                walk = it.has_a_hold(at, walk)
                            }
                            let has = (
                                waits_at(at, older_to).has(older),
                                waits_at(at, newer_to).has(newer),
                            );
                            assert_eq!(
                                has,
                                (!takes_back, true),
                                "what waits in the end of {older:?} to {older_to:?} and {newer:?} \
                                 to {newer_to:?} after {holds} holds"
                            );
                            it.forgets_all(at)
                        }
                    }
                }
            }
            drop(it);
            own_errands(&mut at.lend())
        });
    })
}
/// With 200 threads in one process, no hold of a signal's walk comes near the 6,000 steps that one may take.
#[test]
fn portioned_delivery_keeps_holds_short() {
    const THREADS: u64 = 200;
    const LIMIT: u64 = 2_000;
    alone("signal::state::tests::portioned_delivery_keeps_holds_short", || {
        Fake::run(SETUP, |_, at, _| {
            let (usr1, usr2) = (Signal::SIGUSR1, Signal::SIGUSR2);
            let both = SignalSet::from(usr1).with(usr2.into());
            let it = with_threads(at, THREADS, both);
            it.wants(at, usr1, catches());
            // Only the last one lets SIGUSR1 through, and a SIGUSR2 waits for each.
            it.holds_back_only(at, nth(THREADS), usr2.into());
            for n in 1..=THREADS {
                let it_waits = it.is_sent_one(at, usr2, To::Thread(nth(n)));
                assert!(it_waits.is_over())
            }
            let (holds, steps) = Fake::longest_hold(|| {
                let (mut walk, mut holds) = (it.is_sent_one(at, usr1, To::Process), 1);
                while !walk.is_over() {
                    walk = it.has_a_hold(at, walk);
                    holds += 1
                }
                holds
            });
            assert_eq!(holds, 4, "200 threads, and 64 looks in a hold");
            assert!(steps < LIMIT, "a hold that sends has {steps} steps, and {LIMIT} is the limit");
            let ((), steps) = Fake::longest_hold(|| {
                it.pass_on_signals(at, Nth::FIRST, usr1.into(), others_go_first::<Fake>)
            });
            assert!(steps < LIMIT, "a hold that passes on has {steps} steps, and {LIMIT} is the limit");
            let (_, steps) = Fake::longest_hold(|| it.wants(at, usr2, ignores()));
            assert!(steps < LIMIT, "a hold that ignores has {steps} steps, and {LIMIT} is the limit");
            for n in 1..=THREADS {
                assert!(!it.waiting(at, nth(n)).has(usr2), "SIGUSR2 still waits for thread {n}")
            }
            drop(it);
            own_errands(&mut at.lend())
        });
    })
}
/// A server's 1,000 threads hold a signal back, but for the last one. Its walk takes 16 holds of 64 looks, and none of them is longer than
/// one among 200 threads.
#[test]
fn the_last_of_a_thousand_threads_is_found() {
    const THREADS: u64 = 1_000;
    const LIMIT: u64 = 2_000;
    alone("signal::state::tests::the_last_of_a_thousand_threads_is_found", || {
        Fake::run(SETUP, |_, at, _| {
            let usr1 = Signal::SIGUSR1;
            let it = with_threads(at, THREADS, usr1.into());
            it.wants(at, usr1, catches());
            it.holds_back_only(at, nth(THREADS), SignalSet::EMPTY);
            let (holds, steps) = Fake::longest_hold(|| {
                let (mut walk, mut holds) = (it.is_sent_one(at, usr1, To::Process), 1);
                while !walk.is_over() {
                    walk = it.has_a_hold(at, walk);
                    holds += 1
                }
                holds
            });
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(holds, 16, "1,000 threads, and 64 looks in a hold");
            assert!(steps < LIMIT, "a hold that sends has {steps} steps, and {LIMIT} is the limit")
        });
    })
}
/// Whoever has a signal ignored clears 64 threads in one hold, and that is the longest that a signal has. Each look goes down the tree of threads
/// once: that is 10 steps at most with 1,000 of them.
#[test]
fn the_longest_hold_fits_a_thousand_threads() {
    const THREADS: u64 = 1_000;
    const DEEPEST: u64 = 10;
    alone("signal::state::tests::the_longest_hold_fits_a_thousand_threads", || {
        Fake::run(SETUP, |_, at, _| {
            let usr2 = Signal::SIGUSR2;
            let it = with_threads(at, THREADS, usr2.into());
            let (_, steps) = Fake::longest_hold(|| it.wants(at, usr2, ignores()));
            drop(it);
            own_errands(&mut at.lend());
            assert!(steps <= PORTION as u64 * DEEPEST, "a look goes down once: {steps} steps")
        });
    })
}
const HIGHEST: Signal = Signal::new(64).expect("a signal");
/// Its whole way: the budget has a room first, and says how many may wait.
fn queues(at: &mut At<'_, Top>, it: &OfProcess<Fake>, signal: Signal, to: To, from: impl Into<Brings>, limit: Limit) -> bool {
    let (mut budget, brings) = (Budget::of_one_hold(), from.into());
    budget.renews(at, Needs::new(Some(signal), brings.into()), AtMost::One, brings);
    budget.is_for(limit);
    let from = brings.into();
    let walk = it.is_sent_by_1(at, Message { signal, to, from }, &mut budget);
    it.finishes(at, None, walk, &mut budget, others_go_first::<Fake>);
    budget.says_so().is_ok()
}
/// What a program says with a signal.
fn a_value() -> Brings {
    let info = SigInfo::sent(Signal::SIGUSR1, SigCode::USER, Some(Pid::FIRST), carrick_linux_abi::Uid(0));
    Brings::Said(info.said_with(None).expect("the rest is 0"))
}
/// Two may wait, and the third one hears that they are too many. Once one has been taken, there is a place again.
#[test]
fn a_full_queue_says_so() {
    alone("signal::state::tests::a_full_queue_says_so", || {
        Fake::run(SETUP, |_, at, _| {
            const IT: Signal = HIGHEST;
            let it = with_threads(at, 1, IT.into());
            it.wants(at, IT, catches());
            let sends = |at: &mut At<'_, Top>, n| {
                let from = Sender::ToOneThread(Pid::new(n).expect("a number"));
                queues(at, &it, IT, To::Thread(Nth::FIRST), from, Limit(2))
            };
            assert!(sends(at, 2) && sends(at, 3), "there is a place for two");
            assert!(!sends(at, 4), "a third one waits beside two");
            it.holds_back_only(at, Nth::FIRST, SignalSet::EMPTY);
            let (first, _) = it.all.with(at, |all, _| all.takes(Nth::FIRST));
            assert!(matches!(first, Next::Runs(Taken { info: TakenInfo::Sent { pid, .. }, .. }) if pid.map(Pid::get) == Some(2)), "the first one comes first");
            it.holds_back_only(at, Nth::FIRST, IT.into());
            let has_place = sends(at, 5);
            drop(it);
            own_errands(&mut at.lend());
            assert!(has_place, "one has gone, and its place is taken")
        });
    })
}
/// One may wait, and it has just gone. So there is a place for the next one, and nobody has given anything back.
fn has_its_place_again(at: &mut At<'_, Top>, it: OfProcess<Fake>) {
    let has_place = queues(at, &it, HIGHEST, To::Process, Sender::ToOneThread(Pid::FIRST), Limit(1));
    drop(it);
    own_errands(&mut at.lend());
    assert!(has_place, "it has gone, and still counts")
}
/// SIGTSTP waits with a value, and SIGCONT takes it back.
#[test]
fn what_sigcont_takes_back_leaves_its_place() {
    alone("signal::state::tests::what_sigcont_takes_back_leaves_its_place", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 1, SignalSet::EVERY);
            assert!(queues(at, &it, Signal::SIGTSTP, To::Process, a_value(), Limit(1)), "there is a place");
            let _ = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            assert_eq!(it.waiting(at, Nth::FIRST), Signal::SIGCONT.into(), "what waits");
            has_its_place_again(at, it)
        });
    })
}
/// SIGUSR1 waits with a value, and is ignored from now on.
#[test]
fn what_is_ignored_leaves_its_place() {
    alone("signal::state::tests::what_is_ignored_leaves_its_place", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 1, SignalSet::EVERY);
            assert!(queues(at, &it, Signal::SIGUSR1, To::Process, a_value(), Limit(1)), "there is a place");
            it.wants(at, Signal::SIGUSR1, ignores());
            assert_eq!(it.waiting(at, Nth::FIRST), SignalSet::EMPTY, "what waits");
            has_its_place_again(at, it)
        });
    })
}
/// One comes for a thread that has begun to leave, and goes with it.
#[test]
fn what_goes_with_a_thread_leaves_its_place() {
    alone("signal::state::tests::what_goes_with_a_thread_leaves_its_place", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 2, SignalSet::EVERY);
            assert!(it.takes_no_more(&mut at.lend(), nth(2)).is_ok(), "nobody has to stand");
            let from = Sender::ToOneThread(Pid::FIRST);
            assert!(queues(at, &it, HIGHEST, To::Thread(nth(2)), from, Limit(1)), "there is a place");
            it.thread_goes(at, nth(2), Numbered::ByItself);
            has_its_place_again(at, it)
        });
    })
}
/// A stop waits for the 70th thread alone, with a value. SIGCONT comes, and its first hold ends before that one. The thread looks, and the stop is
/// void.
#[test]
fn a_void_stop_leaves_its_place() {
    alone("signal::state::tests::a_void_stop_leaves_its_place", || {
        Fake::run(SETUP, |_, at, _| {
            let last = nth(70);
            let it = with_threads(at, 70, SignalSet::EMPTY);
            assert!(queues(at, &it, Signal::SIGTSTP, To::Thread(last), a_value(), Limit(1)), "there is a place");
            let more = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            assert!(!more.is_over(), "SIGCONT clears more than 64 threads");
            let (next, _) = it.all.with(at, |all, _| all.takes(last));
            assert!(matches!(next, Next::Nothing), "a stop outlives SIGCONT");
            it.holds_back_only(at, Nth::FIRST, SignalSet::EVERY);
            let to = To::Thread(Nth::FIRST);
            let has_place = queues(at, &it, HIGHEST, to, Sender::ToOneThread(Pid::FIRST), Limit(1));
            it.finishes_alone(at, more, others_go_first::<Fake>);
            drop(it);
            own_errands(&mut at.lend());
            assert!(has_place, "it has gone, and still counts")
        });
    })
}
/// SIGTSTP comes with a value, for the process or for one thread alone, and stops the process.
#[test]
fn a_stop_that_is_taken_leaves_its_place() {
    alone("signal::state::tests::a_stop_that_is_taken_leaves_its_place", || {
        Fake::run(SETUP, |_, at, _| {
            for to in [To::Process, To::Thread(Nth::FIRST)] {
                let it = with_threads(at, 1, HIGHEST.into());
                assert!(queues(at, &it, Signal::SIGTSTP, to, a_value(), Limit(1)), "there is a place");
                let takes = |at: &mut At<'_, Top>| it.all.with(at, |all, _| all.takes(Nth::FIRST).0);
                assert!(matches!(takes(at), Next::Stops), "it stops the process");
                it.begins_to_stop_alone(at);
                assert!(matches!(takes(at), Next::HasToStand), "the process has to stand");
                has_its_place_again(at, it)
            }
        });
    })
}
/// A thread has seen a stop. SIGCONT takes it back before the thread begins with it, and so nobody has to stand.
#[test]
fn a_stop_that_is_gone_again_stops_nobody() {
    alone("signal::state::tests::a_stop_that_is_gone_again_stops_nobody", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 1, SignalSet::EMPTY);
            assert!(queues(at, &it, Signal::SIGTSTP, To::Process, a_value(), Limit(1)), "there is a place");
            let takes = |at: &mut At<'_, Top>| it.all.with(at, |all, _| all.takes(Nth::FIRST).0);
            assert!(matches!(takes(at), Next::Stops), "it sees the stop");
            let more = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            it.finishes_alone(at, more, others_go_first::<Fake>);
            it.begins_to_stop_alone(at);
            let next = takes(at);
            drop(it);
            own_errands(&mut at.lend());
            assert!(matches!(next, Next::Nothing), "SIGCONT came first, and a thread has to stand")
        });
    })
}
/// A thread has seen a stop. Before it begins with that, another thread sets a handler for it. So the handler runs, and nobody has to stand.
#[test]
fn a_stop_that_has_a_handler_by_now_stops_nobody() {
    alone("signal::state::tests::a_stop_that_has_a_handler_by_now_stops_nobody", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 1, SignalSet::EMPTY);
            assert!(it.is_sent_one(at, Signal::SIGTSTP, To::Process).is_over());
            let takes = |at: &mut At<'_, Top>| it.all.with(at, |all, _| all.takes(Nth::FIRST).0);
            assert!(matches!(takes(at), Next::Stops), "it sees the stop");
            it.wants(at, Signal::SIGTSTP, catches());
            it.begins_to_stop_alone(at);
            let next = takes(at);
            drop(it);
            own_errands(&mut at.lend());
            assert!(matches!(next, Next::Runs(_)), "it has a handler by now, and a thread has to stand")
        });
    })
}
/// Two threads have each seen a stop of their own. The first one begins with its, and then the second one. That one only has to stand, and its own
/// stop still waits.
#[test]
fn two_stops_are_one_halt() {
    alone("signal::state::tests::two_stops_are_one_halt", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 2, SignalSet::EMPTY);
            let its = [(Nth::FIRST, Signal::SIGTSTP), (nth(2), Signal::SIGTTIN)];
            for (who, stop) in its {
                assert!(it.is_sent_one(at, stop, To::Thread(who)).is_over());
                let next = it.all.with(at, |all, _| all.takes(who).0);
                assert!(matches!(next, Next::Stops), "it sees its stop")
            }
            for (who, _) in its {
                it.begins_to_stop_as(at, who)
            }
            let waits = it.all.with(at, |all, _| all.one(nth(2)).for_thread);
            let next = it.all.with(at, |all, _| all.takes(nth(2)).0);
            drop(it);
            own_errands(&mut at.lend());
            assert!(matches!(next, Next::HasToStand), "the process stops");
            assert_eq!(waits, Signal::SIGTTIN.into(), "what waits behind the first stop")
        });
    })
}
/// The 70th thread holds a signal back that says something, and a stop waits for it too. SIGCONT makes the stop void, and only that one goes.
#[test]
fn a_void_stop_leaves_the_others() {
    alone("signal::state::tests::a_void_stop_leaves_the_others", || {
        Fake::run(SETUP, |_, at, _| {
            let last = nth(70);
            let it = with_threads(at, 70, HIGHEST.into());
            for signal in [HIGHEST, Signal::SIGTSTP] {
                assert!(queues(at, &it, signal, To::Thread(last), a_value(), Limit(2)), "there is a place")
            }
            let more = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            assert!(!more.is_over(), "SIGCONT clears more than 64 threads");
            let next = it.all.with(at, |all, _| all.takes(last).0);
            assert!(matches!(next, Next::Nothing), "a stop outlives SIGCONT");
            let still_says = it.has_something_said_to(at, last, HIGHEST);
            it.finishes_alone(at, more, others_go_first::<Fake>);
            drop(it);
            own_errands(&mut at.lend());
            assert!(still_says, "another signal has gone with the stop")
        });
    })
}
/// A process holds everything back and never takes a signal. SIGTSTP with a value and SIGCONT take each other back again and again.
#[test]
fn what_is_gone_makes_room_for_the_next() {
    alone("signal::state::tests::what_is_gone_makes_room_for_the_next", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 1, SignalSet::EVERY);
            for _ in 0..10 {
                assert!(queues(at, &it, Signal::SIGTSTP, To::Process, a_value(), Limit(1)), "there is a place");
                let _ = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            }
            let kept = it.all.with(at, |all, _| all.gone.how_many());
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(kept, 1, "they pile up")
        });
    })
}
/// There is no memory for a real-time signal from `tkill`, and its sender hears that. `kill` sends one all the same.
#[test]
fn tkill_says_that_there_is_no_memory() {
    alone("signal::state::tests::tkill_says_that_there_is_no_memory", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 1, SignalSet::EVERY);
            let sends = |at: &mut At<'_, Top>, from: Sender| {
                // Nobody has got a room for it.
                let mut budget = Budget::of_one_hold();
                let message = Message { signal: HIGHEST, to: To::Process, from: from.into() };
                assert!(it.is_sent_by_1(at, message, &mut budget).is_over(), "one thread is one hold");
                (budget.says_so(), it.waiting(at, Nth::FIRST).has(HIGHEST))
            };
            let by_tkill = sends(at, Sender::ToOneThread(Pid::FIRST));
            let by_kill = sends(at, Sender::Process(Pid::FIRST));
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(by_tkill, (Err(NotSent::NoMemory), false), "one is lost, and nobody hears it");
            assert_eq!(by_kill, (Ok(()), true), "`kill` sends it without its sender")
        });
    })
}
/// The process and each of 64 threads have one of every signal waiting, all with values, and the last of them is ignored from now on. Whoever
/// looks for it in a thread goes along all those that wait there. That is the longest hold with queues.
///
/// No mistake: `the_longest_hold_fits_a_thousand_threads` notices if a look costs more. This one says that queues still fit in.
#[test]
fn the_longest_hold_fits_full_queues() {
    const LIMIT: u64 = 6_000;
    alone("signal::state::tests::the_longest_hold_fits_full_queues", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, PORTION as u64, SignalSet::EVERY);
            let never = SignalSet::unstoppable().with(Signal::SIGCONT.into());
            let threads = (1..=PORTION as u64).map(|n| To::Thread(nth(n)));
            for to in threads.chain([To::Process]) {
                for signal in Signal::all().filter(|signal| !never.has(*signal)) {
                    assert!(queues(at, &it, signal, to, a_value(), Limit::INFINITY))
                }
            }
            let (_, ignores) = Fake::longest_hold(|| it.wants(at, HIGHEST, ignores()));
            for n in 1..=PORTION as u64 {
                assert!(!it.waiting(at, nth(n)).has(HIGHEST), "it still waits for thread {n}")
            }
            let (_, goes_on) = Fake::longest_hold(|| it.is_sent_one(at, Signal::SIGCONT, To::Process));
            drop(it);
            own_errands(&mut at.lend());
            let steps = [ignores, goes_on];
            assert!(steps.iter().all(|&steps| steps < LIMIT), "steps in a hold: {steps:?}, and {LIMIT} is the limit")
        });
    })
}
/// Three threads hold everything back, and the last two may be in rt_sigtimedwait(2). Whoever gets an answer, or leaves, says so to those who want the
/// rest. `signals.rs` among the models has the meetings.
#[test]
fn whoever_waits_is_told() {
    const FIRST: Signal = Signal::SIGUSR1;
    const LATER: Signal = Signal::SIGUSR2;
    const NOTHING: Signal = Signal::SIGCHLD;
    alone("signal::state::tests::whoever_waits_is_told", || {
        Fake::run(SETUP, |_, at, _| {
            let both = SignalSet::from(FIRST).with(LATER.into());
            let looks = |at: &mut At<'_, Top>, it: &OfProcess<Fake>, n, set, time| {
                it.all.with(at, |all, at| {
                    let (looked, rest, _) = all.looks_for_one_of(at, nth(n), set, time, |_, _| WaitSignal::Nothing);
                    assert!(matches!(rest, Phase::Over), "one hold is enough for three");
                    looked
                })
            };
            let is_told = |at: &mut At<'_, Top>, it: &OfProcess<Fake>, n| it.all.with(at, |all, _| all.one(nth(n)).is_told.take());
            let sends = |at: &mut At<'_, Top>, it: &OfProcess<Fake>, signal| {
                let mut walk = it.is_sent_one(at, signal, To::Process);
                while !walk.is_over() {
                    walk = it.has_a_hold(at, walk)
                }
            };
            let asleep = |at: &mut At<'_, Top>| {
                let it = with_threads(at, 3, SignalSet::EVERY);
                assert_eq!(looks(at, &it, 2, both, ItsTime::IsLeft), Looked::Sleeps);
                assert_eq!(looks(at, &it, 3, LATER.into(), ItsTime::IsLeft), Looked::Sleeps);
                sends(at, &it, LATER);
                assert!(is_told(at, &it, 2), "whoever sleeps for a signal isn't told");
                assert!(!is_told(at, &it, 3), "both are told of one");
                it
            };
            // It has another answer, and the third one gets what the second one was told of.
            let it = asleep(at);
            sends(at, &it, FIRST);
            let got = looks(at, &it, 2, both, ItsTime::IsLeft);
            assert!(matches!(got, Looked::Got(FIRST, _)), "the lowest comes first");
            assert!(is_told(at, &it, 3), "whoever has its answer says nothing of the rest");
            let got = looks(at, &it, 3, LATER.into(), ItsTime::IsOver);
            assert!(matches!(got, Looked::Got(LATER, _)), "a time that is over still has a look");
            assert_eq!(looks(at, &it, 3, LATER.into(), ItsTime::None), Looked::TimeOver);
            drop(it);
            // It's killed before it looks.
            let it = asleep(at);
            assert!(it.begins_to_leave(at, nth(2), &mut Budget::of_one_hold()).0.is_over());
            assert!(is_told(at, &it, 3), "whoever is killed in the call says nothing");
            sends(at, &it, FIRST);
            assert!(!is_told(at, &it, 2), "a dead one is told");
            drop(it);
            // What it lets through comes beside its answer.
            let it = with_threads(at, 2, SignalSet::EVERY);
            it.wants(at, LATER, catches());
            it.holds_back_only(at, nth(2), SignalSet::EVERY.without(LATER.into()).without(NOTHING.into()));
            let set = SignalSet::from(FIRST).with(NOTHING.into());
            assert_eq!(looks(at, &it, 2, set, ItsTime::IsLeft), Looked::Sleeps);
            for signal in [NOTHING, FIRST, LATER] {
                sends(at, &it, signal)
            }
            is_told(at, &it, 2);
            assert!(matches!(looks(at, &it, 2, set, ItsTime::IsLeft), Looked::Got(FIRST, _)));
            assert!(is_told(at, &it, 2), "a handler that came beside the answer isn't heard");
            assert!(!it.waiting(at, Nth::FIRST).has(NOTHING), "what does nothing still waits");
            drop(it);
            own_errands(&mut at.lend())
        });
    })
}
/// A thread waits in rt_sigtimedwait for two signals: SIGUSR1, and one that the process ignores and that this thread doesn't hold back. Both come before it
/// looks. It answers with SIGUSR1, and the other one goes by. If that's the process's SIGALRM, the timer goes on.
#[test]
fn an_alarm_beside_another_answer_sets_the_next() {
    const IT: Signal = Signal::SIGUSR1;
    alone("signal::state::tests::an_alarm_beside_another_answer_sets_the_next", || {
        Fake::run(SETUP, |_, at, _| {
            let sets = [Signal::SIGALRM, Signal::SIGUSR2].map(|other| {
                let it = with_threads(at, 2, SignalSet::EVERY);
                it.wants(at, other, ignores());
                it.holds_back_only(at, nth(2), SignalSet::EVERY.without(other.into()));
                let set = SignalSet::from(IT).with(other.into());
                assert_eq!(looks_for(at, &it, 2, set, ItsTime::IsLeft), Looked::Sleeps);
                for signal in [other, IT] {
                    let walk = it.is_sent_one(at, signal, To::Process);
                    it.finishes_alone(at, walk, others_go_first::<Fake>)
                }
                let mut sets = false;
                let nothing = |_: &mut Signals<Fake>, _: &mut At<'_, SignalsL>| WaitSignal::Nothing;
                let got = it.looks_to_its_end(at, nth(2), set, ItsTime::IsLeft, nothing, |_, _, gone| sets = gone.sets_the_timer);
                assert!(matches!(got, Looked::Got(IT, _)), "it gets its answer");
                sets
            });
            own_errands(&mut at.lend());
            assert_eq!(sets, [true, false], "whether the timer goes on")
        });
    })
}
/// One look of a call in rt_sigtimedwait(2), all its holds. Nothing else has come for the thread.
fn looks_for(at: &mut At<'_, Top>, it: &OfProcess<Fake>, n: u64, set: SignalSet, time: ItsTime) -> Looked {
    it.looks_to_its_end(at, nth(n), set, time, |_, _| WaitSignal::Nothing, |_, _, _| ())
}
/// Whether this thread has been told of something since somebody asked last.
fn was_told(at: &mut At<'_, Top>, it: &OfProcess<Fake>, n: u64) -> bool {
    it.all.with(at, |all, _| all.one(nth(n)).is_told.take())
}
/// Two threads wait for a signal. The time of the first one is over, and only then the signal comes. The other one hears of it.
#[test]
fn whoever_has_no_time_left_waits_no_more() {
    const IT: Signal = Signal::SIGUSR2;
    alone("signal::state::tests::whoever_has_no_time_left_waits_no_more", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 3, SignalSet::EVERY);
            for n in [2, 3] {
                assert_eq!(looks_for(at, &it, n, IT.into(), ItsTime::IsLeft), Looked::Sleeps)
            }
            assert_eq!(looks_for(at, &it, 2, IT.into(), ItsTime::IsOver), Looked::TimeOver);
            let walk = it.is_sent_one(at, IT, To::Process);
            it.finishes_alone(at, walk, others_go_first::<Fake>);
            let told = [2, 3].map(|n| was_told(at, &it, n));
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(told, [false, true], "who hears of it")
        });
    })
}
/// A thread gets its answer. Beside it another signal has come for this thread alone, and that one has a handler. So the thread is told once more.
#[test]
fn its_own_signal_beside_its_answer_is_heard() {
    const IT: Signal = Signal::SIGUSR1;
    const CAUGHT: Signal = Signal::SIGUSR2;
    alone("signal::state::tests::its_own_signal_beside_its_answer_is_heard", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 2, SignalSet::EVERY);
            it.wants(at, CAUGHT, catches());
            it.holds_back_only(at, nth(2), SignalSet::EVERY.without(CAUGHT.into()));
            assert_eq!(looks_for(at, &it, 2, IT.into(), ItsTime::IsLeft), Looked::Sleeps);
            for (signal, to) in [(IT, To::Process), (CAUGHT, To::Thread(nth(2)))] {
                let walk = it.is_sent_one(at, signal, to);
                it.finishes_alone(at, walk, others_go_first::<Fake>)
            }
            was_told(at, &it, 2);
            let got = looks_for(at, &it, 2, IT.into(), ItsTime::IsLeft);
            assert!(matches!(got, Looked::Got(IT, _)), "it gets its answer");
            let told = was_told(at, &it, 2);
            drop(it);
            own_errands(&mut at.lend());
            assert!(told, "a handler of its own beside the answer isn't heard")
        });
    })
}
/// A program asks for SIGSTOP and SIGKILL too. It never gets them: whoever sends one stops the process or ends it, whatever a thread waits for.
#[test]
fn nobody_waits_for_a_stop_or_a_kill() {
    alone("signal::state::tests::nobody_waits_for_a_stop_or_a_kill", || {
        Fake::run(SETUP, |_, at, _| {
            for signal in [Signal::SIGSTOP, Signal::SIGKILL] {
                let it = with_threads(at, 2, SignalSet::EMPTY);
                let set = SignalSet::unstoppable().with(Signal::SIGUSR1.into());
                // The sender would end the process at once. Here only the call looks.
                let from = Message::of_process_1(signal, To::Process).from;
                let budget = &mut Budget::of_one_hold();
                let waits = (it.all).with(at, |all, at| all.waits_from_now_on(at, None, signal, from, budget));
                assert!(waits, "there is room for it");
                let looked = it.looks_to_its_end(at, nth(2), set, ItsTime::IsLeft, |_, _| WaitSignal::Stops, |_, _, _| ());
                drop(it);
                own_errands(&mut at.lend());
                assert_eq!(looked, Looked::Interrupted, "a call gets {signal:?}")
            }
        });
    })
}
/// The second thread is told of a signal and takes another one. Only the 70th waits for that signal too, so one hold isn't enough to find it.
#[test]
fn whoever_waits_behind_many_is_told() {
    const FIRST: Signal = Signal::SIGUSR1;
    const LATER: Signal = Signal::SIGUSR2;
    const LAST: u64 = 70;
    alone("signal::state::tests::whoever_waits_behind_many_is_told", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, LAST, SignalSet::EVERY);
            let both = SignalSet::from(FIRST).with(LATER.into());
            for (n, set) in [(2, both), (LAST, LATER.into())] {
                assert_eq!(looks_for(at, &it, n, set, ItsTime::IsLeft), Looked::Sleeps)
            }
            for signal in [LATER, FIRST] {
                let walk = it.is_sent_one(at, signal, To::Process);
                it.finishes_alone(at, walk, others_go_first::<Fake>)
            }
            assert!(!was_told(at, &it, LAST), "both are told of one");
            let got = looks_for(at, &it, 2, both, ItsTime::IsLeft);
            assert!(matches!(got, Looked::Got(FIRST, _)), "the lowest comes first");
            let told = was_told(at, &it, LAST);
            drop(it);
            own_errands(&mut at.lend());
            assert!(told, "whoever waits behind many isn't told")
        });
    })
}
/// A signal with a value is taken by the call. Its memory goes back with that.
#[test]
fn what_a_wait_takes_gives_its_memory_back() {
    alone("signal::state::tests::what_a_wait_takes_gives_its_memory_back", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 1, SignalSet::EVERY);
            assert!(queues(at, &it, HIGHEST, To::Process, a_value(), Limit(1)), "there is a place");
            let got = looks_for(at, &it, 1, HIGHEST.into(), ItsTime::IsLeft);
            assert!(matches!(got, Looked::Got(HIGHEST, _)), "it's there");
            let left = it.all.with(at, |all, _| (all.in_rows, all.gone.how_many()));
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(left, (0, 0), "what still has memory")
        });
    })
}
/// A thread waits for a signal in rt_sigtimedwait(2), and its process stops. The signal comes before that thread has looked. The call says that it
/// was cut short, and the next one has the signal: Linux says so too (record: `waits_for_signals-stops`).
#[test]
fn a_stop_comes_before_what_it_waits_for() {
    const IT: Signal = Signal::SIGUSR1;
    alone("signal::state::tests::a_stop_comes_before_what_it_waits_for", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 2, IT.into());
            assert_eq!(looks_for(at, &it, 2, IT.into(), ItsTime::IsLeft), Looked::Sleeps);
            assert!(it.is_sent_one(at, Signal::SIGSTOP, To::Process).is_over());
            it.begins_to_stop_alone(at);
            assert!(it.is_sent_one(at, IT, To::Process).is_over());
            let cut = it.looks_to_its_end(at, nth(2), IT.into(), ItsTime::IsLeft, |_, _| WaitSignal::HasToStand, |_, _, _| ());
            let next = looks_for(at, &it, 2, IT.into(), ItsTime::None);
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(cut, Looked::Interrupted, "what the call says that a stop has cut short");
            assert!(matches!(next, Looked::Got(IT, _)), "the next one has the signal")
        });
    })
}
/// A process has to stop, and a signal waits there. Its other thread is only on its way into rt_sigtimedwait(2), and has that signal at once:
/// sigwaitinfo(2).
#[test]
fn a_stop_hides_nothing_from_a_first_look() {
    const IT: Signal = Signal::SIGUSR1;
    alone("signal::state::tests::a_stop_hides_nothing_from_a_first_look", || {
        Fake::run(SETUP, |_, at, _| {
            for time in [ItsTime::IsLeft, ItsTime::None] {
                let it = with_threads(at, 2, IT.into());
                assert!(it.is_sent_one(at, IT, To::Process).is_over());
                assert!(it.is_sent_one(at, Signal::SIGSTOP, To::Process).is_over());
                it.begins_to_stop_alone(at);
                let first = it.looks_to_its_end(at, nth(2), IT.into(), time, |_, _| WaitSignal::HasToStand, |_, _, _| ());
                drop(it);
                own_errands(&mut at.lend());
                assert!(matches!(first, Looked::Got(IT, _)), "what is there before the call: {first:?}")
            }
        });
    })
}
/// The 70th thread blocks SIGTSTP and has one. SIGCONT comes, and its first hold ends before that thread. If it asks for SIGTSTP now, there is none.
#[test]
fn nobody_waits_for_a_void_stop() {
    alone("signal::state::tests::nobody_waits_for_a_void_stop", || {
        Fake::run(SETUP, |_, at, _| {
            const LAST: u64 = 70;
            let stop = Signal::SIGTSTP;
            let it = with_threads(at, LAST, stop.into());
            let comes = it.is_sent_one(at, stop, To::Thread(nth(LAST)));
            it.finishes_alone(at, comes, others_go_first::<Fake>);
            let more = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            assert!(!more.is_over(), "SIGCONT clears more than 64 threads");
            let looked = looks_for(at, &it, LAST, stop.into(), ItsTime::None);
            it.finishes_alone(at, more, others_go_first::<Fake>);
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(looked, Looked::TimeOver, "what a call gets that asks for a stop after SIGCONT")
        });
    })
}
/// SIG_IGN is still clearing the threads behind the 64th, and another thread sets a handler and sends one.
#[test]
fn a_signal_after_a_later_handler_stays() {
    alone("signal::state::tests::a_signal_after_a_later_handler_stays", || {
        Fake::run(SETUP, |_, at, _| {
            let (usr2, last) = (Signal::SIGUSR2, nth(70));
            let it = with_threads(at, 70, usr2.into());
            // Thread 1: the first hold of `wants`.
            let more = it.all.with(at, |all, at| {
                let (_, phase) = all.wants(usr2, ignores());
                it.walk(all.goes(at, phase, &mut Budget::of_one_hold()).1)
            });
            assert!(!more.is_over());
            // Thread 2: sigaction, which already sees SIG_IGN, and then tgkill.
            assert_eq!(it.wants(at, usr2, catches()).handler, SigAction::IGNORE);
            assert!(it.is_sent_one(at, usr2, To::Thread(last)).is_over());
            assert!(it.waiting(at, last).has(usr2));
            // Thread 1: the rest of `wants`.
            it.finishes_alone(at, more, others_go_first::<Fake>);
            let has = it.waiting(at, last).has(usr2);
            drop(it);
            own_errands(&mut at.lend());
            assert!(has, "a signal sent after the handler was set is gone")
        });
    })
}
/// SIGCONT is still clearing stop signals behind the 64th thread when a new stop signal arrives for thread 70. That one is newer, so it
/// stays, and SIGCONT is gone.
#[test]
fn a_stop_after_sigcont_stays() {
    alone("signal::state::tests::a_stop_after_sigcont_stays", || {
        Fake::run(SETUP, |_, at, _| {
            let (stop, last) = (Signal::SIGTSTP, nth(70));
            let it = with_threads(at, 70, stop.into());
            let more = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            assert!(!more.is_over(), "SIGCONT clears more than 64 threads");
            let mut stops = it.is_sent_one(at, stop, To::Thread(last));
            while !stops.is_over() {
                stops = it.has_a_hold(at, stops)
            }
            assert!(it.waiting(at, last).has(stop));
            it.finishes_alone(at, more, others_go_first::<Fake>);
            let has = it.waiting(at, last).has(stop);
            drop(it);
            own_errands(&mut at.lend());
            assert!(has, "a stop sent after SIGCONT is gone")
        });
    })
}
/// A stop waits for the 70th thread alone. SIGCONT comes, and its first hold ends before that one. If it looks now, it doesn't stop.
#[test]
fn a_stop_is_void_after_sigcont() {
    alone("signal::state::tests::a_stop_is_void_after_sigcont", || {
        Fake::run(SETUP, |_, at, _| {
            let (stop, last) = (Signal::SIGTSTP, nth(70));
            let it = with_threads(at, 70, SignalSet::EMPTY);
            let comes = it.is_sent_one(at, stop, To::Thread(last));
            it.finishes_alone(at, comes, others_go_first::<Fake>);
            let more = it.is_sent_one(at, Signal::SIGCONT, To::Process);
            assert!(!more.is_over(), "SIGCONT clears more than 64 threads");
            let next = it.all.with(at, |all, _| all.takes(last).0);
            it.finishes_alone(at, more, others_go_first::<Fake>);
            drop(it);
            own_errands(&mut at.lend());
            assert!(matches!(next, Next::Nothing), "a stop outlives SIGCONT")
        });
    })
}
/// The first of two threads is in `vfork`, where no handler runs, and hears of a signal for the process. The other one gets it if a handler takes it,
/// but no stop: that waits for the first one.
#[test]
fn a_stop_waits_for_the_first_thread() {
    alone("signal::state::tests::a_stop_waits_for_the_first_thread", || {
        Fake::run(SETUP, |_, at, _| {
            let other = nth(2);
            for (signal, is_passed_on) in [(Signal::SIGUSR1, true), (Signal::SIGTSTP, false)] {
                let it = with_threads(at, 2, SignalSet::EMPTY);
                it.wants(at, Signal::SIGUSR1, catches());
                assert!(it.is_sent_one(at, signal, To::Process).is_over());
                let told = |at: &mut At<'_, Top>, who| it.all.with(at, |all, _| all.one_mut(who).is_told.take());
                assert_eq!([Nth::FIRST, other].map(|who| told(at, who)), [true, false], "who is told first");
                let (is_new, signals) = it.all.with(at, |all, _| all.sleeps_deeper(Nth::FIRST));
                assert!(is_new, "it hasn't slept so before");
                it.pass_on_signals(at, Nth::FIRST, signals, others_go_first::<Fake>);
                assert_eq!(told(at, other), is_passed_on, "whether the other one hears of {signal:?}");
                drop(it);
                own_errands(&mut at.lend())
            }
        });
    })
}
/// One of two threads stops the process. The other one has to stand before it does anything else: it has no child, and no handler runs.
#[test]
fn a_halt_comes_before_everything() {
    alone("signal::state::tests::a_halt_comes_before_everything", || {
        Fake::run(SETUP, |_, at, _| {
            let (stop, usr1, other) = (Signal::SIGSTOP, Signal::SIGUSR1, nth(2));
            let it = with_threads(at, 2, SignalSet::EMPTY);
            it.wants(at, usr1, catches());
            assert!(it.is_sent_one(at, stop, To::Process).is_over());
            let family: Locked<Known, FamilyL, Fake> = Locked::new(Known);
            let walk = family.with(at, |_, at| it.begins_to_stop(at, Nth::FIRST, &mut Budget::of_one_hold()));
            assert!(walk.is_over(), "two threads are one hold");
            let child = it.copy(at, other).expect("memory");
            assert!(child.is_none(), "a fork, and its process has to stand");
            assert!(it.is_sent_one(at, usr1, To::Thread(other)).is_over());
            let next = |at: &mut At<'_, Top>| it.all.with(at, |all, _| all.takes(other).0);
            assert!(matches!(next(at), Next::HasToStand), "a handler runs, and its process has to stand");
            let all_stand = family.with(at, |_, at| it.stands(at, other));
            assert!(all_stand.is_none(), "the first one doesn't yet");
            assert!(matches!(next(at), Next::Stands), "it has counted itself");
            assert!(it.is_sent_one(at, Signal::SIGTERM, To::Process).is_over());
            let breath = it.all.with(at, |all, _| all.takes_fatal(other));
            assert_eq!(breath, None, "a breath of a process that stands");
            let news = family.with(at, |_, at| it.stands(at, Nth::FIRST));
            let Some(OfAHalt::AllStand(all, by)) = news else {
                panic!("all stand now")
            };
            all.told();
            assert_eq!(by, stop, "what has stopped it");
            let (walk, news) = family.with(at, |_, at| {
                let what = Message::of_process_1(Signal::SIGCONT, To::Process);
                it.is_told(at, None, what, &mut Budget::of_one_hold())
            });
            assert!(walk.is_over() && matches!(news, Some(OfAHalt::GoesOn)), "SIGCONT ends that");
            assert!(matches!(next(at), Next::Runs(_)), "its handler runs now");
            drop((it, family));
            own_errands(&mut at.lend())
        });
    })
}
/// A call has slept, and its thread has taken a signal that has a handler. Before that runs, the process stops. The thread stands, and as the process
/// goes on, the handler runs.
#[test]
fn a_taken_signal_outlasts_a_halt() {
    alone("signal::state::tests::a_taken_signal_outlasts_a_halt", || {
        Fake::run(SETUP, |_, at, _| {
            let (usr1, other) = (Signal::SIGUSR1, nth(2));
            let it = with_threads(at, 2, SignalSet::EMPTY);
            it.wants(at, usr1, catches());
            assert!(it.is_sent_one(at, usr1, To::Thread(other)).is_over());
            let next = |at: &mut At<'_, Top>| it.all.with(at, |all, _| all.takes(other).0);
            // As a wait does it: see `takes_for_wait`.
            let Next::Runs(taken) = next(at) else { panic!("it has a handler") };
            it.all.with(at, |all, _| all.one_mut(other).taken = Some(taken));
            assert!(it.is_sent_one(at, Signal::SIGSTOP, To::Process).is_over());
            it.begins_to_stop_alone(at);
            let in_the_halt = next(at);
            let family: Locked<Known, FamilyL, Fake> = Locked::new(Known);
            for who in [other, Nth::FIRST] {
                if let Some(OfAHalt::AllStand(all, _)) = family.with(at, |_, at| it.stands(at, who)) {
                    all.told()
                }
            }
            let (walk, _) = family.with(at, |_, at| {
                let what = Message::of_process_1(Signal::SIGCONT, To::Process);
                it.is_told(at, None, what, &mut Budget::of_one_hold())
            });
            assert!(walk.is_over(), "two threads are one hold");
            let behind_it = next(at);
            drop((it, family));
            own_errands(&mut at.lend());
            assert!(matches!(in_the_halt, Next::HasToStand), "a handler runs, and its process has to stand");
            let same = matches!(behind_it, Next::Runs(one) if one.signal == usr1);
            assert!(same, "its handler runs as the process goes on")
        });
    })
}
/// `kill` sends SIGCONT to eight processes of 64 threads in one hold, and clearing their stop signals counts as the rest does.
#[test]
fn sigcont_stays_within_hold_budget() {
    const LIMIT: u64 = 2_000;
    alone("signal::state::tests::sigcont_stays_within_hold_budget", || {
        Fake::run(SETUP, |_, at, _| {
            let it = with_threads(at, 64, SignalSet::EMPTY);
            let (_, steps) = Fake::longest_hold(|| {
                it.all.with(at, |all, at| {
                    let mut budget = Budget::of_one_hold();
                    for _ in 0..8 {
                        if budget.is_empty() {
                            break;
                        }
                        let _ = all.is_told(at, Message::of_process_1(Signal::SIGCONT, To::Many), (&mut budget, &mut alone_in_the_family()));
                    }
                })
            });
            drop(it);
            own_errands(&mut at.lend());
            assert!(
                steps < LIMIT,
                "SIGCONT hold exceeded budget: {steps} steps (limit {LIMIT})"
            )
        });
    })
}
/// Stands for the family, whose lock a child's end holds.
struct Known;
impl Law for Known {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// When a child's end sends both SIGCHLD for an orphan and another signal, and neither gets past the first 64 threads in its hold, both
/// go on.
#[test]
fn both_child_signals_continue_past_portion() {
    alone("signal::state::tests::both_child_signals_continue_past_portion", || {
        Fake::run(SETUP, |_, at, _| {
            let (chld, usr1) = (Signal::SIGCHLD, Signal::SIGUSR1);
            let it = with_threads(at, 70, SignalSet::from(chld).with(usr1.into()));
            let about = an_end();
            let sent = FromAChild::new(Some(usr1), about).and_sigchld(about);
            let known: Locked<Known, FamilyL, Fake> = Locked::new(Known);
            let (process, budget) = (None, &mut Budget::of_one_hold());
            let ((), rest, _) = known.with(at, |_, at| {
                it.hears_of_a_child(at, process, sent, budget, |_, _| ())
            });
            let rest = rest.expect("neither is over");
            let go_on = [rest.sigchld, rest.other].map(|walk| !walk.is_over());
            rest.finishes(at, &it, &mut Budget::of_one_hold(), others_go_first::<Fake>);
            drop(it);
            own_errands(&mut at.lend());
            assert_eq!(go_on, [true; 2], "both unfinished child signals continued")
        });
    })
}
/// A SIGCHLD that does nothing waits while its walk is among threads that hold it back, and is gone once somebody lets it through. Then
/// what it was about is gone too, and a later SIGCHLD from a program isn't about that child.
/// No mistake: this is the only test with a SIGCHLD that is gone in a later hold.
#[test]
fn default_ignored_sigchld_clears_child_news_in_later_portion() {
    alone(
        "signal::state::tests::default_ignored_sigchld_clears_child_news_in_later_portion",
        || {
            Fake::run(SETUP, |_, at, _| {
                let chld = Signal::SIGCHLD;
                let it = with_threads(at, 70, chld.into());
                it.holds_back_only(at, nth(70), SignalSet::EMPTY);
                let news = an_end();
                let more = it.all.with(at, |all, at| {
                    let budget = &mut Budget::of_one_hold();
                    it.walk(all.child_has_news(at, news, (budget, &mut alone_in_the_family())).1)
                });
                assert!(!more.is_over());
                it.finishes_alone(at, more, others_go_first::<Fake>);
                let has = |all: &mut Signals<Fake>, at: &mut At<'_, _>| {
                    let waits = all.for_process.has(chld);
                    let by_hand = Message::of_process_1(chld, To::Process);
                    let _ = all.is_sent(at, by_hand, &mut Budget::of_one_hold());
                    (waits, *all.senders.of(chld) != Some(Sender::Process(Pid::FIRST)))
                };
                let (has_chld, has_news) = it.all.with(at, has);
                drop(it);
                own_errands(&mut at.lend());
                assert!(!has_chld, "it does nothing, and still waits");
                assert!(!has_news, "it's gone, and what it was about isn't")
            });
        },
    )
}
/// A program makes 64 more threads whenever a signal's walk pauses. That is as many as one hold looks at, and the walk ends all the same.
/// Otherwise it might never end.
#[test]
fn new_threads_hold_no_walk_up() {
    alone("signal::state::tests::new_threads_hold_no_walk_up", || {
        Fake::run(SETUP, |_, at, _| {
            let usr1 = Signal::SIGUSR1;
            for signal in [usr1, Signal::SIGCONT] {
                let it = with_threads(at, 100, signal.into());
                let (mut walk, mut holds) = (it.is_sent_one(at, signal, To::Process), 1);
                while !walk.is_over() && holds < 10 {
                    for _ in 0..64 {
                        it.adds_an_entry(at, signal.into());
                    }
                    walk = it.has_a_hold(at, walk);
                    holds += 1
                }
                let is_over = walk.is_over();
                drop(it);
                own_errands(&mut at.lend());
                assert!(is_over, "{signal:?} still goes after threads that came later")
            }
        });
    })
}
/// Several walks take turns in one process, in small holds and in any order.
struct Crowd {
    it: OfProcess<Fake>,
    live: Vec<Nth>,
    /// These sleep in a call that only a deadly signal ends, or will.
    sleep: Vec<Nth>,
    /// These have begun to leave. They take nothing any more, and still have their places.
    leaving: Vec<Nth>,
    walks: Vec<Walk>,
    dice: Dice,
}
impl Crowd {
    const KINDS: [Signal; 4] = [
        Signal::SIGUSR1,
        Signal::SIGUSR2,
        Signal::SIGCONT,
        Signal::SIGTSTP,
    ];
    const LOOKS: usize = 3;
    fn some(&mut self) -> SignalSet {
        let bits = self.dice.below(16);
        let has = |n: &usize| bits >> n & 1 != 0;
        (0..4).filter(has).map(|n| Self::KINDS[n]).collect()
    }
    fn keeps(&mut self, walk: Walk) {
        if !walk.is_over() {
            self.walks.push(walk)
        }
    }
    fn passes_on(&mut self, at: &mut At<'_, Top>, not: Nth, signals: SignalSet) {
        let budget = &mut Budget::with(Self::LOOKS);
        let walk = self.it.begins_to_pass_on(at, not, signals, budget);
        self.keeps(walk)
    }
    fn sends(&mut self, at: &mut At<'_, Top>) {
        let to = [To::Many, To::Process][self.dice.below(2)];
        let what = Message::of_process_1(Self::KINDS[self.dice.below(4)], to);
        let sent = self.it.is_sent_by_1(at, what, &mut Budget::with(Self::LOOKS));
        self.keeps(sent)
    }
    fn holds_back(&mut self, at: &mut At<'_, Top>, who: Nth) {
        let these = self.some();
        self.changes_mask(at, who, these)
    }
    fn changes_mask(&mut self, at: &mut At<'_, Top>, who: Nth, these: SignalSet) {
        let orphan = self.it.all.with(at, |all, at| {
            let (looks, orphan) = all.holds_back(who, these);
            if looks {
                all.one(who).hears(at)
            }
            orphan
        });
        self.passes_on(at, who, orphan)
    }
    /// It makes another thread, unless it sleeps.
    fn makes_one(&mut self, at: &mut At<'_, Top>, who: Nth) {
        if !self.sleep.contains(&who) {
            let held_back = (self.it.all).with(at, |all, _| all.one(who).held_back);
            self.live.push(self.it.adds_an_entry(at, held_back))
        }
    }
    fn leaves(&mut self, at: &mut At<'_, Top>, who: Nth) {
        if self.live.len() > 1 {
            self.live.retain(|one| *one != who);
            let (walk, counts) = (self.it).begins_to_leave(at, who, &mut Budget::with(Self::LOOKS));
            assert!(counts.is_ok(), "nobody has to stand");
            self.keeps(walk);
            self.leaving.push(who)
        }
    }
    fn has_gone(&mut self, at: &mut At<'_, Top>, who: Nth) {
        self.leaving.retain(|one| *one != who);
        (self.it).thread_goes(&mut at.lend::<Drain>(), who, Numbered::ByItself)
    }
    /// The last one that has begun to leave. `each_order_of_leaving_misses_nobody` has the others.
    fn one_has_gone(&mut self, at: &mut At<'_, Top>) {
        if let Some(&who) = self.leaving.last() {
            self.has_gone(at, who)
        }
    }
    /// execve(2): all others leave, and the walks that have begun by then go on. The new program has handlers of its own at once.
    fn begins_a_program(&mut self, at: &mut At<'_, Top>, who: Nth) {
        if self.sleep.contains(&who) {
            return;
        }
        for other in self.live.clone() {
            if other != who {
                self.leaves(at, other)
            }
        }
        while !self.leaving.is_empty() {
            self.one_has_gone(at)
        }
        self.it.begin_again(at, who, ThreadName::new(&[]));
        for signal in Self::KINDS {
            self.it.wants(at, signal, catches());
        }
    }
    fn sleeps_or_wakes(&mut self, at: &mut At<'_, Top>, who: Nth) {
        if !self.sleep.contains(&who) {
            return self.sleep.push(who);
        }
        self.sleep.retain(|one| *one != who);
        self.it.all.with(at, |all, at| {
            let shared = all.for_process;
            let one = all.one_mut(who);
            one.can_take = CanTake::Any;
            if one.has_any(shared) {
                one.hears(at)
            }
        })
    }
    /// If it was told of something, it takes that now, or it sleeps and somebody else has to.
    fn looks(&mut self, at: &mut At<'_, Top>, who: Nth) {
        let sleeps = self.sleep.contains(&who);
        let orphan = self.it.all.with(at, |all, _| {
            let one = all.one_mut(who);
            if !one.is_told.take() {
                return SignalSet::EMPTY;
            }
            if sleeps {
                return all.sleeps_deeper(who).1;
            }
            while let Next::Runs(_) = all.takes(who).0 {}
            SignalSet::EMPTY
        });
        self.passes_on(at, who, orphan)
    }
    fn a_walk_goes_on(&mut self, at: &mut At<'_, Top>) {
        if self.walks.is_empty() {
            return;
        }
        let n = self.dice.below(self.walks.len());
        self.this_walk_goes_on(at, n)
    }
    fn this_walk_goes_on(&mut self, at: &mut At<'_, Top>, n: usize) {
        let walk = self.walks.remove(n);
        let budget = &mut Budget::with(Self::LOOKS);
        let walk = self.it.goes_on(at, None, walk, budget);
        self.keeps(walk)
    }
    fn does_something(&mut self, at: &mut At<'_, Top>) {
        let n = self.dice.below(self.live.len());
        let who = self.live[n];
        match self.dice.below(14) {
            0 | 1 => self.sends(at),
            2 | 3 => self.holds_back(at, who),
            4 => self.makes_one(at, who),
            5 => self.leaves(at, who),
            6 => self.sleeps_or_wakes(at, who),
            7 | 8 => self.looks(at, who),
            9 => self.one_has_gone(at),
            10 if self.dice.below(4) == 0 => self.begins_a_program(at, who),
            _ => self.a_walk_goes_on(at),
        }
    }
    /// Every walk comes to its end, and whoever was told of something looks.
    fn gets_quiet(&mut self, at: &mut At<'_, Top>) {
        for _ in 0..10_000 {
            let told = self.it.all.with(at, |all, _| {
                let is_told = |who: &&Nth| all.one(**who).is_told.get();
                self.live.iter().find(is_told).copied()
            });
            match told {
                Some(who) if self.walks.is_empty() || self.dice.below(2) == 0 => self.looks(at, who),
                None if self.walks.is_empty() => return,
                Some(_) | None => self.a_walk_goes_on(at),
            }
        }
        panic!("it never gets quiet")
    }
    /// **The law:** each signal that waits for the process, and that some thread would take now, has a thread that is told and hasn't looked yet,
    /// or a walk that will find one. It holds after each hold, and not only once all is quiet. This is a signal that breaks it, and who would
    /// take it.
    fn breaks_the_law(&self, at: &mut At<'_, Top>) -> Option<(Signal, Nth)> {
        self.it.all.with(at, |all, _| {
            let is_open = |who: Nth, signal| !all.one(who).held_back.has(signal);
            let would_take =
                |who: Nth, signal| all.one(who).can_take == CanTake::Any && is_open(who, signal);
            // If it sleeps by the time that it looks, it passes on what it doesn't hold back.
            let answers = |who: Nth, signal| all.one(who).is_told.get() && is_open(who, signal);
            let finds = |walk: &Walk, signal| {
                let (ahead, not) = match walk.stage {
                    Stage::Goes(Phase::Looks {
                        ahead, signal: its, ..
                    }) if its == signal => (ahead, None),
                    Stage::Goes(Phase::PassesOn {
                        ahead,
                        signals,
                        not,
                    }) if signals.has(signal) => (ahead, Some(not)),
                    Stage::Asks(_) | Stage::Goes(_) => return false,
                };
                let is_ahead = |who: &Nth| ahead.next <= *who && *who <= ahead.last;
                let mut its = self.live.iter().copied().filter(is_ahead);
                its.any(|who| Some(who) != not && would_take(who, signal))
            };
            Self::KINDS.into_iter().find_map(|signal| {
                if !all.for_process.has(signal) {
                    return None;
                }
                let who = (self.live.iter().copied()).find(|who| would_take(*who, signal))?;
                let is_kept = self.live.iter().any(|who| answers(*who, signal))
                    || self.walks.iter().any(|walk| finds(walk, signal));
                (!is_kept).then_some((signal, who))
            })
        })
    }
    /// Somebody could take this, and nobody has told it.
    fn missed(&self, at: &mut At<'_, Top>) -> Option<(Nth, SignalSet)> {
        self.it.all.with(at, |all, _| {
            let misses = |who: &Nth| {
                let one = all.one(*who);
                let could = all.for_process.without(one.held_back);
                (one.can_take == CanTake::Any && !could.is_empty()).then_some((*who, could))
            };
            self.live.iter().find_map(misses)
        })
    }
}
/// Signals come to a process while its threads come, leave, hold other signals back, sleep, wake and take what they were told of. Up to a
/// dozen walks are under way at once, and each has a small hold whenever chance says so. The law of 5.3 is looked at after each of these.
/// The same seed gives the same orders each time. Once all is quiet, nobody who could take a signal has one that waits for the process.
#[test]
fn walks_that_take_turns_miss_nobody() {
    alone("signal::state::tests::walks_that_take_turns_miss_nobody", || {
        Fake::run(SETUP, |_, at, _| {
            let (mut dice, mut most) = (Dice(0x9e37_79b9_7f4a_7c15), 0);
            for round in 0..ROUNDS {
                let it = with_threads(at, 7, SignalSet::EMPTY);
                for signal in Crowd::KINDS {
                    it.wants(at, signal, catches());
                }
                let live = (1..=7).map(nth).collect();
                let (sleep, leaving, walks) = (Vec::new(), Vec::new(), Vec::new());
                let mut all = Crowd { it, live, sleep, leaving, walks, dice };
                for who in 1..=7 {
                    all.holds_back(at, nth(who))
                }
                for step in 0..40 {
                    all.does_something(at);
                    let broken = all.breaks_the_law(at);
                    assert_eq!(broken, None, "a signal waits, and nobody will hear of it, in round {round} at step {step}");
                    most = most.max(all.walks.len())
                }
                all.gets_quiet(at);
                let missed = all.missed(at);
                let Crowd { it, dice: rest, .. } = all;
                dice = rest;
                drop(it);
                own_errands(&mut at.lend());
                assert_eq!(missed, None, "somebody could take a signal, and never hears of it, in round {round}")
            }
            assert!(most > 4, "only {most} walks at once")
        });
    })
}
const ROUNDS: u32 = 2_000;
/// Three threads begin to leave, one after the other, and each was told of a signal or could be. Then they go: the last one first, an earlier
/// one first, or the one in the middle. Their walks are still under way. This tries each number of holds before each of them begins to leave,
/// and before the first one goes. The one thread that takes the signal is behind them all, or before them all and lets it through only then. The law holds after each hold, and
/// whoever hasn't gone still has its place.
#[test]
fn each_order_of_leaving_misses_nobody() {
    const THREADS: u64 = 12;
    const LEAVE: [u64; 3] = [3, 6, 9];
    let signal = Signal::SIGUSR1;
    alone("signal::state::tests::each_order_of_leaving_misses_nobody", || {
        Fake::run(SETUP, |_, at, _| {
            let (mut met, mut told, mut untold) = (0, 0, 0);
            for (order, goes) in [
                ("the last one goes first", [9, 6, 3]),
                ("an earlier one goes first", [3, 6, 9]),
                ("the middle one goes first", [6, 3, 9]),
            ] {
                let moments = (0..=4).flat_map(|early| (0..=12).map(move |holds| (early, holds)));
                for (takes, (early, holds)) in [THREADS, 1].into_iter().flat_map(|takes| moments.clone().map(move |both| (takes, both))) {
                    let it = with_threads(at, THREADS, signal.into());
                    it.wants(at, signal, catches());
                    let live = (1..=THREADS).map(nth).collect();
                    let (sleep, leaving, walks) = (Vec::new(), Vec::new(), Vec::new());
                    let mut all = Crowd { it, live, sleep, leaving, walks, dice: Dice(1) };
                    let looks = |all: &Crowd, at: &mut At<'_, Top>, then: &str| {
                        let broken = all.breaks_the_law(at);
                        assert_eq!(broken, None, "{order}: a signal waits, and nobody will hear of it, once {then}. {takes} takes it, after {early} and {holds} holds");
                        let there = all.it.all.with(at, |all, _| (1..=THREADS).filter(|n| all.each.get(&nth(*n)).is_some()).collect::<Vec<_>>());
                        let mut want: Vec<_> = all.live.iter().chain(&all.leaving).copied().collect();
                        want.sort();
                        assert_eq!(there.into_iter().map(nth).collect::<Vec<_>>(), want, "{order}: who has a place, once {then}")
                    };
                    for who in LEAVE.into_iter().chain((takes == THREADS).then_some(THREADS)) {
                        all.changes_mask(at, nth(who), SignalSet::EMPTY)
                    }
                    let message = Message::of_process_1(signal, To::Process);
                    let sent = all.it.is_sent_by_1(at, message, &mut Budget::with(Crowd::LOOKS));
                    all.keeps(sent);
                    looks(&all, at, "it is sent");
                    let a_hold = |all: &mut Crowd, at: &mut At<'_, Top>| {
                        if !all.walks.is_empty() {
                            all.this_walk_goes_on(at, 0);
                            looks(all, at, "a walk has gone on")
                        }
                    };
                    for who in LEAVE {
                        for _ in 0..early {
                            a_hold(&mut all, at)
                        }
                        if (all.it.all).with(at, |all, _| all.one(nth(who)).is_told.get()) {
                            told += 1
                        } else {
                            untold += 1
                        }
                        all.leaves(at, nth(who));
                        looks(&all, at, "one begins to leave")
                    }
                    for _ in 0..holds {
                        a_hold(&mut all, at)
                    }
                    met += all.walks.len();
                    if takes == 1 {
                        all.changes_mask(at, nth(1), SignalSet::EMPTY);
                        looks(&all, at, "it's let through")
                    }
                    for who in goes {
                        all.has_gone(at, nth(who));
                        looks(&all, at, "one has gone");
                        a_hold(&mut all, at)
                    }
                    all.gets_quiet(at);
                    let missed = all.missed(at);
                    drop(all);
                    own_errands(&mut at.lend());
                    assert_eq!(missed, None, "{order}: nobody took the signal")
                }
            }
            assert!(met > 0 && told > 0 && untold > 0, "{met} walks were under way as somebody went, {told} who left were told, and {untold} weren't")
        });
    })
}
/// SIGCONT or a stop signal is on its way through a process, and the last thread, which it hasn't reached yet, makes another one. The walk
/// doesn't go to that one. Then its maker is gone for the signal: it leaves, holds it back or sleeps. This tries every moment for both.
/// In the end everybody else leaves too. The new thread has heard of the signal, and what the signal takes back doesn't wait for it.
///
/// Or the opposite signal comes for the new thread alone, at the same moment. That one is newer, so only that one waits.
#[test]
fn a_thread_made_beside_a_walk_misses_nothing() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Then {
        Leaves,
        HoldsItBack,
        Sleeps,
        TheOppositeComes,
    }
    const THREADS: u64 = 7;
    const STOP: Signal = Signal::SIGTSTP;
    const CONT: Signal = Signal::SIGCONT;
    alone("signal::state::tests::a_thread_made_beside_a_walk_misses_nothing", || {
        Fake::run(SETUP, |_, at, _| {
            let mut meetings = 0;
            for (signal, opposite) in [(CONT, STOP), (STOP, CONT)] {
                for then in [Then::Leaves, Then::HoldsItBack, Then::Sleeps, Then::TheOppositeComes] {
                    for (made, gone) in (0..6).flat_map(|made| (made..6).map(move |gone| (made, gone))) {
                        let both = SignalSet::from(signal).with(opposite.into());
                        let it = with_threads(at, THREADS, both);
                        it.wants(at, STOP, catches());
                        it.wants(at, CONT, catches());
                        // Each has one that the signal takes back.
                        for n in 1..=THREADS {
                            let walk = it.is_sent_one(at, opposite, To::Thread(nth(n)));
                            assert!(walk.is_over(), "this few threads take one hold")
                        }
                        let maker = nth(THREADS);
                        it.holds_back_only(at, maker, opposite.into());
                        let live = (1..=THREADS).map(nth).collect();
                        let (sleep, leaving, walks) = (Vec::new(), Vec::new(), Vec::new());
                        let mut all = Crowd { it, live, sleep, leaving, walks, dice: Dice(1) };
                        let small = &mut Budget::with(Crowd::LOOKS);
                        let walk = all.it.is_sent_by_1(at, Message::of_process_1(signal, To::Process), small);
                        all.keeps(walk);
                        let mut new = None;
                        for hold in 0..6 {
                            if hold == made {
                                meetings += usize::from(!all.walks.is_empty());
                                all.makes_one(at, maker);
                                new = all.live.last().copied()
                            }
                            if hold == gone {
                                match then {
                                    Then::Leaves => {
                                        all.leaves(at, maker);
                                        all.one_has_gone(at)
                                    }
                                    Then::HoldsItBack => all.changes_mask(at, maker, both),
                                    Then::Sleeps => all.sleep.push(maker),
                                    Then::TheOppositeComes => {
                                        let to = To::Thread(new.expect("it's there"));
                                        let small = &mut Budget::with(Crowd::LOOKS);
                                        let walk = all.it.is_sent_by_1(at, Message::of_process_1(opposite, to), small);
                                        all.keeps(walk)
                                    }
                                }
                            }
                            all.a_walk_goes_on(at);
                            // If it sleeps and was told, it finds that it can't take the signal.
                            if all.sleep.contains(&maker) {
                                all.looks(at, maker)
                            }
                        }
                        while !all.walks.is_empty() {
                            all.a_walk_goes_on(at)
                        }
                        let new = new.expect("it's there");
                        // Before the others leave, because whoever does passes on what it could have taken.
                        let is_told = (all.it.all).with(at, |all, _| all.one(new).is_told.get());
                        for one in all.live.clone() {
                            if one != new {
                                all.leaves(at, one);
                                all.one_has_gone(at)
                            }
                        }
                        let (for_process, for_it) = (all.it.all)
                            .with(at, |all, _| (all.for_process, all.one(new).for_thread));
                        assert!(all.walks.is_empty(), "nobody has anything to pass on");
                        let Crowd { it, .. } = all;
                        drop(it);
                        own_errands(&mut at.lend());
                        let wants = match then {
                            Then::TheOppositeComes => (SignalSet::EMPTY, opposite.into()),
                            Then::Leaves | Then::HoldsItBack | Then::Sleeps => {
                                (signal.into(), SignalSet::EMPTY)
                            }
                        };
                        let when = "made and gone after so many holds";
                        assert_eq!(
                            (for_process, for_it),
                            wants,
                            "what waits for a new thread behind {signal:?}, {then:?}, {when}: {made}, {gone}"
                        );
                        assert!(
                            is_told || then == Then::TheOppositeComes,
                            "a new thread never hears of {signal:?}, {then:?}, {when}: {made}, {gone}"
                        )
                    }
                }
            }
            assert!(meetings > 40, "only {meetings} were made beside a walk")
        });
    })
}
