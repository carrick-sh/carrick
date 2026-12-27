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
    let owner = it.owner();
    it.all.with(at, |all, at| {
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
                let _ = all.wants_first(owner, step.signal(), new);
                Now::Nothing
            }
            'k' => {
                let walk = Walk::deliver(it, step.signal(), To::Process);
                all.step_walk(at, owner, walk, &mut budget).0
            }
            't' => {
                let walk = Walk::deliver(it, step.signal(), To::Thread(Tid::FIRST));
                all.step_walk(at, owner, walk, &mut budget).0
            }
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
                        .map(|(child, mask, since)| {
                            let place = Vacant::new(at).expect("memory");
                            child.seed_first(at, place, Tid::FIRST, mask);
                            (child, since)
                        })
                };
                let hold = |at: &mut At<'_, Top>, how: MaskChange| {
                    it.all.with(at, |all, _| {
                        let one = all.one_mut(Tid::FIRST);
                        one.held_back = how.of(one.held_back, IT.into());
                    })
                };
                let gets = |at: &mut At<'_, Top>| {
                    let owner = it.owner();
                    it.all.with(at, |all, at| {
                        let mut budget = Budget::ONE_HOLD;
                        let walk = Walk::deliver(&it, IT, to);
                        let (now, _) = all.step_walk(at, owner, walk, &mut budget);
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
                let (child, mask, _) = child.expect("process 1 has none to take");
                let place = Vacant::new(at).expect("memory");
                child.seed_first(at, place, Tid::FIRST, mask);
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
                let owner = first.owner();
                first.all.with(at, |all, at| {
                    let mut budget = Budget::ONE_HOLD;
                    all.child_has_ended_portion(at, owner, None, &mut budget)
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
/// With 200 threads in one process, process-wide delivery, `pass_on_signals`, and `SIG_IGN` `for_thread` clearing
/// all run in 64-thread portions so no single `SignalsL` hold approaches the 6,000-step limit.
/// No mistake: bounds spinlock hold length under 64-thread portioning on OneEach.
#[test]
fn portioned_delivery_keeps_holds_short() {
    const THREADS: u32 = 200;
    const LIMIT: u64 = 2_000;
    alone("signal::state::tests::portioned_delivery_keeps_holds_short", || {
        Fake::run(SETUP, |_, at, _| {
            let it = OfProcess::<Fake>::new(at, Whose::Another, Tid::FIRST).expect("memory");
            let usr1 = Signal::SIGUSR1;
            let usr2 = Signal::SIGUSR2;
            it.wants(
                at,
                usr1,
                SigAction {
                    handler: 0x1000.into(),
                    ..SigAction::NONE
                },
            );
            // Block usr1 and usr2 on thread 1, then add 199 more threads; only the last thread (TID 200) unblocks usr1.
            it.all.with(at, |all, _| {
                let one = all.one_mut(Tid::FIRST);
                one.held_back = SignalSet::from(usr1).with(usr2.into());
            });
            for n in 2..=THREADS {
                let tid = Tid::new(n).expect("a tid");
                let place = Vacant::new(at).expect("memory");
                let mask = if n == THREADS {
                    SignalSet::from(usr2)
                } else {
                    SignalSet::from(usr1).with(usr2.into())
                };
                it.all.with(at, |all, _| {
                    let mut one = OfOne::empty(mask, None);
                    one.for_thread = usr2.into();
                    all.each.insert(place, tid, one);
                });
            }
            // 1. Portioned process-wide delivery of SIGUSR1 across 200 threads.
            let owner = it.owner();
            let (portions, steps) = Fake::longest_hold(|| {
                let mut walk = Walk::deliver(&it, usr1, To::Process);
                let mut portions = 0u32;
                loop {
                    portions += 1;
                    let more = it.all.with(at, |all, at| {
                        let mut budget = Budget::ONE_HOLD;
                        all.step_walk(at, owner, walk, &mut budget).1
                    });
                    match more {
                        Some(next) => walk = next,
                        None => break portions,
                    }
                }
            });
            assert_eq!(portions, 4, "200 threads take 4 portions of 64");
            assert!(
                steps < LIMIT,
                "portioned delivery hold took {steps} steps (limit {LIMIT})"
            );
            // 2. Portioned pass_on_signals across 200 threads.
            let ((), pass_steps) = Fake::longest_hold(|| {
                it.pass_on_signals(at, Tid::FIRST, usr1.into());
            });
            assert!(
                pass_steps < LIMIT,
                "pass_on_signals hold took {pass_steps} steps (limit {LIMIT})"
            );
            // 3. Portioned SIG_IGN clearing of for_thread across all 200 threads (N9).
            let (_, clear_steps) = Fake::longest_hold(|| {
                it.wants(
                    at,
                    usr2,
                    SigAction {
                        handler: SigAction::IGNORE,
                        ..SigAction::NONE
                    },
                )
            });
            assert!(
                clear_steps < LIMIT,
                "SIG_IGN for_thread clear hold took {clear_steps} steps (limit {LIMIT})"
            );
            for n in 2..=THREADS {
                let tid = Tid::new(n).expect("a tid");
                assert!(
                    !it.waiting(at, tid).has(usr2),
                    "SIG_IGN cleared SIGUSR2 from thread {n}"
                );
            }
            drop(it);
            own_errands(&mut at.lend())
        });
    })
}

/// SIG_IGN is still clearing the threads behind the 64th, and another thread sets a handler and sends one.
#[test]
fn a_signal_after_a_later_handler_stays() {
    alone(
        "signal::state::tests::a_signal_after_a_later_handler_stays",
        || {
            Fake::run(SETUP, |_, at, _| {
                let it = OfProcess::<Fake>::new(at, Whose::Another, Tid::FIRST).expect("memory");
                let owner = it.owner();
                let usr2 = Signal::SIGUSR2;
                for n in 2..=70 {
                    it.adds_an_entry(at, Tid::new(n).expect("a tid"), usr2.into());
                }
                let last = Tid::new(70).expect("a tid");
                let ignores = SigAction {
                    handler: SigAction::IGNORE,
                    ..SigAction::NONE
                };
                let catches = SigAction {
                    handler: 0x1000.into(),
                    ..SigAction::NONE
                };
                // Thread 1: the first hold of `wants`.
                let (_, more) = it
                    .all
                    .with(at, |all, _| all.wants_first(owner, usr2, ignores));
                // Thread 2: sigaction, which already sees SIG_IGN, and then tgkill.
                assert_eq!(it.wants(at, usr2, catches).handler, SigAction::IGNORE);
                it.all.with(at, |all, at| {
                    let mut budget = Budget::ONE_HOLD;
                    let walk = Walk::deliver(&it, usr2, To::Thread(last));
                    let _ = all.step_walk(at, owner, walk, &mut budget);
                });
                assert!(it.waiting(at, last).has(usr2));
                // Thread 1: the rest of `wants`.
                it.finish_local_walk(at, more);
                let has = it.waiting(at, last).has(usr2);
                drop(it);
                own_errands(&mut at.lend());
                assert!(has, "a signal sent after the handler was set is gone");
            });
        },
    )
}

/// SIGCONT is still clearing stop signals behind the 64th thread when a new stop signal arrives for thread 70.
/// The stale SIGCONT walk stops on its next hold instead of deleting the newer stop signal.
#[test]
fn a_stop_after_sigcont_stays() {
    alone("signal::state::tests::a_stop_after_sigcont_stays", || {
        Fake::run(SETUP, |_, at, _| {
            let it = OfProcess::<Fake>::new(at, Whose::Another, Tid::FIRST).expect("memory");
            let owner = it.owner();
            let stop = Signal::SIGTSTP;
            for n in 2..=70 {
                it.adds_an_entry(at, Tid::new(n).expect("a tid"), stop.into());
            }
            let last = Tid::new(70).expect("a tid");
            // Thread 1: first hold of SIGCONT, pauses after 64 threads of clearing stop signals.
            let more = it.all.with(at, |all, at| {
                let mut budget = Budget::ONE_HOLD;
                let walk = Walk::deliver(&it, Signal::SIGCONT, To::Process);
                all.step_walk(at, owner, walk, &mut budget).1
            });
            assert!(more.is_some(), "SIGCONT clearing spans more than 64 threads");
            // Thread 2: sends SIGTSTP to thread 70 (blocked), bumping stop_cont_epoch.
            let mut stop_walk = Some(Walk::deliver(&it, stop, To::Thread(last)));
            while let Some(walk) = stop_walk {
                stop_walk = it.all.with(at, |all, at| {
                    let mut budget = Budget::ONE_HOLD;
                    all.step_walk(at, owner, walk, &mut budget).1
                });
            }
            assert!(it.waiting(at, last).has(stop));
            // Thread 1: resumes its stale SIGCONT walk.
            it.finish_local_walk(at, more);
            let has = it.waiting(at, last).has(stop);
            drop(it);
            own_errands(&mut at.lend());
            assert!(has, "a stop sent after SIGCONT is gone");
        });
    })
}

/// SIGCONT clearing counts in the spinlock hold budget, so a single hold never runs away across processes.
#[test]
fn sigcont_stays_within_hold_budget() {
    const LIMIT: u64 = 2_000;
    alone(
        "signal::state::tests::sigcont_stays_within_hold_budget",
        || {
            Fake::run(SETUP, |_, at, _| {
                let it = OfProcess::<Fake>::new(at, Whose::Another, Tid::FIRST).expect("memory");
                let owner = it.owner();
                for n in 2..=64 {
                    it.adds_an_entry(at, Tid::new(n).expect("a tid"), SignalSet::EMPTY);
                }
                let (_, steps) = Fake::longest_hold(|| {
                    it.all.with(at, |all, at| {
                        let mut budget = Budget::ONE_HOLD;
                        for _ in 0..8 {
                            if budget.is_empty() {
                                break;
                            }
                            let walk = Walk::deliver(&it, Signal::SIGCONT, To::Many);
                            let _ = all.step_walk(at, owner, walk, &mut budget);
                        }
                    })
                });
                drop(it);
                own_errands(&mut at.lend());
                assert!(
                    steps < LIMIT,
                    "SIGCONT hold exceeded budget: {steps} steps (limit {LIMIT})"
                );
            });
        },
    )
}

/// When a child's end sends both orphan SIGCHLD and a custom exit signal past the first 64 blocked threads,
/// both unfinished walks are kept and finish.
#[test]
fn both_child_signals_continue_past_portion() {
    alone(
        "signal::state::tests::both_child_signals_continue_past_portion",
        || {
            Fake::run(SETUP, |_, at, _| {
                let it = OfProcess::<Fake>::new(at, Whose::Another, Tid::FIRST).expect("memory");
                let chld = Signal::SIGCHLD;
                let usr1 = Signal::SIGUSR1;
                let both = SignalSet::from(chld).with(usr1.into());
                it.wants(
                    at,
                    chld,
                    SigAction {
                        handler: 0x1000.into(),
                        ..SigAction::NONE
                    },
                );
                it.wants(
                    at,
                    usr1,
                    SigAction {
                        handler: 0x2000.into(),
                        ..SigAction::NONE
                    },
                );
                it.all.with(at, |all, _| {
                    all.one_mut(Tid::FIRST).held_back = both;
                });
                for n in 2..=70 {
                    let mask = if n == 70 { SignalSet::EMPTY } else { both };
                    it.adds_an_entry(at, Tid::new(n).expect("a tid"), mask);
                }
                let owner = it.owner();
                let mut walks: [Option<Walk>; 2] = [None, None];
                let mut slot = 0usize;
                it.all.with(at, |all, at| {
                    let mut rest = both;
                    while let Some(signal) = rest.lowest() {
                        rest = rest.without(signal.into());
                        let mut budget = Budget::ONE_HOLD;
                        let (_, more) = match signal {
                            Signal::SIGCHLD => {
                                all.child_has_ended_portion(at, owner, None, &mut budget)
                            }
                            _ => {
                                let walk = Walk::deliver(&it, signal, To::Process);
                                all.step_walk(at, owner, walk, &mut budget)
                            }
                        };
                        if let Some(w) = more {
                            let target = if wrong!(SecondChildSignalIsDropped) {
                                0
                            } else {
                                slot
                            };
                            walks[target] = Some(w);
                            slot += 1;
                        }
                    }
                });
                let both_kept = walks[0].is_some() && walks[1].is_some();
                drop(it);
                own_errands(&mut at.lend());
                assert!(both_kept, "both unfinished child signals continued");
            });
        },
    )
}

/// If a default-ignored SIGCHLD is queued in portion 1 and then dropped in portion 2 when an unblocked thread
/// is reached, `Signals::child` is cleared too so a later manual SIGCHLD does not carry stale child news.
/// No mistake: checks P2 cleanup of `Signals::child` in `decide_unblocked`.
#[test]
fn default_ignored_sigchld_clears_child_news_in_later_portion() {
    alone(
        "signal::state::tests::default_ignored_sigchld_clears_child_news_in_later_portion",
        || {
            Fake::run(SETUP, |_, at, _| {
                let it = OfProcess::<Fake>::new(at, Whose::Another, Tid::FIRST).expect("memory");
                let chld = Signal::SIGCHLD;
                let owner = it.owner();
                it.all.with(at, |all, _| {
                    all.one_mut(Tid::FIRST).held_back = chld.into();
                });
                for n in 2..=70 {
                    let mask = if n == 70 {
                        SignalSet::EMPTY
                    } else {
                        chld.into()
                    };
                    it.adds_an_entry(at, Tid::new(n).expect("a tid"), mask);
                }
                let news = ChildNews::new(Pid::FIRST, Uid(0), Status::Signalled(Signal::SIGTERM));
                let more = it.all.with(at, |all, at| {
                    let mut budget = Budget::ONE_HOLD;
                    all.child_has_ended_portion(at, owner, Some(news), &mut budget)
                        .1
                });
                assert!(more.is_some());
                it.finish_local_walk(at, more);
                let (has_chld, has_news) = it
                    .all
                    .with(at, |all, _| (all.for_process.has(chld), all.child.is_some()));
                drop(it);
                own_errands(&mut at.lend());
                assert!(!has_chld, "default-ignored SIGCHLD was dropped in portion 2");
                assert!(!has_news, "child news was cleared when SIGCHLD was dropped");
            });
        },
    )
}
