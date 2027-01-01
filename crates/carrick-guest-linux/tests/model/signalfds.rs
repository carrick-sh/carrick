//! A thread sleeps at a signalfd until a signal of its set comes (`SLICE5.md` 5.9).
//!
//! **It runs the library's own code:** `news.rs`, and `signal/state.rs`, which counts there. Whoever reads does as `signalfd.rs`: it looks, sleeps if
//! nothing of the set waits, and looks again. The real kernel is around it. Somebody else sends, sets another set or takes, on another CPU.
use super::{
    family::{Its, holds_back, leaves, runs},
    linux_family::Member,
    machine::{beside, join_all},
    news::{News, Watches},
    platform::{Loom, top, whole},
    signal::{ItsTimer, Nth, To},
    wrong,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Pid, Signal, SignalSet, Whom};
use carrick_mem::{Pool, Ref};
use carrick_sync::Until;
use std::{cell::Cell, rc::Rc};

carrick_kernel::scenarios! {
    a_signal_beside_a_reader = a_signal_beside_a_reader::<SHIPS>, Some(3);
    another_set_beside_a_reader = another_set_beside_a_reader::<SHIPS>, Some(3);
    a_signal_behind_another_set = a_signal_behind_another_set::<SHIPS>, Some(3);
    somebody_else_takes_it = somebody_else_takes_it::<SHIPS>, Some(2);
}
const ONE: Signal = Signal::SIGUSR1;
const OTHER: Signal = Signal::SIGUSR2;
type Set<const SHIPS: bool> = Rc<Watches<Loom<SHIPS>>>;

/// It takes one of the set, and sleeps until there is one.
fn reads<const SHIPS: bool>(
    cx: &mut Cx<'_, Loom<SHIPS>>,
    its: &Its<Loom<SHIPS>>,
    watches: &Set<SHIPS>,
) -> Signal {
    let signals = &its.member().signals;
    let pool = Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
    let news = match signals.news(&mut cx.at) {
        Some(news) => news,
        None => {
            let new = Ref::new(&mut cx.at, pool, News::new()).expect("there is memory");
            signals.has_news(&mut cx.at, new)
        }
    };
    let kernel = cx.kernel();
    let timer = ItsTimer {
        kernel,
        member: its.member(),
    };
    loop {
        let (got, before) = news.looks(&mut cx.at, |at| {
            signals.takes_one_of(at, Nth::FIRST, watches, &timer)
        });
        if let Some((signal, _)) = got {
            return signal;
        }
        let slept = news.sleeps(&mut cx.at, &cx.me, before, Until::default());
        assert!(slept.is_ok(), "nobody ends it")
    }
}
fn sends<const SHIPS: bool>(member: &Member<Loom<SHIPS>>, signal: Signal) {
    let sent = member.send_to(&mut top(), Whom::One(Pid::FIRST), Some(signal), To::Process);
    assert_eq!(sent, Ok(true), "the process is there all the time")
}
/// Two signals come one after the other, and only the second is in the set. The first one wakes the reader, or not. The second one it gets.
fn a_signal_beside_a_reader<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        holds_back(cx, its, ONE);
        holds_back(cx, its, OTHER);
        let member = its.member().clone();
        beside::<SHIPS>(move || {
            sends(&member, OTHER);
            sends(&member, ONE)
        });
        let watches = Rc::new(Watches::new(ONE.into()));
        assert_eq!(reads(cx, its, &watches), ONE, "what is in the set");
        join_all::<SHIPS>();
        let waits = its.member().signals.first_waits_for(&mut cx.at);
        assert_eq!(waits, SignalSet::from(OTHER), "what isn't in the set");
        leaves(cx, its)
    })
}
/// A signal waits, and isn't in the set. Then somebody sets one that has it.
fn another_set_beside_a_reader<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        holds_back(cx, its, ONE);
        sends(its.member(), ONE);
        let watches = Rc::new(Watches::new(OTHER.into()));
        let (member, sets) = (its.member().clone(), watches.clone());
        beside::<SHIPS>(move || {
            sets.change(&mut top(), ONE.into());
            if !wrong!(ANewSetTellsNobody) {
                member.signals.counts_a_new_set(&mut top())
            }
        });
        assert_eq!(reads(cx, its, &watches), ONE, "what waits all the time");
        join_all::<SHIPS>();
        leaves(cx, its)
    })
}
/// Somebody sets another set, and only then sends a signal that isn't in it. No read takes that one, however early it has begun.
fn a_signal_behind_another_set<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        holds_back(cx, its, ONE);
        holds_back(cx, its, OTHER);
        let watches = Rc::new(Watches::new(ONE.into()));
        let (member, sets) = (its.member().clone(), watches.clone());
        beside::<SHIPS>(move || {
            sets.change(&mut top(), OTHER.into());
            member.signals.counts_a_new_set(&mut top());
            sends(&member, ONE);
            sends(&member, OTHER)
        });
        let got = reads(cx, its, &watches);
        assert_eq!(got, OTHER, "what has come into the new set");
        join_all::<SHIPS>();
        let waits = its.member().signals.first_waits_for(&mut cx.at);
        assert_eq!(waits, SignalSet::from(ONE), "what nobody watches for");
        leaves(cx, its)
    })
}
/// Somebody else takes a signal just as the reader wakes for it. Then that one sleeps on, and gets the next. No signal is read twice.
fn somebody_else_takes_it<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        holds_back(cx, its, ONE);
        let took = Rc::new(Cell::new(false));
        let (member, takes) = (its.member().clone(), took.clone());
        let kernel = cx.kernel();
        beside::<SHIPS>(move || {
            sends(&member, ONE);
            let timer = ItsTimer {
                kernel,
                member: &member,
            };
            let set = Watches::new(ONE.into());
            let its = (member.signals).takes_one_of(&mut top(), Nth::FIRST, &set, &timer);
            if its.is_some() {
                takes.set(true);
                sends(&member, ONE)
            }
        });
        let watches = Rc::new(Watches::new(ONE.into()));
        assert_eq!(reads(cx, its, &watches), ONE, "one of the two");
        join_all::<SHIPS>();
        let left = its.member().signals.first_waits_for(&mut cx.at);
        assert_eq!(left, SignalSet::EMPTY, "each is read once");
        leaves(cx, its)
    })
}
