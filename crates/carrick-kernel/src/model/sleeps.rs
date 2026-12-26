//! A child's end beside its parent's sleep, if that one has a handler for SIGCHLD: a sleep until any handler, as a shell waits for its
//! children, and a wait for the child itself. As in `exits.rs`, only the part of the exit in which the family hears of it goes beside.
use super::{
    exits::{all_but_leave, at_once, has_ended, holds_back, leaves_beside, runs, usual},
    family::{Its, leaves, leaves_with},
    linux_family::{Got, Wants},
    machine::join_all,
    platform::{Loom, whole},
    signal::{Next, TakenInfo, Then, WaitSignal, until_a_signal},
};
use crate::Cx;
use carrick_linux_abi::{
    ChildNews, Pid, SigAction, Signal, SignalSet, Tid, Uid, WaitOptions, Whom,
};
use carrick_sync::{Ended, wait_any};

scenarios! {
    a_child_ends_beside_a_sleep = a_sleep_until_a_handler::<ONE>, Some(3), Some(3);
    a_child_ends_beside_its_wait = a_wait_with_a_handler::<ONE>, Some(3), Some(3);
}

type Cpu<'a, 'b, const ONE: bool> = &'a mut Cx<'b, Loom<ONE>>;
const CHILD: Pid = Pid::new(2).expect("a number");

/// A handler without any flags, so it wants no call to be made again.
fn has_a_handler<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
    let new = SigAction {
        handler: 0x1000.into(),
        ..SigAction::NONE
    };
    (its.member().signals).wants(&mut cx.at, Signal::SIGCHLD, new);
}
/// What a call does that a signal has woken: `waits` in `signal.rs`.
fn takes_its_signal<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) -> WaitSignal {
    cx.me.word().take_attention();
    let (process, thread) = (cx.process().clone(), cx.thread().clone());
    (its.member().signals).takes_for_wait(
        &mut cx.at,
        Tid::first_of(its.member().pid()),
        &process,
        &thread,
    )
}
/// What the thread takes on its way out has to be the handler for this child's end. It begins, and then holds its own signal back.
fn the_handler_begins<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) -> SignalSet {
    let (process, signals) = (cx.process().clone(), &its.member().signals);
    let tid = Tid::first_of(its.member().pid());
    let Next::Runs(taken) = signals.takes(&mut cx.at, tid, &process) else {
        panic!("a handler was to run, and its signal is gone")
    };
    let Got::Child(_, how) = has_ended(CHILD.get()) else {
        unreachable!()
    };
    let news = TakenInfo::Child(ChildNews::new(CHILD, Uid(0), how));
    assert_eq!(
        (taken.signal, taken.info),
        (Signal::SIGCHLD, news),
        "what it hears"
    );
    let mask = signals.frame_mask(&mut cx.at, tid);
    signals.apply_handler_mask(&mut cx.at, tid, taken.signal, &taken.action);
    mask
}
fn waits<const ONE: bool>(
    cx: Cpu<'_, '_, ONE>,
    its: &Its<Loom<ONE>>,
    how: WaitOptions,
) -> Result<Got, Ended> {
    let whom = Whom::One(CHILD);
    its.member().waits(&mut cx.at, &cx.me, Wants { whom, how })
}
/// Process 1 holds SIGCHLD back and sleeps as `rt_sigsuspend` does, which lets it through. Its child ends before that, in the middle of it, or
/// once it sleeps. Each time the handler runs, and the child is there for whoever asks behind it.
fn a_sleep_until_a_handler<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        has_a_handler(cx, its);
        holds_back(cx, its, Signal::SIGCHLD);
        its.forks(cx, |cx, _| leaves_with(cx, CHILD.get()));
        let [child] = all_but_leave::<ONE>().try_into().ok().expect("one child");
        let rest = leaves_beside::<ONE>(child);
        let thread = cx.thread().clone();
        let sleeps = (its.member().signals).suspends(
            &mut cx.at,
            Tid::first_of(its.member().pid()),
            SignalSet::EMPTY,
            &thread,
        );
        assert!(sleeps.is_ok(), "nobody else sleeps like that");
        let slept = wait_any(&mut cx.at, &cx.me, &[], until_a_signal());
        assert!(
            matches!(slept, Err(Ended::Attention(_))),
            "what ends a sleep"
        );
        let taken = takes_its_signal(cx, its);
        assert_eq!(taken, WaitSignal::Runs(Then::Interrupted), "what it takes");
        let mask = the_handler_begins(cx, its);
        assert_eq!(mask, Signal::SIGCHLD.into(), "what it held back before");
        let got = waits(cx, its, at_once()).expect("it doesn't sleep");
        assert_eq!(got, has_ended(CHILD.get()), "behind the handler");
        join_all::<ONE>();
        drop((rest, thread));
        leaves(cx, its)
    })
}
/// Process 1 sleeps in `wait4`, and its handler's flags say EINTR. But the child is there before its signal, so the call gets the child, and the
/// handler runs behind it.
fn a_wait_with_a_handler<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        has_a_handler(cx, its);
        its.forks(cx, |cx, _| leaves_with(cx, CHILD.get()));
        let [child] = all_but_leave::<ONE>().try_into().ok().expect("one child");
        let rest = leaves_beside::<ONE>(child);
        // It looks once more before it takes the signal, as `waits` in `signal.rs` does.
        let got = waits(cx, its, usual()).or_else(|_| waits(cx, its, usual()));
        let cut = got.is_err() && takes_its_signal(cx, its) != WaitSignal::Nothing;
        assert!(!cut, "a child's own signal has cut the wait for it short");
        assert_eq!(got.ok(), Some(has_ended(CHILD.get())), "whom it hears of");
        join_all::<ONE>();
        cx.me.word().take_attention();
        assert_eq!(the_handler_begins(cx, its), SignalSet::EMPTY);
        drop(rest);
        leaves(cx, its)
    })
}
