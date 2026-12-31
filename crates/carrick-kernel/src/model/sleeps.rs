//! A child's end beside its parent's sleep, if that one has a handler for SIGCHLD: a sleep until any handler, as a shell waits for its
//! children, and a wait for the child itself. As in `exits.rs`, only the part of the exit in which the family hears of it goes beside.
use super::{
    exits::{at_once, has_ended, leaves_beside},
    family::{Its, all_but_leave, holds_back, leaves, leaves_with, runs, usual},
    linux_family::{Got, Wants},
    machine::{beside, join_all, reach, run_the_last, wait_for},
    platform::{Loom, whole},
    signal::{
        ItsTimer, Message, Next, Nth, Numbered, TakenInfo, Then, To, WaitSignal, until_a_signal,
    },
};
use crate::Cx;
use carrick_linux_abi::{
    ChildNews, ExitCode, Pid, SigAction, Signal, SignalSet, Status, Uid, WaitOptions, Whom,
};
use carrick_sync::{Ended, wait_any};
use carrick_wire::InARow;

scenarios! {
    a_child_ends_beside_a_sleep = a_sleep_until_a_handler::<SHIPS>, Some(3), Some(3);
    a_child_ends_beside_its_wait = a_wait_with_a_handler::<SHIPS>, Some(3), Some(3);
    // One switch finds `OnlyFatalTakesCaughtSignal` in seconds. With two it's over a minute, so only `checks` runs that (#5323).
    two_wait_only_fatal_and_one_pauses_once = two_wait_only_fatal_and_one_pauses::<SHIPS>, Some(1), Some(1);
    two_wait_only_fatal_and_one_pauses = two_wait_only_fatal_and_one_pauses::<SHIPS>, Some(2), Some(2);
    all_wait_only_fatal_first_out_takes_it = all_wait_only_fatal_first_out_takes_it::<SHIPS>, Some(2), Some(2);
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
const CHILD: Pid = Pid::new(2).expect("a number");

/// A handler without any flags, so it wants no call to be made again.
fn has_a_handler<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    let new = SigAction {
        handler: 0x1000.into(),
        ..SigAction::NONE
    };
    (its.member().signals).wants(&mut cx.at, Signal::SIGCHLD, new);
}
/// It has none here, but whoever takes a signal says whose it would be.
fn its_timer<'a, const SHIPS: bool>(
    cx: &Cx<'_, Loom<SHIPS>>,
    its: &'a Its<Loom<SHIPS>>,
) -> ItsTimer<'a, Loom<SHIPS>> {
    let (kernel, member) = (cx.kernel(), its.member());
    ItsTimer { kernel, member }
}
/// What a call does that a signal has woken: `waits` in `signal.rs`.
fn takes_its_signal<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
) -> WaitSignal {
    cx.me.word().take_attention();
    let (process, thread) = (cx.process().clone(), cx.thread().clone());
    let timer = its_timer(cx, its);
    (its.member().signals).takes_for_wait(&mut cx.at, Nth::FIRST, &process, &thread, &timer)
}
/// What the thread takes on its way out has to be the handler for this child's end. It begins, and then holds its own signal back.
fn the_handler_begins<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
) -> SignalSet {
    let (process, signals) = (cx.process().clone(), &its.member().signals);
    let nth = Nth::FIRST;
    let timer = its_timer(cx, its);
    let Next::Runs(taken) = signals.takes(&mut cx.at, nth, &process, &timer) else {
        panic!("a handler was to run, and its signal is gone")
    };
    let Got::Child(_, how, _) = has_ended(CHILD.get()) else {
        unreachable!()
    };
    let news = TakenInfo::Child(ChildNews::new(CHILD, Uid(0), how));
    assert_eq!(
        (taken.signal, taken.info),
        (Signal::SIGCHLD, news),
        "what it hears"
    );
    let mask = signals.frame_mask(&mut cx.at, nth);
    signals.apply_handler_mask(&mut cx.at, nth, taken.signal, &taken.action);
    mask
}
fn waits<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    how: WaitOptions,
) -> Result<Got, Ended> {
    let whom = Whom::One(CHILD);
    its.member().waits(
        &mut cx.at,
        &cx.me,
        Wants {
            whom,
            how,
            by: Nth::FIRST,
        },
    )
}
/// Process 1 holds SIGCHLD back and sleeps as `rt_sigsuspend` does, which lets it through. Its child ends before that, in the middle of it, or
/// once it sleeps. Each time the handler runs, and the child is there for whoever asks behind it.
fn a_sleep_until_a_handler<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        has_a_handler(cx, its);
        holds_back(cx, its, Signal::SIGCHLD);
        its.forks(cx, |cx, _| leaves_with(cx, CHILD.get()));
        let [child] = all_but_leave::<SHIPS>().try_into().ok().expect("one child");
        let rest = leaves_beside::<SHIPS>(child);
        let thread = cx.thread().clone();
        (its.member().signals).suspends(&mut cx.at, Nth::FIRST, SignalSet::EMPTY, &thread);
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
        join_all::<SHIPS>();
        drop((rest, thread));
        leaves(cx, its)
    })
}
/// Process 1 sleeps in `wait4`, and its handler's flags say EINTR. But the child is there before its signal, so the call gets the child, and the
/// handler runs behind it.
fn a_wait_with_a_handler<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        has_a_handler(cx, its);
        its.forks(cx, |cx, _| leaves_with(cx, CHILD.get()));
        let [child] = all_but_leave::<SHIPS>().try_into().ok().expect("one child");
        let rest = leaves_beside::<SHIPS>(child);
        // It looks once more before it takes the signal, as `waits` in `signal.rs` does.
        let got = waits(cx, its, usual()).or_else(|_| waits(cx, its, usual()));
        let cut = got.is_err() && takes_its_signal(cx, its) != WaitSignal::Nothing;
        assert!(!cut, "a child's own signal has cut the wait for it short");
        assert_eq!(got.ok(), Some(has_ended(CHILD.get())), "whom it hears of");
        join_all::<SHIPS>();
        cx.me.word().take_attention();
        assert_eq!(the_handler_begins(cx, its), SignalSet::EMPTY);
        drop(rest);
        leaves(cx, its)
    })
}
/// The third thread of a process.
fn third() -> Nth {
    let third = Nth::FIRST.after().and_then(Nth::after);
    third.expect("there is one")
}
/// Threads 1 and 2 are in an uninterruptible (`OnlyFatal`) wait while thread 3 sleeps in `pause`,
/// and a caught `SIGUSR1` arrives concurrently with thread 1 entering `OnlyFatal`.
/// In every interleaving, thread 3 wakes and takes the signal.
fn two_wait_only_fatal_and_one_pauses<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let usr1 = Signal::SIGUSR1;
        let catch = SigAction {
            handler: 0x1000.into(),
            ..SigAction::NONE
        };
        let signals = &its.member().signals;
        signals.wants(&mut cx.at, usr1, catch);
        let nth1 = Nth::FIRST;
        let process = cx.process().clone();
        // Thread 2 is already in an uninterruptible wait.
        let nth2 = signals.adds_an_entry(&mut cx.at, SignalSet::EMPTY);
        let _ = signals.takes_fatal_or_only_fatal(&mut cx.at, nth2, &process);
        // Thread 3 enters `syscall` first (so `attention` cannot consume SIGUSR1 before `wait_any`),
        // signals step 1 to release `sender`, and sleeps in `wait_any` until woken by SIGUSR1.
        let sleeper = its.gets_a_sibling(cx, |cx, its| {
            reach::<SHIPS>(1);
            let slept = wait_any(&mut cx.at, &cx.me, &[], until_a_signal());
            assert!(
                matches!(slept, Err(Ended::Attention(_))),
                "the sleeping sibling must hear of SIGUSR1"
            );
            cx.me.word().take_attention();
            let (process, thread) = (cx.process().clone(), cx.thread().clone());
            let timer = its_timer(cx, its);
            let taken =
                its.member()
                    .signals
                    .takes_for_wait(&mut cx.at, third(), &process, &thread, &timer);
            assert_eq!(
                taken,
                WaitSignal::Runs(Then::Interrupted),
                "sleeper took it"
            );
            cx.end_thread(Status::Exited(ExitCode::new(0).expect("a small one")).into())
        });
        let nth3 = signals.adds_an_entry_on(&mut cx.at, SignalSet::EMPTY, Some(sleeper.clone()));
        assert_eq!(nth3, third());
        let sender = its.gets_a_sibling(cx, |cx, its| {
            wait_for::<SHIPS>(1);
            let process = cx.process().clone();
            its.member().signals.gets(
                &mut cx.at,
                &process,
                Message::of_process_1(Signal::SIGUSR1, To::Process),
            );
            cx.end_thread(Status::Exited(ExitCode::new(0).expect("a small one")).into())
        });
        (0..2).for_each(|_| beside::<SHIPS>(run_the_last::<SHIPS>));
        wait_for::<SHIPS>(1);
        // Thread 1 enters OnlyFatal in one SignalsL hold (passing on SIGUSR1 if it arrived first).
        let _ = signals.takes_fatal_or_only_fatal(&mut cx.at, nth1, &process);
        join_all::<SHIPS>();
        signals.thread_goes_alone(&mut cx.at.lend(), nth3, Numbered::ByItself);
        drop((sleeper, sender, process));
        leaves(cx, its)
    })
}
/// All three threads are in an uninterruptible (`OnlyFatal`) wait while a caught `SIGUSR1` arrives
/// concurrently with thread 1 entering and leaving `OnlyFatal`.
/// In every interleaving, once thread 1 leaves `OnlyFatal` it is alerted and takes `SIGUSR1`.
fn all_wait_only_fatal_first_out_takes_it<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let usr1 = Signal::SIGUSR1;
        let catch = SigAction {
            handler: 0x1000.into(),
            ..SigAction::NONE
        };
        let signals = &its.member().signals;
        signals.wants(&mut cx.at, usr1, catch);
        let nth1 = Nth::FIRST;
        let (process, thread) = (cx.process().clone(), cx.thread().clone());
        // Threads 2 and 3 are in uninterruptible waits too.
        for _ in 0..2 {
            let nth = signals.adds_an_entry(&mut cx.at, SignalSet::EMPTY);
            let _ = signals.takes_fatal_or_only_fatal(&mut cx.at, nth, &process);
        }
        let sender = its.gets_a_sibling(cx, |cx, its| {
            let process = cx.process().clone();
            its.member().signals.gets(
                &mut cx.at,
                &process,
                Message::of_process_1(Signal::SIGUSR1, To::Process),
            );
            cx.end_thread(Status::Exited(ExitCode::new(0).expect("a small one")).into())
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        // Thread 1 enters OnlyFatal and then leaves it (the first thread out of the wait).
        let _ = signals.takes_fatal_or_only_fatal(&mut cx.at, nth1, &process);
        signals.leave_only_fatal(&mut cx.at, nth1, &thread);
        join_all::<SHIPS>();
        let slept = wait_any(&mut cx.at, &cx.me, &[], until_a_signal());
        assert!(
            matches!(slept, Err(Ended::Attention(_))),
            "first thread out of OnlyFatal must be alerted"
        );
        cx.me.word().take_attention();
        let timer = its_timer(cx, its);
        let Next::Runs(taken) = signals.takes(&mut cx.at, nth1, &process, &timer) else {
            panic!("first thread out of OnlyFatal must take SIGUSR1");
        };
        assert_eq!(taken.signal, usr1);
        drop((sender, process, thread));
        leaves(cx, its)
    })
}
