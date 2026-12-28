//! A thread that isn't the first gets its process's name, as `execve` does it, and signals come from another CPU at that moment
//! (`SLICE4.md`, 4.9). A hold of a signal's walk looks at one thread here. So the walk can stop between the first thread and the other one,
//! and the first can go and the name change before it goes on.
//!
//! The first thread's end is only what the signals see of it. How a thread waits until it's the only one is in `threads.rs`.
use super::{
    exits::{holds_back, runs},
    family::{Its, leaves, who_is},
    linux_family::{Begins, Called, Found, Member},
    machine::{beside, join_all, run_the_last},
    platform::{Loom, top, whole},
    signal::{Budget, Message, Nth, Numbered, To},
};
use crate::Cx;
use carrick_linux_abi::{ExitCode, Pid, SigAction, Signal, SignalSet, Status, Tid, Whom};
use carrick_sync::Alerts;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

scenarios! {
    a_name_beside_sigcont = a_name_beside_sigcont::<ONE>, None;
    a_name_beside_a_signal_for_all = a_name_beside_a_signal_for_all::<ONE>, None;
    a_name_beside_a_signal_for_it = a_name_beside_a_signal_for_it::<ONE>, None;
    a_name_beside_a_fork_elsewhere = a_name_beside_a_fork_elsewhere::<ONE>, None;
}

type Cpu<'a, 'b, const ONE: bool> = &'a mut Cx<'b, Loom<ONE>>;
std::thread_local! {
    /// Whether the thread's old number still led to it, in this order.
    static HAD_ITS_OLD_NUMBER: Cell<bool> = const { Cell::new(false) };
}
const STOP: Signal = Signal::SIGTSTP;
const CONT: Signal = Signal::SIGCONT;
const OLD: Signal = Signal::SIGUSR1;
const NEW: Signal = Signal::SIGUSR2;

/// The first thread makes another one, which holds back the same. It runs last of all, and ends at once.
fn has_another<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) -> Called<Loom<ONE>> {
    let member = its.member();
    let new = member.expects_a_thread(&mut cx.at, Begins::AtOnce);
    let (new, its_own) = new.ok().expect("there is memory");
    let ready = its.sibling(cx, |cx, _| {
        let code = ExitCode::new(0).expect("a small one");
        cx.end_thread(Status::Exited(code).into())
    });
    let came = member.has_a_thread(&mut cx.at, Nth::FIRST, ready, new);
    assert_eq!(came.ok(), Some(its_own.tid()), "nobody ends it");
    its_own
}
/// `sends` does it on another CPU, with the process and the other thread's number. Meanwhile the first thread goes, and the other one has
/// the name from then on. What comes back is what waits for that one and is held back, and whether it has something to look for.
fn has_the_name_beside<const ONE: bool>(
    cx: Cpu<'_, '_, ONE>,
    its: &Its<Loom<ONE>>,
    other: Called<Loom<ONE>>,
    sends: fn(&Member<Loom<ONE>>, Tid),
) -> (SignalSet, bool) {
    let member = its.member();
    let tid = other.tid();
    let its_process = member.clone();
    beside::<ONE>(move || sends(&its_process, tid));
    (member.signals).thread_goes_alone(&mut cx.at.lend(), Nth::FIRST, Numbered::AsItsProcess);
    let named = member.gives_its_name_unproven(&mut cx.at, &other);
    assert_eq!(named, Ok(()), "it's another thread of this process");
    join_all::<ONE>();
    let waits = member.signals.first_waits_for(&mut cx.at);
    let thread = member.signals.first_thread(&mut cx.at);
    let thread = thread.expect("the other one is left");
    let was_told = thread.word().take_attention() != Alerts::NONE;
    drop(thread);
    run_the_last::<ONE>();
    leaves(cx, its);
    (waits, was_told)
}
/// A stop signal waits for the other thread alone, and both hold everything back. SIGCONT takes that one away wherever the walk is, and
/// waits itself.
fn a_name_beside_sigcont<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        holds_back(cx, its, STOP);
        holds_back(cx, its, CONT);
        let other = has_another(cx, its);
        let process = cx.process().clone();
        let signals = &its.member().signals;
        let sent = signals.gets(
            &mut cx.at,
            &process,
            Message::of_process_1(STOP, To::Thread(other.nth())),
        );
        assert!(sent.is_ok(), "it's held back");
        drop(process);
        let (waits, _) = has_the_name_beside(cx, its, other, |member, _| {
            let sent = member.send_to(&mut top(), Whom::One(Pid::FIRST), Some(CONT), To::Process);
            assert!(
                matches!(sent, Ok(true)),
                "the process is there all the time"
            );
        });
        assert!(!waits.has(STOP), "SIGCONT has left a stop signal behind");
        assert!(waits.has(CONT), "SIGCONT is gone");
    })
}
/// The first thread holds the signal back, and the other one doesn't. So that one hears of it, whatever its name is by then.
fn a_name_beside_a_signal_for_all<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        has_handlers(cx, its);
        let other = has_another(cx, its);
        holds_back(cx, its, OLD);
        let (_, was_told) = has_the_name_beside(cx, its, other, |member, _| {
            let sent = member.send_to(&mut top(), Whom::One(Pid::FIRST), Some(OLD), To::Process);
            assert!(
                matches!(sent, Ok(true)),
                "the process is there all the time"
            );
        });
        assert!(
            was_told,
            "somebody could take the signal, and never hears of it"
        );
    })
}
/// One signal for the other thread's old number, and then one for the process's own. If the old number was nobody's any more, the second
/// signal gets to that thread, because it has the name by then. Nothing comes twice, or gets to somebody whom nobody has asked for.
fn a_name_beside_a_signal_for_it<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        has_handlers(cx, its);
        holds_back(cx, its, OLD);
        holds_back(cx, its, NEW);
        let other = has_another(cx, its);
        let (waits, _) = has_the_name_beside(cx, its, other, |member, tid| {
            HAD_ITS_OLD_NUMBER.set(is_sent_one(member, tid, OLD));
            let first = Tid::first_of(Pid::FIRST);
            assert!(
                is_sent_one(member, first, NEW),
                "the process has its number"
            );
        });
        if HAD_ITS_OLD_NUMBER.get() {
            // The second one may have been for the first thread, and has gone with it.
            assert!(waits.has(OLD), "the old number, and what waits");
        } else {
            let new = SignalSet::from(NEW);
            assert_eq!(waits, new, "the process's own number, and what waits");
        }
    })
}
/// Another process takes a number, and the old one of the thread with the new name would be the next. That one goes, and gives back no
/// number that belongs to somebody else by then.
fn a_name_beside_a_fork_elsewhere<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        let elsewhere = its.forks(cx, leaves);
        let member = its.member();
        let elsewhere = who_is(member, elsewhere);
        let other = has_another(cx, its);
        let old = other.tid();
        member.gave_out_last(&mut cx.at, elsewhere.pid());
        let new = Rc::new(RefCell::new(None));
        let (takes, has) = (elsewhere.clone(), new.clone());
        beside::<ONE>(move || {
            let expects = takes.expects_a_thread(&mut top(), Begins::AtOnce);
            *has.borrow_mut() = expects.ok()
        });
        (member.signals).thread_goes_alone(&mut cx.at.lend(), Nth::FIRST, Numbered::AsItsProcess);
        let named = member.gives_its_name_unproven(&mut cx.at, &other);
        assert_eq!(named, Ok(()), "it's another thread of this process");
        member.thread_goes_alone(&mut cx.at.lend(), &other);
        member.thread_has_gone(&mut cx.at.lend(), &other);
        join_all::<ONE>();
        let (new, _) = new.take().expect("there is memory");
        assert!(new.tid() >= old, "the next number that is free");
        // Somebody has to have that number still, or this stops.
        elsewhere.never_comes_a_thread(&mut cx.at, new);
        drop(elsewhere);
        run_the_last::<ONE>();
        leaves(cx, its)
    })
}
fn has_handlers<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
    for signal in [OLD, NEW] {
        let new = SigAction {
            handler: 0x1000.into(),
            ..SigAction::NONE
        };
        its.member().signals.wants(&mut cx.at, signal, new);
    }
}
/// As `tkill` does it. Says whether anybody has the number.
fn is_sent_one<const ONE: bool>(member: &Member<Loom<ONE>>, to: Tid, signal: Signal) -> bool {
    member.reaches(&mut top(), None, to, |at, who, found| {
        let Found::Lives { member, process } = found else {
            panic!("its process goes on")
        };
        let process = process.map(|process| &**process);
        let to = To::Thread(who.nth.expect("its process lives"));
        let what = Message::of_process_1(signal, to);
        let sent = (member.signals).is_told(at, process, what, &mut Budget::of_one_hold());
        assert!(sent.is_ok_and(|walk| walk.is_over()), "it's for one thread");
    })
}
