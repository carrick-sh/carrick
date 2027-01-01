//! A thread that isn't the first gets its process's name, as `execve` does it, and signals come from another CPU at that moment
//! (`SLICE4.md`, 4.9). A hold of a signal's walk looks at one thread here. So the walk can stop between the first thread and the other one,
//! and the first can go and the name change before it goes on.
//!
//! The first thread's end is only what the signals see of it. How a thread waits until it's the only one is in `threads.rs`.
use super::{
    family::{Its, all_but_leave, holds_back, leaves, leaves_now, runs, usual, who_is},
    linux_family::{Begins, Called, Goes, Got, Member},
    machine::{beside, join_all, run_the_last, takes_attention},
    platform::{Loom, drain, top, whole},
    signal::{Nth, Numbered, To},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    AtItsParentsEnd, ExitCode, Pid, SigAction, Signal, SignalSet, Status, Tid, Whom,
};
use carrick_mem::{MostThreads, OneThread, Ref, Tally};
use std::{
    cell::{Cell, RefCell},
    num::NonZeroU32,
    rc::Rc,
};

carrick_kernel::scenarios! {
    a_name_beside_sigcont = a_name_beside_sigcont::<SHIPS>, None;
    a_name_beside_a_signal_for_all = a_name_beside_a_signal_for_all::<SHIPS>, None;
    a_name_beside_a_signal_for_it = a_name_beside_a_signal_for_it::<SHIPS>, None;
    a_name_beside_a_fork_elsewhere = a_name_beside_a_fork_elsewhere::<SHIPS>, None;
    a_number_goes_with_its_thread = a_number_goes_with_its_thread::<SHIPS>, Some(2);
    a_number_goes_after_the_signals = a_number_goes_after_the_signals::<SHIPS>, Some(2);
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
std::thread_local! {
    /// Whether the thread's old number still led to it, in this order.
    static HAD_ITS_OLD_NUMBER: Cell<bool> = const { Cell::new(false) };
}
const STOP: Signal = Signal::SIGTSTP;
const CONT: Signal = Signal::SIGCONT;
const OLD: Signal = Signal::SIGUSR1;
const NEW: Signal = Signal::SIGUSR2;

/// The first thread makes another one, which holds back the same. It runs last of all, and ends at once.
fn has_another<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
) -> Called<Loom<SHIPS>> {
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
fn has_the_name_beside<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    other: Called<Loom<SHIPS>>,
    sends: fn(&Member<Loom<SHIPS>>, Tid),
) -> (SignalSet, bool) {
    let member = its.member();
    let tid = other.tid();
    let its_process = member.clone();
    beside::<SHIPS>(move || sends(&its_process, tid));
    (member.signals).thread_goes_alone(&mut cx.at.lend(), Nth::FIRST, Numbered::AsItsProcess);
    let named = member.gives_its_name_unproven(&mut cx.at, &other);
    assert_eq!(named, Ok(()), "it's another thread of this process");
    join_all::<SHIPS>();
    let waits = member.signals.first_waits_for(&mut cx.at);
    let thread = member.signals.first_thread(&mut cx.at);
    let thread = thread.expect("the other one is left");
    let was_told = takes_attention(&thread);
    drop(thread);
    run_the_last::<SHIPS>();
    leaves(cx, its);
    (waits, was_told)
}
/// A stop signal waits for the other thread alone, and both hold everything back. SIGCONT takes that one away wherever the walk is, and
/// waits itself.
fn a_name_beside_sigcont<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        holds_back(cx, its, STOP);
        holds_back(cx, its, CONT);
        let other = has_another(cx, its);
        let sent = its.member().sends_to_one(
            &mut cx.at,
            (None, other.tid()),
            Some(STOP),
            crate::signal::Sender::ToOneThread(Pid::FIRST).into(),
        );
        assert_eq!(sent, Ok(true), "the other thread is there");
        let (waits, _) = has_the_name_beside(cx, its, other, |member, _| {
            let sent = member.send_to(&mut top(), Whom::One(Pid::FIRST), Some(CONT), To::Process);
            assert_eq!(sent, Ok(true), "the process is there all the time");
        });
        assert!(!waits.has(STOP), "SIGCONT has left a stop signal behind");
        assert!(waits.has(CONT), "SIGCONT is gone");
    })
}
/// The first thread holds the signal back, and the other one doesn't. So that one hears of it, whatever its name is by then.
fn a_name_beside_a_signal_for_all<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        has_handlers(cx, its);
        let other = has_another(cx, its);
        holds_back(cx, its, OLD);
        let (_, was_told) = has_the_name_beside(cx, its, other, |member, _| {
            let sent = member.send_to(&mut top(), Whom::One(Pid::FIRST), Some(OLD), To::Process);
            assert_eq!(sent, Ok(true), "the process is there all the time");
        });
        assert!(
            was_told,
            "somebody could take the signal, and never hears of it"
        );
    })
}
/// One signal for the other thread's old number, and then one for the process's own. If the old number was nobody's any more, the second
/// signal gets to that thread, because it has the name by then. Nothing comes twice, or gets to somebody whom nobody has asked for.
fn a_name_beside_a_signal_for_it<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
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
fn a_name_beside_a_fork_elsewhere<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let elsewhere = its.forks(cx, leaves);
        let member = its.member();
        let elsewhere = who_is(member, elsewhere);
        let other = has_another(cx, its);
        let old = other.tid();
        member.gave_out_last(&mut cx.at, elsewhere.pid());
        let new = Rc::new(RefCell::new(None));
        let (takes, has) = (elsewhere.clone(), new.clone());
        // That comes first: it's about this process's signals, and whoever takes a number doesn't look at them. All locks are one for the model,
        // so each hold beside the other CPU makes many more orders.
        (member.signals).thread_goes_alone(&mut cx.at.lend(), Nth::FIRST, Numbered::AsItsProcess);
        member.takes_no_more(&mut cx.at.lend(), other.nth());
        // The memory that all of this has left goes back now.
        drain();
        beside::<SHIPS>(move || {
            let expects = takes.expects_a_thread(&mut top(), Begins::AtOnce);
            *has.borrow_mut() = expects.ok()
        });
        let named = member.gives_its_name_unproven(&mut cx.at, &other);
        assert_eq!(named, Ok(()), "it's another thread of this process");
        let goes = member.thread_goes(&mut cx.at.lend(), &other, Goes::ItAlone);
        assert_eq!(goes.err(), None, "it has no children");
        join_all::<SHIPS>();
        let (new, _) = new.take().expect("there is memory");
        assert!(new.tid() >= old, "the next number that is free");
        // Somebody has to have that number still, or this stops.
        elsewhere.never_comes_a_thread(&mut cx.at, new);
        drop(elsewhere);
        run_the_last::<SHIPS>();
        leaves(cx, its)
    })
}
/// What counts for a container with two threads that may have no third one.
fn container_of_two<const SHIPS: bool>() -> Ref<Tally<Loom<SHIPS>>> {
    Tally::new(&mut top()).expect("there is memory")
}
fn one_more<const SHIPS: bool>(of: &Ref<Tally<Loom<SHIPS>>>) -> Option<OneThread<Loom<SHIPS>>> {
    Tally::one_more_thread(of, NonZeroU32::new(2).map(MostThreads::of))
}
/// Whoever finds a thread's number gone may have a new thread at once.
fn has_room_once_it_has_gone<const SHIPS: bool>(is_there: bool, full: &Ref<Tally<Loom<SHIPS>>>) {
    let new = (!is_there).then(|| one_more(full));
    assert!(
        new.is_none_or(|place| place.is_some()),
        "its number has gone, and its place is taken"
    )
}
/// Two threads leave at the same moment, and each has a child. So the later one may hear "not yet", and has to sort the other one's child first. A
/// third CPU asks for the later one's number, twice, and both ways in one hold: whether it names somebody, and whether that thread is there. Both say
/// the same, and nobody who has gone comes back.
fn a_number_goes_with_its_thread<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let member = its.member();
        let others = [(); 2].map(|()| has_another(cx, its));
        for other in &others {
            its.forks_as(cx, other.nth(), leaves);
        }
        let asked = others[0].tid();
        let full = container_of_two::<SHIPS>();
        for other in others {
            let (goes, place) = (member.clone(), one_more(&full));
            beside::<SHIPS>(move || {
                assert!(place.is_some(), "there is room for two");
                goes.thread_goes_with_its_place(&mut top().lend(), &other, place)
            })
        }
        let found = [(); 2].map(|()| {
            let [number, thread] = member.finds_it_both_ways(&mut cx.at, asked);
            assert_eq!(number, thread, "there is a number, and nobody has it");
            has_room_once_it_has_gone(number, &full);
            number
        });
        assert_ne!(found, [false, true], "it has gone, and is there again");
        join_all::<SHIPS>();
        let found = member.finds_it_both_ways(&mut cx.at, asked);
        assert_eq!(found, [false; 2], "it has gone");
        for _ in 0..4 {
            run_the_last::<SHIPS>()
        }
        for _ in 0..2 {
            let got = its.waits(cx, Whom::Everybody, usual());
            assert!(
                matches!(got, Got::Child(..)),
                "each of its children has ended"
            );
        }
        leaves(cx, its)
    })
}
/// The same two threads, and each one's child wants a signal at its end. Once nobody finds the asked number any more, that thread's child has its
/// signal. That is also so if the other thread finishes what this one has begun.
fn a_number_goes_after_the_signals<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let member = its.member();
        let others = [(); 2].map(|()| has_another(cx, its));
        for other in &others {
            its.forks_as(cx, other.nth(), |cx, its| {
                holds_back(cx, its, NEW);
                leaves(cx, its)
            });
        }
        let ends = all_but_leave::<SHIPS>();
        // The two threads have the numbers before these.
        let children = [4, 5].map(|number| who_is(member, Pid::new(number).expect("a number")));
        for child in &children {
            child.hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(NEW)))
        }
        let asked = others[0].tid();
        let full = container_of_two::<SHIPS>();
        for other in others {
            let (goes, place) = (member.clone(), one_more(&full));
            beside::<SHIPS>(move || {
                assert!(place.is_some(), "there is room for two");
                goes.thread_goes_with_its_place(&mut top().lend(), &other, place)
            })
        }
        for _ in 0..2 {
            let [number, thread] = member.finds_it_both_ways(&mut cx.at, asked);
            assert_eq!(number, thread, "there is a number, and nobody has it");
            has_room_once_it_has_gone(number, &full);
            let has_it = (children[0].signals.waiting(&mut cx.at, Nth::FIRST)).has(NEW);
            assert!(
                number || has_it,
                "the number has gone, and its child has no signal yet"
            )
        }
        join_all::<SHIPS>();
        let found = member.finds_it_both_ways(&mut cx.at, asked);
        assert_eq!(found, [false; 2], "it has gone");
        for child in children {
            let has_it = child.signals.waiting(&mut cx.at, Nth::FIRST).has(NEW);
            assert!(has_it, "each hears of its own thread")
        }
        ends.into_iter().map(leaves_now).for_each(drop);
        for _ in 0..2 {
            let got = its.waits(cx, Whom::Everybody, usual());
            assert!(
                matches!(got, Got::Child(..)),
                "each of its children has ended"
            )
        }
        leaves(cx, its)
    })
}
fn has_handlers<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    for signal in [OLD, NEW] {
        let new = SigAction {
            handler: 0x1000.into(),
            ..SigAction::NONE
        };
        its.member().signals.wants(&mut cx.at, signal, new);
    }
}
/// As `tkill` does it. Says whether anybody has the number.
fn is_sent_one<const SHIPS: bool>(member: &Member<Loom<SHIPS>>, to: Tid, signal: Signal) -> bool {
    let from = crate::signal::Sender::ToOneThread(Pid::FIRST).into();
    member.sends_to_one(&mut top(), (None, to), Some(signal), from) == Ok(true)
}
