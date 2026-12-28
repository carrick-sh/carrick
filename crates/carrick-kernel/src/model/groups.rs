//! A fork beside a signal or a kill that goes to a whole group (`SLICE2.md` 5, meetings 9 and 20). Whom a group has in it, and what a
//! signal does there, is Linux's, and so it runs Linux's own code: `family.rs`. A fork beside any other end is in `forks.rs`.
//!
//! As there, all that can't meet anything happens before the second CPU starts.
use super::{
    family::{
        Its, add, end_all, knows_of_its_end, launch, leaves, quit_all, runs_where, used_by, who_is,
    },
    linux_family::{Got, NotNow},
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, run_all, run_the_first, run_the_last,
        start, wait_for,
    },
    platform::{Loom, top, whole},
    signal::Nth,
};
use crate::{Cx, Process};
use carrick_linux_abi::{FromArg, Pid, Signal, Status, WaitOptions, Whom};
use carrick_mem::Ref;
use loom::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Release},
};
use std::{cell::Cell, sync::Arc};

scenarios! {
    a_kill_of_everybody = a_kill_of_everybody::<SHIPS>, None;
    a_signal_to_a_group = a_signal_to_a_group::<SHIPS>, Some(3);
    a_signal_is_taken = a_signal_is_taken::<SHIPS>, Some(3);
}

std::thread_local! {
    /// How many children were committed in this order, and how many of them made a step in their program.
    static CHILDREN: Cell<[u32; 2]> = const { Cell::new([0; 2]) };
}
/// A child's program.
fn makes_a_step<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
    let [there, stepped] = CHILDREN.get();
    CHILDREN.set([there, stepped + 1]);
    leaves(cx, its)
}

/// Process 1 forks, and another CPU kills everybody in its group, in one hold of the family's lock. So the child is among them, or it
/// never was.
fn a_kill_of_everybody<const SHIPS: bool>() {
    CHILDREN.take();
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.fork(cx, makes_a_step::<SHIPS>);
        let member = its.member().clone();
        // Whoever finds this set knows all that was done before it.
        let ended = Arc::new(AtomicBool::new(false));
        let is_over = ended.clone();
        beside::<SHIPS>(move || {
            end_all(&member, &mut top());
            is_over.store(true, Release)
        });
        let ended = ended.load(Acquire);
        if its.commit(&mut cx.at, child).is_ok() {
            assert!(!ended, "a process forks after its end");
            CHILDREN.set([1, 0]);
            join_all::<SHIPS>();
            beside::<SHIPS>(run_the_last::<SHIPS>)
        } else {
            knows_of_its_end(cx)
        }
        join_all::<SHIPS>();
        knows_of_its_end(cx);
        leaves(cx, its)
    });
    run_all::<SHIPS>();
    everybody_was_ended(parent)
}
/// Process 1 sends its group a signal while its child 2 forks 3. No signal from in here does anything to process 1 itself. It ends
/// nobody as it's sent: 2 counts as alive until its own thread has taken it, so [`commit`](super::family::Its::commit) looks for it. Otherwise 3
/// would never hear of it.
fn a_signal_to_a_group<const SHIPS: bool>() {
    const ALL_IS_READY: u32 = 1;
    const IT_IS_SENT: u32 = 2;
    CHILDREN.take();
    start::<SHIPS>(add);
    let first = launch(kernel::<SHIPS>(), |cx, its| {
        its.forks(cx, |cx, its| {
            let child = its.fork(cx, makes_a_step::<SHIPS>);
            reach::<SHIPS>(ALL_IS_READY);
            match its.commit(&mut cx.at, child) {
                Ok(_) => CHILDREN.set([1, 0]),
                Err(NotNow::Signal) => {}
                Err(NotNow::Killed(_)) => unreachable!("nobody ends anybody as it's sent"),
            }
            wait_for::<SHIPS>(IT_IS_SENT)
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        wait_for::<SHIPS>(ALL_IS_READY);
        quit_all(its.member(), &mut cx.at);
        reach::<SHIPS>(IT_IS_SENT);
        join_all::<SHIPS>();
        beside::<SHIPS>(run_all::<SHIPS>);
        join_all::<SHIPS>();
        let [there, _] = CHILDREN.get();
        for number in 2..=2 + there {
            let pid = Pid::new(number).expect("a number");
            let got = its.waits(cx, Whom::One(pid), WaitOptions::from_arg(0).expect("none"));
            let of_it = Got::Child(pid, Status::Signalled(Signal::SIGQUIT), used_by(pid));
            assert_eq!(got, of_it, "how each of the group has ended")
        }
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    everybody_was_ended(first)
}

/// Process 1 sends its child a signal that the child's thread takes itself. Then it does what a second thread of the child does as it
/// begins a fork (slice 4): it looks whether a signal waits. If none does, the process has ended, and no such fork gets to its end.
/// So nobody finds that a signal is gone, and nothing has come of it yet.
fn a_signal_is_taken<const SHIPS: bool>() {
    const IT_IS_SENT: u32 = 1;
    start::<SHIPS>(add);
    let first = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.forks(cx, |_, _| wait_for::<SHIPS>(IT_IS_SENT));
        let (member, thread) = (
            who_is(its.member(), child),
            runs_where(its.member(), child).thread,
        );
        beside::<SHIPS>(run_the_last::<SHIPS>);
        quit_all(its.member(), &mut cx.at);
        reach::<SHIPS>(IT_IS_SENT);
        let forks = member
            .signals
            .copy(&mut cx.at, Nth::FIRST)
            .expect("there is memory");
        let goes_on = thread.word().alive().is_ok();
        assert!(
            forks.is_none() || !goes_on,
            "a signal was taken, and its process goes on"
        );
        join_all::<SHIPS>();
        drop((forks, member, thread));
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    run_all::<SHIPS>();
    assert!(is_empty(&first), "somebody is still in the container");
    drop(first);
    nothing_is_left::<SHIPS>()
}
fn is_empty<const SHIPS: bool>(first: &Ref<Process<Loom<SHIPS>>>) -> bool {
    let census = &first.container().census;
    census.try_now(&mut top(), &()).is_some()
}
fn everybody_was_ended<const SHIPS: bool>(first: Ref<Process<Loom<SHIPS>>>) {
    let [there, stepped] = CHILDREN.get();
    assert_eq!(stepped, 0, "{there} children, and so many made a step");
    assert!(is_empty(&first), "somebody is still in the container");
    drop(first);
    nothing_is_left::<SHIPS>()
}
