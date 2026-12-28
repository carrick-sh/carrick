//! A fork beside whatever ends its parent, and beside a signal to a group (`SLICE2.md` 5, meetings 9, 10 and 20).
//!
//! All that can't meet anything happens before the second CPU starts: the parent is there, and the child has all that
//! its commit needs. So it adds no orders. Afterwards everybody runs to their end, and nothing may be left.
use super::{
    family::{
        Its, add, end_all, knows_of_its_end, launch, leaves, quit_all, runs_where, used_by, who_is,
    },
    linux_family::{Got, Member, NotNow},
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, run_all, run_the_first, run_the_last,
        run_the_next, start, wait_for,
    },
    platform::{Loom, top, whole},
    threads::{Does, beside_a_siblings_end, has_ended, is_alone, is_as_the_end_says},
};
use crate::{Cx, Kill, Process};
use carrick_linux_abi::{FromArg, Pid, Signal, Status, WaitOptions, Whom};
use carrick_mem::Ref;
use carrick_sync::{At, Top};
use loom::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Release},
};
use std::{cell::Cell, sync::Arc};

scenarios! {
    a_child_runs_at_once = a_child_runs_at_once::<SHIPS>, Some(2);
    a_kill_of_the_parent = a_fork_beside::<KillsTheParent, false, SHIPS>, None;
    a_killed_first_one_goes_before_its_child_begins = a_fork_beside::<KillsTheParent, true, SHIPS>, None;
    a_kill_of_everybody = a_fork_beside::<KillsEverybody, false, SHIPS>, None;
    the_end_of_the_container = a_fork_beside::<EndsTheContainer, false, SHIPS>, None;
    the_end_and_a_kill = a_fork_beside::<EndsAndKills, false, SHIPS>, Some(3);
    the_first_one_leaves = the_first_one_leaves::<0, false, SHIPS>, Some(3);
    the_first_one_leaves_beside_a_kill = the_first_one_leaves::<0, true, SHIPS>, Some(2);
    a_signal_to_a_group = a_signal_to_a_group::<SHIPS>, Some(3);
    a_signal_is_taken = a_signal_is_taken::<SHIPS>, Some(3);
    a_siblings_end = beside_a_siblings_end::<ForksOnce, SHIPS>, Some(2);
    a_sibling_that_wants_to_be_alone = a_fork_beside_the_lone_one::<SHIPS>, Some(2);
    a_large_container_ends = the_first_one_leaves::<FULL, false, SHIPS>, Some(3);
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

type Parent<const SHIPS: bool> = Ref<Process<Loom<SHIPS>>>;
/// What others can reach of a parent that forks.
struct Forks<const SHIPS: bool> {
    parent: Parent<SHIPS>,
    member: Ref<Member<Loom<SHIPS>>>,
    /// Somebody has ended the parent. Whoever finds this set knows all that was done before it.
    ended: Arc<AtomicBool>,
}
impl<const SHIPS: bool> Forks<SHIPS> {
    /// Another CPU ends the parent like this.
    fn ends(&self, how: impl FnOnce(&Self, &mut At<'_, Top>) + 'static) {
        let this = Forks {
            parent: self.parent.clone(),
            member: self.member.clone(),
            ended: self.ended.clone(),
        };
        beside::<SHIPS>(move || {
            how(&this, &mut top());
            this.ended.store(true, Release)
        })
    }
}
/// What happens meanwhile on other CPUs.
trait Meets {
    /// The child is ended too, if there is one.
    const ENDS_ALL: bool;
    fn begin<const SHIPS: bool>(forks: &Forks<SHIPS>);
}
/// Somebody who has a `Ref` to it, and doesn't know its family.
struct KillsTheParent;
impl Meets for KillsTheParent {
    const ENDS_ALL: bool = false;
    fn begin<const SHIPS: bool>(forks: &Forks<SHIPS>) {
        forks.ends(|it, at| it.parent.end(at, Kill::Asked))
    }
}
/// By their numbers, so it needs the family's lock.
struct KillsEverybody;
impl Meets for KillsEverybody {
    const ENDS_ALL: bool = true;
    fn begin<const SHIPS: bool>(forks: &Forks<SHIPS>) {
        forks.ends(|it, at| end_all(&it.member, at))
    }
}
/// The embedder, or the machine's stop.
struct EndsTheContainer;
impl Meets for EndsTheContainer {
    const ENDS_ALL: bool = true;
    fn begin<const SHIPS: bool>(forks: &Forks<SHIPS>) {
        forks.ends(|it, at| it.parent.container().end(at, Kill::Asked))
    }
}
/// The two at once, each on a CPU of its own.
struct EndsAndKills;
impl Meets for EndsAndKills {
    const ENDS_ALL: bool = true;
    fn begin<const SHIPS: bool>(forks: &Forks<SHIPS>) {
        EndsTheContainer::begin(forks);
        KillsTheParent::begin(forks)
    }
}

/// The parent is the first process of its container. It stays in its call until everybody else is done.
///
/// Its child runs before the parent leaves. Or it's too late for that (`GOES_FIRST`): the container has ended by then, and the
/// child makes no step.
fn a_fork_beside<W: Meets, const GOES_FIRST: bool, const SHIPS: bool>() {
    CHILDREN.take();
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.fork(cx, makes_a_step::<SHIPS>);
        let forks = Forks {
            parent: cx.process().clone(),
            member: its.member().clone(),
            ended: Arc::new(AtomicBool::new(false)),
        };
        W::begin(&forks);
        let ended = forks.ended.load(Acquire);
        if its.commit(&mut cx.at, child).is_ok() {
            assert!(!ended, "a process forks after its end");
            CHILDREN.set([1, 0]);
            join_all::<SHIPS>();
            if !GOES_FIRST {
                beside::<SHIPS>(run_the_last::<SHIPS>)
            }
        } else {
            // Somebody has ended it before that, or it could have forked.
            knows_of_its_end(cx)
        }
        join_all::<SHIPS>();
        knows_of_its_end(cx);
        leaves(cx, its)
    });
    run_all::<SHIPS>();
    everybody_has_left(parent, W::ENDS_ALL || GOES_FIRST)
}

/// A child may run, and end, as soon as its parent has let go of all locks. The parent is still in its call then, and all that the child
/// needs has to be there.
fn a_child_runs_at_once<const SHIPS: bool>() {
    CHILDREN.set([1, 0]);
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.fork(cx, makes_a_step::<SHIPS>);
        beside::<SHIPS>(run_the_next::<SHIPS>);
        (its.commit(&mut cx.at, child)).expect("nobody has ended anybody yet");
        join_all::<SHIPS>();
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    everybody_has_left(parent, false)
}

/// A thread forks just as a sibling ends the process with `exit_group`.
struct ForksOnce;
impl Does for ForksOnce {
    fn does<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
        // The process is the first of its container, so its end is the child's too.
        let child = its.fork(cx, |_, _| {
            panic!("a child runs, and its container has ended")
        });
        reach::<SHIPS>(1);
        let had_ended = has_ended();
        let done = its.commit(&mut cx.at, child).is_ok();
        reach::<SHIPS>(2);
        is_as_the_end_says(cx, had_ended, done);
        its.sleeps(cx)
    }
}
/// A thread forks just as a sibling wants to be alone, for its `execve`. The child is a process of its own: it lives on, or it never was. The
/// sibling is alone only once this thread has gone, so no child comes after that.
fn a_fork_beside_the_lone_one<const SHIPS: bool>() {
    CHILDREN.take();
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, |cx, its| {
            let child = its.fork(cx, makes_a_step::<SHIPS>);
            reach::<SHIPS>(1);
            if its.commit(&mut cx.at, child).is_ok() {
                CHILDREN.set([1, 0]);
                its.sleeps(cx)
            }
            knows_of_its_end(cx)
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        wait_for::<SHIPS>(1);
        assert!(is_alone(cx), "nobody ends it");
        join_all::<SHIPS>();
        // The child, if there is one.
        beside::<SHIPS>(run_all::<SHIPS>);
        join_all::<SHIPS>();
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    everybody_has_left(process, false)
}

/// With the first process that makes 16, and so many are killed in one hold of a container's end. So whoever forks is
/// killed in the next one. If that number grows, `EndsOnePortion` goes unnoticed here, and CI says so.
const FULL: usize = 15;
/// The first process of a container leaves, while the last one in it forks. There are so many `OTHERS` that do nothing.
///
/// Whoever forks doesn't leave before the first one has. An exit beside an exit is meeting 14.
fn the_first_one_leaves<const OTHERS: usize, const KILL: bool, const SHIPS: bool>() {
    CHILDREN.take();
    start::<SHIPS>(add);
    let first = launch(kernel::<SHIPS>(), |cx, its| {
        let mut forks = |program| {
            let child = its.fork(cx, program);
            let child = its.commit(&mut cx.at, child);
            child.expect("nobody has ended anybody yet")
        };
        (0..OTHERS).for_each(|_| _ = forks(makes_a_step::<SHIPS>));
        let second = forks(|cx, its| {
            let child = its.fork(cx, makes_a_step::<SHIPS>);
            reach::<SHIPS>(1);
            if its.commit(&mut cx.at, child).is_ok() {
                CHILDREN.set([1, 0])
            } else {
                knows_of_its_end(cx)
            }
            wait_for::<SHIPS>(2);
            knows_of_its_end(cx);
            leaves(cx, its)
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        wait_for::<SHIPS>(1);
        if KILL {
            let second = runs_where(its.member(), second).process;
            beside::<SHIPS>(move || second.end(&mut top(), Kill::Asked))
        }
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    assert!(
        !is_empty(&first),
        "whoever forks is in there, and it is empty"
    );
    reach::<SHIPS>(2);
    join_all::<SHIPS>();
    run_all::<SHIPS>();
    everybody_has_left(first, true)
}

/// Process 1 sends its group a signal while its child 2 forks 3. No signal from in here does anything to process 1 itself. It ends
/// nobody as it's sent: 2 counts as alive until its own thread has taken it, so [`commit`](Its::commit) looks for it. Otherwise 3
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
    everybody_has_left(first, true)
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
            .copy(&mut cx.at, super::signal::Nth::FIRST)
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
/// As a job asks, which waits for that.
fn is_empty<const SHIPS: bool>(first: &Parent<SHIPS>) -> bool {
    let census = &first.container().census;
    census.try_now(&mut top(), &()).is_some()
}
fn everybody_has_left<const SHIPS: bool>(first: Parent<SHIPS>, all_were_ended: bool) {
    let [there, stepped] = CHILDREN.get();
    let steps = if all_were_ended { 0 } else { there };
    assert_eq!(stepped, steps, "{there} children, and so many made a step");
    assert!(is_empty(&first), "somebody is still in the container");
    drop(first);
    nothing_is_left::<SHIPS>()
}
