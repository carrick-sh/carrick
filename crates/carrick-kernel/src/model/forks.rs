//! A fork beside whatever ends its parent (`SLICE2.md` 5, meetings 9 and 10).
//!
//! All that can't meet anything happens before the second CPU starts: the parent is there, and the child has all that
//! its commit needs. So it adds no orders. Afterwards everybody runs to their end, and nothing may be left.
use super::{
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, run_all, run_the_first, run_the_last,
        start, wait_for,
    },
    plain::{Its, Lives, add, knows_of_its_end, launch, leaves},
    platform::{Loom, top, whole},
    threads::{Does, beside_a_siblings_end, has_ended, is_alone, is_as_the_end_says},
};
use crate::{Cx, Kill, Process};
use carrick_mem::Ref;
use carrick_sync::{At, Top};
use loom::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Release},
};
use std::{cell::Cell, sync::Arc};

scenarios! {
    a_kill_of_the_parent = a_fork_beside::<KillsTheParent, false, ONE>, None;
    a_killed_first_one_goes_before_its_child_begins = a_fork_beside::<KillsTheParent, true, ONE>, None;
    a_kill_of_everybody = a_fork_beside::<KillsEverybody, false, ONE>, None;
    the_end_of_the_container = a_fork_beside::<EndsTheContainer, false, ONE>, None;
    the_end_and_a_kill = a_fork_beside::<EndsAndKills, false, ONE>, Some(3);
    the_first_one_leaves = the_first_one_leaves::<0, false, ONE>, Some(3);
    the_first_one_leaves_beside_a_kill = the_first_one_leaves::<0, true, ONE>, Some(2);
    a_siblings_end = beside_a_siblings_end::<ForksOnce, ONE>, Some(2);
    a_sibling_that_wants_to_be_alone = a_fork_beside_the_lone_one::<ONE>, Some(2);
    a_large_container_ends = the_first_one_leaves::<FULL, false, ONE>, Some(3);
}

std::thread_local! {
    /// How many children were committed in this order, and how many of them made a step in their program.
    static CHILDREN: Cell<[u32; 2]> = const { Cell::new([0; 2]) };
}
/// A child's program.
fn makes_a_step<const ONE: bool>(cx: &mut Cx<'_, Loom<ONE>>, its: &Its<Loom<ONE>>) {
    let [there, stepped] = CHILDREN.get();
    CHILDREN.set([there, stepped + 1]);
    leaves(cx, its)
}

type Parent<const ONE: bool> = Ref<Process<Loom<ONE>>>;
/// What others can reach of a parent that forks.
struct Forks<const ONE: bool> {
    parent: Parent<ONE>,
    lives: Lives<Loom<ONE>>,
    /// Somebody has ended the parent. Whoever finds this set knows all that was done before it.
    ended: Arc<AtomicBool>,
}
impl<const ONE: bool> Forks<ONE> {
    /// Another CPU ends the parent like this.
    fn ends(&self, how: impl FnOnce(&Self, &mut At<'_, Top>) + 'static) {
        let this = Forks {
            parent: self.parent.clone(),
            lives: self.lives,
            ended: self.ended.clone(),
        };
        beside::<ONE>(move || {
            how(&this, &mut top());
            this.ended.store(true, Release)
        })
    }
}
/// What happens meanwhile on other CPUs.
trait Meets {
    /// The child is ended too, if there is one.
    const ENDS_ALL: bool;
    fn begin<const ONE: bool>(forks: &Forks<ONE>);
}
/// Somebody who has a `Ref` to it, and doesn't know its family.
struct KillsTheParent;
impl Meets for KillsTheParent {
    const ENDS_ALL: bool = false;
    fn begin<const ONE: bool>(forks: &Forks<ONE>) {
        forks.ends(|it, at| it.parent.end(at, Kill::Asked))
    }
}
/// All that the personality knows of, in one hold of the lock under which a child comes.
struct KillsEverybody;
impl Meets for KillsEverybody {
    const ENDS_ALL: bool = true;
    fn begin<const ONE: bool>(forks: &Forks<ONE>) {
        forks.ends(|it, at| it.lives.end_all(at))
    }
}
/// The embedder, or the machine's stop.
struct EndsTheContainer;
impl Meets for EndsTheContainer {
    const ENDS_ALL: bool = true;
    fn begin<const ONE: bool>(forks: &Forks<ONE>) {
        forks.ends(|it, at| it.parent.container().end(at, Kill::Asked))
    }
}
/// The two at once, each on a CPU of its own.
struct EndsAndKills;
impl Meets for EndsAndKills {
    const ENDS_ALL: bool = true;
    fn begin<const ONE: bool>(forks: &Forks<ONE>) {
        EndsTheContainer::begin(forks);
        KillsTheParent::begin(forks)
    }
}

/// The parent is the first process of its container. It stays in its call until everybody else is done.
///
/// Its child runs before the parent leaves. Or it's too late for that (`GOES_FIRST`): the container has ended by then, and the
/// child makes no step.
fn a_fork_beside<W: Meets, const GOES_FIRST: bool, const ONE: bool>() {
    CHILDREN.take();
    start::<ONE>(add);
    let parent = launch(kernel::<ONE>(), |cx, its| {
        let child = its.fork(cx, makes_a_step::<ONE>);
        let forks = Forks {
            parent: cx.process().clone(),
            lives: its.lives(),
            ended: Arc::new(AtomicBool::new(false)),
        };
        W::begin(&forks);
        let ended = forks.ended.load(Acquire);
        if its.commit(&mut cx.at, child).is_ok() {
            assert!(!ended, "a process forks after its end");
            CHILDREN.set([1, 0]);
            join_all::<ONE>();
            if !GOES_FIRST {
                beside::<ONE>(run_the_last::<ONE>)
            }
        } else {
            // Somebody has ended it before that, or it could have forked.
            knows_of_its_end(cx)
        }
        join_all::<ONE>();
        knows_of_its_end(cx);
        leaves(cx, its)
    });
    run_all::<ONE>();
    everybody_has_left(parent, W::ENDS_ALL || GOES_FIRST)
}

/// A thread forks just as a sibling ends the process with `exit_group`.
struct ForksOnce;
impl Does for ForksOnce {
    fn does<const ONE: bool>(cx: &mut Cx<'_, Loom<ONE>>, its: &Its<Loom<ONE>>) {
        // The process is the first of its container, so its end is the child's too.
        let child = its.fork(cx, |_, _| {
            panic!("a child runs, and its container has ended")
        });
        reach::<ONE>(1);
        let had_ended = has_ended();
        let done = its.commit(&mut cx.at, child).is_ok();
        reach::<ONE>(2);
        is_as_the_end_says(cx, had_ended, done);
        its.sleeps(cx)
    }
}
/// A thread forks just as a sibling wants to be alone, for its `execve`. The child is a process of its own: it lives on, or it never was. The
/// sibling is alone only once this thread has gone, so no child comes after that.
fn a_fork_beside_the_lone_one<const ONE: bool>() {
    CHILDREN.take();
    start::<ONE>(add);
    let process = launch(kernel::<ONE>(), |cx, its| {
        its.gets_a_sibling(cx, |cx, its| {
            let child = its.fork(cx, makes_a_step::<ONE>);
            reach::<ONE>(1);
            if its.commit(&mut cx.at, child).is_ok() {
                CHILDREN.set([1, 0]);
                its.sleeps(cx)
            }
            knows_of_its_end(cx)
        });
        beside::<ONE>(run_the_last::<ONE>);
        wait_for::<ONE>(1);
        assert!(is_alone(cx), "nobody ends it");
        join_all::<ONE>();
        // The child, if there is one.
        beside::<ONE>(run_all::<ONE>);
        join_all::<ONE>();
        leaves(cx, its)
    });
    run_the_first::<ONE>();
    everybody_has_left(process, false)
}

/// With the first process that makes 16, and so many are killed in one hold of a container's end. So whoever forks is
/// killed in the next one. If that number grows, `EndsOnePortion` goes unnoticed here, and CI says so.
const FULL: usize = 15;
/// The first process of a container leaves, while the last one in it forks. There are so many `OTHERS` that do nothing.
///
/// Whoever forks doesn't leave before the first one has. An exit beside an exit is meeting 14.
fn the_first_one_leaves<const OTHERS: usize, const KILL: bool, const ONE: bool>() {
    CHILDREN.take();
    start::<ONE>(add);
    let first = launch(kernel::<ONE>(), |cx, its| {
        let mut forks = |program| {
            let child = its.fork(cx, program);
            let child = its.commit(&mut cx.at, child);
            child.expect("nobody has ended anybody yet")
        };
        (0..OTHERS).for_each(|_| _ = forks(makes_a_step::<ONE>));
        let second = forks(|cx, its| {
            let child = its.fork(cx, makes_a_step::<ONE>);
            reach::<ONE>(1);
            if its.commit(&mut cx.at, child).is_ok() {
                CHILDREN.set([1, 0])
            } else {
                knows_of_its_end(cx)
            }
            wait_for::<ONE>(2);
            knows_of_its_end(cx);
            leaves(cx, its)
        });
        beside::<ONE>(run_the_last::<ONE>);
        wait_for::<ONE>(1);
        if KILL {
            let second = its.lives().who_is(&mut cx.at, second);
            beside::<ONE>(move || second.end(&mut top(), Kill::Asked))
        }
        leaves(cx, its)
    });
    run_the_first::<ONE>();
    assert!(
        !is_empty(&first),
        "whoever forks is in there, and it is empty"
    );
    reach::<ONE>(2);
    join_all::<ONE>();
    run_all::<ONE>();
    everybody_has_left(first, true)
}

/// As a job asks, which waits for that.
fn is_empty<const ONE: bool>(first: &Parent<ONE>) -> bool {
    let census = &first.container().census;
    census.try_now(&mut top(), &()).is_some()
}
fn everybody_has_left<const ONE: bool>(first: Parent<ONE>, all_were_ended: bool) {
    let [there, stepped] = CHILDREN.get();
    let steps = if all_were_ended { 0 } else { there };
    assert_eq!(stepped, steps, "{there} children, and so many made a step");
    assert!(is_empty(&first), "somebody is still in the container");
    drop(first);
    nothing_is_left::<ONE>()
}
