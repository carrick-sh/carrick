//! A process lends its space to a child, and sleeps until the child has let go of it: `vfork` (`SLICE3.md` 3.11). The child may do so
//! just as its parent goes to sleep, and somebody may kill the parent at any time. Then both are in the space, and either of them can be
//! the last one there.
//!
//! A child's end takes locks dozens of times. So nobody can try all orders, and each scenario tries those with a few forced switches: a CPU
//! stops in the middle, though it could go on. If a thread sleeps or a CPU waits for a lock, the switch is free. How many there are, and why:
//!
//! - **A child leaves: 3.** Two are enough for each meeting of the two sides: the parent stops between its look and its sleep, and the child
//!   in the middle of giving the space back. The third lets either of them stop again as the parent wakes.
//! - **It becomes another program: 2,** so each such meeting once. This takes more locks, and with a third it would run for about a minute.
//! - **Beside a kill: 1.** A third CPU brings the kill, so it can come at any step of one of the other two. A second switch would take about
//!   a minute here too.
//!
//! **The child may have two threads.** Then its *first* one has the loan, and its parent goes on once that one has left (record
//! `clone-vfork`). The other one still has the memory by then. Only the parent's end ends it here, so if nobody gives the loan back before
//! the last thread goes, everybody sleeps for ever.
//!
//! That takes four CPUs with a kill, and each lock of its own is one more place to stop at. So there the limits are lower: a scenario with 0
//! still tries each order in which the CPUs can take turns wherever one of them sleeps, waits for a lock or is through, and so it's over in
//! seconds. By hand, two were tried with 1 and the locks that ship. `a_borrowers_second_one_becomes_another_beside_a_kill` has 250,470
//! orders, takes 72 seconds, and held in all of them. `a_borrowers_second_one_becomes_another_beside_a_loan` has no kill, but one process
//! more. It wasn't through after 25 minutes, and nothing had gone wrong by then. So it stays at 0: it isn't known how long it takes.
//!
//! The planted mistakes `AnExitKeepsTheLoan` and `AnExecKeepsTheLoan` are found with these. `ALoanGoesBeforeTheMemory` needs only one
//! switch, so the scenario beside a kill finds it in seconds. With three switches that came close to the runner's limit (#5323).
//!
//! **The two flags one at a time.** A parent waits in the same way for a child that has a copy (`CLONE_VFORK` alone), so the endings
//! are here once more with that. And with `CLONE_VM` alone nobody waits: the two are in one space and leave at the same time, and one
//! of them is the last one there (`two_run_in_one_space`).
use super::{
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, run_the_first, run_the_last,
        runs_beside_and, start, wait_for,
    },
    plain::{Its, Nth, Program, Ready, add, exited, knows_of_its_end, launch, leaves},
    platform::{Loom, top, whole},
};
use crate::{Cx, Kill, Maker};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_mem::{
    MapError, Mapped, Mark, MemObject, NewMapping, PageNr, Pool, Pooled, Ref, Source, Space,
};
use carrick_sync::{At, Drain};
use std::cell::Cell;

scenarios! {
    a_child_leaves = a_child_has_the_space::<false, false, false, SHIPS>, Some(3), Some(3);
    a_child_becomes_another = a_child_has_the_space::<false, true, false, SHIPS>, Some(2), Some(2);
    a_child_leaves_beside_a_kill = a_child_has_the_space::<false, false, true, SHIPS>, Some(1), Some(1);
    a_child_becomes_another_beside_a_kill = a_child_has_the_space::<false, true, true, SHIPS>, Some(1), Some(1);
    a_borrowers_first_thread_leaves = a_borrower_has_two::<false, TheFirstLeaves, false, SHIPS>, Some(1), Some(1);
    a_borrowers_first_thread_leaves_beside_a_kill = a_borrower_has_two::<false, TheFirstLeaves, true, SHIPS>, Some(0), Some(1);
    a_borrowers_second_one_leaves = a_borrower_has_two::<false, TheSecondLeaves, false, SHIPS>, Some(1), Some(1);
    a_borrowers_threads_leave_at_once = a_borrower_has_two::<false, BothLeave, false, SHIPS>, Some(1), Some(1);
    a_borrowers_second_one_becomes_another = a_borrower_has_two::<false, TheSecondExecs, false, SHIPS>, Some(1), Some(1);
    a_borrowers_second_one_becomes_another_beside_a_kill = a_borrower_has_two::<false, TheSecondExecs, true, SHIPS>, Some(0), Some(0);
    a_borrowers_second_one_becomes_another_beside_a_loan = a_borrower_has_two::<false, TheSecondExecsBesideALoan, false, SHIPS>, Some(0), Some(0);
    a_copy_leaves = a_child_has_the_space::<true, false, false, SHIPS>, Some(2), Some(2);
    a_copy_becomes_another = a_child_has_the_space::<true, true, false, SHIPS>, Some(1), Some(1);
    a_copy_leaves_beside_a_kill = a_child_has_the_space::<true, false, true, SHIPS>, Some(1), Some(1);
    a_copys_first_thread_leaves = a_borrower_has_two::<true, TheFirstLeaves, false, SHIPS>, Some(1), Some(1);
    a_copys_second_one_becomes_another = a_borrower_has_two::<true, TheSecondExecs, false, SHIPS>, Some(1), Some(1);
    two_run_in_one_space = two_run_in_one_space::<false, SHIPS>, Some(2), Some(2);
    one_of_two_in_one_space_becomes_another = two_run_in_one_space::<true, SHIPS>, Some(1), Some(1);
}

std::thread_local! {
    /// The child is through with its parent's space, or is just about to be.
    static IS_THROUGH: Cell<bool> = const { Cell::new(false) };
    /// It first maps memory that nobody else has.
    static MAPS_ITS_OWN: Cell<bool> = const { Cell::new(false) };
    /// Something that only this mapping keeps.
    static IS_KEPT: Cell<bool> = const { Cell::new(false) };
}
/// The child's program. Its first call.
fn is_through<const EXEC: bool, const SHIPS: bool>(
    cx: &mut Cx<'_, Loom<SHIPS>>,
    its: &Its<Loom<SHIPS>>,
) {
    if MAPS_ITS_OWN.replace(false) {
        maps_its_own(cx)
    }
    if EXEC && !IS_THROUGH.get() {
        let new = Space::new(&mut cx.at).expect("there is memory");
        // Its parent may have been killed, and that one is the first process of the container.
        if let Ok(sole) = cx.narrow() {
            let old = cx.commit_space(&sole, new);
            cx.reopen(sole);
            IS_THROUGH.set(true);
            return old.release(&mut cx.at, &cx.me);
        }
    }
    IS_THROUGH.set(true);
    leaves(cx, its)
}
/// What a mapping keeps, such as the open file that it was mapped from.
struct Keeps;
impl Pooled for Keeps {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        IS_KEPT.set(false)
    }
}
/// Nobody touches it, and it keeps something for as long as it's there.
fn maps_its_own<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>) {
    let object = MemObject::zeros(&mut cx.at, Pages(1), None).expect("there is memory");
    let pool = Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
    let keeps = Ref::new(&mut cx.at, pool, Keeps).expect("there is memory");
    IS_KEPT.set(true);
    let range = VaRange {
        start: UserVa::new(PAGE as u64).expect("a user address"),
        pages: Pages(1),
    };
    let rights = Rights {
        write: false,
        execute: false,
    };
    let new = NewMapping {
        rights: Some(rights),
        mark: Mark::default(),
        what: Mapped::Shared(Source {
            object,
            first: PageNr(0),
            most: rights,
            keeps: Some(Ref::kept(keeps)),
        }),
    };
    let mapped: Result<(), MapError> = (cx.space).change(&mut cx.at, &cx.me, |all, at| {
        all.map(at, &cx.me, range, new)
    });
    mapped.expect("there is memory")
}
/// A child that its parent waits for. `COPY`: it has a copy of its parent's space, and otherwise that space itself.
fn is_waited_for<'a, const COPY: bool, const SHIPS: bool>(
    cx: &mut Cx<'a, Loom<SHIPS>>,
    its: &Its<Loom<SHIPS>>,
    does: Program<Loom<SHIPS>>,
) -> Ready<'a, Loom<SHIPS>> {
    if COPY {
        its.copies(cx, Maker::Waits, does)
    } else {
        its.shares(cx, Maker::Waits, does)
    }
}
/// `EXEC`: the child becomes another program, and that one ends. Otherwise it just ends. `KILL`: somebody kills the parent meanwhile.
/// `COPY` is as in [`is_waited_for`].
fn a_child_has_the_space<
    const COPY: bool,
    const EXEC: bool,
    const KILL: bool,
    const SHIPS: bool,
>() {
    IS_THROUGH.set(false);
    MAPS_ITS_OWN.set(COPY && !KILL);
    IS_KEPT.set(false);
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = is_waited_for::<COPY, SHIPS>(cx, its, is_through::<EXEC, SHIPS>);
        (its.commit(&mut cx.at, child)).expect("nobody has ended anybody yet");
        beside::<SHIPS>(run_the_last::<SHIPS>);
        if KILL {
            let parent = cx.process().clone();
            beside::<SHIPS>(move || parent.end(&mut top(), Kill::Asked))
        }
        match cx.has_it_back() {
            Ok(()) => {
                assert!(
                    IS_THROUGH.get(),
                    "a parent goes on, and its child has its space"
                );
                // If it ended now, the space would have to go with it.
                assert!(
                    !cx.space.others_have_it(&mut cx.at),
                    "a parent goes on, and its child still counts as one that has its space"
                );
                assert!(
                    !IS_KEPT.get(),
                    "a parent goes on, and what its child's mapping kept is still there"
                )
            }
            Err(_) => {
                assert!(KILL, "nobody has killed it");
                knows_of_its_end(cx)
            }
        }
        leaves(cx, its)
    });
    // Only the parent: its child has a CPU of its own, which may come later than the parent's end.
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    nothing_is_left::<SHIPS>()
}

/// What the two threads of a child do that has its parent's space.
trait Does {
    fn first<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>);
    fn second<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>);
}
/// The second thread has left, and nothing of it is on its way any more.
const THE_SECOND_HAS_LEFT: u32 = 1;
/// The child's first thread has lent the space to a child of its own.
const IT_IS_LENT_ON: u32 = 2;
/// The child's first thread gives the space back from now on.
fn the_first_goes<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>) {
    IS_THROUGH.set(true);
    goes(cx)
}
fn goes<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>) {
    cx.end_thread(exited(0))
}
/// The second one goes on in the space. It sleeps, and only the end of the child's parent ends that.
struct TheFirstLeaves;
impl Does for TheFirstLeaves {
    fn first<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, _: &Its<Loom<SHIPS>>) {
        the_first_goes(cx)
    }
    fn second<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
        its.sleeps(cx)
    }
}
/// That changes nothing for the parent.
struct TheSecondLeaves;
impl Does for TheSecondLeaves {
    fn first<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, _: &Its<Loom<SHIPS>>) {
        wait_for::<SHIPS>(THE_SECOND_HAS_LEFT);
        the_first_goes(cx)
    }
    fn second<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, _: &Its<Loom<SHIPS>>) {
        goes(cx)
    }
}
/// Either of them may be the last, and the first one has the loan all the same.
struct BothLeave;
impl Does for BothLeave {
    fn first<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, _: &Its<Loom<SHIPS>>) {
        the_first_goes(cx)
    }
    fn second<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, _: &Its<Loom<SHIPS>>) {
        goes(cx)
    }
}
/// The first one has to go, and takes the loan with it. The new program has none, and sleeps until the parent's end.
struct TheSecondExecs;
impl Does for TheSecondExecs {
    fn first<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
        its.sleeps(cx);
        IS_THROUGH.set(true)
    }
    fn second<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
        let new = Space::new(&mut cx.at).expect("there is memory");
        // Its parent may have been killed, and that one is the first process of the container.
        if let Ok(sole) = cx.narrow() {
            let old = cx.commit_space(&sole, new);
            cx.reopen(sole);
            old.release(&mut cx.at, &cx.me);
            its.sleeps(cx)
        }
    }
}
/// The first one has lent the space on, to a child of its own, and sleeps. It has to go all the same, and its own parent goes on. That
/// child still has the space, and sleeps until the parent's end.
struct TheSecondExecsBesideALoan;
impl Does for TheSecondExecsBesideALoan {
    fn first<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
        let child = its.lend(cx, |cx, its| its.sleeps(cx));
        (its.commit(&mut cx.at, child)).expect("nobody has ended anybody yet");
        runs_beside_and::<SHIPS>(|| ());
        reach::<SHIPS>(IT_IS_LENT_ON);
        let killed = cx.has_it_back();
        assert!(killed.is_err(), "it goes on, and its child has the space");
        IS_THROUGH.set(true)
    }
    fn second<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
        wait_for::<SHIPS>(IT_IS_LENT_ON);
        TheSecondExecs::second(cx, its)
    }
}
/// The child has two threads by the time that it does anything. `KILL`: from then on, somebody
/// may kill the parent. `COPY` is as in [`is_waited_for`].
fn a_borrower_has_two<const COPY: bool, D: Does, const KILL: bool, const SHIPS: bool>() {
    IS_THROUGH.set(false);
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = is_waited_for::<COPY, SHIPS>(cx, its, |cx, its| {
            its.gets_a_sibling(cx, D::second::<SHIPS>);
            if KILL {
                let parent = its.lives().who_is(&mut cx.at, Nth::FIRST);
                beside::<SHIPS>(move || parent.end(&mut top(), Kill::Asked))
            }
            runs_beside_and::<SHIPS>(|| reach::<SHIPS>(THE_SECOND_HAS_LEFT));
            D::first(cx, its)
        });
        (its.commit(&mut cx.at, child)).expect("nobody has ended anybody yet");
        beside::<SHIPS>(run_the_last::<SHIPS>);
        match cx.has_it_back() {
            Ok(()) => assert!(
                IS_THROUGH.get(),
                "a parent goes on, and its child's first thread has its space"
            ),
            Err(_) => {
                assert!(KILL, "nobody has killed it");
                knows_of_its_end(cx)
            }
        }
        // It's the first of the container, so this ends the child too.
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    // The child may have given its second thread a CPU only after that look.
    join_all::<SHIPS>();
    drop(parent);
    nothing_is_left::<SHIPS>()
}

/// Two processes are in one space, and nobody waits for anybody. Both leave it at the same time, and one of them is the last one there.
/// `EXEC`: the child leaves it for a space of its own.
///
/// The parent is the first process of the container. So its end is the child's too, if that comes first.
fn two_run_in_one_space<const EXEC: bool, const SHIPS: bool>() {
    IS_THROUGH.set(false);
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.shares(cx, Maker::GoesOn, is_through::<EXEC, SHIPS>);
        (its.commit(&mut cx.at, child)).expect("nobody has ended anybody yet");
        beside::<SHIPS>(run_the_last::<SHIPS>);
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    nothing_is_left::<SHIPS>()
}
