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
//! The planted mistakes `AnExitKeepsTheLoan` and `AnExecKeepsTheLoan` are found with these.
use super::{
    family::{Its, add, knows_of_its_end, launch, leaves},
    machine::{beside, join_all, kernel, nothing_is_left, run_the_first, run_the_last, start},
    platform::{Loom, top, whole},
};
use crate::{Cx, Kill};
use carrick_mem::Space;
use std::cell::Cell;

scenarios! {
    a_child_leaves = a_child_has_the_space::<false, false, ONE>, Some(3);
    a_child_becomes_another = a_child_has_the_space::<true, false, ONE>, Some(2);
    a_child_leaves_beside_a_kill = a_child_has_the_space::<false, true, ONE>, Some(1);
    a_child_becomes_another_beside_a_kill = a_child_has_the_space::<true, true, ONE>, Some(1);
}

std::thread_local! {
    /// The child is through with its parent's space, or is just about to be.
    static IS_THROUGH: Cell<bool> = const { Cell::new(false) };
}
/// The child's program. Its first call.
fn is_through<const EXEC: bool, const ONE: bool>(cx: &mut Cx<'_, Loom<ONE>>, its: &Its<Loom<ONE>>) {
    if EXEC && !IS_THROUGH.get() {
        let new = Space::new(&mut cx.at).expect("there is memory");
        // Its parent may have been killed, and that one is the first process of the container.
        if let Ok(sole) = cx.narrow() {
            let old = cx.commit_space(&sole, new);
            cx.reopen(sole);
            IS_THROUGH.set(true);
            return old.release(&mut cx.at);
        }
    }
    IS_THROUGH.set(true);
    leaves(cx, its)
}
/// `EXEC`: the child becomes another program, and that one ends. Otherwise it just ends. `KILL`: somebody kills the parent meanwhile.
fn a_child_has_the_space<const EXEC: bool, const KILL: bool, const ONE: bool>() {
    IS_THROUGH.set(false);
    start::<ONE>(add);
    let parent = launch(kernel::<ONE>(), |cx, its| {
        let child = its.lend(cx, is_through::<EXEC, ONE>);
        (its.commit(&mut cx.at, child)).expect("nobody has ended anybody yet");
        beside::<ONE>(run_the_last::<ONE>);
        if KILL {
            let parent = cx.process().clone();
            beside::<ONE>(move || parent.end(&mut top(), Kill::Asked))
        }
        match cx.has_it_back() {
            Ok(()) => assert!(
                IS_THROUGH.get(),
                "a parent goes on, and its child has its space"
            ),
            Err(_) => {
                assert!(KILL, "nobody has killed it");
                knows_of_its_end(cx)
            }
        }
        leaves(cx, its)
    });
    // Only the parent: its child has a CPU of its own, which may come later than the parent's end.
    run_the_first::<ONE>();
    join_all::<ONE>();
    drop(parent);
    nothing_is_left::<ONE>()
}
