//! A thread wants to be alone in its process, for its `execve`, and more than one sibling or lent memory is there too (`SLICE4.md` 4.9).
//! `threads.rs` has the same beside one sibling, and `lends.rs` has a loan between two processes of one thread each.
//!
//! As there, each scenario tries the orders with a few forced switches, because a thread's way out takes locks dozens of times. All that
//! can't meet anything comes before the first of them. `two_lend_at_once` has four CPUs and two whole exits. So it has no forced switch,
//! and the CPUs take turns only where one of them sleeps, waits for a lock or is through. That is all it needs: whom a loan wakes doesn't
//! depend on a moment.
use super::{
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, run_the_first, runs_beside, start,
        wait_for,
    },
    plain::{Its, Program, add, knows_of_its_end, launch, leaves},
    platform::{Loom, top, whole},
    threads::is_alone,
};
use crate::{
    Cx, Kill,
    process::{Got, Want},
};
use carrick_mem::{Ref, Space};
use carrick_wire::How;
use std::{cell::Cell, ptr};

scenarios! {
    two_want_to_be_alone_and_a_kill = two_want_to_be_alone_and_a_kill::<SHIPS>, Some(1), Some(1);
    alone_beside_a_lender = alone_beside_a_lender::<SHIPS>, Some(1), Some(1);
    two_lend_at_once = two_lend_at_once::<SHIPS>, Some(0), Some(0);
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
std::thread_local! {
    /// These children have let go of their parent's space, or are just about to: the first, and the second.
    static ARE_THROUGH: Cell<[bool; 2]> = const { Cell::new([false; 2]) };
    /// The process is another program in this order. Or its child has the old memory still, and knows where that is.
    static OLD: Cell<*const ()> = const { Cell::new(ptr::null()) };
    static IS_NEW: Cell<bool> = const { Cell::new(false) };
}
fn is_through(child: usize) {
    let mut all = ARE_THROUGH.get();
    all[child] = true;
    ARE_THROUGH.set(all)
}
/// It lends its space to a child, which has a CPU of its own at once. It hears whether it goes on.
fn lends<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    child: Program<Loom<SHIPS>>,
) {
    let child = its.lend(cx, child);
    (its.commit(&mut cx.at, child)).expect("nobody has ended anybody yet");
    runs_beside::<SHIPS>()
}
/// This process becomes another program, with `new`. It's false if it has to go instead.
fn becomes_another<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    new: Ref<Space<Loom<SHIPS>>>,
    is_through: impl FnOnce(),
) -> bool {
    let Ok(sole) = cx.narrow() else {
        knows_of_its_end(cx);
        return false;
    };
    let old = cx.commit_space(&sole, new);
    cx.reopen(sole);
    is_through();
    old.release(&mut cx.at, &cx.me);
    true
}
fn new_space<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>) -> Ref<Space<Loom<SHIPS>>> {
    Space::new(&mut cx.at).expect("there is memory")
}

/// Two threads want to be alone, and somebody kills the process. One of them may be alone before that. Then it sleeps until it hears.
fn two_want_to_be_alone_and_a_kill<const SHIPS: bool>() {
    fn wants<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
        if is_alone(cx) {
            its.sleeps(cx)
        }
    }
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, wants::<SHIPS>);
        runs_beside::<SHIPS>();
        let process = cx.process().clone();
        beside::<SHIPS>(move || process.end(&mut top(), Kill::Asked));
        wants(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    let Some(Got::Closed(end)) = process.members.try_now(&mut top(), &Want::Closed) else {
        panic!("all threads have gone, and the process hasn't ended")
    };
    assert_eq!(end.how, How::Killed, "how it ended");
    drop(process);
    nothing_is_left::<SHIPS>()
}

/// A thread sleeps because its child has the memory, or is about to. Its sibling becomes another program, and waits for that thread but
/// never for the child. The child goes on in the old memory, and nobody waits for that any more.
fn alone_beside_a_lender<const SHIPS: bool>() {
    const IS_LENT: u32 = 1;
    const IS_ANOTHER: u32 = 2;
    IS_NEW.set(false);
    ARE_THROUGH.take();
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        if IS_NEW.get() {
            return leaves(cx, its);
        }
        OLD.set(ptr::from_ref(&*cx.space).cast());
        its.gets_a_sibling(cx, |cx, its| {
            lends(cx, its, |cx, its| {
                wait_for::<SHIPS>(IS_ANOTHER);
                let has = ptr::from_ref(&*cx.space).cast();
                assert!(ptr::eq(has, OLD.get()), "whose space the child has");
                is_through(0);
                leaves(cx, its)
            });
            reach::<SHIPS>(IS_LENT);
            let killed = cx.has_it_back();
            assert!(killed.is_err(), "it goes on, and its child has its space");
            knows_of_its_end(cx)
        });
        runs_beside::<SHIPS>();
        wait_for::<SHIPS>(IS_LENT);
        let new = new_space(cx);
        assert!(becomes_another(cx, new, || ()), "nobody ends it");
        IS_NEW.set(true);
        let has = ptr::from_ref(&*cx.space).cast();
        assert!(!ptr::eq(has, OLD.get()), "the new program has a new space");
        reach::<SHIPS>(IS_ANOTHER);
        // It's the first of its container, so its end would be the child's too.
        join_all::<SHIPS>()
    });
    run_the_first::<SHIPS>();
    assert_eq!(ARE_THROUGH.get(), [true, false], "the child has gone on");
    drop(process);
    nothing_is_left::<SHIPS>()
}

/// Two threads of one process have lent its space at once, each to a child of its own. The first one's child leaves, and only that thread
/// goes on. The other one is still about to sleep, or sleeps already, and its child has yet to do anything.
fn two_lend_at_once<const SHIPS: bool>() {
    const BOTH_ARE_LENT: u32 = 1;
    const ONE_IS_BACK: u32 = 2;
    const BOTH_ARE_BACK: u32 = 3;
    fn has_it_back<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, child: usize) {
        cx.has_it_back().expect("nobody ends it");
        assert!(
            ARE_THROUGH.get()[child],
            "a thread goes on, and its own child has the space"
        )
    }
    ARE_THROUGH.take();
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, |cx, its| {
            lends(cx, its, |cx, its| {
                wait_for::<SHIPS>(ONE_IS_BACK);
                is_through(1);
                leaves(cx, its)
            });
            reach::<SHIPS>(BOTH_ARE_LENT);
            has_it_back(cx, 1);
            reach::<SHIPS>(BOTH_ARE_BACK);
            its.sleeps(cx)
        });
        runs_beside::<SHIPS>();
        wait_for::<SHIPS>(BOTH_ARE_LENT);
        lends(cx, its, |cx, its| {
            is_through(0);
            leaves(cx, its)
        });
        has_it_back(cx, 0);
        reach::<SHIPS>(ONE_IS_BACK);
        // It's the first of its container, so its end would be the other child's too.
        wait_for::<SHIPS>(BOTH_ARE_BACK);
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(process);
    nothing_is_left::<SHIPS>()
}
