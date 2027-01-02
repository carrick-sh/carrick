//! A memory ends as a whole, with every program that has it (#4980): [`Kernel::ends_memory`](crate::Kernel::ends_memory). These run the
//! kernel's own processes and [`Owners`]. What is still a sketch, the line and who picks, is in `picks.rs`.
//!
//! Whoever ends the memory has a CPU of its own, and comes at any step of the others. The limits are those of `lends.rs`, for the same reason:
//! an end takes locks dozens of times. Those with 0 have no meeting, and one order.
use super::{
    machine::{
        beside, join_all, join_the_last, kernel, nothing_is_left, run_the_first, run_the_last,
        start,
    },
    plain::{add, knows_of_its_end, launch, leaves},
    platform::{Loom, top, whole},
};
use crate::{Kill, Maker, drain_here};
use carrick_mem::{Owners, Ref, Space, Sys};
use std::{any::Any, boxed::Box, cell::RefCell};

scenarios! {
    a_child_comes_after_the_mark = a_child_comes_after_the_mark::<SHIPS>, Some(0);
    a_child_joins_a_memory_that_ends = a_child_joins::<SHIPS>, Some(1);
    an_exec_out_of_a_memory_that_ends = an_exec::<SHIPS>, Some(2);
    two_stay_for_their_last_words = two_stay::<SHIPS>, Some(1);
    all_of_a_memory_have_to_go = all_have_to_go::<SHIPS>, Some(0);
    a_memory_that_nobody_has_doesnt_end = nobody_has_it::<SHIPS>, Some(0);
}

type Memory<const SHIPS: bool> = Ref<Owners<Loom<SHIPS>>>;
/// How many memories end just now.
fn that_end<const SHIPS: bool>() -> u32 {
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.memories_that_end(&mut top())
}
/// The next CPU ends this memory.
fn ends_beside<const SHIPS: bool>(memory: &Memory<SHIPS>) {
    let memory = memory.clone();
    beside::<SHIPS>(move || {
        kernel::<SHIPS>().ends_memory(&mut top(), &memory);
    })
}

/// The memory is marked, and nobody has come to this program yet. It wants a child there, and that never begins: whoever goes over all programs
/// would never come to an end if they could make more. The program hears that way that it ends.
fn a_child_comes_after_the_mark<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.shares(cx, Maker::GoesOn, |cx, its| its.sleeps(cx));
        let memory = cx.space.owners().clone();
        assert!(memory.ends_as_a_whole(&mut cx.at), "nobody else ends it");
        let joins = its.commit(&mut cx.at, child).is_ok();
        assert!(!joins, "a child joins a memory that ends");
        knows_of_its_end(cx)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    assert_eq!(
        that_end::<SHIPS>(),
        0,
        "a memory has ended, and still counts"
    );
    nothing_is_left::<SHIPS>()
}
/// A program makes a child in its own memory, just as that ends. Either the child was there first, and then it ends too, or it never begins.
fn a_child_joins<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.shares(cx, Maker::GoesOn, |cx, its| its.sleeps(cx));
        let memory = cx.space.owners().clone();
        ends_beside::<SHIPS>(&memory);
        drop(memory);
        match its.commit(&mut cx.at, child) {
            Ok(_) => beside::<SHIPS>(run_the_last::<SHIPS>),
            Err(_) => knows_of_its_end(cx),
        }
        // Nobody but the end of its memory ends it.
        its.sleeps(cx)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    assert_eq!(
        that_end::<SHIPS>(),
        0,
        "a memory has ended, and still counts"
    );
    nothing_is_left::<SHIPS>()
}

/// A program goes on to another memory as its old one ends. Either it hears of that before it has gone on, and ends. Or it's no longer one of
/// those that end, and nothing waits for it.
fn an_exec<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let new = Space::new(&mut cx.at).expect("there is memory");
        ends_beside::<SHIPS>(&cx.space.owners().clone());
        if let Ok(sole) = cx.narrow() {
            let old = cx.commit_space(&sole, new);
            cx.reopen(sole);
            old.release(&mut cx.at, &cx.me);
            if cx.me.word().alive().is_ok() {
                // Its pages are on their way until this CPU has let go of the space.
                drain_here::<Loom<SHIPS>>(&mut cx.at.lend());
                assert_eq!(
                    that_end::<SHIPS>(),
                    0,
                    "a memory that nobody has ends still"
                );
                join_the_last::<SHIPS>();
                assert!(
                    cx.me.word().alive().is_ok(),
                    "it has another memory, and ends with its old one"
                )
            }
        }
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    nothing_is_left::<SHIPS>()
}

/// Two threads were killed, and each stays for its last word, for which there is no page. Then their memory ends.
fn two_stay<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, |cx, its| its.stays_for_its_last_word(cx));
        beside::<SHIPS>(run_the_last::<SHIPS>);
        let process = cx.process().clone();
        let memory = cx.space.owners().clone();
        beside::<SHIPS>(move || {
            process.end(&mut top(), Kill::Asked);
            drop(process);
            let is_the_first = kernel::<SHIPS>().ends_memory(&mut top(), &memory);
            assert!(is_the_first, "somebody has it, and nobody has ended it")
        });
        its.stays_for_its_last_word(cx)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    assert_eq!(
        that_end::<SHIPS>(),
        0,
        "a memory has ended, and still counts"
    );
    nothing_is_left::<SHIPS>()
}

/// Two programs have one memory. Somebody ends one, and then the other one. Nobody goes on then who has it, though nobody has ended it as a
/// whole.
fn all_have_to_go<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let child = its.shares(cx, Maker::GoesOn, leaves);
        let child = its
            .commit(&mut cx.at, child)
            .expect("nobody has ended anybody yet");
        let child = its.lives().who_is(&mut cx.at, child);
        let memory = cx.space.owners().clone();
        cx.process().clone().end(&mut cx.at, Kill::Asked);
        assert!(!memory.all_have_to_go(&mut cx.at), "the child goes on");
        child.end(&mut cx.at, Kill::Asked);
        child.end(&mut cx.at, Kill::Asked);
        assert!(
            memory.all_have_to_go(&mut cx.at),
            "neither of the two goes on"
        );
        assert_eq!(that_end::<SHIPS>(), 0, "nobody has ended it as a whole");
        beside::<SHIPS>(run_the_last::<SHIPS>)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    nothing_is_left::<SHIPS>()
}

std::thread_local! {
    /// The memory of a program that has gone.
    static KEPT: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
}
/// Somebody has chosen a memory, and its last program goes before the memory is marked. Then there is nothing to end.
fn nobody_has_it<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let parent = launch(kernel::<SHIPS>(), |cx, its| {
        let memory: Memory<SHIPS> = cx.space.owners().clone();
        KEPT.set(Some(Box::new(memory)));
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    drop(parent);
    let kept = KEPT.take().expect("the program has kept it");
    let memory = kept.downcast::<Memory<SHIPS>>().expect("that's what it is");
    let ends = kernel::<SHIPS>().ends_memory(&mut top(), &memory);
    assert!(!ends, "nobody has it, and it ends");
    drop(memory);
    nothing_is_left::<SHIPS>()
}
