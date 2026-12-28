//! A page that comes back stays with its CPU, in the same pocket as those that the CPU has fetched (#5401). The scenarios of a pocket that
//! only takes are in `memory.rs`. This has the orders in which a page comes back just as somebody wants memory.
//!
//! The rules are at `Frames::pockets_it` and `pockets_in_a_hold` in `carrick-mem`, and they run here as they are. No kernel has a pocket yet.
//! So what a CPU does between two pieces of work, [`catches_up`], and before it sleeps, [`rests`], is written down here, in the order that the
//! kernel has to keep.
use super::{
    machine::{
        beside, enable_pockets, faults, idle_until_wake, join_the_last, reach, register_wake, runs,
        take_wake, wait_for, wake_cpu,
    },
    memory::{Frame, pocket_over, take, take_filler_after_refill, with_pocket_12},
    platform::{Loom, top, whole},
};
use crate::drain_here;
use carrick_arch::Pages;
use carrick_mem::{Buffer, Note, Sys};
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::{sync::Arc, vec::Vec};

// Each has at least one more CPU, which answers until it hears that the scenario is over.
scenarios! {
    a_page_comes_back_after_the_answer = after_the_answer::<SHIPS>, Some(2), Some(2);
    a_full_pocket_gives_half_after_the_question = half_after_the_question::<SHIPS>, Some(2), Some(2);
    two_in_line_while_pages_come_back = two_in_line::<SHIPS>, Some(2), Some(2);
    a_program_ends_into_a_pocket = ends_into_a_pocket::<SHIPS>, Some(2), Some(2);
    a_page_comes_back_just_before_a_sleep = just_before_a_sleep::<SHIPS>, Some(2), Some(2);
}

fn drains<const SHIPS: bool>() {
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
fn answers<const SHIPS: bool>() {
    (Loom::<SHIPS>::memory().frames).empty_pocket_if_asked(&mut top())
}
/// First the note that somebody wants something, then the list, then the question. That's `ThisCpu::catch_up`.
fn catches_up<const SHIPS: bool>() {
    let _ = take_wake();
    drains::<SHIPS>();
    answers::<SHIPS>()
}
/// The list first, or a page would come into a pocket that was just emptied.
fn rests<const SHIPS: bool>() {
    drains::<SHIPS>();
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.empty_pocket_before_sleep(&mut top());
    frames.check_pocket_is_empty()
}
/// This CPU has nothing to do but to answer, until the scenario is over.
fn answers_until<const SHIPS: bool>(over: &AtomicBool) {
    loop {
        catches_up::<SHIPS>();
        if over.load(SeqCst) {
            break;
        }
        rests::<SHIPS>();
        idle_until_wake()
    }
}
fn is_over(over: &AtomicBool) {
    over.store(true, SeqCst);
    wake_cpu(1)
}

/// CPU 1 has let go of a page, and it's on its list. Its pocket has three more. It gives those to whoever asks, and only then drains.
/// CPU 0 wants all four. The last one has to come to it, and not to a pocket that nobody knows of.
fn after_the_answer<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let page = take::<SHIPS>().expect("a pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drop(page);
        reach::<SHIPS>(3);
        // The same as when it finds no page itself, and stands in line: the pocket goes first, and the list as it sleeps.
        idle_until_wake();
        answers::<SHIPS>();
        answers_until::<SHIPS>(&its)
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    let pages: Vec<_> = (0..4).map(|_| take::<SHIPS>()).collect();
    assert!(
        pages.iter().all(Option::is_some),
        "no memory, and a page has come back"
    );
    is_over(&over);
    drop((pages, filler));
    pocket_over(all)
}

/// CPU 1's pocket is full, with two neighbours at its bottom, when one more page comes back. So it gives back the upper half, and CPU 0 may have
/// asked before or after that. CPU 0 wants the two neighbours, and what came back first doesn't help it.
fn half_after_the_question<const SHIPS: bool>() {
    let (world, mut all) = with_pocket_12::<SHIPS>(4);
    // No two of them are neighbours, and this scenario has all that are beside them.
    let [a, b, c] = [8, 4, 0].map(|nth| all.remove(nth));
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let two = [(); 2].map(|()| take::<SHIPS>().expect("a pocket of 4"));
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drop((a, b));
        drains::<SHIPS>();
        drop(c);
        reach::<SHIPS>(3);
        answers_until::<SHIPS>(&its);
        drop(two);
        rests::<SHIPS>()
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    let two = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(2));
    assert!(
        two.is_ok(),
        "no memory, and the lower half of a pocket had it"
    );
    is_over(&over);
    drop((two, filler));
    pocket_over(all)
}

/// Two CPUs want a page each. There are two: one in CPU 1's pocket, and one that comes back there. So the second in line waits for the same
/// pocket as the first, and hears of what came back after the first has its page.
fn two_in_line<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let [page, others @ ..] = [(); 3].map(|()| take::<SHIPS>().expect("a pocket of 4"));
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drop(page);
        reach::<SHIPS>(3);
        answers::<SHIPS>();
        answers_until::<SHIPS>(&its);
        drop(others);
        rests::<SHIPS>()
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    // Each keeps its page until the other one has its own. It stays here, because a wait would only be more orders for loom.
    let kept = Arc::new(std::sync::Mutex::new(None));
    let theirs = Arc::clone(&kept);
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let page = take::<SHIPS>();
        assert!(page.is_some(), "no memory, and a page has come back");
        *theirs.lock().expect("nobody panics with it") = page
    });
    let page = take::<SHIPS>();
    assert!(page.is_some(), "no memory, and a page has come back");
    join_the_last::<SHIPS>();
    is_over(&over);
    drop((
        page,
        kept.lock().expect("nobody panics with it").take(),
        filler,
    ));
    pocket_over(all)
}

/// CPU 1's program was refused a page, and it ends of it. What it had goes into the pocket of its CPU, and its end is over once
/// that CPU says that all is back. CPU 0's program wants a page meanwhile, and gets one.
fn ends_into_a_pocket<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    let theirs: Vec<Frame<SHIPS>> = (0..2).map(|_| take::<SHIPS>().expect("room")).collect();
    let rest: Vec<Frame<SHIPS>> = std::iter::from_fn(take::<SHIPS>).collect();
    enable_pockets::<SHIPS>(Pages(4));
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let note: &'static Note<Loom<SHIPS>> = Box::leak(Box::default());
        faults(note);
        assert!(take::<SHIPS>().is_none(), "nothing was free");
        assert!(note.is_here(), "its program goes on");
        reach::<SHIPS>(1);
        drop(theirs);
        note.goes();
        answers_until::<SHIPS>(&its)
    });
    wait_for::<SHIPS>(1);
    let mine: &'static Note<Loom<SHIPS>> = Box::leak(Box::default());
    faults(mine);
    let page = take::<SHIPS>();
    assert!(
        page.is_some(),
        "no memory, and a program's pages have come back"
    );
    is_over(&over);
    drop((page, rest));
    pocket_over(all)
}

/// CPU 1 lets go of a page as the last thing before it sleeps, and nobody wakes it for that. CPU 0 comes afterwards and wants all four.
fn just_before_a_sleep<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let page = take::<SHIPS>().expect("a pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drop(page);
        rests::<SHIPS>();
        reach::<SHIPS>(3)
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    let pages: Vec<_> = (0..4).map(|_| take::<SHIPS>()).collect();
    assert!(
        pages.iter().all(Option::is_some),
        "no memory, and a CPU sleeps with it"
    );
    drop((pages, filler));
    pocket_over(all)
}
