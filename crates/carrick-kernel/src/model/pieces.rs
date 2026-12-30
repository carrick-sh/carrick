//! Pieces of the heap stay with their CPU, in its pocket (#5401). To the heap they are out, so each keeps a page that nobody else can have.
//! Whoever finds no page asks for the pockets, and then all of that has to come back, in the order of `Frames::empty_pocket`.
//!
//! The heap itself keeps four pages of each size. So each scenario fills those first: otherwise no page would ever come back from it, and nothing
//! here would show anything.
use super::{
    machine::{
        beside, catches_up, idle_until_wake, join_the_last, reach, register_wake, runs,
        sets_pockets, start_with, wait_for, wake_cpu,
    },
    memory::{
        Frame, HALF_A_PAGE, could_end, needs_half_a_page, picker_is_through, picks_nobody,
        pocket_over, take,
    },
    platform::{Loom, World, top, whole},
};
use crate::drain_here;
use carrick_arch::Pages;
use carrick_mem::{Buffer, Bytes, Pieces, PocketSize, Sys};
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::{ptr::NonNull, sync::Arc, vec::Vec};

scenarios! {
    two_pockets_have_pieces_of_one_page = two_pockets::<SHIPS>, Some(1), Some(1);
    a_piece_is_on_the_list_as_its_cpu_answers = beside_the_answer::<SHIPS>, Some(2), Some(2);
    a_pocket_begins_beside_a_line = beside_a_line::<SHIPS>, Some(1), Some(1);
    a_cpu_without_a_bit_keeps_no_piece = without_a_bit::<SHIPS>, Some(2), Some(2);
    a_pocket_has_a_piece_and_no_page = only_a_piece::<SHIPS>, Some(1), Some(1);
}

type Piece<const SHIPS: bool> = Bytes<Loom<SHIPS>>;

pub(super) fn drains<const SHIPS: bool>() {
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
struct Start<const SHIPS: bool> {
    world: &'static World<SHIPS>,
    /// Somebody has these for the whole scenario.
    all: Vec<Frame<SHIPS>>,
    /// They are one page, and nobody has any other piece of it.
    halves: [Piece<SHIPS>; 2],
}
/// 12 of 128 pages are free, in a run of 8 and one of 4. That's enough for a pocket to begin, and each may have 4 pieces of each size, and no page.
fn start<const SHIPS: bool>() -> Start<SHIPS> {
    start_with::<SHIPS>(128, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let free =
        [8, 4].map(|n| Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(n)).expect("room"));
    let half = || Piece::<SHIPS>::new(&mut top(), &[0; HALF_A_PAGE]).expect("room");
    let mut pieces: Vec<_> = (0..10).map(|_| half()).collect();
    let halves = [(); 2].map(|()| pieces.pop().expect("there are ten"));
    let frames = &Loom::<SHIPS>::memory().frames;
    let [one, other] = halves
        .each_ref()
        .map(|half| frames.frame_at(NonNull::from(&half[0])));
    assert_eq!(one, other, "they are one page");
    let all = std::iter::from_fn(take::<SHIPS>).collect();
    drop((free, pieces));
    drains::<SHIPS>();
    sets_pockets::<SHIPS>(PocketSize {
        pages: Pages(0),
        pieces: Pieces(4),
    });
    Start { world, all, halves }
}
/// A CPU gets its bit at the end of a drain, if there is enough memory.
pub(super) fn begins_a_pocket<const SHIPS: bool>() {
    drop(take::<SHIPS>().expect("12 are free"));
    drains::<SHIPS>()
}
/// Nobody else finds a page from here on, until this goes.
pub(super) fn takes_the_rest<const SHIPS: bool>() -> [Buffer<Loom<SHIPS>>; 2] {
    [8, 4].map(|n| Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(n)).expect("they are free"))
}
/// This CPU has nothing to do but to answer, until the scenario is over.
pub(super) fn answers_until<const SHIPS: bool>(over: &AtomicBool) {
    loop {
        catches_up::<SHIPS>();
        if over.load(SeqCst) {
            break;
        }
        idle_until_wake()
    }
    drains::<SHIPS>();
    (Loom::<SHIPS>::memory().frames).empty_pocket(&mut top().lend());
}

/// CPUs 1 and 2 have a half of the same page each, in their pockets, and sleep. CPU 0 wants a page, and that's the only one. It has to come back
/// although no CPU has all of it.
fn two_pockets<const SHIPS: bool>() {
    let Start { world, all, halves } = start::<SHIPS>();
    let over = Arc::new(AtomicBool::new(false));
    for (cpu, half) in (1..).zip(halves) {
        let its = Arc::clone(&over);
        beside::<SHIPS>(move || {
            runs(world.me(cpu as usize));
            register_wake();
            wait_for::<SHIPS>(cpu - 1);
            begins_a_pocket::<SHIPS>();
            drop(half);
            drains::<SHIPS>();
            reach::<SHIPS>(cpu);
            answers_until::<SHIPS>(&its)
        })
    }
    wait_for::<SHIPS>(2);
    let rest = takes_the_rest::<SHIPS>();
    let page = take::<SHIPS>();
    assert!(page.is_some(), "no memory, and two pockets had a page");
    over.store(true, SeqCst);
    (1..=2).for_each(wake_cpu);
    drop((page, rest));
    pocket_over(all)
}
/// CPU 1 has one half in its pocket and the other one on its list. It answers before it has run that list, as it does when it finds no page
/// itself.
fn beside_the_answer<const SHIPS: bool>() {
    let Start { world, all, halves } = start::<SHIPS>();
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        begins_a_pocket::<SHIPS>();
        let [one, other] = halves;
        drop(one);
        drains::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drop(other);
        reach::<SHIPS>(3);
        idle_until_wake();
        (Loom::<SHIPS>::memory().frames).empty_pocket_if_asked(&mut top().lend());
        answers_until::<SHIPS>(&its)
    });
    wait_for::<SHIPS>(1);
    let rest = takes_the_rest::<SHIPS>();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    let page = take::<SHIPS>();
    assert!(
        page.is_some(),
        "no memory, and a CPU had both halves of a page"
    );
    over.store(true, SeqCst);
    wake_cpu(1);
    drop((page, rest));
    pocket_over(all)
}
/// CPU 1 lets go of a page's last pieces when no page is free. So it gets no bit, nobody would ever ask it, and the pieces go to all.
fn without_a_bit<const SHIPS: bool>() {
    let Start { world, all, halves } = start::<SHIPS>();
    let rest = takes_the_rest::<SHIPS>();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        drop(halves);
        reach::<SHIPS>(1);
        drains::<SHIPS>();
        (Loom::<SHIPS>::memory().frames).empty_pocket_if_asked(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let page = take::<SHIPS>();
    assert!(
        page.is_some(),
        "no memory, and a CPU kept both halves of a page"
    );
    drop((page, rest));
    pocket_over(all)
}
/// CPU 1 has one half of a page in its pocket, and CPU 0 the other one. No other piece of that size is spare, and no page is free. CPU 0 can't do
/// without such a piece, and asks. The answer brings no page, but the piece is enough. So nobody ends for it.
fn only_a_piece<const SHIPS: bool>() {
    let Start { world, all, halves } = start::<SHIPS>();
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    let [one, stays] = halves;
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        begins_a_pocket::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drop(one);
        drains::<SHIPS>();
        reach::<SHIPS>(3);
        answers_until::<SHIPS>(&its)
    });
    wait_for::<SHIPS>(1);
    let space = could_end::<SHIPS>();
    let frames = &Loom::<SHIPS>::memory().frames;
    let free = || frames.free(&mut top().lend());
    let half = || Piece::<SHIPS>::new(&mut top(), &[0; HALF_A_PAGE]).expect("room");
    // Until it has to cut a page, and then the other half of that one too.
    let before = free();
    let mut pieces = Vec::new();
    while free() == before {
        pieces.push(half())
    }
    pieces.push(half());
    let rest: Vec<_> = (0..free().0)
        .map(|_| take::<SHIPS>().expect("it's free"))
        .collect();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    picks_nobody::<SHIPS>(world, 2);
    let piece = needs_half_a_page::<SHIPS>();
    picker_is_through(space);
    over.store(true, SeqCst);
    wake_cpu(1);
    drop((piece, pieces, stays, rest));
    pocket_over(all)
}
/// CPUs 0 and 2 want two neighbours each, and there are none. But 12 pages are free, so there is enough for a pocket. CPU 1 has a page on its list,
/// and gets no bit if that comes back while they stand in line: whoever is second would wait for its pocket, and nobody would ask for that.
/// Nor while they look for unused pages, because they have asked for all pockets before that.
fn beside_a_line<const SHIPS: bool>() {
    let Start {
        world,
        mut all,
        halves,
    } = start::<SHIPS>();
    let rest = takes_the_rest::<SHIPS>();
    // Every second one of these is free, so no two of them are neighbours.
    let mut free = Vec::new();
    for nth in (0..13).rev() {
        free.push(all.remove(2 * nth))
    }
    let last = free.pop();
    drop(free);
    drains::<SHIPS>();
    (Loom::<SHIPS>::memory().frames).empty_pocket(&mut top().lend());
    let wants_two = || {
        let two = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(2));
        assert!(two.is_err(), "no two of them are neighbours");
    };
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        drop(last);
        reach::<SHIPS>(1);
        answers_until::<SHIPS>(&its)
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        wants_two()
    });
    wait_for::<SHIPS>(1);
    wants_two();
    join_the_last::<SHIPS>();
    over.store(true, SeqCst);
    wake_cpu(1);
    drop((rest, halves));
    pocket_over(all)
}
