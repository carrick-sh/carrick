//! A CPU with a pocket says nothing of what is on its way there (#5401). Whoever finds no memory waits for its answer, and that comes when its
//! list is empty. So these are the models of what must have come back, or been said, by then.
use super::{
    machine::{
        beside, catches_up, faults, idle_until_wake, join_all, on_count, on_pause, reach,
        register_wake, runs, sets_pockets, start_with, wait_for, wake_cpu,
    },
    memory::{Frame, TwoWithAList, pocket_over, range, refused, take, two_with_a_list},
    pieces::{answers_until, begins_a_pocket, drains, takes_the_rest},
    platform::{Loom, World, top, whole},
};
use carrick_arch::Pages;
use carrick_mem::{Leaves, Pieces, PocketSize, Sys};
use carrick_wire::Count;
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::{boxed::Box, iter, sync::Arc, vec::Vec};

scenarios! {
    a_page_is_on_the_list_of_a_cpu_with_a_pocket = a_page::<SHIPS>, Some(2), Some(2);
    a_list_becomes_alone_on_a_cpu_with_a_pocket = a_list::<SHIPS>, Some(1), Some(1);
    a_space_goes_on_a_cpu_with_a_pocket = a_space::<SHIPS>, Some(1), Some(1);
}

/// Each CPU may keep pieces, but no page of its own.
fn has_pockets<const SHIPS: bool>() {
    sets_pockets::<SHIPS>(PocketSize {
        pages: Pages(0),
        pieces: Pieces(4),
    })
}

/// CPU 1 lets go of the last page just before CPU 0 wants one. It has said nothing of that, and answers before it has run its list, as it does when
/// it finds no page itself.
fn a_page<const SHIPS: bool>() {
    start_with::<SHIPS>(128, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let free = takes_the_rest::<SHIPS>();
    let mut all: Vec<Frame<SHIPS>> = iter::from_fn(take::<SHIPS>).collect();
    let last = all.pop();
    drop(free);
    drains::<SHIPS>();
    has_pockets::<SHIPS>();
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        begins_a_pocket::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drop(last);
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
    assert!(page.is_some(), "no memory, and a page was on its way");
    over.store(true, SeqCst);
    wake_cpu(1);
    drop((page, rest));
    pocket_over(all)
}
/// CPU 1 makes a list of its own for a child, so the parent has the old one alone, and a page can come back that was left behind there. No page
/// comes back on CPU 1 itself.
fn a_list<const SHIPS: bool>() {
    let TwoWithAList {
        world,
        parent,
        child,
        keep_heap,
        piece,
        mut all,
        runs: free,
    } = two_with_a_list::<SHIPS>(&[8, 4]);
    drop(free);
    drains::<SHIPS>();
    has_pockets::<SHIPS>();
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    let moves = child.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        begins_a_pocket::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        on_count(Some(|what| {
            if what == Count::FrameOut {
                on_count(None);
                reach::<SHIPS>(3)
            }
        }));
        // As the kernel does it: whoever is in the middle of a long change answers there. The list is alone by then.
        on_pause(Some(|| {
            on_pause(None);
            idle_until_wake();
            catches_up::<SHIPS>();
            wait_for::<SHIPS>(4)
        }));
        let me = world.me(1);
        moves
            .change(&mut top(), &me, |m, at| {
                m.relocate(at, &me, range(1, 1000), range(1600, 1000), Leaves::Nothing)
            })
            .expect("relocate succeeds");
        drop(moves);
        answers_until::<SHIPS>(&its)
    });
    wait_for::<SHIPS>(1);
    let rest = takes_the_rest::<SHIPS>();
    // For the child's own list.
    drop(all.pop());
    drains::<SHIPS>();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    let page = take::<SHIPS>();
    assert!(page.is_some(), "no memory, and a list had become alone");
    reach::<SHIPS>(4);
    over.store(true, SeqCst);
    wake_cpu(1);
    drop((page, rest));
    join_all::<SHIPS>();
    drop((child, parent, keep_heap, piece));
    pocket_over(all)
}
/// A program was refused a page. The last count on its space goes on CPU 1, which has got a pocket since. Whoever comes later is refused only when
/// all of that is back, and has to hear that it is.
fn a_space<const SHIPS: bool>() {
    let (world, mut all, space, note) = refused::<SHIPS>();
    drop(all.split_off(all.len() - 12));
    drains::<SHIPS>();
    has_pockets::<SHIPS>();
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    let of_a_cpu = space.clone();
    space.lets_go(None);
    space.lets_go(Some(note));
    space.goes();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        begins_a_pocket::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        of_a_cpu.goes();
        answers_until::<SHIPS>(&its)
    });
    wait_for::<SHIPS>(1);
    for _ in 0..12 {
        all.push(take::<SHIPS>().expect("12 are free"))
    }
    note.goes();
    drains::<SHIPS>();
    faults::<SHIPS>(Box::leak(Box::default()));
    reach::<SHIPS>(2);
    // The last of these would wait for ever.
    let its: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    drop(its);
    over.store(true, SeqCst);
    wake_cpu(1);
    pocket_over(all)
}
