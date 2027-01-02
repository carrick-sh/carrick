//! The line for memory that is on its way back (#4964), with `carrick-mem`'s own code. `Line` in its `frames.rs` has the rule. Here the bits
//! that say who gives are loom's, so whoever reads one without the lock may see an old value.
//!
//! And a fork beside another thread's touch (#4821): a page that maybe nobody has used never has two owners. `space/unused.rs` has that rule.
use super::{
    machine::{
        beside, catches_up, enable_pockets, have_pages, idle_until_wake, join_all, nothing_is_left,
        on_before_claim, on_before_pocket_fill, on_claim, on_count, on_pause, reach, register_wake,
        runs, start_with, wait_for, wake_cpu,
    },
    platform::{Loom, World, top, whole},
};
use crate::drain_here;
use carrick_arch::{Access, CpuId, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_mem::{
    Allowed, Array, Buffer, Bytes, Counted, Goes, Leaves, MapError, Mapped, Mark, NewMapping,
    Owner, Picked, PocketCpus, Ref, Space, Sys, TakeError, Transfer, UserRange,
};
use carrick_wire::{Count, Racy};
use loom::sync::atomic::{
    AtomicBool, AtomicU32,
    Ordering::{AcqRel, Acquire, Release},
};
use std::{
    iter, ptr,
    sync::{Arc, Mutex},
};

/// So many frames are enough for a kernel, and few are left. Whoever wants none to be free takes them all.
const FEW: usize = 64;
const WRITE: Rights = Rights {
    write: true,
    execute: false,
};
const READ: Rights = Rights {
    write: false,
    execute: false,
};

// With the kernel's one lock, a fork and a touch take that dozens of times. A third forced switch would take a minute there.
scenarios! {
    two_cpus_and_a_frame_for_each = || enough::<SHIPS>(2, 2), Some(4), Some(4);
    three_cpus_and_a_frame_for_each = || enough::<SHIPS>(3, 2), Some(3), Some(3);
    a_frame_that_somebody_has_heard_of = heard_of::<SHIPS>, None, None;
    the_next_in_line_has_heard_of_a_frame = the_next_has_heard::<SHIPS>, Some(3), Some(3);
    a_frame_beside_a_piece = beside_a_piece::<SHIPS>, Some(3), Some(3);
    two_programs_let_go_of_a_space = two_let_go::<SHIPS>, Some(3), Some(3);
    a_cpu_still_has_the_space = is_the_last::<SHIPS>, Some(2), Some(2);
    // `AForkSettlesTooEarly` is found with one lock. With many and three switches, that took most of the runner's limit (#5323).
    a_frame_comes_as_somebody_is_picked = comes_late::<SHIPS>, Some(1), Some(1);
    nobody_could_end = nobody_is_left::<SHIPS>, Some(3), Some(3);
    nobody_could_end_for_two = nobody_is_left_for_two::<SHIPS>, Some(1), Some(1);
    the_picker_has_the_last_count = picker_has_the_last::<SHIPS>, Some(1), Some(1);
    // Only a check that all is well: with one forced switch it stays green with `TheMarkForgetsWhoWent`. The next one shows that.
    a_parent_ends_beside_the_choice = || moves_on::<SHIPS>(By::AFork, Picks::Once), Some(1), Some(1);
    // `TheMarkForgetsWhoWent` takes two forced switches, and those take about two minutes. So only this one has them, with the kernel's one lock.
    an_execve_ends_beside_the_choice = || moves_on::<SHIPS>(By::AnExecve, Picks::Once), Some(1), Some(2);
    // How often the picker begins anew. With one forced switch that is once at most. Only two bring it to the bound of two, and take too long.
    the_picker_comes_to_an_end = || moves_on::<SHIPS>(By::AFork, Picks::UntilTheNewOneEnds), Some(1), Some(1);
    a_touch_beside_a_fork = touches_beside_a_fork::<SHIPS>, Some(3), Some(2);
    a_list_becomes_alone_beside_a_waiter = list_alone::<SHIPS, true>, Some(1), Some(1);
    a_list_becomes_alone_concurrently = list_alone::<SHIPS, false>, Some(1), Some(1);
    a_child_ends_beside_a_fork = child_ends_beside_fork::<SHIPS>, Some(2), Some(2);
    two_shared_touches_same_page = shared_touches_same_page::<SHIPS>, Some(2), Some(2);
    two_shared_touches_different_pages = shared_touches_different_pages::<SHIPS>, Some(2), Some(2);
    // With RwWord, Some(2) explores >530k orders (~300s); Some(1) runs in ~11-14s and still
    // catches ASharedTouchClaimsAfterEntry (Some(0) does not).
    a_third_cpu_reads_between_claim_and_entry = third_cpu_reads_between_claim_and_entry::<SHIPS>, Some(1), Some(1);
    two_looks_beside_a_touch = two_looks_beside_a_touch::<SHIPS>, Some(2), Some(2);
    a_shared_touch_beside_mprotect = shared_touch_beside_mprotect::<SHIPS>, Some(2), Some(2);
    a_shared_touch_beside_munmap = shared_touch_beside_munmap::<SHIPS>, Some(2), Some(2);
    a_shared_touch_beside_fork = shared_touch_beside_fork::<SHIPS>, Some(2), Some(2);
    a_pocket_holder_that_is_idle = pocket_holder_idle::<SHIPS>, Some(2), Some(2);
    a_pocket_holder_that_computes = pocket_holder_computes::<SHIPS>, Some(2), Some(2);
    a_refill_in_the_middle = pocket_refill_in_middle::<SHIPS>, Some(2), Some(2);
    a_pocket_holder_taking_its_last_page = pocket_holder_last_page::<SHIPS>, Some(2), Some(2);
    two_in_line_for_a_pocket = pocket_two_in_line::<SHIPS>, Some(1), Some(1);
    two_in_line_for_one_page = pocket_two_in_line_one_page::<SHIPS>, Some(1), Some(1);
    two_rounds_ask_the_same_pocket = pocket_two_rounds::<SHIPS>, Some(1), Some(1);
    unused_pages_stay_until_pockets_are_empty = pocket_before_unused::<SHIPS>, Some(2), Some(2);
    a_refill_beside_a_line = pocket_refill_beside_line::<SHIPS>, Some(2), Some(2);
    a_refill_beside_a_look = pocket_refill_beside_look::<SHIPS>, Some(2), Some(2);
    own_pocket_is_emptied_before_wait = own_pocket_emptied_before_wait::<SHIPS>, None, None;
    a_long_run_asks_pockets = pocket_long_run::<SHIPS>, Some(2), Some(2);
    a_refusal_beside_pockets = pocket_program_ends::<SHIPS>, Some(2), Some(2);
    a_piece_is_enough_for_whoever_waits = piece_is_enough::<SHIPS>, Some(1), Some(1);
    a_page_is_cut_for_two = cut_for_two::<SHIPS>, Some(1), Some(1);
}
pub(super) type Frame<const SHIPS: bool> = Counted<Loom<SHIPS>>;
pub(super) fn take<const SHIPS: bool>() -> Option<Frame<SHIPS>> {
    Loom::<SHIPS>::memory().frames.take(&mut top()).ok()
}
/// So many CPUs with a thread each. `n` frames are free, and somebody has all others. This CPU is the first.
pub(super) fn with_free<const SHIPS: bool>(n: usize) -> (&'static World<SHIPS>, Vec<Frame<SHIPS>>) {
    start_with::<SHIPS>(FEW, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let free: Vec<_> = (0..n).map(|_| take::<SHIPS>().expect("room")).collect();
    let all = iter::from_fn(take::<SHIPS>).collect();
    drop(free);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    (world, all)
}
pub(super) fn over<const SHIPS: bool>(all: Vec<Frame<SHIPS>>) {
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    drop(all);
    nothing_is_left::<SHIPS>()
}
/// Each CPU wants one frame at a time, so many times, and there is one for each. So nobody is ever refused.
fn enough<const SHIPS: bool>(cpus: usize, times: usize) {
    let (world, all) = with_free::<SHIPS>(cpus);
    let each = move || {
        for _ in 0..times {
            // It's on this CPU's list from here on, until the CPU sleeps or is done.
            drop(take::<SHIPS>().expect("no memory, and nobody had more than one frame"))
        }
    };
    for cpu in 1..cpus {
        beside::<SHIPS>(move || {
            runs(world.me(cpu));
            each()
        })
    }
    each();
    over(all)
}
/// The other CPU drops the last frame, and says so without any lock. Whoever has heard that gets it.
fn heard_of<const SHIPS: bool>() {
    let (_, mut all) = with_free::<SHIPS>(0);
    let last = all.pop();
    beside::<SHIPS>(move || {
        drop(last);
        reach::<SHIPS>(1)
    });
    wait_for::<SHIPS>(1);
    let frame = take::<SHIPS>();
    assert!(frame.is_some(), "no memory, and it had heard of a frame");
    drop(frame);
    over(all)
}
/// Two CPUs want a frame, and two frames are on their way: one CPU's own, and one of a third CPU, which looks for none itself. This CPU has
/// heard of that one. So it gets one too if it's the next in line, and isn't refused by what the first one waited for.
fn the_next_has_heard<const SHIPS: bool>() {
    let (world, mut all) = with_free::<SHIPS>(0);
    let (own, another) = (all.pop(), all.pop());
    beside::<SHIPS>(move || {
        runs(world.me(1));
        drop(own);
        drop(take::<SHIPS>().expect("no memory, and it had given a frame itself"))
    });
    beside::<SHIPS>(move || {
        drop(another);
        reach::<SHIPS>(1)
    });
    wait_for::<SHIPS>(1);
    drop(take::<SHIPS>().expect("no memory, and the next in line had heard of a frame"));
    over(all)
}
/// The same, and a third CPU gives a piece of the heap, which is no frame. Whoever waits has to wait for the other one too.
fn beside_a_piece<const SHIPS: bool>() {
    let (_, mut all) = with_free::<SHIPS>(0);
    drop(all.pop());
    let piece = Bytes::<Loom<SHIPS>>::new(&mut top(), &[0; 64]).expect("a frame to cut");
    // The heap may have had a piece already.
    all.extend(iter::from_fn(take::<SHIPS>));
    let last = all.pop();
    beside::<SHIPS>(move || drop(piece));
    beside::<SHIPS>(move || {
        drop(last);
        reach::<SHIPS>(1)
    });
    wait_for::<SHIPS>(1);
    let frame = take::<SHIPS>();
    assert!(frame.is_some(), "no memory, and it had heard of a frame");
    drop(frame);
    over(all)
}
/// Two of these are a page.
pub(super) const HALF_A_PAGE: usize = 2048;
/// Somebody needs a piece of that size as a program that touches a page does: it can't go on without, and only a memory's end would help it.
pub(super) fn needs_half_a_page<const SHIPS: bool>() -> Array<u8, Loom<SHIPS>> {
    let mut piece = Array::new();
    let done = piece.reserve_needed(&mut top(), HALF_A_PAGE);
    assert!(done.is_ok(), "no memory, and a piece was there");
    let end = (Loom::<SHIPS>::memory().frames).memories_that_end(&mut top());
    assert_eq!(end, 0, "a memory ends, and a piece was there");
    piece
}
/// A memory with one program, which would end if somebody had to.
pub(super) fn could_end<const SHIPS: bool>() -> Ref<Space<Loom<SHIPS>>> {
    let space = Space::<Loom<SHIPS>>::new(&mut top()).expect("one for its root, and two to cut");
    space.is_for_one_more(&mut top());
    space
}
/// The next CPU is the picker's. While a program lives, nobody has to end here.
pub(super) fn picks_nobody<const SHIPS: bool>(world: &'static World<SHIPS>, cpu: usize) {
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.somebody_picks(&mut top());
    beside::<SHIPS>(move || {
        let me = world.me(cpu);
        runs(world.me(cpu));
        loop {
            let turn = frames.waits_until_dry(&mut top(), &me);
            let chosen = Loom::<SHIPS>::memory().who_ends(&mut top().lend());
            drain_here::<Loom<SHIPS>>(&mut top().lend());
            match frames.marks(&mut top(), &me, turn, chosen) {
                Picked::Ends(_) => panic!("a memory ends, and a piece was there"),
                Picked::NobodyIsLeft => break,
                Picked::IsOld(chosen) => drop(chosen),
            }
        }
    })
}
/// The program ends by itself. Then nobody is left who could end, so the picker is through.
pub(super) fn picker_is_through<const SHIPS: bool>(space: Ref<Space<Loom<SHIPS>>>) {
    let owners = space.owners().clone();
    owners.has_to_go(&mut top());
    let _nobody_has_it = space.lets_go(&mut top());
    drop(space);
    owners.closes(&mut top());
    drop(owners);
    let frames = &Loom::<SHIPS>::memory().frames;
    let its: Vec<_> = iter::from_fn(|| frames.take_needed(&mut top()).ok()).collect();
    drop(its)
}
fn half<const SHIPS: bool>() -> Option<Bytes<Loom<SHIPS>>> {
    Bytes::new(&mut top(), &[0; HALF_A_PAGE]).ok()
}
/// Takes every free frame, and then every half of a page that is spare. There may be some from the start: how big the kernel's own objects are
/// depends on the CPU and on the build, and one of them may have the other half (#5677).
fn has_every_half<const SHIPS: bool>(all: &mut Vec<Frame<SHIPS>>) -> Vec<Bytes<Loom<SHIPS>>> {
    all.extend(iter::from_fn(take::<SHIPS>));
    iter::from_fn(half::<SHIPS>).collect()
}
/// Somebody can't do without a piece of the heap. No piece is spare and no frame is free, but another CPU has a piece on its list, and nothing
/// else. It brings no frame, because somebody has the other half of its page. The piece is enough, so nobody ends.
fn piece_is_enough<const SHIPS: bool>() {
    let (world, mut all) = with_free::<SHIPS>(4);
    let space = could_end::<SHIPS>();
    let mut pieces = has_every_half(&mut all);
    // One page is cut now, and both halves are out.
    drop(all.pop());
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let last = half::<SHIPS>().expect("a frame to cut");
    pieces.push(half::<SHIPS>().expect("somebody has the other half"));
    picks_nobody::<SHIPS>(world, 1);
    beside::<SHIPS>(move || {
        drop(last);
        reach::<SHIPS>(1)
    });
    wait_for::<SHIPS>(1);
    let piece = needs_half_a_page::<SHIPS>();
    picker_is_through(space);
    drop((piece, pieces));
    over(all)
}
/// Two CPUs can't do without half a page, and a single frame is free. Whoever gets that cuts it, and the other half is enough for the other one.
fn cut_for_two<const SHIPS: bool>() {
    let (world, mut all) = with_free::<SHIPS>(4);
    let space = could_end::<SHIPS>();
    let pieces = has_every_half(&mut all);
    drop(all.pop());
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    picks_nobody::<SHIPS>(world, 1);
    let theirs = Arc::new(Mutex::new(None));
    let its = theirs.clone();
    beside::<SHIPS>(move || {
        runs(world.me(2));
        *its.lock().unwrap() = Some(needs_half_a_page::<SHIPS>());
        reach::<SHIPS>(1)
    });
    let piece = needs_half_a_page::<SHIPS>();
    wait_for::<SHIPS>(1);
    picker_is_through(space);
    drop((piece, theirs.lock().unwrap().take(), pieces));
    over(all)
}

/// A count on a space. Loom doesn't see the number in a [`Ref`], and so it doesn't know that whoever drops the last one sees all that
/// the others did before. This says that to it.
#[derive(Clone)]
struct Has<const SHIPS: bool> {
    space: Ref<Space<Loom<SHIPS>>>,
    seen: &'static AtomicU32,
}
impl<const SHIPS: bool> Has<SHIPS> {
    /// A program lets go of the space, and closes.
    fn lets_go(&self) {
        let _nobody_has_it = self.space.lets_go(&mut top());
        self.space.owners().closes(&mut top())
    }
    fn goes(self) {
        self.seen.fetch_add(1, AcqRel);
        drop(self.space)
    }
}
/// Two programs have one memory, which ends as a whole, and nobody has a free frame.
fn ends_as_a_whole<const SHIPS: bool>() -> (Vec<Frame<SHIPS>>, Has<SHIPS>) {
    let (_, mut all) = with_free::<SHIPS>(3);
    let space = Space::<Loom<SHIPS>>::new(&mut top());
    let space = space.expect("one for its root, and two to cut");
    for _ in 0..2 {
        space.is_for_one_more(&mut top());
        space.owners().has_to_go(&mut top())
    }
    all.extend(iter::from_fn(take::<SHIPS>));
    assert!(
        space.owners().ends_as_a_whole(&mut top()),
        "two programs have it"
    );
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    (all, Has { space, seen })
}
/// Both let go at the same moment. Exactly one of the two is the last: the space itself looks when it goes. Whoever wants frames meanwhile
/// waits until the memory has ended, gets what the space had, and then hears that there is none.
fn two_let_go<const SHIPS: bool>() {
    let (all, space) = ends_as_a_whole::<SHIPS>();
    let theirs = space.clone();
    beside::<SHIPS>(move || {
        theirs.lets_go();
        theirs.goes()
    });
    space.lets_go();
    space.goes();
    // If the memory never ended, the last of these would wait for ever.
    let its: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    assert!(!its.is_empty(), "no memory, and a space has gone");
    drop(its);
    over(all)
}
/// Both programs have closed. But a CPU still has a count on the space, and drops it only now. Whoever stands in line waits for that, and gets a
/// frame.
fn is_the_last<const SHIPS: bool>() {
    let (all, space) = ends_as_a_whole::<SHIPS>();
    let of_a_cpu = space.clone();
    space.lets_go();
    space.lets_go();
    beside::<SHIPS>(move || of_a_cpu.goes());
    space.goes();
    let frame = take::<SHIPS>();
    assert!(frame.is_some(), "no memory, and a space was on its way");
    drop(frame);
    over(all)
}
/// The kernel's own picker has found the line dry. Before it has chosen, somebody drops a frame, which is still on that CPU's list. That's
/// enough for whoever is in line. So the mark, which comes after that, is for nobody.
fn comes_late<const SHIPS: bool>() {
    let (world, mut all) = with_free::<SHIPS>(3);
    let space = Space::<Loom<SHIPS>>::new(&mut top());
    let space = space.expect("one for its root, and two to cut");
    space.is_for_one_more(&mut top());
    all.extend(iter::from_fn(take::<SHIPS>));
    let last = all.pop();
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.somebody_picks(&mut top());
    beside::<SHIPS>(move || {
        let me = world.me(1);
        runs(world.me(1));
        let turn = frames.waits_until_dry(&mut top(), &me);
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        let chosen = Loom::<SHIPS>::memory().who_ends(&mut top().lend());
        let picked = frames.marks(&mut top(), &me, turn, chosen);
        assert!(
            matches!(picked, Picked::IsOld(_)),
            "a memory ends, and a frame was on its way"
        )
    });
    beside::<SHIPS>(move || {
        wait_for::<SHIPS>(1);
        drop(last);
        reach::<SHIPS>(2)
    });
    drop(frames.take_needed(&mut top()).expect("a frame was enough"));
    join_all::<SHIPS>();
    space.owners().has_to_go(&mut top());
    let owners = space.owners().clone();
    space.lets_go(&mut top());
    drop(space);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    owners.closes(&mut top());
    drop(owners);
    over(all)
}
/// A fork is given up while the picker looks at what it has made. No program ever had that, so its end is no new turn of the line. If the picker lets
/// go of it last, all of it is on the picker's own CPU, and that's enough for whoever is in line. So the program that is there lives on.
fn picker_has_the_last<const SHIPS: bool>() {
    let (world, mut all) = with_free::<SHIPS>(4);
    let space = || Space::<Loom<SHIPS>>::new(&mut top()).expect("two roots, and two to cut");
    let lives = space();
    lives.is_for_one_more(&mut top());
    let given_up = space();
    all.extend(iter::from_fn(take::<SHIPS>));
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.somebody_picks(&mut top());
    let has_gone: &AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    beside::<SHIPS>(move || {
        wait_for::<SHIPS>(1);
        drop(given_up);
        has_gone.store(true, Release);
        drain_here::<Loom<SHIPS>>(&mut top().lend())
    });
    beside::<SHIPS>(move || {
        let me = world.me(1);
        runs(world.me(1));
        let turn = frames.waits_until_dry(&mut top(), &me);
        reach::<SHIPS>(1);
        let chosen = Loom::<SHIPS>::memory().who_ends(&mut top().lend());
        let was_enough = has_gone.load(Acquire);
        let picked = frames.marks(&mut top(), &me, turn, chosen);
        let ends = matches!(picked, Picked::Ends(_));
        assert!(
            !(ends && was_enough),
            "a program ends, and memory was on its way"
        );
        drop(picked);
        let owners = lives.owners().clone();
        owners.has_to_go(&mut top());
        let _nobody_has_it = lives.lets_go(&mut top());
        drop(lives);
        owners.closes(&mut top())
    });
    all.push(frames.take_needed(&mut top()).expect("something ends"));
    join_all::<SHIPS>();
    over(all)
}
/// Somebody can't do without a page, and there is no memory that could end. The picker says so, and nobody waits for ever.
fn nobody_is_left<const SHIPS: bool>() {
    let (world, all) = with_free::<SHIPS>(0);
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.somebody_picks(&mut top());
    beside::<SHIPS>(move || {
        let me = world.me(1);
        runs(world.me(1));
        let turn = frames.waits_until_dry(&mut top(), &me);
        let chosen = Loom::<SHIPS>::memory().who_ends(&mut top().lend());
        assert!(chosen.is_none(), "no memory is there");
        let picked = frames.marks(&mut top(), &me, turn, chosen);
        assert!(matches!(picked, Picked::NobodyIsLeft), "it says so")
    });
    let heard = frames.take_needed(&mut top()).err();
    assert_eq!(heard, Some(TakeError::NoMemory), "what it hears");
    over(all)
}
/// The same with two in line. "Nobody is left" is for the first of them alone: by the time that the other one is the first, something may have
/// come, so the picker looks again. Here nothing comes, and it says so twice.
fn nobody_is_left_for_two<const SHIPS: bool>() {
    let (world, all) = with_free::<SHIPS>(0);
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.somebody_picks(&mut top());
    beside::<SHIPS>(move || {
        let me = world.me(1);
        runs(world.me(1));
        for _ in 0..2 {
            let turn = frames.waits_until_dry(&mut top(), &me);
            let chosen = Loom::<SHIPS>::memory().who_ends(&mut top().lend());
            let picked = frames.marks(&mut top(), &me, turn, chosen);
            assert!(matches!(picked, Picked::NobodyIsLeft), "it says so")
        }
    });
    let asks = move || {
        let heard = frames.take_needed(&mut top()).err();
        assert_eq!(heard, Some(TakeError::NoMemory), "what it hears")
    };
    beside::<SHIPS>(move || {
        runs(world.me(2));
        asks()
    });
    asks();
    over(all)
}
/// How a program goes on in another memory than before.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    /// Its child does, and it ends itself.
    AFork,
    AnExecve,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Picks {
    Once,
    UntilTheNewOneEnds,
}
/// The picker goes over all memories, from the newest to the oldest. It has passed the newest one, which no program has yet: a fork or an
/// `execve` has begun and still makes it. Now that gets its program, and before the picker comes to the old one, that has gone. So it has
/// met neither. But there was a program all the while, so nobody may hear that there is no memory, and what the old one had is enough.
///
/// If it goes on until the new one ends, somebody wants more frames after that, and the new memory is the only one that could end. The picker
/// begins anew only as often as a memory has lost its last program or somebody has left the line, and it finds the new one in the end.
fn moves_on<const SHIPS: bool>(by: By, picks: Picks) {
    let (world, mut all) = with_free::<SHIPS>(4);
    let space = || Space::<Loom<SHIPS>>::new(&mut top()).expect("two roots, and two to cut");
    let old = space();
    old.is_for_one_more(&mut top());
    let new = space();
    all.extend(iter::from_fn(take::<SHIPS>));
    let frames = &Loom::<SHIPS>::memory().frames;
    frames.somebody_picks(&mut top());
    let is_over: &AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let left = Arc::new(Mutex::new(None));
    let stays = left.clone();
    let its = new.clone();
    // Whoever drops the last count on a space sees all that the others did before that. Loom doesn't see that number: see `Has`.
    let seen: &AtomicU32 = Box::leak(Box::new(AtomicU32::new(0)));
    let sees = move || seen.fetch_add(1, AcqRel);
    let ends = move |space: Ref<Space<Loom<SHIPS>>>| {
        let owners = space.owners().clone();
        owners.has_to_go(&mut top());
        let _nobody_has_it = space.lets_go(&mut top());
        sees();
        drop(space);
        owners.closes(&mut top())
    };
    beside::<SHIPS>(move || {
        wait_for::<SHIPS>(1);
        its.is_for_one_more(&mut top());
        sees();
        drop(its);
        match by {
            By::AFork => ends(old),
            By::AnExecve => {
                let _nobody_has_it = (old.owners()).becomes_another(&mut top(), Owner::GoesOn);
                sees();
                drop(old)
            }
        }
    });
    beside::<SHIPS>(move || {
        let me = world.me(1);
        runs(world.me(1));
        // Bare: a count of rounds.
        let mut again = 0;
        let new_one_ends = loop {
            let turn = frames.waits_until_dry(&mut top(), &me);
            if again == 0 {
                reach::<SHIPS>(1)
            }
            let chosen = Loom::<SHIPS>::memory().who_ends(&mut top().lend());
            sees();
            match frames.marks(&mut top(), &me, turn, chosen) {
                Picked::Ends(memory) if ptr::eq(&*memory, &**new.owners()) => break true,
                // It hadn't gone yet, and does so by itself.
                Picked::Ends(_) => (),
                Picked::NobodyIsLeft => panic!("nobody is left, and a program lives"),
                Picked::IsOld(chosen) => {
                    drop(chosen);
                    again += 1;
                    assert!(again <= 2, "one memory has gone, and one frame has come")
                }
            }
            if picks == Picks::Once {
                break false;
            }
        };
        is_over.store(true, Release);
        if new_one_ends {
            ends(new)
        } else {
            *stays.lock().expect("nobody panicked") = Some(new)
        }
    });
    loop {
        let frame = frames.take_needed(&mut top());
        all.push(frame.expect("a program lived, or a memory was on its way"));
        if picks == Picks::Once || is_over.load(Acquire) {
            break;
        }
    }
    join_all::<SHIPS>();
    if let Some(new) = left.lock().expect("nobody panicked").take() {
        ends(new)
    }
    over(all)
}

fn va(page: u64) -> UserVa {
    UserVa::new((1 << 21) + page * PAGE as u64).expect("user address")
}
pub(super) fn range(first: u64, n: usize) -> VaRange {
    VaRange {
        start: va(first),
        pages: Pages(n),
    }
}
/// A shared list drops from 2 owners to 1 (`Layout::own` inside `mremap`) with no frame freed and no other
/// `gives_soon` on that CPU, while another CPU is already asleep in `free.line` (or joining concurrently) waiting on
/// a third CPU whose heap piece frees no frame (#5045).
///
/// With `ORDERED = true`, CPU 2 does not drain its heap piece until CPU 0 has woken from `free.line` and
/// reclaimed the newly-alone left-behind page, proving CPU 1's list drop wakes an already-asleep waiter even when
/// no frame comes free and another CPU is still giving.
/// With `ORDERED = false`, all three CPUs run concurrently after setup, proving CPU 0 gets a frame or is refused cleanly
/// and never sleeps for ever.
fn list_alone<const SHIPS: bool, const ORDERED: bool>() {
    let TwoWithAList {
        world,
        parent,
        child,
        keep_heap,
        piece,
        mut all,
        ..
    } = two_with_a_list::<SHIPS>(&[]);
    drop(all.pop());
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let child_for_cpu1 = child.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let me1 = world.me(1);
        on_count(Some(|what| {
            if what == Count::FrameOut {
                on_count(None);
                reach::<SHIPS>(1);
                wait_for::<SHIPS>(2);
            }
        }));
        std::thread_local! {
            static PAUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }
        PAUSED.set(false);
        on_pause(Some(|| {
            on_pause(None);
            PAUSED.set(true);
            wait_for::<SHIPS>(3);
        }));
        child_for_cpu1
            .change(&mut top(), &me1, |m, at| {
                m.relocate(at, &me1, range(1, 1000), range(1600, 1000), Leaves::Nothing)
            })
            .expect("relocate succeeds");
        assert!(PAUSED.get(), "CPU 1 must pause in make_step_ready");
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    beside::<SHIPS>(move || {
        runs(world.me(2));
        wait_for::<SHIPS>(1);
        // Sets `gives |= cpu2` without freeing any frame.
        drop(piece);
        reach::<SHIPS>(2);
        if ORDERED {
            wait_for::<SHIPS>(3);
        }
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    wait_for::<SHIPS>(2);
    let frame = take::<SHIPS>();
    if ORDERED {
        assert!(frame.is_some(), "no memory, and a list had become alone");
    }
    drop(frame);
    drop(all);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    reach::<SHIPS>(3);
    join_all::<SHIPS>();
    drop((child, parent, keep_heap));
    nothing_is_left::<SHIPS>()
}

/// A parent and its child share a list of pages. Page 0 is in it, and neither of them has it any more, so it comes back once one of the two
/// has the list alone. Nothing else is free.
pub(super) struct TwoWithAList<const SHIPS: bool> {
    pub(super) world: &'static World<SHIPS>,
    pub(super) parent: Ref<Space<Loom<SHIPS>>>,
    pub(super) child: Ref<Space<Loom<SHIPS>>>,
    /// One page of the heap has both of these.
    pub(super) keep_heap: Bytes<Loom<SHIPS>>,
    pub(super) piece: Bytes<Loom<SHIPS>>,
    /// Somebody has all the rest.
    pub(super) all: Vec<Frame<SHIPS>>,
    /// Runs of the lengths that were wanted.
    pub(super) runs: Vec<Buffer<Loom<SHIPS>>>,
}
/// Bare: how many pages each run has.
pub(super) fn two_with_a_list<const SHIPS: bool>(lengths: &[usize]) -> TwoWithAList<SHIPS> {
    start_with::<SHIPS>(64, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let me0 = world.me(0);
    let rw = || NewMapping {
        rights: Some(WRITE),
        mark: Mark::default(),
        what: Mapped::Private(None),
    };

    // Parent: page 0 (to be unmapped under OOM) and pages 1..1001 (for `child`'s move).
    // Touch pages 1 and 0 in reverse order so `#4821` brings zero `unused` pages.
    let parent = Space::<Loom<SHIPS>>::new(&mut top()).expect("parent");
    parent
        .change(&mut top(), &me0, |m, at| {
            m.map(at, &me0, range(0, 1), rw())?;
            m.map(at, &me0, range(1, 1000), rw())?;
            Ok::<_, carrick_mem::MapError>(())
        })
        .expect("parent mapped");
    parent
        .resolve(&mut top(), &me0, va(1), Access::Write)
        .expect("page 1");
    parent
        .resolve(&mut top(), &me0, va(0), Access::Write)
        .expect("page 0");

    // Child shares block 0 (`va(0)` and `va(1)`). Give child its own unshared block 1 (`va(1023)`,
    // outside `moves.from = 1..1001`) and block 3 (`va(1536)`, outside `moves.to = 1600..2600`) so
    // `relocate(1..1001 -> 1600..2600)` needs only 1 frame (block 0's `new_list`) and no shootdown
    // before pausing in `make_step_ready` after step 3 (`512..961`, 960 pages >= 512, `961..1001` left).
    let child = parent
        .duplicate(&mut top(), &me0, |_| Goes::Too)
        .expect("child");
    child
        .change(&mut top(), &me0, |m, at| {
            m.map(at, &me0, range(1023, 1), rw())?;
            m.map(at, &me0, range(1536, 1), rw())?;
            // Warm the mapping heap size class with 2 spare nodes so `Rooms::new` needs no frame.
            m.map(at, &me0, range(3072, 1), rw())?;
            m.map(at, &me0, range(3074, 1), rw())?;
            m.unmap(at, &me0, range(3072, 1))?;
            m.unmap(at, &me0, range(3074, 1))?;
            Ok::<_, carrick_mem::MapError>(())
        })
        .expect("child mapped");
    child
        .resolve(&mut top(), &me0, va(1023), Access::Write)
        .expect("child own block 1");
    child
        .resolve(&mut top(), &me0, va(1536), Access::Write)
        .expect("child own block 3");

    // Two small heap pieces in the same heap page: dropping `piece` sets `gives |= cpu2` and frees 0 frames.
    let keep_heap = Bytes::<Loom<SHIPS>>::new(&mut top(), &[0; 64]).expect("keep heap");
    let piece = Bytes::<Loom<SHIPS>>::new(&mut top(), &[0; 64]).expect("piece");
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let runs = lengths.iter().map(|&n| {
        let run = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(n));
        run.expect("room for a run")
    });
    let runs = runs.collect();

    // Exhaust every free frame, then unmap `va(0)` in BOTH parent and child so `va(0)` stays left behind in their
    // shared list with frame count 1 and list count 2.
    let mut all: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    for space in [&parent, &child] {
        space
            .change(&mut top(), &me0, |m, at| m.unmap(at, &me0, range(0, 1)))
            .expect("unmap under OOM succeeds");
    }
    // Whatever the heap has given back meanwhile is taken too.
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    all.extend(iter::from_fn(take::<SHIPS>));
    TwoWithAList {
        world,
        parent,
        child,
        keep_heap,
        piece,
        all,
        runs,
    }
}

/// A parent and its first child share a list with a left-behind page. While the parent forks a second child
/// (driving real [`Space::duplicate`], `copy_block`, and `List::share_if_shared`), the first child ends and drops
/// its real `List` concurrently (#5045).
fn child_ends_beside_fork<const SHIPS: bool>() {
    start_with::<SHIPS>(64, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let me0 = world.me(0);
    let rw = || NewMapping {
        rights: Some(WRITE),
        mark: Mark::default(),
        what: Mapped::Private(None),
    };
    let parent = Space::<Loom<SHIPS>>::new(&mut top()).expect("parent");
    parent
        .change(&mut top(), &me0, |m, at| {
            m.map(at, &me0, range(0, 2), rw())?;
            Ok::<_, carrick_mem::MapError>(())
        })
        .expect("parent mapped");
    // Reverse order so `#4821` brings zero `unused` pages.
    parent
        .resolve(&mut top(), &me0, va(1), Access::Write)
        .expect("page 1");
    parent
        .resolve(&mut top(), &me0, va(0), Access::Write)
        .expect("page 0");
    let first = parent
        .duplicate(&mut top(), &me0, |_| Goes::Too)
        .expect("first child");
    // Unmap page 1 under OOM so it stays left behind in the shared marked list.
    let all: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    parent
        .change(&mut top(), &me0, |m, at| m.unmap(at, &me0, range(1, 1)))
        .expect("unmap under OOM succeeds");
    drop(all);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    beside::<SHIPS>(move || {
        runs(world.me(1));
        drop(first);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    let second = parent
        .duplicate(&mut top(), &me0, |_| Goes::Too)
        .expect("second child");
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    // Both spaces still hold page 0 intact after `first` dropped concurrently.
    parent
        .resolve(&mut top(), &me0, va(0), Access::Read)
        .expect("parent page 0");
    second
        .resolve(&mut top(), &me0, va(0), Access::Read)
        .expect("second child page 0");
    join_all::<SHIPS>();
    drop((second, parent));
    nothing_is_left::<SHIPS>()
}

/// Where the program has its memory.
const HERE: u64 = 1 << 21;
/// So many pages have been written in order. Some of them came along with others, and nobody has looked since whether they are used. The next
/// touch brings 8 at once, because there are as many right before it.
const NEXT: u64 = 8;
fn page(n: u64) -> UserVa {
    UserVa::new(HERE + n * PAGE as u64).expect("a program's address")
}
/// The first byte of a page.
#[expect(
    clippy::disallowed_methods,
    reason = "a test says itself where its bytes are"
)]
fn first_of<'s, const SHIPS: bool>(
    space: &'s Space<Loom<SHIPS>>,
    n: u64,
) -> Transfer<'s, Loom<SHIPS>> {
    let range = UserRange::new(page(n).get(), 1);
    Transfer::new(space, range.expect("a program's address"))
}
/// This CPU's thread touches a page, and writes this number there.
fn writes<const SHIPS: bool>(space: &Space<Loom<SHIPS>>, n: u64, number: u8) {
    let done = Loom::<SHIPS>::with_me(|me| {
        first_of(space, n).put(&mut top(), me, &Racy::of(&mut [number]))
    });
    let done = done.expect("a thread");
    assert!(done.is_ok(), "there is memory")
}
fn reads<const SHIPS: bool>(space: &Space<Loom<SHIPS>>, n: u64) -> u8 {
    let mut byte = [0];
    let done =
        Loom::<SHIPS>::with_me(|me| first_of(space, n).get(&mut top(), me, &Racy::of(&mut byte)));
    let done = done.expect("a thread");
    assert!(done.is_ok(), "there is memory");
    byte[0]
}
/// A program has two threads. One forks, and that settles the pages that came along. The other one touches the next page meanwhile, and 7
/// more come along with that one. In whichever order: no such page is in both spaces afterwards, and a test build looks at each. Both
/// have an end, and the program has what it wrote.
fn touches_beside_a_fork<const SHIPS: bool>() {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<SHIPS>>::new(&mut top()).expect("there is memory");
    let done = Loom::<SHIPS>::with_me(|me| {
        let new = NewMapping {
            rights: Some(Rights {
                write: true,
                execute: false,
            }),
            mark: Mark::default(),
            what: Mapped::Private(None),
        };
        let range = VaRange {
            start: page(0),
            pages: Pages(16),
        };
        space.change(&mut top(), me, |all, at| {
            all.map(at, me, range, new)?;
            Ok::<_, MapError>(())
        })
    });
    done.expect("a thread").expect("there is room");
    (0..NEXT).for_each(|n| writes(&space, n, 1));
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        writes(&theirs.space, NEXT, 2);
        theirs.goes()
    });
    let child = Loom::<SHIPS>::with_me(|me| {
        let child = space.duplicate(&mut top(), me, |_| Goes::Too);
        child.map_err(|_| "it was refused")
    });
    let child = child.expect("a thread").expect("there is memory");
    join_all::<SHIPS>();
    assert_eq!(reads(&space, NEXT), 2, "the program has lost a write");
    let was = reads(&child, NEXT);
    assert!(
        matches!(was, 0 | 2),
        "a child has {was} where its parent wrote 2"
    );
    (0..NEXT).for_each(|n| {
        assert_eq!(reads(&child, n), 1, "page {n} of the child");
    });
    drop((space, child));
    nothing_is_left::<SHIPS>()
}

/// A space with a writable 16-page mapping whose first page is already touched, so `is_touched`,
/// block 0, leaf table, and `is_open` are warm, while pages 2 and 4 are empty and come alone (`new_pages == 1`).
fn warm_shared_space<const SHIPS: bool>() -> (&'static World<SHIPS>, Ref<Space<Loom<SHIPS>>>) {
    start_with::<SHIPS>(128, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<SHIPS>>::new(&mut top()).expect("there is memory");
    let me0 = world.me(0);
    space
        .change(&mut top(), &me0, |all, at| {
            all.map(
                at,
                &me0,
                VaRange {
                    start: page(0),
                    pages: Pages(16),
                },
                NewMapping {
                    rights: Some(WRITE),
                    mark: Mark::default(),
                    what: Mapped::Private(None),
                },
            )?;
            Ok::<_, MapError>(())
        })
        .expect("there is room");
    writes(&space, 0, 1);
    (world, space)
}

/// Two threads touch the same empty page concurrently under `LayoutLock::read`. CPU 0 pauses right
/// before `PageSlot::claim` while CPU 1 wins the CAS and fills the entry; CPU 0 then loses the CAS,
/// gives back its frame, and falls back to `LayoutLock::write`.
fn shared_touches_same_page<const SHIPS: bool>() {
    let (world, space) = warm_shared_space::<SHIPS>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        wait_for::<SHIPS>(1);
        writes(&theirs.space, 2, 22);
        reach::<SHIPS>(2);
        theirs.goes()
    });
    on_before_claim(Some(|| {
        on_before_claim(None);
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
    }));
    writes(&space, 2, 11);
    on_before_claim(None);
    join_all::<SHIPS>();
    let was = reads(&space, 2);
    assert!(matches!(was, 11 | 22), "page 2 has {was}");
    drop(space);
    nothing_is_left::<SHIPS>()
}

/// Two threads touch different empty pages concurrently under `LayoutLock::read`. CPU 0 holds the shared
/// lock between claim and entry until CPU 1 finishes its own touch, proving neither took `LayoutLock::write`.
/// Then CPU 1 touches one more in any order beside the rest of CPU 0's touch, which counts its page there.
fn shared_touches_different_pages<const SHIPS: bool>() {
    let (world, space) = warm_shared_space::<SHIPS>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        wait_for::<SHIPS>(1);
        writes(&theirs.space, 4, 44);
        reach::<SHIPS>(2);
        writes(&theirs.space, 5, 55);
        theirs.goes()
    });
    on_claim(Some(|| {
        on_claim(None);
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
    }));
    writes(&space, 2, 22);
    on_claim(None);
    join_all::<SHIPS>();
    assert_eq!(reads(&space, 2), 22);
    assert_eq!(reads(&space, 4), 44);
    assert_eq!(reads(&space, 5), 55);
    let most = space.most_pages();
    assert_eq!(most, Pages(4), "each thread's page counts");
    drop(space);
    nothing_is_left::<SHIPS>()
}

/// CPU 0 claims an empty slot on the shared path; CPU 1 touches another page; CPU 2 reads page 2 right
/// between CPU 0's claim and its page-table entry. In the right order CPU 2 sees no entry yet and falls
/// back to `LayoutLock::write` until CPU 0 finishes; with entry-before-claim CPU 2 sees an entry with no slot.
fn third_cpu_reads_between_claim_and_entry<const SHIPS: bool>() {
    let (world, space) = warm_shared_space::<SHIPS>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let cpu1 = Has {
        space: space.clone(),
        seen,
    };
    let cpu2 = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        writes(&cpu1.space, 4, 44);
        cpu1.goes()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        wait_for::<SHIPS>(1);
        let was = reads(&cpu2.space, 2);
        assert!(matches!(was, 0 | 22), "page 2 read {was}");
        cpu2.goes()
    });
    on_claim(Some(|| {
        on_claim(None);
        reach::<SHIPS>(1);
    }));
    writes(&space, 2, 22);
    on_claim(None);
    join_all::<SHIPS>();
    assert_eq!(reads(&space, 2), 22);
    assert_eq!(reads(&space, 4), 44);
    drop(space);
    nothing_is_left::<SHIPS>()
}

/// One CPU touches a page with the tables only to read, and another one reads that page twice. Nobody waits for anybody by hand: each of its looks may
/// come at any step of the touch. What it has read once stays.
fn two_looks_beside_a_touch<const SHIPS: bool>() {
    let (world, space) = warm_shared_space::<SHIPS>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let [one, other] = [(); 2].map(|()| reads(&theirs.space, 2));
        assert!(
            matches!((one, other), (0, 0 | 22) | (22, 22)),
            "page 2 had {one}, and then {other}"
        );
        theirs.goes()
    });
    writes(&space, 2, 22);
    join_all::<SHIPS>();
    assert_eq!(reads(&space, 2), 22);
    assert_eq!(space.most_pages(), Pages(2), "two pages were touched");
    drop(space);
    nothing_is_left::<SHIPS>()
}

/// A shared-list write touch races with `mprotect` downgrading the page to read-only.
fn shared_touch_beside_mprotect<const SHIPS: bool>() {
    let (world, space) = warm_shared_space::<SHIPS>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let me1 = world.me(1);
        theirs
            .space
            .change(&mut top(), &me1, |all, at| {
                all.protect(
                    at,
                    &me1,
                    VaRange {
                        start: page(2),
                        pages: Pages(1),
                    },
                    |_| {
                        Some(Allowed {
                            rights: Some(READ),
                            mark: Mark::default(),
                        })
                    },
                )
            })
            .expect("protect succeeds");
        theirs.goes()
    });
    let me0 = world.me(0);
    let _ = space.resolve(&mut top(), &me0, page(2), Access::Write);
    join_all::<SHIPS>();
    assert!(
        space
            .resolve(&mut top(), &me0, page(2), Access::Write)
            .is_err(),
        "write still allowed after mprotect to READ"
    );
    assert_eq!(reads(&space, 2), 0);
    drop(space);
    nothing_is_left::<SHIPS>()
}

/// A shared-list write touch races with `munmap` removing the page.
fn shared_touch_beside_munmap<const SHIPS: bool>() {
    let (world, space) = warm_shared_space::<SHIPS>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let me1 = world.me(1);
        theirs
            .space
            .change(&mut top(), &me1, |all, at| {
                all.unmap(
                    at,
                    &me1,
                    VaRange {
                        start: page(2),
                        pages: Pages(1),
                    },
                )
            })
            .expect("unmap succeeds");
        theirs.goes()
    });
    let me0 = world.me(0);
    let _ = space.resolve(&mut top(), &me0, page(2), Access::Write);
    join_all::<SHIPS>();
    assert!(
        space
            .resolve(&mut top(), &me0, page(2), Access::Read)
            .is_err(),
        "read still allowed after munmap"
    );
    drop(space);
    nothing_is_left::<SHIPS>()
}

/// A shared-list write touch on an empty page races with `fork` (`Space::duplicate`).
fn shared_touch_beside_fork<const SHIPS: bool>() {
    let (world, space) = warm_shared_space::<SHIPS>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        writes(&theirs.space, 2, 9);
        theirs.goes()
    });
    let me0 = world.me(0);
    let child = space
        .duplicate(&mut top(), &me0, |_| Goes::Too)
        .expect("fork succeeds");
    join_all::<SHIPS>();
    assert_eq!(reads(&space, 2), 9, "parent lost its write");
    let was = reads(&child, 2);
    assert!(matches!(was, 0 | 9), "child has {was}");
    assert_eq!(reads(&child, 0), 1, "child lost page 0");
    drop((space, child));
    nothing_is_left::<SHIPS>()
}

// ---- Per-CPU take-only Pocket scenarios on the real Frames allocator (A4, #5146) ----

const POCKET_TOTAL: usize = 128;

/// Starts a 128-frame machine (`all / 16 = 8`) with `free.runs` holding exactly one aligned 8-frame
/// run and one aligned 4-frame run (12 free total, so `for_a_wish(128) = 4`), then enables pockets
/// with `limit`.
pub(super) fn with_pocket_12<const SHIPS: bool>(
    limit: usize,
) -> (&'static World<SHIPS>, Vec<Frame<SHIPS>>) {
    start_with::<SHIPS>(POCKET_TOTAL, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let buf8 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(8)).expect("8 aligned frames");
    let buf4 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    let all = iter::from_fn(take::<SHIPS>).collect();
    drop((buf8, buf4));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    enable_pockets::<SHIPS>(Pages(limit));
    (world, all)
}

pub(super) fn pocket_over<const SHIPS: bool>(all: Vec<Frame<SHIPS>>) {
    join_all::<SHIPS>();
    drop(all);
    // What comes back may go into the pocket, so that comes last.
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    Loom::<SHIPS>::memory()
        .frames
        .empty_pocket(&mut top().lend());
    nothing_is_left::<SHIPS>()
}

/// CPU 1 refills its pocket from the 4-frame aligned run (while `free == 12`, so `for_a_wish(128)`
/// is `4`), keeping 3 frames in its pocket. CPU 0 then takes the remaining 8 frames in one shot
/// (`filler`), leaving `free.runs` empty and CPU 1 holding the last 3 free frames.
pub(super) fn take_filler_after_refill<const SHIPS: bool>() -> Buffer<Loom<SHIPS>> {
    assert_eq!(
        Loom::<SHIPS>::memory().frames.pocket_mask(&mut top()),
        PocketCpus::of(CpuId(1)),
        "CPU 1 must hold a non-empty pocket"
    );
    Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(8)).expect("8 remaining frames")
}

/// CPU 1 holds the last 3 frames in its pocket and heads to `idle`. CPU 0 asks for a frame, wakes
/// CPU 1 via `Arch::wake`, and receives a frame (never refused).
fn pocket_holder_idle<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<SHIPS>().expect("refills pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    let got = take::<SHIPS>();
    assert!(
        got.is_some(),
        "no memory, and an idle CPU had pages in its pocket"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler));
    pocket_over(all);
}

/// CPU 1 holds the last 3 frames in its pocket while computing (`catch_up` checks `asks_pocket`
/// between steps). CPU 0 asks for a frame and receives one.
fn pocket_holder_computes<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<SHIPS>().expect("refills pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        let frames = &Loom::<SHIPS>::memory().frames;
        // One computing check before entering the idle-safe wake loop.
        frames.empty_pocket_if_asked(&mut top().lend());
        loop {
            catches_up::<SHIPS>();
            frames.empty_pocket_if_asked(&mut top().lend());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    let got = take::<SHIPS>();
    assert!(
        got.is_some(),
        "no memory, and a computing CPU had pages in its pocket"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler));
    pocket_over(all);
}

/// CPU 1 is paused between releasing `HeapL` (with `free.pockets |= bit(1)` already set) and
/// storing the 3 remaining frames in its pocket. CPU 0 asks for a frame during that window and
/// still receives one once CPU 1 finishes filling and reaches `catch_up`.
fn pocket_refill_in_middle<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        fn pause_mid_refill() {
            reach::<true>(1);
            loom::thread::give_way();
        }
        fn pause_mid_refill_many() {
            reach::<false>(1);
            loom::thread::give_way();
        }
        on_before_pocket_fill(Some(if SHIPS {
            pause_mid_refill
        } else {
            pause_mid_refill_many
        }));
        let first = take::<SHIPS>().expect("refills pocket of 4");
        on_before_pocket_fill(None);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    let got = take::<SHIPS>();
    assert!(
        got.is_some(),
        "no memory, and a CPU was in the middle of a refill"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler));
    pocket_over(all);
}

/// CPU 1 spends the last frame from its pocket (leaving `free.pockets` set with 0 frames inside)
/// right as CPU 0 asks for a frame. CPU 0 must wake up cleanly refused instead of waiting forever.
fn pocket_holder_last_page<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let f1 = take::<SHIPS>().expect("refills pocket of 4");
        let f2 = take::<SHIPS>().expect("from pocket");
        let f3 = take::<SHIPS>().expect("from pocket");
        // Take the last frame from the pocket before signalling CPU 0 so `free.pockets` is set
        // with zero frames left inside.
        let f4 = take::<SHIPS>().expect("last from pocket");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop((f1, f2, f3, f4));
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    let got = take::<SHIPS>();
    assert!(got.is_none(), "no free frame remained anywhere");
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop(filler);
    pocket_over(all);
}

/// CPU 1 holds 2 frames in its pocket while CPU 0 and CPU 2 both ask for a frame concurrently.
/// Both must receive a frame (neither refused, neither sleeping forever).
fn pocket_two_in_line<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let f1 = take::<SHIPS>().expect("refills pocket of 4");
        let f2 = take::<SHIPS>().expect("from pocket, 2 left");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop((f1, f2));
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let got2 = take::<SHIPS>();
        assert!(got2.is_some(), "CPU 2 refused while a pocket had 2 frames");
        drop(got2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    let got0 = take::<SHIPS>();
    assert!(got0.is_some(), "CPU 0 refused while a pocket had 2 frames");
    drop(got0);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    super::machine::join_the_last::<SHIPS>();
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop(filler);
    pocket_over(all);
}

/// CPU 0 waits in `free.line` for a 4-frame aligned run while 2 of the 4 frames (`buf2a`) are
/// already on `free.runs` and the other 2 (`buf2b`) sit on CPU 2's drain list. CPU 1 calls `take()`
/// while `free.line.long == 1` and `free.runs` holds `buf2a`. Without the `line.long == 0` guard in
/// `pocket_there_now`, CPU 1 steals from `buf2a` and CPU 0 is refused (`RefillWhileLineWaits`).
fn pocket_refill_beside_line<const SHIPS: bool>() {
    start_with::<SHIPS>(POCKET_TOTAL, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let buf4 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    let all: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    drop(buf4);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let buf2a = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(2)).expect("first 2 frames");
    let buf2b = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(2)).expect("second 2 frames");
    enable_pockets::<SHIPS>(Pages(4));

    let drained = Arc::new(AtomicBool::new(false));
    let drained2 = Arc::clone(&drained);

    // CPU 1 registers its wake handle first, then calls `take()` if CPU 0 is standing in `free.line`.
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        reach::<SHIPS>(1);
        while !drained.load(loom::sync::atomic::Ordering::SeqCst) {
            idle_until_wake();
        }
        if !Loom::<SHIPS>::memory().frames.has_waiters(&mut top()) {
            return;
        }
        let got1 = take::<SHIPS>();
        drop(got1);
        Loom::<SHIPS>::memory()
            .frames
            .empty_pocket(&mut top().lend());
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    wait_for::<SHIPS>(1);

    // CPU 2 puts `buf2a` on `free.runs`, queues `buf2b` on its drain list (`gives |= bit(2)`),
    // lets CPU 0 join `free.line` and CPU 1 race in, then drains `buf2b`.
    beside::<SHIPS>(move || {
        runs(world.me(2));
        drop(buf2a);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        drop(buf2b);
        reach::<SHIPS>(2);
        drained2.store(true, loom::sync::atomic::Ordering::SeqCst);
        wake_cpu(1);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    wait_for::<SHIPS>(2);
    let buf0 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(4));
    assert!(buf0.is_ok(), "no memory, and a refill passed the line");
    drop(buf0);
    pocket_over(all);
}

/// CPU 1 fills its pocket with a 4-frame aligned run `a..a+4`, returns `a` to `free.runs`, and
/// keeps `a+1..a+4` in its pocket. CPU 0 asks for `Buffer::new_exact(Pages(4))` (4 aligned frames):
/// it empties its own pocket, asks CPU 1's pocket back, coalesces `a..a+4`, and succeeds.
fn pocket_long_run<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<SHIPS>().expect("refills pocket of 4");
        drop(first);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    let got = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(4));
    assert!(
        got.is_ok(),
        "long run failed while a pocket held its neighbours"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler));
    pocket_over(all);
}

/// Nobody is refused while free frames sit in CPU 1's pocket. Once those frames are also taken, the
/// next one is, and dropping the frames unblocks whoever comes after it.
fn pocket_program_ends<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<SHIPS>().expect("refills pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);

    let first_saved = take::<SHIPS>();
    assert!(
        first_saved.is_some(),
        "program missed frames in CPU 1's pocket"
    );
    // Drain the remaining 2 frames from CPU 1's emptied pocket onto `saved`.
    let second_saved = take::<SHIPS>().expect("second frame from pocket");
    let third_saved = take::<SHIPS>().expect("third frame from pocket");

    // Now no free frames remain anywhere.
    assert!(take::<SHIPS>().is_none(), "no frame remained");

    // The next one succeeds once some are back.
    drop((first_saved, second_saved, third_saved));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let after = take::<SHIPS>();
    assert!(after.is_some(), "no memory, and three frames were back");
    drop((after, filler));
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    pocket_over(all);
}

/// CPU 1 holds exactly 1 frame in its pocket while CPU 0 and CPU 2 both ask for a frame.
/// Exactly one gets the frame and the other is refused; neither sleeps forever. If `empty_pocket`
/// leaves `free.pockets` set (`PocketsBitStaysSet`), the second waiter inherits the stale bit and
/// waits forever.
fn pocket_two_in_line_one_page<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let f1 = take::<SHIPS>().expect("refills pocket of 4");
        let f2 = take::<SHIPS>().expect("from pocket, 2 left");
        let f3 = take::<SHIPS>().expect("from pocket, 1 left");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop((f1, f2, f3));
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    let got2_had = Arc::new(AtomicBool::new(false));
    let got2_flag = Arc::clone(&got2_had);
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let got2 = take::<SHIPS>();
        got2_flag.store(got2.is_some(), loom::sync::atomic::Ordering::SeqCst);
        wait_for::<SHIPS>(3);
        drop(got2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    let got0 = take::<SHIPS>();
    reach::<SHIPS>(3);
    super::machine::join_the_last::<SHIPS>();
    assert_eq!(
        u8::from(got0.is_some()) + u8::from(got2_had.load(loom::sync::atomic::Ordering::SeqCst)),
        1,
        "exactly one of two waiters gets the last pocket frame"
    );
    drop((got0, filler));
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    pocket_over(all);
}

/// CPU 1 refills and is asked to empty its pocket across two consecutive rounds. If `empty_pocket`
/// forgets to clear `asks_pocket` (`AsksPocketStaysSet`), round 2 never wakes CPU 1 and CPU 0
/// sleeps forever.
fn pocket_two_rounds<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let round1_done = Arc::new(AtomicBool::new(false));
    let round1_done1 = Arc::clone(&round1_done);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        // Round 1.
        let f1 = take::<SHIPS>().expect("round 1 refills pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if round1_done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(f1);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        Loom::<SHIPS>::memory()
            .frames
            .empty_pocket(&mut top().lend());
        // Wait until CPU 0's round-1 wake has been sent, then consume it so round 2 starts idle.
        wait_for::<SHIPS>(3);
        catches_up::<SHIPS>();
        // Round 2.
        let f2 = take::<SHIPS>().expect("round 2 refills pocket of 4");
        reach::<SHIPS>(4);
        wait_for::<SHIPS>(5);
        loop {
            idle_until_wake();
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
        }
        drop(f2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    // Round 1.
    wait_for::<SHIPS>(1);
    let filler1 = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    let got1 = take::<SHIPS>();
    assert!(got1.is_some(), "round 1 refused while a pocket had frames");
    drop((got1, filler1));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    // Only CPU 1 is to have a pocket in the second round.
    Loom::<SHIPS>::memory()
        .frames
        .empty_pocket(&mut top().lend());
    round1_done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    reach::<SHIPS>(3);
    // Round 2.
    wait_for::<SHIPS>(4);
    let filler2 = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(5);
    let got2 = take::<SHIPS>();
    assert!(got2.is_some(), "round 2 refused while a pocket had frames");
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got2, filler2));
    pocket_over(all);
}

/// CPU 0 has unused program pages and CPU 1 holds the last free frames in its pocket. CPU 0 must
/// reclaim CPU 1's pocket before touching unused program pages (`LooksUnusedBeforePockets`).
fn pocket_before_unused<const SHIPS: bool>() {
    start_with::<SHIPS>(POCKET_TOTAL, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<SHIPS>>::new(&mut top()).expect("space");
    let me0 = world.me(0);
    space
        .change(&mut top(), &me0, |all, at| {
            all.map(
                at,
                &me0,
                VaRange {
                    start: page(0),
                    pages: Pages(16),
                },
                NewMapping {
                    rights: Some(WRITE),
                    mark: Mark::default(),
                    what: Mapped::Private(None),
                },
            )?;
            Ok::<_, MapError>(())
        })
        .expect("mapped");
    let buf8 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(8)).expect("8 aligned frames");
    let buf4 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    // Drain every other frame BEFORE touching pages 0..3 so this drain cannot reclaim page 3.
    let mut all: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    let spare: Vec<_> = all.drain(..16).collect();
    drop(spare);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    // Touch pages 0, 1, 2 so page 2 brings unused page 3 along without writing to it.
    (0..3).for_each(|n| writes(&space, n, 1));
    // Reclaim the exact remaining count so `take()` never hits empty and never runs `gives_back_unused`.
    let left = Loom::<SHIPS>::memory().frames.free(&mut top().lend()).0;
    for _ in 0..left {
        all.push(take::<SHIPS>().expect("exact remaining frame"));
    }
    drop((buf8, buf4));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    enable_pockets::<SHIPS>(Pages(4));

    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<SHIPS>().expect("refills pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    std::thread_local! {
        static UNUSED_TAKEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    UNUSED_TAKEN.set(0);
    on_count(Some(|what| {
        if what == Count::FrameBack {
            UNUSED_TAKEN.set(UNUSED_TAKEN.get() + 1);
        }
    }));
    reach::<SHIPS>(2);
    let got = take::<SHIPS>();
    on_count(None);
    assert!(
        got.is_some(),
        "CPU 0 refused while CPU 1 had frames in its pocket"
    );
    assert_eq!(
        UNUSED_TAKEN.get(),
        0,
        "unused pages were taken back while pockets held free frames"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler, space));
    pocket_over(all);
}

/// CPU 0 holds the last 3 free frames in its own pocket (alongside a 1-frame free piece `f1`),
/// and asks for a 4-frame aligned run. Its first try fails, so it must empty its own pocket before
/// waiting; otherwise it asks itself and sleeps forever (`OwnPocketNotEmptiedBeforeWait`).
fn own_pocket_emptied_before_wait<const SHIPS: bool>() {
    let (_world, all) = with_pocket_12::<SHIPS>(4);
    let f1 = take::<SHIPS>().expect("refills pocket of 4");
    assert_eq!(
        Loom::<SHIPS>::memory().frames.pocket_mask(&mut top()),
        PocketCpus::of(CpuId(0)),
        "CPU 0 must hold a non-empty pocket"
    );
    let filler =
        Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(8)).expect("8 remaining frames");
    drop(f1);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let got = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(4));
    assert!(
        got.is_ok(),
        "CPU 0 was refused while its own pocket held the missing neighbours"
    );
    drop((got, filler));
    pocket_over(all);
}

/// CPU 0 finds `free.runs` empty, raises `free.looking = 1` (with `free.line.long == 0`), and
/// pauses inside `gives_back_unused`. CPU 1 then drops 8+4 aligned frames and calls `take()`.
/// With `looking == 1`, CPU 1 must NOT refill a pocket; if `RefillWhileLooking` lets it refill,
/// CPU 0's `wait_for` fires `PAGE: a pocket appeared while looking for unused pages`.
fn pocket_refill_beside_look<const SHIPS: bool>() {
    start_with::<SHIPS>(POCKET_TOTAL, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<SHIPS>>::new(&mut top()).expect("space");
    let me0 = world.me(0);
    space
        .change(&mut top(), &me0, |all, at| {
            all.map(
                at,
                &me0,
                VaRange {
                    start: page(0),
                    pages: Pages(16),
                },
                NewMapping {
                    rights: Some(WRITE),
                    mark: Mark::default(),
                    what: Mapped::Private(None),
                },
            )?;
            Ok::<_, MapError>(())
        })
        .expect("mapped");
    let buf8 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(8)).expect("8 aligned frames");
    let buf4 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    // Drain every other frame before touching pages 0..3 so this drain cannot reclaim page 3.
    let mut all: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    let spare: Vec<_> = all.drain(..16).collect();
    drop(spare);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    // Touch pages 0, 1, 2 so page 2 brings unused page 3 along without writing to it.
    (0..3).for_each(|n| writes(&space, n, 1));
    let left = Loom::<SHIPS>::memory().frames.free(&mut top().lend()).0;
    for _ in 0..left {
        all.push(take::<SHIPS>().expect("exact remaining frame"));
    }
    enable_pockets::<SHIPS>(Pages(4));

    beside::<SHIPS>(move || {
        runs(world.me(1));
        wait_for::<SHIPS>(1);
        // Take the single page CPU 0 just returned so `buf8` + `buf4` are the only free frames.
        let p3 = Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(1)).expect("returned page 3");
        drop((buf8, buf4));
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        let f1 = take::<SHIPS>().expect("frame while CPU 0 looks");
        let filler =
            Buffer::<Loom<SHIPS>>::new_exact(&mut top(), Pages(8)).expect("8 remaining frames");
        reach::<SHIPS>(2);
        drop((f1, filler, p3));
        Loom::<SHIPS>::memory()
            .frames
            .empty_pocket(&mut top().lend());
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    on_pause(Some(|| {
        on_pause(None);
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
    }));
    let got0 = take::<SHIPS>();
    on_pause(None);
    assert!(got0.is_some(), "CPU 0 refused after CPU 1 took 1 of 4");
    drop((got0, space));
    pocket_over(all);
}
