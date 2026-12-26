//! The line for memory that is on its way back (#4964), with `carrick-mem`'s own code. `Line` in its `frames.rs` has the rule.
//!
//! Here the bits that say who gives are loom's, so whoever reads one without the lock may see an old value.
use super::{
    machine::{beside, faults, join_all, nothing_is_left, reach, runs, start_with, wait_for},
    platform::{Loom, World, top, whole},
};
use crate::drain_here;
use carrick_mem::{Bytes, Counted, Note, Ref, Space, Sys};
use loom::sync::atomic::{AtomicU32, Ordering::AcqRel};
use std::iter;

/// So many frames are enough for a kernel, and few are left. Whoever wants none to be free takes them all.
const FEW: usize = 64;

scenarios! {
    two_cpus_and_a_frame_for_each = || enough::<ONE>(2, 2), Some(4);
    three_cpus_and_a_frame_for_each = || enough::<ONE>(3, 2), Some(3);
    a_frame_that_somebody_has_heard_of = heard_of::<ONE>, None;
    a_frame_beside_a_piece = beside_a_piece::<ONE>, Some(3);
    stock_waits_for_in_flight_batch = in_flight_stock::<ONE>, Some(3);
    two_cpus_stock_and_take = stock_and_take::<ONE>, Some(2);
    two_programs_let_go_of_a_space = two_let_go::<ONE>, Some(3);
    a_cpu_still_has_the_space = is_the_last::<ONE>, Some(2);
}
type Frame<const ONE: bool> = Counted<Loom<ONE>>;
fn take<const ONE: bool>() -> Option<Frame<ONE>> {
    Loom::<ONE>::memory().frames.take(&mut top()).ok()
}
/// So many CPUs with a thread each. `n` frames are free, and somebody has all others. This CPU is the first.
fn with_free<const ONE: bool>(n: usize) -> (&'static World<ONE>, Vec<Frame<ONE>>) {
    start_with::<ONE>(FEW, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let free: Vec<_> = (0..n).map(|_| take::<ONE>().expect("room")).collect();
    let all = iter::from_fn(take::<ONE>).collect();
    drop(free);
    drain_here::<Loom<ONE>>(&mut top().lend());
    (world, all)
}
fn over<const ONE: bool>(all: Vec<Frame<ONE>>) {
    drain_here::<Loom<ONE>>(&mut top().lend());
    join_all::<ONE>();
    drop(all);
    nothing_is_left::<ONE>()
}
/// Each CPU wants one frame at a time, so many times, and there is one for each. So nobody is ever refused.
fn enough<const ONE: bool>(cpus: usize, times: usize) {
    let (world, all) = with_free::<ONE>(cpus);
    let each = move || {
        for _ in 0..times {
            // It's on this CPU's list from here on, until the CPU sleeps or is done.
            drop(take::<ONE>().expect("no memory, and nobody had more than one frame"))
        }
    };
    for cpu in 1..cpus {
        beside::<ONE>(move || {
            runs(world.me(cpu));
            each()
        })
    }
    each();
    over(all)
}
/// The other CPU drops the last frame, and says so without any lock. Whoever has heard that gets it.
fn heard_of<const ONE: bool>() {
    let (_, mut all) = with_free::<ONE>(0);
    let last = all.pop();
    beside::<ONE>(move || {
        drop(last);
        reach::<ONE>(1)
    });
    wait_for::<ONE>(1);
    let frame = take::<ONE>();
    assert!(frame.is_some(), "no memory, and it had heard of a frame");
    drop(frame);
    over(all)
}
/// The same, and a third CPU gives a piece of the heap, which is no frame. Whoever waits has to wait for the other one too.
fn beside_a_piece<const ONE: bool>() {
    let (_, mut all) = with_free::<ONE>(0);
    drop(all.pop());
    let piece = Bytes::<Loom<ONE>>::new(&mut top(), &[0; 64]).expect("a frame to cut");
    // The heap may have had a piece already.
    all.extend(iter::from_fn(take::<ONE>));
    let last = all.pop();
    beside::<ONE>(move || drop(piece));
    beside::<ONE>(move || {
        drop(last);
        reach::<ONE>(1)
    });
    wait_for::<ONE>(1);
    let frame = take::<ONE>();
    assert!(frame.is_some(), "no memory, and it had heard of a frame");
    drop(frame);
    over(all)
}
fn assert_zeroed<const ONE: bool>(frame: &Frame<ONE>, what: &str) {
    let mut buf = vec![1u8; carrick_arch::PAGE];
    frame.bytes().copy_to(&mut buf);
    assert!(buf.iter().all(|&b| b == 0), "{what}");
}
/// CPU 1 claims, touches and commits a stock batch while CPU 0 drains all remaining memory and
/// asks for one more frame. Under every interleaving CPU 0 gets a zeroed frame and is never refused.
fn in_flight_stock<const ONE: bool>() {
    start_with::<ONE>(FEW, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let frames = &Loom::<ONE>::memory().frames;
    // Leave just enough virgin frames (`reserve + step = 8`) so CPU 1 can claim one 4-frame batch
    // while keeping the loom state space small.
    let keep = frames.all().0 / 16 + 4;
    let mut all = Vec::new();
    while frames.free(&mut top().lend()).0 > keep {
        all.push(take::<ONE>().expect("initial drain"));
    }
    beside::<ONE>(move || {
        runs(world.me(1));
        if let Some(batch) = frames.claim_stock(&mut top().lend()) {
            let touched = batch.touch();
            frames.commit_stock(&mut top().lend(), touched);
        }
    });
    for _ in 0..keep {
        let frame = take::<ONE>().expect("no memory, and a stock batch was in flight");
        assert_zeroed(&frame, "stocked frame wasn't zero");
        all.push(frame);
    }
    over(all)
}
/// Two CPUs claim, touch and commit stock batches concurrently while a third takes and drops frames.
/// No frame is lost or handed out twice, every allocated frame is zeros, and `Memory::check` passes
/// in every interleaving.
fn stock_and_take<const ONE: bool>() {
    start_with::<ONE>(FEW, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let frames = &Loom::<ONE>::memory().frames;
    for cpu in 1..3 {
        beside::<ONE>(move || {
            runs(world.me(cpu));
            if let Some(batch) = frames.claim_stock(&mut top().lend()) {
                let touched = batch.touch();
                frames.commit_stock(&mut top().lend(), touched);
            }
        });
    }
    let mut held = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..5 {
        let frame = take::<ONE>().expect("plenty of memory");
        assert!(seen.insert(frame.frame()), "frame handed out twice");
        assert_zeroed(&frame, "frame wasn't zero");
        held.push(frame);
    }
    if let Some(back) = held.pop() {
        seen.remove(&back.frame());
        drop(back);
    }
    drain_here::<Loom<ONE>>(&mut top().lend());
    let again = take::<ONE>().expect("frame came back");
    assert!(seen.insert(again.frame()), "frame handed out twice");
    assert_zeroed(&again, "reused frame wasn't zero");
    held.push(again);
    over(held)
}

/// A count on a space. Loom doesn't see the number in a [`Ref`], and so it doesn't know that whoever drops the last one sees all that
/// the others did before. This says that to it.
#[derive(Clone)]
struct Has<const ONE: bool> {
    space: Ref<Space<Loom<ONE>>>,
    seen: &'static AtomicU32,
}
impl<const ONE: bool> Has<ONE> {
    /// A program lets go of the space.
    fn lets_go(&self, note: Option<&Note<Loom<ONE>>>) {
        self.space.lets_go(&mut top(), note)
    }
    fn goes(self) {
        self.seen.fetch_add(1, AcqRel);
        drop(self.space)
    }
}
/// Two programs are in one space, and nobody has a free frame. This CPU's program is refused a page.
fn refused<const ONE: bool>() -> (Vec<Frame<ONE>>, Has<ONE>, &'static Note<Loom<ONE>>) {
    let (_, mut all) = with_free::<ONE>(2);
    let space = Space::<Loom<ONE>>::new(&mut top());
    let space = space.expect("one for its root, and one to cut");
    (0..2).for_each(|_| space.is_for_one_more(&mut top()));
    all.extend(iter::from_fn(take::<ONE>));
    let note = Box::leak(Box::default());
    faults(note);
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    assert!(
        note.is_here(),
        "it was refused a page, and doesn't end of it"
    );
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    (all, Has { space, seen }, note)
}
/// The thread of the refused program has gone, and its CPU gives back what is left of it. This CPU's next one has a fault too.
fn has_gone<const ONE: bool>(note: &Note<Loom<ONE>>) {
    note.goes();
    drain_here::<Loom<ONE>>(&mut top().lend());
    faults::<ONE>(Box::leak(Box::default()))
}
/// Both let go at the same moment, and one of them had been refused a page. Exactly one of the two is the last: the space itself looks
/// when it goes. And whoever wants frames afterwards gets what the space had, and then hears that there is none.
fn two_let_go<const ONE: bool>() {
    let (all, space, note) = refused::<ONE>();
    let theirs = space.clone();
    beside::<ONE>(move || {
        theirs.lets_go(None);
        theirs.goes()
    });
    space.lets_go(Some(note));
    space.goes();
    has_gone(note);
    join_all::<ONE>();
    // If the note were still there, the last of these would wait for ever.
    let its: Vec<_> = iter::from_fn(take::<ONE>).collect();
    assert!(!its.is_empty(), "no memory, and a space has gone");
    drop(its);
    over(all)
}
/// The other program has let go before, and the refused one is the last. But a CPU still has a count on the space, and drops it only
/// now. Whoever is next in line waits for that, and gets a frame.
fn is_the_last<const ONE: bool>() {
    let (all, space, note) = refused::<ONE>();
    let of_a_cpu = space.clone();
    space.lets_go(None);
    beside::<ONE>(move || of_a_cpu.goes());
    space.lets_go(Some(note));
    space.goes();
    has_gone(note);
    let frame = take::<ONE>();
    assert!(frame.is_some(), "no memory, and a space was on its way");
    drop(frame);
    over(all)
}
