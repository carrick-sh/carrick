//! The line for memory that is on its way back (#4964), with `carrick-mem`'s own code. `Line` in its `frames.rs` has the rule.
//!
//! Here the bits that say who gives are loom's, so whoever reads one without the lock may see an old value.
use super::{
    machine::{
        beside, faults, join_all, nothing_is_left, on_count, on_pause, reach, runs, start_with,
        wait_for,
    },
    platform::{Loom, World, top, whole},
};
use crate::drain_here;
use carrick_arch::{Access, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_mem::{Bytes, Counted, Goes, Leaves, Mapped, Mark, NewMapping, Note, Ref, Space, Sys};
use carrick_wire::Count;
use loom::sync::atomic::{AtomicU32, Ordering::AcqRel};
use std::iter;

/// So many frames are enough for a kernel, and few are left. Whoever wants none to be free takes them all.
const FEW: usize = 64;
const WRITE: Rights = Rights {
    write: true,
    execute: false,
};

scenarios! {
    two_cpus_and_a_frame_for_each = || enough::<ONE>(2, 2), Some(4);
    three_cpus_and_a_frame_for_each = || enough::<ONE>(3, 2), Some(3);
    a_frame_that_somebody_has_heard_of = heard_of::<ONE>, None;
    a_frame_beside_a_piece = beside_a_piece::<ONE>, Some(3);
    two_programs_let_go_of_a_space = two_let_go::<ONE>, Some(3);
    a_cpu_still_has_the_space = is_the_last::<ONE>, Some(2);
    a_list_becomes_alone_beside_a_waiter = || list_alone::<ONE, true>(), Some(1);
    a_list_becomes_alone_concurrently = || list_alone::<ONE, false>(), Some(1);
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

fn va(page: u64) -> UserVa {
    UserVa::new((1 << 21) + page * PAGE as u64).expect("user address")
}
fn range(first: u64, n: usize) -> VaRange {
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
fn list_alone<const ONE: bool, const ORDERED: bool>() {
    start_with::<ONE>(64, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let me0 = world.me(0);
    let rw = || NewMapping {
        rights: Some(WRITE),
        mark: Mark::default(),
        what: Mapped::Private(None),
    };

    // Parent: page 0 (to be unmapped under OOM) and pages 1..1001 (for `child`'s move).
    // Touch pages 1 and 0 in reverse order so `#4821` brings zero `unused` pages.
    let parent = Space::<Loom<ONE>>::new(&mut top()).expect("parent");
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
    let keep_heap = Bytes::<Loom<ONE>>::new(&mut top(), &[0; 64]).expect("keep heap");
    let piece = Bytes::<Loom<ONE>>::new(&mut top(), &[0; 64]).expect("piece");
    drain_here::<Loom<ONE>>(&mut top().lend());

    // Exhaust every free frame, then unmap `va(0)` in BOTH parent and child so `va(0)` stays left behind in their
    // shared list with frame count 1 and list count 2.
    let mut all: Vec<_> = iter::from_fn(take::<ONE>).collect();
    for space in [&parent, &child] {
        space
            .change(&mut top(), &me0, |m, at| m.unmap(at, &me0, range(0, 1)))
            .expect("unmap under OOM succeeds");
    }
    // Re-collect any heap page freed by `unmap` so that exactly 1 free frame remains (for CPU 1's `new_list`).
    drain_here::<Loom<ONE>>(&mut top().lend());
    all.extend(iter::from_fn(take::<ONE>));
    drop(all.pop());
    drain_here::<Loom<ONE>>(&mut top().lend());

    let child_for_cpu1 = child.clone();
    beside::<ONE>(move || {
        runs(world.me(1));
        let me1 = world.me(1);
        on_count(Some(|what| {
            if what == Count::FrameOut {
                on_count(None);
                reach::<ONE>(1);
                wait_for::<ONE>(2);
            }
        }));
        std::thread_local! {
            static PAUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }
        PAUSED.set(false);
        on_pause(Some(|| {
            on_pause(None);
            PAUSED.set(true);
            wait_for::<ONE>(3);
        }));
        child_for_cpu1
            .change(&mut top(), &me1, |m, at| {
                m.relocate(at, &me1, range(1, 1000), range(1600, 1000), Leaves::Nothing)
            })
            .expect("relocate succeeds");
        assert!(PAUSED.get(), "CPU 1 must pause in make_step_ready");
        drain_here::<Loom<ONE>>(&mut top().lend());
    });

    beside::<ONE>(move || {
        runs(world.me(2));
        wait_for::<ONE>(1);
        // Sets `gives |= cpu2` without freeing any frame.
        drop(piece);
        reach::<ONE>(2);
        if ORDERED {
            wait_for::<ONE>(3);
        }
        drain_here::<Loom<ONE>>(&mut top().lend());
    });

    wait_for::<ONE>(2);
    let frame = take::<ONE>();
    if ORDERED {
        assert!(frame.is_some(), "no memory, and a list had become alone");
    }
    drop(frame);
    drop(all);
    drain_here::<Loom<ONE>>(&mut top().lend());
    reach::<ONE>(3);
    join_all::<ONE>();
    drop((child, parent, keep_heap));
    nothing_is_left::<ONE>()
}
