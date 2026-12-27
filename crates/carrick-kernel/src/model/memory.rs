//! The line for memory that is on its way back (#4964), with `carrick-mem`'s own code. `Line` in its `frames.rs` has the rule. Here the bits
//! that say who gives are loom's, so whoever reads one without the lock may see an old value.
//!
//! And a fork beside another thread's touch (#4821): a page that maybe nobody has used never has two owners. `space/unused.rs` has that rule.
use super::{
    machine::{
        beside, faults, have_pages, join_all, nothing_is_left, on_before_claim, on_claim, on_count,
        on_pause, reach, runs, start_with, wait_for,
    },
    platform::{Loom, World, top, whole},
};
use crate::drain_here;
use carrick_arch::{Access, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_mem::{
    Allowed, Bytes, Counted, Goes, Leaves, MapError, Mapped, Mark, NewMapping, Note, Ref, Space,
    Sys, Transfer, UserRange,
};
use carrick_wire::{Count, Racy};
use loom::sync::atomic::{AtomicU32, Ordering::AcqRel};
use std::iter;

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
    two_cpus_and_a_frame_for_each = || enough::<ONE>(2, 2), Some(4), Some(4);
    three_cpus_and_a_frame_for_each = || enough::<ONE>(3, 2), Some(3), Some(3);
    a_frame_that_somebody_has_heard_of = heard_of::<ONE>, None, None;
    the_next_in_line_has_heard_of_a_frame = the_next_has_heard::<ONE>, Some(3), Some(3);
    a_frame_beside_a_piece = beside_a_piece::<ONE>, Some(3), Some(3);
    two_programs_let_go_of_a_space = two_let_go::<ONE>, Some(3), Some(3);
    a_cpu_still_has_the_space = is_the_last::<ONE>, Some(2), Some(2);
    a_touch_beside_a_fork = touches_beside_a_fork::<ONE>, Some(3), Some(2);
    a_list_becomes_alone_beside_a_waiter = list_alone::<ONE, true>, Some(1), Some(1);
    a_list_becomes_alone_concurrently = list_alone::<ONE, false>, Some(1), Some(1);
    a_child_ends_beside_a_fork = child_ends_beside_fork::<ONE>, Some(2), Some(2);
    two_shared_touches_same_page = shared_touches_same_page::<ONE>, Some(2), Some(2);
    two_shared_touches_different_pages = shared_touches_different_pages::<ONE>, Some(2), Some(2);
    // With RwWord, Some(2) explores >530k orders (~300s); Some(1) runs in ~11-14s and still
    // catches ASharedTouchClaimsAfterEntry (Some(0) does not).
    a_third_cpu_reads_between_claim_and_entry = third_cpu_reads_between_claim_and_entry::<ONE>, Some(1), Some(1);
    a_shared_touch_beside_mprotect = shared_touch_beside_mprotect::<ONE>, Some(2), Some(2);
    a_shared_touch_beside_munmap = shared_touch_beside_munmap::<ONE>, Some(2), Some(2);
    a_shared_touch_beside_fork = shared_touch_beside_fork::<ONE>, Some(2), Some(2);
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
/// Two CPUs want a frame, and two frames are on their way: one CPU's own, and one of a third CPU, which looks for none itself. This CPU has
/// heard of that one. So it gets one too if it's the next in line, and isn't refused by what the first one waited for.
fn the_next_has_heard<const ONE: bool>() {
    let (world, mut all) = with_free::<ONE>(0);
    let (own, another) = (all.pop(), all.pop());
    beside::<ONE>(move || {
        runs(world.me(1));
        drop(own);
        drop(take::<ONE>().expect("no memory, and it had given a frame itself"))
    });
    beside::<ONE>(move || {
        drop(another);
        reach::<ONE>(1)
    });
    wait_for::<ONE>(1);
    drop(take::<ONE>().expect("no memory, and the next in line had heard of a frame"));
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
    have_pages();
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

/// A parent and its first child share a list with a left-behind page. While the parent forks a second child
/// (driving real [`Space::duplicate`], `copy_block`, and `List::share_if_shared`), the first child ends and drops
/// its real `List` concurrently (#5045).
fn child_ends_beside_fork<const ONE: bool>() {
    start_with::<ONE>(64, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let me0 = world.me(0);
    let rw = || NewMapping {
        rights: Some(WRITE),
        mark: Mark::default(),
        what: Mapped::Private(None),
    };
    let parent = Space::<Loom<ONE>>::new(&mut top()).expect("parent");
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
    let all: Vec<_> = iter::from_fn(take::<ONE>).collect();
    parent
        .change(&mut top(), &me0, |m, at| m.unmap(at, &me0, range(1, 1)))
        .expect("unmap under OOM succeeds");
    drop(all);
    drain_here::<Loom<ONE>>(&mut top().lend());

    beside::<ONE>(move || {
        runs(world.me(1));
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    let second = parent
        .duplicate(&mut top(), &me0, |_| Goes::Too)
        .expect("second child");
    drain_here::<Loom<ONE>>(&mut top().lend());
    // Both spaces still hold page 0 intact after `first` dropped concurrently.
    parent
        .resolve(&mut top(), &me0, va(0), Access::Read)
        .expect("parent page 0");
    second
        .resolve(&mut top(), &me0, va(0), Access::Read)
        .expect("second child page 0");
    join_all::<ONE>();
    drop((second, parent));
    nothing_is_left::<ONE>()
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
fn first_of<'s, const ONE: bool>(space: &'s Space<Loom<ONE>>, n: u64) -> Transfer<'s, Loom<ONE>> {
    let range = UserRange::new(page(n).get(), 1);
    Transfer::new(space, range.expect("a program's address"))
}
/// This CPU's thread touches a page, and writes this number there.
fn writes<const ONE: bool>(space: &Space<Loom<ONE>>, n: u64, number: u8) {
    let done = Loom::<ONE>::with_me(|me, _| {
        first_of(space, n).put(&mut top(), me, &Racy::of(&mut [number]))
    });
    let done = done.expect("a thread");
    assert!(done.is_ok(), "there is memory")
}
fn reads<const ONE: bool>(space: &Space<Loom<ONE>>, n: u64) -> u8 {
    let mut byte = [0];
    let done =
        Loom::<ONE>::with_me(|me, _| first_of(space, n).get(&mut top(), me, &Racy::of(&mut byte)));
    let done = done.expect("a thread");
    assert!(done.is_ok(), "there is memory");
    byte[0]
}
/// A program has two threads. One forks, and that settles the pages that came along. The other one touches the next page meanwhile, and 7
/// more come along with that one. In whichever order: no such page is in both spaces afterwards, and a test build looks at each. Both
/// have an end, and the program has what it wrote.
fn touches_beside_a_fork<const ONE: bool>() {
    start_with::<ONE>(1024, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<ONE>>::new(&mut top()).expect("there is memory");
    let done = Loom::<ONE>::with_me(|me, _| {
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
    beside::<ONE>(move || {
        runs(world.me(1));
        writes(&theirs.space, NEXT, 2);
        theirs.goes()
    });
    let child = Loom::<ONE>::with_me(|me, _| {
        let child = space.duplicate(&mut top(), me, |_| Goes::Too);
        child.map_err(|_| "it was refused")
    });
    let child = child.expect("a thread").expect("there is memory");
    join_all::<ONE>();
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
    nothing_is_left::<ONE>()
}

/// A space with a writable 16-page mapping whose first page is already touched, so `is_touched`,
/// block 0, leaf table, and `is_open` are warm, while pages 2 and 4 are empty and come alone (`new_pages == 1`).
fn warm_shared_space<const ONE: bool>() -> (&'static World<ONE>, Ref<Space<Loom<ONE>>>) {
    start_with::<ONE>(128, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<ONE>>::new(&mut top()).expect("there is memory");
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
fn shared_touches_same_page<const ONE: bool>() {
    let (world, space) = warm_shared_space::<ONE>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<ONE>(move || {
        runs(world.me(1));
        wait_for::<ONE>(1);
        writes(&theirs.space, 2, 22);
        reach::<ONE>(2);
        theirs.goes()
    });
    on_before_claim(Some(|| {
        on_before_claim(None);
        reach::<ONE>(1);
        wait_for::<ONE>(2);
    }));
    writes(&space, 2, 11);
    on_before_claim(None);
    join_all::<ONE>();
    let was = reads(&space, 2);
    assert!(matches!(was, 11 | 22), "page 2 has {was}");
    drop(space);
    nothing_is_left::<ONE>()
}

/// Two threads touch different empty pages concurrently under `LayoutLock::read`. CPU 0 holds the shared
/// lock between claim and entry until CPU 1 finishes its own touch, proving neither took `LayoutLock::write`.
/// Then CPU 1 touches one more in any order beside the rest of CPU 0's touch, which counts its page there.
fn shared_touches_different_pages<const ONE: bool>() {
    let (world, space) = warm_shared_space::<ONE>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<ONE>(move || {
        runs(world.me(1));
        wait_for::<ONE>(1);
        writes(&theirs.space, 4, 44);
        reach::<ONE>(2);
        writes(&theirs.space, 5, 55);
        theirs.goes()
    });
    on_claim(Some(|| {
        on_claim(None);
        reach::<ONE>(1);
        wait_for::<ONE>(2);
    }));
    writes(&space, 2, 22);
    on_claim(None);
    join_all::<ONE>();
    assert_eq!(reads(&space, 2), 22);
    assert_eq!(reads(&space, 4), 44);
    assert_eq!(reads(&space, 5), 55);
    let most = space.most_pages();
    assert_eq!(most, Pages(4), "each thread's page counts");
    drop(space);
    nothing_is_left::<ONE>()
}

/// CPU 0 claims an empty slot on the shared path; CPU 1 touches another page; CPU 2 reads page 2 right
/// between CPU 0's claim and its page-table entry. In the right order CPU 2 sees no entry yet and falls
/// back to `LayoutLock::write` until CPU 0 finishes; with entry-before-claim CPU 2 sees an entry with no slot.
fn third_cpu_reads_between_claim_and_entry<const ONE: bool>() {
    let (world, space) = warm_shared_space::<ONE>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let cpu1 = Has {
        space: space.clone(),
        seen,
    };
    let cpu2 = Has {
        space: space.clone(),
        seen,
    };
    beside::<ONE>(move || {
        runs(world.me(1));
        writes(&cpu1.space, 4, 44);
        cpu1.goes()
    });
    beside::<ONE>(move || {
        runs(world.me(2));
        wait_for::<ONE>(1);
        let was = reads(&cpu2.space, 2);
        assert!(matches!(was, 0 | 22), "page 2 read {was}");
        cpu2.goes()
    });
    on_claim(Some(|| {
        on_claim(None);
        reach::<ONE>(1);
    }));
    writes(&space, 2, 22);
    on_claim(None);
    join_all::<ONE>();
    assert_eq!(reads(&space, 2), 22);
    assert_eq!(reads(&space, 4), 44);
    drop(space);
    nothing_is_left::<ONE>()
}

/// A shared-list write touch races with `mprotect` downgrading the page to read-only.
fn shared_touch_beside_mprotect<const ONE: bool>() {
    let (world, space) = warm_shared_space::<ONE>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<ONE>(move || {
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
    join_all::<ONE>();
    assert!(
        space
            .resolve(&mut top(), &me0, page(2), Access::Write)
            .is_err(),
        "write still allowed after mprotect to READ"
    );
    assert_eq!(reads(&space, 2), 0);
    drop(space);
    nothing_is_left::<ONE>()
}

/// A shared-list write touch races with `munmap` removing the page.
fn shared_touch_beside_munmap<const ONE: bool>() {
    let (world, space) = warm_shared_space::<ONE>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<ONE>(move || {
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
    join_all::<ONE>();
    assert!(
        space
            .resolve(&mut top(), &me0, page(2), Access::Read)
            .is_err(),
        "read still allowed after munmap"
    );
    drop(space);
    nothing_is_left::<ONE>()
}

/// A shared-list write touch on an empty page races with `fork` (`Space::duplicate`).
fn shared_touch_beside_fork<const ONE: bool>() {
    let (world, space) = warm_shared_space::<ONE>();
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let theirs = Has {
        space: space.clone(),
        seen,
    };
    beside::<ONE>(move || {
        runs(world.me(1));
        writes(&theirs.space, 2, 9);
        theirs.goes()
    });
    let me0 = world.me(0);
    let child = space
        .duplicate(&mut top(), &me0, |_| Goes::Too)
        .expect("fork succeeds");
    join_all::<ONE>();
    assert_eq!(reads(&space, 2), 9, "parent lost its write");
    let was = reads(&child, 2);
    assert!(matches!(was, 0 | 9), "child has {was}");
    assert_eq!(reads(&child, 0), 1, "child lost page 0");
    drop((space, child));
    nothing_is_left::<ONE>()
}
