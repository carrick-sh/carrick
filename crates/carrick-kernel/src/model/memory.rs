//! The line for memory that is on its way back (#4964), with `carrick-mem`'s own code. `Line` in its `frames.rs` has the rule. Here the bits
//! that say who gives are loom's, so whoever reads one without the lock may see an old value.
//!
//! And a fork beside another thread's touch (#4821): a page that maybe nobody has used never has two owners. `space/unused.rs` has that rule.
use super::{
    machine::{
        Asking, beside, calls, enable_pockets, faults, faults_in, have_pages, idle_until_wake,
        join_all, nothing_is_left, on_before_claim, on_before_pocket_fill, on_claim, on_count,
        on_pause, reach, register_wake, runs, start_with, take_wake, wait_for, wake_cpu,
    },
    platform::{Loom, World, top, whole},
};
use crate::drain_here;
use carrick_arch::{Access, CpuId, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_mem::{
    Allowed, Asks, Buffer, Bytes, Counted, Goes, Leaves, MapError, Mapped, Mark, NewMapping,
    PocketCpus, Ref, Space, Sys, Then, Transfer, UserRange,
};
use carrick_wire::{Count, Racy};
use loom::sync::atomic::{AtomicBool, AtomicU32, Ordering::AcqRel};
use std::{array, iter, sync::Arc};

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
    two_of_a_program_want_the_last_frame = two_want::<ONE, true>, Some(2), Some(2);
    two_of_a_program_want_a_frame_in_vain = two_want::<ONE, false>, Some(2), Some(2);
    two_of_a_program_ask_an_empty_pocket = two_ask_an_empty_pocket::<ONE>, Some(1), Some(1);
    a_refused_call_refuses_no_sibling = beside_a_refused_call::<ONE>, None, None;
    the_last_to_go_isnt_the_last_to_give = goes_before_a_sibling_gives::<ONE>, Some(2), Some(2);
    a_farewell_beside_a_borrowers_fork = goes_beside_a_borrowers_fork::<false, false, ONE>, Some(1), Some(1);
    a_farewell_beside_a_later_child = goes_beside_a_borrowers_fork::<false, true, ONE>, Some(1), Some(1);
    a_farewell_and_a_third_in_line = goes_beside_a_borrowers_fork::<true, false, ONE>, Some(0), Some(0);
    a_program_without_a_note_goes = goes_beside_anothers_note::<true, ONE>, Some(2), Some(2);
    one_thread_in_a_shared_space = one_thread_goes_from_a_shared_space::<ONE>, Some(2), Some(2);
    a_noted_program_gets_a_child = a_child_of_the_noted_one::<ONE>, Some(1), Some(1);
    two_refused_programs_go_at_once = goes_beside_anothers_note::<false, ONE>, Some(2), Some(2);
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
    a_pocket_holder_that_is_idle = pocket_holder_idle::<ONE>, Some(2), Some(2);
    a_pocket_holder_empties_before_sleep = pocket_holder_before_sleep::<ONE>, Some(2), Some(2);
    a_pocket_holder_that_computes = pocket_holder_computes::<ONE>, Some(2), Some(2);
    a_refill_in_the_middle = pocket_refill_in_middle::<ONE>, Some(2), Some(2);
    a_pocket_holder_taking_its_last_page = pocket_holder_last_page::<ONE>, Some(2), Some(2);
    two_in_line_for_a_pocket = pocket_two_in_line::<ONE>, Some(1), Some(1);
    two_in_line_for_one_page = pocket_two_in_line_one_page::<ONE>, Some(1), Some(1);
    two_rounds_ask_the_same_pocket = pocket_two_rounds::<ONE>, Some(1), Some(1);
    unused_pages_stay_until_pockets_are_empty = pocket_before_unused::<ONE>, Some(2), Some(2);
    a_refill_beside_a_line = pocket_refill_beside_line::<ONE>, Some(2), Some(2);
    a_refill_beside_a_look = pocket_refill_beside_look::<ONE>, Some(2), Some(2);
    own_pocket_is_emptied_before_wait = own_pocket_emptied_before_wait::<ONE>, None, None;
    a_long_run_asks_pockets = pocket_long_run::<ONE>, Some(2), Some(2);
    a_program_ends_with_pockets = pocket_program_ends::<ONE>, Some(2), Some(2);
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
    fn lets_go(&self, refused: Option<&Asks<Loom<ONE>>>) {
        self.space.lets_go(&mut top(), refused)
    }
    fn goes(self) {
        self.seen.fetch_add(1, AcqRel);
        drop(self.space)
    }
}
/// Two programs are in one space, and nobody has a free frame. This CPU's program is refused a page.
fn refused<const ONE: bool>() -> (Vec<Frame<ONE>>, Has<ONE>, &'static Asks<Loom<ONE>>) {
    let (_, mut all) = with_free::<ONE>(2);
    let space = Space::<Loom<ONE>>::new(&mut top());
    let space = space.expect("one for its root, and one to cut");
    (0..2).for_each(|_| space.is_for_one_more(&mut top()));
    all.extend(iter::from_fn(take::<ONE>));
    let its = one_that_faults::<ONE>();
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    assert!(ends(its), "it was refused a page, and doesn't end of it");
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    (all, Has { space, seen }, its.program)
}
/// The thread of the refused program has gone, and its CPU gives back what is left of it. This CPU's next one has a fault too.
fn has_gone<const ONE: bool>(program: &Asks<Loom<ONE>>) {
    program.has_one_less(&mut top());
    drain_here::<Loom<ONE>>(&mut top().lend());
    one_that_faults::<ONE>();
}
/// This CPU's thread is the only one of a new program, and has a page fault.
fn one_that_faults<const ONE: bool>() -> &'static Asking<ONE> {
    let program: &'static Asks<Loom<ONE>> = Box::leak(Box::default());
    program.has_one_more();
    faults(program)
}
/// Whether this thread was refused a page, and its program ends of it.
fn ends<const ONE: bool>(its: &Asking<ONE>) -> bool {
    let ends = its.program.then() == Then::Ends;
    assert_eq!(its.refused.is_so(), ends, "the thread and its program");
    ends
}
/// Two threads of one program want a frame. If one is on its way, somebody gets it, and otherwise somebody has to be refused. Whoever has the
/// program's turn waits for all who look for unused pages. So its sibling must not look meanwhile, or both sleep for ever.
fn two_want<const ONE: bool, const HAS_ONE: bool>() {
    let (world, mut all) = with_free::<ONE>(0);
    let last = HAS_ONE.then(|| all.pop());
    let program = with_two_threads::<ONE>();
    beside::<ONE>(move || {
        runs(world.me(1));
        wants_and_goes(program)
    });
    drop(last);
    wants_and_goes(program);
    over(all)
}
fn with_two_threads<const ONE: bool>() -> &'static Asks<Loom<ONE>> {
    let program: &'static Asks<Loom<ONE>> = Box::leak(Box::default());
    (0..2).for_each(|_| program.has_one_more());
    program
}
/// This CPU's thread is one of this program. It wants a frame, and then it ends. If there was none, its program does.
fn wants_and_goes<const ONE: bool>(program: &'static Asks<Loom<ONE>>) {
    let its = faults(program);
    let frame = take::<ONE>();
    let has_one = frame.is_some();
    assert!(
        !(has_one && its.refused.is_so()),
        "it was refused, and has one"
    );
    assert!(
        has_one || program.then() == Then::Ends,
        "no memory, and its program goes on"
    );
    drop(frame);
    program.has_one_less(&mut top());
    drain_here::<Loom<ONE>>(&mut top().lend())
}
/// A call of one thread hears that there is no memory, and its program goes on. Then a frame is on its way back, and a sibling has a page
/// fault. It finds none at once, so it takes the program's turn. That says nothing of the call.
fn beside_a_refused_call<const ONE: bool>() {
    let (_, mut all) = with_free::<ONE>(0);
    let program = with_two_threads::<ONE>();
    calls(program);
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    drop(all.pop());
    faults(program);
    let frame = take::<ONE>();
    assert!(frame.is_some(), "a page is refused, because a call was");
    drop(frame);
    over(all)
}
/// A program with two threads was refused a page. Each thread has something, and gives it back on a CPU of its own. The one that goes last
/// has emptied its list before the other one has. Another program stands in line since the refusal, so it hasn't noted either CPU. It gets
/// what the slower one gives.
fn goes_before_a_sibling_gives<const ONE: bool>() {
    let (world, mut all) = with_free::<ONE>(0);
    let of_the_sibling = all.pop();
    let program = with_two_threads::<ONE>();
    let its = faults(program);
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    assert!(ends(its), "it was refused a page, and doesn't end of it");
    beside::<ONE>(move || {
        runs(world.me(1));
        // It says that it has gone only once this is on its list. The list is emptied later.
        drop(of_the_sibling);
        program.has_one_less(&mut top());
        reach::<ONE>(1);
        drain_here::<Loom<ONE>>(&mut top().lend())
    });
    beside::<ONE>(move || {
        runs(world.me(2));
        one_that_faults::<ONE>();
        let frame = take::<ONE>();
        assert!(
            frame.is_some(),
            "another program is refused although a program's memory is on its way back"
        );
        drop(frame)
    });
    wait_for::<ONE>(1);
    has_gone(program);
    over(all)
}
/// When the other program gets the first one's memory.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shares {
    BeforeTheRefusal,
    AfterIt,
}
/// A program has two threads, and another program is in the same memory. That one forks. So it has the space's `change`, and in the middle of
/// it there is no memory. By then a thread of the first program was refused a page. Its other thread is on its way out and wants one more
/// page, which it can't have during a fork, and no kill ends that wait. Nobody may wait for each other.
///
/// `THIRD`: one more program stands in line, and it may come before the one that forks.
fn goes_beside_a_borrowers_fork<const THIRD: bool, const LATER: bool, const ONE: bool>() {
    let shares = match LATER {
        true => Shares::AfterIt,
        false => Shares::BeforeTheRefusal,
    };
    let (world, space) = warm_shared_space::<ONE>();
    space.is_for_one_more(&mut top());
    let seen = Box::leak(Box::new(AtomicU32::new(0)));
    let has = Has { space, seen };
    let (forks, leaves) = (has.clone(), has.clone());
    let program = with_two_threads::<ONE>();
    if shares == Shares::BeforeTheRefusal {
        has.space.is_for_one_more(&mut top())
    }
    beside::<ONE>(move || {
        runs(world.me(1));
        calls::<ONE>(Box::leak(Box::default()));
        // The new space is there now, and the fork hasn't begun with the pages.
        on_count(Some(|what| {
            if what == Count::PieceOut {
                on_count(None);
                reach::<ONE>(1);
                wait_for::<ONE>(2)
            }
        }));
        let child = (forks.space).duplicate(&mut top(), &world.me(1), |_| Goes::Too);
        assert!(child.is_err(), "there is memory for a child");
        forks.lets_go(None);
        forks.goes();
        drain_here::<Loom<ONE>>(&mut top().lend())
    });
    beside::<ONE>(move || {
        runs(world.me(2));
        faults(program);
        wait_for::<ONE>(2);
        let me = world.me(2);
        _ = (leaves.space).resolve_staying(&mut top(), &me, page(2), Access::Write);
        leaves.lets_go(program.if_refused());
        leaves.goes();
        program.has_one_less(&mut top());
        drain_here::<Loom<ONE>>(&mut top().lend())
    });
    wait_for::<ONE>(1);
    let (all, pieces) = takes_everything::<ONE>();
    let its = faults_in(program, &has.space);
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    assert!(ends(its), "it was refused a page, and doesn't end of it");
    if shares == Shares::AfterIt {
        has.space.is_for_one_more(&mut top())
    }
    reach::<ONE>(2);
    has.goes();
    has_gone(program);
    if THIRD {
        calls::<ONE>(Box::leak(Box::default()));
        // It may get what the others give back, or be refused.
        drop(take::<ONE>())
    }
    drain_here::<Loom<ONE>>(&mut top().lend());
    join_all::<ONE>();
    drop(pieces);
    over(all)
}
/// All frames, and all pieces that the heap has to spare. A fork wants those too.
fn takes_everything<const ONE: bool>() -> (Vec<Frame<ONE>>, Vec<Bytes<Loom<ONE>>>) {
    static ZEROS: [u8; PAGE] = [0; PAGE];
    let all = iter::from_fn(take::<ONE>).collect();
    let of_a_size = |size: usize| {
        iter::from_fn(move || Bytes::<Loom<ONE>>::new(&mut top(), &ZEROS[..64 << size]).ok())
    };
    (all, (0..7).flat_map(of_a_size).collect())
}
/// A program with two threads was refused a page, and has no note, because another program has its memory too. Then a program of its own is
/// refused, and has one. Both go, and the first one says nothing that is about the other one's note. Whoever is next in line gets all that
/// both have.
fn goes_beside_anothers_note<const SPACES_APART: bool, const ONE: bool>() {
    let Two {
        world,
        all,
        of_the_other,
        spaces: [space, others],
        programs: [first, other],
    } = one_without_a_note_and_one_with::<ONE>();
    beside::<ONE>(move || {
        runs(world.me(1));
        one_that_faults::<ONE>();
        // One is the root of each space.
        let frames: [_; 3] = array::from_fn(|_| take::<ONE>());
        assert!(
            frames.iter().all(Option::is_some),
            "another program is refused although a program's memory is on its way back"
        );
        drop(frames);
        drain_here::<Loom<ONE>>(&mut top().lend())
    });
    space.lets_go(&mut top(), first.if_refused());
    drop(space);
    (0..2).for_each(|_| first.has_one_less(&mut top()));
    if SPACES_APART {
        drain_here::<Loom<ONE>>(&mut top().lend())
    }
    others.lets_go(&mut top(), other.if_refused());
    drop(others);
    drop(of_the_other);
    has_gone(other);
    over(all)
}
/// A program with one thread was refused a page, and another program has its memory too. It has its note all the same. So whoever is next in
/// line waits until its stack is back.
fn one_thread_goes_from_a_shared_space<const ONE: bool>() {
    let (world, mut all) = with_free::<ONE>(2);
    let space = Space::<Loom<ONE>>::new(&mut top()).expect("one for its root, and one to cut");
    (0..2).for_each(|_| space.is_for_one_more(&mut top()));
    all.extend(iter::from_fn(take::<ONE>));
    // This is its stack.
    let stack = all.pop();
    let program: &'static Asks<Loom<ONE>> = Box::leak(Box::default());
    program.has_one_more();
    let its = faults_in(program, &space);
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    assert!(ends(its), "it was refused a page, and doesn't end of it");
    beside::<ONE>(move || {
        runs(world.me(1));
        one_that_faults::<ONE>();
        assert!(
            take::<ONE>().is_some(),
            "another program is refused although a program's memory is on its way back"
        );
        drain_here::<Loom<ONE>>(&mut top().lend())
    });
    space.lets_go(&mut top(), program.if_refused());
    drop(stack);
    has_gone(program);
    join_all::<ONE>();
    space.lets_go(&mut top(), None);
    drop(space);
    over(all)
}
/// The first one goes, and only then the other one's note is taken back, because a thread of that one makes a child in its memory. The first
/// one's space goes last, and strikes out nothing.
fn a_child_of_the_noted_one<const ONE: bool>() {
    let Two {
        all,
        of_the_other,
        spaces: [space, others],
        programs: [first, other],
        ..
    } = one_without_a_note_and_one_with::<ONE>();
    space.lets_go(&mut top(), first.if_refused());
    others.is_for_one_more(&mut top());
    drop(space);
    drain_here::<Loom<ONE>>(&mut top().lend());
    (0..2).for_each(|_| first.has_one_less(&mut top()));
    others.lets_go(&mut top(), other.if_refused());
    others.lets_go(&mut top(), None);
    drop(others);
    drop(of_the_other);
    has_gone(other);
    over(all)
}
/// Two programs that were refused a page.
struct Two<const ONE: bool> {
    world: &'static World<ONE>,
    all: Vec<Frame<ONE>>,
    of_the_other: Option<Frame<ONE>>,
    spaces: [Ref<Space<Loom<ONE>>>; 2],
    /// The first has two threads and no note. The other one has a note.
    programs: [&'static Asks<Loom<ONE>>; 2],
}
fn one_without_a_note_and_one_with<const ONE: bool>() -> Two<ONE> {
    let (world, mut all) = with_free::<ONE>(3);
    let spaces: [_; 2] = array::from_fn(|_| {
        let space = Space::<Loom<ONE>>::new(&mut top()).expect("one for its root, and one to cut");
        space.is_for_one_more(&mut top());
        space
    });
    let [space, others] = spaces;
    space.is_for_one_more(&mut top());
    all.extend(iter::from_fn(take::<ONE>));
    let of_the_other = all.pop();
    let first = with_two_threads::<ONE>();
    let its = faults_in(first, &space);
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    assert!(ends(its), "it was refused a page, and doesn't end of it");
    // Whoever had the memory too has gone.
    space.lets_go(&mut top(), None);
    let other: &'static Asks<Loom<ONE>> = Box::leak(Box::default());
    other.has_one_more();
    let its = faults_in(other, &others);
    assert!(take::<ONE>().is_none(), "somebody has all frames");
    assert!(ends(its), "it was refused a page, and doesn't end of it");
    Two {
        world,
        all,
        of_the_other,
        spaces: [space, others],
        programs: [first, other],
    }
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

// ---- Per-CPU take-only Pocket scenarios on the real Frames allocator (A4, #5146) ----

const POCKET_TOTAL: usize = 128;

/// Starts a 128-frame machine (`all / 16 = 8`) with `free.runs` holding exactly one aligned 8-frame
/// run and one aligned 4-frame run (12 free total, so `for_a_wish(128) = 4`), then enables pockets
/// with `limit`.
fn with_pocket_12<const ONE: bool>(limit: usize) -> (&'static World<ONE>, Vec<Frame<ONE>>) {
    start_with::<ONE>(POCKET_TOTAL, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let buf8 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(8)).expect("8 aligned frames");
    let buf4 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    let all = iter::from_fn(take::<ONE>).collect();
    drop((buf8, buf4));
    drain_here::<Loom<ONE>>(&mut top().lend());
    enable_pockets::<ONE>(Pages(limit));
    (world, all)
}

fn pocket_over<const ONE: bool>(all: Vec<Frame<ONE>>) {
    Loom::<ONE>::memory().frames.empty_pocket(&mut top());
    drain_here::<Loom<ONE>>(&mut top().lend());
    join_all::<ONE>();
    drop(all);
    nothing_is_left::<ONE>()
}

/// CPU 1 refills its pocket from the 4-frame aligned run (while `free == 12`, so `for_a_wish(128)`
/// is `4`), keeping 3 frames in its pocket. CPU 0 then takes the remaining 8 frames in one shot
/// (`filler`), leaving `free.runs` empty and CPU 1 holding the last 3 free frames.
fn take_filler_after_refill<const ONE: bool>() -> Buffer<Loom<ONE>> {
    assert_eq!(
        Loom::<ONE>::memory().frames.pocket_mask(&mut top()),
        PocketCpus::of(CpuId(1)),
        "CPU 1 must hold a non-empty pocket"
    );
    Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(8)).expect("8 remaining frames")
}

/// CPU 1 holds the last 3 frames in its pocket and heads to `idle`. CPU 0 asks for a frame, wakes
/// CPU 1 via `Arch::wake`, and receives a frame (never refused).
fn pocket_holder_idle<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<ONE>().expect("refills pocket of 4");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    let got = take::<ONE>();
    assert!(
        got.is_some(),
        "no memory, and an idle CPU had pages in its pocket"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler));
    pocket_over(all);
}

/// Recommended `Desk::next` rule: CPU 1 empties its pocket before going to sleep and verifies it
/// with `check_pocket_is_empty`. CPU 0 gets a frame without waking an idle CPU.
fn pocket_holder_before_sleep<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    beside::<ONE>(move || {
        runs(world.me(1));
        let first = take::<ONE>().expect("refills pocket of 4");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        let frames = &Loom::<ONE>::memory().frames;
        frames.empty_pocket_before_sleep(&mut top());
        frames.check_pocket_is_empty();
        reach::<ONE>(3);
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    wait_for::<ONE>(3);
    let got = take::<ONE>();
    assert!(
        got.is_some(),
        "no memory, and a sleeping CPU left pages in its pocket"
    );
    drop((got, filler));
    pocket_over(all);
}

/// CPU 1 holds the last 3 frames in its pocket while computing (`catch_up` checks `asks_pocket`
/// between steps). CPU 0 asks for a frame and receives one.
fn pocket_holder_computes<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<ONE>().expect("refills pocket of 4");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        let frames = &Loom::<ONE>::memory().frames;
        // One computing check before entering the idle-safe wake loop.
        frames.empty_pocket_if_asked(&mut top());
        loop {
            let _ = take_wake();
            frames.empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    let got = take::<ONE>();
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
fn pocket_refill_in_middle<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        fn pause_mid_refill() {
            reach::<true>(1);
            loom::thread::yield_now();
        }
        fn pause_mid_refill_many() {
            reach::<false>(1);
            loom::thread::yield_now();
        }
        on_before_pocket_fill(Some(if ONE {
            pause_mid_refill
        } else {
            pause_mid_refill_many
        }));
        let first = take::<ONE>().expect("refills pocket of 4");
        on_before_pocket_fill(None);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    let got = take::<ONE>();
    assert!(
        got.is_some(),
        "no memory, and a CPU was in the middle of a refill"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler));
    pocket_over(all);
}

/// CPU 1 has spent the last frame from its pocket, which leaves `free.pockets` set with 0 frames inside. It keeps all four until
/// `done`, and answers whoever asks for its pocket.
fn has_an_empty_pocket<const ONE: bool>(world: &'static World<ONE>, done: Arc<AtomicBool>) {
    runs(world.me(1));
    register_wake();
    let all = [(); 4].map(|()| take::<ONE>().expect("a pocket of 4"));
    reach::<ONE>(1);
    wait_for::<ONE>(2);
    loop {
        let _ = take_wake();
        Loom::<ONE>::memory()
            .frames
            .empty_pocket_if_asked(&mut top());
        if done.load(loom::sync::atomic::Ordering::SeqCst) {
            break;
        }
        idle_until_wake();
    }
    drop(all);
    drain_here::<Loom<ONE>>(&mut top().lend());
}
/// CPU 1's pocket is empty, and says otherwise, right as CPU 0 asks for a frame. CPU 0 must wake up cleanly refused instead of waiting
/// forever.
fn pocket_holder_last_page<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || has_an_empty_pocket(world, done1));
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    let got = take::<ONE>();
    assert!(got.is_none(), "no free frame remained anywhere");
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop(filler);
    pocket_over(all);
}
/// The same, and two threads of one program want a frame. The first one hears that the pocket is empty, and goes on to look for unused
/// pages. It keeps the turn meanwhile, or its sibling would stand in line and wait for that look.
fn two_ask_an_empty_pocket<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || has_an_empty_pocket(world, done1));
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    let program = with_two_threads::<ONE>();
    beside::<ONE>(move || {
        runs(world.me(2));
        wants_and_goes(program)
    });
    wants_and_goes(program);
    super::machine::join_the_last::<ONE>();
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop(filler);
    pocket_over(all);
}

/// CPU 1 holds 2 frames in its pocket while CPU 0 and CPU 2 both ask for a frame concurrently.
/// Both must receive a frame (neither refused, neither sleeping forever).
fn pocket_two_in_line<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        let f1 = take::<ONE>().expect("refills pocket of 4");
        let f2 = take::<ONE>().expect("from pocket, 2 left");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop((f1, f2));
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    beside::<ONE>(move || {
        runs(world.me(2));
        let got2 = take::<ONE>();
        assert!(got2.is_some(), "CPU 2 refused while a pocket had 2 frames");
        drop(got2);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    let got0 = take::<ONE>();
    assert!(got0.is_some(), "CPU 0 refused while a pocket had 2 frames");
    drop(got0);
    drain_here::<Loom<ONE>>(&mut top().lend());
    super::machine::join_the_last::<ONE>();
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop(filler);
    pocket_over(all);
}

/// CPU 0 waits in `free.line` for a 4-frame aligned run while 2 of the 4 frames (`buf2a`) are
/// already on `free.runs` and the other 2 (`buf2b`) sit on CPU 2's drain list. CPU 1 calls `take()`
/// while `free.line.long == 1` and `free.runs` holds `buf2a`. Without the `line.long == 0` guard in
/// `pocket_there_now`, CPU 1 steals from `buf2a` and CPU 0 is refused (`RefillWhileLineWaits`).
fn pocket_refill_beside_line<const ONE: bool>() {
    start_with::<ONE>(POCKET_TOTAL, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let buf4 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    let all: Vec<_> = iter::from_fn(take::<ONE>).collect();
    drop(buf4);
    drain_here::<Loom<ONE>>(&mut top().lend());
    let buf2a = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(2)).expect("first 2 frames");
    let buf2b = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(2)).expect("second 2 frames");
    enable_pockets::<ONE>(Pages(4));

    let drained = Arc::new(AtomicBool::new(false));
    let drained2 = Arc::clone(&drained);

    // CPU 1 registers its wake handle first, then calls `take()` if CPU 0 is standing in `free.line`.
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        reach::<ONE>(1);
        while !drained.load(loom::sync::atomic::Ordering::SeqCst) {
            idle_until_wake();
        }
        if !Loom::<ONE>::memory().frames.has_waiters(&mut top()) {
            return;
        }
        let got1 = take::<ONE>();
        drop(got1);
        Loom::<ONE>::memory().frames.empty_pocket(&mut top());
        drain_here::<Loom<ONE>>(&mut top().lend());
    });

    wait_for::<ONE>(1);

    // CPU 2 puts `buf2a` on `free.runs`, queues `buf2b` on its drain list (`gives |= bit(2)`),
    // lets CPU 0 join `free.line` and CPU 1 race in, then drains `buf2b`.
    beside::<ONE>(move || {
        runs(world.me(2));
        drop(buf2a);
        drain_here::<Loom<ONE>>(&mut top().lend());
        drop(buf2b);
        reach::<ONE>(2);
        drained2.store(true, loom::sync::atomic::Ordering::SeqCst);
        wake_cpu(1);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });

    wait_for::<ONE>(2);
    let buf0 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(4));
    assert!(buf0.is_ok(), "no memory, and a refill passed the line");
    drop(buf0);
    pocket_over(all);
}

/// CPU 1 fills its pocket with a 4-frame aligned run `a..a+4`, returns `a` to `free.runs`, and
/// keeps `a+1..a+4` in its pocket. CPU 0 asks for `Buffer::new_exact(Pages(4))` (4 aligned frames):
/// it empties its own pocket, asks CPU 1's pocket back, coalesces `a..a+4`, and succeeds.
fn pocket_long_run<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<ONE>().expect("refills pocket of 4");
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    let got = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(4));
    assert!(
        got.is_ok(),
        "long run failed while a pocket held its neighbours"
    );
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got, filler));
    pocket_over(all);
}

/// A faulting program is NOT ended while free frames sit in CPU 1's pocket. Once
/// those frames are also taken, a faulting program IS refused and ends, and dropping
/// the frames unblocks the next waiter cleanly.
fn pocket_program_ends<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<ONE>().expect("refills pocket of 4");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);

    let saved = one_that_faults::<ONE>();
    let first_saved = take::<ONE>();
    assert!(
        first_saved.is_some(),
        "program missed frames in CPU 1's pocket"
    );
    assert!(
        !ends(saved),
        "program ended while free frames were in a pocket"
    );
    // Drain the remaining 2 frames from CPU 1's emptied pocket onto `saved`.
    let second_saved = take::<ONE>().expect("second frame from pocket");
    let third_saved = take::<ONE>().expect("third frame from pocket");
    assert!(!ends(saved), "program ended with frames left");

    // Now no free frames remain anywhere: a fault must end its program cleanly.
    let refused = one_that_faults::<ONE>();
    assert!(take::<ONE>().is_none(), "no frame remained");
    assert!(ends(refused), "refused program doesn't end");

    // End the refused program cleanly and verify the next waiter succeeds.
    refused.program.has_one_less(&mut top());
    drop((first_saved, second_saved, third_saved));
    drain_here::<Loom<ONE>>(&mut top().lend());
    one_that_faults::<ONE>();
    let after = take::<ONE>();
    assert!(after.is_some(), "next waiter stuck after program ended");
    drop((after, filler));
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    pocket_over(all);
}

/// CPU 1 holds exactly 1 frame in its pocket while CPU 0 and CPU 2 both ask for a frame.
/// Exactly one gets the frame and the other is refused; neither sleeps forever. If `empty_pocket`
/// leaves `free.pockets` set (`PocketsBitStaysSet`), the second waiter inherits the stale bit and
/// waits forever.
fn pocket_two_in_line_one_page<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        let f1 = take::<ONE>().expect("refills pocket of 4");
        let f2 = take::<ONE>().expect("from pocket, 2 left");
        let f3 = take::<ONE>().expect("from pocket, 1 left");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop((f1, f2, f3));
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    let got2_had = Arc::new(AtomicBool::new(false));
    let got2_flag = Arc::clone(&got2_had);
    beside::<ONE>(move || {
        runs(world.me(2));
        let got2 = take::<ONE>();
        got2_flag.store(got2.is_some(), loom::sync::atomic::Ordering::SeqCst);
        wait_for::<ONE>(3);
        drop(got2);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    let got0 = take::<ONE>();
    reach::<ONE>(3);
    super::machine::join_the_last::<ONE>();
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
fn pocket_two_rounds<const ONE: bool>() {
    let (world, all) = with_pocket_12::<ONE>(4);
    let round1_done = Arc::new(AtomicBool::new(false));
    let round1_done1 = Arc::clone(&round1_done);
    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        // Round 1.
        let f1 = take::<ONE>().expect("round 1 refills pocket of 4");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if round1_done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(f1);
        drain_here::<Loom<ONE>>(&mut top().lend());
        // Wait until CPU 0's round-1 wake has been sent, then consume it so round 2 starts idle.
        wait_for::<ONE>(3);
        let _ = take_wake();
        // Round 2.
        let f2 = take::<ONE>().expect("round 2 refills pocket of 4");
        reach::<ONE>(4);
        wait_for::<ONE>(5);
        loop {
            idle_until_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
        }
        drop(f2);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    // Round 1.
    wait_for::<ONE>(1);
    let filler1 = take_filler_after_refill::<ONE>();
    reach::<ONE>(2);
    let got1 = take::<ONE>();
    assert!(got1.is_some(), "round 1 refused while a pocket had frames");
    drop((got1, filler1));
    drain_here::<Loom<ONE>>(&mut top().lend());
    round1_done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    reach::<ONE>(3);
    // Round 2.
    wait_for::<ONE>(4);
    let filler2 = take_filler_after_refill::<ONE>();
    reach::<ONE>(5);
    let got2 = take::<ONE>();
    assert!(got2.is_some(), "round 2 refused while a pocket had frames");
    done.store(true, loom::sync::atomic::Ordering::SeqCst);
    wake_cpu(1);
    drop((got2, filler2));
    pocket_over(all);
}

/// CPU 0 has unused program pages and CPU 1 holds the last free frames in its pocket. CPU 0 must
/// reclaim CPU 1's pocket before touching unused program pages (`LooksUnusedBeforePockets`).
fn pocket_before_unused<const ONE: bool>() {
    start_with::<ONE>(POCKET_TOTAL, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<ONE>>::new(&mut top()).expect("space");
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
    let buf8 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(8)).expect("8 aligned frames");
    let buf4 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    // Drain every other frame BEFORE touching pages 0..3 so this drain cannot reclaim page 3.
    let mut all: Vec<_> = iter::from_fn(take::<ONE>).collect();
    let spare: Vec<_> = all.drain(..16).collect();
    drop(spare);
    drain_here::<Loom<ONE>>(&mut top().lend());
    // Touch pages 0, 1, 2 so page 2 brings unused page 3 along without writing to it.
    (0..3).for_each(|n| writes(&space, n, 1));
    // Reclaim the exact remaining count so `take()` never hits empty and never runs `gives_back_unused`.
    let left = Loom::<ONE>::memory().frames.free(&mut top().lend()).0;
    for _ in 0..left {
        all.push(take::<ONE>().expect("exact remaining frame"));
    }
    drop((buf8, buf4));
    drain_here::<Loom<ONE>>(&mut top().lend());
    enable_pockets::<ONE>(Pages(4));

    let done = Arc::new(AtomicBool::new(false));
    let done1 = Arc::clone(&done);
    beside::<ONE>(move || {
        runs(world.me(1));
        register_wake();
        let first = take::<ONE>().expect("refills pocket of 4");
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        loop {
            let _ = take_wake();
            Loom::<ONE>::memory()
                .frames
                .empty_pocket_if_asked(&mut top());
            if done1.load(loom::sync::atomic::Ordering::SeqCst) {
                break;
            }
            idle_until_wake();
        }
        drop(first);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });
    wait_for::<ONE>(1);
    let filler = take_filler_after_refill::<ONE>();
    std::thread_local! {
        static UNUSED_TAKEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    UNUSED_TAKEN.set(0);
    on_count(Some(|what| {
        if what == Count::FrameBack {
            UNUSED_TAKEN.set(UNUSED_TAKEN.get() + 1);
        }
    }));
    reach::<ONE>(2);
    let got = take::<ONE>();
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
fn own_pocket_emptied_before_wait<const ONE: bool>() {
    let (_world, all) = with_pocket_12::<ONE>(4);
    let f1 = take::<ONE>().expect("refills pocket of 4");
    assert_eq!(
        Loom::<ONE>::memory().frames.pocket_mask(&mut top()),
        PocketCpus::of(CpuId(0)),
        "CPU 0 must hold a non-empty pocket"
    );
    let filler = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(8)).expect("8 remaining frames");
    drop(f1);
    drain_here::<Loom<ONE>>(&mut top().lend());

    let got = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(4));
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
fn pocket_refill_beside_look<const ONE: bool>() {
    start_with::<ONE>(POCKET_TOTAL, |_, _| Ok(()));
    have_pages();
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<ONE>::new()) };
    runs(world.me(0));
    let space = Space::<Loom<ONE>>::new(&mut top()).expect("space");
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
    let buf8 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(8)).expect("8 aligned frames");
    let buf4 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(4)).expect("4 aligned frames");
    // Drain every other frame before touching pages 0..3 so this drain cannot reclaim page 3.
    let mut all: Vec<_> = iter::from_fn(take::<ONE>).collect();
    let spare: Vec<_> = all.drain(..16).collect();
    drop(spare);
    drain_here::<Loom<ONE>>(&mut top().lend());
    // Touch pages 0, 1, 2 so page 2 brings unused page 3 along without writing to it.
    (0..3).for_each(|n| writes(&space, n, 1));
    let left = Loom::<ONE>::memory().frames.free(&mut top().lend()).0;
    for _ in 0..left {
        all.push(take::<ONE>().expect("exact remaining frame"));
    }
    enable_pockets::<ONE>(Pages(4));

    beside::<ONE>(move || {
        runs(world.me(1));
        wait_for::<ONE>(1);
        // Take the single page CPU 0 just returned so `buf8` + `buf4` are the only free frames.
        let p3 = Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(1)).expect("returned page 3");
        drop((buf8, buf4));
        drain_here::<Loom<ONE>>(&mut top().lend());
        let f1 = take::<ONE>().expect("frame while CPU 0 looks");
        let filler =
            Buffer::<Loom<ONE>>::new_exact(&mut top(), Pages(8)).expect("8 remaining frames");
        reach::<ONE>(2);
        drop((f1, filler, p3));
        Loom::<ONE>::memory().frames.empty_pocket(&mut top());
        drain_here::<Loom<ONE>>(&mut top().lend());
    });

    on_pause(Some(|| {
        on_pause(None);
        reach::<ONE>(1);
        wait_for::<ONE>(2);
    }));
    let got0 = take::<ONE>();
    on_pause(None);
    assert!(got0.is_some(), "CPU 0 refused after CPU 1 took 1 of 4");
    drop((got0, space));
    pocket_over(all);
}
