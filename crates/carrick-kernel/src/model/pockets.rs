//! A page that comes back stays with its CPU, in the same pocket as those that the CPU has fetched (#5401). The scenarios of a pocket that
//! only takes are in `memory.rs`. This has the orders in which a page comes back just as somebody wants memory.
//!
//! The rules are at `Frames::pockets_it` and `pockets_in_a_hold` in `carrick-mem`, and they run here as they are. No kernel has a pocket yet.
//! So what a CPU does between two pieces of work, [`catches_up`], is written down here, in the order that the kernel has to keep. A CPU may
//! sleep with a full pocket: whoever wants that memory wakes it.
use super::{
    machine::{
        beside, enable_pockets, faults, idle_until_wake, join_the_last, reach, register_wake, runs,
        take_wake, wait_for, wake_cpu,
    },
    memory::{Frame, pocket_over, take, take_filler_after_refill, with_pocket_12},
    platform::{Desk, Loom, set_desk, top, whole},
};
use crate::{
    drain_here,
    sched::{Joins, Question, Rest, RunQueue, Seat, Wakes},
};
use carrick_arch::Pages;
use carrick_mem::{Buffer, Note, PocketCpus, Sys, TakeError};
use carrick_sync::{CpuL, Locked};
use carrick_wire::CpuId;
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::{
    boxed::Box,
    cell::Cell,
    ptr::{NonNull, null},
    rc::Rc,
    sync::Arc,
    vec::Vec,
};

// Each has at least one more CPU, which answers until it hears that the scenario is over.
scenarios! {
    a_page_comes_back_after_the_answer = after_the_answer::<SHIPS>, Some(2), Some(2);
    a_full_pocket_gives_half_after_the_question = half_after_the_question::<SHIPS>, Some(2), Some(2);
    two_in_line_while_pages_come_back = two_in_line::<SHIPS>, Some(2), Some(2);
    the_first_is_killed_before_the_answer = killed_before_the_answer::<SHIPS>, Some(2), Some(2);
    the_only_one_is_killed_before_the_answer = answers_nobody::<SHIPS>, Some(1), Some(1);
    a_program_ends_into_a_pocket = ends_into_a_pocket::<SHIPS>, Some(2), Some(2);
    all_sleep_and_a_question_is_out = all_sleep::<SHIPS>, Some(3), Some(3);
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
/// The scenario is over, and nothing may be left.
fn gives_all<const SHIPS: bool>() {
    drains::<SHIPS>();
    (Loom::<SHIPS>::memory().frames).empty_pocket(&mut top());
}
/// This CPU has nothing to do but to answer, until the scenario is over. It sleeps with whatever is in its pocket.
fn answers_until<const SHIPS: bool>(over: &AtomicBool) {
    loop {
        catches_up::<SHIPS>();
        if over.load(SeqCst) {
            break;
        }
        idle_until_wake()
    }
    gives_all::<SHIPS>()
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
        gives_all::<SHIPS>()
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
        gives_all::<SHIPS>()
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    reach::<SHIPS>(2);
    wait_for::<SHIPS>(3);
    // Each keeps its page until the other one has its own. It stays here, because a wait would only be more orders for loom.
    let kept = Rc::new(Cell::new(None));
    let theirs = Rc::clone(&kept);
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let page = take::<SHIPS>();
        assert!(page.is_some(), "no memory, and a page has come back");
        theirs.set(page)
    });
    let page = take::<SHIPS>();
    assert!(page.is_some(), "no memory, and a page has come back");
    join_the_last::<SHIPS>();
    is_over(&over);
    drop((page, kept.take(), filler));
    pocket_over(all)
}

/// CPU 2 is the first in line, or CPU 0 is, and it has asked CPU 1 for its pocket. A kill takes CPU 2's thread out of the line just before
/// CPU 1 answers. The question stays out, so CPU 0 waits for the answer and has a page. Whoever was killed hears so, or has a page too, and
/// never that there is no memory.
fn killed_before_the_answer<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let page = take::<SHIPS>().expect("a pocket of 4");
        reach::<SHIPS>(1);
        idle_until_wake();
        world.me(2).word().kill(&mut top());
        answers_until::<SHIPS>(&its);
        drop(page);
        gives_all::<SHIPS>()
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let page = Loom::<SHIPS>::memory().frames.take(&mut top());
        assert!(
            !matches!(page, Err(TakeError::NoMemory)),
            "it was killed, and hears that there is no memory"
        )
    });
    let page = take::<SHIPS>();
    assert!(
        page.is_some(),
        "no memory, and a CPU hasn't answered for its pocket"
    );
    join_the_last::<SHIPS>();
    is_over(&over);
    drop((page, filler));
    pocket_over(all)
}

/// The same, but CPU 2's thread is the only one in line. So the answer finds nobody, and the pages just go back. The question is over with that:
/// CPU 1 has a pocket again as soon as there is enough memory.
fn answers_nobody<const SHIPS: bool>() {
    let (world, all) = with_pocket_12::<SHIPS>(4);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let page = take::<SHIPS>().expect("a pocket of 4");
        reach::<SHIPS>(1);
        idle_until_wake();
        world.me(2).word().kill(&mut top());
        catches_up::<SHIPS>();
        wait_for::<SHIPS>(3);
        let frames = &Loom::<SHIPS>::memory().frames;
        assert!(
            !frames.a_question_is_out(&top()),
            "the pages are back, and the question is still out"
        );
        let next = take::<SHIPS>().expect("there is enough again");
        let pockets = frames.pocket_mask(&mut top());
        assert_eq!(
            pockets,
            PocketCpus::of(CpuId(1)),
            "nobody is in line, and no pocket begins"
        );
        drop((page, next));
        gives_all::<SHIPS>()
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let page = Loom::<SHIPS>::memory().frames.take(&mut top());
        assert!(
            matches!(page, Err(TakeError::Killed(_))),
            "it was killed before anybody answered"
        );
        reach::<SHIPS>(2)
    });
    wait_for::<SHIPS>(2);
    drop(filler);
    gives_all::<SHIPS>();
    reach::<SHIPS>(3);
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

// Loom runs all its threads on one, so this belongs to the whole machine.
std::thread_local! {
    /// This order's [`Queue`].
    static QUEUE: Cell<*const ()> = const { Cell::new(null()) };
}
/// The scheduler's own run queue, and the thread that CPU 0 runs. That one may run nowhere else.
struct Queue<const SHIPS: bool> {
    queue: Locked<RunQueue, CpuL, Loom<SHIPS>>,
    seat: Seat,
}
fn queue<const SHIPS: bool, R>(f: impl FnOnce(&mut RunQueue, NonNull<Seat>) -> R) -> R {
    // SAFETY: the scenario made it for this order, and keeps it to its end.
    let its = unsafe { &*QUEUE.get().cast::<Queue<SHIPS>>() };
    let seat = NonNull::from(&its.seat);
    its.queue.with(&mut top(), |queue, _| f(queue, seat))
}
/// This CPU finds no work, and goes to sleep as `Desk::next` does. Says whether it sleeps.
fn sleeps<const SHIPS: bool>(cpu: CpuId) -> bool {
    // SAFETY: as in `queue`.
    let its = unsafe { &*QUEUE.get().cast::<Queue<SHIPS>>() };
    let rest = its.queue.with(&mut top(), |queue, at| {
        let question = match Loom::<SHIPS>::memory().frames.a_question_is_out(at) {
            true => Question::IsOut,
            false => Question::No,
        };
        queue.sleep(cpu, Wakes::IfAnotherWants, 0, |_| false, question)
    });
    assert!(
        !matches!(rest, Rest::ForEver(_)),
        "the machine is over, and a CPU has the memory that a program waits for"
    );
    rest != Rest::No
}

/// CPU 1 sleeps, or is about to, with free pages in its pocket. CPU 0's program wants one, asks for them and sleeps. So all CPUs sleep, and
/// whichever is the last must know that this isn't the end: CPU 1 has been woken, and brings the page.
fn all_sleep<const SHIPS: bool>() {
    const ZERO: CpuId = CpuId(0);
    const ONE: CpuId = CpuId(1);
    let (world, all) = with_pocket_12::<SHIPS>(4);
    let new = Box::into_raw(Box::new(Queue::<SHIPS> {
        queue: Locked::new(RunQueue::new(2)),
        seat: Seat::saved(1),
    }));
    QUEUE.set(new.cast_const().cast());
    let over = Arc::new(AtomicBool::new(false));
    let its = Arc::clone(&over);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        register_wake();
        let page = take::<SHIPS>().expect("a pocket of 4");
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        loop {
            catches_up::<SHIPS>();
            if its.load(SeqCst) {
                break;
            }
            if sleeps::<SHIPS>(ONE) {
                idle_until_wake();
                queue::<SHIPS, _>(|queue, _| queue.awake(ONE))
            }
        }
        drop(page);
        gives_all::<SHIPS>()
    });
    wait_for::<SHIPS>(1);
    let filler = take_filler_after_refill::<SHIPS>();
    set_desk(Some(Desk {
        sleeps: || _ = sleeps::<SHIPS>(ZERO),
        is_queued: || {
            queue::<SHIPS, _>(|queue, seat| {
                // SAFETY: it sleeps, and only its one waker puts it there.
                let _ = unsafe { queue.put(seat, Joins::AtTheEnd) };
            })
        },
        comes: || {
            queue::<SHIPS, _>(|queue, seat| {
                queue.awake(ZERO);
                assert_eq!(queue.takes(ZERO).0, Some(seat), "it was queued")
            })
        },
    }));
    reach::<SHIPS>(2);
    let page = take::<SHIPS>();
    assert!(page.is_some(), "no memory, and a CPU sleeps with it");
    is_over(&over);
    drop((page, filler));
    pocket_over(all);
    // SAFETY: it came from a box above, and nobody uses it any more.
    drop(unsafe { Box::from_raw(new) })
}
