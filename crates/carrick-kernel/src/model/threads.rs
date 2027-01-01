//! Several threads in one process: who may still come, who hears that it has to go, and who is the last (`SLICE4.md` 5, meetings 1
//! to 9).
//!
//! Each thread lives its whole life here, from its first look to its last act, on a CPU of its own. That takes locks dozens of times, so
//! nobody can try all orders. Each scenario tries those with a few forced switches: a CPU stops in the middle, though it could go on. If a
//! thread sleeps or a CPU waits for a lock, the switch is free.
//!
//! An end tells [one thread at once](carrick_mem::Sys::TOLD_AT_ONCE) here, and whoever leaves tells the next.
use super::{
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, run_all, run_the_first, run_the_last,
        start, wait_for,
    },
    plain::{Its, add, exited, knows_of_its_end, launch},
    platform::{Loom, top, whole},
};
use crate::{
    Cx, Kill, Process, Thread,
    process::{Got, Want},
};
use carrick_mem::{MostThreads, Ref, Tally};
use carrick_sync::{At, Top};
use carrick_wire::{End, How};
use loom::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Release},
};
use std::{
    cell::Cell,
    num::NonZeroU32,
    sync::{Arc, Mutex},
};

scenarios! {
    two_last_ones = two_last_ones::<SHIPS>, Some(2);
    the_last_one_and_an_end = the_last_one_and_an_end::<SHIPS>, Some(2);
    an_end_in_portions = an_end_in_portions::<SHIPS>, Some(1);
    a_thread_joins_beside_an_end = a_thread_joins_beside::<OfTheProcess, SHIPS>, Some(2);
    a_thread_joins_beside_the_containers_end = a_thread_joins_beside::<OfTheContainer, SHIPS>, Some(2);
    a_thread_joins_beside_one_who_wants_to_be_alone = a_thread_joins_beside_the_lone_one::<SHIPS>, Some(2);
    alone_and_a_kill = alone_and_a_kill::<SHIPS>, Some(1);
    two_want_to_be_alone = two_want_to_be_alone::<SHIPS>, Some(2);
    alone_beside_one_who_goes = alone_beside_one_who_goes::<SHIPS>, Some(2);
    alone_beside_an_end = ends_one_way::<SHIPS>, Some(2);
    the_last_place = the_last_place::<SHIPS>, None;
    a_thread_joins_beside_a_siblings_end = beside_a_siblings_end::<MakesAnother, SHIPS>, Some(2);
}

type Machine<const SHIPS: bool> = Loom<SHIPS>;
type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
std::thread_local! {
    /// How many threads were alone in this order.
    static WAS_ALONE: Cell<u32> = const { Cell::new(0) };
    /// A thread has ended its own process in this order.
    static HAS_ENDED: Cell<bool> = const { Cell::new(false) };
}
/// Its program goes by itself. If it's the last one, this is how the process has ended.
fn goes<const CODE: u32, const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, _: &Its<Machine<SHIPS>>) {
    cx.end_thread(exited(CODE))
}
/// It sleeps until it has to go.
fn sleeps<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Machine<SHIPS>>) {
    its.sleeps(cx)
}
fn never_runs<const SHIPS: bool>(_: Cpu<'_, '_, SHIPS>, _: &Its<Machine<SHIPS>>) {
    panic!("a thread runs its program, and its process had ended before it came")
}
fn code_of<const SHIPS: bool>(process: Ref<Process<Machine<SHIPS>>>) -> End {
    let Some(Got::Closed(end)) = process.members.try_now(&mut top(), &Want::Closed) else {
        panic!("all threads have gone, and the process hasn't ended")
    };
    drop(process);
    nothing_is_left::<SHIPS>();
    end
}

/// Two threads, and each goes by itself at the same moment. One of them is the last, and says how the process has ended.
fn two_last_ones<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, goes::<2, SHIPS>);
        beside::<SHIPS>(run_the_last::<SHIPS>);
        goes::<1, SHIPS>(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    let end = code_of(process);
    assert!([1, 2].map(exited).contains(&end), "how it ended: {end:?}")
}
/// One thread goes by itself, and the other ends the process. That one is still there, so nobody else has been the last.
fn the_last_one_and_an_end<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, goes::<2, SHIPS>);
        beside::<SHIPS>(run_the_last::<SHIPS>);
        cx.end_process(exited(7));
        knows_of_its_end(cx)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(code_of(process), exited(7), "how it ended")
}
/// The last of three threads ends the process, and the other two sleep, or are about to. The end tells only one of them.
fn an_end_in_portions<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, sleeps::<SHIPS>);
        its.gets_a_sibling(cx, |cx, _| {
            cx.end_process(exited(7));
            knows_of_its_end(cx)
        });
        (0..2).for_each(|_| beside::<SHIPS>(run_the_last::<SHIPS>));
        its.sleeps(cx)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(code_of(process), exited(7), "how it ended")
}

/// A container has room for one more thread, and two CPUs each want that. One of them hears that it's too many. Once the other one has gone, there is
/// room again.
fn the_last_place<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let tally = Tally::<Machine<SHIPS>>::new(&mut top()).expect("there is memory");
    let one = NonZeroU32::new(1).map(MostThreads::of);
    let (theirs, place) = (tally.clone(), Arc::new(Mutex::new(None)));
    let gives = place.clone();
    beside::<SHIPS>(move || {
        *gives.lock().expect("nobody panics") = Tally::one_more_thread(&theirs, one);
        drop(theirs)
    });
    let mine = Tally::one_more_thread(&tally, one);
    join_all::<SHIPS>();
    let other = place.lock().expect("nobody panics").take();
    let got = [&mine, &other].map(|its| usize::from(its.is_some()));
    assert_eq!(got[0] + got[1], 1, "so many have got the last place");
    drop((mine, other));
    let again = Tally::one_more_thread(&tally, one);
    assert!(again.is_some(), "there is room again");
    drop((again, tally));
    nothing_is_left::<SHIPS>()
}

/// Who ends the process.
trait Ends {
    fn end<const SHIPS: bool>(process: &Process<Machine<SHIPS>>, at: &mut At<'_, Top>);
}
struct OfTheProcess;
impl Ends for OfTheProcess {
    fn end<const SHIPS: bool>(process: &Process<Machine<SHIPS>>, at: &mut At<'_, Top>) {
        process.end(at, Kill::Asked)
    }
}
struct OfTheContainer;
impl Ends for OfTheContainer {
    fn end<const SHIPS: bool>(process: &Process<Machine<SHIPS>>, at: &mut At<'_, Top>) {
        process.container().end(at, Kill::Asked)
    }
}
/// A thread makes another one just as somebody ends the process. That one is there before the end and hears of it, or it never was.
fn a_thread_joins_beside<W: Ends, const SHIPS: bool>() {
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        let ready = its.sibling(cx, never_runs::<SHIPS>);
        let (process, ended) = (cx.process().clone(), Arc::new(AtomicBool::new(false)));
        let says = ended.clone();
        beside::<SHIPS>(move || {
            W::end(&process, &mut top());
            says.store(true, Release)
        });
        let was_ended = ended.load(Acquire);
        if its.adds(cx, ready).is_ok() {
            assert!(!was_ended, "a thread comes after its process has ended")
        } else {
            knows_of_its_end(cx)
        }
        join_all::<SHIPS>();
        knows_of_its_end(cx)
    });
    // The new one last, if there is one. By then it has to go.
    run_all::<SHIPS>();
    let end = code_of(process);
    assert_eq!(end.how, How::Killed, "how it ended")
}
/// What the second thread of a process does.
pub(super) trait Does {
    fn does<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Machine<SHIPS>>);
}
/// The first thread ends the process as `exit_group` does, just as the second one does this. An end tells only one thread at once, and
/// here that is the first one itself. It doesn't leave before the second one has got its answer (step 2). So nobody has told that one
/// anything, and it hears by what it does. All that comes before it is ready when the end may come (step 1).
///
/// Whoever has begun beside it runs last, and has to go by then.
pub(super) fn beside_a_siblings_end<D: Does, const SHIPS: bool>() {
    HAS_ENDED.set(false);
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, D::does::<SHIPS>);
        beside::<SHIPS>(run_the_last::<SHIPS>);
        wait_for::<SHIPS>(1);
        cx.end_process(exited(7));
        HAS_ENDED.set(true);
        knows_of_its_end(cx);
        wait_for::<SHIPS>(2)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    run_all::<SHIPS>();
    assert_eq!(code_of(process), exited(7), "how it ended")
}
/// What the second thread wanted has come true or not, and it could only if nobody had ended the process before it asked.
pub(super) fn is_as_the_end_says<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    had_ended: bool,
    done: bool,
) {
    assert!(
        !(had_ended && done),
        "a thread goes on as before, and its sibling has ended the process"
    );
    if !done {
        knows_of_its_end(cx)
    }
}
struct MakesAnother;
impl Does for MakesAnother {
    fn does<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Machine<SHIPS>>) {
        let ready = its.sibling(cx, never_runs::<SHIPS>);
        reach::<SHIPS>(1);
        let had_ended = has_ended();
        let done = its.adds(cx, ready).is_ok();
        reach::<SHIPS>(2);
        is_as_the_end_says(cx, had_ended, done);
        its.sleeps(cx)
    }
}
/// The first thread has ended its process, and knows it.
pub(super) fn has_ended() -> bool {
    HAS_ENDED.get()
}

/// This thread wants to be alone. It says whether it was, or its process had to go.
pub(super) fn is_alone<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>) -> bool {
    match cx.narrow() {
        Ok(sole) => {
            let us = cx.thread().id();
            let has_another = cx.process().has_another(&mut cx.at.lend(), us);
            assert!(
                !has_another,
                "a thread is alone, and another is still there"
            );
            WAS_ALONE.set(WAS_ALONE.get() + 1);
            cx.reopen(sole);
            true
        }
        Err(_) => {
            knows_of_its_end(cx);
            false
        }
    }
}
/// A thread makes another one just as the first wants to be alone. The new one goes too, or it never was.
fn a_thread_joins_beside_the_lone_one<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, |cx, its| {
            let ready = its.sibling(cx, sleeps::<SHIPS>);
            reach::<SHIPS>(1);
            if its.adds(cx, ready).is_ok() {
                its.sleeps(cx)
            }
            knows_of_its_end(cx)
        });
        // The new one too, once its maker has gone.
        beside::<SHIPS>(run_all::<SHIPS>);
        wait_for::<SHIPS>(1);
        assert!(is_alone(cx), "nobody ends it");
        goes::<1, SHIPS>(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(code_of(process), exited(1), "how it ended")
}
/// Somebody ends the process while its first thread wants to be alone. Whenever that comes, the thread hears of it.
fn alone_and_a_kill<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, sleeps::<SHIPS>);
        beside::<SHIPS>(run_the_last::<SHIPS>);
        let process = cx.process().clone();
        beside::<SHIPS>(move || process.end(&mut top(), Kill::Asked));
        is_alone(cx);
        its.sleeps(cx);
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(code_of(process).how, How::Killed, "how it ended")
}
/// Two threads want to be alone. One of them is, and the other one goes.
fn two_want_to_be_alone<const SHIPS: bool>() {
    WAS_ALONE.set(0);
    start::<SHIPS>(add);
    fn wants<const CODE: u32, const SHIPS: bool>(
        cx: Cpu<'_, '_, SHIPS>,
        its: &Its<Machine<SHIPS>>,
    ) {
        if is_alone(cx) {
            goes::<CODE, SHIPS>(cx, its)
        }
    }
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, wants::<2, SHIPS>);
        beside::<SHIPS>(run_the_last::<SHIPS>);
        wants::<1, SHIPS>(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(WAS_ALONE.get(), 1, "how many were alone");
    let end = code_of(process);
    assert!([1, 2].map(exited).contains(&end), "how it ended: {end:?}")
}
/// The other thread is on its way out by itself. The first is alone only once that one has let go of the memory, and its CPU too.
fn alone_beside_one_who_goes<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        let other = its.gets_a_sibling(cx, goes::<2, SHIPS>);
        beside::<SHIPS>(run_the_last::<SHIPS>);
        assert!(is_alone(cx), "nobody ends it");
        assert!(
            has_no_memory(&other),
            "a thread is alone, and another still has its memory"
        );
        drop(other);
        goes::<1, SHIPS>(cx, its)
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(code_of(process), exited(1), "how it ended")
}
/// The other thread calls `exit_group` just as the first wants to be alone. If that comes first, the first one goes too. If the first one was
/// first, the other goes without a word, or its end still counts: whoever waits to be alone has nothing yet that it couldn't lose.
fn alone_beside_an_end<const SHIPS: bool>() -> u32 {
    WAS_ALONE.set(0);
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        its.gets_a_sibling(cx, |cx, _| {
            cx.end_process(exited(7));
            knows_of_its_end(cx)
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        if is_alone(cx) {
            goes::<1, SHIPS>(cx, its)
        }
    });
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    let code = if WAS_ALONE.get() == 1 { 1 } else { 7 };
    assert_eq!(code_of(process), exited(code), "how it ended");
    code
}
fn ends_one_way<const SHIPS: bool>() {
    alone_beside_an_end::<SHIPS>();
}
/// Both ends come up. Otherwise the scenario would only show one of them, and nobody would know.
mod each_end {
    use super::{super::platform::whole, alone_beside_an_end};
    const LIKE_THIS: &str = "it has ended like this";
    fn comes_up<const CODE: u32>() {
        whole(|| {
            if alone_beside_an_end::<true>() == CODE {
                panic!("{LIKE_THIS}")
            }
        })
    }
    /// No mistake: it says that the scenario beside it comes to this, and asks nothing of the kernel.
    #[test]
    fn the_lone_one_is_first() {
        let test = concat!(module_path!(), "::the_lone_one_is_first");
        carrick_model::stops_within(test, Some(2), LIKE_THIS, comes_up::<1>)
    }
    /// No mistake: it says that the scenario beside it comes to this, and asks nothing of the kernel.
    #[test]
    fn the_other_one_is_first() {
        let test = concat!(module_path!(), "::the_other_one_is_first");
        carrick_model::stops_within(test, Some(2), LIKE_THIS, comes_up::<7>)
    }
}
fn has_no_memory<const SHIPS: bool>(thread: &Thread<Machine<SHIPS>>) -> bool {
    use carrick_sync::AtomPtr;
    thread
        .space
        .load(std::sync::atomic::Ordering::Relaxed)
        .is_null()
}
