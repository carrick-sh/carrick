#![no_std]
#![no_main]

//! PR_SET_PDEATHSIG(2const): "the signal that the calling process will get when its parent dies". "Warning: the 'parent' in this case is considered to
//! be the *thread* that created this process." The page doesn't say what comes when a thread leaves that only has such a child from
//! another one, or when the process ends later on.
//!
//! So here the threads of one process leave one after the other, and only one is left when it ends. After each step this says how many signals
//! each child has had so far. The signal is one that queues, so two of them are never one. If several threads were left at the end, real
//! Linux would say something else each time.
//!
//! `parent_leaves threads` asks what "the calling process" is, if the child has several threads and each asks for another signal: do all of them
//! count, or only the first one? And what of a thread that has left since? No page says it. A unit test of carrick's family has the same
//! question (`each_thread_of_a_child_may_ask_for_a_signal`), but its answer is only what we think. So the answer here is real Linux's.
//!
//! `parent_leaves number` asks what a child finds that looks for the thread again and again: can the number be gone, and the signal isn't there yet?
//! Its answer can be 0 by luck too, if no child looks at the right moment. So it only says what Linux does. What holds the order here is the model
//! `a_number_goes_after_the_signals`, and `a_leaving_threads_number_goes_for_all_at_once` on the fake CPU.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const PR_SET_PDEATHSIG: u64 = 1;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const SIGNAL: u64 = 34;
const SA_RESTART: u64 = 0x1000_0000;
const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 1 << 24;

/// What all of these processes have together.
#[repr(C)]
struct Together {
    /// How many children wait for their signal. The second thread counts itself too, once its numbers are there.
    ready: AtomicUsize,
    /// How far the threads may go.
    step: AtomicUsize,
    /// So many signals each child has had.
    heard: [AtomicUsize; 4],
    /// The numbers of the process and of its second thread.
    second: [AtomicUsize; 2],
    /// The process that the threads are in.
    parent: AtomicUsize,
    /// One of its children has ended, and none should before it does.
    lost: AtomicUsize,
}
static PLACE: AtomicUsize = AtomicUsize::new(0);
fn all() -> &'static Together {
    // SAFETY: `main` puts it there before anybody asks. It was all 0 then, everybody uses it as this, and nobody takes it away.
    unsafe { &*(PLACE.load(Ordering::SeqCst) as *const Together) }
}
fn step(step: usize) {
    until(|| all().step.load(Ordering::SeqCst) >= step)
}

/// Which child this is, in the order in which their signals are said.
static WHICH: AtomicUsize = AtomicUsize::new(0);
const WORDS: [&[u8]; 4] = [
    b"    the second thread's child has had ",
    b"    another one of it, which asked for it later, ",
    b"    the first thread's own ",
    b"    the third thread's own ",
];
const OF_THE_SECOND: usize = 0;
const LATE: usize = 1;
const OF_THE_FIRST: usize = 2;
const OF_THE_THIRD: usize = 3;
/// It ends when the pipe has no writer any more, and only the process that asks has one.
#[track_caller]
fn makes(which: usize, stays: u64) {
    extern "C" fn counts(_: i32) {
        all().heard[WHICH.load(Ordering::SeqCst)].fetch_add(1, Ordering::SeqCst);
    }
    if fork() != 0 {
        return;
    }
    WHICH.store(which, Ordering::SeqCst);
    let handler = counts as *const () as u64;
    let flags = SA_RESTORER;
    Action {
        handler,
        flags,
        ..Action::heard(0)
    }
    .set(SIGNAL);
    if which == LATE {
        step(2)
    }
    must(call(PRCTL, [PR_SET_PDEATHSIG, SIGNAL, 0, 0, 0]));
    all().ready.fetch_add(1, Ordering::SeqCst);
    let mut number = 0;
    while Reader(stays).read_to(&mut number) == EINTR {}
    exit(0)
}
/// Its first thread is this one. It leaves second, and the third one ends the process.
fn process(stays: u64) -> ! {
    extern "C" fn the_second(stays: u64) {
        makes(OF_THE_SECOND, stays);
        makes(LATE, stays);
        for (place, asks) in all().second.iter().zip([GETPID, GETTID]) {
            place.store(must(call(asks, [])) as usize, Ordering::SeqCst)
        }
        all().ready.fetch_add(1, Ordering::SeqCst);
        step(1);
    }
    extern "C" fn the_third(stays: u64) {
        makes(OF_THE_THIRD, stays);
        step(4);
        exit(0)
    }
    extern "C" fn one_is_lost(_: i32) {
        all().lost.store(1, Ordering::SeqCst)
    }
    let handler = one_is_lost as *const () as u64;
    let flags = SA_RESTORER | SA_RESTART;
    Action {
        handler,
        flags,
        ..Action::heard(0)
    }
    .set(SIGCHLD);
    makes(OF_THE_FIRST, stays);
    Thread::new(the_third, stays);
    Thread::new(the_second, stays);
    step(3);
    leave(0)
}
/// Whether somebody has ended who shouldn't have, because there was no memory. Then nobody has to wait for what never comes.
fn somebody_is_lost() -> bool {
    const WITHOUT_TAKING: u64 = WNOWAIT | WNOHANG | WEXITED;
    let mut news = [0u32; 32];
    let parent = all().parent.load(Ordering::SeqCst) as u64;
    let args = [P_PID, parent, &raw mut news as u64, WITHOUT_TAKING, 0];
    // It has ended, and not with 0.
    must(call(WAITID, args));
    let is_wrong = news[2] != 0 && news[6] != 0;
    is_wrong || all().lost.load(Ordering::SeqCst) != 0
}
/// If it takes ten seconds, something else is wrong, and this stops too.
#[track_caller]
fn soon(is_so: impl Fn() -> bool) {
    let end = time_by(MONOTONIC) + 10_000_000_000;
    // Once in any case, or it would be luck whether anybody notices that the call is refused.
    somebody_is_lost();
    until(|| is_so() || somebody_is_lost() || time_by(MONOTONIC) > end);
    if !is_so() {
        // The others go on to their ends.
        all().step.store(usize::MAX, Ordering::SeqCst);
        stop(b"  somebody is lost: ", somebody_is_lost().into())
    }
}
/// This step comes, and these children hear of it. Then this says what all have heard so far.
fn goes(to: usize, words: &[u8], hear: &[usize]) {
    let so_far = |which: usize| all().heard[which].load(Ordering::SeqCst);
    let before = [0, 1, 2, 3].map(so_far);
    title(words);
    all().step.store(to, Ordering::SeqCst);
    for &which in hear {
        soon(|| so_far(which) > before[which])
    }
    a_moment();
    for (which, words) in WORDS.iter().enumerate() {
        say(words, so_far(which) as i64)
    }
}

/// It has a child, and leaves as soon as that is ready.
extern "C" fn has_a_child_with_threads(_: u64) {
    let (child, talk) = Talk::with(asks_with_each_thread);
    talk.hear();
    CHILD.store(child as usize, Ordering::SeqCst)
}
static CHILD: AtomicUsize = AtomicUsize::new(0);
const BY_THE_FIRST: u64 = 34;
const BY_ANOTHER: u64 = 35;
const BY_ONE_THAT_LEAVES: u64 = 36;
/// How many threads have asked, or have nothing to ask.
static HAVE_ASKED: AtomicU32 = AtomicU32::new(0);
/// Each stays until the process ends, but for the one that leaves.
extern "C" fn asks(signal: u64) {
    if signal != 0 {
        must(call(PRCTL, [PR_SET_PDEATHSIG, signal, 0, 0, 0]));
    }
    HAVE_ASKED.fetch_add(1, Ordering::SeqCst);
    if signal != BY_ONE_THAT_LEAVES {
        static NEVER: AtomicU32 = AtomicU32::new(0);
        loop {
            call(FUTEX, [&raw const NEVER as u64]);
        }
    }
}
fn asks_with_each_thread(parent: &Talk) {
    // All of them wait, and none does anything.
    block_only(only(BY_THE_FIRST) | only(BY_ANOTHER) | only(BY_ONE_THAT_LEAVES));
    let leaves = Thread::new(asks, BY_ONE_THAT_LEAVES);
    let its = leaves.id;
    leaves.join();
    // Only once nobody finds that thread any more, or it could still count.
    const ESRCH: i64 = -3;
    let me = must(call(GETPID, []));
    until(|| match call(TGKILL, [me, its, 0]) {
        0 => false,
        ESRCH => true,
        answer => stop(b"  whether that thread is there, nobody can say: ", answer),
    });
    for signal in [0, BY_ANOTHER] {
        Thread::new(asks, signal);
    }
    must(call(PRCTL, [PR_SET_PDEATHSIG, BY_THE_FIRST, 0, 0, 0]));
    until(|| HAVE_ASKED.load(Ordering::SeqCst) == 3);
    parent.say();
    // If one of the signals never comes, this ends all the same.
    let end = time_by(MONOTONIC) + 10_000_000_000;
    let both = only(BY_THE_FIRST) | only(BY_ANOTHER);
    until(|| waiting() & both == both || time_by(MONOTONIC) > end);
    a_moment();
    say_set(b"  its first thread finds waiting ", waiting());
}
fn threads() {
    title(b"a child's first thread asks for signal 34, another one for 35, and one that has left for 36. Its parent's thread leaves");
    Thread::new(has_a_child_with_threads, 0).join();
    ended(CHILD.load(Ordering::SeqCst) as u64, 0)
}

/// The child of a thread that leaves. First it asks whether anybody finds that thread, and then whether its signal is there. It ends with 1 if the
/// thread had gone and the signal wasn't there. It may well have the signal and still find the thread, and that says nothing.
fn looks_for_its_maker([process, thread]: [u64; 2], parent: &Talk) {
    const ESRCH: i64 = -3;
    block_only(only(SIGUSR1));
    must(call(PRCTL, [PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0]));
    parent.say();
    let has_a_signal = until_some(|| match call(TGKILL, [process, thread, 0]) {
        0 => None,
        ESRCH => Some(waiting() & only(SIGUSR1) != 0),
        answer => stop(b"  whether that thread is there, nobody can say: ", answer),
    });
    exit((!has_a_signal).into())
}
extern "C" fn makes_one_that_looks(_: u64) {
    let its = [GETPID, GETTID].map(|asks| must(call(asks, [])));
    let (child, talk) = Talk::with(|parent| looks_for_its_maker(its, parent));
    talk.hear();
    CHILD.store(child as usize, Ordering::SeqCst)
}
fn number() {
    const ROUNDS: usize = 20;
    title(b"a thread leaves, and its child looks for it until nobody finds it");
    let mut too_early = 0;
    for _ in 0..ROUNDS {
        Thread::new(makes_one_that_looks, 0).join();
        let mut status = 0u32;
        let child = CHILD.load(Ordering::SeqCst) as u64;
        must(call(WAIT4, [child, &raw mut status as u64]));
        match status {
            0 => {}
            0x100 => too_early += 1,
            _ => stop(b"  its child has ended with the status ", status.into()),
        }
    }
    say(
        b"  so often the number had gone, and no signal was there: ",
        too_early,
    )
}

fn main(start: Start) {
    match start.part {
        b"" => {}
        b"number" => return number(),
        b"threads" => return threads(),
        _ => no_such_part(),
    }
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    PLACE.store(must(call(MMAP, args)) as usize, Ordering::SeqCst);
    // Whoever is left when the process has ended comes here.
    must(call(PRCTL, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]));
    let (stays, ends) = Pipe::ends();
    let parent = fork();
    if parent == 0 {
        must(call(CLOSE, [ends.0]));
        process(stays.0)
    }
    stays.close();
    all().parent.store(parent as usize, Ordering::SeqCst);
    soon(|| all().ready.load(Ordering::SeqCst) == 4);
    title(b"three threads have children, which want a signal when their parent dies");
    goes(1, b"  the second thread leaves", &[OF_THE_SECOND]);
    // Only once nobody finds that thread any more, or the other child of it could still be in time.
    const ESRCH: i64 = -3;
    let second = (all().second.each_ref()).map(|number| number.load(Ordering::SeqCst) as u64);
    soon(|| call(TGKILL, [second[0], second[1], 0]) == ESRCH);
    all().step.store(2, Ordering::SeqCst);
    soon(|| all().ready.load(Ordering::SeqCst) == 5);
    goes(
        3,
        b"  the first one leaves, which has had the second one's since then",
        &[OF_THE_SECOND, LATE, OF_THE_FIRST],
    );
    goes(
        4,
        b"  the third one is the last, and ends the process",
        &[OF_THE_SECOND, LATE, OF_THE_FIRST, OF_THE_THIRD],
    );
    ended(parent, 0);
    title(b"  all of them end");
    ends.close();
    for _ in WORDS {
        let mut status = 0u32;
        must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
        say(b"    ", status.into())
    }
}
