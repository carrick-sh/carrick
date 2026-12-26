#![no_std]
#![no_main]

//! Several threads that make children at the same moment, and each waits for its own. Servers and build tools do that all day. fork(2) says
//! what a child is, wait(2) whom one can wait for, and vfork(2) that only the thread that calls it sleeps. Here nobody may get what
//! belongs to somebody else: neither a child, nor its end, nor its registers and its stack.
//!
//! - `threads_fork` asks about `fork`. A fork counts if it has begun while another one had begun and wasn't
//!   done, seen from this program: `until_met`.
//! - `threads_fork vfork` asks about children in the same memory, as glibc's `posix_spawn` makes them. The children wait for each other, so
//!   all threads sleep at once, and the first one goes on.
//! - `threads_fork waits` is what those run then. It ends when it has a number.

use core::hint::black_box;
use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_meet::*;
use shared_signals::*;

const THREADS: usize = 4;
const ECHILD: i64 = -10;
const ANY: u64 = u64::MAX;
const WNOTHREAD: u64 = 0x2000_0000;
const DUP3: u64 = number(292, 24);

/// Counts something that shouldn't be.
struct Wrong(AtomicU64);
impl Wrong {
    const NOTHING: Wrong = Wrong(AtomicU64::new(0));
    fn unless(&self, is_right: bool) {
        self.0.fetch_add(u64::from(!is_right), Ordering::SeqCst);
    }
    /// How many there are. The next one begins with none.
    fn say(&self, words: &[u8]) {
        say(words, self.0.swap(0, Ordering::SeqCst) as i64)
    }
}
static CHILDREN: Wrong = Wrong::NOTHING;
static ANSWERS: Wrong = Wrong::NOTHING;
static ENDS: Wrong = Wrong::NOTHING;
static AFTER: Wrong = Wrong::NOTHING;

fn all(does: extern "C" fn(u64)) {
    let threads = core::array::from_fn::<_, THREADS, _>(|which| Thread::new(does, which as u64));
    threads.into_iter().for_each(Thread::join);
}

static FORKS: Beside = Beside::new();
/// The number of this process.
static PARENT: AtomicU64 = AtomicU64::new(0);
/// A child that looks at itself, and ends with this code if all is right: 100 and more. The answer is its number.
fn makes(thread: u64, code: u64) -> u64 {
    // Each thread has its own numbers on its stack and in its registers. A child has to have those of its own thread.
    let its: [u64; 8] = black_box(core::array::from_fn(|place| {
        (thread + 1) << 32 | code << 8 | place as u64
    }));
    let stack = &raw const its as u64;
    let child = must(FORKS.does(|| call(CLONE, [SIGCHLD])));
    if child != 0 {
        return child;
    }
    let is_right = (its.iter().enumerate())
        .all(|(place, is)| *is == (thread + 1) << 32 | code << 8 | place as u64)
        && &raw const its as u64 == black_box(stack);
    let its_parent = call(GETPPID, []) as u64 == PARENT.load(Ordering::SeqCst);
    // The first thread of a process has its number.
    let is_first = call(GETPID, []) == call(GETTID, []);
    if is_right && its_parent && is_first {
        exit(code)
    }
    exit(u64::from(!is_right) + 2 * u64::from(!its_parent) + 4 * u64::from(!is_first))
}
/// This child has been waited for, and this was the answer.
fn was_its(answer: i64, status: u32, child: u64, code: u64) {
    ANSWERS.unless(answer == child as i64);
    let end = u64::from(status >> 8);
    CHILDREN.unless(end >= 100);
    ENDS.unless(end < 100 || end == code);
}
fn code(thread: u64, round: u64) -> u64 {
    100 + thread * 30 + round % 30
}

extern "C" fn by_its_number(thread: u64) {
    for round in 0..50 {
        let code = code(thread, round);
        let child = makes(thread, code);
        let mut status = 0u32;
        let answer = call(WAIT4, [child, &raw mut status as u64, 0]);
        was_its(answer, status, child, code);
        AFTER.unless(call(WAIT4, [child, 0, 0]) == ECHILD);
    }
}
/// Three at once, and it doesn't say which one it waits for: only that it wants none of another thread.
extern "C" fn any_of_its_own(thread: u64) {
    for round in 0..15 {
        let codes = [0, 1, 2].map(|which| code(thread, 3 * round + which));
        let children = codes.map(|code| makes(thread, code));
        let mut left = children;
        for _ in 0..3 {
            let mut status = 0u32;
            let answer = call(WAIT4, [ANY, &raw mut status as u64, WNOTHREAD]);
            match left.iter().position(|child| *child as i64 == answer) {
                Some(which) => {
                    was_its(answer, status, children[which], codes[which]);
                    left[which] = 0;
                }
                None => ANSWERS.unless(false),
            }
        }
        // The others still have some. That is nothing to this one.
        AFTER.unless(call(WAIT4, [ANY, 0, WNOTHREAD]) == ECHILD);
    }
}
fn forks() {
    PARENT.store(must(call(GETPID, [])), Ordering::SeqCst);
    for (words, does) in [
        (
            &b"four threads fork, and each waits for its own child by its number"[..],
            by_its_number as extern "C" fn(u64),
        ),
        (
            b"each waits for any child, with __WNOTHREAD",
            any_of_its_own,
        ),
    ] {
        title(words);
        until_met(50, 1, |_| {
            all(does);
            FORKS.met()
        });
        CHILDREN.say(b"  so many children weren't as they should be ");
        ANSWERS.say(b"  so many waits had another answer than its own child ");
        ENDS.say(b"  so many ends were another child's ");
        AFTER.say(b"  so often there was still one after that ");
    }
}

const LIKE_VFORK: u64 = CLONE_VM | CLONE_VFORK | SIGCHLD;
const ROUNDS: usize = 100;
/// The children and the first thread meet here. So all children are there at once.
static MEET: Meet = Meet::new(THREADS + 1);
/// What the child of each thread has written last.
static WRITTEN: [AtomicU64; THREADS] = [const { AtomicU64::new(0) }; THREADS];
extern "C" fn meets_and_writes(which: u64) {
    let (round, thread) = (which as usize / THREADS, which as usize % THREADS);
    MEET.at(round);
    // The others may be faster. Its own thread has to wait for this in any case.
    must(call(SCHED_YIELD, []));
    WRITTEN[thread].store(round as u64 + 1, Ordering::SeqCst);
    exit(code(thread as u64, round as u64))
}
extern "C" fn sleeps_until_it_ends(thread: u64) {
    for round in 0..ROUNDS as u64 {
        let which = round * THREADS as u64 + thread;
        let child = must(clone_does(LIKE_VFORK, [0; 3], meets_and_writes, which));
        AFTER.unless(WRITTEN[thread as usize].load(Ordering::SeqCst) == round + 1);
        let mut status = 0u32;
        let answer = call(WAIT4, [child, &raw mut status as u64, 0]);
        was_its(answer, status, child, code(thread, round));
    }
}

/// The path of this program. A child runs it once more.
static PATH: AtomicU64 = AtomicU64::new(0);
/// Its end of the pipe, for the next program. No pipe has this number before.
const LEFT_FOR_IT: u64 = 100;
extern "C" fn becomes_another(pipe: u64) {
    must(call(DUP3, [pipe, LEFT_FOR_IT, 0]));
    let arguments = [PATH.load(Ordering::SeqCst), c"waits".as_ptr() as u64, 0u64];
    call(EXECVE, [arguments[0], arguments.as_ptr() as u64, 0]);
    exit(1)
}
extern "C" fn sleeps_until_it_is_another(thread: u64) {
    for _ in 0..10 {
        // Nobody else's child may have the writing end, or this one would wait for that one too.
        let mut ends = [0u32; 2];
        const CLOEXEC: u64 = 0x8_0000;
        must(call(PIPE2, [ends.as_mut_ptr() as u64, CLOEXEC]));
        let (reader, writer) = (Reader(ends[0].into()), Writer(ends[1].into()));
        let child = must(clone_does(LIKE_VFORK, [0; 3], becomes_another, reader.0));
        // The other program waits for this number. So this thread goes on while its child is still there.
        writer.give(thread as i64);
        let mut status = 0u32;
        let answer = call(WAIT4, [child, &raw mut status as u64, 0]);
        was_its(answer, status, child, 100 + thread);
        reader.close();
        writer.close();
    }
}

fn children_in_this_memory(start: &Start) {
    title(b"four threads make a child each with CLONE_VFORK, and all children are there at once");
    let threads = core::array::from_fn::<_, THREADS, _>(|which| {
        Thread::new(sleeps_until_it_ends, which as u64)
    });
    // This one goes on all the time: without it no child would.
    for round in 0..ROUNDS {
        MEET.at(round)
    }
    threads.into_iter().for_each(Thread::join);
    AFTER.say(b"  so many threads went on before their child had gone ");
    ANSWERS.say(b"  so many waits had another answer than its own child ");
    ENDS.say(b"  so many ends were another child's ");

    title(b"each child runs another program, and that waits for its thread");
    PATH.store(start.path.as_ptr() as u64, Ordering::SeqCst);
    all(sleeps_until_it_is_another);
    ANSWERS.say(b"  so many waits had another answer than its own child ");
    ENDS.say(b"  so many ends were another child's ");
    CHILDREN.say(b"  so many children couldn't run it ");
}

fn main(start: Start) {
    match start.part {
        b"" => forks(),
        b"vfork" => children_in_this_memory(&start),
        b"waits" => exit(100 + Reader(LEFT_FOR_IT).take() as u64),
        _ => no_such_part(),
    }
}
