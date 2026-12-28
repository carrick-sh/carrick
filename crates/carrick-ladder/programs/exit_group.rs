#![no_std]
#![no_main]

//! exit_group(2): "This system call terminates all threads in the calling process." So does a signal that nobody handles. Real Linux says
//! what the pages leave open: what becomes of threads that are in a call then, or don't make any, and which code counts if two threads
//! name one.
//!
//! - `exit_group` ends a process whose other threads sleep in calls or compute: [`Sleepers`].
//! - `exit_group together` ends one while another thread is just doing something about threads, processes or its own end. Who comes
//!   first is luck. So it asks many times, and only for what holds in each case.
//!
//! How the code of a process comes about if its threads end one by one is in `clone threads`, and what others see of one whose first
//! thread has gone in `first_thread`.

use core::sync::atomic::{AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// Ways in which the whole process ends.
#[derive(Clone, Copy, PartialEq)]
enum How {
    ByItself,
    ByAMistake,
    BySending(u64),
    /// Somebody else sends it.
    ByItsParent(u64),
}
impl How {
    fn ends(self) -> ! {
        match self {
            How::ByItself => exit(7),
            How::ByAMistake => {
                // SAFETY: it isn't. Nothing is there, and that is what this is for.
                unsafe { (NOWHERE as *mut u64).write_volatile(0) }
                exit(96)
            }
            How::BySending(signal) => {
                send(signal);
                exit(96)
            }
            How::ByItsParent(_) => sleep(),
        }
    }
}
fn sleep() -> ! {
    let word = core::sync::atomic::AtomicU32::new(0);
    loop {
        must(call(FUTEX, [&raw const word as u64]));
    }
}

fn beside_sleepers() {
    no_core_dumps();
    /// It counts for as long as it lives, and makes no call.
    extern "C" fn counts(on: u64) {
        // SAFETY: that is a `Together`, whose page stays.
        let on = unsafe { *(on as *const Together) };
        loop {
            on.add()
        }
    }
    extern "C" fn ends(how: u64) {
        // SAFETY: the first thread has it on its stack, and sleeps for ever.
        unsafe { *(how as *const How) }.ends()
    }
    for (words, how) in [
        (&b"`exit_group` with 7"[..], How::ByItself),
        (b"a write to nowhere", How::ByAMistake),
        (b"it sends SIGKILL to its process", How::BySending(SIGKILL)),
        (b"it sends SIGTERM", How::BySending(SIGTERM)),
        (b"its parent sends SIGKILL", How::ByItsParent(SIGKILL)),
        (b"its parent sends SIGTERM", How::ByItsParent(SIGTERM)),
    ] {
        title(words);
        for (words, by_another) in [
            (&b"  the first thread"[..], false),
            (b"  another one", true),
        ] {
            if let How::ByItsParent(_) = how {
                if by_another {
                    continue;
                }
            } else {
                title(words);
            }
            let on = Together::new();
            let ready = Pipe::new();
            let child = fork();
            if child == 0 {
                let ready = ready.writer();
                Thread::new(counts, &raw const on as u64);
                until(|| on.get() > 0);
                Sleepers::begin(false);
                ready.give(1);
                if by_another {
                    Thread::new(ends, &raw const how as u64);
                    sleep()
                }
                how.ends()
            }
            let ready = ready.reader();
            ready.take();
            if let How::ByItsParent(signal) = how {
                say(b"    before that, a wait says ", not_yet(child));
                must(call(KILL, [child, signal]));
            }
            let status = end_of(child);
            let counted = on.get();
            say(b"    its end ", status.into());
            say(b"    another wait says ", not_yet(child));
            let mut number = 0;
            say(
                b"    nobody has its end of a pipe any more ",
                ready.read_to(&mut number),
            );
            a_moment();
            say(b"    nobody counts any more ", (on.get() == counted).into());
            ready.close();
        }
    }
}

/// Only one thread ends, and all others go on.
fn only_one() {
    title(b"a thread says 9 with `exit`");
    let ready = Pipe::new();
    let (go, goes) = Pipe::ends();
    let child = fork();
    if child == 0 {
        goes.close();
        extern "C" fn leaves(_: u64) {
            leave(9)
        }
        let sleepers = Sleepers::begin(false);
        Thread::new(leaves, 0).join();
        let me = must(call(GETPID, []));
        let there = |thread: &Thread| i64::from(call(TGKILL, [me, thread.id, 0]) == 0);
        say(
            b"  so many others are there ",
            sleepers.threads.iter().map(there).sum(),
        );
        say(
            b"  so many sleep at the futex ",
            Sleepers::on_the_number() as i64,
        );
        ready.writer().give(1);
        go.take();
        exit(8)
    }
    go.close();
    ready.reader().take();
    say(
        b"  its parent waits, and nothing has happened ",
        not_yet(child),
    );
    goes.give(1);
    say(
        b"  then the first one says 8 with `exit_group` ",
        end_of(child).into(),
    );
}
/// More of them than there are CPUs.
fn very_many() {
    title(b"200 threads sleep");
    extern "C" fn sleeps(_: u64) {
        sleep()
    }
    for (words, killed) in [
        (&b"  one more says 7 "[..], false),
        (b"  their parent kills them ", true),
    ] {
        let ready = Pipe::new();
        let child = fork();
        if child == 0 {
            for _ in 0..200 {
                must(clone_does(A_THREAD, [0; 3], sleeps, 0));
            }
            ready.writer().give(1);
            if killed { sleep() } else { exit(7) }
        }
        ready.reader().take();
        if killed {
            must(call(KILL, [child, SIGKILL]));
        }
        say(words, end_of(child).into());
    }
}

/// So often it asks for each pair.
const ROUNDS: usize = 25;
/// How many threads are about to do what they have to. Whoever comes last lets all of them go.
static AT_THE_LINE: AtomicUsize = AtomicUsize::new(0);
fn both_at_once() {
    AT_THE_LINE.fetch_add(1, Ordering::SeqCst);
    // Nobody gives up the turn here, so that they go in the same moment. If there is only one CPU, somebody has to.
    let mut looks = 0u32;
    while AT_THE_LINE.load(Ordering::SeqCst) < 2 {
        looks += 1;
        if looks > 1000 {
            must(call(SCHED_YIELD, []));
        }
    }
}
fn together() {
    extern "C" fn says_8(_: u64) {
        both_at_once();
        exit(8)
    }
    extern "C" fn leaves(_: u64) {
        both_at_once();
        leave(9)
    }
    const MANY: usize = 50;
    extern "C" fn makes_threads(_: u64) {
        extern "C" fn sleeps(_: u64) {
            sleep()
        }
        both_at_once();
        for _ in 0..MANY {
            must(clone_does(A_THREAD, [0; 3], sleeps, 0));
        }
        sleep()
    }
    extern "C" fn makes_processes(_: u64) {
        both_at_once();
        for _ in 0..MANY {
            if fork() == 0 {
                exit(0)
            }
        }
        sleep()
    }
    extern "C" fn maps(_: u64) {
        let maps_one = || {
            let args = [0, PAGE as u64, 3, 0x22, u64::MAX, 0];
            let page = must(call(MMAP, args));
            // SAFETY: the page is there, and nobody else has it.
            unsafe { (page as *mut u8).write_volatile(1) };
            must(call(MUNMAP, [page, PAGE as u64]));
        };
        // Once for sure. Later the process may end before the second call.
        maps_one();
        both_at_once();
        loop {
            maps_one()
        }
    }
    // Only the first one says an end of its own for the process.
    for (words, other, says_too) in [
        (
            &b"one says 7, and another one 8"[..],
            says_8 as extern "C" fn(u64),
            true,
        ),
        (b"one says 7, and another one leaves with 9", leaves, false),
        (
            b"one says 7, and another one makes threads",
            makes_threads,
            false,
        ),
        (
            b"one says 7, and another one makes processes",
            makes_processes,
            false,
        ),
        (b"one says 7, and another one maps memory", maps, false),
    ] {
        title(words);
        let [mut seven, mut eight, mut others] = [0; 3];
        for _ in 0..ROUNDS {
            let child = fork();
            if child == 0 {
                Thread::new(other, 0);
                both_at_once();
                exit(7)
            }
            match end_of(child) {
                0x700 => seven += 1,
                0x800 => eight += 1,
                _ => others += 1,
            }
        }
        if says_too {
            say(b"  so often one of the two counts ", seven + eight);
        } else {
            say(b"  so often 7 counts ", seven);
            say(b"  so often 8 ", eight);
        }
        say(b"  so often it ends otherwise ", others);
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            beside_sleepers();
            only_one();
            very_many();
        }
        b"together" => together(),
        _ => no_such_part(),
    }
}
