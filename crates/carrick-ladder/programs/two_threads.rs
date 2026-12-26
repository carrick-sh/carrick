#![no_std]
#![no_main]

//! A process with two threads, and nothing else. clone(2) and set_tid_address(2) say how the second one begins and how it's joined, and
//! _exit(2) that it can leave alone. The pages leave open how a process ends whose threads leave one after the other.
//!
//! No other thread program needs less of a kernel, so this one is the first to run on carrick.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// Sleeps until the kernel has put a 0 there.
#[track_caller]
fn gone(number: &AtomicU32) {
    const WAIT: u64 = 0;
    const EAGAIN: i64 = -11;
    loop {
        let now = number.load(Ordering::Acquire);
        if now == 0 {
            return;
        }
        let answer = call(FUTEX, [&raw const *number as u64, WAIT, now.into()]);
        if answer != 0 && answer != EAGAIN {
            stop(b"  it can't sleep there: ", answer)
        }
    }
}
/// The number that the thread pointer leads to.
fn behind_the_pointer() -> u64 {
    let number: u64;
    // SAFETY: only a thread with a pointer of its own comes here, and that leads to `DATA`.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, fs:[0]", out(reg) number)
    };
    // SAFETY: the same.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mrs {0}, tpidr_el0", "ldr {0}, [{0}]", out(reg) number)
    };
    number
}
static DATA: AtomicU64 = AtomicU64::new(0x1234_5678);
/// Where the kernel puts the second thread's number, and later a 0.
static SECOND: AtomicU32 = AtomicU32::new(0);
static FOUND: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

extern "C" fn looks_around(with: u64) {
    let finds = [
        SECOND.load(Ordering::SeqCst).into(),
        behind_the_pointer(),
        must(call(GETTID, [])),
        must(call(GETPID, [])),
    ];
    for (place, number) in FOUND.iter().zip(finds) {
        place.store(number, Ordering::SeqCst)
    }
    // Only this thread ends.
    leave(with)
}
fn begins() {
    title(b"a process makes another thread");
    let process = must(call(GETPID, []));
    let flags = A_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    let number = &raw const SECOND as u64;
    let data = &raw const DATA as u64;
    let id = clone_does(flags, [number, number, data], looks_around, 3);
    let id = must(id);
    gone(&SECOND);
    let [first_look, pointer, thread, its] = FOUND.each_ref().map(|one| one.load(Ordering::SeqCst));
    say(
        b"  its number is in the memory by its first look ",
        is(first_look as i64, id),
    );
    say(
        b"  its thread pointer leads to its data ",
        is(pointer as i64, DATA.load(Ordering::SeqCst)),
    );
    say(b"  gettid says the same number ", is(thread as i64, id));
    say(b"    it's the process's ", is(thread as i64, process));
    say(b"  getpid says the process's ", is(its as i64, process));
    say(
        b"  it has left, and the first thread still has its own number ",
        is(call(GETTID, []), process),
    );
}

static FIRST: AtomicU32 = AtomicU32::new(1);
/// They leave in this order, each once the other one has gone.
extern "C" fn leaves_last(code: u64) {
    gone(&FIRST);
    leave(code)
}
extern "C" fn leaves(code: u64) {
    leave(code)
}
extern "C" fn ends_all(code: u64) {
    exit(code)
}
/// Nobody ever writes here.
static FOR_EVER: AtomicU32 = AtomicU32::new(1);
extern "C" fn sleeps(_: u64) {
    gone(&FOR_EVER)
}
#[track_caller]
fn child(does: impl FnOnce()) -> u64 {
    let child = fork();
    if child == 0 {
        does();
        exit(99)
    }
    child
}
fn ends() {
    title(b"how a process ends");
    let one = child(|| {
        leaves_a_mark(&FIRST);
        Thread::new(leaves_last, 5);
        leave(3)
    });
    say(
        b"  the first one with 3, then the other one with 5 ",
        end_of(one).into(),
    );
    let one = child(|| {
        Thread::new(leaves, 5).join();
        leave(3)
    });
    say(
        b"  the other one with 5, then the first one with 3 ",
        end_of(one).into(),
    );
    let one = child(|| {
        Thread::new(leaves, 5).join();
        Thread::new(leaves, 6).join();
        exit(0)
    });
    say(
        b"  two others, one after the other, and then all ",
        end_of(one).into(),
    );
    let one = child(|| {
        Thread::new(ends_all, 7);
        sleeps(0)
    });
    say(
        b"  the other one ends all with 7, and the first one sleeps ",
        end_of(one).into(),
    );
    let one = child(|| {
        Thread::new(sleeps, 0);
        exit(8)
    });
    say(
        b"  the first one ends all with 8, and the other one sleeps ",
        end_of(one).into(),
    );
    let one = child(|| {
        Thread::new(sleeps, 0);
        sleeps(0)
    });
    must(call(KILL, [one, SIGKILL]));
    say(b"  both sleep, and somebody kills it ", end_of(one).into());
}

static CHILD: AtomicU64 = AtomicU64::new(0);
/// A fork copies only the thread that makes it: fork(2).
extern "C" fn forks(process: u64) {
    let child = fork();
    if child == 0 {
        say(
            b"  the child's thread has its process's number ",
            is(call(GETTID, []), must(call(GETPID, []))),
        );
        say(
            b"  its parent is the process, and not the thread ",
            is(call(GETPPID, []), process),
        );
        // There is nobody else in it, so this is its end.
        leave(6)
    }
    CHILD.store(child, Ordering::SeqCst)
}
fn family() {
    title(b"the other thread makes a child");
    let process = must(call(GETPID, []));
    Thread::new(forks, process).join();
    say(
        b"  the first one waits for it, and it has ended with ",
        end_of(CHILD.load(Ordering::SeqCst)).into(),
    );
    title(b"the other thread waits for a child of the first one");
    extern "C" fn waits(child: u64) {
        say(b"  it has ended with ", end_of(child).into())
    }
    let one = child(|| exit(9));
    Thread::new(waits, one).join();
}

fn main(start: Start) {
    match start.part {
        b"" => {
            begins();
            ends();
            family();
        }
        _ => no_such_part(),
    }
}
