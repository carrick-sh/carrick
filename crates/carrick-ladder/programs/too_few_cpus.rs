#![no_std]
#![no_main]

//! More threads that only compute than there are CPUs. They make no call, so nobody hears from them unless the kernel takes the CPU away.
//! sched(7) says that threads of the usual kind share the CPUs by time. A busy loop is a bug in many programs, and it mustn't stop
//! anybody else.
//!
//! How much each thread gets, and how long anybody waits, is the machine's business. So this asks only whether each gets something, and
//! whether whoever sleeps goes on in the end. If something hasn't happened after 60 seconds, it never will, and the program says so.
//!
//! - `too_few_cpus` has two such threads more than it may use CPUs.
//! - `too_few_cpus one` has three, and all threads may only use one CPU: sched_setaffinity(2).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SETAFFINITY: u64 = number(203, 122);
const GETAFFINITY: u64 = number(204, 123);
/// Room for the numbers of 8,192 CPUs.
type Cpus = [u64; 128];
#[track_caller]
fn cpus() -> Cpus {
    let mut set = [0; 128];
    must(call(
        GETAFFINITY,
        [0, size_of::<Cpus>() as u64, set.as_mut_ptr() as u64],
    ));
    set
}
/// This thread stays on the lowest CPU that it has. Whoever it makes from now on does too.
#[track_caller]
fn stays_on_one() {
    let mut one: Cpus = [0; 128];
    for (some, one) in cpus().iter().zip(&mut one) {
        if *some != 0 {
            *one = *some & some.wrapping_neg();
            break;
        }
    }
    must(call(
        SETAFFINITY,
        [0, size_of::<Cpus>() as u64, one.as_ptr() as u64],
    ));
}

/// How far each has come.
const MOST: usize = 1024;
static FAR: [AtomicU64; MOST] = [const { AtomicU64::new(0) }; MOST];
/// It ends with its process.
extern "C" fn computes(which: u64) {
    let mut far = 0;
    loop {
        far += 1;
        FAR[which as usize].store(far, Ordering::Relaxed)
    }
}

/// So long nobody waits for anything here.
const FAR_TOO_LONG: i64 = 60_000_000_000;
/// It sleeps for a millisecond and looks again.
#[track_caller]
fn sleeps_until(words: &[u8], is_so: impl Fn() -> bool) {
    let end = time_by(MONOTONIC) + FAR_TOO_LONG;
    while !is_so() {
        sleeps(1_000_000);
        if time_by(MONOTONIC) > end {
            stop(words, -1)
        }
    }
}
#[track_caller]
fn sleeps(nanoseconds: u64) {
    let time = [0, nanoseconds];
    must(call(NANOSLEEP, [time.as_ptr() as u64]));
}

/// A number that two threads wait on in turn. It says whose turn it is.
static TURN: AtomicU32 = AtomicU32::new(0);
const TURNS: u32 = 200;
fn takes_turns(which: u32) {
    const WAIT: u64 = 0;
    const WAKE: u64 = 1;
    const PRIVATE: u64 = 128;
    const EAGAIN: i64 = -11;
    let at = &raw const TURN as u64;
    let time = [60u64, 0];
    for round in 0..TURNS {
        let mine = 2 * round + which;
        loop {
            let now = TURN.load(Ordering::SeqCst);
            if now == mine {
                break;
            }
            let answer = call(
                FUTEX,
                [at, WAIT | PRIVATE, now.into(), time.as_ptr() as u64],
            );
            if answer != 0 && answer != EAGAIN {
                stop(b"  nobody has woken it: ", answer)
            }
        }
        TURN.store(mine + 1, Ordering::SeqCst);
        must(call(FUTEX, [at, WAKE | PRIVATE, 1]));
    }
}
extern "C" fn the_other_one(_: u64) {
    takes_turns(1)
}

fn main(start: Start) {
    let may_use = || cpus().iter().map(|some| some.count_ones()).sum::<u32>() as usize;
    match start.part {
        b"" => {}
        b"one" => {
            stays_on_one();
            say(b"so many CPUs it may use now: ", may_use() as i64)
        }
        _ => no_such_part(),
    }
    let count = 2 + may_use();
    if count > MOST {
        stop(b"  so many CPUs are a surprise: ", count as i64)
    }
    title(b"more threads only compute than there are CPUs");
    for which in 0..count {
        Thread::new(computes, which as u64);
    }
    let far = || (FAR[..count].iter()).map(|far| far.load(Ordering::Relaxed));
    sleeps_until(b"  one of them never begins ", || far().all(|far| far != 0));
    title(b"  each has had a turn");
    for _ in 0..5 {
        let mut before = [0; MOST];
        for (before, far) in before.iter_mut().zip(far()) {
            *before = far
        }
        sleeps_until(b"  one of them never goes on ", || {
            far().zip(before).all(|(far, before)| far != before)
        });
    }
    title(b"  and five more, one after the other");

    title(b"meanwhile");
    for _ in 0..20 {
        sleeps(1_000_000)
    }
    title(b"  one that sleeps 20 times wakes up each time");
    let other = Thread::new(the_other_one, 0);
    takes_turns(0);
    other.join();
    title(b"  two threads take 200 turns each");
    let (there, back) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        let (hears, says) = (there.reader(), back.writer());
        for _ in 0..TURNS {
            says.give(hears.take() + 1)
        }
        exit(3)
    }
    let (says, hears) = (there.writer(), back.reader());
    let mut number = 0;
    for _ in 0..TURNS {
        says.give(number);
        number = hears.take();
    }
    ended(child, 3);
    say(b"  a child says a number and one more, up to ", number);
    let child = fork();
    if child == 0 {
        // Its parent's threads aren't here. It has some of its own, and ends with them once each has had a turn.
        for far in &FAR[..count] {
            far.store(0, Ordering::Relaxed)
        }
        for which in 0..count {
            Thread::new(computes, which as u64);
        }
        sleeps_until(b"  one of the child's never begins ", || {
            far().all(|far| far != 0)
        });
        exit(4)
    }
    ended(child, 4);
    title(b"  a child has as many such threads, and ends with them");

    let mut before = [0; MOST];
    for (before, far) in before.iter_mut().zip(far()) {
        *before = far
    }
    sleeps_until(b"  one of them never goes on ", || {
        far().zip(before).all(|(far, before)| far != before)
    });
    title(b"then each of the first ones still goes on");
}
