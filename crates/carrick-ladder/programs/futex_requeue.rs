#![no_std]
#![no_main]

//! FUTEX_REQUEUE and FUTEX_CMP_REQUEUE move sleepers from one number to another: futex(2). `futex threads` asks who is woken then, and how
//! many. The page doesn't say what a sleeper keeps of its own call: its time limit, its bits, and whether it may move again. Real Linux
//! has answered that.
//!
//! - `futex_requeue` asks about threads of one process.
//! - `futex_requeue processes` asks about sleepers of another process.
//! - `futex_requeue stopped` stops a sleeper that was moved, and lets it go on.
//!
//! On real Linux a moved sleeper may be back at its first number, whatever the program does. `shared_moved.rs` says when that is, how the
//! others here don't depend on it, and which lines still may.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_futex;
mod shared_moved;
mod shared_signals;
use shared::*;
use shared_futex::*;
use shared_moved::*;
use shared_signals::*;

const WAIT_BITSET: u64 = 9;
const REQUEUE: u64 = 3;
const CMP_REQUEUE: u64 = 4;
const WAKE_OP: u64 = 5;
const WAKE_BITSET: u64 = 10;

static FIRST: AtomicU32 = AtomicU32::new(0);
static SECOND: AtomicU32 = AtomicU32::new(0);
static THIRD: AtomicU32 = AtomicU32::new(0);
fn at(word: &AtomicU32) -> u64 {
    word.as_ptr() as u64
}
/// Threads that sleep at the first number.
#[track_caller]
fn asleep<const N: usize>(bits: [u64; N]) -> Movable<N> {
    Movable::threads(at(&FIRST), PRIVATE, bits)
}
/// Where they are now: 100 for each at the first number, 10 for each at the second, and 1 for each at the third.
#[track_caller]
fn say_where<const N: usize>(words: &[u8], all: &Movable<N>) {
    let [first, second, third] = all.places(everywhere());
    say(words, 100 * first + 10 * second + third)
}
/// Where threads may sleep.
fn everywhere() -> [u64; 3] {
    [&FIRST, &SECOND, &THIRD].map(at)
}
fn requeue(from: &AtomicU32, to: &AtomicU32, wakes: u64, moves: u64) -> i64 {
    call(FUTEX, [at(from), REQUEUE | PRIVATE, wakes, moves, at(to)])
}
fn wake_bits(word: &AtomicU32, bits: u64) -> i64 {
    call(FUTEX, [at(word), WAKE_BITSET | PRIVATE, ALL, 0, 0, bits])
}

/// It sleeps until a moment by the clock. Moving it has to come before that. A slow machine may be later, and then the next one has four
/// times as long. If its call begins again, it still ends at that moment and says the same.
fn keeps_its_time() {
    title(b"it has a time limit, and is moved");
    let mut limit = 4_000_000;
    let (until, answer) = loop {
        let until = time_by(MONOTONIC) + limit;
        let time = [until / 1_000_000_000, until % 1_000_000_000];
        limit *= 4;
        let answer = Place::new();
        // Its own number, so that nobody meets the last one.
        FIRST.store(0, Ordering::SeqCst);
        let what = (time, answer);
        extern "C" fn sleeps(what: u64) {
            // SAFETY: whoever has made this thread waits for its end.
            let (time, answer) = unsafe { &*(what as *const ([i64; 2], Place)) };
            let time = &raw const *time as u64;
            let said = call(
                FUTEX,
                [at(&FIRST), WAIT_BITSET | PRIVATE, 0, time, 0, EVERY_BIT],
            );
            answer.is(said as usize);
        }
        let thread = Thread::new(sleeps, &raw const what as u64);
        let moved = loop {
            must(call(SCHED_YIELD, []));
            match must(requeue(&FIRST, &SECOND, 0, 1) as i64) {
                0 if time_by(MONOTONIC) < until => {}
                moved => break moved,
            }
        };
        thread.join();
        if moved == 1 {
            break (until, answer.get() as i64);
        }
    };
    say(b"  its call says ", answer);
    say(
        b"    its time was over ",
        (time_by(MONOTONIC) >= until).into(),
    );
    let sleep: i64 = everywhere().map(|at| sleep_at(at, PRIVATE)).iter().sum();
    say(b"  so many sleep ", sleep);
}

fn threads() {
    let [first, second, third] = everywhere();
    title(b"two sleep with the bits 1 and 2, and are moved");
    let two = asleep([1, 2]);
    say(b"  moved ", two.moves(first, second, ALL));
    say_where(b"  they sleep ", &two);
    say(b"  wake the bit 4 there ", wake_bits(&SECOND, 4));
    say(b"  the bit 1 where they were ", wake_bits(&FIRST, 1));
    let woken = until_woken(1, || wake_bits(&SECOND, 1));
    say(b"  the bit 1 there ", woken);
    say_where(b"  they sleep ", &two);
    two.end(&everywhere());

    title(b"one is moved again and again");
    let one = asleep([EVERY_BIT]);
    for (words, from, to) in [
        (&b"  to the second "[..], first, second),
        (b"  from the first once more ", first, second),
        (b"  to the third ", second, third),
        (b"  back to the first ", third, first),
        (b"  to where it is ", first, first),
    ] {
        say(words, one.moves(from, to, 1));
        say_where(b"    it sleeps ", &one);
    }
    one.end(&everywhere());

    title(b"one is moved, and the numbers change. Nobody looks at them any more");
    let one = asleep([EVERY_BIT]);
    say(b"  moved ", one.moves(first, second, 1));
    SECOND.fetch_add(1, Ordering::SeqCst);
    say_where(b"  it sleeps ", &one);
    one.end(&everywhere());

    title(b"one is moved to an address where nothing is, and then a page comes there");
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const FIXED: u64 = 0x10;
    let page = |at: u64, flags: u64| {
        let flags = PRIVATE_ANONYMOUS | flags;
        must(call(
            MMAP,
            [at, PAGE as u64, READ_WRITE, flags, u64::MAX, 0],
        ))
    };
    let nowhere = page(0, 0);
    let one = asleep([EVERY_BIT]);
    // Only now, for a new thread needs pages, and Linux would put one of them just there.
    must(call(MUNMAP, [nowhere, PAGE as u64]));
    // If it begins again, it has to wait until there is a number.
    FIRST.fetch_add(1, Ordering::SeqCst);
    let moves = [first, REQUEUE | PRIVATE, 0, 1, nowhere];
    say(b"  moved ", call(FUTEX, moves));
    page(nowhere, FIXED);
    one.belongs.is(nowhere as usize);
    let [there] = one.places([nowhere]);
    say(b"  so many sleep there ", there);
    one.end(&[nowhere]);

    let does = |does: u64, wakes: u64, moves: u64, to: u64, value: u64| {
        call(FUTEX, [first, does | PRIVATE, wakes, moves, to, value])
    };
    let minus_one = -1i64 as u64;
    title(b"three sleep, and a call goes wrong");
    let three = asleep([EVERY_BIT; 3]);
    for (words, answer) in [
        (
            &b"  the second number is in the kernel's memory "[..],
            does(CMP_REQUEUE, 1, 1, KERNELS, 0),
        ),
        (
            b"  it's no multiple of 4 ",
            does(CMP_REQUEUE, 1, 1, second + 2, 0),
        ),
        (
            b"  the first number is another one ",
            does(CMP_REQUEUE, 1, 1, second, 1),
        ),
        (b"  it wakes -1 ", does(REQUEUE, minus_one, 1, second, 0)),
        (b"  it moves -1 ", does(REQUEUE, 1, minus_one, second, 0)),
    ] {
        say(words, answer);
    }
    say_where(b"  they sleep ", &three);
    title(b"  and then one goes right");
    say(
        b"  it wakes 0 and moves 0 ",
        does(CMP_REQUEUE, 0, 0, second, 0),
    );
    say_where(b"  they sleep ", &three);
    say(
        b"  it wakes 1 and moves 1 ",
        does(CMP_REQUEUE, 1, 1, second, 0),
    );
    // Which of the two was moved, nobody knows. So the other one follows.
    say(
        b"  the last one is moved too ",
        three.moves(first, second, ALL),
    );
    say_where(b"  they sleep ", &three);
    three.end(&everywhere());

    title(b"three sleep. FUTEX_REQUEUE wakes one and moves two, from there to there");
    let three = asleep([EVERY_BIT; 3]);
    say(b"  its answer ", requeue(&FIRST, &FIRST, 1, 2));
    say_where(b"  they sleep ", &three);
    three.end(&everywhere());

    title(b"three sleep, and FUTEX_WAKE_OP has one number twice");
    let three = asleep([EVERY_BIT; 3]);
    // The number changes, and they still belong there.
    three.belongs.is(first as usize);
    // FUTEX_OP_ADD 1, and it wakes others if the number was 0.
    const ADD_ONE: u64 = 1 << 28 | 1 << 12;
    say(
        b"  it wakes one and one ",
        does(WAKE_OP, 1, 1, first, ADD_ONE),
    );
    say(
        b"    the number is now ",
        FIRST.load(Ordering::SeqCst).into(),
    );
    say_where(b"  they sleep ", &three);
    three.end(&everywhere());
}

/// Two pages that a child has too, each with a number.
#[track_caller]
fn two_pages() -> [u64; 2] {
    [(); 2].map(|()| Place::new().address())
}
/// A child sleeps, and its parent moves it.
fn processes() {
    let [first, second] = two_pages();
    title(b"a child sleeps on a number that both have");
    let child = Movable::<1>::children(first);
    let with_the_flag = [first, REQUEUE | PRIVATE, 0, ALL, second];
    say(
        b"  its parent moves it with FUTEX_PRIVATE_FLAG ",
        call(FUTEX, with_the_flag),
    );
    say(
        b"  and without, to another number that both have ",
        child.moves(first, second, ALL),
    );
    let [at_first, at_second] = child.places([first, second]);
    say(b"    so many sleep at the first ", at_first);
    say(b"    at the second ", at_second);
    child.end(&[second]);

    // The child can't go to a number that only its parent has, so a thread of the parent sleeps here.
    title(b"a thread sleeps there, and is moved to a number that only its process has");
    let thread = Movable::threads(first, 0, [EVERY_BIT]);
    let own = at(&THIRD);
    THIRD.store(1, Ordering::SeqCst);
    say(b"  moved ", thread.moves(first, own, ALL));
    let [there] = thread.places([own]);
    say(b"  so many sleep there ", there);
    say(b"  with FUTEX_PRIVATE_FLAG ", sleep_at(own, PRIVATE));
    let other = fork();
    if other == 0 {
        say(
            b"  in another process, at the same address ",
            sleep_at(own, 0),
        );
        exit(0)
    }
    ended(other, 0);
    thread.end(&[own]);
}

/// The wait of a sleeper that is stopped ends, and it's nowhere then. When it goes on, its call begins again, with the address that it was
/// called with.
fn stopped() {
    const WUNTRACED: u64 = 2;
    let [first, second] = two_pages();
    let stops = || {
        let one = Movable::<1>::children(first);
        let child = one.child(0);
        // The first number stays as it is.
        let moves = [first, REQUEUE, 0, ALL, second];
        say(b"  it's moved ", call(FUTEX, moves));
        must(call(KILL, [child, SIGSTOP]));
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
        say(b"  and stopped. Its status ", status.into());
        say(b"    so many sleep at the first ", sleep_at(first, 0));
        say(b"    at the second ", sleep_at(second, 0));
        (one, child)
    };
    let looks = |one: &Movable<1>| {
        let [at_first, at_second] = one.places([first, second]);
        say(b"  it goes on. At the first ", at_first);
        say(b"    at the second ", at_second);
    };
    title(b"a sleeper is moved, is stopped, and goes on");
    let (one, child) = stops();
    must(call(KILL, [child, SIGCONT]));
    looks(&one);
    one.end(&[first]);
    title(b"the same, and the first number changes while it is stopped. It goes to the second by itself");
    let (one, child) = stops();
    one.belongs.is(second as usize);
    number_at(first).fetch_add(1, Ordering::SeqCst);
    must(call(KILL, [child, SIGCONT]));
    looks(&one);
    one.end(&[second]);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            threads();
            keeps_its_time();
        }
        b"processes" => processes(),
        b"stopped" => stopped(),
        _ => no_such_part(),
    }
}
