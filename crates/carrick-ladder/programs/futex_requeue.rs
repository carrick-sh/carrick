#![no_std]
#![no_main]

//! FUTEX_REQUEUE and FUTEX_CMP_REQUEUE move sleepers from one number to another: futex(2). `futex threads` asks who is woken then, and how
//! many. The page doesn't say what a sleeper keeps of its own call: its time limit, its bits, and whether it may move again. Real Linux
//! has answered that.
//!
//! - `futex_requeue` asks about threads of one process.
//! - `futex_requeue processes` asks about sleepers of another process.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_futex;
mod shared_signals;
use shared::*;
use shared_futex::*;
use shared_signals::*;

const WAIT_BITSET: u64 = 9;
const REQUEUE: u64 = 3;
const CMP_REQUEUE: u64 = 4;
const WAKE_OP: u64 = 5;
const WAKE_BITSET: u64 = 10;
const EVERY_BIT: u64 = u32::MAX as u64;
const FOR_EVER: u64 = 0;

static FIRST: AtomicU32 = AtomicU32::new(0);
static SECOND: AtomicU32 = AtomicU32::new(0);
static THIRD: AtomicU32 = AtomicU32::new(0);
fn at(word: &AtomicU32) -> u64 {
    word.as_ptr() as u64
}
/// Somebody sleeps at the first number, and wants to hear of these bits.
#[track_caller]
fn sleeper(bits: u64) -> Asleep {
    Asleep::thread([at(&FIRST), WAIT_BITSET | PRIVATE, 0, FOR_EVER, 0, bits])
}
/// Wakes so many, and moves so many of the others.
fn requeue(from: &AtomicU32, to: &AtomicU32, wakes: u64, moves: u64) -> i64 {
    call(FUTEX, [at(from), REQUEUE | PRIVATE, wakes, moves, at(to)])
}
fn wake_bits(word: &AtomicU32, bits: u64) -> i64 {
    call(FUTEX, [at(word), WAKE_BITSET | PRIVATE, ALL, 0, 0, bits])
}
/// Where they sleep: 100 for each at the first number, 10 for each at the second, and 1 for each at the third.
#[track_caller]
fn say_where(words: &[u8]) {
    let so_many = |word: &AtomicU32| must(sleep_at(at(word), PRIVATE)) as i64;
    say(
        words,
        100 * so_many(&FIRST) + 10 * so_many(&SECOND) + so_many(&THIRD),
    )
}
/// Whoever still sleeps somewhere is woken, and each says what its call has answered.
#[track_caller]
fn end<const N: usize>(all: [Asleep; N]) {
    let words = [&FIRST, &SECOND, &THIRD];
    let woken = words.map(|word| must(wake(at(word), PRIVATE, ALL)) as i64);
    say(b"  so many sleep still ", woken.iter().sum());
    for one in all {
        say(b"    a sleeper's answer ", one.answer())
    }
}

/// It sleeps until a moment by the clock. Moving it has to come before that. A slow machine may be later, and then the next one has four
/// times as long.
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
    say_where(b"  so many sleep ");
}

fn threads() {
    title(b"two sleep with the bits 1 and 2, and are moved");
    let all = [sleeper(1), sleeper(2)];
    say(b"  moved ", requeue(&FIRST, &SECOND, 0, ALL));
    say(b"  wake the bit 4 there ", wake_bits(&SECOND, 4));
    say(b"  the bit 1 where they were ", wake_bits(&FIRST, 1));
    say(b"  the bit 1 there ", wake_bits(&SECOND, 1));
    say_where(b"  they sleep ");
    end(all);

    title(b"one is moved again and again");
    let all = [sleeper(EVERY_BIT)];
    for (words, from, to) in [
        (&b"  to the second "[..], &FIRST, &SECOND),
        (b"  from the first once more ", &FIRST, &SECOND),
        (b"  to the third ", &SECOND, &THIRD),
        (b"  back to the first ", &THIRD, &FIRST),
        (b"  to where it is ", &FIRST, &FIRST),
    ] {
        say(words, requeue(from, to, 0, 1));
        say_where(b"    it sleeps ");
    }
    end(all);

    title(b"one is moved, and the numbers change. Nobody looks at them any more");
    let all = [sleeper(EVERY_BIT)];
    say(b"  moved ", requeue(&FIRST, &SECOND, 0, 1));
    FIRST.store(1, Ordering::SeqCst);
    SECOND.store(2, Ordering::SeqCst);
    say_where(b"  it sleeps ");
    end(all);
    FIRST.store(0, Ordering::SeqCst);
    SECOND.store(0, Ordering::SeqCst);

    title(b"one is moved to an address where nothing is");
    let all = [sleeper(EVERY_BIT)];
    let nowhere = [at(&FIRST), REQUEUE | PRIVATE, 0, 1, NOWHERE];
    say(b"  moved ", call(FUTEX, nowhere));
    say_where(b"  it sleeps ");
    say(b"  so many sleep there ", sleep_at(NOWHERE, PRIVATE));
    say(b"  it wakes so many there ", wake(NOWHERE, PRIVATE, ALL));
    end(all);

    title(b"three sleep, and a call goes wrong");
    let all = [EVERY_BIT; 3].map(sleeper);
    let does = |does: u64, wakes: u64, moves: u64, to: u64, value: u64| {
        call(FUTEX, [at(&FIRST), does | PRIVATE, wakes, moves, to, value])
    };
    let second = at(&SECOND);
    let minus_one = -1i64 as u64;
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
    say_where(b"  they sleep ");
    title(b"  and then one goes right");
    say(
        b"  it wakes 0 and moves 0 ",
        does(CMP_REQUEUE, 0, 0, second, 0),
    );
    say_where(b"  they sleep ");
    say(
        b"  it wakes 1 and moves 1 ",
        does(CMP_REQUEUE, 1, 1, second, 0),
    );
    say_where(b"  they sleep ");
    end(all);

    title(b"three sleep. FUTEX_REQUEUE wakes one and moves two, from there to there");
    let all = [EVERY_BIT; 3].map(sleeper);
    say(b"  its answer ", does(REQUEUE, 1, 2, at(&FIRST), 0));
    say_where(b"  they sleep ");
    end(all);

    title(b"three sleep, and FUTEX_WAKE_OP has one number twice");
    let all = [EVERY_BIT; 3].map(sleeper);
    // FUTEX_OP_ADD 1, and it wakes others if the number was 0.
    const ADD_ONE: u64 = 1 << 28 | 1 << 12;
    say(
        b"  it wakes one and one ",
        does(WAKE_OP, 1, 1, at(&FIRST), ADD_ONE),
    );
    say(
        b"    the number is now ",
        FIRST.load(Ordering::SeqCst).into(),
    );
    say_where(b"  they sleep ");
    end(all);
    FIRST.store(0, Ordering::SeqCst);
}

/// A child sleeps, and its parent moves it.
fn processes() {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let page = || {
        must(call(
            MMAP,
            [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
        ))
    };
    let (first, second) = (page(), page());
    let sleeper = || Asleep::process([first, 0, 0, 0, 0, 0]);
    let moves =
        |from: u64, to: u64, private: u64| call(FUTEX, [from, REQUEUE | private, 0, ALL, to]);
    title(b"a child sleeps on a number that both have");
    let child = sleeper();
    say(
        b"  its parent moves it with FUTEX_PRIVATE_FLAG ",
        moves(first, second, PRIVATE),
    );
    say(
        b"  and without, to another number that both have ",
        moves(first, second, 0),
    );
    say(b"    so many sleep at the first ", sleep_at(first, 0));
    say(b"    at the second ", sleep_at(second, 0));
    say(b"  it wakes so many ", wake(second, 0, ALL));
    say(b"    the child's call says ", child.answer());

    title(b"  its parent moves it to a number of its own");
    let child = sleeper();
    // What was written once is no page that both have any more.
    let own = AtomicU32::new(0);
    own.store(1, Ordering::SeqCst);
    let own = own.as_ptr() as u64;
    say(b"    moved ", moves(first, own, 0));
    say(b"    so many sleep there ", sleep_at(own, 0));
    say(b"    with FUTEX_PRIVATE_FLAG ", sleep_at(own, PRIVATE));
    let other = fork();
    if other == 0 {
        say(
            b"    in another process, at the same address ",
            sleep_at(own, 0),
        );
        exit(0)
    }
    ended(other, 0);
    say(b"    it wakes so many ", wake(own, 0, ALL));
    say(b"      the child's call says ", child.answer());
}

fn main(start: Start) {
    match start.part {
        b"" => {
            threads();
            keeps_its_time();
        }
        b"processes" => processes(),
        _ => no_such_part(),
    }
}
