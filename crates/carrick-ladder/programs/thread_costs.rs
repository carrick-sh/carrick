#![no_std]
#![no_main]

//! What threads do again and again, and what costs the same in every round. So whoever counts it can say what one round costs.
//!
//! Its argument is one text: what, how many rounds, and for `page` and `pages` also how many other threads there are.
//! - `lock 100`: a lock that nobody else wants is taken and given back.
//! - `nobody 100`: a wake at a number where nobody sleeps.
//! - `passes 100`: one thread wakes another one and sleeps until that has woken it.
//! - `lives 100`: a thread is made, ends, and somebody waits for it. All of them have the same stack, one after the other.
//! - `page 100 3`: a new page is touched, from the last one down, while 3 other threads sleep.
//! - `pages 3 3`: 64 new pages are touched one after the other, from the first one up. The first of them are touched before.
//! - `stack 100`: memory for a stack is mapped and unmapped, and nobody touches it.
//! - `alone 100`: somebody computes, and asks the kernel for nothing.
//!
//! All memory that a round needs has been touched before the first one.

mod shared;
mod shared_futex;
mod shared_signals;

use core::{
    hint::black_box,
    sync::atomic::{AtomicU32, Ordering},
};
use shared::*;
use shared_futex::*;
use shared_signals::*;

const EAGAIN: i64 = -11;
/// Sleeps at this number, if it still is `old`. It may be woken for nothing.
#[track_caller]
fn sleeps(at: &AtomicU32, old: u32) {
    const WAIT: u64 = 0;
    let answer = call(FUTEX, [at.as_ptr() as u64, WAIT | PRIVATE, old.into()]);
    if answer != 0 && answer != EAGAIN {
        stop(b"  nobody can sleep there: ", answer)
    }
}

/// As futex(7) has it: 0 is free, 1 is taken, and 2 is taken and somebody may sleep.
fn locks(rounds: u32) {
    static LOCK: AtomicU32 = AtomicU32::new(0);
    for _ in 0..rounds {
        while LOCK.swap(1, Ordering::Acquire) != 0 {
            sleeps(&LOCK, 2)
        }
        if LOCK.swap(0, Ordering::Release) == 2 {
            must(wake(LOCK.as_ptr() as u64, PRIVATE, 1));
        }
    }
}
fn wakes_nobody(rounds: u32) {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    for _ in 0..rounds {
        if wake(NUMBER.as_ptr() as u64, PRIVATE, 1) != 0 {
            stop(b"  somebody slept there: ", 1)
        }
    }
}

/// Which round each of the two is in: whoever begins it, and whoever answers. Each sleeps at the other one's.
static BEGINS: AtomicU32 = AtomicU32::new(0);
static ANSWERS: AtomicU32 = AtomicU32::new(0);
/// The other one hears of this round.
#[track_caller]
fn tells(at: &AtomicU32, round: u32) {
    at.store(round, Ordering::Release);
    must(wake(at.as_ptr() as u64, PRIVATE, 1));
}
/// It always asks the kernel, also if the other one was faster. So nobody saves a call by luck.
#[track_caller]
fn hears(at: &AtomicU32, round: u32) {
    loop {
        sleeps(at, round - 1);
        if at.load(Ordering::Acquire) == round {
            break;
        }
    }
}
extern "C" fn answers(rounds: u64) {
    for round in 1..=rounds as u32 {
        hears(&BEGINS, round);
        tells(&ANSWERS, round)
    }
}
fn passes(rounds: u32) {
    // Both would touch their page at the same time, and nobody knows who is first.
    BEGINS.store(0, Ordering::Release);
    ANSWERS.store(0, Ordering::Release);
    let other = Thread::new(answers, rounds.into());
    for round in 1..=rounds {
        tells(&BEGINS, round);
        hears(&ANSWERS, round)
    }
    other.join()
}

#[repr(C, align(4096))]
struct Stack([u64; PAGE / 8]);
fn lives(rounds: u32) {
    /// The kernel puts a 0 here when the thread has gone: clone(2), CLONE_CHILD_CLEARTID.
    static HERE: AtomicU32 = AtomicU32::new(0);
    static mut STACK: Stack = Stack([0; PAGE / 8]);
    extern "C" fn ends(_: u64) {
        call(EXIT, []);
    }
    for _ in 0..rounds {
        // SAFETY: the last thread has gone, so nobody uses the stack. What a new one takes from it first is what `new_thread` says.
        // It never returns.
        unsafe {
            let top = (&raw mut STACK).cast::<u64>().add(PAGE / 8 - 2);
            top.cast::<[u64; 2]>().write([ends as *const () as u64, 0]);
            let here = HERE.as_ptr() as u64;
            let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
            must(new_thread(flags, top as u64, here, here, 0));
        }
        loop {
            let id = HERE.load(Ordering::Acquire);
            if id == 0 {
                break;
            }
            // Threads of one process sleep here, and the kernel wakes them as if others could too: clone(2). So it isn't `PRIVATE`.
            const WAIT: u64 = 0;
            let answer = call(FUTEX, [HERE.as_ptr() as u64, WAIT, id.into()]);
            if answer != 0 && answer != EAGAIN {
                stop(b"  nobody can wait for a thread: ", answer)
            }
        }
    }
}

const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
#[track_caller]
fn new_memory(len: u64) -> u64 {
    must(call(
        MMAP,
        [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ))
}
/// So much has one page table. All new pages are in the same one, so it comes with the first of them.
const ONE_TABLE: usize = 2 << 20;
/// Memory for so many pages that nobody has touched. So many others sleep meanwhile.
fn new_pages(pages: usize, others: u32) -> *mut u8 {
    static NEVER: AtomicU32 = AtomicU32::new(0);
    extern "C" fn sleeper(_: u64) {
        loop {
            sleeps(&NEVER, 0)
        }
    }
    if pages * PAGE > ONE_TABLE {
        no_such_part()
    }
    for _ in 0..others {
        Thread::new(sleeper, 0);
    }
    until(|| must(sleep_at(NEVER.as_ptr() as u64, PRIVATE)) == u64::from(others));
    let one = ONE_TABLE as u64;
    new_memory(2 * one).next_multiple_of(one) as *mut u8
}
fn touch(first: *mut u8, page: usize) {
    // SAFETY: both callers stay in the memory of `new_pages`. Volatile, because nobody reads it.
    unsafe { first.add(page * PAGE).write_volatile(1) }
}
fn down(rounds: u32, others: u32) {
    let pages = rounds as usize;
    let first = new_pages(pages, others);
    for page in (0..pages).rev() {
        touch(first, page)
    }
}
fn up(rounds: u32, others: u32) {
    /// In each round.
    const PAGES: usize = 64;
    let pages = (1 + rounds as usize) * PAGES;
    let first = new_pages(pages, others);
    for page in 0..pages {
        touch(first, page)
    }
}
fn stacks(rounds: u32) {
    /// As musl has it for each thread, about.
    const LEN: u64 = 128 << 10;
    for _ in 0..rounds {
        let at = new_memory(LEN);
        must(call(MUNMAP, [at, LEN]));
    }
}
fn computes(rounds: u32) {
    /// A real CPU needs about a millisecond for them.
    const STEPS: u32 = 2_000_000;
    for _ in 0..rounds {
        for step in 0..STEPS {
            black_box(step);
        }
    }
}

fn number(word: &[u8]) -> Option<u32> {
    word.iter().try_fold(0u32, |all, digit| {
        let digit = digit.checked_sub(b'0').filter(|digit| *digit < 10)?;
        all.checked_mul(10)?.checked_add(digit.into())
    })
}
fn main(start: Start) {
    let mut words = start.part.split(|&byte| byte == b' ');
    let what = words.next().unwrap_or(b"");
    let mut numbers = words.map(|word| number(word).unwrap_or_else(|| no_such_part()));
    match (what, numbers.next(), numbers.next(), numbers.next()) {
        (b"lock", Some(rounds), None, None) => locks(rounds),
        (b"nobody", Some(rounds), None, None) => wakes_nobody(rounds),
        (b"passes", Some(rounds), None, None) => passes(rounds),
        (b"lives", Some(rounds), None, None) => lives(rounds),
        (b"page", Some(rounds), Some(others), None) => down(rounds, others),
        (b"pages", Some(rounds), Some(others), None) => up(rounds, others),
        (b"stack", Some(rounds), None, None) => stacks(rounds),
        (b"alone", Some(rounds), None, None) => computes(rounds),
        _ => no_such_part(),
    }
    title(b"every round went well")
}
