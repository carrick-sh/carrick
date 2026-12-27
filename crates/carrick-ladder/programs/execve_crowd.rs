#![no_std]
#![no_main]

//! `execve_crowd N`: this program becomes itself so many times, and each time a hundred other threads are there. execve(2): "All
//! threads other than the calling thread are destroyed during an `execve`." `execve_threads` asks what the new program finds, and
//! this one asks whether that also holds in a crowd, and again and again.
//!
//! In one crowd, some threads compute, some make a thread that leaves at once, and then the next one, and some sleep at a futex.
//! None of them waits for the `execve`, and this program sees to it that all of that goes on just then:
//!
//! - It waits until one of them has computed, and until one that was made by another has gone. Then it makes the others.
//! - It wakes all who sleep, and each of these leaves.
//! - Then it makes the last one of the hundred. So that one has hardly begun.
//! - The `execve` is the next call. Every other time, the first thread makes it. In between, it's the first call of one more thread.
//!
//! The new program looks whether it has a memory of its own, the number of the process, and no more descriptors than the one before,
//! and whether some of the old threads have gone. If something is wrong it says so and ends with 1.
//!
//! At the end it says how many programs came, and writes more to its other output than any pipe holds, as `thread_ends` does. So
//! whoever doesn't read that finds it still alive, and can count what the kernel has in use.

use core::{
    hint::black_box,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// The crowd: the last one of the hundred computes too. Few compute, because on one CPU each of them takes its whole slice.
const COMPUTE: usize = 4;
const COME_AND_GO: usize = 30;
const LEAVE: usize = 65;
const BEFORE_THE_LAST: usize = COMPUTE + COME_AND_GO + LEAVE;
const _: () = assert!(BEFORE_THE_LAST + 1 == 100);
/// The places of the last one, of the one that calls `execve`, and then of all that come and go.
const THE_LAST: usize = BEFORE_THE_LAST;
const ANOTHER: usize = THE_LAST + 1;
const GOES_AT_ONCE: usize = ANOTHER + 1;
const PLACES: usize = GOES_AT_ONCE + COME_AND_GO;

/// A stack for each. A thread that has gone leaves its place to the next one.
static mut STACKS: Memory<{ PLACES * PAGE }> = Memory([0; PLACES * PAGE]);
/// The number of each thread, until it has gone: clone(2), CLONE_CHILD_CLEARTID.
static IS_THERE: [AtomicU32; PLACES] = [const { AtomicU32::new(0) }; PLACES];
/// So many have begun to compute.
static COMPUTED: AtomicU64 = AtomicU64::new(0);
/// So many have come and gone.
static GONE: AtomicU64 = AtomicU64::new(0);
/// Whoever is to leave sleeps here until it's 1.
static GATE: AtomicU32 = AtomicU32::new(0);

/// What one program tells the next one.
const TOLD: usize = 6;
/// Where each of these is. The others are numbers of old threads.
const LEFT: usize = 0;
const ALL: usize = 1;
const PROCESS: usize = 2;
const OLD: usize = 3;
static NEXT: [AtomicU64; TOLD] = [const { AtomicU64::new(0) }; TOLD];
static PATH: AtomicU64 = AtomicU64::new(0);

/// Somebody is about to call `execve`.
static NOW: AtomicU32 = AtomicU32::new(0);

/// A thread at this place, which nobody else has now. The answer is its number.
#[track_caller]
fn begins(place: usize, does: extern "C" fn(u64) -> !, with: usize) -> u64 {
    must(clones(place, does, with))
}
/// The same, and the answer is what `clone` says.
fn clones(place: usize, does: extern "C" fn(u64) -> !, with: usize) -> i64 {
    let number = &raw const IS_THERE[place] as u64;
    let end = &raw const STACKS as u64 + ((place + 1) * PAGE) as u64;
    // It takes its function and an argument from there.
    let top = end - 16;
    // SAFETY: nobody has this stack.
    unsafe { (top as *mut [u64; 2]).write([does as *const () as u64, with as u64]) };
    let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    // SAFETY: the new one has a stack of its own, and never returns.
    unsafe { new_thread(flags, top, number, number, 0) }
}
fn leaves() -> ! {
    call(EXIT, []);
    exit(3)
}
fn has_a_thread(id: u64) -> bool {
    const ESRCH: i64 = -3;
    let process = NEXT[PROCESS].load(SeqCst);
    match call(TGKILL, [process, id, 0]) {
        0 => true,
        ESRCH => false,
        otherwise => stop(b"  it can't look for a thread: ", otherwise),
    }
}
/// Sleeps as long as this number is there, or until somebody wakes it.
fn sleeps_at(word: &AtomicU32, number: u32) {
    const WAIT: u64 = 0;
    const EAGAIN: i64 = -11;
    let answer = call(FUTEX, [&raw const *word as u64, WAIT, number.into()]);
    if answer != 0 && answer != EAGAIN {
        stop(b"  it can't sleep: ", answer)
    }
}

extern "C" fn computes(_: u64) -> ! {
    COMPUTED.fetch_add(1, SeqCst);
    let mut sum = 0u64;
    loop {
        sum = black_box(sum.wrapping_mul(31).wrapping_add(7))
    }
}
extern "C" fn goes_at_once(_: u64) -> ! {
    leaves()
}
extern "C" fn come_and_go(which: u64) -> ! {
    let place = GOES_AT_ONCE + which as usize;
    loop {
        // Real Linux makes no thread while another one is in the middle of an `execve`, and says EAGAIN: `docs/linux.md`.
        const EAGAIN: i64 = -11;
        let id = clones(place, goes_at_once, 0);
        if id == EAGAIN && NOW.load(SeqCst) == 1 {
            continue;
        }
        let id = must(id);
        loop {
            match IS_THERE[place].load(SeqCst) {
                0 => break,
                id => sleeps_at(&IS_THERE[place], id),
            }
        }
        // Its word is 0 a little before it has gone. So each of these never has more than one.
        until(|| !has_a_thread(id));
        GONE.fetch_add(1, SeqCst);
    }
}
extern "C" fn leaves_later(_: u64) -> ! {
    while GATE.load(SeqCst) == 0 {
        sleeps_at(&GATE, 0)
    }
    leaves()
}
extern "C" fn becomes_itself(_: u64) -> ! {
    const DIGITS: usize = 20;
    let mut text = [0u8; TOLD * (DIGITS + 1)];
    // From its end, where a zero stays.
    let mut at = text.len() - 1;
    for (n, number) in NEXT.iter().enumerate().rev() {
        let mut rest = number.load(SeqCst);
        loop {
            at -= 1;
            text[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        if n > 0 {
            at -= 1;
            text[at] = b' '
        }
    }
    let path = PATH.load(SeqCst);
    NOW.store(1, SeqCst);
    let args = [path, text[at..].as_ptr() as u64, 0];
    stop(
        b"  there is no new program: ",
        call(EXECVE, [path, args.as_ptr() as u64, 0]),
    )
}

/// What a new program has to find, whatever its old threads did.
fn looks([_, _, process, old @ ..]: [u64; TOLD]) {
    let [me, its] = [GETTID, GETPID].map(|which| must(call(which, [])));
    if [me, its] != [process; 2] {
        stop(b"  it has another number: ", me as i64)
    }
    for one in old {
        if has_a_thread(one) {
            stop(b"  an old thread is still there: ", one as i64)
        }
    }
    let used = [&COMPUTED, &GONE].map(|one| one.load(SeqCst));
    if used != [0; 2] || GATE.load(SeqCst) != 0 {
        stop(b"  it has the old memory: ", used[0] as i64)
    }
}
/// It gets the same number every time, unless one of the old program's is still open.
fn opens_one() {
    const F_DUPFD_CLOEXEC: u64 = 1030;
    const FROM: u64 = 5;
    let got = call(FCNTL, [1, F_DUPFD_CLOEXEC, FROM]);
    if got != FROM as i64 {
        stop(b"  a descriptor is still open: ", got)
    }
}
/// It says so, and then it waits until somebody reads its other output.
fn was_the_last(all: u64) -> ! {
    say(b"programs that came one after the other: ", all as i64);
    let page = [b'.'; PAGE];
    for _ in 0..64 {
        let answer = call(WRITE, [2, page.as_ptr() as u64, PAGE as u64]);
        if answer != PAGE as i64 {
            exit(2)
        }
    }
    exit(0)
}

fn number_in(digits: &[u8]) -> u64 {
    let digit = |all: u64, digit: &u8| match digit {
        b'0'..=b'9' => 10 * all + u64::from(digit - b'0'),
        _ => no_such_part(),
    };
    digits.iter().fold(0, digit)
}
fn main(start: Start) {
    if start.part.is_empty() {
        no_such_part()
    }
    let mut told = [0; TOLD];
    let mut so_many = 0;
    for number in start.part.split(|byte| *byte == b' ').take(TOLD) {
        told[so_many] = number_in(number);
        so_many += 1
    }
    if so_many == 1 {
        told[ALL] = told[LEFT];
        told[PROCESS] = must(call(GETPID, []))
    }
    // Whoever looks for a thread needs it.
    NEXT[PROCESS].store(told[PROCESS], SeqCst);
    if so_many > 1 {
        looks(told)
    }
    opens_one();
    let [left, all, process, ..] = told;
    if left == 0 {
        was_the_last(all)
    }

    // One of each kind first. While this one waits for them, nobody else needs a turn.
    let old = [
        begins(0, computes, 0),
        begins(COMPUTE, come_and_go, 0),
        begins(COMPUTE + COME_AND_GO, leaves_later, 0),
    ];
    until(|| COMPUTED.load(SeqCst) > 0 && GONE.load(SeqCst) > 0);
    for place in COMPUTE + COME_AND_GO + 1..BEFORE_THE_LAST {
        begins(place, leaves_later, 0);
    }
    for which in 1..COME_AND_GO {
        begins(COMPUTE + which, come_and_go, which);
    }
    for place in 1..COMPUTE {
        begins(place, computes, 0);
    }
    PATH.store(start.path.as_ptr() as u64, SeqCst);
    let next = [left - 1, all, process].into_iter().chain(old);
    NEXT.iter()
        .zip(next)
        .for_each(|(to, number)| to.store(number, SeqCst));
    const _: () = assert!(OLD + 3 == TOLD);

    const WAKE: u64 = 1;
    GATE.store(1, SeqCst);
    must(call(FUTEX, [&raw const GATE as u64, WAKE, LEAVE as u64]));
    begins(THE_LAST, computes, 0);
    if left % 2 == 0 {
        becomes_itself(0)
    }
    begins(ANOTHER, becomes_itself, 0);
    let word = AtomicU32::new(0);
    loop {
        sleeps_at(&word, 0)
    }
}
