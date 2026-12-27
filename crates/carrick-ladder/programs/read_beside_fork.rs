#![no_std]
#![no_main]

//! A call that has waited writes its answer to private memory, and another thread forks at that moment. fork(2) shares the parent's pages
//! with the child until somebody writes. So the page may be taken from the call just as it begins, and that is nothing that a program may
//! ever hear of: read(2) knows EFAULT only for a buffer outside the program's memory.
//!
//! - `read_beside_fork` asks about `read` and `ppoll`.
//! - `read_beside_fork epoll` asks about `epoll_pwait`.
//!
//! The other thread gives the bytes and forks at once. A round counts if the call was on its way when the fork began, seen from this
//! program. No program can know it any better.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_meet::*;
use shared_signals::*;

/// So many forks have to begin while the call is on its way.
const FORKS: u64 = 50;
const NOBODY_WAITS: u64 = 0;
const WORDS: usize = 32;
const LEN: u64 = (WORDS * 8) as u64;

/// The pipe's ends, for both threads.
static OUT: AtomicU64 = AtomicU64::new(0);
static INTO: AtomicU64 = AtomicU64::new(0);
/// The round that the other thread may begin, and the last one that it has done. The rounds begin with 1.
static MAY_BEGIN: AtomicU64 = AtomicU64::new(0);
static IS_DONE: AtomicU64 = AtomicU64::new(0);
/// The round whose call is on its way, or 0.
static WAITS: AtomicU64 = AtomicU64::new(0);
static MET: AtomicU64 = AtomicU64::new(0);
const NO_MORE: u64 = u64::MAX;

extern "C" fn gives_and_forks(_: u64) {
    let mut round = 0;
    loop {
        until(|| MAY_BEGIN.load(Ordering::SeqCst) > round);
        if MAY_BEGIN.load(Ordering::SeqCst) == NO_MORE {
            return;
        }
        round += 1;
        let words = [round; WORDS];
        let from = words.as_ptr() as u64;
        if must(call(WRITE, [INTO.load(Ordering::SeqCst), from, LEN])) != LEN {
            stop(b"  the pipe has no room in round ", round as i64)
        }
        let is_on_its_way = WAITS.load(Ordering::SeqCst) == round;
        let child = fork();
        if child == 0 {
            exit(0)
        }
        MET.fetch_add(is_on_its_way.into(), Ordering::SeqCst);
        ended(child, 0);
        IS_DONE.store(round, Ordering::SeqCst);
    }
}

/// Asks with `call` in each round, and `is_right` says whether the answer is what was given. A call that fails ends the program: its bytes
/// would stay in the pipe.
#[track_caller]
fn asks(words: &[u8], mut call: impl FnMut() -> i64, mut is_right: impl FnMut(i64, u64) -> bool) {
    title(words);
    MAY_BEGIN.store(0, Ordering::SeqCst);
    IS_DONE.store(0, Ordering::SeqCst);
    let other = Thread::new(gives_and_forks, 0);
    let mut wrong = 0;
    until_met(FORKS, 5, |before| {
        let round = before + 1;
        WAITS.store(round, Ordering::SeqCst);
        MAY_BEGIN.store(round, Ordering::SeqCst);
        let answer = call();
        if answer < 0 {
            stop(b"  the call has failed: ", answer)
        }
        WAITS.store(NOBODY_WAITS, Ordering::SeqCst);
        wrong += i64::from(!is_right(answer, round));
        until(|| IS_DONE.load(Ordering::SeqCst) == round);
        MET.swap(0, Ordering::SeqCst)
    });
    MAY_BEGIN.store(NO_MORE, Ordering::SeqCst);
    other.join();
    say(b"  so many answers were wrong ", wrong)
}
/// A page that nobody else uses.
#[track_caller]
fn page() -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, PAGE as u64, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}
fn word(at: u64) -> u64 {
    // SAFETY: it's in one of our pages, and only this thread and its calls use that.
    unsafe { (at as *const u64).read_volatile() }
}
fn puts(at: u64, word: u64) {
    // SAFETY: as above.
    unsafe { (at as *mut u64).write_volatile(word) }
}
/// Takes what the other thread has given, and says whether all of it was of this round.
fn takes(at: u64, round: u64) -> bool {
    must(call(READ, [OUT.load(Ordering::SeqCst), at, LEN])) == LEN
        && (0..WORDS as u64).all(|n| word(at + 8 * n) == round)
}

fn main(start: Start) {
    let (reader, writer) = Pipe::ends();
    OUT.store(reader.0, Ordering::SeqCst);
    INTO.store(writer.0, Ordering::SeqCst);
    let (bytes, list) = (page(), page());
    match start.part {
        b"" => {
            asks(
                b"`read` waits, and another thread gives it bytes and forks",
                || call(READ, [reader.0, bytes, LEN]),
                |answer, round| {
                    answer == LEN as i64 && (0..WORDS as u64).all(|n| word(bytes + 8 * n) == round)
                },
            );
            const POLLIN: u64 = 1;
            let asked = reader.0 | POLLIN << 32;
            asks(
                b"the same for `ppoll`",
                || {
                    puts(list, asked);
                    call(PPOLL, [list, 1, 0])
                },
                |answer, round| {
                    let found = answer == 1 && word(list) == asked | POLLIN << 48;
                    takes(bytes, round) && found
                },
            )
        }
        b"epoll" => {
            const ITS: u64 = 0x1234_5678;
            let set = Epoll::new();
            set.add(reader.0, EPOLLIN, ITS);
            asks(
                b"`epoll_pwait` waits, and another thread gives it something and forks",
                || set.wait_raw(list, 1, FOR_EVER),
                |answer, round| {
                    // SAFETY: the page has room for it, and only this thread and its calls use it.
                    let event = unsafe { (list as *const Event).read_volatile() };
                    let (events, data) = ({ event.events }, { event.data });
                    let found = answer == 1 && events == EPOLLIN && data == ITS;
                    takes(bytes, round) && found
                },
            )
        }
        _ => no_such_part(),
    }
}
