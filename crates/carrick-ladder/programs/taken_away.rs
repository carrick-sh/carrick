#![no_std]
#![no_main]

//! Memory that somebody uses while somebody else takes it away. mprotect(2), munmap(2) and mmap(2) say what is there afterwards, but not
//! that nobody can use the old page any more once the call has come back. Garbage collectors and allocators rely on that. A CPU remembers
//! where a page was, so a kernel has to tell it.
//!
//! Whoever writes is a process of its own in the same memory: clone(2), CLONE_VM. So it can end by a signal, and the other one still sees
//! what it has done. It writes a number, always one more, and then says which one that was. If that hasn't changed during the call, the
//! other one had no CPU then, and the question is asked once more.
//!
//! - `taken_away` asks what a writer still writes.
//! - `taken_away reads` asks what a reader still sees.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_cpus;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_cpus::*;
use shared_meet::*;
use shared_signals::*;

const MADVISE: u64 = number(28, 233);
const MREMAP: u64 = number(25, 216);
const LEN: u64 = PAGE as u64;
const NOTHING: u64 = 0;
const READ_ONLY: u64 = 1;
const READ_WRITE: u64 = 3;
const SHARED: u64 = 0x21;
const PRIVATE: u64 = 0x22;
const FIXED: u64 = 0x10;
/// So often the other one has to be at work during the call.
const OFTEN: u64 = 20;
/// So many rounds are enough if there is only one CPU.
const ALONE: u64 = 10;

#[track_caller]
fn page(kind: u64) -> u64 {
    must(call(MMAP, [0, LEN, READ_WRITE, kind, u64::MAX, 0]))
}
#[track_caller]
fn page_at(at: u64) {
    must(call(
        MMAP,
        [at, LEN, READ_WRITE, PRIVATE | FIXED, u64::MAX, 0],
    ));
}
/// "If the value of old_size is zero, and old_address refers to a shareable mapping, then mremap() will create a new mapping of the same
/// pages."
#[track_caller]
fn second_address(at: u64) -> u64 {
    const MAYMOVE: u64 = 1;
    must(call(MREMAP, [at, 0, LEN, MAYMOVE]))
}
fn number_at(at: u64) -> &'static AtomicU64 {
    // SAFETY: there is a page while anybody uses this, or a signal ends whoever does.
    unsafe { &*(at as *const AtomicU64) }
}
fn look(at: u64) -> u64 {
    number_at(at).load(Ordering::SeqCst)
}

/// The last number that the writer has written, by its own word.
static WRITTEN: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicU64 = AtomicU64::new(0);
extern "C" fn writes(at: u64) {
    takes_cpu(1);
    let mut number = 0;
    while STOP.load(Ordering::SeqCst) == 0 {
        number += 1;
        number_at(at).store(number, Ordering::SeqCst);
        WRITTEN.store(number, Ordering::SeqCst);
    }
}
/// So much the other one has done by now.
fn done() -> u64 {
    WRITTEN.load(Ordering::SeqCst)
}
/// This happens to the page. Has the other one gone on meanwhile?
fn meanwhile(what: impl FnOnce() -> u64) -> (u64, bool) {
    let before = done();
    let answer = what();
    (answer, done() != before)
}
/// Somebody else in this memory does this. When this comes back, it has begun, and has got a different way each time.
#[track_caller]
fn somebody(does: extern "C" fn(u64), at: u64, round: u64) -> u64 {
    STOP.store(0, Ordering::SeqCst);
    WRITTEN.store(0, Ordering::SeqCst);
    let id = must(clone_does(CLONE_VM | SIGCHLD, [0; 3], does, at));
    until(|| done() > round % OFTEN * 7);
    // It goes on while this one looks. So both are at work right now, and the call that comes next meets it. Where there's only
    // one CPU, nobody ever sees that, and so this gives up soon.
    for _ in 0..5 {
        let so_far = done();
        if (0..1000).any(|_| done() != so_far) {
            break;
        }
        must(call(SCHED_YIELD, []));
    }
    id
}

/// Asks until this one and the other one have met often enough. Each has a CPU of its own.
#[track_caller]
fn until_both_meet(mut ask: impl FnMut(u64) -> bool) {
    until_met(OFTEN, ALONE, |round| on_its_cpu(|| ask(round)).into())
}

/// What can happen to the page at an address. The answer is where one can still see it.
type Takes = fn(u64) -> u64;

/// The writer has nowhere to write any more, and ends by it.
fn ends_the_writer(words: &[u8], kind: u64, takes: Takes) {
    title(words);
    let (mut after, mut lost, mut otherwise) = (0, 0, 0);
    until_both_meet(|round| {
        let at = page(kind);
        let writer = somebody(writes, at, round);
        let (there, has_met) = meanwhile(|| takes(at));
        let seen = look(there);
        otherwise += i64::from(u64::from(end_of(writer)) != SIGSEGV);
        after += i64::from(look(there) != seen);
        lost += i64::from(look(there) != done());
        must(call(MUNMAP, [there, LEN]));
        has_met
    });
    say(b"  so often a number has come after the call ", after);
    say(b"  so often one was lost ", lost);
    say(b"  so often it hasn't ended by SIGSEGV ", otherwise);
}
/// The writer goes on, in another page.
fn new_page(words: &[u8], kind: u64, takes: Takes) {
    title(words);
    let (mut after, mut lost) = (0, 0);
    until_both_meet(|round| {
        let at = page(kind);
        let old = if kind == SHARED {
            second_address(at)
        } else {
            0
        };
        let writer = somebody(writes, at, round);
        let (_, has_met) = meanwhile(|| takes(at));
        let seen = done();
        let in_the_old_one = if old == 0 { 0 } else { look(old) };
        // By then it has written to the new page many times.
        until(|| done() > seen + 100);
        STOP.store(1, Ordering::SeqCst);
        ended(writer, 0);
        if old != 0 {
            after += i64::from(look(old) != in_the_old_one);
            must(call(MUNMAP, [old, LEN]));
        }
        lost += i64::from(look(at) != done());
        must(call(MUNMAP, [at, LEN]));
        has_met
    });
    if kind == SHARED {
        say(b"  so often a number has come to the old page ", after);
    }
    say(b"  so often the last one isn't in the new page ", lost);
}
fn a_writer() {
    ends_the_writer(b"mprotect, and one may only read it", PRIVATE, |at| {
        must(call(MPROTECT, [at, LEN, READ_ONLY]));
        at
    });
    ends_the_writer(
        b"mprotect, and nobody may use it. It has another address",
        SHARED,
        |at| {
            let other = second_address(at);
            must(call(MPROTECT, [at, LEN, NOTHING]));
            other
        },
    );
    ends_the_writer(b"munmap. It has another address", SHARED, |at| {
        let other = second_address(at);
        must(call(MUNMAP, [at, LEN]));
        other
    });
    ends_the_writer(b"mremap moves it", PRIVATE, |at| {
        const MAYMOVE_AND_FIXED: u64 = 3;
        let to = page(PRIVATE);
        must(call(MREMAP, [at, LEN, LEN, MAYMOVE_AND_FIXED, to]))
    });
    let another_one: Takes = |at| {
        page_at(at);
        at
    };
    new_page(b"mmap puts a new page there", PRIVATE, another_one);
    new_page(
        b"the same, and the old one has another address",
        SHARED,
        another_one,
    );
    new_page(b"MADV_DONTNEED", PRIVATE, |at| {
        const DONTNEED: u64 = 4;
        must(call(MADVISE, [at, LEN, DONTNEED]));
        at
    });
}

/// The page has this number at first, and the new one has the other.
const OLD_ONE: u64 = 1;
const NEW_ONE: u64 = 2;
/// The new page is there, and has its number.
static IS_NEW: AtomicU64 = AtomicU64::new(0);
/// How often the reader has seen something else than the new number, though that was there before it looked.
static STALE: AtomicU64 = AtomicU64::new(0);
extern "C" fn reads(at: u64) {
    takes_cpu(1);
    let mut looks = 0;
    loop {
        let is_new = IS_NEW.load(Ordering::SeqCst) != 0;
        let number = look(at);
        looks += 1;
        WRITTEN.store(looks, Ordering::SeqCst);
        if is_new {
            STALE.fetch_add((number != NEW_ONE).into(), Ordering::SeqCst);
            break;
        }
    }
}
/// A reader has the old page all the time. Once it can know that there is a new one, it must see that.
fn a_reader() {
    let ways: [(&[u8], Takes); 3] = [
        (b"mmap puts a new page there", |at| {
            page_at(at);
            number_at(at).store(NEW_ONE, Ordering::SeqCst);
            at
        }),
        (b"MADV_DONTNEED, and a new number is written", |at| {
            const DONTNEED: u64 = 4;
            must(call(MADVISE, [at, LEN, DONTNEED]));
            number_at(at).store(NEW_ONE, Ordering::SeqCst);
            at
        }),
        (b"mremap puts another page there", |at| {
            const MAYMOVE_AND_FIXED: u64 = 3;
            let other = page(PRIVATE);
            number_at(other).store(NEW_ONE, Ordering::SeqCst);
            must(call(MREMAP, [other, LEN, LEN, MAYMOVE_AND_FIXED, at]))
        }),
    ];
    for (words, takes) in ways {
        title(words);
        STALE.store(0, Ordering::SeqCst);
        until_both_meet(|round| {
            let at = page(PRIVATE);
            number_at(at).store(OLD_ONE, Ordering::SeqCst);
            IS_NEW.store(0, Ordering::SeqCst);
            let reader = somebody(reads, at, round);
            let (_, has_met) = meanwhile(|| takes(at));
            IS_NEW.store(1, Ordering::SeqCst);
            ended(reader, 0);
            must(call(MUNMAP, [at, LEN]));
            has_met
        });
        say(
            b"  so often the reader has seen the old one after that ",
            STALE.load(Ordering::SeqCst) as i64,
        );
    }
    title(b"a child has the page too since a fork, and this process writes to it");
    STALE.store(0, Ordering::SeqCst);
    until_both_meet(|round| {
        let at = page(PRIVATE);
        number_at(at).store(OLD_ONE, Ordering::SeqCst);
        let may_end = Pipe::new();
        let child = fork();
        if child == 0 {
            may_end.reader().take();
            exit(look(at) + 10)
        }
        IS_NEW.store(0, Ordering::SeqCst);
        // It reads the page that both processes have. The write makes another one for this memory.
        let reader = somebody(reads, at, round);
        let (_, has_met) = meanwhile(|| {
            number_at(at).store(NEW_ONE, Ordering::SeqCst);
            at
        });
        IS_NEW.store(1, Ordering::SeqCst);
        ended(reader, 0);
        let writer = may_end.writer();
        writer.give(1);
        writer.close();
        ended(child, OLD_ONE as u32 + 10);
        must(call(MUNMAP, [at, LEN]));
        has_met
    });
    say(
        b"  so often the reader has seen the old one after that ",
        STALE.load(Ordering::SeqCst) as i64,
    );
    say(b"  each child has seen the old one ", 1);
}

fn main(start: Start) {
    no_core_dumps();
    match start.part {
        b"" => a_writer(),
        b"reads" => a_reader(),
        _ => no_such_part(),
    }
}
