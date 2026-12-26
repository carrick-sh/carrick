#![no_std]
#![no_main]

//! Several threads that change what is mapped, all at the same moment: mmap(2), munmap(2), mprotect(2). Allocators do that all day. The
//! pages say what one call does. Here nobody may get what somebody else has, and nobody's change may be lost.
//!
//! A call counts if it has begun while another one had begun and wasn't done, seen from this program. Most of the time both are in the kernel
//! then. No program can know it any better.
//!
//! - `maps_beside` lets each thread map and give back for itself.
//! - `maps_beside one` lets all threads change parts of one mapping, and ask for one address.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_cpus;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_cpus::*;
use shared_meet::*;
use shared_signals::*;

const LEN: u64 = PAGE as u64;
const READ_ONLY: u64 = 1;
const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const THREADS: usize = 4;
/// So many calls have to begin while another one is on its way.
const OFTEN: u64 = 50;

fn number_at(at: u64) -> &'static AtomicU64 {
    // SAFETY: whoever calls this has just mapped the page.
    unsafe { &*(at as *const AtomicU64) }
}
/// The calls that change what is mapped. They have to meet.
static CALLS: Beside = Beside::new();
/// So often a question has been asked before. Then its threads meet at other lines.
static ROUND: AtomicU64 = AtomicU64::new(0);
/// Each thread does this, again and again until so many calls have met.
#[track_caller]
fn all(often: u64, before: impl Fn(), does: extern "C" fn(u64), mut after: impl FnMut()) {
    until_met(often, 1, |round| {
        ROUND.store(round, Ordering::SeqCst);
        MAY_BEGIN.store(0, Ordering::SeqCst);
        before();
        let threads =
            core::array::from_fn::<_, THREADS, _>(|which| Thread::new(does, which as u64));
        MAY_BEGIN.store(1, Ordering::SeqCst);
        threads.into_iter().for_each(Thread::join);
        after();
        CALLS.met()
    });
}
/// All threads have their stacks, so nobody else maps anything any more.
static MAY_BEGIN: AtomicU64 = AtomicU64::new(0);
/// This thread begins, on a CPU of its own. The answer is how many rounds there were before this one.
fn begins(thread: u64) -> usize {
    takes_cpu(thread as usize);
    until(|| MAY_BEGIN.load(Ordering::SeqCst) == 1);
    ROUND.load(Ordering::SeqCst) as usize
}

static NOT_NEW: AtomicU64 = AtomicU64::new(0);
static NOT_MINE: AtomicU64 = AtomicU64::new(0);
/// Maps one to four pages, puts its mark into each, and gives back what it got eight rounds ago. Its marks have to be there still.
extern "C" fn maps(thread: u64) {
    static LINE_UP: Meet = Meet::new(THREADS);
    const ROUNDS: usize = 400;
    const KEEPS: usize = 8;
    let mut has = [(0, 0); KEEPS];
    LINE_UP.at(begins(thread));
    for round in 0..ROUNDS + KEEPS {
        let (at, pages) = has[round % KEEPS];
        let mark = |round: usize, page: u64| (thread + 1) << 48 | (round as u64) << 16 | page;
        for page in 0..pages {
            let is = number_at(at + page * LEN).load(Ordering::SeqCst);
            NOT_MINE.fetch_add(u64::from(is != mark(round - KEEPS, page)), Ordering::SeqCst);
        }
        if pages != 0 {
            must(CALLS.does(|| call(MUNMAP, [at, pages * LEN])));
        }
        has[round % KEEPS] = (0, 0);
        if round < ROUNDS {
            let pages = 1 + (round as u64 + thread) % 4;
            let args = [0, pages * LEN, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
            let at = must(CALLS.does(|| call(MMAP, args)));
            for page in 0..pages {
                let number = number_at(at + page * LEN);
                let was = number.swap(mark(round, page), Ordering::SeqCst);
                NOT_NEW.fetch_add(u64::from(was != 0), Ordering::SeqCst);
            }
            has[round % KEEPS] = (at, pages);
        }
    }
}

/// One mapping, whose pages the threads share out: the first one has page 0, 4, 8, and so on.
const PAGES: usize = 64 * THREADS;
static WHOLE: AtomicU64 = AtomicU64::new(0);
fn place(page: usize) -> u64 {
    WHOLE.load(Ordering::SeqCst) + page as u64 * LEN
}
static PARTS: Meet = Meet::new(THREADS);
/// Every second one of its pages goes. Of those that stay, every second one is only for reading from then on.
extern "C" fn cuts(thread: u64) {
    let before = begins(thread) * PAGES / THREADS;
    let its = (thread as usize..PAGES).step_by(THREADS).enumerate();
    for (round, page) in its {
        PARTS.at(before + round);
        match round % 4 {
            0 | 2 => must(CALLS.does(|| call(MUNMAP, [place(page), LEN]))),
            1 => must(CALLS.does(|| call(MPROTECT, [place(page), LEN, READ_ONLY]))),
            _ => 0,
        };
    }
}
fn one_mapping() {
    title(b"four threads cut one mapping of 256 pages into pieces");
    let args = [
        0,
        PAGES as u64 * LEN,
        READ_WRITE,
        PRIVATE_ANONYMOUS,
        u64::MAX,
        0,
    ];
    let maps = || {
        WHOLE.store(must(call(MMAP, args)), Ordering::SeqCst);
        for page in 0..PAGES {
            number_at(place(page)).store(page as u64 + 1, Ordering::SeqCst)
        }
    };
    let (reader, writer) = Pipe::ends();
    let (mut otherwise, mut changed) = (0, 0);
    let looks = || {
        for page in 0..PAGES {
            let (at, its) = (place(page), page as i64 + 1);
            // The kernel says whether one may read there, and whether one may write there. So nobody needs a handler.
            let may_read = call(WRITE, [writer.0, at, 8]) == 8;
            if may_read {
                changed += i64::from(reader.take() != its)
            }
            writer.give(its);
            let may_write = call(READ, [reader.0, at, 8]) == 8;
            if !may_write {
                reader.take();
            }
            let wanted = match page / THREADS % 4 {
                0 | 2 => (false, false),
                1 => (true, false),
                _ => (true, true),
            };
            otherwise += i64::from((may_read, may_write) != wanted);
        }
        must(call(MUNMAP, [place(0), PAGES as u64 * LEN]));
    };
    all(OFTEN, maps, cuts, looks);
    say(b"  so many pages are otherwise ", otherwise);
    say(b"  so many numbers have changed ", changed);
}

static WHERE: AtomicU64 = AtomicU64::new(0);
static NOBODY: AtomicU64 = AtomicU64::new(0);
static SEVERAL: AtomicU64 = AtomicU64::new(0);
const ASKS: usize = 50;
extern "C" fn asks_for_it(thread: u64) {
    static LINE_UP: Meet = Meet::new(THREADS);
    static OF_THIS_ROUND: AtomicU64 = AtomicU64::new(0);
    const NOREPLACE: u64 = 0x10_0000;
    const EEXIST: i64 = -17;
    let before = begins(thread) * 3 * ASKS;
    let at = WHERE.load(Ordering::SeqCst);
    if thread == 0 {
        // Not before all threads are there: what each of them needs would take this place.
        must(call(MUNMAP, [at, LEN]));
    }
    for line in (before..before + 3 * ASKS).step_by(3) {
        LINE_UP.at(line);
        let kind = PRIVATE_ANONYMOUS | NOREPLACE;
        let args = [at, LEN, READ_WRITE, kind, u64::MAX, 0];
        let answer = CALLS.does(|| call(MMAP, args));
        // Nobody gives it back before all have asked, and nobody asks again before that is done.
        if answer == at as i64 {
            OF_THIS_ROUND.fetch_add(1, Ordering::SeqCst);
        } else if answer != EEXIST {
            stop(b"  it has got another answer ", answer)
        }
        LINE_UP.at(line + 1);
        if answer == at as i64 {
            must(call(MUNMAP, [at, LEN]));
        }
        if thread == 0 {
            match OF_THIS_ROUND.swap(0, Ordering::SeqCst) {
                0 => NOBODY.fetch_add(1, Ordering::SeqCst),
                1 => 0,
                _ => SEVERAL.fetch_add(1, Ordering::SeqCst),
            };
        }
        LINE_UP.at(line + 2);
    }
}
fn one_address() {
    title(b"four threads ask for one address, with MAP_FIXED_NOREPLACE");
    const AROUND: u64 = 8 * LEN;
    let maps = || {
        let args = [0, 2 * AROUND, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
        WHERE.store(must(call(MMAP, args)) + AROUND, Ordering::SeqCst)
    };
    let gives_back = || {
        let at = WHERE.load(Ordering::SeqCst) - AROUND;
        must(call(MUNMAP, [at, 2 * AROUND]));
    };
    all(OFTEN, maps, asks_for_it, gives_back);
    let so_often = |count: &AtomicU64| count.load(Ordering::SeqCst) as i64;
    say(b"  so often nobody has got it ", so_often(&NOBODY));
    say(b"  so often several have got it ", so_often(&SEVERAL));
}
fn main(start: Start) {
    match start.part {
        b"" => {
            title(b"four threads map and give back, 400 times each");
            all(OFTEN, || {}, maps, || {});
            say(
                b"  so many new pages weren't empty ",
                NOT_NEW.load(Ordering::SeqCst) as i64,
            );
            say(
                b"  so many pages had somebody else's mark ",
                NOT_MINE.load(Ordering::SeqCst) as i64,
            );
        }
        b"one" => {
            one_mapping();
            one_address();
        }
        _ => no_such_part(),
    }
}
