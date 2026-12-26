#![no_std]
#![no_main]

//! Threads that write to one page at the same moment, and it's the first time that anybody does. mmap(2) and fork(2) promise each of them
//! its own bytes. The kernel only makes the page when somebody writes, or copies it then, and all threads come for that at once. If each
//! gets a page of its own, all but one lose what they have written.
//!
//! - `same_page` asks about pages that are new, or that a file has.
//! - `same_page fork` asks about pages that a child has too since a fork.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_meet::*;
use shared_signals::*;

const LEN: u64 = PAGE as u64;
const READ_WRITE: u64 = 3;
const SHARED_ANONYMOUS: u64 = 0x21;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const PRIVATE: u64 = 2;
const THREADS: usize = 4;
/// So many times all threads come for a page together.
const PAGES: usize = 50;
/// Each thread writes eight bytes. They are here, one behind the other.
const PLACE: usize = 1024;

/// The pages.
static ALL: [AtomicU64; PAGES] = [const { AtomicU64::new(0) }; PAGES];
/// Who writes to them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    Threads,
    /// The threads, and a child with one thread.
    AChildToo,
}
/// What all who write have together, for one time through all pages. A child has it too.
struct Common {
    who: Who,
    /// Everybody waits here before each page.
    line: Meet,
    threads: Beside,
    with_the_child: Sides,
}
static COMMON: AtomicU64 = AtomicU64::new(0);
impl Common {
    #[track_caller]
    fn begins(who: Who) {
        let at = must(call(
            MMAP,
            [0, LEN, READ_WRITE, SHARED_ANONYMOUS, NO_FILE, 0],
        ));
        let count = THREADS + usize::from(who == Who::AChildToo);
        // SAFETY: the page is new, and nobody else uses it yet.
        unsafe {
            (at as *mut Common).write(Common {
                who,
                line: Meet::new(count),
                threads: Beside::new(),
                with_the_child: Sides::new(),
            })
        }
        COMMON.store(at, Ordering::SeqCst)
    }
    fn get() -> &'static Common {
        // SAFETY: `begins` has put it there, and it goes only when nobody writes any more.
        unsafe { &*(COMMON.load(Ordering::SeqCst) as *const Common) }
    }
    /// How often those have met that the question is about. Then it goes.
    #[track_caller]
    fn ends() -> u64 {
        let common = Common::get();
        let met = match common.who {
            Who::Threads => common.threads.met(),
            Who::AChildToo => common.with_the_child.met(),
        };
        must(call(MUNMAP, [COMMON.load(Ordering::SeqCst), LEN]));
        met
    }
}

fn page(which: usize) -> *mut [u64; PAGE / 8] {
    ALL[which].load(Ordering::SeqCst) as *mut _
}
/// No thread writes the same number twice, and none is in a file.
fn number_of(thread: usize, page: usize) -> u64 {
    0x5757_0000_0000_0000 | (thread as u64) << 32 | page as u64
}
extern "C" fn writes(thread: u64) {
    let common = Common::get();
    let thread = thread as usize;
    for which in 0..PAGES {
        common.line.at(which);
        // SAFETY: the page is there, and only this thread writes to these bytes.
        let write = || unsafe {
            (&raw mut (*page(which))[PLACE / 8 + thread]).write_volatile(number_of(thread, which))
        };
        match common.who {
            Who::Threads => common.threads.does(write),
            Who::AChildToo => common.with_the_child.one_does(write),
        }
    }
}
/// What is there in the page that only one thread uses now.
fn look(which: usize) -> &'static [u64; PAGE / 8] {
    // SAFETY: the page is there, and nobody writes to it any more.
    unsafe { &*page(which) }
}
const TOUCHED: core::ops::Range<usize> = PLACE / 8..PLACE / 8 + THREADS;

/// All of them write to every page. What do the threads lose, and what else has changed for them? `before` says what was in each page.
/// `prepare` comes first each time, and `then` when nobody writes any more.
fn all_write<T>(
    who: Who,
    prepare: impl Fn() -> T,
    before: impl Fn(usize) -> u64,
    then: impl Fn(T),
) {
    // One in ten writes of the threads has to come while somebody else writes to the page. And they have to meet the child as often.
    const OFTEN: u64 = (PAGES * THREADS / 10) as u64;
    let (mut lost, mut changed) = (0, 0);
    until_met(OFTEN, 1, |_| {
        Common::begins(who);
        let prepared = prepare();
        let threads =
            core::array::from_fn::<_, THREADS, _>(|which| Thread::new(writes, which as u64));
        threads.into_iter().for_each(Thread::join);
        then(prepared);
        for which in 0..PAGES {
            for (place, now) in look(which).iter().enumerate() {
                if TOUCHED.contains(&place) {
                    lost += i64::from(*now != number_of(place - PLACE / 8, which));
                } else {
                    changed += i64::from(*now != before(place));
                }
            }
        }
        for page in &ALL {
            must(call(MUNMAP, [page.load(Ordering::SeqCst), LEN]));
        }
        Common::ends()
    });
    say(b"  so many writes are lost ", lost);
    say(b"  so many other numbers have changed ", changed);
}
#[track_caller]
fn new_pages(kind: u64, file: u64) {
    for page in &ALL {
        let at = must(call(MMAP, [0, LEN, READ_WRITE, kind, file, 0]));
        page.store(at, Ordering::SeqCst);
    }
}
const NO_FILE: u64 = u64::MAX;

fn new_ones(start: &Start) {
    title(b"new pages");
    let threads = Who::Threads;
    all_write(
        threads,
        || new_pages(PRIVATE_ANONYMOUS, NO_FILE),
        |_| 0,
        |()| {},
    );

    title(b"new pages that somebody has read before");
    let read_before = || {
        new_pages(PRIVATE_ANONYMOUS, NO_FILE);
        for which in 0..PAGES {
            if look(which).iter().any(|now| *now != 0) {
                stop(b"  a new page has something in it ", which as i64)
            }
        }
    };
    all_write(threads, read_before, |_| 0, |()| {});

    title(b"new pages that processes can have together");
    all_write(
        threads,
        || new_pages(SHARED_ANONYMOUS, NO_FILE),
        |_| 0,
        |()| {},
    );

    title(b"a page of this program's file, MAP_PRIVATE");
    let file = must(call(OPENAT, [0, start.path.as_ptr() as u64, 0]));
    let is = must(call(MMAP, [0, LEN, 1, PRIVATE, file, 0]));
    // SAFETY: nobody writes to the file, and the page stays there.
    let is = unsafe { &*(is as *const [u64; PAGE / 8]) };
    all_write(
        threads,
        || new_pages(PRIVATE, file),
        |place| is[place],
        |()| {},
    );
    say(
        b"  the file has none of it ",
        is[TOUCHED].iter().all(|now| now >> 48 != 0x5757).into(),
    );
}

/// What everybody has seen there before the fork.
fn old(place: usize) -> u64 {
    place as u64 + 1
}
/// A child that has the pages too. Once it may look, it says by its end whether it sees what it should.
#[track_caller]
fn a_child(who: Who) -> (Pipe, u64) {
    new_pages(PRIVATE_ANONYMOUS, NO_FILE);
    for which in 0..PAGES {
        // SAFETY: the page is there, and nobody else uses it yet.
        let page = unsafe { &mut *page(which) };
        for (place, number) in page.iter_mut().enumerate() {
            *number = old(place)
        }
    }
    let may_look = Pipe::new();
    let child = fork();
    if child == 0 {
        let it_writes = who == Who::AChildToo;
        if it_writes {
            // It has one thread, and that comes to each page together with its parent's threads. It writes to other bytes than they do.
            let common = Common::get();
            for which in 0..PAGES {
                common.line.at(which);
                // SAFETY: the page is there, and this process has it for itself.
                common
                    .with_the_child
                    .other_does(|| unsafe { (&raw mut (*page(which))[0]).write_volatile(7) })
            }
        }
        may_look.reader().take();
        let should = |place| {
            if it_writes && place == 0 {
                7
            } else {
                old(place)
            }
        };
        let is_right =
            |which| (look(which).iter().enumerate()).all(|(place, now)| *now == should(place));
        exit((!(0..PAGES).all(is_right)).into())
    }
    (may_look, child)
}
fn since_a_fork() {
    for (words, who) in [
        (
            &b"the child only waits, and looks at the end"[..],
            Who::Threads,
        ),
        (
            b"the child writes to them too, at the same time",
            Who::AChildToo,
        ),
    ] {
        title(words);
        all_write(
            who,
            || a_child(who),
            old,
            |(may_look, child)| {
                let writer = may_look.writer();
                writer.give(1);
                ended(child, 0);
                writer.close();
            },
        );
        title(b"  the child sees only its own");
    }
}

fn main(start: Start) {
    match start.part {
        b"" => new_ones(&start),
        b"fork" => since_a_fork(),
        _ => no_such_part(),
    }
}
