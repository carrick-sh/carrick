#![no_std]
#![no_main]

//! New pages, from several sides at once. Threads of one process write to memory that nobody has used before, or processes do. Then all
//! of it goes back, and the next round begins. Whoever writes to a page looks whether the rest of it is 0, and after the last round
//! whether each page still has what was written there. So nobody gets a page that another one has.
//!
//! `against-docker` times it. The question is what one new page costs with 1, 2, 4 and 8 of them, and whether they stand in each other's
//! way. `touches` is older, and asks what a single thread's pages cost our kernel.
//!
//! Its argument is one text, such as `20 256 4 threads in-order`:
//! - so many rounds;
//! - so many MiB in each round, for all of them together;
//! - how many they are, and that number has to divide the pages;
//! - `threads` or `processes`. The one that is there from the start is among them, so a single one needs neither `clone` nor `fork`;
//! - `in-order`: each has a mapping of its own, and goes through it from the front, as most programs do;
//! - `apart`: each has its own, goes from the back to the front, and wants no huge pages. No page comes along with another one then,
//!   so each write is a fault;
//! - `between`: all have one mapping, and each takes every fourth page if they are four. Only threads can do this.

mod shared;
mod shared_signals;

use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU64, Ordering},
};
use shared::*;
use shared_signals::*;

const MADVISE: u64 = number(28, 233);
const MIB: usize = 1 << 20;
/// More than that is no question that anybody has.
const MOST: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum Way {
    InOrder,
    Apart,
    Between,
}
#[derive(Clone, Copy)]
struct Work {
    rounds: u64,
    /// In each round, for all of them.
    pages: usize,
    count: usize,
    threads: bool,
    way: Way,
}
impl Work {
    fn of(part: &[u8]) -> Option<Work> {
        let mut words = part.split(|&byte| byte == b' ');
        let mut number = || {
            let mut digits = words.next()?.iter();
            digits.try_fold(0usize, |all, &digit| {
                let digit = usize::from(digit.wrapping_sub(b'0'));
                (digit < 10).then_some(all * 10 + digit)
            })
        };
        let (rounds, mib, count) = (number()? as u64, number()?, number()?);
        let threads = match words.next()? {
            b"threads" => true,
            b"processes" => false,
            _ => return None,
        };
        let way = match words.next()? {
            b"in-order" => Way::InOrder,
            b"apart" => Way::Apart,
            b"between" if threads => Way::Between,
            _ => return None,
        };
        let pages = mib * MIB / PAGE;
        let fits = (1..=MOST).contains(&count) && pages.is_multiple_of(count);
        (fits && words.next().is_none()).then_some(Work {
            rounds,
            pages,
            count,
            threads,
            way,
        })
    }
    /// How many pages each of them has in a round.
    fn share(&self) -> usize {
        self.pages / self.count
    }
}

/// So many pages that nobody has used before.
struct New {
    at: u64,
    pages: usize,
}
impl New {
    #[track_caller]
    fn map(pages: usize, way: Way) -> New {
        const READ_WRITE: u64 = 3;
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        const NO_HUGE_PAGES: u64 = 15;
        let len = (pages * PAGE) as u64;
        let args = [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
        let at = must(call(MMAP, args));
        if way == Way::Apart {
            must(call(MADVISE, [at, len, NO_HUGE_PAGES]));
        }
        New { at, pages }
    }
    /// The first eight bytes of this page, and the last.
    fn ends(&self, page: usize) -> [*mut u64; 2] {
        let page = self.at as usize + page * PAGE;
        [page, page + PAGE - 8].map(|at| at as *mut u64)
    }
    /// Writes there for the first time. `mark` is what nobody else writes.
    #[track_caller]
    fn touch(&self, page: usize, mark: u64) {
        let [first, last] = self.ends(page);
        // SAFETY: both are in this mapping, and nobody else writes to this page. Volatile, or the compiler leaves them out.
        let old = unsafe {
            first.write_volatile(mark);
            last.read_volatile()
        };
        if old != 0 {
            stop(b"  a new page isn't empty: ", old as i64)
        }
    }
    #[track_caller]
    fn still_has(&self, page: usize, mark: u64) {
        // SAFETY: as in `touch`.
        let has = unsafe { self.ends(page)[0].read_volatile() };
        if has != mark {
            stop(b"  a page has lost what was written there: ", has as i64)
        }
    }
    #[track_caller]
    fn unmap(self) {
        must(call(MUNMAP, [self.at, (self.pages * PAGE) as u64]));
    }
}

/// One of them, and what it has to do.
struct One {
    work: Work,
    /// From 0 on.
    which: usize,
    /// What all of them have, if they have one mapping.
    shared: Option<New>,
}
impl One {
    /// No other page has this, whoever has it.
    fn mark(&self, page: usize) -> u64 {
        ((self.which as u64 + 1) << 32) | page as u64
    }
    #[track_caller]
    fn round(&self, new: &New, is_last: bool) {
        let share = self.work.share();
        let count = self.work.count;
        let place = |n: usize| match self.work.way {
            Way::InOrder => n,
            Way::Apart => share - 1 - n,
            Way::Between => n * count + self.which,
        };
        for page in (0..share).map(place) {
            new.touch(page, self.mark(page))
        }
        if is_last {
            for page in (0..share).map(place) {
                new.still_has(page, self.mark(page))
            }
        }
    }
    fn does(&self) {
        if let Some(new) = &self.shared {
            self.round(new, true);
            return;
        }
        for round in 1..=self.work.rounds {
            let new = New::map(self.work.share(), self.work.way);
            self.round(&new, round == self.work.rounds);
            new.unmap()
        }
    }
}

/// How many threads have done their share.
static DONE: AtomicU64 = AtomicU64::new(0);
/// What each thread has to do.
struct All([UnsafeCell<Option<One>>; MOST]);
// SAFETY: whoever makes a thread has written its entry before, and nobody touches it again before that thread has gone.
unsafe impl Sync for All {}
static ALL: All = All([const { UnsafeCell::new(None) }; MOST]);

extern "C" fn a_thread(this: u64) {
    // SAFETY: that is its own entry of `ALL`.
    let one = unsafe { (*(this as *const Option<One>)).as_ref() };
    match one {
        Some(one) => one.does(),
        None => stop(b"  a thread has nothing to do: ", this as i64),
    }
    DONE.fetch_add(1, Ordering::Relaxed);
}
/// All of them once, from the first page to the last. The answer is how many have done their share.
fn threads(one: impl Fn(usize) -> One, count: usize) -> u64 {
    DONE.store(0, Ordering::Relaxed);
    let mut others = [const { None }; MOST];
    for (which, thread) in others.iter_mut().enumerate().take(count).skip(1) {
        let place = ALL.0[which].get();
        // SAFETY: the last thread that had this entry has gone.
        unsafe { *place = Some(one(which)) }
        *thread = Some(Thread::new(a_thread, place as u64))
    }
    one(0).does();
    for thread in others.into_iter().flatten() {
        thread.join()
    }
    DONE.load(Ordering::Relaxed) + 1
}
fn processes(one: impl Fn(usize) -> One, count: usize) -> u64 {
    let mut children = [0; MOST];
    for (which, child) in children.iter_mut().enumerate().take(count).skip(1) {
        *child = fork();
        if *child == 0 {
            one(which).does();
            exit(0)
        }
    }
    one(0).does();
    let children = children.iter().take(count).skip(1);
    children.fold(1, |done, &child| {
        ended(child, 0);
        done + 1
    })
}

fn main(start: Start) {
    let Some(work) = Work::of(start.part) else {
        no_such_part()
    };
    let alone = |which| One {
        work,
        which,
        shared: None,
    };
    let done = match work {
        Work { threads: false, .. } => processes(alone, work.count),
        Work {
            way: Way::Between, ..
        } => {
            let mut least = u64::MAX;
            for _ in 0..work.rounds {
                let New { at, pages } = New::map(work.pages, work.way);
                let one = |which| One {
                    work,
                    which,
                    shared: Some(New { at, pages }),
                };
                least = least.min(threads(one, work.count));
                New { at, pages }.unmap()
            }
            least
        }
        Work { .. } => threads(alone, work.count),
    };
    say(b"new pages in each round: ", work.pages as i64);
    say(b"rounds: ", work.rounds as i64);
    say(b"so many have done their share of each: ", done as i64);
}
