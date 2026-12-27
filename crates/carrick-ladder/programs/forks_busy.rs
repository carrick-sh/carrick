#![no_std]
#![no_main]

//! `fork` or `vfork` while other threads of the process are busy with its memory. `fork_beside` asks whether each keeps what is its own, and
//! `against-docker` times this one: a kernel in which everybody stands in everybody's way is slow here, and still right.
//!
//! Its argument is one text, such as `1000 vfork maps 1`:
//! - so many children, one after the other. Each ends at once;
//! - `fork` or `vfork`;
//! - what each thread does until the last child has ended. `maps`: it maps a little memory, writes into each page and gives it back, again
//!   and again. `writes`: it writes into the same pages again and again, so after each `fork` they have to be copied;
//! - so many threads. The first one, which makes the children, isn't among them. Each gives way once in each round,
//!   because it never sleeps: without time slices, or on a single CPU, the others would wait for ever.
//!
//! With `every 300` behind that the number says how many rounds each thread does, and a child comes each time that all of them have done 300
//! more. So `against-docker` times what the threads get done, and not how fast the children come (#5243). Both numbers are fixed. Otherwise a
//! kernel whose forks are slow would disturb the threads less often, and look better.
//!
//! Without that, a thread counts as busy once it has finished a round after the first child began. If one hasn't by the last child, more
//! children come until it has, and nobody counts those. So the answer is never luck, and a thread that does nothing keeps the program from its
//! end.
//!
//! It says how much was done, and never more than it was told, because that would depend on who was faster.

use core::{
    arch::asm,
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const MOST: usize = 16;
/// So many pages does a thread have at once.
const PAGES: usize = 64;

#[derive(Clone, Copy)]
enum Child {
    Fork,
    Vfork,
}
#[derive(Clone, Copy)]
enum Busy {
    Maps,
    Writes,
}
struct Work {
    /// Of children, or of rounds if there is an `every`.
    many: u64,
    child: Child,
    busy: Busy,
    threads: usize,
    /// So many rounds are there for each child.
    every: Option<NonZeroU64>,
}
impl Work {
    fn of(part: &[u8]) -> Option<Work> {
        let number = |word: &[u8]| {
            let add = |all: u64, digit: &u8| {
                let digit = u64::from(digit.wrapping_sub(b'0'));
                (digit < 10).then_some(all * 10 + digit)
            };
            word.iter().try_fold(0, add)
        };
        let mut words = part.split(|&byte| byte == b' ');
        let many = number(words.next()?)?;
        let child = match words.next()? {
            b"fork" => Child::Fork,
            b"vfork" => Child::Vfork,
            _ => return None,
        };
        let busy = match words.next()? {
            b"maps" => Busy::Maps,
            b"writes" => Busy::Writes,
            _ => return None,
        };
        let threads = number(words.next()?)? as usize;
        let every = match words.next() {
            None => None,
            Some(b"every") => Some(NonZeroU64::new(number(words.next()?)?)?),
            Some(_) => return None,
        };
        (threads <= MOST && words.next().is_none()).then_some(Work {
            many,
            child,
            busy,
            threads,
            every,
        })
    }
}

/// Memory that nobody has used before.
#[track_caller]
fn new() -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let len = (PAGES * PAGE) as u64;
    must(call(
        MMAP,
        [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ))
}
/// Writes a number into each page, and says how many had another one than `old`.
fn writes(at: u64, [old, number]: [u64; 2]) -> i64 {
    let one = |page: usize| {
        let at = (at as usize + page * PAGE) as *mut u64;
        // SAFETY: the page is there, and only this thread has it. Volatile, or the compiler leaves them out.
        unsafe {
            let had = at.read_volatile();
            at.write_volatile(number);
            i64::from(had != old)
        }
    };
    (0..PAGES).map(one).sum()
}
/// So many rounds has each thread finished.
static ROUNDS: [AtomicU64; MOST] = [const { AtomicU64::new(0) }; MOST];
fn finished(thread: usize) -> u64 {
    ROUNDS[thread].load(Ordering::Relaxed)
}
fn finishes_one(thread: u64) {
    ROUNDS[thread as usize].fetch_add(1, Ordering::Relaxed);
}
/// How many threads are at work, and whether they may stop.
static BEGUN: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicU64 = AtomicU64::new(0);
/// A thread ends after so many rounds.
static ENOUGH: AtomicU64 = AtomicU64::new(u64::MAX);
static WRONG: AtomicU64 = AtomicU64::new(0);
/// Others may have a turn here.
fn goes_on(thread: u64) -> bool {
    must(call(SCHED_YIELD, []));
    let has_enough = finished(thread as usize) >= ENOUGH.load(Ordering::Relaxed);
    STOP.load(Ordering::Relaxed) == 0 && !has_enough
}
extern "C" fn maps(thread: u64) {
    let mut wrong = 0;
    BEGUN.fetch_add(1, Ordering::SeqCst);
    while goes_on(thread) {
        let at = new();
        wrong += writes(at, [0, 1]);
        must(call(MUNMAP, [at, (PAGES * PAGE) as u64]));
        finishes_one(thread);
    }
    WRONG.fetch_add(wrong as u64, Ordering::SeqCst);
}
extern "C" fn writes_again(thread: u64) {
    let (at, mut wrong) = (new(), 0);
    BEGUN.fetch_add(1, Ordering::SeqCst);
    for round in 0.. {
        if !goes_on(thread) {
            break;
        }
        wrong += writes(at, [round, round + 1]);
        finishes_one(thread);
    }
    WRONG.fetch_add(wrong as u64, Ordering::SeqCst);
}
/// `clone` as `vfork` does it. The child ends at once, and meanwhile the parent sleeps.
#[track_caller]
fn vfork() -> u64 {
    const LIKE_VFORK: u64 = CLONE_VM | CLONE_VFORK | SIGCHLD;
    let answer: i64;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the child touches no memory, and has registers of its own.
    unsafe {
        asm!("syscall", "test rax, rax", "jnz 2f", "mov edi, 0", "mov eax, {exit}", "syscall", "ud2", "2:",
            exit = const EXIT_GROUP,
            inlateout("rax") CLONE => answer, in("rdi") LIKE_VFORK, in("rsi") 0, in("rdx") 0, in("r10") 0, in("r8") 0,
            lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the child touches no memory, and has registers of its own.
    unsafe {
        asm!("svc #0", "cbnz x0, 2f", "mov x8, #{exit}", "svc #0", "brk #1", "2:",
            exit = const EXIT_GROUP,
            in("x8") CLONE, inlateout("x0") LIKE_VFORK => answer, in("x1") 0, in("x2") 0, in("x3") 0, in("x4") 0)
    }
    must(answer)
}

/// One child comes and goes.
fn one(child: Child) {
    let child = match child {
        Child::Fork => match fork() {
            0 => exit(0),
            child => child,
        },
        Child::Vfork => vfork(),
    };
    ended(child, 0)
}

fn main(start: Start) {
    let Some(work) = Work::of(start.part) else {
        no_such_part()
    };
    let does = match work.busy {
        Busy::Maps => maps,
        Busy::Writes => writes_again,
    };
    if work.every.is_some() {
        ENOUGH.store(work.many, Ordering::Relaxed)
    }
    let mut threads = [const { None }; MOST];
    for (number, thread) in threads[..work.threads].iter_mut().enumerate() {
        *thread = Some(Thread::new(does, number as u64))
    }
    while BEGUN.load(Ordering::SeqCst) < work.threads as u64 {
        must(call(SCHED_YIELD, []));
    }
    let all = 0..work.threads;
    let mut children = 0;
    let mut child = || {
        one(work.child);
        children += 1
    };
    let before = match work.every {
        None => {
            let before: [u64; MOST] = core::array::from_fn(finished);
            for _ in 0..work.many {
                child()
            }
            while !all.clone().all(|thread| finished(thread) != before[thread]) {
                child()
            }
            before
        }
        Some(every) => {
            for nth in 1..=work.many / every {
                let so_many = nth * every.get();
                while !all.clone().all(|thread| finished(thread) >= so_many) {
                    must(call(SCHED_YIELD, []));
                }
                child()
            }
            [0; MOST]
        }
    };
    // Those that count their rounds do them all, and nobody else would ever end.
    STOP.store(work.every.is_none().into(), Ordering::SeqCst);
    for thread in threads.into_iter().flatten() {
        thread.join()
    }
    let busy = all
        .clone()
        .filter(|&thread| finished(thread) != before[thread]);
    let busy = busy.count();
    if work.every.is_some() {
        let rounds = all.map(finished).min();
        say(b"rounds that each thread did: ", rounds.unwrap_or(0) as i64);
    }
    let told = work.every.map_or(work.many, |every| work.many / every);
    say(b"children that came and went: ", told.min(children) as i64);
    say(b"threads that were busy meanwhile: ", busy as i64);
    say(
        b"pages that had something else: ",
        WRONG.load(Ordering::SeqCst) as i64,
    );
}
