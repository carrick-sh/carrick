#![no_std]
#![no_main]

//! sigtimedwait(2) and a signal that somebody lets through. The page says that a program has to block what it waits for in all of its
//! threads, and not what happens otherwise. It says that a time of 0 is a question that doesn't wait, and not whether a handler can cut
//! it short.
//!
//! - `waits_at_the_door` asks who gets SIGCHLD, which does nothing, if one thread waits for it and another one lets it through.
//! - `waits_at_the_door woken` asks whether a second thread that waits is woken if the first one gets the signal.
//! - `waits_at_the_door polls` asks what a call with a time of 0 says while signals with a handler come.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::*;
use shared_signals::*;

/// Every thread goes with this one. It's higher than SIGCHLD, so a thread that has both gets SIGCHLD first.
const GO: u64 = 40;
const EAGAIN: i64 = -11;

/// Until one of these comes. Without this call the program can't go on.
#[track_caller]
fn wait(set: u64) -> i64 {
    let got = call(RT_SIGTIMEDWAIT, [&raw const set as u64, 0, 0, SET_LEN]);
    if got < 0 && got != EINTR {
        stop(b"  it can't wait for a signal: ", got)
    }
    got
}

/// What each thread blocks, what it waits for beside [`GO`], and what it has got.
static BLOCKS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static WAITS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static GOT: [AtomicI64; 2] = [const { AtomicI64::new(0) }; 2];
extern "C" fn waits(which: u64) {
    let which = which as usize;
    block_only(BLOCKS[which].load(SeqCst));
    let set = only(GO) | WAITS[which].load(SeqCst);
    loop {
        let got = retried(|| wait(set));
        if got == GO as i64 {
            break;
        }
        GOT[which].store(got, SeqCst)
    }
}
#[derive(Clone, Copy)]
enum Row {
    LetsThrough,
    Waits,
    DoesBoth,
}
impl Row {
    fn is_set(self, which: usize) {
        let its = only(SIGCHLD);
        let (lets_through, waits) = match self {
            Row::LetsThrough => (its, 0),
            Row::Waits => (0, its),
            Row::DoesBoth => (its, its),
        };
        BLOCKS[which].store(EVERY_ONE & !lets_through, SeqCst);
        WAITS[which].store(waits, SeqCst);
        GOT[which].store(0, SeqCst)
    }
}
/// One or two threads, the older one first, that all sleep in the call. SIGCHLD comes for the process, or for the first of them alone.
fn door(words: &[u8], first_lets_through: bool, rows: &[Row], to_one: bool) {
    title(words);
    let me = must(call(GETPID, []));
    let its = only(SIGCHLD);
    block_only(EVERY_ONE);
    let threads = [0, 1].map(|which| {
        let row = rows.get(which)?;
        row.is_set(which);
        let thread = Thread::new(waits, which as u64);
        until(|| match sleeps_in(me, thread.id) {
            Ok(asleep) => asleep == Some(RT_SIGTIMEDWAIT),
            Err(why) => stop(b"  somebody who should wait has gone: ", why),
        });
        Some(thread)
    });
    if first_lets_through {
        block_only(EVERY_ONE & !its)
    }
    match &threads[0] {
        Some(thread) if to_one => must(call(TGKILL, [me, thread.id, SIGCHLD])),
        _ => must(call(KILL, [me, SIGCHLD])),
    };
    block_only(EVERY_ONE);
    // One for the process: a thread has taken it, or it's gone. One for a thread waits beside `GO`, and is lower.
    until(|| waiting() & its == 0);
    for thread in threads.iter().flatten() {
        must(call(TGKILL, [me, thread.id, GO]));
    }
    for (which, thread) in threads.into_iter().flatten().enumerate() {
        thread.join();
        let words: &[u8] = match rows[which] {
            Row::LetsThrough => b"  whoever lets it through has got ",
            Row::Waits => b"  whoever waits for it has got ",
            Row::DoesBoth => b"  whoever does both has got ",
        };
        say(words, GOT[which].load(SeqCst))
    }
}
fn doors() {
    use Row::*;
    door(
        b"the first thread lets SIGCHLD through, and another one waits for it",
        true,
        &[Waits],
        false,
    );
    door(
        b"an older thread lets it through, and a younger one waits for it",
        false,
        &[LetsThrough, Waits],
        false,
    );
    door(
        b"an older thread waits for it, and a younger one lets it through",
        false,
        &[Waits, LetsThrough],
        false,
    );
    door(
        b"it comes for one thread, which waits for it and lets it through",
        false,
        &[DoesBoth],
        true,
    );
    door(
        b"it comes for one thread, which waits for it and blocks it",
        false,
        &[Waits],
        true,
    );
    door(
        b"the same, and the first thread lets it through",
        true,
        &[Waits],
        true,
    );
}

/// How often a call of [`counts`] was cut short, and whether one of them has got SIGUSR1.
static CUT_SHORT: AtomicU64 = AtomicU64::new(0);
static ONE_HAS_IT: AtomicBool = AtomicBool::new(false);
extern "C" fn counts(_: u64) {
    loop {
        match wait(only(GO) | only(SIGUSR1)) {
            EINTR => CUT_SHORT.fetch_add(1, SeqCst),
            got if got == GO as i64 => break,
            _ => {
                ONE_HAS_IT.store(true, SeqCst);
                continue;
            }
        };
    }
}
/// Two threads wait for SIGUSR1, and it comes once. No handler runs, and nothing stops. The first thread asks a hundred times, because it
/// can't know whether the other one is still to be woken: Linux 6.12 leaves it asleep 3 times in 100.
fn woken() {
    title(b"two wait for SIGUSR1, and it comes once. That is done a hundred times");
    block_only(EVERY_ONE);
    let me = must(call(GETPID, []));
    let sleeps = |thread: &Thread| {
        until(|| match sleeps_in(me, thread.id) {
            Ok(asleep) => asleep == Some(RT_SIGTIMEDWAIT),
            Err(why) => stop(b"  somebody who should wait has gone: ", why),
        })
    };
    for _ in 0..100 {
        ONE_HAS_IT.store(false, SeqCst);
        let both = [0, 1].map(|which| Thread::new(counts, which));
        both.iter().for_each(sleeps);
        must(call(KILL, [me, SIGUSR1]));
        until(|| ONE_HAS_IT.load(SeqCst));
        both.iter().for_each(sleeps);
        for thread in &both {
            must(call(TGKILL, [me, thread.id, GO]));
        }
        both.into_iter().for_each(Thread::join)
    }
    let is_woken = CUT_SHORT.load(SeqCst) != 0;
    say(
        b"  a call was cut short, though no handler ran ",
        is_woken.into(),
    )
}

/// A child asks for SIGUSR2, which nobody sends, until its handler has heard 300 SIGUSR1. Nobody can say which call one of them meets.
///
/// The next one comes only once the child has made another call. Otherwise it could come before the last handler is back each time, on a
/// slow CPU, and the child would never get on.
fn polls() {
    title(
        b"SIGUSR1 has a handler, and comes all the time. A call with a time of 0 asks for SIGUSR2",
    );
    const MANY: i64 = 300;
    let me = must(call(GETPID, []));
    let calls = Together::new();
    let child = fork();
    if child == 0 {
        block_only(EVERY_ONE & !only(SIGUSR1));
        let (set, at_once) = (only(SIGUSR2), [0i64; 2]);
        let args = [&raw const set as u64, 0, at_once.as_ptr() as u64, SET_LEN];
        let mut others = 0;
        // Without its parent nobody would send any more.
        while how_many() < MANY && must(call(GETPPID, [])) == me {
            let got = call(RT_SIGTIMEDWAIT, args);
            if got != EAGAIN {
                others = got
            }
            calls.add();
            // On one CPU the next signal comes only if its sender gets a turn.
            if calls.get() % 32 == 0 {
                must(call(SCHED_YIELD, []));
            }
        }
        say(b"  something else than EAGAIN: ", others);
        exit(0)
    }
    let mut status = 0u32;
    const WNOHANG: u64 = 1;
    let mut seen = 0;
    while must(call(WAIT4, [child, &raw mut status as u64, WNOHANG])) == 0 {
        let now = calls.get();
        if now == seen {
            must(call(SCHED_YIELD, []));
            continue;
        }
        seen = now;
        must(call(KILL, [child, SIGUSR1]));
    }
    say(b"  the child has ended with ", status.into())
}

fn main(start: Start) {
    // Whoever can't look there would wait for ever until somebody sleeps.
    let me = must(call(GETPID, []));
    if let Err(why) = state_of(me, me) {
        stop(b"  it can't see what a thread does: ", why)
    }
    match start.part {
        b"" => doors(),
        b"woken" => woken(),
        b"polls" => {
            Action::heard(0).set(SIGUSR1);
            polls()
        }
        _ => no_such_part(),
    }
}
