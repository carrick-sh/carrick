#![no_std]
#![no_main]

//! How long does a program take that waits for events, one after another? `against-docker` times it. Its argument is one text, such as `1000 set`:
//! so many rounds, and what a round is:
//!
//! - `signals`: a process sends another one a signal, whose handler counts it, and hears one from it. Both wait with rt_sigsuspend(2).
//! - `set`: a thread writes to an eventfd(2) that another one watches with epoll(7), and hears of its own in the same way.
//! - `timer`: a timerfd_create(2) timer of 20 us is set, and read once it has come.
//! - `cpu-time`: a millisecond of work, while setitimer(2) sends SIGPROF for each millisecond of CPU time.
//! - `beside-work`: a thread sleeps for 20 us with nanosleep(2), and another one computes on the same CPU.
//! - `beside-looks`: the same, but the other one only looks at a word again and again.
//! - `long-beside-looks`: the same with a sleep of 200 us.
//!
//! It says how many rounds there were, and whether each event came as often as it should. It never says how long anything took.

mod shared;
mod shared_cpus;
mod shared_signals;

use core::{
    hint::{black_box, spin_loop},
    sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};
use shared::*;
use shared_cpus::takes_cpu;
use shared_signals::*;

const EVENTFD2: u64 = number(290, 19);
const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);
const SETITIMER: u64 = number(38, 103);
/// In nanoseconds.
const SHORT: i64 = 20_000;

/// How often this process has been in its handler.
static HANDLED: AtomicU64 = AtomicU64::new(0);
extern "C" fn counts(_: i32, _: *const Info, _: u64) {
    HANDLED.fetch_add(1, SeqCst);
}
fn hears(signal: u64) {
    let handler = counts as *const () as u64;
    Action {
        handler,
        ..Action::heard(0)
    }
    .set(signal)
}

fn signals(rounds: u64) -> bool {
    hears(SIGUSR1);
    // From here on it comes only in the wait, so none is ever missed.
    block_only(only(SIGUSR1));
    let parent = must(call(GETPID, []));
    let sends = |whom: u64| must(call(KILL, [whom, SIGUSR1]));
    let waits = || {
        let none = NONE_AT_ALL;
        let answer = call(RT_SIGSUSPEND, [&raw const none as u64, SET_LEN]);
        if answer != EINTR {
            stop(b"  rt_sigsuspend says ", answer)
        }
    };
    let child = fork();
    if child == 0 {
        for _ in 0..rounds {
            waits();
            sends(parent);
        }
        exit(u64::from(HANDLED.load(SeqCst) != rounds))
    }
    for _ in 0..rounds {
        sends(child);
        waits()
    }
    end_of(child) == 0 && HANDLED.load(SeqCst) == rounds
}

/// An eventfd, and a set that watches nothing else.
struct Bell {
    count: u64,
    set: Epoll,
}
impl Bell {
    fn new() -> Bell {
        let count = must(call(EVENTFD2, [0, 0]));
        let set = Epoll::new();
        set.add(count, EPOLLIN, 1);
        Bell { count, set }
    }
    fn rings(&self) {
        let one = 1u64;
        must(call(WRITE, [self.count, &raw const one as u64, 8]));
    }
    /// Says how often it has rung.
    fn heard(&self) -> u64 {
        let mut event = OLD_EVENT;
        let told = self.set.wait_raw(&raw mut event as u64, 1, FOR_EVER);
        if told != 1 {
            stop(b"  epoll_pwait says ", told)
        }
        let mut often = 0u64;
        must(call(READ, [self.count, &raw mut often as u64, 8]));
        often
    }
}
/// What the second thread needs. The first one waits for its end, so it's there for as long.
struct Both {
    mine: Bell,
    its: Bell,
    rounds: u64,
    heard: AtomicU64,
}
extern "C" fn answers(both: u64) {
    // SAFETY: see there.
    let both = unsafe { &*(both as *const Both) };
    for _ in 0..both.rounds {
        both.heard.fetch_add(both.its.heard(), SeqCst);
        both.mine.rings()
    }
}
fn set(rounds: u64) -> bool {
    let both = Both {
        mine: Bell::new(),
        its: Bell::new(),
        rounds,
        heard: AtomicU64::new(0),
    };
    let thread = Thread::new(answers, &raw const both as u64);
    let mut heard = 0;
    for _ in 0..rounds {
        both.its.rings();
        heard += both.mine.heard()
    }
    thread.join();
    heard == rounds && both.heard.load(SeqCst) == rounds
}

fn timer(rounds: u64) -> bool {
    let timer = must(call(TIMERFD_CREATE, [MONOTONIC, 0]));
    // `struct itimerspec`: once, and after so long.
    let once = [0, 0, 0, SHORT];
    let mut came = 0;
    for _ in 0..rounds {
        must(call(TIMERFD_SETTIME, [timer, 0, once.as_ptr() as u64, 0]));
        let mut often = 0u64;
        must(call(READ, [timer, &raw mut often as u64, 8]));
        came += often
    }
    came == rounds
}

/// About a microsecond for each piece. It never asks a clock, so it's the same work everywhere.
fn computes(pieces: u64) {
    let mut value = black_box(3u64);
    for _ in 0..pieces * 200 {
        // None of these can begin before the last one is done.
        value = value.wrapping_mul(5).wrapping_mul(value | 1);
        value = value.wrapping_mul(7).wrapping_mul(value | 1);
        value = value.wrapping_mul(9).wrapping_mul(value | 1);
        value = value.wrapping_mul(11).wrapping_mul(value | 1);
    }
    black_box(value);
}
/// How often the signal comes is the machine's affair: some count CPU time in steps of 4 ms. It has to come at all, however short the work is.
fn cpu_time(rounds: u64) -> bool {
    const PROF: u64 = 2;
    const SIGPROF: u64 = 27;
    hears(SIGPROF);
    // `struct itimerval`: again and again, and the first time after as long. In microseconds.
    let sets = |every: i64| {
        must(call(
            SETITIMER,
            [PROF, [0, every, 0, every].as_ptr() as u64, 0],
        ))
    };
    sets(1_000);
    for _ in 0..rounds {
        computes(1_000)
    }
    while HANDLED.load(SeqCst) == 0 {
        computes(1)
    }
    sets(0);
    true
}

static IS_OVER: AtomicU32 = AtomicU32::new(0);
static COMPUTES: AtomicU32 = AtomicU32::new(0);
/// It computes, or only looks at the word again and again, and then none of its registers ever changes.
extern "C" fn works(looks_only: u64) {
    takes_cpu(0);
    COMPUTES.store(1, SeqCst);
    while IS_OVER.load(SeqCst) == 0 {
        if looks_only != 0 {
            spin_loop()
        } else {
            computes(1)
        }
    }
}
fn beside_work(rounds: u64) -> bool {
    beside(rounds, SHORT, false)
}
fn beside_looks(rounds: u64) -> bool {
    beside(rounds, SHORT, true)
}
fn long_beside_looks(rounds: u64) -> bool {
    beside(rounds, 10 * SHORT, true)
}
fn beside(rounds: u64, sleeps_for: i64, looks_only: bool) -> bool {
    takes_cpu(0);
    let thread = Thread::new(works, looks_only.into());
    let time = [0, sleeps_for];
    let sleeps = || must(call(NANOSLEEP, [time.as_ptr() as u64, 0]));
    while COMPUTES.load(SeqCst) == 0 {
        sleeps();
    }
    for _ in 0..rounds {
        sleeps();
    }
    IS_OVER.store(1, SeqCst);
    thread.join();
    true
}

fn main(start: Start) {
    let mut words = start.part.splitn(2, |&byte| byte == b' ');
    let mut digits = words.next().unwrap_or(&[]).iter();
    let rounds = digits.try_fold(0u64, |all, &digit| {
        let digit = u64::from(digit.wrapping_sub(b'0'));
        (digit < 10).then_some(all * 10 + digit)
    });
    let does: fn(u64) -> bool = match words.next() {
        Some(b"signals") => signals,
        Some(b"set") => set,
        Some(b"timer") => timer,
        Some(b"cpu-time") => cpu_time,
        Some(b"beside-work") => beside_work,
        Some(b"beside-looks") => beside_looks,
        Some(b"long-beside-looks") => long_beside_looks,
        _ => no_such_part(),
    };
    let Some(rounds @ 1..) = rounds else {
        no_such_part()
    };
    let all_came = does(rounds);
    say(b"rounds: ", rounds as i64);
    say(b"each event came as often as it should: ", all_came.into())
}
