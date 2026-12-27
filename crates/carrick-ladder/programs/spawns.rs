#![no_std]
#![no_main]

//! A hundred threads that all start a program at the same moment, as a build tool or a server does with `posix_spawn`. vfork(2) and clone(2)
//! say what each may count on: it sleeps until its own child has become another program or has ended, and what that child has written
//! before is in its memory then.
//!
//! - `spawns` asks for that as glibc does, with `clone3`, and as musl does, with `clone`. Each child has a stack of its own, and nothing of
//!   its parent's handlers with `clone3`. In every other round there is no such program, and the child says so in its parent's
//!   memory: `posix_spawn` hears of a bad path in the same way.
//! - `spawns NUMBER` is what the children run. It ends with that number.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

mod shared;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_meet::*;
use shared_signals::*;

const THREADS: usize = 100;
/// For each way to ask. Every other one is for a path that nobody has.
const ROUNDS: usize = 4;
const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
const LENDS: u64 = CLONE_VM | CLONE_VFORK;
const ENOENT: i64 = -2;
/// What a child ends with that couldn't become another program.
const NO_PROGRAM: u64 = 127;

/// The path of this program.
static PATH: AtomicU64 = AtomicU64::new(0);
static MEET: Meet = Meet::new(THREADS);
/// What `execve` has said to the child of each thread. A child that is another program by now has left the 0 there.
static SAID: [AtomicI64; THREADS] = [const { AtomicI64::new(0) }; THREADS];
static RAN: AtomicU64 = AtomicU64::new(0);
static HEARD: AtomicU64 = AtomicU64::new(0);
static WRONG: AtomicU64 = AtomicU64::new(0);

/// Each thread's own number, so that nobody can take another one's child for its own.
fn code(thread: usize) -> u64 {
    100 + thread as u64
}
fn has_a_program(round: usize) -> bool {
    round.is_multiple_of(2)
}
/// The child, on a stack of its own in its parent's memory.
extern "C" fn becomes_another(which: u64) {
    let (round, thread) = (which as usize / THREADS, which as usize % THREADS);
    let code = code(thread);
    let digit = |of: u64| b'0' + (code / of % 10) as u8;
    let number = [digit(100), digit(10), digit(1), 0];
    let path = if has_a_program(round) {
        PATH.load(Ordering::SeqCst)
    } else {
        c"/no/such/program".as_ptr() as u64
    };
    let arguments = [path, number.as_ptr() as u64, 0];
    let environment = [0u64];
    let answer = call(
        EXECVE,
        [path, arguments.as_ptr() as u64, environment.as_ptr() as u64],
    );
    SAID[thread].store(answer, Ordering::SeqCst);
    exit(NO_PROGRAM)
}
/// All its rounds, first with `clone3` and then with `clone`.
extern "C" fn starts_programs(thread: u64) {
    let thread = thread as usize;
    for round in 0..2 * ROUNDS {
        SAID[thread].store(0, Ordering::SeqCst);
        let which = (round * THREADS + thread) as u64;
        MEET.at(round);
        let child = if round < ROUNDS {
            let asks = CloneArgs {
                flags: LENDS | CLONE_CLEAR_SIGHAND,
                ..CloneArgs::FORK
            };
            asks.does(becomes_another, which)
        } else {
            clone_does(LENDS | SIGCHLD, [0; 3], becomes_another, which)
        };
        let child = must(child);
        // Before anybody has waited for it.
        let said = SAID[thread].load(Ordering::SeqCst);
        let end = end_of(child);
        let (is_right, counts) = if has_a_program(round) {
            (said == 0 && end == (code(thread) as u32) << 8, &RAN)
        } else {
            (said == ENOENT && end == (NO_PROGRAM as u32) << 8, &HEARD)
        };
        let counts = if is_right { counts } else { &WRONG };
        counts.fetch_add(1, Ordering::SeqCst);
    }
}

fn main(start: Start) {
    if let &[a, b, c] = start.part {
        exit([a, b, c].iter().fold(0, |number, digit| {
            number * 10 + u64::from(digit.wrapping_sub(b'0'))
        }))
    }
    if !start.part.is_empty() {
        no_such_part()
    }
    PATH.store(start.path.as_ptr() as u64, Ordering::SeqCst);
    title(b"100 threads start a program at once, four times with clone3 and four times with clone");
    let threads =
        core::array::from_fn::<_, THREADS, _>(|which| Thread::new(starts_programs, which as u64));
    threads.into_iter().for_each(Thread::join);
    say(
        b"  so many ran and ended with the number of their thread ",
        RAN.load(Ordering::SeqCst) as i64,
    );
    say(
        b"  so many threads heard at once that there is no such program ",
        HEARD.load(Ordering::SeqCst) as i64,
    );
    say(
        b"  so many had another answer ",
        WRONG.load(Ordering::SeqCst) as i64,
    );
    say(
        b"  and there is no child left ",
        call(WAIT4, [u64::MAX, 0, 0]),
    );
}
