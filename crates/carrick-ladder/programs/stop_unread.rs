#![no_std]
#![no_main]

//! Whether a parent can still hear that its child has stopped, or goes on, between the signal that ends the child and its end: wait(2), and the page
//! doesn't say.
//!
//! Nobody asks for the news before that signal. All are on one CPU, so the child gets far only if its parent sleeps, and it doesn't. An answer that
//! says "nothing yet" or tells of the end is right each time, so only the old news is counted. The same without such a signal says that it was there.

mod shared;
mod shared_cpus;
mod shared_signals;
use shared::*;
use shared_cpus::*;
use shared_signals::*;

const WSTOPPED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 1 << 24;
const P_PID: u64 = 1;
/// `si_code` in SIGCHLD and `waitid`: sigaction(2).
const CLD_STOPPED: u32 = 5;
const CLD_CONTINUED: u32 = 6;
const ROUNDS: usize = 20;

struct Row {
    words: &'static [u8],
    goes_on: bool,
    behind: &'static [u64],
}
const ROWS: [Row; 7] = [
    Row {
        words: b"it has stopped",
        goes_on: false,
        behind: &[],
    },
    Row {
        words: b"it has stopped, and is killed",
        goes_on: false,
        behind: &[SIGKILL],
    },
    Row {
        words: b"it has stopped, is killed, and gets SIGCONT",
        goes_on: false,
        behind: &[SIGKILL, SIGCONT],
    },
    Row {
        words: b"it has stopped, and SIGTERM waits as long as it stands",
        goes_on: false,
        behind: &[SIGTERM],
    },
    Row {
        words: b"it goes on",
        goes_on: true,
        behind: &[],
    },
    Row {
        words: b"it goes on, and is killed",
        goes_on: true,
        behind: &[SIGKILL],
    },
    Row {
        words: b"it goes on, and SIGTERM ends it",
        goes_on: true,
        behind: &[SIGTERM],
    },
];

/// Waits until this has happened to that child, and leaves the news for the next wait.
#[track_caller]
fn once(child: u64, has: u64) {
    must(call(WAITID, [P_PID, child, 0, has | WNOWAIT]));
}
/// Whether a wait that doesn't sleep tells of a stop, or of going on. It leaves that.
fn hears(child: u64, options: u64) -> bool {
    // `si_code` is the third number.
    let mut info = [0u32; 32];
    let at = info.as_mut_ptr() as u64;
    let how = options | WNOHANG | WNOWAIT;
    let answer = call(WAITID, [P_PID, child, at, how]);
    answer == 0 && [CLD_STOPPED, CLD_CONTINUED].contains(&info[2])
}
fn main(_: Start) {
    const ASKS: [(&[u8], u64); 3] = [
        (b"  a wait for a stop hears old news ", WSTOPPED),
        (b"  one for going on ", WCONTINUED),
        (b"  one for both ", WSTOPPED | WCONTINUED),
    ];
    takes_cpu(0);
    title(b"so many times each");
    say(b"  ", ROUNDS as i64);
    for row in &ROWS {
        title(row.words);
        let mut heard = [0i64; 3];
        for _ in 0..ROUNDS {
            let child = fork();
            if child == 0 {
                loop {
                    let long = [1000u64, 0];
                    call(NANOSLEEP, [long.as_ptr() as u64]);
                }
            }
            must(call(KILL, [child, SIGSTOP]));
            once(child, WSTOPPED);
            if row.goes_on {
                must(call(KILL, [child, SIGCONT]));
                once(child, WCONTINUED)
            }
            for &signal in row.behind {
                must(call(KILL, [child, signal]));
            }
            for ((_, options), heard) in ASKS.iter().zip(&mut heard) {
                *heard += i64::from(hears(child, *options))
            }
            must(call(KILL, [child, SIGKILL]));
            must(call(WAIT4, [child]));
        }
        for ((words, _), heard) in ASKS.iter().zip(heard) {
            say(words, heard)
        }
    }
}
