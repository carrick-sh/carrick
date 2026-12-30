#![no_std]
#![no_main]

//! What a parent still hears of a child's stop once the child has been killed: wait(2), and the page doesn't say.
//!
//! Each time the child has been killed and has ended before the parent asks. So it asks for a stop, for going on, and for the end, one after the
//! other. By then nobody else changes anything.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 1 << 24;
const P_PID: u64 = 1;

/// Waits until this has happened to that child. `WNOWAIT` leaves the news for the next wait.
#[track_caller]
fn once(child: u64, has: u64) {
    must(call(WAITID, [P_PID, child, 0, has]));
}
/// A wait that doesn't sleep.
#[track_caller]
fn hears(words: &[u8], child: u64, options: u64) {
    // `si_code` is the third number, and `si_status` the seventh: sigaction(2).
    let mut info = [0u32; 32];
    let args = [P_PID, child, info.as_mut_ptr() as u64, options | WNOHANG];
    say(words, call(WAITID, args));
    if info[2] != 0 {
        say(b"      its code ", info[2].into());
        say(b"      and what goes with it ", info[6].into());
    }
}
#[track_caller]
fn sends(child: u64, signals: &[u64]) {
    for &signal in signals {
        must(call(KILL, [child, signal]));
    }
}

fn main(_: Start) {
    for (words, is_asked, goes_on, behind) in [
        (
            &b"it stopped, and nobody asked before it was killed"[..],
            false,
            false,
            &[SIGKILL][..],
        ),
        (
            b"it stopped and went on, and nobody asked for either",
            false,
            true,
            &[SIGKILL],
        ),
        (
            b"its parent asked for the stop, and not for its going on",
            true,
            true,
            &[SIGKILL],
        ),
        (
            b"it still stood, and SIGCONT came right behind the kill",
            false,
            false,
            &[SIGKILL, SIGCONT],
        ),
        (
            b"the same, and its parent had asked for the stop",
            true,
            false,
            &[SIGKILL, SIGCONT],
        ),
    ] {
        title(words);
        let child = fork();
        if child == 0 {
            loop {
                let long = [1000u64, 0];
                call(NANOSLEEP, [long.as_ptr() as u64]);
            }
        }
        sends(child, &[SIGSTOP]);
        once(child, WSTOPPED | if is_asked { 0 } else { WNOWAIT });
        if goes_on {
            sends(child, &[SIGCONT]);
            once(child, WCONTINUED | WNOWAIT);
        }
        sends(child, behind);
        once(child, WEXITED | WNOWAIT);
        hears(b"  a wait for a stop ", child, WSTOPPED);
        hears(b"  one for going on ", child, WCONTINUED);
        hears(
            b"  one for all three ",
            child,
            WSTOPPED | WCONTINUED | WEXITED,
        );
        hears(b"  once more ", child, WSTOPPED | WCONTINUED | WEXITED);
    }
}
