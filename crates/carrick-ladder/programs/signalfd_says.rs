#![no_std]
#![no_main]

//! signalfd(2): what somebody reads there of a signal that a program has told something with, and what a handler does to a `read` that sleeps.
//! The page has a name for each field, and doesn't say which of them are filled in for which code.
//!
//! - `signalfd_says` tells each byte another number, and says which words come with them.
//! - `signalfd_says sleeps` lets a handler run while a `read` sleeps.

mod shared;
mod shared_proc;
mod shared_signals;
mod shared_sleeper;
use shared::*;
use shared_signals::*;
use shared_sleeper::*;

const SIGILL: u64 = 4;
const SIGTRAP: u64 = 5;
const SIGBUS: u64 = 7;
const SIGFPE: u64 = 8;
const SIGSYS: u64 = 31;
const SA_RESTART: u64 = 0x1000_0000;

const WORDS: usize = 32;
/// Signal, error and code are in the first three words of both.
const HEAD: usize = 3;
type Words = [u32; WORDS];

/// `siginfo_t` with this code. The 32 bytes behind its first 16 are 0x10, 0x11 and so on, and the others are 0.
fn told(code: i32) -> Words {
    let mut words = [0; WORDS];
    words[1] = 77;
    words[2] = code as u32;
    for at in 4..12 {
        let first = 0x10 + 4 * (at as u32 - 4);
        words[at] = u32::from_ne_bytes([0, 1, 2, 3].map(|n| (first + n) as u8))
    }
    words
}
/// What a signalfd says of this signal with this code. Nothing, if nobody may tell that.
fn read_back(one: u64, me: u64, signal: u64, code: i32) -> Option<Words> {
    let told = told(code);
    let answer = call(RT_SIGQUEUEINFO, [me, signal, told.as_ptr() as u64]);
    if answer < 0 {
        return None;
    }
    let mut words = [0; WORDS];
    let len = size_of::<Words>() as u64;
    let answer = must(call(READ, [one, words.as_mut_ptr() as u64, len]));
    if answer != len {
        stop(b"a read gives another length: ", answer as i64)
    }
    if words[..HEAD] != [signal as u32, 77, code as u32] {
        stop(
            b"another signal, error or code comes for the code ",
            code.into(),
        )
    }
    Some(words)
}
/// One group of lines for each stretch of codes with the same words, for each signal.
fn says() {
    let me = must(call(GETPID, []));
    let one = must(signalfd(NEW, EVERY_ONE, O_NONBLOCK));
    // A signal that has come by itself, such as SIGCHLD, would be in the way. There is no child.
    for signal in [
        SIGUSR1, SIGCHLD, SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS, 40,
    ] {
        say(b"signal ", signal as i64);
        let mut last = None;
        let codes = (-9..=17).chain([-60, 128]);
        for code in codes {
            let words = read_back(one, me, signal, code);
            let behind = words.map(|words| {
                let mut behind = words;
                behind[..HEAD].fill(0);
                behind
            });
            if last == Some(behind) {
                continue;
            }
            last = Some(behind);
            say(b"  from the code on ", code.into());
            let Some(behind) = behind else {
                say(b"    nobody may tell it: ", 0);
                continue;
            };
            for (at, word) in behind.iter().enumerate().filter(|(_, word)| **word != 0) {
                say(b"    at the byte ", 4 * at as i64);
                say(b"      ", (*word).into())
            }
        }
    }
}
fn sleeps() {
    for (words, flags) in [
        (&b"a handler without SA_RESTART"[..], 0),
        (b"a handler with SA_RESTART", SA_RESTART),
    ] {
        title(words);
        Action::heard(flags).set(SIGUSR2);
        let before = how_many();
        let one = must(signalfd(NEW, only(SIGUSR1), 0));
        let task = Task::new(next, one);
        // The sleeper has this set from its maker.
        block_only(!only(SIGUSR2));
        let sleeper = Sleeper::new(&task, READ);
        block_only(EVERY_ONE);
        must(call(TKILL, [sleeper.id(), SIGUSR2]));
        until(|| how_many() > before);
        sleeper.sleeps_or_is_done();
        send(SIGUSR1);
        say(b"  read ", sleeper.ends());
        must(call(CLOSE, [one]));
        takes_all()
    }
}
fn main(start: Start) {
    block_only(EVERY_ONE);
    match start.part {
        b"" => says(),
        b"sleeps" => sleeps(),
        _ => no_such_part(),
    }
}
