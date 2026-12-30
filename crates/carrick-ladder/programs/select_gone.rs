#![no_std]
#![no_main]

//! select(2) and numbers that aren't there any more. The page calls it unspecified what happens if another thread closes one while a `select`
//! waits for it. And a number that was opened with `O_PATH` is there, but nobody can read or write it.
//!
//! `/proc` says whether a thread sleeps, so nobody guesses that.

use core::ptr::addr_of_mut;

mod shared;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_in_call::*;

const PSELECT6: u64 = number(270, 72);
const DUP3: u64 = number(292, 24);
const O_PATH: u64 = 0o10000000;
const AT_FDCWD: u64 = -100i64 as u64;
/// Every descriptor here is below 64.
const BELOW: u64 = 64;

/// To read, to write, and special.
static mut SETS: [u64; 3] = [0; 3];
#[track_caller]
fn selects(sets: [u64; 3], time: u64) -> InCall {
    InCall::new(PSELECT6, args(sets, time))
}
fn args(sets: [u64; 3], time: u64) -> [u64; 5] {
    let at = addr_of_mut!(SETS);
    // SAFETY: no thread looks at them now.
    unsafe { at.write(sets) };
    let [read, write, special] = [0, 8, 16].map(|behind| at as u64 + behind);
    [BELOW, read, write, special, time]
}
#[track_caller]
fn say_sets(answer: i64, all: [(&[u8], u64); 2]) {
    say(b"  select says ", answer);
    // SAFETY: no thread writes there now.
    let sets = unsafe { addr_of_mut!(SETS).read() };
    for (words, descriptor) in all {
        title(words);
        for (words, set) in [
            &b"      to read "[..],
            b"      to write ",
            b"      special ",
        ]
        .into_iter()
        .zip(sets)
        {
            say(words, (set >> descriptor & 1) as i64);
        }
    }
}
fn bits(all: [u64; 2]) -> u64 {
    all.into_iter().fold(0, |set, one| set | 1 << one)
}

fn main(_: Start) {
    let (goes, writes_there) = Pipe::ends();
    let (stays, writes) = Pipe::ends();
    let (one, other) = (goes.descriptor(), stays.descriptor());
    let both = bits([one, other]);
    // Its file stays open.
    let again = must(call(DUP, [one]));
    let which = [
        (&b"    the closed one"[..], one),
        (b"    the other one", other),
    ];
    title(b"a thread waits in select, and another one closes a number of its first and last set");
    let thread = selects([both, 0, both], 0);
    goes.close();
    say(b"  it waits still ", thread.waits().into());
    writes.give(1);
    say_sets(thread.answer(), which);
    must(stays.read_to(&mut 0));
    title(b"the same, and then the closed one has something to read");
    must(call(DUP3, [again, one, 0]));
    let thread = selects([both, 0, both], 0);
    must(call(CLOSE, [one]));
    say(b"  it waits still ", thread.waits().into());
    writes_there.give(1);
    say_sets(thread.answer(), which);
    title(b"it was closed before");
    let answer = call(PSELECT6, args([both, 0, both], 0));
    say_sets(answer, which);
    title(b"one that is open with O_PATH, and nothing else is ready");
    let path = must(call(OPENAT, [AT_FDCWD, c"/".as_ptr() as u64, O_PATH]));
    let both = bits([path, other]);
    let answer = call(PSELECT6, args([both; 3], 0));
    let which = [(&b"    it"[..], path), (b"    the other one", other)];
    say_sets(answer, which);
}
