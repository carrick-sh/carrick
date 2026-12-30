#![no_std]
#![no_main]

//! signalfd(2) with a descriptor that is none of its own. The page says that this is EINVAL, and EBADF for one that isn't open. It doesn't say
//! which of them a file is that was opened with `O_PATH`, nor which mistake wins there.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// Where this process is.
const AT_FDCWD: u64 = -100i64 as u64;
/// Only the place of a file, and not what is in it.
const O_PATH: u64 = 0o10_000_000;
/// No file has this number.
const MISSING: u64 = 99;
const WRONG: u64 = 1;

const ROOT: &[u8] = b"/\0";
const DEVICE: &[u8] = b"/dev/null\0";

#[track_caller]
fn open(path: &[u8], flags: u64) -> u64 {
    must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, flags]))
}

fn main(_: Start) {
    let two = only(SIGUSR1) | only(SIGUSR2);
    let set = &raw const two as u64;
    title(b"another set for what is no signalfd");
    let place = open(ROOT, O_PATH);
    for (words, descriptor) in [
        (&b"  not open "[..], MISSING),
        (b"  a folder ", open(ROOT, 0)),
        (b"  its place ", place),
        (b"  a device ", open(DEVICE, 0)),
        (b"  its place ", open(DEVICE, O_PATH)),
    ] {
        say(words, call(SIGNALFD4, [descriptor, set, SET_LEN, 0]));
    }
    title(b"a place, and another mistake");
    for (words, set, len, flags) in [
        (&b"  a wrong flag "[..], set, SET_LEN, WRONG),
        (b"  length 4 ", set, 4, 0),
        (b"  nowhere ", NOWHERE, SET_LEN, 0),
    ] {
        say(words, call(SIGNALFD4, [place, set, len, flags]));
    }
}
