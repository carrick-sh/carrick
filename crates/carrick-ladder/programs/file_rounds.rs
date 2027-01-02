#![no_std]
#![no_main]

//! How long does a program take that works with files? `against-docker` times it. Its argument is one text, such as `1000 small`: so many rounds,
//! and what a round is. All of it happens in `/tmp`, a tree in memory:
//!
//! - `small`: a folder is made, and a hundred files in it with 1 KiB each. The folder is listed, and then all of it is removed.
//! - `large`: 64 MiB are written to a file in pieces of 64 KiB, and read again. Then the file is cut to nothing.
//!
//! It says how many rounds there were, and how much it has found again. It never says how long anything took.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const FTRUNCATE: u64 = number(77, 46);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const AT_REMOVEDIR: u64 = 0x200;

const FILES: usize = 100;
const SMALL: u64 = 1 << 10;
const PIECE: usize = 64 << 10;
const PIECES: u64 = 1024;
static mut BYTES: [u8; PIECE] = [0; PIECE];

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
/// The call has done all of it.
#[track_caller]
fn all(want: u64, answer: i64) {
    if answer != want as i64 {
        stop(b"  this call should have done more: ", answer)
    }
}
/// The path of each of the files, with its zero.
fn path(n: usize) -> [u8; 14] {
    let mut path = *b"/tmp/some/f00\0";
    path[11] += (n / 10) as u8;
    path[12] += (n % 10) as u8;
    path
}
/// How many names a list has.
fn names(folder: u64) -> u64 {
    let mut list = Memory([0u8; 4096]);
    let mut names = 0;
    loop {
        let to = list.0.as_mut_ptr() as u64;
        let len = must(call(GETDENTS64, [folder, to, 4096])) as usize;
        if len == 0 {
            return names;
        }
        let mut place = 0;
        while place < len {
            // getdents(2): a name's record says at its bytes 16 and 17 how long it is.
            place += usize::from(list.0[place + 16]) | usize::from(list.0[place + 17]) << 8;
            names += 1
        }
    }
}
/// Gives back how many names there were.
fn small() -> u64 {
    let folder = c"/tmp/some";
    must(call(MKDIRAT, [AT_FDCWD, at(folder), 0o755]));
    for n in 0..FILES {
        let path = path(n);
        let flags = O_WRONLY | O_CREAT | O_EXCL;
        let file = must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, flags, 0o644]));
        all(SMALL, call(WRITE, [file, &raw const BYTES as u64, SMALL]));
        must(call(CLOSE, [file]));
    }
    let list = must(open(folder, O_DIRECTORY));
    let names = names(list);
    must(call(CLOSE, [list]));
    for n in 0..FILES {
        must(call(UNLINKAT, [AT_FDCWD, path(n).as_ptr() as u64, 0]));
    }
    must(call(UNLINKAT, [AT_FDCWD, at(folder), AT_REMOVEDIR]));
    names
}
/// Gives back how many pieces came back as they were written.
fn large(file: u64) -> u64 {
    let (bytes, len) = (&raw mut BYTES, PIECE as u64);
    must(call(LSEEK, [file, 0, 0]));
    for n in 0..PIECES {
        // SAFETY: it's this program's own, and it has one thread.
        unsafe { bytes.cast::<u64>().write_volatile(n) }
        all(len, call(WRITE, [file, bytes as u64, len]))
    }
    must(call(LSEEK, [file, 0, 0]));
    let mut right = 0;
    for n in 0..PIECES {
        all(len, call(READ, [file, bytes as u64, len]));
        // SAFETY: as above.
        right += u64::from(unsafe { bytes.cast::<u64>().read_volatile() } == n)
    }
    must(call(FTRUNCATE, [file, 0]));
    right
}

pub fn main(start: Start) {
    let mut words = start.part.split(|byte| *byte == b' ');
    let rounds = words.next().unwrap_or(b"").iter();
    let rounds = rounds.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'));
    let found: u64 = match words.next() {
        Some(b"small") => (0..rounds).map(|_| small()).sum(),
        Some(b"large") => {
            let file = must(open(c"/tmp/large", O_RDWR | O_CREAT | O_EXCL));
            (0..rounds).map(|_| large(file)).sum()
        }
        _ => no_such_part(),
    };
    say(b"rounds: ", rounds as i64);
    say(b"what it has found again: ", found as i64)
}
