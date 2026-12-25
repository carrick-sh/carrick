#![no_std]
#![no_main]

//! What openat(2) says if two things are wrong at once. The page has the errors, and no order. This asks for the order of one of them,
//! EMFILE, for which no file has to be there.
//!
//! **Two versions of Linux differ.** 6.12 reads the path before it looks for a number, and 7.0 after that. So this asks `uname` which
//! one it is, and says whether the answer is that version's. Nobody has asked those in between.

mod shared;
use shared::*;

const UNAME: u64 = number(63, 160);
const RLIMIT_NOFILE: u64 = 7;
const FROM_HERE: u64 = -100i64 as u64;
/// No descriptor has it.
const NOT_OPEN: u64 = 99;
/// A new folder, which only `mkdir` makes: O_CREAT and O_DIRECTORY.
const CONTRADICTS: u64 = if cfg!(target_arch = "x86_64") {
    0o200_100
} else {
    0o40_100
};
const EFAULT: i64 = -14;
const EMFILE: i64 = -24;
const ENAMETOOLONG: i64 = -36;
const ENOENT: i64 = -2;

/// Nobody has the first name. `/nothing` would be a program of the ladder.
const ABSENT: &[u8] = b"/absent/file\0";
/// One more than a path can have, and its zero isn't there yet.
static TOO_LONG: [u8; PAGE] = [b'x'; PAGE];

fn open(from: u64, path: u64, flags: u64) -> i64 {
    call(OPENAT, [from, path, flags])
}
/// The first number of the release.
fn version() -> u64 {
    /// `struct utsname` has six texts. The third is the release.
    const TEXT: usize = 65;
    let mut name = [0u8; 6 * TEXT];
    must(call(UNAME, [name.as_mut_ptr() as u64]));
    let digits = name[2 * TEXT..].iter().take_while(|c| c.is_ascii_digit());
    digits.fold(0, |all, c| all * 10 + u64::from(c - b'0'))
}
/// Paths that are wrong before anybody looks for a file, each with what that is.
fn texts() -> [(&'static [u8], u64, i64); 3] {
    [
        (b"  an address with nothing at it ", NOWHERE, EFAULT),
        (b"  an empty path ", b"\0".as_ptr() as u64, ENOENT),
        (
            b"  a path that is too long ",
            TOO_LONG.as_ptr() as u64,
            ENAMETOOLONG,
        ),
    ]
}
fn others() {
    let absent = ABSENT.as_ptr() as u64;
    say(b"  flags ", open(FROM_HERE, absent, CONTRADICTS));
    say(
        b"  flags, and the path ",
        open(FROM_HERE, NOWHERE, CONTRADICTS),
    );
    say(b"  nothing there ", open(FROM_HERE, absent, 0));
    // Without its slash.
    say(b"  no such beginning ", open(NOT_OPEN, absent + 1, 0));
}

fn main(_: Start) {
    title(b"there is a number");
    for (words, path, _) in texts() {
        say(words, open(FROM_HERE, path, 0))
    }
    others();

    let mut limits = [0u64; 2];
    let old = limits.as_mut_ptr() as u64;
    must(call(PRLIMIT64, [0, RLIMIT_NOFILE, 0, old]));
    let free = must(call(DUP, [1]));
    must(call(CLOSE, [free]));
    let fewer = [free, limits[1]];
    must(call(PRLIMIT64, [0, RLIMIT_NOFILE, fewer.as_ptr() as u64]));
    title(b"there is none");
    say(b"  another descriptor ", call(DUP, [1]));
    others();
    title(
        b"there is none, and the path is wrong: 1 if the answer is what this version of Linux says",
    );
    let number_first = version() >= 7;
    for (words, path, why) in texts() {
        let answer = open(FROM_HERE, path, 0);
        let want = if number_first { EMFILE } else { why };
        say(words, if answer == want { 1 } else { answer })
    }

    must(call(PRLIMIT64, [0, RLIMIT_NOFILE, old]));
    title(b"there is one again");
    say(
        b"  nothing there ",
        open(FROM_HERE, ABSENT.as_ptr() as u64, 0),
    );
}
