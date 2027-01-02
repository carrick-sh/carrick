#![no_std]
#![no_main]

//! Several pieces of memory at a place of a file: preadv(2) and pwritev(2), beside pread(2) and pwrite(2). And sync_file_range(2), which takes a place
//! too. `/a` is a tree in memory with room for 1 MiB.
//!
//! **What the pages don't say:** which mistake comes first. What something that has no places answers, and something that isn't open for that. What the
//! second half of the place does, for which a 64-bit program has no use. And how much is there after a piece that leads nowhere, or behind the limit
//! on a file's length.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const PWRITE64: u64 = number(18, 68);
const PREADV: u64 = number(295, 69);
const PWRITEV: u64 = number(296, 70);
const SYNC_FILE_RANGE: u64 = number(277, 84);
const EVENTFD2: u64 = number(290, 19);
const TIMERFD_CREATE: u64 = number(283, 85);
const EPOLL_CREATE1: u64 = number(291, 20);
const SIGNALFD4: u64 = number(289, 74);
const PIDFD_OPEN: u64 = 434;
const SOCKET: u64 = number(41, 198);
const O_APPEND: u64 = 0o2000;
const WITHOUT_A_WAIT: u64 = 0o4000;
const SET: u64 = 0;
const CUR: u64 = 1;
const RLIMIT_FSIZE: u64 = 1;
const SIGXFSZ: u64 = 25;
const SIG_IGN: u64 = 1;
const ONE: u64 = PAGE as u64;
const BELOW: u64 = -1i64 as u64;
const FARTHEST: u64 = i64::MAX as u64;
const FILE: &CStr = c"/a/f";

/// `struct iovec`: readv(2).
#[derive(Clone, Copy)]
#[repr(C)]
struct Piece {
    at: u64,
    len: u64,
}
/// The order of the arguments is the page's: the file, the list and how many, and the place. Its second half is 0.
fn at(call_nr: u64, file: u64, pieces: &[Piece], place: u64) -> i64 {
    let (list, many) = (pieces.as_ptr() as u64, pieces.len() as u64);
    call(call_nr, [file, list, many, place, 0])
}
fn piece(bytes: &mut [u8]) -> Piece {
    Piece {
        at: bytes.as_mut_ptr() as u64,
        len: bytes.len() as u64,
    }
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
/// A new file with these bytes, to read and to write.
#[track_caller]
fn with(bytes: &[u8]) -> u64 {
    let file = must(open(FILE, O_CREAT | O_TRUNC | O_RDWR));
    let all = call(
        PWRITE64,
        [file, bytes.as_ptr() as u64, bytes.len() as u64, 0],
    );
    must(all);
    file
}
fn place_in(file: u64) -> i64 {
    call(LSEEK, [file, 0, CUR])
}
/// How long it is, and its first bytes, each as its number, with a 0 for each that it doesn't have.
fn has(file: u64) {
    match Stat::opened(file) {
        Ok(stat) => say(b"    its size ", stat.size),
        Err(error) => stop(b"  fstat says ", error),
    }
    let mut bytes = [0u8; 8];
    must(call(PREAD64, [file, bytes.as_mut_ptr() as u64, 8, 0]));
    say(b"    its first bytes ", number_of(bytes));
}
/// The letters as one number: two digits for each, which is how far it's behind the letter before `a`.
fn number_of(bytes: [u8; 8]) -> i64 {
    let digits = |byte: u8| i64::from(byte.saturating_sub(b'a' - 1) % 100);
    bytes
        .iter()
        .fold(0, |number, byte| number * 100 + digits(*byte))
}

fn each_kind() {
    title(b"pread, preadv, pwrite, pwritev and sync_file_range of each kind:");
    close(with(b"abcdefgh"));
    let mut pipe = [0u32; 2];
    must(call(PIPE2, [pipe.as_mut_ptr() as u64, WITHOUT_A_WAIT]));
    let [reads_pipe, writes_pipe] = pipe.map(u64::from);
    let no_signal = 0u64;
    let opened = |path, how| must(open(path, how));
    for (words, file) in [
        (&b"  a file to read "[..], opened(FILE, 0)),
        (b"  a file to write ", opened(FILE, O_WRONLY)),
        (b"  O_PATH ", opened(FILE, O_PATH)),
        (b"  a folder ", opened(c"/a", O_DIRECTORY)),
        (b"  /dev/null to read ", opened(c"/dev/null", 0)),
        (b"  /dev/null to write ", opened(c"/dev/null", O_WRONLY)),
        (b"  a file of /proc to read ", opened(c"/proc/self/stat", 0)),
        (b"  the end of a pipe that reads ", reads_pipe),
        (b"  the end of a pipe that writes ", writes_pipe),
        (b"  an eventfd ", must(call(EVENTFD2, [1, WITHOUT_A_WAIT]))),
        (
            b"  a timerfd ",
            must(call(TIMERFD_CREATE, [1, WITHOUT_A_WAIT])),
        ),
        (
            b"  a signalfd ",
            must(call(
                SIGNALFD4,
                [BELOW, &raw const no_signal as u64, 8, WITHOUT_A_WAIT],
            )),
        ),
        (b"  an epoll set ", must(call(EPOLL_CREATE1, [0]))),
        (
            b"  a pidfd ",
            must(call(PIDFD_OPEN, [must(call(GETPID, [])), 0])),
        ),
        // Streams of IPv4.
        (b"  a socket ", must(call(SOCKET, [2, 1, 0]))),
    ] {
        title(words);
        let (mut bytes, mut others) = ([0u8; 4], *b"abcd");
        let ours = piece(&mut bytes);
        say(b"    pread ", call(PREAD64, [file, ours.at, ours.len, 0]));
        say(b"    preadv ", at(PREADV, file, &[ours], 0));
        let ours = piece(&mut others);
        say(b"    pwrite ", call(PWRITE64, [file, ours.at, ours.len, 0]));
        say(b"    pwritev ", at(PWRITEV, file, &[ours], 0));
        say(
            b"    sync_file_range ",
            call(SYNC_FILE_RANGE, [file, 0, 0, 0]),
        );
        close(file)
    }
}

fn what_comes_first() {
    title(b"what comes first:");
    let file = with(b"abcdefgh");
    let reads = must(open(FILE, 0));
    let writes = must(open(FILE, O_WRONLY));
    let mut pipe = [0u32; 2];
    must(call(PIPE2, [pipe.as_mut_ptr() as u64, WITHOUT_A_WAIT]));
    let [reads_pipe, writes_pipe] = pipe.map(u64::from);
    let mut bytes = *b"wxyz";
    let list = [piece(&mut bytes); 2];
    let good = list.as_ptr() as u64;
    let too_long = [
        Piece {
            at: list[0].at,
            len: BELOW,
        },
        list[0],
    ];
    let too_long = too_long.as_ptr() as u64;
    for (words, call_nr, other, in_pipe) in [
        (&b"  preadv"[..], PREADV, writes, reads_pipe),
        (b"  pwritev", PWRITEV, reads, writes_pipe),
    ] {
        title(words);
        for (words, [file, list, many, place]) in [
            (&b"    below 0 "[..], [file, good, 2, BELOW]),
            (b"    that, and no such file ", [NOBODY, good, 2, BELOW]),
            (b"    that, and a pipe ", [in_pipe, good, 2, BELOW]),
            (b"    no such file, and no list ", [NOBODY, NOWHERE, 2, 0]),
            (b"    a pipe, and no list ", [in_pipe, NOWHERE, 2, 0]),
            (
                b"    open for the other, and no list ",
                [other, NOWHERE, 2, 0],
            ),
            (b"    that, and too many ", [other, good, 1025, 0]),
            (b"    that, and none ", [other, good, 0, 0]),
            (b"    no list ", [file, NOWHERE, 2, 0]),
            (b"    that, and too many ", [file, NOWHERE, 1025, 0]),
            (b"    that, and none ", [file, NOWHERE, 0, 0]),
            (b"    less than none ", [file, good, BELOW, 0]),
            (b"    a piece that is too long ", [file, too_long, 2, 0]),
            (
                b"    that, at the last place ",
                [file, too_long, 2, FARTHEST],
            ),
            (b"    at the last place ", [file, good, 2, FARTHEST]),
            (
                b"    so that the last place is its end ",
                [file, good, 2, FARTHEST - 8],
            ),
        ] {
            // Linux takes that for a place behind every limit, or doesn't. Either way no byte is written, because the file would be too long.
            say(words, call(call_nr, [file, list, many, place, 0]))
        }
    }
    has(file);
    for file in [file, reads, writes, reads_pipe, writes_pipe] {
        close(file)
    }
}

fn pieces() {
    title(b"pieces:");
    let file = with(b"abcdefgh");
    must(call(LSEEK, [file, 3, SET]));
    let (mut one, mut two) = ([0u8; 8], [0u8; 8]);
    let none = Piece {
        at: NOWHERE,
        len: 0,
    };
    let bad = Piece {
        at: NOWHERE,
        len: 4,
    };
    let [first, second] = [piece(&mut one[..3]), piece(&mut two[..4])];
    say(
        b"  two, from 2 on ",
        at(PREADV, file, &[first, none, second], 2),
    );
    say(b"    the first has ", number_of(one));
    say(b"    the second has ", number_of(two));
    say(b"  from the end on ", at(PREADV, file, &[first], 8));
    say(b"  behind the end ", at(PREADV, file, &[first], 800));
    say(
        b"  the first leads nowhere ",
        at(PREADV, file, &[bad, first], 0),
    );
    say(
        b"  the second leads nowhere ",
        at(PREADV, file, &[first, bad], 0),
    );
    say(
        b"  that, behind the end ",
        at(PREADV, file, &[first, bad], 5),
    );
    say(b"  the place in the file is ", place_in(file));
    for (words, high) in [
        (&b"  a second half of 1 "[..], 1),
        (b"  a second half without a 0 ", BELOW),
    ] {
        let list = [first];
        let list = list.as_ptr() as u64;
        say(words, call(PREADV, [file, list, 1, 1, high]));
        say(b"    it has ", number_of(one));
    }
    title(b"  and to write");
    let (mut one, mut two) = (*b"klmnopqr", *b"stuvwxyz");
    let [first, second] = [piece(&mut one[..3]), piece(&mut two[..4])];
    say(
        b"  two, from 2 on ",
        at(PWRITEV, file, &[first, none, second], 2),
    );
    has(file);
    say(
        b"  the first leads nowhere ",
        at(PWRITEV, file, &[bad, first], 0),
    );
    say(
        b"  the second leads nowhere ",
        at(PWRITEV, file, &[first, bad], 0),
    );
    has(file);
    let list = [second];
    let list = list.as_ptr() as u64;
    say(
        b"  a second half without a 0 ",
        call(PWRITEV, [file, list, 1, 1, BELOW]),
    );
    has(file);
    say(b"  none at all ", at(PWRITEV, file, &[], 900));
    say(
        b"  none with a byte ",
        at(PWRITEV, file, &[none, none], 900),
    );
    has(file);
    say(b"  the place in the file is ", place_in(file));
    close(file);
    let file = must(open(FILE, O_RDWR | O_APPEND));
    say(b"  O_APPEND, and at 0 ", at(PWRITEV, file, &[first], 0));
    has(file);
    say(b"  the place in the file is ", place_in(file));
    close(file)
}

/// Behind 5,000 bytes a write is cut, and from there on it's SIGXFSZ, which nobody hears here.
fn a_limit() {
    title(b"with a limit of 5000 bytes on a file's length:");
    let ignored = [SIG_IGN, 0, 0, 0];
    must(call(
        RT_SIGACTION,
        [SIGXFSZ, &raw const ignored as u64, 0, 8],
    ));
    let limit = [5000u64, 5000];
    must(call(
        PRLIMIT64,
        [0, RLIMIT_FSIZE, &raw const limit as u64, 0],
    ));
    let file = with(b"");
    let (mut one, mut two) = (*b"klmnopqr", *b"stuvwxyz");
    let list = [piece(&mut one), piece(&mut two)];
    say(b"  two pieces over it ", at(PWRITEV, file, &list, 4990));
    say(b"  behind it ", at(PWRITEV, file, &list, 5000));
    say(b"  none at all behind it ", at(PWRITEV, file, &[], 5001));
    close(file)
}

fn ranges() {
    title(b"sync_file_range:");
    let file = with(b"abcdefgh");
    let mut pipe = [0u32; 2];
    must(call(PIPE2, [pipe.as_mut_ptr() as u64, 0]));
    let [reads_pipe, writes_pipe] = pipe.map(u64::from);
    // The order of the arguments is the page's: the file, from where, how much, and how.
    for (words, args) in [
        (&b"  all three "[..], [file, 0, ONE, 7]),
        (b"  a flag that nobody knows ", [file, 0, ONE, 8]),
        (b"  that, and no such file ", [NOBODY, 0, ONE, 8]),
        (b"  that, and a pipe ", [reads_pipe, 0, ONE, 8]),
        (b"  below 0, and no such file ", [NOBODY, BELOW, ONE, 0]),
        (b"  below 0, and a pipe ", [reads_pipe, BELOW, ONE, 0]),
        (b"  less than none, and a pipe ", [reads_pipe, 0, BELOW, 0]),
        (b"  as far as the last place ", [file, 0, FARTHEST, 0]),
        (b"  one more ", [file, 1, FARTHEST, 0]),
        (b"  a flag in the upper half ", [file, 0, ONE, HIGH]),
    ] {
        say(words, call(SYNC_FILE_RANGE, args))
    }
    for file in [file, reads_pipe, writes_pipe] {
        close(file)
    }
}

pub fn main(_: Start) {
    each_kind();
    what_comes_first();
    pieces();
    a_limit();
    ranges();
    exit(0)
}
