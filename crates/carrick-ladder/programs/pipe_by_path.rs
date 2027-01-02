#![no_std]
#![no_main]

//! What other calls say to an open pipe with a name, and who keeps its bytes: fifo(7). `named_pipes` asks who waits for whom.
//!
//! **What the pages don't say:** whether somebody who still waits in `open` keeps the bytes of those who have gone. What access 3 and
//! `O_DIRECT` say there. And whether `/proc/self/fd` leads to the same pipe, also to one that never had a name, as a shell does it for `<(...)`.
//!
//! Each call is for a file of its own folder, in a tree in memory. One thread waits in an `open`, and `/proc` says that it sleeps.

mod shared;
mod shared_files;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use core::ffi::CStr;
use shared::*;
use shared_files::*;
use shared_in_call::InCall;
use shared_signals::*;

const MKNODAT: u64 = number(259, 33);
const UNLINKAT: u64 = number(263, 35);
const PWRITE64: u64 = number(18, 68);
const FTRUNCATE: u64 = number(77, 46);
const FSYNC: u64 = number(74, 82);
const FDATASYNC: u64 = number(75, 83);
const FADVISE64: u64 = number(221, 223);
const GETDENTS64: u64 = number(217, 61);
const FCHDIR: u64 = number(81, 50);
const FCHMOD: u64 = number(91, 52);
const IOCTL: u64 = number(16, 29);
const PIPE2: u64 = number(293, 59);
const A_PIPE: u64 = 0o010644;
const O_RDONLY: u64 = 0;
const NEITHER: u64 = 3;
const AT_ONCE: u64 = O_NONBLOCK;
/// Not the same number on both CPUs: open(2).
const O_APPEND: u64 = 0o2000;
const O_DIRECT: u64 = number(0o40000, 0o200000);
const F_GETFL: u64 = 3;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;
const FIONREAD: u64 = 0x541b;
const SIGPIPE: u64 = 13;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn makes_a_pipe(name: &CStr) {
    must(call(MKNODAT, [AT_FDCWD, at(name), A_PIPE, 0]));
}
fn unlinks(name: &CStr) {
    must(call(UNLINKAT, [AT_FDCWD, at(name), 0]));
}
#[track_caller]
fn opened(name: &CStr, how: u64) -> u64 {
    must(open(name, how))
}
fn closes(file: u64) {
    must(call(CLOSE, [file]));
}
fn reads(file: u64) -> i64 {
    let mut to = [0u8; 16];
    call(READ, [file, to.as_mut_ptr() as u64, 16])
}
fn writes(file: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [file, bytes.as_ptr() as u64, bytes.len() as u64])
}
/// Its path by the number of a descriptor, which has one digit.
fn by_number(file: u64) -> [u8; 16] {
    let mut path = *b"/proc/self/fd/0\0";
    if file > 9 {
        stop(b"  a number with one digit, and not ", file as i64)
    }
    path[14] += file as u8;
    path
}
fn open_by_number(file: u64, flags: u64) -> i64 {
    let path = by_number(file);
    open(CStr::from_bytes_with_nul(&path).unwrap_or(c""), flags)
}

fn other_flags() {
    title(b"how it can be opened:");
    makes_a_pipe(c"pipe");
    let ways = [
        (&b"  access 3 "[..], NEITHER),
        (b"  access 3, and it mustn't wait ", NEITHER | AT_ONCE),
        (b"  O_DIRECT to read ", O_DIRECT | AT_ONCE),
        (b"  O_DIRECT for both ends ", O_DIRECT | O_RDWR),
        (b"  O_DIRECTORY ", O_DIRECTORY | AT_ONCE),
        (b"  O_TRUNC for both ends ", O_TRUNC | O_RDWR),
        (b"  O_CREAT for both ends ", O_CREAT | O_RDWR),
    ];
    for (words, how) in ways {
        say(words, opens(open(c"pipe", how)))
    }
    let both = opened(c"pipe", O_RDWR | O_APPEND | AT_ONCE);
    // `O_LARGEFILE` has another number on each CPU, and nobody has asked for it.
    let plain = (O_RDWR | O_APPEND | AT_ONCE) as i64;
    let flags = call(FCNTL, [both, F_GETFL]);
    say(b"  F_GETFL says what it was given ", flags & 0o6003);
    say(b"  and that is ", plain);
    closes(both)
}
fn other_calls() {
    title(b"both ends are open, and three bytes are in it:");
    let both = opened(c"pipe", O_RDWR | AT_ONCE);
    is(writes(both, b"abc"), 3);
    let Ok(stat) = Stat::opened(both) else {
        stop(b"  no fstat ", 0)
    };
    say(b"  fstat: its kind and rights ", stat.mode as i64);
    say(b"  its length ", stat.size);
    let mut room = [0u8; 64];
    let to = room.as_mut_ptr() as u64;
    let mut many = 0i32;
    say(
        b"  FIONREAD ",
        call(IOCTL, [both, FIONREAD, &raw mut many as u64]),
    );
    say(b"  so many ", many.into());
    say(b"  F_GETPIPE_SZ ", call(FCNTL, [both, F_GETPIPE_SZ]));
    say(b"  F_SETPIPE_SZ ", call(FCNTL, [both, F_SETPIPE_SZ, 4096]));
    say(b"  lseek ", call(LSEEK, [both, 0, 0]));
    say(b"  pread ", call(PREAD64, [both, to, 1, 0]));
    say(b"  pwrite ", call(PWRITE64, [both, to, 1, 0]));
    say(b"  ftruncate ", call(FTRUNCATE, [both, 0]));
    say(b"  fsync ", call(FSYNC, [both]));
    say(b"  fdatasync ", call(FDATASYNC, [both]));
    say(b"  fadvise ", call(FADVISE64, [both, 0, 0, 0]));
    say(b"  mmap ", call(MMAP, [0, PAGE as u64, 1, 1, both, 0]));
    say(b"  getdents ", call(GETDENTS64, [both, to, 64]));
    say(b"  fchdir ", call(FCHDIR, [both]));
    say(b"  fchmod ", call(FCHMOD, [both, 0o600]));
    say(b"  the bytes are there ", reads(both));
    closes(both)
}
fn who_keeps_the_bytes() {
    title(b"three bytes are in it, the last one who has it open closes it, and somebody still waits in open:");
    let reader = opened(c"pipe", O_RDONLY | AT_ONCE);
    let writer = opened(c"pipe", O_WRONLY);
    is(writes(writer, b"old"), 3);
    closes(reader);
    let waits = InCall::new(OPENAT, [AT_FDCWD, at(c"pipe"), O_WRONLY]);
    closes(writer);
    say(b"  it waits on ", waits.waits().into());
    let reader = opened(c"pipe", O_RDONLY | AT_ONCE);
    let writer = must(waits.answer());
    say(b"  a new reader reads ", reads(reader));
    closes(writer);
    say(b"  and then ", reads(reader));
    closes(reader)
}
fn by_its_number() {
    title(b"by the number of a descriptor, in /proc/self/fd:");
    let reader = opened(c"pipe", O_RDONLY | AT_ONCE);
    unlinks(c"pipe");
    say(b"  its name goes, and it's opened to write ", {
        let writer = open_by_number(reader, O_WRONLY | AT_ONCE);
        let answer = (writer >= 0).into();
        if writer >= 0 {
            is(writes(writer as u64, b"hi"), 2);
            closes(writer as u64)
        }
        answer
    });
    say(b"  whoever had it open reads ", reads(reader));
    closes(reader);

    title(b"a pipe that never had a name:");
    let mut ends = [0u32; 2];
    must(call(PIPE2, [&raw mut ends as u64, 0]));
    let [reader, writer] = ends.map(u64::from);
    let another = open_by_number(writer, O_WRONLY);
    say(b"  one more end to write ", (another >= 0).into());
    closes(writer);
    is(writes(must(another), b"new"), 3);
    let second = open_by_number(reader, O_RDONLY);
    say(b"  one more end to read ", (second >= 0).into());
    say(b"  it reads ", reads(must(second)));
    closes(must(another));
    say(b"  and hears of the end ", reads(reader));
    say(b"  nobody has an end to write, and one comes ", {
        opens(open_by_number(reader, O_WRONLY | AT_ONCE))
    });
    closes(reader);
    closes(must(second))
}

pub fn main(start: Start) {
    must(call(CHDIR, [at(c"/a")]));
    Action::plain(IGNORE).set(SIGPIPE);
    match start.part {
        b"" => {
            other_flags();
            other_calls();
            who_keeps_the_bytes();
        }
        b"by-number" => {
            makes_a_pipe(c"pipe");
            by_its_number();
        }
        _ => no_such_part(),
    }
}
