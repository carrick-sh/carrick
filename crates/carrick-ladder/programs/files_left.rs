#![no_std]
#![no_main]

//! Files come and go in rounds, and the tree that they were in says the same as before: statfs(2). `/a` is a tree in memory.
//!
//! `files_left KIND ROUNDS`, or all kinds with twenty rounds each:
//!
//! - `names`: a folder is made, and in it a file of two pages, a second name for it, which gets another one, and a link. The folder is listed, the
//!   file is cut, and the second name leaves the folder. Then all of it is removed, and the folder too.
//! - `nameless`: a file of `O_TMPFILE` and one of memfd_create(2). Each has two pages, and a mapping is the last to let go of it.
//! - `killed`: a child has removed a file that it still has open and mapped, and then it is killed.
//!
//! With a kind it stays as soon as it has said so, until somebody has read all of its other output: so whoever started it can look at what the
//! kernel still has.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const KILL: u64 = number(62, 129);
const FTRUNCATE: u64 = number(77, 46);
const PWRITE64: u64 = number(18, 68);
const STATFS: u64 = number(137, 43);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const RENAMEAT2: u64 = number(316, 276);
const MEMFD_CREATE: u64 = number(319, 279);
const AT_REMOVEDIR: u64 = 0x200;
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
const READ_WRITE: u64 = 3;
const PRIVATE: u64 = 2;
const SIGKILL: u64 = 9;
const P: u64 = PAGE as u64;

const KINDS: [(&[u8], fn()); 3] = [
    (b"names", names),
    (b"nameless", nameless),
    (b"killed", killed),
];

static BYTES: [u8; 2 * PAGE] = [b'x'; 2 * PAGE];

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
/// It has to be exactly that.
#[track_caller]
fn has_to_be(want: u64, answer: i64) {
    if answer != want as i64 {
        stop(b"  this should be another number: ", answer)
    }
}
#[track_caller]
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
#[track_caller]
fn remove(path: &CStr, flags: u64) {
    must(call(UNLINKAT, [AT_FDCWD, at(path), flags]));
}
#[track_caller]
fn new(path: &CStr) -> u64 {
    must(open(path, O_RDWR | O_CREAT | O_EXCL))
}
#[track_caller]
fn two_pages(file: u64) {
    let from = BYTES.as_ptr() as u64;
    has_to_be(2 * P, call(PWRITE64, [file, from, 2 * P, 0]))
}
/// Both pages of the file. The first one is the file's own, and the second becomes this process's.
#[track_caller]
fn mapped(file: u64) -> u64 {
    let start = must(call(MMAP, [0, 2 * P, READ_WRITE, PRIVATE, file, 0]));
    // SAFETY: the file is mapped there, and it has two pages.
    let first = unsafe {
        ((start + P) as *mut u8).write_volatile(b'y');
        (start as *const u8).read_volatile()
    };
    has_to_be(b'x'.into(), first.into());
    start
}

fn names() {
    must(call(MKDIRAT, [AT_FDCWD, at(c"/a/new"), 0o755]));
    let file = new(c"/a/new/file");
    two_pages(file);
    let [first, second] = [c"/a/new/file", c"/a/new/second"].map(at);
    must(call(LINKAT, [AT_FDCWD, first, AT_FDCWD, second, 0]));
    let rename = |from, to| must(call(RENAMEAT2, [AT_FDCWD, at(from), AT_FDCWD, at(to), 0]));
    rename(c"/a/new/second", c"/a/new/third");
    must(call(SYMLINKAT, [at(c"file"), AT_FDCWD, at(c"/a/new/link")]));
    let folder = must(open(c"/a/new", O_DIRECTORY));
    let mut to = Memory([0u8; 512]);
    let to = to.0.as_mut_ptr() as u64;
    while must(call(GETDENTS64, [folder, to, 512])) > 0 {}
    close(folder);
    must(call(FTRUNCATE, [file, P / 2]));
    close(file);
    rename(c"/a/new/third", c"/a/third");
    for path in [c"/a/new/file", c"/a/third", c"/a/new/link"] {
        remove(path, 0)
    }
    remove(c"/a/new", AT_REMOVEDIR)
}
fn nameless() {
    for file in [
        call(OPENAT, [AT_FDCWD, at(c"/a"), O_TMPFILE | O_RDWR, 0o600]),
        call(MEMFD_CREATE, [at(c"x"), 0]),
    ] {
        let file = must(file);
        two_pages(file);
        let start = mapped(file);
        close(file);
        must(call(MUNMAP, [start, 2 * P]));
    }
}
fn killed() {
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        let pipe = pipe.writer();
        let file = new(c"/a/gone");
        two_pages(file);
        mapped(file);
        remove(c"/a/gone", 0);
        pipe.give(1);
        // Nobody ever writes to this one.
        let (never, _writes) = ends();
        never.wait();
        exit(1)
    }
    let pipe = pipe.reader();
    pipe.take();
    pipe.close();
    must(call(KILL, [child, SIGKILL]));
    let status = end_of(child);
    if u64::from(status) != SIGKILL {
        stop(b"  a child has ended with the status ", status.into())
    }
}
/// Both ends of a pipe in one process.
fn ends() -> (Reader, Writer) {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [out, into] = ends.map(u64::from);
    (Reader(out), Writer(into))
}

/// Of `struct statfs`, as statfs(2) describes it: blocks in all, those that are free, those for everybody, files in all, and those that are free.
fn about() -> [i64; 5] {
    let mut about = [0i64; 15];
    must(call(STATFS, [at(c"/a"), about.as_mut_ptr() as u64]));
    let [_, _, blocks, free, for_all, files, free_files, ..] = about;
    [blocks, free, for_all, files, free_files]
}
fn number_in(text: &CStr) -> u64 {
    let digits = text.to_bytes().iter();
    digits.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'))
}
/// Far more than a pipe holds, and all that is on the way there.
const FILL: u64 = 256 << 10;

pub fn main(start: Start) {
    let mut words = start.arguments().skip(1);
    let wanted = words.next().map(CStr::to_bytes);
    let rounds = words.next().map_or(20, number_in);
    for (kind, does) in KINDS {
        if wanted.is_some_and(|wanted| wanted != kind) {
            continue;
        }
        // What a program or a tree needs at the first time stays, and isn't what this is about.
        does();
        let before = about();
        for _ in 0..rounds {
            does()
        }
        let after = about();
        for (words, (before, after)) in [
            &b"  fewer blocks are in it: "[..],
            b"  fewer blocks are free: ",
            b"  fewer blocks are free for everybody: ",
            b"  fewer files fit in: ",
            b"  fewer files are free: ",
        ]
        .into_iter()
        .zip(before.into_iter().zip(after))
        {
            if before != after {
                stop(words, before - after)
            }
        }
        say(
            b"rounds after which the tree says the same: ",
            rounds as i64,
        )
    }
    if wanted.is_some() {
        let mut left = FILL;
        while left > 0 {
            let some = left.min(P);
            left -= must(call(WRITE, [2, BYTES.as_ptr() as u64, some]))
        }
    }
}
