#![no_std]
#![no_main]

//! ftruncate(2) for a file in memory that somebody has mapped, and `filecuts full` about a tree without room: write(2), mmap(2) and
//! tmpfs(5). Both work in `/dev/shm`, on files that lose their name at once.
//!
//! **What the pages don't say:** a file that gets shorter takes private copies of its pages away too, also from a child that was made
//! before, and they don't come back if it gets longer. In its last page a private copy stays. And if there is no room, a program gets
//! SIGBUS even if it only reads where a file has a hole.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const PWRITE64: u64 = number(18, 68);
const FTRUNCATE: u64 = number(77, 46);
const STATFS: u64 = number(137, 43);
const UNLINKAT: u64 = number(263, 35);

const P: u64 = PAGE as u64;
const READ_WRITE: u64 = 3;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;

/// So much is written at once to fill a tree.
const MUCH: u64 = 16 * P;
/// The address of so many bytes, all of them `a`.
#[track_caller]
fn letters() -> u64 {
    const ANONYMOUS: u64 = 0x20;
    let at = must(call(
        MMAP,
        [0, MUCH, READ_WRITE, PRIVATE | ANONYMOUS, u64::MAX, 0],
    ));
    // SAFETY: it's a new mapping, and that long.
    unsafe { (at as *mut u8).write_bytes(b'a', MUCH as usize) };
    at
}

/// A file of our own. Its name is gone at once.
#[track_caller]
fn new(path: &CStr) -> u64 {
    let file = must(open(path, O_CREAT | O_EXCL | O_RDWR));
    must(call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    file
}
fn write_at(file: u64, from: u64, letter: u8) -> i64 {
    call(PWRITE64, [file, &raw const letter as u64, 1, from])
}
/// The byte there, or the error. -1000 if the file ends before it.
fn byte_at(file: u64, from: u64) -> i64 {
    let mut byte = 0u8;
    match call(PREAD64, [file, &raw mut byte as u64, 1, from]) {
        1 => byte.into(),
        0 => -1000,
        error => error,
    }
}
fn has_length(file: u64, len: u64) -> i64 {
    call(FTRUNCATE, [file, len])
}
#[track_caller]
fn map(file: u64, pages: u64, kind: u64) -> u64 {
    must(call(MMAP, [0, pages * P, READ_WRITE, kind, file, 0]))
}
fn put(at: u64, letter: u8) {
    // SAFETY: a mapping of ours. If nothing is there, the program ends, and that's an answer too.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
fn get(at: u64) -> u8 {
    // SAFETY: as in `put`.
    unsafe { (at as *const u8).read_volatile() }
}
/// How a child ends that does this: the signal, or 0 if it does it well.
#[track_caller]
fn signal_of(does: impl FnOnce()) -> i64 {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    (end_of(child) & 0x7f).into()
}

pub fn main(start: Start) {
    no_core_dumps();
    match start.part {
        b"" => {
            private();
            shared()
        }
        b"full" => full(),
        _ => no_such_part(),
    }
}

fn private() {
    let letters = letters();
    title(b"a file of three pages, mapped for this program alone. It writes into the first two:");
    let file = new(c"/dev/shm/private");
    is(call(WRITE, [file, letters, 3 * P]), 3 * P);
    let at = map(file, 3, PRIVATE);
    put(at + 100, b'M');
    put(at + P, b'M');
    see(b"  it finds ", at, 3);
    let (go, done) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        let (go, done) = (go.reader(), done.writer());
        for words in [&b"  a child from before finds "[..], b"  and the child "] {
            go.take();
            see(words, at, 3);
            done.give(0)
        }
        exit(0)
    }
    let (go, done) = (go.writer(), done.reader());
    say(b"the file gets 200 bytes ", has_length(file, 200));
    see(b"  it finds ", at, 3);
    go.give(0);
    done.take();
    say(
        b"  who reads its own copy gets the signal ",
        signal_of(|| {
            get(at + P);
        }),
    );
    say(b"  who writes there ", signal_of(|| put(at + P, b'N')));
    say(
        b"  who reads where it had none ",
        signal_of(|| {
            get(at + 2 * P);
        }),
    );
    say(b"  in the last page its own byte is ", get(at + 100).into());
    say(b"  and behind the end ", get(at + 300).into());
    say(b"the file gets three pages again ", has_length(file, 3 * P));
    see(b"  it finds ", at, 3);
    go.give(0);
    done.take();
    ended(child, 0);
    say(b"  its own byte is ", get(at + 100).into());
    say(b"  and behind the old end ", get(at + 300).into());
    say(b"  the file has there ", byte_at(file, 300));
}

fn shared() {
    let letters = letters();
    title(b"the same, but shared:");
    let file = new(c"/dev/shm/shared");
    is(call(WRITE, [file, letters, 3 * P]), 3 * P);
    let at = map(file, 3, SHARED);
    see(b"  it finds ", at, 3);
    say(b"the file gets 200 bytes ", has_length(file, 200));
    see(b"  it finds ", at, 3);
    say(
        b"  who reads behind the last page gets the signal ",
        signal_of(|| {
            get(at + P);
        }),
    );
    say(b"  who writes there ", signal_of(|| put(at + P, b'N')));
    say(
        b"  in the last page, behind the end, is ",
        get(at + 300).into(),
    );
    say(b"  a read there says ", byte_at(file, 300));
    say(
        b"one byte is written two pages on ",
        write_at(file, 2 * P, b'x'),
    );
    see(b"  it finds ", at, 3);
    say(b"  behind the old end is ", byte_at(file, 300));
}

/// How large its blocks are, how many it has, and how many are free: statfs(2).
fn room() {
    let mut room = [0i64; 16];
    must(call(
        STATFS,
        [c"/dev/shm".as_ptr() as u64, room.as_mut_ptr() as u64],
    ));
    let [_, size, all, free, ..] = room;
    say(b"  a block has ", size);
    say(b"  blocks ", all);
    say(b"  free ", free);
}

fn full() {
    let letters = letters();
    title(b"an empty tree:");
    room();
    let hole = new(c"/dev/shm/hole");
    say(
        b"a file gets two pages, and nobody writes ",
        has_length(hole, 2 * P),
    );
    let at = map(hole, 2, SHARED);
    room();
    let file = new(c"/dev/shm/much");
    // So the last one has no room for all of its bytes.
    is(call(WRITE, [file, letters, P]), P);
    let mut all = P as i64;
    let last = loop {
        let answer = call(WRITE, [file, letters, MUCH]);
        if answer != MUCH as i64 {
            break answer;
        }
        all += answer
    };
    title(b"another one takes all there is:");
    say(b"  the last write says ", last);
    say(b"  all together ", all + last.max(0));
    say(b"  the next one ", call(WRITE, [file, letters, MUCH]));
    room();
    title(b"now there is no room:");
    say(
        b"  a byte in a page that is there ",
        write_at(file, 0, b'x'),
    );
    say(b"  a byte in the hole ", write_at(hole, 0, b'x'));
    say(b"  a read of the hole ", byte_at(hole, 0));
    say(
        b"  who reads it in memory gets the signal ",
        signal_of(|| {
            get(at);
        }),
    );
    say(b"  who writes there ", signal_of(|| put(at + P, b'x')));
    let empty = open(c"/dev/shm/empty", O_CREAT | O_EXCL | O_RDWR);
    say(b"  a new file without a byte ", opens(empty));
    must(call(
        UNLINKAT,
        [AT_FDCWD, c"/dev/shm/empty".as_ptr() as u64, 0],
    ));
    say(b"  the hole gets longer ", has_length(hole, 1 << 40));
    say(
        b"the large file gives one page back ",
        has_length(file, all as u64 + last.max(0) as u64 - P),
    );
    say(b"  a byte in the hole ", write_at(hole, 0, b'x'));
    say(b"  and in its next page ", write_at(hole, P, b'x'));
    must(call(CLOSE, [file]));
    title(b"the large file has gone:");
    room();
    say(
        b"  who writes into the hole gets the signal ",
        signal_of(|| put(at + P, b'y')),
    );
    say(b"  there is ", byte_at(hole, P));
}
