#![no_std]
#![no_main]

//! mmap(2) of `/dev/zero`, which zero(4) doesn't mention: memory of the program's own, or memory that it shares with its children. It was
//! the way to both before there was `MAP_ANONYMOUS`.
//!
//! **What the pages don't say:** a second shared mapping is another memory, though both are of one open file. And how the file was opened
//! counts as for any other, also later for mprotect(2). Where a shared one begins counts too: it's only as long as the mapping, so one that
//! begins at the second page has nothing behind its last but one, and a touch there is SIGBUS.

mod shared;
mod shared_files;
use shared::*;
use shared_files::*;

const MREMAP: u64 = number(25, 216);

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
const READ_RUN: u64 = 5;
/// mmap(2) has the names.
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const SHARED_VALIDATE: u64 = 3;
const GROWSDOWN: u64 = 0x100;
const O_RDONLY: u64 = 0;

fn maps(file: u64, pages: u64, rights: u64, flags: u64, from: u64) -> i64 {
    call(MMAP, [0, pages * P, rights, flags, file, from])
}
/// As [`maps`], but only whether it could.
fn could(file: u64, rights: u64, flags: u64, from: u64) -> i64 {
    maps(file, 1, rights, flags, from).min(0)
}
fn put(at: u64, letter: u8) {
    // SAFETY: a mapping of ours that may be written.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
/// A child writes to the first page, and ends.
fn a_child_writes(at: u64) {
    let child = fork();
    if child == 0 {
        see(b"  a child has ", at, 2);
        put(at, b'c');
        exit(0)
    }
    ended(child, 0)
}

pub fn main(_: Start) {
    no_core_dumps();
    let file = must(open(c"/dev/zero", O_RDWR));
    for (words, flags) in [(&b"private"[..], PRIVATE), (b"shared", SHARED)] {
        title(words);
        let [one, other] = [(); 2].map(|()| must(maps(file, 2, READ_WRITE, flags, 0)));
        see(b"  there is ", one, 2);
        put(one + P, b'a');
        a_child_writes(one);
        see(b"  once a child has written there is ", one, 2);
        see(b"  and in a second mapping ", other, 2);
        let mut byte = 1u8;
        must(call(READ, [file, &raw mut byte as u64, 1]));
        say(b"  and the device says ", byte.into());
        // Only what is one mapping can become longer.
        let all = call(MREMAP, [one, 2 * P, 3 * P, 1, 0]);
        say(b"  it gets longer ", all.min(0));
    }
    must(call(CLOSE, [file]));

    title(b"how it was opened");
    for (words, opened) in [
        (&b"  to read"[..], O_RDONLY),
        (b"  to write", O_WRONLY),
        (b"  for both", O_RDWR),
    ] {
        title(words);
        let file = must(open(c"/dev/zero", opened));
        say(b"    private ", could(file, READ_WRITE, PRIVATE, 0));
        say(b"    shared ", could(file, READ_WRITE, SHARED, 0));
        say(
            b"    shared, only to read ",
            could(file, ONLY_READ, SHARED, 0),
        );
        let at = maps(file, 1, NONE, SHARED, 0);
        if at > 0 {
            say(
                b"    and mprotect to write ",
                call(MPROTECT, [at as u64, P, READ_WRITE]),
            )
        }
    }

    title(b"flags, places and rights");
    let file = must(open(c"/dev/zero", O_RDWR));
    for (words, flags) in [(&b"  private"[..], PRIVATE), (b"  shared", SHARED)] {
        title(words);
        say(
            b"    from the second page on ",
            could(file, READ_WRITE, flags, P),
        );
        say(
            b"    from inside a page ",
            could(file, READ_WRITE, flags, 1),
        );
        say(
            b"    from far behind a file's last place ",
            could(file, READ_WRITE, flags, 1 << 63),
        );
        say(
            b"    up to an end that goes round ",
            could(file, READ_WRITE, flags, 0u64.wrapping_sub(P)),
        );
        say(b"    to run ", could(file, READ_RUN, flags, 0));
        say(
            b"    GROWSDOWN ",
            could(file, READ_WRITE, flags | GROWSDOWN, 0),
        );
    }
    say(
        b"  SHARED_VALIDATE ",
        could(file, READ_WRITE, SHARED_VALIDATE, 0),
    );
    say(b"  neither of them ", could(file, READ_WRITE, 0, 0));
    title(b"two pages from the second page on, and a child touches each");
    for (words, flags) in [(&b"  private"[..], PRIVATE), (b"  shared", SHARED)] {
        title(words);
        let at = must(maps(file, 2, READ_WRITE, flags, P));
        for page in 0..2 {
            let child = fork();
            if child == 0 {
                put(at + page * P, b'b');
                exit(0)
            }
            say(b"    its signal ", (end_of(child) & 0x7f).into())
        }
        see(b"    there is ", at, 2)
    }
}
