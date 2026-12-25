#![no_std]
#![no_main]

//! mmap(2) for memory that a program shares with its children. `mmap descriptors` asks about mappings of what a descriptor leads to.
//! `maps` has the other refusals, and `mappings` has memory of a program's own.
//!
//! **What the page doesn't say:** shared memory needs a promise for all its length, whatever its rights. If there is no room for
//! that at a fixed place, what was there is gone all the same. And of two mistakes with a descriptor, which one wins.

mod shared;
use shared::*;

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;

const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const NORESERVE: u64 = 0x4000;
/// For `mmap` of memory without a file.
const NO_FILE: u64 = u64::MAX;

fn map(at: u64, len: u64, rights: u64, flags: u64) -> i64 {
    call(MMAP, [at, len, rights, flags | ANONYMOUS, NO_FILE, 0])
}
fn protect(at: u64, len: u64, rights: u64) -> i64 {
    call(MPROTECT, [at, len, rights])
}
#[track_caller]
fn unmap(at: u64, len: u64) {
    must(call(MUNMAP, [at, len]));
}
fn put(at: u64, letter: u8) {
    // SAFETY: a page of ours. If it may not be written, the program ends, and that's an answer too.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
/// Does this in a child, and waits for its end.
#[track_caller]
fn in_a_child(does: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    ended(child, 0)
}

pub fn main(start: Start) {
    match start.part {
        b"" => {
            family();
            promises()
        }
        b"descriptors" => descriptors(start),
        _ => no_such_part(),
    }
}

fn family() {
    title(b"two pages of shared memory, and two of its own:");
    let at = must(map(0, 2 * P, READ_WRITE, SHARED));
    let own = must(map(0, 2 * P, READ_WRITE, PRIVATE));
    for place in [at, own] {
        put(place, b'a')
    }
    in_a_child(|| {
        see(b"  a child finds ", at, 2);
        for place in [at, own] {
            put(place, b'c');
            put(place + P, b'n')
        }
    });
    see(b"  its parent finds, where it's shared, ", at, 2);
    see(b"  and where it isn't ", own, 2);
    in_a_child(|| {
        unmap(at, P);
        say(
            b"  a child that may only read ",
            protect(at + P, P, ONLY_READ),
        );
    });
    put(at + P, b'p');
    see(b"  its parent goes on writing: ", at, 2);
    in_a_child(|| in_a_child(|| put(at, b'g')));
    see(b"  a child's child has written: ", at, 2);

    let ignored = [0, P, READ_WRITE, SHARED | ANONYMOUS, 99, 5 * P];
    let ignored = must(call(MMAP, ignored));
    see(b"with a descriptor that isn't open: ", ignored, 1);
}

/// More than any machine has, and less than a program has addresses.
const MUCH: u64 = 1 << 45;
/// So much fits there, and nothing of this program is there or behind it.
const FREE: u64 = 1 << 44;

/// Each asks for more than there is, and touches nothing of it.
fn promises() {
    let ask = |words: &[u8], rights, flags| {
        let at = map(0, MUCH, rights, SHARED | flags);
        say(words, at.min(0));
        if at > 0 {
            say(
                b"  and then to write ",
                protect(at as u64, MUCH, READ_WRITE),
            );
            unmap(at as u64, MUCH)
        }
    };
    ask(b"much without rights ", NONE, 0);
    ask(b"much to read ", ONLY_READ, 0);
    ask(b"much to write ", READ_WRITE, 0);
    ask(b"much to read, without a promise ", ONLY_READ, NORESERVE);
    for (words, kind) in [
        (b"at a fixed place, shared  ", SHARED),
        (b"at a fixed place, its own ", PRIVATE),
    ] {
        must(map(FREE, P, READ_WRITE, PRIVATE | FIXED));
        put(FREE, b'a');
        say(words, map(FREE, MUCH, READ_WRITE, kind | FIXED));
        see(b"  what was there: ", FREE, 1);
        unmap(FREE, P)
    }
}

/// openat(2). Its number is the same for both CPUs.
const O_PATH: u64 = 0o1000_0000;
const HERE: u64 = -100i64 as u64;

/// The file is this program's own. Nobody writes to it.
fn descriptors(start: Start) {
    let open = |path: &core::ffi::CStr, how| must(call(OPENAT, [HERE, path.as_ptr() as u64, how]));
    let file = open(start.path, 0);
    let named = open(start.path, O_PATH);
    let folder = open(c"/", 0);
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [out, into] = ends.map(u64::from);
    const MISSING: u64 = 99;

    let ask = |words: &[u8], rights, flags, descriptor, offset| {
        let at = call(MMAP, [0, P, rights, flags, descriptor, offset]);
        say(words, at.min(0));
        at
    };
    title(b"to read:");
    for (words, descriptor) in [
        (&b"  a file "[..], file),
        (b"  a file that is only named ", named),
        (b"  a folder ", folder),
        (b"  a pipe's end to read ", out),
        (b"  a pipe's end to write ", into),
        (b"  nothing ", MISSING),
    ] {
        ask(words, ONLY_READ, PRIVATE, descriptor, 0);
    }
    title(b"shared, and to write:");
    for (words, descriptor) in [
        (&b"  a file that is open to read "[..], file),
        (b"  a folder ", folder),
        (b"  a pipe's end to read ", out),
        (b"  a pipe's end to write ", into),
    ] {
        ask(words, READ_WRITE, SHARED, descriptor, 0);
    }
    title(b"a file that is open to read:");
    let own = ask(b"  to write, and its own ", READ_WRITE, PRIVATE, file, 0);
    let same = ask(b"  shared, and to read ", ONLY_READ, SHARED, file, 0);
    say(b"  and then to write ", protect(must(same), P, READ_WRITE));
    put(must(own), b'w');
    // SAFETY: both are mapped, and may be read.
    let first = [own, same].map(|at| unsafe { (at as *const u8).read_volatile() });
    say(b"  written to its own: ", first[0].into());
    say(b"  the file has ", first[1].into());
    title(b"offsets:");
    let far = ask(
        b"  behind the end of a file ",
        ONLY_READ,
        PRIVATE,
        file,
        MUCH,
    );
    see(b"  what is there: ", must(far), 1);
    // The end of what is mapped has to be a number that the kernel can write down.
    const FILES_END: u64 = 1 << 63;
    let end = |pages: u64| 0u64.wrapping_sub(pages * P);
    for (words, descriptor, offset) in [
        (&b"  inside a page of a file "[..], file, 1),
        (b"  inside a page of nothing ", MISSING, 1),
        (
            b"  the last page that a file could have ",
            file,
            FILES_END - 2 * P,
        ),
        (b"  one behind that ", file, FILES_END - P),
        (b"  the last page of all, of a pipe ", out, end(2)),
        (b"  one behind that ", out, end(1)),
    ] {
        ask(words, ONLY_READ, PRIVATE, descriptor, offset);
    }
}
