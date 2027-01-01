#![no_std]
#![no_main]

//! What Linux takes for an argument of copy_file_range(2), sendfile(2) and splice(2), and which of two mistakes it names. The man pages name the errors,
//! and not their order, nor how wide a number is, nor what becomes of a call whose place can't be written back.
//!
//! What each call does when all is right is in `filetofile` and `filetopipe`. Nobody else is here, and nothing waits: the pipe always has bytes and
//! room. All files are in `/dev/shm`, and lose their names at once.

mod shared;
mod shared_copies;
mod shared_files;
use core::{
    ffi::CStr,
    sync::atomic::{AtomicI64, Ordering::SeqCst},
};
use shared::*;
use shared_copies::*;
use shared_files::*;

const COPY_FILE_RANGE: u64 = number(326, 285);
const UNLINKAT: u64 = number(263, 35);
const MINUS_1: u64 = u64::MAX;
/// `SPLICE_F_NONBLOCK`.
const DOESNT_WAIT: u64 = 2;
/// Flag 16 is the first one that splice(2) doesn't know, and copy_file_range(2) knows none.
const NO_FLAG: u64 = 16;

/// A new file, open twice: to read and write, and only to read. It has so many bytes, and no name.
fn nameless(path: &CStr, len: u64) -> [u64; 2] {
    let file = file_of(path, len);
    let only_read = must(open(path, 0));
    must(call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    [file, only_read]
}
/// The file's place, and how many bytes. The first file has 1000.
const LENGTHS: [(&[u8], i64, u64); 12] = [
    (b"  at 0, as many as a number can say", 0, MINUS_1),
    (b"  at 1, as many as a number can say", 1, MINUS_1),
    (b"  at 0, 2^63", 0, 1 << 63),
    (b"  at 0, 2^63 - 1", 0, MINUS_1 >> 1),
    (b"  at 1, 2^63 - 1", 1, MINUS_1 >> 1),
    (b"  at -5, none", -5, 0),
    (b"  at -5, 1", -5, 1),
    (b"  at -5, 4", -5, 4),
    (b"  at -5, 5", -5, 5),
    (b"  at -5, 6", -5, 6),
    (b"  at -2^63, 10", i64::MIN, 10),
    (b"  at 2^63 - 1, 1", i64::MAX, 1),
];
/// Takes all out of a pipe: as much as is there.
#[track_caller]
fn empties(out: u64) {
    let mut bytes = [0u8; PAGE];
    while inside(out) > 0 {
        must(call(READ, [out, bytes.as_mut_ptr() as u64, P]));
    }
}
/// So many bytes are in a pipe: pipe(7).
#[track_caller]
fn inside(pipe: u64) -> i64 {
    const FIONREAD: u64 = 0x541b;
    let mut count = 0i32;
    must(call(IOCTL, [pipe, FIONREAD, &raw mut count as u64]));
    count.into()
}
struct All {
    from: u64,
    /// The same file, and nobody may write by this one.
    only_read: u64,
    to: u64,
    /// Where one reads, and where one writes. 30 bytes are in it.
    out: u64,
    into: u64,
}
/// The address of a place. Each question gets it anew, because a call that goes well moves it.
fn place(at: i64) -> u64 {
    static PLACE: AtomicI64 = AtomicI64::new(0);
    PLACE.store(at, SeqCst);
    PLACE.as_ptr() as u64
}
/// The address of a place that is 0, and that nobody can write.
#[track_caller]
fn fixed() -> u64 {
    const ONLY_READ: u64 = 1;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    must(call(MMAP, [0, P, ONLY_READ, PRIVATE_ANONYMOUS, MINUS_1, 0]))
}

pub fn main(_: Start) {
    let [from, only_read] = nameless(c"/dev/shm/from", 1000);
    let [to, nothing] = nameless(c"/dev/shm/to", 0);
    close(nothing);
    let [out, into] = pair(0);
    let bytes = [7u8; 30];
    whole(call(WRITE, [into, bytes.as_ptr() as u64, 30]), 30);
    let all = All {
        from,
        only_read,
        to,
        out,
        into,
    };
    copies(&all);
    sends(&all);
    splices(&all)
}

fn copies(all: &All) {
    let asks = |from, from_place, to, to_place, len, flags| {
        call(
            COPY_FILE_RANGE,
            [from, from_place, to, to_place, len, flags],
        )
    };
    let (from, to, only_read) = (all.from, all.to, all.only_read);
    title(b"copy_file_range, how wide its numbers are:");
    say(
        b"  a flag in the upper half ",
        asks(from, 0, to, 0, 1, HIGH),
    );
    say(
        b"  a descriptor with something above ",
        asks(HIGH | from, 0, HIGH | to, 0, 1, 0),
    );
    say(
        b"  a length with nothing in its lower half ",
        asks(from, 0, to, 0, HIGH, 0),
    );
    title(b"a place and a length, for the first file and then for the second:");
    for (words, at, len) in LENGTHS {
        title(words);
        goes_to(to, 0);
        say(b"    the first ", asks(from, place(at), to, 0, len, 0));
        goes_to(from, 0);
        say(b"    the second ", asks(from, 0, to, place(at), len, 0))
    }
    goes_to(from, 0);
    title(b"which mistake comes first:");
    for (words, answer) in [
        (
            &b"  a flag, and the first isn't open "[..],
            asks(NOBODY, 0, to, 0, 1, NO_FLAG),
        ),
        (
            b"  a flag, and a place from nowhere ",
            asks(from, NOWHERE, to, 0, 1, NO_FLAG),
        ),
        (
            b"  a flag, and a place below 0 ",
            asks(from, place(-1), to, 0, 1, NO_FLAG),
        ),
        (
            b"  a flag, and nobody may write ",
            asks(from, 0, only_read, 0, 1, NO_FLAG),
        ),
        (b"  a flag, and no bytes ", asks(from, 0, to, 0, 0, NO_FLAG)),
        (
            b"  the first isn't open, and a place from nowhere ",
            asks(NOBODY, NOWHERE, to, 0, 1, 0),
        ),
        (
            b"  the second isn't open, and a place from nowhere ",
            asks(from, NOWHERE, NOBODY, 0, 1, 0),
        ),
        (
            b"  the first place below 0, the second from nowhere ",
            asks(from, place(-1), to, NOWHERE, 1, 0),
        ),
        (
            b"  a place below 0, and nobody may write ",
            asks(from, place(-1), only_read, 0, 1, 0),
        ),
        (
            b"  a place below 0, and it's a pipe ",
            asks(all.out, place(-1), to, 0, 1, 0),
        ),
        (
            b"  a pipe, and nobody may write ",
            asks(all.out, 0, only_read, 0, 1, 0),
        ),
        (
            b"  both are one range, and nobody may write ",
            asks(from, 0, only_read, 0, 1, 0),
        ),
    ] {
        say(words, answer);
    }
    title(b"no bytes:");
    say(b"  the first isn't open ", asks(NOBODY, 0, to, 0, 0, 0));
    say(b"  nobody may write ", asks(from, 0, only_read, 0, 0, 0));
    say(b"  a pipe ", asks(all.out, 0, to, 0, 0, 0));
    say(b"  a place from nowhere ", asks(from, NOWHERE, to, 0, 0, 0));
    say(b"  a place below 0 ", asks(from, place(-1), to, 0, 0, 0));
    title(b"a place that nobody can write:");
    goes_to(to, 0);
    must(call(FTRUNCATE, [to, 0]));
    for (words, len) in [(&b"  no bytes "[..], 0), (b"  ten bytes ", 10)] {
        say(words, asks(from, fixed(), to, 0, len, 0));
        say(b"    so many have come ", length(to));
        say(b"    the other position ", position(to));
    }
    say(
        b"  ten bytes, and it's the second one ",
        asks(from, 0, to, fixed(), 10, 0),
    );
    say(b"    the other position ", position(from));
    goes_to(from, 0)
}

fn sends(all: &All) {
    let asks = |to, from, at, len| call(SENDFILE, [to, from, at, len]);
    let (from, to, only_read) = (all.from, all.to, all.only_read);
    title(b"sendfile, how wide its numbers are:");
    must(call(FTRUNCATE, [to, 0]));
    goes_to(to, 0);
    say(
        b"  a descriptor with something above ",
        asks(HIGH | to, HIGH | from, 0, 1),
    );
    say(
        b"  a length with nothing in its lower half ",
        asks(to, from, 0, HIGH),
    );
    goes_to(from, 0);
    title(b"a place and a length:");
    for (words, at, len) in LENGTHS {
        title(words);
        goes_to(to, 0);
        say(b"    it is ", asks(to, from, place(at), len))
    }
    title(b"which mistake comes first:");
    for (words, answer) in [
        (
            &b"  none is open, and a place from nowhere "[..],
            asks(NOBODY, NOBODY, NOWHERE, 1),
        ),
        (
            b"  none is open, and a place below 0 ",
            asks(NOBODY, NOBODY, place(-1), 1),
        ),
        (
            b"  none is open, and a length below 0 ",
            asks(NOBODY, NOBODY, 0, MINUS_1),
        ),
        (
            b"  a pipe to read from, and the other isn't open ",
            asks(NOBODY, all.out, 0, 1),
        ),
        (
            b"  a pipe to read from, with a place of its own ",
            asks(to, all.out, place(0), 1),
        ),
        (
            b"  a place below 0, and the other isn't open ",
            asks(NOBODY, from, place(-1), 1),
        ),
        (
            b"  a place below 0, and nobody may write ",
            asks(only_read, from, place(-1), 1),
        ),
        (
            b"  a length below 0, and nobody may write ",
            asks(only_read, from, 0, MINUS_1),
        ),
    ] {
        say(words, answer);
    }
    title(b"no bytes:");
    say(b"  the first isn't open ", asks(to, NOBODY, 0, 0));
    say(b"  the other isn't open ", asks(NOBODY, from, 0, 0));
    say(b"  nobody may write ", asks(only_read, from, 0, 0));
    say(b"  from a pipe ", asks(to, all.out, 0, 0));
    say(b"  a place from nowhere ", asks(to, from, NOWHERE, 0));
    say(b"  a place below 0 ", asks(to, from, place(-1), 0));
    title(b"a place that nobody can write:");
    must(call(FTRUNCATE, [to, 0]));
    goes_to(to, 0);
    for (words, len) in [(&b"  no bytes "[..], 0), (b"  ten bytes ", 10)] {
        say(words, asks(to, from, fixed(), len));
        say(b"    so many have come ", length(to));
        say(b"    the other position ", position(to));
    }
    goes_to(from, 0)
}

fn splices(all: &All) {
    let asks = |from, from_place, to, to_place, len, flags| {
        call(SPLICE, [from, from_place, to, to_place, len, flags])
    };
    let &All {
        from,
        only_read,
        to,
        out,
        into,
    } = all;
    title(b"splice, how wide its numbers are:");
    for (words, flags) in [
        (&b"  a flag in the upper half "[..], HIGH),
        (b"  the highest one of the lower half ", 1 << 31),
        (b"  all four, and one in the upper half ", HIGH | 15),
    ] {
        say(words, asks(from, 0, into, 0, 1, flags));
    }
    say(
        b"  a descriptor with something above ",
        asks(HIGH | from, 0, HIGH | into, 0, 1, 0),
    );
    must(call(FTRUNCATE, [to, 0]));
    goes_to(to, 0);
    let there = asks(out, 0, to, 0, HIGH, DOESNT_WAIT);
    say(b"  a length with nothing in its lower half ", there);
    let much = memory(P);
    whole(call(WRITE, [into, much, 100]), 100);
    title(b"a place and a length, for a file before a pipe and then behind one:");
    for (words, at, len) in LENGTHS {
        title(words);
        let answer = asks(from, place(at), into, 0, len, DOESNT_WAIT);
        say(b"    before ", answer);
        // So the pipe has room, and 100 bytes.
        empties(out);
        whole(call(WRITE, [into, much, 100]), 100);
        say(
            b"    behind ",
            asks(out, 0, to, place(at), len, DOESNT_WAIT),
        );
        empties(out);
        whole(call(WRITE, [into, much, 100]), 100)
    }
    title(b"which mistake comes first:");
    for (words, answer) in [
        (
            &b"  a flag, and none is open "[..],
            asks(NOBODY, 0, NOBODY, 0, 1, NO_FLAG),
        ),
        (
            b"  a flag, and no bytes ",
            asks(from, 0, into, 0, 0, NO_FLAG),
        ),
        (
            b"  a flag, and a place from nowhere ",
            asks(from, NOWHERE, into, 0, 1, NO_FLAG),
        ),
        (
            b"  a place for the pipe, and the other isn't open ",
            asks(out, place(0), NOBODY, 0, 1, 0),
        ),
        (
            b"  a place for the pipe, and that is from nowhere ",
            asks(out, NOWHERE, to, 0, 1, 0),
        ),
        (
            b"  a place for the pipe, and nobody may write ",
            asks(out, place(0), only_read, 0, 1, 0),
        ),
        (
            b"  a place from nowhere, and nobody may write ",
            asks(out, 0, only_read, NOWHERE, 1, 0),
        ),
        (
            b"  a place below 0, and nobody may write ",
            asks(out, 0, only_read, place(-1), 1, 0),
        ),
        (
            b"  a place from nowhere, and no pipe at all ",
            asks(from, NOWHERE, to, 0, 1, 0),
        ),
        (
            b"  no pipe at all, and nobody may write ",
            asks(from, 0, only_read, 0, 1, 0),
        ),
        (
            b"  the same pipe, and the wrong ends ",
            asks(into, 0, out, 0, 1, 0),
        ),
    ] {
        say(words, answer);
    }
    title(b"no bytes:");
    say(b"  none is open ", asks(NOBODY, 0, NOBODY, 0, 0, 0));
    say(b"  a place for the pipe ", asks(out, place(0), to, 0, 0, 0));
    say(b"  nobody may write ", asks(out, 0, only_read, 0, 0, 0));
    say(
        b"  a place from nowhere ",
        asks(from, NOWHERE, into, 0, 0, 0),
    );
    title(b"a place that nobody can write:");
    must(call(FTRUNCATE, [to, 0]));
    goes_to(to, 7);
    say(
        b"  ten bytes into a file ",
        asks(out, 0, to, fixed(), 10, 0),
    );
    say(b"    so many have come ", length(to));
    say(b"    its position ", position(to));
    goes_to(from, 7);
    empties(out);
    say(
        b"  ten bytes from a file ",
        asks(from, fixed(), into, 0, 10, 0),
    );
    say(b"    so many have come ", inside(out));
    say(b"    its position ", position(from))
}
