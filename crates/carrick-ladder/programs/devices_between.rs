#![no_std]
#![no_main]

//! sendfile(2) and splice(2) with what is in `/dev`: zero(4), null(4), full(4) and urandom(4). `filetofile` and `filetopipe` ask for the two most
//! common ones of these, and only for the answer.
//!
//! **What the pages don't say:** which of them can give bytes and which can take some, and that a place of the program's own stays where it was: a device has
//! none.
//!
//! Nobody here ever waits: each pipe is open with `O_NONBLOCK`.

mod shared;
mod shared_copies;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_copies::*;
use shared_files::*;

const O_NONBLOCK: u64 = 0o4000;
const FILE: &CStr = c"/a/file";
/// More than a pipe holds.
const A_LOT: u64 = 100_000;
/// Nothing ends there any more.
const NEARLY_THE_LAST: i64 = i64::MAX - 5;
const ALL: [(&[u8], &CStr); 4] = [
    (b"/dev/zero:", c"/dev/zero"),
    (b"/dev/full:", c"/dev/full"),
    (b"/dev/null:", c"/dev/null"),
    (b"/dev/urandom:", c"/dev/urandom"),
];

fn sends(to: u64, from: u64, len: u64) -> i64 {
    call(SENDFILE, [to, from, 0, len])
}
fn splices(from: u64, to: u64, len: u64) -> i64 {
    call(SPLICE, [from, 0, to, 0, len, 0])
}
/// With a place of its own, and where that is afterwards.
fn at(words: &[u8], place: i64, asks: impl FnOnce(u64) -> i64) {
    let mut place = place;
    say(words, asks(&raw mut place as u64));
    say(b"      the place ", place)
}
/// How many bytes still go in, one by one. Then it's full.
fn takes_still(into: u64) -> i64 {
    let mut many = 0;
    while call(WRITE, [into, b".".as_ptr() as u64, 1]) == 1 {
        many += 1
    }
    many
}
fn pipe() -> [u64; 2] {
    pair(O_NONBLOCK)
}
fn device(path: &CStr) -> u64 {
    must(open(path, O_RDWR))
}

pub fn main(_: Start) {
    title(b"as a source");
    for (name, path) in ALL {
        title(name);
        gives(device(path), path == c"/dev/zero" || path == c"/dev/full")
    }
    title(b"as a target");
    for (name, path) in ALL {
        title(name);
        takes(device(path))
    }
    random_bytes();
    no_bytes()
}
fn gives(from: u64, has_zeros: bool) {
    let to = file_of(FILE, 20);
    say(b"  sendfile into a file ", sends(to, from, 10));
    if has_zeros {
        say(b"    the file has ", byte_at(to, 9))
    }
    say(b"    the next byte ", byte_at(to, 10));
    say(b"    the file's position ", position(to));
    for (words, place) in [
        (&b"    from place 100 "[..], 100),
        (b"    from a place below 0 ", -1),
        (b"    from nearly the last one ", NEARLY_THE_LAST),
    ] {
        at(words, place, |place| call(SENDFILE, [to, from, place, 10]))
    }
    let [out, into] = pipe();
    say(b"  sendfile into a pipe ", sends(into, from, 10));
    say(b"    single bytes that it still takes ", takes_still(into));
    close(out);
    close(into);
    let [out, into] = pipe();
    say(b"    more than it holds ", sends(into, from, A_LOT));
    say(b"    once more ", sends(into, from, 10));
    close(out);
    close(into);
    let [out, into] = pipe();
    say(b"  splice into a pipe ", splices(from, into, 10));
    say(b"    single bytes that it still takes ", takes_still(into));
    close(out);
    close(into);
    let [out, into] = pipe();
    for (words, place) in [
        (&b"    from place 100 "[..], 100),
        (b"    from a place below 0 ", -1),
        (b"    from nearly the last one ", NEARLY_THE_LAST),
    ] {
        at(words, place, |place| {
            call(SPLICE, [from, place, into, 0, 10, 0])
        })
    }
    say(b"    more than it holds ", splices(from, into, A_LOT));
    say(b"    once more ", splices(from, into, 10));
    let null = device(c"/dev/null");
    say(b"  sendfile into /dev/null ", sends(null, from, 5_000_000));
    for one in [out, into, null, to, from] {
        close(one)
    }
}
fn takes(to: u64) {
    let from = file_of(FILE, 20);
    say(b"  sendfile from a file ", sends(to, from, 10));
    say(b"    the file's position ", position(from));
    say(b"    more than there is ", sends(to, from, 100));
    say(b"    at its end ", sends(to, from, 10));
    let [out, into] = pipe();
    whole(
        call(WRITE, [into, b"twenty bytes of text".as_ptr() as u64, 20]),
        20,
    );
    say(b"  splice from a pipe ", splices(out, to, 10));
    for (words, place) in [
        (&b"    to place 100 "[..], 100),
        (b"    to a place below 0 ", -1),
        (b"    to nearly the last one ", NEARLY_THE_LAST),
    ] {
        at(words, place, |place| {
            call(SPLICE, [out, 0, to, place, 4, 0])
        })
    }
    say(b"    more than there is ", splices(out, to, 100));
    say(b"    from an empty one ", splices(out, to, 100));
    close(into);
    say(b"    and nobody writes ", splices(out, to, 100));
    close(out);
    let [out, into] = pipe();
    whole(call(WRITE, [into, b"ten bytes.".as_ptr() as u64, 10]), 10);
    at(
        b"    ten bytes to nearly the last place ",
        NEARLY_THE_LAST,
        |place| call(SPLICE, [out, 0, to, place, 10, 0]),
    );
    say(b"    so many are still in the pipe ", left_in(out));
    close(into);
    for one in [out, from, to] {
        close(one)
    }
}
/// How many bytes the pipe still has. Then it has none.
fn left_in(out: u64) -> i64 {
    let mut room = [0u8; 20];
    call(READ, [out, room.as_mut_ptr() as u64, 20])
}
/// They go into a file, because there somebody can look at them.
fn random_bytes() {
    title(b"what /dev/urandom gives");
    /// Three pages, and the last one isn't whole.
    const MANY: u64 = 9_000;
    let from = device(c"/dev/urandom");
    let file = file_of(FILE, 0);
    say(b"  sendfile into a file ", sends(file, from, MANY));
    say(b"    they look random ", look_random(file, MANY));
    close(file);
    for (words, moves) in [
        (
            &b"  sendfile into a pipe "[..],
            sends as fn(u64, u64, u64) -> i64,
        ),
        (b"  splice into a pipe ", |to, from, len| {
            splices(from, to, len)
        }),
    ] {
        let file = file_of(FILE, 0);
        let [out, into] = pipe();
        say(words, moves(into, from, MANY));
        say(b"    and from there into a file ", splices(out, file, MANY));
        say(b"    they look random ", look_random(file, MANY));
        for one in [file, out, into] {
            close(one)
        }
    }
    close(from)
}
/// 1 if no two of these places have the same 16 bytes, and none has only zeros. Random bytes do that once in 2^120 times at most.
fn look_random(file: u64, len: u64) -> i64 {
    let places = [0, 512, P, P + 512, 2 * P, len - 16];
    let all = places.map(|place| {
        let mut bytes = [0u8; 16];
        let read = call(PREAD64, [file, bytes.as_mut_ptr() as u64, 16, place]);
        whole(read, 16);
        u128::from_ne_bytes(bytes)
    });
    let mut each = all.iter().enumerate();
    let are_good = each.all(|(nth, one)| *one != 0 && !all[..nth].contains(one));
    are_good.into()
}
/// A call that is to move nothing. Which mistakes does it still hear of?
fn no_bytes() {
    title(b"sendfile of 0 bytes");
    let file = file_of(FILE, 20);
    let folder = must(open(c"/a", 0));
    let [out, into] = pipe();
    let null = device(c"/dev/null");
    let full = device(c"/dev/full");
    for (words, from, to) in [
        (&b"  from a file to a file "[..], file, file),
        (b"  from a folder ", folder, file),
        (b"  from a pipe ", out, file),
        (b"  from /dev/null ", null, file),
        (b"  to a folder ", file, folder),
        (b"  to a pipe ", file, into),
        (b"  to /dev/full ", file, full),
        (b"  to /dev/null ", file, null),
    ] {
        say(words, sends(to, from, 0))
    }
    for one in [file, folder, out, into, null, full] {
        close(one)
    }
}
