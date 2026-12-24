#![no_std]
#![no_main]

//! mremap(2): a range of memory gets longer or shorter, or moves. The page doesn't say what is left after a call that fails, nor where a
//! range goes that moves by itself, so nobody asks for that address.
//!
//! Since Linux 6.17 a range of several mappings can be moved, if it stays as long as it is. So nobody asks for that. EAGAIN needs
//! memory that is locked, and depends on a limit.

mod shared;
use shared::*;

const MUNMAP: u64 = number(11, 215);
const MREMAP: u64 = number(25, 216);

const MAYMOVE: u64 = 1;
const FIXED: u64 = 2;
const DONTUNMAP: u64 = 4;

const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const SHARED_ANONYMOUS: u64 = 0x21;
const MAP_FIXED: u64 = 0x10;
const LEN: u64 = PAGE as u64;

/// A room of so many pages that nobody else has. Whatever is mapped in it is at an address that this program has chosen.
struct Room(u64);
/// How many pages a room has.
const ROOM: u64 = 16;
impl Room {
    fn new() -> Room {
        let all = [0, ROOM * LEN, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
        let room = Room(must(call(MMAP, all)));
        room.clear();
        room
    }
    /// Nothing is there any more. This program has one thread and maps nothing of its own accord, so nobody else takes the place.
    fn clear(&self) {
        must(call(MUNMAP, [self.0, ROOM * LEN]));
    }
    fn page(&self, which: u64) -> u64 {
        self.0 + which * LEN
    }
    /// So many pages from this one on. The first byte of each says which it is, from 1.
    fn map(&self, from: u64, count: u64, kind: u64) -> u64 {
        let at = self.page(from);
        let args = [at, count * LEN, READ_WRITE, kind | MAP_FIXED, u64::MAX, 0];
        if must(call(MMAP, args)) != at {
            exit(1)
        }
        for which in 0..count {
            // SAFETY: it has just been mapped, to be written.
            unsafe { ((at + which * LEN) as *mut u8).write_volatile(which as u8 + 1) }
        }
        at
    }
    fn private(&self, from: u64, count: u64) -> u64 {
        self.map(from, count, PRIVATE_ANONYMOUS)
    }
}
/// What isn't given is 0.
fn mremap<const N: usize>(args: [u64; N]) -> i64 {
    call(MREMAP, args)
}
/// The first byte of a page, or -14 if nobody can read there. The kernel finds that out, so that no signal comes.
fn first_byte(at: u64) -> i64 {
    let pipe = PipeOfBytes::new();
    let answer = call(WRITE, [pipe.into, at, 1]);
    let mut byte = 0u8;
    if answer == 1 {
        must(call(READ, [pipe.out, &raw mut byte as u64, 1]));
    }
    pipe.close();
    if answer == 1 { byte.into() } else { answer }
}
struct PipeOfBytes {
    out: u64,
    into: u64,
}
impl PipeOfBytes {
    fn new() -> PipeOfBytes {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64]));
        let [out, into] = ends.map(u64::from);
        PipeOfBytes { out, into }
    }
    fn close(self) {
        must(call(CLOSE, [self.out]));
        must(call(CLOSE, [self.into]));
    }
}
/// What is in the first bytes of so many pages.
fn say_pages(at: u64, count: u64) {
    for which in 0..count {
        say(b"      page ", which as i64);
        say(b"        begins with ", first_byte(at + which * LEN));
    }
}
/// 1 if it's this address, or 0, or the error.
fn say_moved(words: &[u8], answer: i64, to: u64) {
    say(words, is(answer, to));
}

fn in_its_place() {
    let room = Room::new();
    let at = room.private(0, 2);
    title(b"two pages, and room behind them");
    say_moved(b"  the same length ", mremap([at, 2 * LEN, 2 * LEN, 0]), at);
    say_moved(b"  four pages ", mremap([at, 2 * LEN, 4 * LEN, 0]), at);
    say_pages(at, 5);
    say_moved(b"  one page ", mremap([at, 4 * LEN, LEN, 0]), at);
    say_pages(at, 2);
    say_moved(
        b"  a byte more than a page ",
        mremap([at, LEN, LEN + 1, 0]),
        at,
    );
    say_pages(at, 3);
    say_moved(b"  a byte ", mremap([at, 2 * LEN, 1, 0]), at);
    say_pages(at, 2);
    room.clear();
    let at = room.private(0, 2);
    let behind = room.private(2, 1);
    title(b"two pages, and something behind them");
    say(b"  three pages ", mremap([at, 2 * LEN, 3 * LEN, 0]));
    say_pages(at, 3);
    say_moved(b"  one page ", mremap([at, 2 * LEN, LEN, 0]), at);
    say(b"    what was behind them begins with ", first_byte(behind));
    say_moved(b"  two pages again ", mremap([at, LEN, 2 * LEN, 0]), at);
    say_pages(at, 3);
    title(b"only a part of a mapping gets longer");
    room.clear();
    let at = room.private(0, 3);
    say(b"  the first page of three ", mremap([at, LEN, 2 * LEN, 0]));
    say_moved(
        b"  the last one ",
        mremap([at + 2 * LEN, LEN, 2 * LEN, 0]),
        at + 2 * LEN,
    );
    say_pages(at, 5);
    room.clear();
}
/// With MREMAP_MAYMOVE, and only then, it goes elsewhere if there is no room.
fn elsewhere() {
    let room = Room::new();
    let at = room.private(0, 2);
    let behind = room.private(2, 1);
    title(b"MREMAP_MAYMOVE, and something is behind them");
    let answer = mremap([at, 2 * LEN, 3 * LEN, MAYMOVE]);
    say(b"  three pages ", answer.min(0));
    let to = must(answer);
    say(b"    in the same place ", (to == at).into());
    say(b"    at the beginning of a page ", (to % LEN == 0).into());
    say_pages(to, 3);
    title(b"    where they were");
    say_pages(at, 2);
    say(b"    what was behind them begins with ", first_byte(behind));
    must(call(MUNMAP, [to, 3 * LEN]));
    room.clear();
    let at = room.private(0, 2);
    title(b"MREMAP_MAYMOVE, and there is room");
    say_moved(
        b"  three pages stay ",
        mremap([at, 2 * LEN, 3 * LEN, MAYMOVE]),
        at,
    );
    say_moved(
        b"  one page stays ",
        mremap([at, 3 * LEN, LEN, MAYMOVE]),
        at,
    );
    room.clear();
}
fn to_a_place() {
    let room = Room::new();
    let to = room.page(8);
    title(b"MREMAP_FIXED, to where nothing is");
    for (words, new) in [
        (&b"  as many pages "[..], 2),
        (b"  one page more ", 3),
        (b"  one page fewer ", 1),
    ] {
        let at = room.private(0, 2);
        say_moved(
            words,
            mremap([at, 2 * LEN, new * LEN, MAYMOVE | FIXED, to]),
            to,
        );
        say_pages(to, 3);
        title(b"    where they were");
        say_pages(at, 2);
        room.clear();
    }
    let at = room.private(0, 2);
    room.private(8, 4);
    title(b"to where something is");
    say_moved(
        b"  one page to the middle of it ",
        mremap([at, LEN, LEN, MAYMOVE | FIXED, to + LEN]),
        to + LEN,
    );
    // SAFETY: it has moved there, and may be written.
    unsafe { ((to + LEN) as *mut u8).write_volatile(9) }
    say_pages(to, 4);
    title(b"    where it was, and its neighbour");
    say_pages(at, 2);
    room.clear();
    title(b"to a wrong place");
    let at = room.private(0, 2);
    let old = [at, 2 * LEN, 2 * LEN];
    let fixed = |to: u64, flags: u64| mremap([old[0], old[1], old[2], flags, to]);
    say(b"  where it is ", fixed(at, MAYMOVE | FIXED));
    say(
        b"  a page further, on itself ",
        fixed(at + LEN, MAYMOVE | FIXED),
    );
    say(
        b"  in the middle of a page ",
        fixed(to + 1, MAYMOVE | FIXED),
    );
    say(
        b"  the kernel's memory ",
        fixed(KERNELS & !(LEN - 1), MAYMOVE | FIXED),
    );
    say(b"  without MREMAP_MAYMOVE ", fixed(to, FIXED));
    say(
        b"  a place that nobody has asked for ",
        is(fixed(to + 1, 0), at),
    );
    title(b"  the pages are where they were");
    say_pages(at, 2);
    title(b"  and nothing is there");
    say_pages(to, 2);
    room.clear();
}
/// It leaves the old range there, with nothing in it.
fn leaves_the_old() {
    let room = Room::new();
    let to = room.page(8);
    let at = room.private(0, 2);
    let both = MAYMOVE | DONTUNMAP;
    title(b"MREMAP_DONTUNMAP");
    say_moved(
        b"  to a place ",
        mremap([at, 2 * LEN, 2 * LEN, both | FIXED, to]),
        to,
    );
    say_pages(to, 2);
    title(b"    where they were");
    say_pages(at, 3);
    room.clear();
    let at = room.private(0, 2);
    let answer = mremap([at, 2 * LEN, 2 * LEN, both]);
    say(b"  anywhere ", answer.min(0));
    let elsewhere = must(answer);
    say(b"    in the same place ", (elsewhere == at).into());
    say_pages(elsewhere, 2);
    must(call(MUNMAP, [elsewhere, 2 * LEN]));
    // Since Linux 5.13 that isn't only for private pages. The old address still has what both share.
    let shared = room.map(4, 2, SHARED_ANONYMOUS);
    say_moved(
        b"  shared pages, to a place ",
        mremap([shared, 2 * LEN, 2 * LEN, both | FIXED, to]),
        to,
    );
    say_pages(to, 2);
    title(b"    where they were");
    say_pages(shared, 2);
    say(b"  another length ", mremap([at, 2 * LEN, LEN, both]));
    say(
        b"  without MREMAP_MAYMOVE ",
        mremap([at, 2 * LEN, 2 * LEN, DONTUNMAP]),
    );
    room.clear();
}
/// An old length of 0 gives the same pages a second address, if they can be shared.
fn a_second_address() {
    let room = Room::new();
    let to = room.page(8);
    let fixed = MAYMOVE | FIXED;
    let at = room.map(0, 2, SHARED_ANONYMOUS);
    title(b"no old length, and shared pages");
    say_moved(
        b"  a second address ",
        mremap([at, 0, 2 * LEN, fixed, to]),
        to,
    );
    say_pages(to, 2);
    // SAFETY: it's mapped now, to be written.
    unsafe { (to as *mut u8).write_volatile(9) }
    say(b"    written there, and read here ", first_byte(at));
    say(b"  without MREMAP_MAYMOVE ", mremap([at, 0, LEN, 0]));
    room.clear();
    let at = room.private(0, 2);
    title(b"no old length, and private pages");
    say(b"  MREMAP_MAYMOVE ", mremap([at, 0, 2 * LEN, MAYMOVE]));
    say(b"  and MREMAP_FIXED ", mremap([at, 0, 2 * LEN, fixed, to]));
    say(b"  no flag ", mremap([at, 0, 2 * LEN, 0]));
    say_pages(at, 2);
    room.clear();
}
/// A range of two mappings, the second one with other rights. It can only get shorter where it is.
fn two_mappings() {
    let room = Room::new();
    let to = room.page(8);
    for (words, gap) in [
        (&b"two mappings, one after the other"[..], 0),
        (b"two mappings, and a hole between them", 1),
    ] {
        title(words);
        let new = || {
            room.clear();
            let at = room.private(0, 1);
            let second = room.private(1 + gap, 2);
            must(call(MPROTECT, [second, 2 * LEN, 1]));
            at
        };
        let all = (3 + gap) * LEN;
        let at = new();
        say_moved(b"  one page ", mremap([at, all, LEN, 0]), at);
        say_pages(at, 3 + gap);
        let at = new();
        say_moved(b"  one page fewer ", mremap([at, all, all - LEN, 0]), at);
        say_pages(at, 3 + gap);
        for (words, len, flags) in [
            (&b"  one page more "[..], all + LEN, 0),
            (b"    MREMAP_MAYMOVE ", all + LEN, MAYMOVE),
            (b"    and MREMAP_FIXED ", all + LEN, MAYMOVE | FIXED),
            (b"  MREMAP_DONTUNMAP ", all, MAYMOVE | DONTUNMAP),
        ] {
            let at = new();
            say(words, mremap([at, all, len, flags, to]).min(0));
        }
        say_pages(at, 3 + gap);
    }
    // If the old range has a hole, that is gone on Linux 6.12 and still there on 7.3, so nobody asks.
    title(b"no new length, MREMAP_FIXED, and something is where the pages should go");
    room.clear();
    let at = room.private(0, 1);
    room.private(8, 3);
    say(b"  ", mremap([at, LEN, 0, MAYMOVE | FIXED, to]));
    say_pages(to, 3);
    room.clear();
}
fn rights_go_with_it() {
    let room = Room::new();
    let (at, to) = (room.private(0, 1), room.page(8));
    title(b"a page that may only be read");
    must(call(MPROTECT, [at, LEN, 1]));
    say_moved(
        b"  it moves, and gets longer ",
        mremap([at, LEN, 2 * LEN, MAYMOVE | FIXED, to]),
        to,
    );
    say_pages(to, 2);
    // The kernel writes 2 numbers there, or it can't.
    say(b"    somebody may write to the first ", call(PIPE2, [to]));
    say(b"    or to the second ", call(PIPE2, [to + LEN]));
    room.clear();
}
fn mistakes() {
    let room = Room::new();
    let at = room.private(0, 2);
    title(b"each flag alone");
    for bit in 0..33 {
        // The first one is right, and the next two need it.
        say(b"  bit ", bit);
        say(
            b"    ",
            mremap([at, LEN, LEN, 1 << bit, room.page(8)]).min(0),
        );
        say(b"    with MREMAP_MAYMOVE ", {
            let answer = mremap([at, 2 * LEN, 2 * LEN, 1 << bit | MAYMOVE, room.page(8)]);
            room.clear();
            if answer > 0 && !(room.0..room.page(ROOM)).contains(&(answer as u64)) {
                must(call(MUNMAP, [answer as u64, 2 * LEN]));
            }
            room.private(0, 2);
            answer.min(0)
        });
    }
    const WRONG: u64 = 1 << 5;
    title(b"wrong numbers");
    for (words, args) in [
        (&b"  no new length "[..], [at, LEN, 0, 0]),
        (b"  no new length, MREMAP_MAYMOVE ", [at, LEN, 0, MAYMOVE]),
        (
            b"  an address in the middle of a page ",
            [at + 1, LEN, LEN, 0],
        ),
        (b"  the largest new length ", [at, LEN, u64::MAX, MAYMOVE]),
        // For 2^63 and 2^47, Linux 6.12 says ENOMEM and 7.3 says EINVAL, so nobody asks.
        (b"  the largest old length ", [at, u64::MAX, LEN, 0]),
        (b"  a wrong flag, and no new length ", [at, LEN, 0, WRONG]),
        (
            b"  a wrong flag, and a wrong address ",
            [at + 1, LEN, LEN, WRONG],
        ),
    ] {
        say(words, mremap(args).min(0));
    }
    title(b"where nothing is");
    let hole = room.page(4);
    for (words, args) in [
        (&b"  the same length "[..], [hole, LEN, LEN, 0]),
        (b"  longer ", [hole, LEN, 2 * LEN, 0]),
        (b"  longer, MREMAP_MAYMOVE ", [hole, LEN, 2 * LEN, MAYMOVE]),
        (b"  shorter ", [hole, 2 * LEN, LEN, 0]),
        (b"  no old length ", [hole, 0, LEN, MAYMOVE]),
        (b"  no new length ", [hole, LEN, 0, 0]),
        (b"  address 0 ", [0, LEN, LEN, 0]),
        (
            b"  the kernel's memory ",
            [KERNELS & !(LEN - 1), LEN, LEN, 0],
        ),
        (
            b"  it begins there, and goes into the hole ",
            [at + LEN, 2 * LEN, 3 * LEN, 0],
        ),
    ] {
        say(words, mremap(args).min(0));
    }
    title(b"  the two pages are as before");
    say_pages(at, 3);
    room.clear();
}

fn main(_: Start) {
    no_core_dumps();
    in_its_place();
    elsewhere();
    to_a_place();
    leaves_the_old();
    a_second_address();
    two_mappings();
    rights_go_with_it();
    mistakes();
}
