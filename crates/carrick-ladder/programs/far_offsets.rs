#![no_std]
#![no_main]

//! mmap(2): where a mapping begins in its file, and EOVERFLOW. The page knows that only for 32-bit machines, where length and offset
//! together are too many pages for a number.
//!
//! Real Linux says it here too, for large pages without a file: they count as one, and a file ends before 2^63 bytes. What was at a fixed
//! place is still there then. If only the offset isn't one of a large page, it's gone.
//!
//! Only what is an error on every machine is asked: whether there are large pages is up to its administrator.

mod shared;
use shared::*;

const READ_WRITE: u64 = 3;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const LOCKED: u64 = 0x2000;
const HUGETLB: u64 = 0x4_0000;
const FIXED_NOREPLACE: u64 = 0x10_0000;
/// `MAP_HUGE_SHIFT`: no CPU has pages of 8 KiB.
const UNKNOWN_SIZE: u64 = 13 << 26;
const RLIMIT_DATA: u64 = 2;
const RLIMIT_MEMLOCK: u64 = 8;
const RLIMIT_AS: u64 = 9;

const ONE: u64 = PAGE as u64;
/// A large page of each CPU's first size.
const LARGE: u64 = 2 << 20;
/// No file is longer than a byte less.
const END: u64 = 1 << 63;
const LAST_PAGE: u64 = END - ONE;
/// All of the mappings here go to this place. A large page can begin there.
const PLACE: u64 = 1 << 32;

fn map(place: u64, length: u64, flags: u64, offset: u64) -> i64 {
    let flags = ANONYMOUS | flags;
    call(MMAP, [place, length, READ_WRITE, flags, u64::MAX, offset])
}
/// Two large pages' room, and in its first byte is a letter.
fn anew() {
    must(map(PLACE, 2 * LARGE, PRIVATE | FIXED, 0));
    // SAFETY: that was just mapped, and nobody else has it.
    unsafe { (PLACE as *mut u8).write_volatile(b'x') }
}
/// What `mmap` says, and whether the letter is still there.
fn ask(words: &[u8], place: u64, length: u64, flags: u64, offset: u64) {
    anew();
    say(words, map(place, length, flags, offset).min(0));
    see(b"    what was there ", PLACE, 1);
}
/// getrlimit(2): the soft limit is this from now on.
fn may_have(which: u64, bytes: u64) {
    let mut most = [0u64; 2];
    must(call(PRLIMIT64, [0, which, 0, most.as_mut_ptr() as u64]));
    most[0] = bytes.min(most[1]);
    must(call(PRLIMIT64, [0, which, most.as_ptr() as u64, 0]));
}

fn main(_: Start) {
    const LARGE_PAGES: u64 = PRIVATE | HUGETLB;
    let fixed = |words: &[u8], length, offset| {
        ask(words, PLACE, length, LARGE_PAGES | FIXED, offset);
    };
    title(b"ONE LARGE PAGE, FIXED");
    fixed(
        b"  a page before the last one of a file ",
        LARGE,
        END - LARGE - ONE,
    );
    fixed(b"  the last one of a file ", LARGE, END - LARGE);
    fixed(b"  a page behind that ", LARGE, END - LARGE + ONE);
    fixed(b"  the last page of a file ", LARGE, LAST_PAGE);
    fixed(b"  the end of a file ", LARGE, END);
    fixed(b"  the last page of all ", LARGE, 0_u64.wrapping_sub(ONE));
    fixed(
        b"  the last large page of all ",
        LARGE,
        0_u64.wrapping_sub(LARGE),
    );
    title(b"A SHORT LENGTH, AND A BYTE MORE THAN ONE");
    fixed(b"  a byte, a page too early ", 1, END - LARGE - ONE);
    fixed(b"  a byte, and it's too far ", 1, END - LARGE);
    fixed(
        b"  two pages, a page too early ",
        LARGE + 1,
        END - 2 * LARGE - ONE,
    );
    fixed(
        b"  two pages, and it's too far ",
        LARGE + 1,
        END - 2 * LARGE,
    );

    title(b"TOO FAR, AND SOMETHING ELSE");
    let too_far = |words: &[u8], place, length, flags| {
        ask(words, place, length, HUGETLB | flags, LAST_PAGE);
    };
    too_far(b"  anywhere ", 0, LARGE, PRIVATE);
    too_far(b"  taken ", PLACE, LARGE, PRIVATE | FIXED_NOREPLACE);
    too_far(
        b"  inside a large page ",
        PLACE + ONE,
        LARGE,
        PRIVATE | FIXED,
    );
    too_far(
        b"  a large page of an unknown size ",
        PLACE,
        LARGE,
        PRIVATE | FIXED | UNKNOWN_SIZE,
    );
    too_far(b"  no length ", PLACE, 0, PRIVATE | FIXED);
    too_far(
        b"  longer than all addresses ",
        PLACE,
        1 << 62,
        PRIVATE | FIXED,
    );
    too_far(b"  neither private nor shared ", PLACE, LARGE, FIXED);
    may_have(RLIMIT_MEMLOCK, ONE);
    too_far(
        b"  locked, and more than may be ",
        PLACE,
        LARGE,
        PRIVATE | FIXED | LOCKED,
    );
    may_have(RLIMIT_MEMLOCK, u64::MAX);
    for (words, which) in [
        (&b"  more addresses than may be "[..], RLIMIT_AS),
        (b"  more data than may be ", RLIMIT_DATA),
    ] {
        anew();
        may_have(which, ONE);
        let flags = PRIVATE | HUGETLB | FIXED;
        say(words, map(PLACE, 2 * LARGE, flags, LAST_PAGE));
        may_have(which, u64::MAX);
        see(b"    what was there ", PLACE, 1);
    }

    title(b"ORDINARY PAGES WITHOUT A FILE");
    ask(
        b"  the last page of a file ",
        PLACE,
        ONE,
        PRIVATE | FIXED,
        LAST_PAGE,
    );
    ask(
        b"  the last page of all ",
        PLACE,
        ONE,
        PRIVATE | FIXED,
        0_u64.wrapping_sub(ONE),
    );
}
