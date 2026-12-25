#![no_std]
#![no_main]

//! What `mmap` and `mprotect` answer to a call with two things wrong, or with one that shows only at the end, and to what only a
//! locked page or the first stack can ask. `maps` has every
//! single mistake of `mmap`, and the pairs that can be made without another mapping. The questions are those of the first
//! review of #4710.

use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {main}",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {main}",
    main = sym main,
);

/// The number of each call on x86-64 and on arm64: syscalls(2).
const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
const WRITE: u64 = number(1, 64);
const MMAP: u64 = number(9, 222);
const MPROTECT: u64 = number(10, 226);
const MUNMAP: u64 = number(11, 215);
const FSTAT: u64 = number(5, 80);

const PRLIMIT64: u64 = number(302, 261);

const EXIT_GROUP: u64 = number(231, 94);

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), in("r9") arg(5), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4), in("x5") arg(5))
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// Its answer, or this program ends with 1.
fn must(answer: i64) -> u64 {
    if answer < 0 {
        exit(1)
    }
    answer as u64
}
/// The words, a number and a newline, all in one `write`.
fn say(words: &[u8], number: i64) {
    let mut line = [0; 128];
    let mut at = line.len() - 1;
    line[at] = b'\n';
    let mut rest = number.unsigned_abs();
    loop {
        at -= 1;
        line[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if number < 0 {
        at -= 1;
        line[at] = b'-';
    }
    for &byte in words.iter().rev() {
        at -= 1;
        line[at] = byte;
    }
    let line = &line[at..];
    if call(WRITE, [1, line.as_ptr() as u64, line.len() as u64]) != line.len() as i64 {
        exit(1)
    }
}

const PAGE: u64 = 4096;
/// A large page of each CPU's first size.
const LARGE: u64 = 2 << 20;
const READ: u64 = 1;
const READ_WRITE: u64 = 3;
const UNKNOWN: u64 = 0x10;
const GROWS_DOWN: u64 = 0x0100_0000;
const GROWS_UP: u64 = 0x0200_0000;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const SHARED_VALIDATE: u64 = 3;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const NORESERVE: u64 = 0x4000;
const LOCKED: u64 = 0x2000;
const HUGETLB: u64 = 0x4_0000;
const FIXED_NOREPLACE: u64 = 0x10_0000;
/// More than any machine has, and less than a program has addresses.
const MUCH: u64 = 1 << 45;
/// Shorter than the user half, and still longer than any gap: the program itself lies 4 MiB above 0.
const NO_GAP: u64 = number(1 << 47, 1 << 48) - (4 << 20);
/// So low that as much as [`MUCH`] fits above it.
const LOW: u64 = 1 << 32;
/// Outside, and inside a page. There's nothing in its top byte.
const OUTSIDE: u64 = number(1 << 62, 1 << 54);

fn map(place: u64, length: u64, flags: u64) -> i64 {
    map_from(place, length, flags, 0)
}
/// No file is there, and still the kernel looks at where in it the mapping should begin.
fn map_from(place: u64, length: u64, flags: u64, offset: u64) -> i64 {
    let flags = ANONYMOUS | flags;
    call(MMAP, [place, length, READ_WRITE, flags, u64::MAX, offset])
}
fn ask(words: &[u8], answer: i64) {
    say(words, answer.min(0))
}
/// `count` new pages, all together.
fn pages(count: u64) -> u64 {
    must(map(0, count * PAGE, PRIVATE))
}
/// 0 if the kernel can write there, or else its error. `fstat` writes less than a page.
fn write_to(place: u64) -> i64 {
    call(FSTAT, [1, place])
}

fn taken() {
    let place = LOW;
    must(map(place, 2 * PAGE, PRIVATE | FIXED));
    let ours = |words: &[u8], length, flags| ask(words, map(place, length, flags));
    ours(
        b"taken, and more than there is ",
        MUCH,
        PRIVATE | FIXED_NOREPLACE,
    );
    ours(
        b"taken, and neither private nor shared ",
        PAGE,
        FIXED_NOREPLACE,
    );
    ours(
        b"taken, and of an unknown size ",
        PAGE,
        PRIVATE | FIXED_NOREPLACE | HUGETLB | 13 << 26,
    );
    ours(b"more than there is, neither private nor shared ", MUCH, 0);
    ours(b"longer than any gap ", NO_GAP, PRIVATE);
    ours(b"  and neither private nor shared ", NO_GAP, 0);
    ours(b"  and without a promise ", NO_GAP, PRIVATE | NORESERVE);
    ours(b"shared, but not a known flag ", PAGE, SHARED_VALIDATE);
    ours(
        b"shared or private, and both ",
        PAGE,
        SHARED | PRIVATE | 0x8,
    );
    say(b"  what was there ", write_to(place));
}
/// Only what is an error on every machine: whether there are large pages is up to its administrator.
fn large() {
    // Enough for one that begins where a large page can.
    let place = must(map(0, 2 * LARGE, PRIVATE)).next_multiple_of(LARGE);
    let inside = place + PAGE;
    let ours = |words: &[u8], place, flags| ask(words, map(place, LARGE, HUGETLB | flags));
    ours(b"a large page of an unknown size ", 0, PRIVATE | 13 << 26);
    ours(b"  neither private nor shared ", 0, 13 << 26);
    ours(b"a large page, fixed inside one ", inside, PRIVATE | FIXED);
    ours(b"  neither private nor shared ", inside, FIXED);
    ours(b"  where another is ", inside, PRIVATE | FIXED_NOREPLACE);
    say(b"  what was there ", write_to(place));
    from_inside(place);
    round_up(place);
    too_many();
    more_than_may_be();
}
/// A limit on all addresses or on data holds before the kernel makes room. So nothing is lost here, wherever the mapping begins in its
/// file, and without a promise it's no other matter.
fn more_than_may_be() {
    const RLIMIT_DATA: u64 = 2;
    const RLIMIT_AS: u64 = 9;
    let place = must(map(0, 2 * LARGE, PRIVATE)).next_multiple_of(LARGE);
    for (words, which) in [
        (
            &b"more addresses than may be, and a large page, fixed "[..],
            RLIMIT_AS,
        ),
        (
            b"more data than may be, and a large page, fixed ",
            RLIMIT_DATA,
        ),
    ] {
        may_have(which, PAGE);
        let ours = |words: &[u8], flags, offset| {
            let flags = PRIVATE | HUGETLB | FIXED | flags;
            ask(words, map_from(place, LARGE, flags, offset));
            say(b"    what was there ", write_to(place))
        };
        ours(words, 0, 0);
        ours(b"  from inside one ", 0, PAGE);
        ours(b"  without a promise ", NORESERVE, 0);
        may_have(which, u64::MAX);
    }
}
/// getrlimit(2): the soft limit is this from now on.
fn may_have(which: u64, bytes: u64) {
    let new = [bytes, u64::MAX];
    must(call(PRLIMIT64, [0, which, new.as_ptr() as u64]));
}
/// An offset has to be a whole page of the size that the mapping has. `place` is taken.
fn from_inside(place: u64) {
    let ours = |words: &[u8], place, length, flags| {
        let flags = PRIVATE | HUGETLB | flags;
        ask(words, map_from(place, length, flags, PAGE))
    };
    ours(b"a large page, from inside one ", 0, LARGE, 0);
    ours(b"  without a promise ", 0, LARGE, NORESERVE);
    ours(b"  longer than all addresses ", 0, 1 << 62, 0);
    ours(b"  longer than any gap ", 0, NO_GAP, 0);
    ours(b"  taken ", place, LARGE, FIXED_NOREPLACE);
    ours(b"  outside ", OUTSIDE, LARGE, FIXED);
    ours(b"  too low ", 0, LARGE, FIXED);
    may_lock(0);
    ours(b"  locked, and nothing may be ", 0, LARGE, LOCKED);
    may_lock(MOST);
    ours(b"  fixed ", place, LARGE, FIXED);
    say(b"  what was there ", write_to(place));
}
/// A length goes up to whole pages, and these are large. `place` is taken.
fn round_up(place: u64) {
    let ours = |words: &[u8], place, length, flags| {
        ask(words, map(place, length, PRIVATE | HUGETLB | flags))
    };
    let all_but = |bytes: u64| 0_u64.wrapping_sub(bytes);
    ours(b"large pages, all but one byte ", 0, all_but(1), 0);
    ours(b"  all but a page ", 0, all_but(PAGE), 0);
    ours(
        b"  one byte more than all but a large page ",
        0,
        all_but(LARGE - 1),
        0,
    );
    ours(b"  all but a large page ", 0, all_but(LARGE), 0);
    ours(
        b"  all but a page, taken ",
        place,
        all_but(PAGE),
        FIXED_NOREPLACE,
    );
    ours(b"  all but a page, outside ", OUTSIDE, all_but(PAGE), FIXED);
}
/// No administrator has set so many aside. The kernel finds that out when it has already made room for them.
fn too_many() {
    let place = LOW;
    let last = LOW + MUCH - PAGE;
    let behind = LOW + MUCH;
    let anew = || {
        for place in [place, last, behind] {
            must(map(place, PAGE, PRIVATE | FIXED));
        }
    };
    let ours = |words: &[u8], flags| {
        anew();
        ask(words, map(place, MUCH, HUGETLB | flags));
        say(b"    the first page ", write_to(place));
        say(b"    the last page ", write_to(last));
        say(b"    the page behind it ", write_to(behind));
    };
    ours(b"too many large pages ", PRIVATE);
    ours(b"  if it's free ", PRIVATE | FIXED_NOREPLACE);
    ours(b"  fixed ", PRIVATE | FIXED);
    ours(b"  neither private nor shared ", FIXED);
    may_lock(PAGE);
    ours(b"  locked, and more than may be ", PRIVATE | FIXED | LOCKED);
    may_lock(MOST);
}
fn protect(place: u64, length: u64, rights: u64) -> i64 {
    call(MPROTECT, [place, length, rights])
}
fn rights() {
    let place = pages(4);
    let hole = place + 2 * PAGE;
    must(call(MUNMAP, [hole, PAGE]));
    say(b"outside, inside a page ", protect(OUTSIDE + 1, PAGE, READ));
    say(b"  and length 0 ", protect(OUTSIDE + 1, 0, READ));
    say(b"outside, length 0 ", protect(OUTSIDE, 0, READ));
    say(
        b"outside, an unknown right ",
        protect(OUTSIDE, PAGE, UNKNOWN),
    );
    let around = 0_u64.wrapping_sub(PAGE);
    say(b"a length that wraps around ", protect(place, around, READ));
    say(b"  an unknown right ", protect(place, around, UNKNOWN));
    say(b"  inside a page ", protect(place + 1, around, READ));
    say(b"  what was there ", write_to(place));
    let both = GROWS_DOWN | GROWS_UP;
    say(
        b"growing down, over a hole ",
        protect(hole, PAGE, READ | GROWS_DOWN),
    );
    say(
        b"growing up, over a hole ",
        protect(hole, PAGE, READ | GROWS_UP),
    );
    say(
        b"growing down, before a hole ",
        protect(place, 3 * PAGE, READ | GROWS_DOWN),
    );
    say(b"  length 0 ", protect(place, 0, READ | GROWS_DOWN));
    say(
        b"  an unknown right ",
        protect(place, PAGE, UNKNOWN | GROWS_DOWN),
    );
    say(b"both ways ", protect(place, PAGE, READ | both));
    say(b"  length 0 ", protect(place, 0, READ | both));
    say(
        b"  a length that wraps around ",
        protect(place, around, READ | both),
    );
    say(b"  what was there ", write_to(place));
}
/// All that is there before the end has its new rights, and it's an error all the same.
fn too_far() {
    for (words, length) in [
        (&b"half of all addresses "[..], 1 << 63),
        (
            b"more than a program has ",
            number(0x7fff_ffff_f000, 0xffff_ffff_f000),
        ),
    ] {
        let place = pages(2);
        words_and_two(words, place, protect(place, length, READ));
    }
    let place = pages(4);
    must(call(MUNMAP, [place + 2 * PAGE, PAGE]));
    words_and_two(b"over a hole ", place, protect(place, 4 * PAGE, READ));
    say(b"  behind it ", write_to(place + 3 * PAGE));
    // The last page that a program has on x86-64. Its stack may be there.
    let last = (1 << 47) - 2 * PAGE;
    map(last, PAGE, PRIVATE | FIXED_NOREPLACE);
    say(b"the last page ", protect(last, PAGE, READ_WRITE));
    say(b"  and one behind it ", protect(last, 2 * PAGE, READ_WRITE));
}
fn words_and_two(words: &[u8], place: u64, answer: i64) {
    say(words, answer);
    say(b"  the first page ", write_to(place));
    say(b"  the second page ", write_to(place + PAGE));
}
/// How many bytes a program without privileges may lock: prlimit(2).
fn may_lock(bytes: u64) {
    const MEMLOCK: u64 = 8;
    let new = [bytes, MOST];
    must(call(PRLIMIT64, [0, MEMLOCK, new.as_ptr() as u64]));
}
/// What every program here may lock when it begins.
const MOST: u64 = 8 << 20;
/// Each asks for more than it may have.
fn locked() {
    let place = LOW;
    must(map(place, 2 * PAGE, PRIVATE | FIXED));
    let ours = |words: &[u8], length, flags| ask(words, map(place, length, LOCKED | flags));
    const MORE: u64 = 4 * PAGE;
    may_lock(MORE);
    ours(b"locked, as much as may be ", MORE, PRIVATE);
    ours(b"locked, and a byte more ", MORE + 1, PRIVATE);
    ours(b"  taken ", MORE + 1, PRIVATE | FIXED_NOREPLACE);
    ours(b"  neither private nor shared ", MORE + 1, 0);
    ours(b"  more than there is ", MUCH, PRIVATE);
    ours(b"  longer than any gap ", NO_GAP, PRIVATE);
    may_lock(0);
    ours(b"locked, and nothing may be ", PAGE, PRIVATE);
    ours(b"  taken ", PAGE, PRIVATE | FIXED_NOREPLACE);
    ours(b"  neither private nor shared ", PAGE, 0);
    say(b"  what was there ", write_to(place));
}
/// The first stack grows down, and so do the rights that are given to a page of it.
fn stack() {
    let here = 0_u8;
    let page = (&raw const here as u64 & !(PAGE - 1)) - 16 * PAGE;
    // As far as this it has to be there.
    let below = page - 4 * PAGE;
    say(b"a stack, 20 pages down ", write_to(below));
    say(b"  growing up ", protect(page, PAGE, READ | GROWS_UP));
    say(b"  growing down ", protect(page, PAGE, READ | GROWS_DOWN));
    say(b"  that page ", write_to(page));
    say(b"  below it ", write_to(below));
    say(b"  above it ", write_to(page + PAGE));
}
extern "C" fn main(_: *const u64) -> ! {
    taken();
    large();
    rights();
    too_far();
    locked();
    stack();
    exit(0)
}
