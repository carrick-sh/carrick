#![no_std]
#![no_main]

//! What `mmap`, `munmap`, `mprotect` and `brk` do when they aren't refused: `maps` has the refusals. How much may be promised,
//! where a mapping goes, what stays of the bytes, and a heap that isn't one mapping any more. The questions are those of #4701.
//!
//! With an argument, a child changes its heap, and its parent looks at its own.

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
const BRK: u64 = number(12, 214);
const UNAME: u64 = number(63, 160);
const READ_CALL: u64 = number(0, 63);
const CLOSE: u64 = number(3, 57);
const PIPE2: u64 = number(293, 59);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const SIGCHLD: u64 = 17;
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
const NONE: u64 = 0;
const READ: u64 = 1;
const READ_WRITE: u64 = 3;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const NORESERVE: u64 = 0x4000;
const FIXED_NOREPLACE: u64 = 0x10_0000;
/// More than any machine has, and less than a program has addresses.
const MUCH: u64 = 1 << 45;

fn map(place: u64, length: u64, rights: u64, more: u64) -> i64 {
    let flags = PRIVATE | ANONYMOUS | more;
    call(MMAP, [place, length, rights, flags, u64::MAX, 0])
}
fn protect(place: u64, length: u64, rights: u64) -> i64 {
    call(MPROTECT, [place, length, rights])
}
/// `count` places with nothing in them, one behind the other.
fn hole(count: u64) -> u64 {
    let place = must(map(0, count * PAGE, NONE, 0));
    must(call(MUNMAP, [place, count * PAGE]));
    place
}
/// `count` new pages, all together. They begin with `a`, `b` and so on.
fn letters(count: u64) -> u64 {
    let place = must(map(0, count * PAGE, READ_WRITE, 0));
    for page in 0..count {
        put(place + page * PAGE, b'a' + page as u8)
    }
    place
}
fn put(place: u64, byte: u8) {
    // SAFETY: a page of ours, which may be written. If it isn't, the program ends, and that's an answer too.
    unsafe { (place as *mut u8).write_volatile(byte) }
}
fn words(some: &[u8]) {
    if call(WRITE, [1, some.as_ptr() as u64, some.len() as u64]) != some.len() as i64 {
        exit(1)
    }
}
/// What each of these pages begins with: a letter, `0` for a zero, and `-` if not even the kernel can read there.
fn see(what: &[u8], place: u64, pages: u64) {
    words(what);
    for page in 0..pages {
        at(place + page * PAGE)
    }
    words(b"\n")
}
/// The same for one byte. The kernel looks first, and it writes nothing that isn't a letter.
fn at(place: u64) {
    // Through a pipe, because the kernel has to copy the byte there. It says so if it can't.
    let mut ends = [0_i32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, 0]));
    let [from, to] = ends.map(|end| end as u64);
    let mut byte = b'-';
    if call(WRITE, [to, place, 1]) == 1 {
        must(call(READ_CALL, [from, &raw mut byte as u64, 1]));
        // SAFETY: the kernel has just written there.
        byte = unsafe { (&raw const byte).read_volatile() };
        if byte == 0 {
            byte = b'0'
        }
    }
    must(call(CLOSE, [from]));
    must(call(CLOSE, [to]));
    words(&[byte])
}
/// 0 if the kernel can write there, or else its error. `uname` writes less than a page.
fn write_to(place: u64) -> i64 {
    call(UNAME, [place])
}

/// Each asks for more than there is, and touches nothing of it.
fn promises() {
    let ask = |what: &[u8], rights, more| {
        let place = map(0, MUCH, rights, more);
        say(what, place.min(0));
        if place > 0 {
            must(call(MUNMAP, [place as u64, MUCH]));
        }
    };
    ask(b"much to write ", READ_WRITE, 0);
    ask(b"much to write, without a promise ", READ_WRITE, NORESERVE);
    ask(b"much to read ", READ, 0);
    ask(b"much without rights ", NONE, 0);
    let open = |what: &[u8], rights, more| {
        let place = must(map(0, MUCH, rights, more));
        say(what, protect(place, MUCH, READ_WRITE));
        must(call(MUNMAP, [place, MUCH]));
    };
    open(b"  and then to write ", NONE, 0);
    open(b"  the same without a promise ", NONE, NORESERVE);
    open(b"  from reading ", READ, 0);
    // A page, and right behind it more than there is.
    let place = must(map(0, MUCH, NONE, 0));
    must(map(place, PAGE, READ, FIXED));
    let both = protect(place, MUCH, READ_WRITE);
    say(b"a page, and much behind it, to write ", both);
    say(b"  the page ", write_to(place));
    must(call(MUNMAP, [place, MUCH]));
    let heap = call(BRK, [0]);
    let after = call(BRK, [heap as u64 + MUCH]);
    say(b"a heap that large grows by ", after - heap);
}

fn places() {
    let free = hole(4);
    let there = |got: i64, place: u64| i64::from(must(got) == place);
    say(
        b"a hint that is free is taken ",
        there(map(free, PAGE, READ_WRITE, 0), free),
    );
    say(
        b"a hint that is taken ",
        there(map(free, PAGE, READ_WRITE, 0), free),
    );
    say(
        b"a hint that is half taken ",
        there(map(free, 2 * PAGE, READ_WRITE, 0), free),
    );
    let hint = hole(1);
    let got = must(map(hint + 5, PAGE, READ_WRITE, 0));
    say(
        b"a hint inside a page takes that page ",
        i64::from(got == hint),
    );
    let outside = must(map(1 << 60, PAGE, READ_WRITE, 0));
    say(b"a hint outside is outside ", i64::from(outside >= 1 << 60));
    let low = must(map(PAGE, PAGE, READ_WRITE, 0));
    say(b"a hint at the second page gives ", low as i64);
    let again = must(map(PAGE, PAGE, READ_WRITE, 0));
    say(b"  and once more, the same ", i64::from(again == low));
    say(
        b"fixed at the second page ",
        map(PAGE, PAGE, READ_WRITE, FIXED),
    );
    let first = must(map(0, PAGE, READ_WRITE, 0));
    let second = must(map(0, PAGE, READ_WRITE, 0));
    say(
        b"two without a hint are apart by ",
        second.wrapping_sub(first) as i64,
    );
    must(call(MUNMAP, [first, PAGE]));
    let third = must(map(0, PAGE, READ_WRITE, 0));
    say(
        b"what is given back is taken again ",
        i64::from(third == first),
    );

    let place = letters(3);
    must(map(place + PAGE, PAGE, READ_WRITE, FIXED));
    see(b"fixed over the middle: ", place, 3);
    let over = |at: u64| map(at, PAGE, READ_WRITE, FIXED_NOREPLACE);
    say(b"fixed, but not over another ", over(place));
    must(call(MUNMAP, [place + PAGE, PAGE]));
    say(b"  inside a page ", over(place + PAGE + 1));
    let there = over(place + PAGE) as u64 == place + PAGE;
    say(b"  where nothing is ", i64::from(there));
    see(b"  now: ", place, 3);
    let place = letters(2);
    let neither = [place, 2 * PAGE, READ_WRITE, ANONYMOUS | FIXED, u64::MAX, 0];
    say(b"fixed, and refused ", call(MMAP, neither));
    see(b"  what was there: ", place, 2);
    let place = hole(3);
    must(map(place, PAGE + 1, READ_WRITE, FIXED));
    see(b"a page and a byte: ", place, 3);
}

fn rights() {
    const WRITE_ONLY: u64 = 2;
    const SEMAPHORES: u64 = 8;
    const GROWS_DOWN: u64 = 0x0100_0000;
    const GROWS_UP: u64 = 0x0200_0000;
    let place = letters(3);
    say(
        b"the middle without rights ",
        protect(place + PAGE, PAGE, NONE),
    );
    see(b"  now: ", place, 3);
    say(b"  and back ", protect(place + PAGE, PAGE, READ_WRITE));
    see(b"  now: ", place, 3);
    say(b"a byte only to read ", protect(place, 1, READ));
    say(b"  its page ", write_to(place));
    say(b"  the next one ", write_to(place + PAGE));
    let place = letters(1);
    say(b"only to write ", protect(place, PAGE, WRITE_ONLY));
    see(b"  the kernel reads: ", place, 1);
    say(
        b"for semaphores ",
        protect(place, PAGE, READ_WRITE | SEMAPHORES),
    );
    say(b"growing down ", protect(place, PAGE, READ | GROWS_DOWN));
    say(b"growing up ", protect(place, PAGE, READ | GROWS_UP));
    let new = must(map(0, PAGE, NONE, 0));
    see(b"a new page without rights: ", new, 1);
    must(protect(new, PAGE, READ));
    see(b"  then to read: ", new, 1);
    say(b"  to write ", write_to(new));
}

fn heap() {
    let ends = |end: u64| call(BRK, [end]) as u64;
    let start = ends(0);
    let page = |n: u64| start + n * PAGE;
    // How far the end is from the start.
    let now = |what: &[u8], end: u64| say(what, ends(end).wrapping_sub(start) as i64);
    now(b"a heap of 100 bytes ", start + 100);
    put(start + 50, b'q');
    put(start + 4000, b'r');
    now(b"  down to 10 ", start + 10);
    now(b"  and up again ", start + 100);
    words(b"  bytes 50 and 4000: ");
    at(start + 50);
    at(start + 4000);
    words(b"\n");
    now(b"to two pages ", page(2));
    put(page(1), b'z');
    now(b"  a page less ", page(1));
    see(b"  now: ", start, 2);
    now(b"  and again ", page(2));
    see(b"  now: ", start, 2);

    now(b"to four pages ", page(4));
    put(page(3), b'k');
    must(call(MUNMAP, [page(1), PAGE]));
    now(b"a hole in it, and the end is ", 0);
    now(b"  a page more ", page(5));
    see(b"  now: ", start, 5);
    now(b"  down over the hole ", start);
    see(b"  now: ", start, 5);

    now(b"to three pages ", page(3));
    put(page(2), b'k');
    must(map(page(1), PAGE, READ_WRITE, FIXED));
    put(page(1), b'm');
    see(b"  with another mapping in it: ", start, 3);
    now(b"  down over that ", page(1));
    see(b"  now: ", start, 3);
    now(b"  and up again ", page(3));
    see(b"  now: ", start, 3);

    now(b"to one page ", page(1));
    must(protect(start, PAGE, READ));
    now(b"  that can only be read, and one more ", page(2));
    say(b"  the first ", write_to(start));
    say(b"  the new one ", write_to(page(1)));
    now(b"  down to nothing ", start);

    now(b"to four pages ", page(4));
    must(call(MUNMAP, [page(3), PAGE]));
    now(b"the last is gone, and the end is ", 0);
    now(b"  down by that page ", page(3));
    now(b"  down by a byte ", page(4) - 1);
    now(b"  down by two ", page(2));
    now(b"  up to five ", page(5));
    see(b"  now: ", start, 5);
    must(call(MUNMAP, [page(0), 5 * PAGE]));
    now(b"all is gone, and the end is ", 0);
    now(b"  down to the start ", start);
    now(b"  up by a page ", page(6));
    see(b"  now: ", start, 6);
    now(b"  down to one ", page(1));
    now(b"to a page and a byte ", page(1) + 1);
    say(b"  the second page ", write_to(page(1)));

    // Something of the program's own where the heap would grow.
    let wall = page(4);
    must(map(wall, PAGE, READ_WRITE, FIXED));
    put(wall, b'w');
    now(b"up to a page before another mapping ", page(3));
    now(b"  a page further ", page(4));
    must(call(MUNMAP, [wall, PAGE]));
    now(b"  once that is gone ", page(4));
}

/// The child's heap is its own.
fn child() {
    let start = must(call(BRK, [0]));
    let grown = |end: u64| call(BRK, [end]) - start as i64;
    say(b"the parent's heap ", grown(start + PAGE));
    put(start, b'p');
    let child = must(call(CLONE, [SIGCHLD]));
    if child == 0 {
        say(b"the child's ", grown(0));
        see(b"  now: ", start, 1);
        put(start, b'c');
        say(b"  it grows ", grown(start + 3 * PAGE));
        exit(0)
    }
    if call(WAIT4, [child]) != child as i64 {
        exit(2)
    }
    say(b"the parent's again ", grown(0));
    see(b"  now: ", start, 2);
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: Linux puts the count of arguments there: execve(2).
    if unsafe { *stack } > 1 {
        child()
    } else {
        promises();
        places();
        rights();
        heap()
    }
    exit(0)
}
