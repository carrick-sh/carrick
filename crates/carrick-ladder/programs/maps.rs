#![no_std]
#![no_main]

//! What `mmap`, `munmap`, `mprotect` and `brk` refuse. mmap(2), mprotect(2) and brk(2) have an error for each mistake, but they
//! don't say which one a program hears that makes two. So `mmap` gets every pair of mistakes that can be made at once. The rest
//! asks what a refused call has done already, who looks at an address's top byte, and how close the heap may come to a mapping.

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
const FSTAT: u64 = number(5, 80);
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
const READ_WRITE: u64 = 3;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
/// Longer than any address space, and also a place outside each of them. On arm64 it has nothing in its top byte.
const FAR: u64 = number(1 << 62, 1 << 54);
/// In the top byte, where arm64 lets a program keep a mark of its own. Not every call then looks away.
const MARK: u64 = 1 << 62;

fn words(some: &[u8]) {
    if call(WRITE, [1, some.as_ptr() as u64, some.len() as u64]) != some.len() as i64 {
        exit(1)
    }
}
/// `count` new pages, all together.
fn pages(count: u64) -> u64 {
    let ours = [
        0,
        count * PAGE,
        READ_WRITE,
        PRIVATE | ANONYMOUS,
        u64::MAX,
        0,
    ];
    must(call(MMAP, ours))
}
/// 0 if the kernel can write there, or else its error. `fstat` writes less than a page.
fn write_to(place: u64) -> i64 {
    call(FSTAT, [1, place])
}

/// One thing that is wrong with a call of `mmap`.
#[derive(Clone, Copy)]
enum Wrong {
    Descriptor,
    Kind,
    Offset,
    Zero,
    Far,
    Inside,
    Empty,
    Long,
}
use Wrong::*;
const EACH: [Wrong; 8] = [Descriptor, Kind, Offset, Zero, Far, Inside, Empty, Long];
impl Wrong {
    fn name(self) -> &'static [u8] {
        match self {
            Descriptor => b"a missing descriptor",
            Kind => b"neither private nor shared",
            Offset => b"an offset inside a page",
            Zero => b"fixed at 0",
            Far => b"fixed outside",
            Inside => b"fixed inside a page",
            Empty => b"length 0",
            Long => b"too long",
        }
    }
    fn put(self, [place, length, _, flags, descriptor, offset]: &mut [u64; 6]) {
        match self {
            Descriptor => {
                *flags &= !ANONYMOUS;
                *descriptor = 99
            }
            Kind => *flags &= !PRIVATE,
            Offset => *offset = 1,
            Zero => {
                *flags |= FIXED;
                *place = 0
            }
            Far => {
                *flags |= FIXED;
                *place = FAR
            }
            // Behind the two that name a place, and so at theirs.
            Inside => {
                *flags |= FIXED;
                *place += 1
            }
            Empty => *length = 0,
            Long => *length = FAR,
        }
    }
}

fn mmap() {
    let place = pages(1);
    let right = [place, PAGE, READ_WRITE, PRIVATE | ANONYMOUS, u64::MAX, 0];
    say(b"nothing wrong ", call(MMAP, right).min(0));
    for (at, one) in EACH.into_iter().enumerate() {
        let mut args = right;
        one.put(&mut args);
        words(one.name());
        say(b" ", call(MMAP, args).min(0));
        for two in EACH.into_iter().skip(at + 1) {
            if matches!((one, two), (Zero, Far) | (Empty, Long)) {
                continue;
            }
            let mut args = args;
            two.put(&mut args);
            words(one.name());
            words(b", ");
            words(two.name());
            say(b" ", call(MMAP, args).min(0));
        }
    }
    let [_, length, rights, flags, none, offset] = right;
    let inside = must(call(MMAP, [place + 1, length, rights, flags, none, offset]));
    say(
        b"a hint inside a page is that far inside: ",
        (inside % PAGE) as i64,
    );
    let ignored = call(MMAP, [place, length, rights, flags, 99, offset]);
    say(b"anonymous, with a missing descriptor ", ignored.min(0));
    let unknown = call(MMAP, [place, length, rights | 0x100, flags, none, offset]);
    say(b"an unknown right ", unknown.min(0));
    let unknown = call(MMAP, [place, length, rights, flags | 1 << 40, none, offset]);
    say(b"an unknown flag ", unknown.min(0));
}

fn munmap() {
    let place = pages(4);
    say(b"munmap, length 0 ", call(MUNMAP, [place, 0]));
    say(b"munmap, inside a page ", call(MUNMAP, [place + 1, PAGE]));
    say(b"munmap, too long ", call(MUNMAP, [place, FAR]));
    say(b"munmap, outside ", call(MUNMAP, [FAR, PAGE]));
    say(
        b"munmap, a page and a byte ",
        call(MUNMAP, [place, PAGE + 1]),
    );
    say(b"  the second page ", write_to(place + PAGE));
    say(b"  the third page ", write_to(place + 2 * PAGE));
    say(b"munmap, nothing there ", call(MUNMAP, [place, PAGE]));
    say(b"munmap, partly there ", call(MUNMAP, [place, 4 * PAGE]));
    say(b"  the fourth page ", write_to(place + 3 * PAGE));
}

fn mprotect() {
    const READ_ONLY: u64 = 1;
    const UNKNOWN: u64 = 0x100;
    let place = pages(3);
    let hole = place + PAGE;
    must(call(MUNMAP, [hole, PAGE]));
    let ask =
        |words: &[u8], place, length, rights| say(words, call(MPROTECT, [place, length, rights]));
    ask(b"mprotect, length 0 ", place, 0, READ_ONLY);
    ask(b"mprotect, inside a page ", place + 1, PAGE, READ_ONLY);
    ask(b"mprotect, an unknown right ", place, PAGE, UNKNOWN);
    ask(b"mprotect, a hole ", hole, PAGE, READ_ONLY);
    ask(b"mprotect, too long ", place, FAR, READ_WRITE);
    ask(
        b"mprotect, length 0, inside a page ",
        place + 1,
        0,
        READ_ONLY,
    );
    ask(b"mprotect, length 0, an unknown right ", place, 0, UNKNOWN);
    ask(b"mprotect, length 0, a hole ", hole, 0, READ_ONLY);
    ask(
        b"mprotect, a hole, inside a page ",
        hole + 1,
        PAGE,
        READ_ONLY,
    );
    ask(b"mprotect, a hole, an unknown right ", hole, PAGE, UNKNOWN);
    ask(
        b"mprotect, too long, an unknown right ",
        place,
        FAR,
        UNKNOWN,
    );
    say(b"  the first page ", write_to(place));
    ask(b"mprotect, over the hole ", place, 3 * PAGE, READ_ONLY);
    say(b"  the page before it ", write_to(place));
    say(b"  the page behind it ", write_to(place + 2 * PAGE));
}

fn marked() {
    let place = pages(1);
    let marked = place | MARK;
    let fixed = PRIVATE | ANONYMOUS | FIXED;
    say(b"marked, fstat ", write_to(marked));
    let again = call(MMAP, [marked, PAGE, READ_WRITE, fixed, u64::MAX, 0]);
    say(b"marked, mmap ", again.min(0));
    say(b"marked, mprotect ", call(MPROTECT, [marked, PAGE, 1]));
    say(b"  the page ", write_to(place));
    must(call(MPROTECT, [place, PAGE, READ_WRITE]));
    say(b"marked, munmap ", call(MUNMAP, [marked, PAGE]));
    say(b"  the page ", write_to(place));
}

fn brk() {
    let heap = |end: u64| call(BRK, [end]) as u64;
    let start = heap(0);
    let grown = |end: u64| heap(end).wrapping_sub(start) as i64;
    say(b"brk starts inside a page by ", (start % PAGE) as i64);
    say(b"brk below its start ", grown(start - PAGE));
    say(b"brk outside ", grown(FAR));
    say(b"brk by a byte ", grown(start + 1));
    say(b"  its page ", write_to(start));
    say(b"brk back to its start ", grown(start));
    say(b"  its page ", write_to(start));
    let wall = start + 8 * PAGE;
    let fixed = PRIVATE | ANONYMOUS | FIXED;
    if must(call(MMAP, [wall, PAGE, READ_WRITE, fixed, u64::MAX, 0])) != wall {
        exit(1)
    }
    say(b"a mapping at ", (wall - start) as i64);
    say(b"brk over it ", grown(wall + 2 * PAGE));
    say(b"brk up to it ", grown(wall));
    say(b"brk up to a page before it ", grown(wall - PAGE));
    say(b"brk a byte further ", grown(wall - PAGE + 1));
}

extern "C" fn main(_: *const u64) -> ! {
    mmap();
    munmap();
    mprotect();
    marked();
    brk();
    exit(0)
}
