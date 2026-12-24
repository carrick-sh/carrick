#![no_std]
#![no_main]

//! A fork copies private memory, and that includes a page that nobody has touched yet, or that nobody may touch just now. After
//! the fork, each process sees only what was there before it, and what it wrote itself: mmap(2), fork(2).
//!
//! In each case, a parent and its child take turns on the same page, and say what they read. The cases are the private ones of the
//! old carrick's `fork_untouched_anon.c` (#3415). Its others share memory or read a file.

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
const READ: u64 = number(0, 63);
const WRITE: u64 = number(1, 64);
const CLOSE: u64 = number(3, 57);
const MMAP: u64 = number(9, 222);
const MPROTECT: u64 = number(10, 226);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const UNAME: u64 = number(63, 160);
const EXIT_GROUP: u64 = number(231, 94);
const PIPE2: u64 = number(293, 59);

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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// How this child ended: wait(2) has the bits.
fn end_of(child: u64) -> u32 {
    let mut status = 0;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child {
        exit(1)
    }
    status
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
/// How many bytes came, 0 or 1.
fn take(from: u64) -> i64 {
    let mut byte = 0u8;
    call(READ, [from, &raw mut byte as u64, 1])
}
fn give(to: u64) -> i64 {
    call(WRITE, [to, b".".as_ptr() as u64, 1])
}
/// Memory of its own that nobody has touched: mmap(2).
fn map(len: usize, protection: u64) -> *mut u8 {
    const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
    let at = must(call(
        MMAP,
        [
            0,
            len as u64,
            protection,
            MAP_PRIVATE_ANONYMOUS,
            u64::MAX,
            0,
        ],
    ));
    core::ptr::with_exposed_provenance_mut(at as usize)
}

const PAGE: usize = 4096;
const NONE: u64 = 0;
const READ_WRITE: u64 = 3;

#[derive(Clone, Copy, PartialEq)]
enum Who {
    Parent,
    Child,
}
use Who::*;
#[derive(Clone, Copy)]
enum What {
    /// Says what is in the first byte of this page.
    Read(usize),
    Write(usize, u8),
    /// Now it may read and write this page.
    Open(usize),
}
use What::*;

fn protect(at: *mut u8, len: usize, protection: u64) {
    must(call(MPROTECT, [at as u64, len as u64, protection]));
}
fn write(at: *mut u8, byte: u8) {
    // SAFETY: each caller below has memory there, and may write to it.
    unsafe { at.write_volatile(byte) }
}

/// Forks, and both go through `steps`. Each does its own, and none before the one ahead of it is done.
fn take_turns(memory: *mut u8, steps: &[(Who, What)]) {
    let to = [pipe(), pipe()];
    let child = fork();
    let me = if child == 0 { Child } else { Parent };
    // Only the other one writes for me. If it ends, so does what I read.
    must(call(CLOSE, [to[me as usize][1]]));
    let mut turn = steps.first().map_or(me, |step| step.0);
    for &(who, what) in steps {
        if who != turn {
            // The other one's turn begins, or mine does.
            if turn == me {
                must(give(to[who as usize][1]));
            } else if take(to[me as usize][0]) != 1 {
                exit(1)
            }
            turn = who;
        }
        if who != me {
            continue;
        }
        match what {
            Read(page) => {
                // SAFETY: each case below opens the page before it reads it.
                let byte = unsafe { memory.add(page * PAGE).read_volatile() };
                say(
                    if me == Child {
                        b"  child reads "
                    } else {
                        b"  parent reads "
                    },
                    byte.into(),
                );
            }
            Write(page, byte) => write(memory.wrapping_add(page * PAGE), byte),
            Open(page) => protect(memory.wrapping_add(page * PAGE), PAGE, READ_WRITE),
        }
    }
    if me == Child {
        exit(0)
    }
    if end_of(child) != 0 {
        exit(1)
    }
}

/// Both open a page that nobody may touch, find what was there, and write.
const BOTH_OPEN: &[(Who, What)] = &[
    (Child, Open(0)),
    (Child, Read(0)),
    (Child, Write(0, 2)),
    (Parent, Open(0)),
    (Parent, Read(0)),
    (Parent, Write(0, 1)),
    (Child, Read(0)),
    (Parent, Read(0)),
];

#[repr(C, align(4096))]
struct Page([u8; PAGE]);
/// It comes with the program's file.
static mut WITH_THE_PROGRAM: Page = Page([9; PAGE]);

extern "C" fn main(_: *const u64) -> ! {
    say(b"nobody touched it, and only the child writes: ", 1);
    take_turns(
        map(PAGE, READ_WRITE),
        &[(Child, Write(0, 2)), (Child, Read(0)), (Parent, Read(0))],
    );
    say(b"both write, the child first: ", 2);
    take_turns(
        map(PAGE, READ_WRITE),
        &[
            (Child, Write(0, 2)),
            (Parent, Read(0)),
            (Parent, Write(0, 1)),
            (Child, Read(0)),
            (Parent, Read(0)),
        ],
    );
    say(b"both write, the parent first: ", 3);
    take_turns(
        map(PAGE, READ_WRITE),
        &[
            (Parent, Write(0, 1)),
            (Child, Read(0)),
            (Child, Write(0, 2)),
            (Parent, Read(0)),
            (Child, Read(0)),
        ],
    );

    say(b"one of four pages was written before the fork: ", 4);
    let four = map(4 * PAGE, READ_WRITE);
    write(four.wrapping_add(PAGE), 9);
    take_turns(
        four,
        &[
            (Child, Read(1)),
            (Child, Write(0, 2)),
            (Child, Write(1, 2)),
            (Child, Write(2, 2)),
            (Child, Write(3, 2)),
            (Parent, Read(0)),
            (Parent, Read(1)),
            (Parent, Read(2)),
            (Parent, Read(3)),
        ],
    );
    say(b"the kernel wrote it before the fork: ", 5);
    let name = map(PAGE, READ_WRITE);
    must(call(UNAME, [name as u64]));
    take_turns(
        name,
        &[(Child, Read(0)), (Child, Write(0, 2)), (Parent, Read(0))],
    );

    say(b"nobody may touch it: ", 6);
    take_turns(map(PAGE, NONE), BOTH_OPEN);
    say(b"nobody may touch it any more, and nobody had: ", 7);
    let closed = map(PAGE, READ_WRITE);
    protect(closed, PAGE, NONE);
    take_turns(closed, BOTH_OPEN);
    say(b"nobody may touch it any more, and it has 9: ", 8);
    let closed = map(PAGE, READ_WRITE);
    write(closed, 9);
    protect(closed, PAGE, NONE);
    take_turns(closed, BOTH_OPEN);
    say(b"the same, opened and closed once more: ", 9);
    let closed = map(PAGE, READ_WRITE);
    write(closed, 9);
    for protection in [NONE, READ_WRITE, NONE] {
        protect(closed, PAGE, protection);
    }
    take_turns(closed, BOTH_OPEN);
    say(b"the same, and it came with the program: ", 10);
    let page = (&raw mut WITH_THE_PROGRAM).cast();
    protect(page, PAGE, NONE);
    take_turns(page, BOTH_OPEN);

    say(b"one page inside of 4 MiB that nobody may touch: ", 11);
    let arena = map(4 << 20, NONE);
    let page = arena.wrapping_add(2 << 20);
    protect(page, PAGE, READ_WRITE);
    write(page, 9);
    protect(page, PAGE, NONE);
    take_turns(
        page,
        &[
            (Child, Open(0)),
            (Child, Read(0)),
            (Child, Open(1)),
            (Child, Read(1)),
            (Child, Write(0, 2)),
            (Parent, Open(0)),
            (Parent, Read(0)),
        ],
    );

    say(
        b"the child writes what its parent never touched, and forks: ",
        12,
    );
    let page = map(PAGE, READ_WRITE);
    let child = fork();
    if child == 0 {
        write(page, 9);
        protect(page, PAGE, NONE);
        take_turns(page, BOTH_OPEN);
        exit(0)
    }
    if end_of(child) != 0 {
        exit(1)
    }
    take_turns(page, &[(Parent, Read(0)), (Child, Read(0))]);
    exit(0)
}
