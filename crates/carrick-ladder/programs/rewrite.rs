#![no_std]
#![no_main]

//! A process with 64 MiB forks, and writes to all of its pages while the child lives. Then the child looks at each page: it has to
//! have what was there at the fork. All of that happens as often as its argument says. `against-docker` will time it, with more
//! rounds than a test takes.
//!
//! The old carrick ran out of memory when such a process forked again and again (#4394).

use core::{arch::asm, ffi::CStr, panic::PanicInfo};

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
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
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
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
/// How many bytes came, 0 or 1.
fn take(from: u64) -> i64 {
    let mut byte = 0u8;
    call(READ, [from, &raw mut byte as u64, 1])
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

const LEN: usize = 64 << 20;
const PAGE: usize = 4096;
const PAGES: usize = LEN / PAGE;

/// How often it does that: its one argument. With any other arguments it ends with 2.
fn rounds(stack: *const u64) -> i64 {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let (count, second) = unsafe { (*stack, *stack.add(2)) };
    if count != 2 {
        exit(2)
    }
    // SAFETY: there are two, and each is a string.
    let digits = unsafe { CStr::from_ptr(second as *const _) }.to_str();
    match digits.map(str::parse) {
        Ok(Ok(rounds)) => rounds,
        _ => exit(2),
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    let rounds = rounds(stack);
    let memory = map(LEN, 3);
    let write_all = |byte: u8| {
        for page in 0..PAGES {
            // SAFETY: it is inside of the memory above, and this program has one thread.
            unsafe { memory.add(page * PAGE).write_volatile(byte) }
        }
    };
    let pages_with = |byte: u8| {
        // SAFETY: as above.
        let has = |page: &usize| unsafe { memory.add(page * PAGE).read_volatile() == byte };
        (0..PAGES).filter(has).count() as i64
    };
    write_all(0);
    for round in 1..=rounds {
        // Each round has another byte than the one before it.
        let (before, now) = ((round - 1) as u8, round as u8);
        let written = pipe();
        let child = fork();
        if child == 0 {
            close(written[1]);
            must(take(written[0]));
            say(
                b"child: pages as they were at the fork: ",
                pages_with(before),
            );
            exit(0)
        }
        close(written[0]);
        write_all(now);
        close(written[1]);
        if end_of(child) != 0 {
            exit(1)
        }
        say(b"parent: pages with what it wrote: ", pages_with(now));
    }
    exit(0)
}
