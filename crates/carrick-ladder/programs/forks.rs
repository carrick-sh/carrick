#![no_std]
#![no_main]

//! `forks ROUNDS`: a child is forked, ends, and is collected, so many times. `against-docker` times it, with more of them than a
//! test takes.
//!
//! - `forks ROUNDS MIB`: before that it writes to each page of so many MiB, and has them in use all the time.
//! - `forks ROUNDS MIB written`: after each fork the parent also writes to one of these pages, each time to another one. The child
//!   ends meanwhile, and usually still has the page.
//!
//! In the end it counts what it has written. So whoever has done less says something else.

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
const WRITE: u64 = number(1, 64);
const MMAP: u64 = number(9, 222);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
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

/// Memory of its own that nobody has touched: mmap(2).
fn map(len: usize) -> *mut u8 {
    const PROT_READ_WRITE: u64 = 3;
    const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
    let how = [0, len as u64, PROT_READ_WRITE, MAP_PRIVATE_ANONYMOUS];
    let at = must(call(MMAP, [how[0], how[1], how[2], how[3], u64::MAX, 0]));
    core::ptr::with_exposed_provenance_mut(at as usize)
}

const PAGE: usize = 4096;
/// So many pages after the last one comes the next one that is written to. So the writes don't all go to the same 2 MiB.
const FURTHER: usize = 37;

/// The memory that is in use. Each page begins with a number: how often it was written to.
struct Pages {
    first: *mut u8,
    count: usize,
}
impl Pages {
    /// Writes to each of them once, and reads none before.
    fn new(mib: usize) -> Pages {
        let count = (mib << 20) / PAGE;
        let first = map(count * PAGE);
        let pages = Pages { first, count };
        for n in 0..count {
            // SAFETY: it is inside of that memory, and this program has one thread.
            unsafe { pages.at(n).write_volatile(1) }
        }
        pages
    }
    fn at(&self, n: usize) -> *mut u64 {
        self.first.wrapping_add(n * PAGE).cast()
    }
    fn write_again(&self, round: usize) {
        let at = self.at(round * FURTHER % self.count);
        // SAFETY: as above.
        unsafe { at.write_volatile(at.read_volatile() + 1) }
    }
    fn writes(&self) -> u64 {
        // SAFETY: as above.
        let has = |n| unsafe { self.at(n).read_volatile() };
        (0..self.count).map(has).sum()
    }
}

/// With any other arguments than those above it ends with 2.
fn wrong() -> ! {
    exit(2)
}
/// The arguments behind its name, if there are so many.
fn args(stack: *const u64) -> [Option<&'static str>; 3] {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each. Each is a string.
    let count = unsafe { *stack } as usize;
    if !(2..=4).contains(&count) {
        wrong()
    }
    [2, 3, 4].map(|at| {
        // SAFETY: as above.
        let text = (at <= count).then(|| unsafe { CStr::from_ptr(*stack.add(at) as *const _) })?;
        Some(text.to_str().unwrap_or_else(|_| wrong()))
    })
}
fn number_in(text: &str) -> usize {
    text.parse().unwrap_or_else(|_| wrong())
}

extern "C" fn main(stack: *const u64) -> ! {
    let [rounds, mib, then] = args(stack);
    let rounds = rounds.map_or(0, number_in);
    let pages = mib.map(|mib| Pages::new(number_in(mib)));
    let written = match then {
        None => None,
        Some("written") => pages.as_ref(),
        Some(_) => wrong(),
    };
    for round in 0..rounds {
        let child = fork();
        if child == 0 {
            exit(7)
        }
        if let Some(pages) = written {
            pages.write_again(round)
        }
        if end_of(child) != 7 << 8 {
            exit(1)
        }
    }
    say(b"children that came and went: ", rounds as i64);
    if let Some(pages) = pages {
        say(b"writes that its pages have seen: ", pages.writes() as i64)
    }
    exit(0)
}
