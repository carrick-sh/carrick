#![no_std]
#![no_main]

//! `ends HOW N`: so many children come and go, and each ends in this way. Up to four live at once. Then process 1 says that they
//! have gone, and writes more to its other output than any pipe holds. So whoever doesn't read that finds it still alive, with
//! nothing left to do.
//!
//! - `exit`: a child ends by itself.
//! - `orphan`: it leaves a child of its own, and process 1 waits for that one too.
//! - `exec`: it becomes another program, which is this one with another argument, and that one ends.
//! - `kill`: process 1 kills it. Every second one says before that that it's there, so it has begun, and it sleeps by then or will
//!   soon. The others are killed right after the `fork`, and on one CPU none of those has begun.
//!
//! Every second child begins a session of its own, and so a group.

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
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const SETSID: u64 = number(112, 157);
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
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
/// Somebody has to say one byte there.
fn hear(from: u64) {
    let byte = 0u8;
    if call(READ, [from, &raw const byte as u64, 1]) != 1 {
        exit(1)
    }
}
/// It returns once nobody can write there any more.
fn wait_for_the_end_of(from: u64) {
    let byte = 0u8;
    must(call(READ, [from, &raw const byte as u64, 1]));
}
/// How some child ended.
fn end_of_any() -> u32 {
    let mut status = 0;
    must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
    status
}
/// So many live at once.
const AT_ONCE: u64 = 4;
/// Far more than a pipe holds, and all that is on the way there.
const FILL: usize = 256 << 10;

#[derive(Clone, Copy, PartialEq)]
enum How {
    Exits,
    LeavesAnOrphan,
    Becomes,
    IsKilled,
}
use How::*;
impl How {
    fn of(word: &[u8]) -> How {
        match word {
            b"exit" => Exits,
            b"orphan" => LeavesAnOrphan,
            b"exec" => Becomes,
            b"kill" => IsKilled,
            _ => exit(2),
        }
    }
    /// So many processes end for each child.
    fn ends(self) -> u64 {
        if self == LeavesAnOrphan { 2 } else { 1 }
    }
    /// How each of them ends, as wait(2) has it.
    fn status(self) -> u32 {
        if self == IsKilled {
            SIGKILL as u32
        } else {
            CODE << 8
        }
    }
}
const SIGKILL: u64 = 9;
/// Whoever ends by itself ends with this.
const CODE: u32 = 7;

/// One child, which ends as it was told. It's the one with this number.
fn child(how: How, number: u64) {
    let says = (how == IsKilled && number % 2 == 1).then(pipe);
    let child = fork();
    if child != 0 {
        if let Some([from, to]) = says {
            must(call(CLOSE, [to]));
            hear(from);
            must(call(CLOSE, [from]));
        }
        if how == IsKilled {
            must(call(KILL, [child, SIGKILL]));
        }
        return;
    }
    if number % 2 == 1 {
        must(call(SETSID, []));
    }
    match how {
        Exits => {}
        LeavesAnOrphan => {
            let parent = pipe();
            if fork() == 0 {
                must(call(CLOSE, [parent[1]]));
                wait_for_the_end_of(parent[0])
            }
        }
        Becomes => {
            let path = c"/ends".as_ptr() as u64;
            let args = [path, c"became".as_ptr() as u64, 0];
            let env = [0u64];
            call(EXECVE, [path, args.as_ptr() as u64, env.as_ptr() as u64]);
            exit(1)
        }
        IsKilled => {
            if let Some([_, to]) = says {
                must(call(WRITE, [to, c"!".as_ptr() as u64, 1]));
            }
            // It has the writing end itself, so this never ends.
            wait_for_the_end_of(pipe()[0]);
            exit(1)
        }
    }
    exit(CODE.into())
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, and then a null pointer.
    let args = unsafe {
        match *stack {
            2 => exit(CODE.into()),
            3 => {}
            _ => exit(2),
        }
        [2, 3].map(|n| CStr::from_ptr(*stack.add(n) as *const _).to_bytes())
    };
    let [how, all] = args;
    let how = How::of(how);
    let digits = all.iter();
    let all = digits.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'));

    // Open and close one pipe before counting so every way to end — including `kill`, which opens
    // a pipe for every second child — begins with the same two closed low descriptor places.
    let [from, to] = pipe();
    must(call(CLOSE, [from]));
    must(call(CLOSE, [to]));

    let mut well = 0;
    let mut wait_for = |children: u64| {
        for _ in 0..children * how.ends() {
            well += i64::from(end_of_any() == how.status());
        }
    };
    for n in 0..all {
        if n >= AT_ONCE {
            wait_for(1)
        }
        child(how, n);
    }
    wait_for(all.min(AT_ONCE));
    say(b"processes that ended as they should: ", well);
    let dots = [b'.'; 1024];
    let mut left = FILL;
    while left > 0 {
        left -= must(call(WRITE, [2, dots.as_ptr() as u64, dots.len() as u64])) as usize;
    }
    exit(0)
}
