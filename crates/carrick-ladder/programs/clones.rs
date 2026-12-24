#![no_std]
#![no_main]

//! What `clone` refuses, and what comes of a child that it makes in an unusual way. clone(2) has an error for each mistake, but it
//! doesn't say which one a program hears that makes two, or what becomes of the child if its number can't be written down.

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
const GETPID: u64 = number(39, 172);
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

const WNOHANG: u64 = 1;
/// Also children that don't tell their end with SIGCHLD: wait(2).
const ALL: u64 = 1 << 30;
const SIGCHLD: u64 = 17;
const VM: u64 = 0x100;
const FS: u64 = 0x200;
const SIGHAND: u64 = 0x800;
const PIDFD: u64 = 0x1000;
const PARENT: u64 = 0x8000;
const THREAD: u64 = 0x1_0000;
const NEWNS: u64 = 0x2_0000;
const PARENT_SETTID: u64 = 0x10_0000;
const DETACHED: u64 = 0x40_0000;
const CHILD_SETTID: u64 = 0x100_0000;
const NEWUSER: u64 = 0x1000_0000;
const NEWPID: u64 = 0x2000_0000;
/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;

/// On the caller's own stack, as a fork is. The last two arguments change places between the CPUs: clone(2).
fn clone(flags: u64, for_the_parent: u64, for_the_child: u64) -> i64 {
    let last = if cfg!(target_arch = "x86_64") {
        [for_the_child, 0]
    } else {
        [0, for_the_child]
    };
    call(CLONE, [flags, 0, for_the_parent, last[0], last[1]])
}
/// 0 if there is a child, or else the error. The child ends at once.
fn tried(words: &[u8], flags: u64) {
    let child = clone(flags, 0, 0);
    if child == 0 {
        exit(0)
    }
    say(words, child.min(0));
    if child > 0 {
        must(call(WAIT4, [child as u64, 0, ALL]));
    }
}

fn refused() {
    tried(b"handlers without memory ", SIGCHLD | SIGHAND);
    tried(b"a thread without handlers ", SIGCHLD | THREAD | VM);
    tried(b"a sibling of process 1 ", SIGCHLD | PARENT);
    tried(b"new mounts ", SIGCHLD | NEWNS);
    tried(b"new mounts and a shared root ", SIGCHLD | NEWNS | FS);
    tried(b"new numbers ", SIGCHLD | NEWPID);
    tried(b"new numbers and a sibling ", SIGCHLD | NEWPID | PARENT);
    tried(
        b"new numbers, handlers without memory ",
        SIGCHLD | NEWPID | SIGHAND,
    );
    tried(b"new users and a shared root ", SIGCHLD | NEWUSER | FS);
    tried(
        b"new mounts, handlers without memory ",
        SIGCHLD | NEWNS | SIGHAND,
    );
    tried(
        b"a descriptor in the parent's number's place ",
        SIGCHLD | PIDFD | PARENT_SETTID,
    );
    tried(
        b"a descriptor for a detached child ",
        SIGCHLD | PIDFD | DETACHED,
    );
    say(
        b"a descriptor, nowhere to put it ",
        clone(SIGCHLD | PIDFD, NOWHERE, 0),
    );
    say(
        b"a child is left ",
        call(WAIT4, [u64::MAX, 0, ALL | WNOHANG]),
    );
}

/// A child whose end tells itself with this signal. Is it one of those that a plain `wait4` waits for?
fn telling(words: &[u8], signal: u64) {
    let child = clone(signal, 0, 0);
    if child == 0 {
        exit(0)
    }
    say(words, child.min(0));
    if child < 0 {
        return;
    }
    let child = child as u64;
    let plain = call(WAIT4, [child, 0, 0]);
    say(b"  a plain wait ", plain.min(0));
    if plain < 0 {
        say(b"  a wait for all ", call(WAIT4, [child, 0, ALL]).min(0));
    }
}

/// Where a child finds its number, and its parent the child's.
fn numbers() {
    let mut number = 0u32;
    let here = &raw mut number;
    let seen = || {
        // SAFETY: it's ours, and the kernel is done with it.
        unsafe { here.read_volatile() }
    };
    let child = clone(SIGCHLD | PARENT_SETTID, here as u64, 0);
    if child == 0 {
        // The parent's number was written before the memory was copied, or not.
        exit((seen() != 0) as u64)
    }
    say(
        b"its number for the parent ",
        (child > 0 && seen() as i64 == child) as i64,
    );
    ends(child, b"  the child sees it too ");
    // SAFETY: it's ours.
    unsafe { here.write_volatile(0) }
    let child = clone(SIGCHLD | CHILD_SETTID, 0, here as u64);
    if child == 0 {
        // Without a number, this isn't it.
        exit((seen() as i64 == call(GETPID, [])) as u64)
    }
    say(
        b"its number for the child, seen by the parent ",
        seen() as i64,
    );
    ends(child, b"  seen by the child ");
    let child = clone(SIGCHLD | PARENT_SETTID, NOWHERE, 0);
    if child == 0 {
        exit(5)
    }
    say(
        b"its number for the parent, nowhere to put it ",
        child.min(0),
    );
    ends(child, b"  the child ends with ");
    let child = clone(SIGCHLD | CHILD_SETTID, 0, NOWHERE);
    if child == 0 {
        exit(6)
    }
    say(
        b"its number for the child, nowhere to put it ",
        child.min(0),
    );
    ends(child, b"  the child ends with ");
}
/// The code that it ends with, or -1 and less if there is none.
fn ends(child: i64, words: &[u8]) {
    let mut status = 0u32;
    let answer = call(WAIT4, [child as u64, &raw mut status as u64]);
    let code = if answer < 0 {
        answer
    } else {
        (status >> 8) as i64
    };
    say(words, code);
}

extern "C" fn main(_: *const u64) -> ! {
    refused();
    telling(b"a child that tells nobody ", 0);
    telling(b"a child that tells it with SIGTERM's number ", 15);
    telling(b"a child that tells it with 65 ", 65);
    telling(b"a child that tells it with 255 ", 255);
    numbers();
    exit(0)
}
