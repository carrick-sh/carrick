#![no_std]
#![no_main]

//! A child that becomes another program. It asks for one that isn't there first, and has to go on after that. Then
//! it asks for `/second_program`, with two arguments and one string of environment. Nothing of this program may be
//! left then, and `second_program` looks. The parent waits, says how its child ended, and ends with 0.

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
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);

/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

/// What isn't given is 0. So `clone` gets no stack and no thread pointer, in whichever order it wants them.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4))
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
/// The words, a number, and a newline, all in one `write`.
fn say(words: &[u8], number: i64) {
    let mut digits = [0; 20];
    let mut left = number.unsigned_abs();
    let mut from = digits.len();
    loop {
        from -= 1;
        digits[from] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    let sign: &[u8] = if number < 0 { b"-" } else { b"" };
    let mut line = [0; 96];
    let mut len = 0;
    for &byte in words.iter().chain(sign).chain(&digits[from..]).chain(b"\n") {
        line[len] = byte;
        len += 1;
    }
    if call(WRITE, [1, line.as_ptr() as u64, len as u64]) != len as i64 {
        exit(1)
    }
}

/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// The code that this child ended with. It has to be the one that the wait finds, and to have ended by itself.
fn code_of(child: u64) -> u8 {
    let mut status = 0u32;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child || status & 0xff != 0 {
        exit(1)
    }
    (status >> 8) as u8
}

/// Its own page. `second_program` has one in the same place, and has to find zeros there.
#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut PAGE: Page = Page([0; 4096]);

/// It returns only if it failed.
fn execve(path: &CStr, args: [&CStr; 3], env: &CStr) -> i64 {
    let [first, second, third] = args.map(|arg| arg.as_ptr() as u64);
    let (args, env) = ([first, second, third, 0], [env.as_ptr() as u64, 0]);
    let path = path.as_ptr() as u64;
    call(EXECVE, [path, args.as_ptr() as u64, env.as_ptr() as u64])
}

extern "C" fn main(_: *const u64) -> ! {
    // SAFETY: it is this program's own page. Volatile, or the compiler leaves it out.
    unsafe { (&raw mut PAGE).cast::<u8>().write_volatile(1) }
    let child = fork();
    if child == 0 {
        let args = [c"second_program", c"one", c"and two"];
        let nothing = execve(c"/no_such_program", args, c"A=1");
        say(b"child: no such program is ", nothing);
        say(
            b"child: execve is ",
            execve(c"/second_program", args, c"A=1"),
        );
        exit(1)
    }
    say(b"parent: the child ended with ", code_of(child).into());
    exit(0)
}
