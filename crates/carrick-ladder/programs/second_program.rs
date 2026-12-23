#![no_std]
#![no_main]

//! What `first_program` becomes. It says which arguments and which environment it got, and what is in a page that
//! nobody has written since it began. It ends with 7.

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
const EXIT_GROUP: u64 = number(231, 94);

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: neither call changes memory.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: neither call changes memory.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2))
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// The two, and a newline, all in one `write`.
fn say(words: &[u8], text: &[u8]) {
    let mut line = [0; 96];
    let mut len = 0;
    for &byte in words.iter().chain(text).chain(b"\n") {
        line[len] = byte;
        len += 1;
    }
    if call(WRITE, [1, line.as_ptr() as u64, len as u64]) != len as i64 {
        exit(1)
    }
}
/// Says each string, up to a null pointer. Returns what is behind that.
unsafe fn strings(words: &[u8], mut at: *const u64) -> *const u64 {
    // SAFETY: that's how a program's first stack is.
    unsafe {
        while *at != 0 {
            say(words, CStr::from_ptr(*at as *const _).to_bytes());
            at = at.add(1);
        }
        at.add(1)
    }
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut PAGE: Page = Page([0; 4096]);

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, and then the environment.
    unsafe {
        let env = strings(b"second: argument ", stack.add(1));
        strings(b"second: environment ", env);
    }
    let page = (&raw const PAGE).cast::<u8>();
    // SAFETY: inside this program's own page. Volatile, or the compiler knows that nobody has written there.
    let clean = (0..4096).all(|n| unsafe { page.add(n).read_volatile() } == 0);
    let found: &[u8] = if clean { b"zeros" } else { b"something" };
    say(b"second: its page has ", found);
    exit(7)
}
