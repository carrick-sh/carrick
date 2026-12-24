#![no_std]
#![no_main]

//! It becomes itself as often as its argument says. Each time it writes to a page that has to be all zeros, and opens a
//! descriptor with close-on-exec, which has to get the same number every time.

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
const FCNTL: u64 = number(72, 25);
const EXECVE: u64 = number(59, 221);
const EXIT_GROUP: u64 = number(231, 94);

fn call(n: u64, [first, second, third]: [u64; 3]) -> i64 {
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: none of these calls changes this program's memory.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") first, in("rsi") second, in("rdx") third,
            lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: none of these calls changes this program's memory.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") first => answer, in("x1") second, in("x2") third)
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code, 0, 0]);
    loop {}
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut PAGE: Page = Page([0; 4096]);

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is. Each case gives it an argument.
    let left = unsafe { CStr::from_ptr(*stack.add(2) as *const _) };
    let left = left.to_bytes().iter();
    let left = left.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'));

    let page = (&raw mut PAGE).cast::<u8>();
    for n in 0..4096 {
        // SAFETY: inside this program's own page. Volatile, or the compiler knows what is there.
        unsafe {
            if page.add(n).read_volatile() != 0 {
                exit(2)
            }
            page.add(n).write_volatile(1)
        }
    }
    const F_DUPFD_CLOEXEC: u64 = 1030;
    if call(FCNTL, [1, F_DUPFD_CLOEXEC, 5]) != 5 {
        exit(3)
    }
    if left == 0 {
        let line = b"that was the last one\n";
        call(WRITE, [1, line.as_ptr() as u64, line.len() as u64]);
        exit(0)
    }
    let mut text = [0; 21];
    let mut at = text.len() - 1;
    let mut rest = left - 1;
    loop {
        at -= 1;
        text[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let path = c"/often".as_ptr() as u64;
    let args = [path, text[at..].as_ptr() as u64, 0];
    call(EXECVE, [path, args.as_ptr() as u64, 0]);
    exit(4)
}
