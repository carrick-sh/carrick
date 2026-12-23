#![no_std]
#![no_main]

//! Has 100 MiB that nobody has used before, writes a byte into each page of them, and says how many pages that were.
//! What else is in a page has to be 0. `touches none` does all the same, but writes into no page.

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

const PAGE: usize = 4096;
const PAGES: usize = (100 << 20) / PAGE;
#[repr(C, align(4096))]
struct New([[u8; PAGE]; PAGES]);
static mut NEW: New = New([[0; PAGE]; PAGES]);

#[cfg(target_arch = "x86_64")]
const WRITE: u64 = 1;
#[cfg(target_arch = "x86_64")]
const EXIT_GROUP: u64 = 231;
#[cfg(target_arch = "aarch64")]
const WRITE: u64 = 64;
#[cfg(target_arch = "aarch64")]
const EXIT_GROUP: u64 = 94;

fn call([n, a, b, c]: [u64; 4]) -> u64 {
    let answer;
    // SAFETY: these two calls change nothing in this program's memory.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") a, in("rsi") b, in("rdx") c,
            lateout("rcx") _, lateout("r11") _)
    }
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") a => answer, in("x1") b, in("x2") c)
    }
    answer
}
fn exit(code: u64) -> ! {
    call([EXIT_GROUP, code, 0, 0]);
    loop {}
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments there are, and the place of each.
    let none = unsafe { *stack > 1 && *(*stack.add(2) as *const u8) == b'n' };
    let new = (&raw mut NEW).cast::<u8>();
    let mut pages = 0;
    while pages < PAGES && !none {
        // SAFETY: both are in this page, and nobody else is here. Volatile, or the compiler leaves them out.
        let other = unsafe {
            let page = new.add(pages * PAGE);
            page.write_volatile(1);
            page.add(PAGE - 1).read_volatile()
        };
        if other != 0 {
            exit(1)
        }
        pages += 1;
    }
    let mut text = *b"00000 pages\n";
    let mut left = pages;
    for digit in text[..5].iter_mut().rev() {
        *digit += (left % 10) as u8;
        left /= 10;
    }
    let all = text.len() as u64;
    if call([WRITE, 1, text.as_ptr() as u64, all]) != all {
        exit(2)
    }
    exit(0)
}
