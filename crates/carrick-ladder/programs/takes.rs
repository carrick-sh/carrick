#![no_std]
#![no_main]

//! `takes PIPES`: opens so many pipes, or as many as it gets, and then has children until a fork finds no memory. None of them
//! ends by itself, and each has all the pipes too. Then it says `taken`, and waits for ever.
//!
//! All that is done by a child of process 1, because whoever finds no memory for a page is ended (`docs/linux.md`). Process 1 has to
//! be there still when all is taken, and two things see to that:
//!
//! - The taker begins only when process 1 has every page that it will need. A page of the program comes out of the image when somebody
//!   touches it first, and the first write to the stack after a fork makes a copy.
//! - It has the next child only when the last one sleeps, or has found no memory itself. So in the end nobody is left that hasn't
//!   run yet, and would take what comes back when the taker ends.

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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// What Linux calls these: errno(3).
const ENOMEM: i64 = -12;
const EMFILE: i64 = -24;
/// Its reading end and its writing end, or why there is none.
fn pipe() -> Result<[u64; 2], i64> {
    let mut ends = [0u32; 2];
    match call(PIPE2, [ends.as_mut_ptr() as u64]) {
        0 => Ok(ends.map(u64::from)),
        why => Err(why),
    }
}
fn close(ends: [u64; 2]) {
    for end in ends {
        must(call(CLOSE, [end]));
    }
}
/// Waits for a byte. It says false if nobody can write there any more.
fn hears(end: u64) -> bool {
    let mut byte = 0u8;
    must(call(READ, [end, &raw mut byte as u64, 1])) == 1
}
/// Nobody ever writes there, and everybody could.
fn sleep(gate: u64) -> ! {
    hears(gate);
    exit(5)
}
/// It ends with 0 once there is nothing left.
fn take(gate: u64, pipes: u64) -> ! {
    let mut last = None;
    for _ in 0..pipes {
        match pipe() {
            Ok(ends) => last = Some(ends),
            // Each child needs one more to say that it's there.
            Err(EMFILE) => {
                if let Some(ends) = last {
                    close(ends)
                }
                break;
            }
            Err(ENOMEM) => break,
            Err(_) => exit(3),
        }
    }
    loop {
        let [hears_it, says_it] = match pipe() {
            Ok(ends) => ends,
            Err(ENOMEM) => exit(0),
            Err(_) => exit(3),
        };
        match call(CLONE, [SIGCHLD]) {
            0 => {
                call(WRITE, [says_it, SAID.as_ptr() as u64, 1]);
                close([hears_it, says_it]);
                sleep(gate)
            }
            ENOMEM => exit(0),
            why if why < 0 => exit(4),
            _ => {}
        }
        must(call(CLOSE, [says_it]));
        if !hears(hears_it) {
            // It has ended, because it found no memory for a page.
            exit(0)
        }
        must(call(CLOSE, [hears_it]));
    }
}
const SAID: &[u8] = b"taken\n";

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, and then a null pointer.
    let pipes = unsafe {
        if *stack != 2 {
            exit(2)
        }
        CStr::from_ptr(*stack.add(2) as *const _).to_bytes()
    };
    let pipes = pipes
        .iter()
        .fold(0, |all, digit| 10 * all + u64::from(digit - b'0'));
    let (Ok([gate, _]), Ok([start, go])) = (pipe(), pipe()) else {
        exit(1)
    };
    let taker = must(call(CLONE, [SIGCHLD]));
    if taker == 0 {
        hears(start);
        close([start, go]);
        take(gate, pipes)
    }
    // With this, process 1 has a stack of its own again, and the page with `SAID`. It needs no other.
    let mut status = 0u32;
    // Before the taker begins, and the compiler mustn't change that.
    // SAFETY: it's ours.
    unsafe { (&raw mut status).write_volatile(0) }
    must(call(WRITE, [go, SAID.as_ptr() as u64, 1]));
    must(call(WAIT4, [taker, &raw mut status as u64]));
    // Or it was itself the one that found no memory for a page, and SIGKILL has ended it.
    if status != 0 && status != 9 {
        exit(u64::from(status >> 8))
    }
    if call(WRITE, [1, SAID.as_ptr() as u64, SAID.len() as u64]) != SAID.len() as i64 {
        exit(1)
    }
    sleep(gate)
}
