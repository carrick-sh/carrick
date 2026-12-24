#![no_std]
#![no_main]

//! What a program has said about its signals, its other stack, its locks and its limits, and what is left of that once it has
//! become another one. It becomes itself, once. Nobody sends a signal here.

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
const RT_SIGACTION: u64 = number(13, 134);
const RT_SIGPROCMASK: u64 = number(14, 135);
const EXECVE: u64 = number(59, 221);
const UMASK: u64 = number(95, 166);
const SIGALTSTACK: u64 = number(131, 132);
const EXIT_GROUP: u64 = number(231, 94);
const SET_ROBUST_LIST: u64 = number(273, 99);
const GET_ROBUST_LIST: u64 = number(274, 100);
const PRLIMIT64: u64 = number(302, 261);

fn call(n: u64, [first, second, third, fourth]: [u64; 4]) -> i64 {
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") first, in("rsi") second, in("rdx") third,
            in("r10") fourth, lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") first => answer, in("x1") second, in("x2") third, in("x3") fourth)
    }
    answer
}
/// None of the calls that it is for may fail.
fn must(n: u64, args: [u64; 4]) -> i64 {
    let answer = call(n, args);
    if answer < 0 {
        exit(1)
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code, 0, 0, 0]);
    loop {}
}

/// One line, all in one `write`.
struct Line {
    bytes: [u8; 256],
    len: usize,
}
impl Line {
    fn of(when: &str) -> Line {
        let line = Line {
            bytes: [0; 256],
            len: 0,
        };
        line.and(when)
    }
    fn and(mut self, more: &str) -> Line {
        for byte in more.bytes() {
            self.bytes[self.len] = byte;
            self.len += 1;
        }
        self
    }
    fn number(mut self, number: u64) -> Line {
        let mut digits = [0; 20];
        let mut at = digits.len();
        let mut rest = number;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        for digit in &digits[at..] {
            self.bytes[self.len] = *digit;
            self.len += 1;
        }
        self
    }
    fn say(self) {
        let line = self.and("\n");
        if call(WRITE, [1, line.bytes.as_ptr() as u64, line.len as u64, 0]) != line.len as i64 {
            exit(1)
        }
    }
}

/// `struct sigaction` as the kernel has it: the handler, the flags, what the handler returns to, and the mask.
type Action = [u64; 4];
/// How long a mask is.
const MASK: u64 = 8;
const NOFILE: u64 = 7;
const STACK: u64 = 3;
/// All that this program has said, or the one before it.
fn show(when: &str) {
    for signal in 1..=64 {
        let mut now: Action = [0; 4];
        must(RT_SIGACTION, [signal, 0, now.as_mut_ptr() as u64, MASK]);
        let [handler, flags, returns_to, mask] = now;
        if now == [0; 4] {
            continue;
        }
        let what = match handler {
            0 => "as at a start",
            1 => "ignored",
            _ => "a handler",
        };
        let line = Line::of(when)
            .and("signal ")
            .number(signal)
            .and(": ")
            .and(what);
        let line = line
            .and(", flags ")
            .number(flags)
            .and(", mask ")
            .number(mask);
        let back = if returns_to == 0 {
            ""
        } else {
            ", and a place to return to"
        };
        line.and(back).say()
    }
    let mut mask = 0u64;
    must(RT_SIGPROCMASK, [0, 0, &raw mut mask as u64, MASK]);
    Line::of(when).and("held back: ").number(mask).say();
    let mut stack = [0u64; 3];
    must(SIGALTSTACK, [0, stack.as_mut_ptr() as u64, 0, 0]);
    let [base, flags, len] = stack;
    let line = Line::of(when)
        .and("another stack: ")
        .number(len)
        .and(" bytes, flags ");
    let place = if base == 0 {
        ", nowhere"
    } else {
        ", somewhere"
    };
    line.number(flags).and(place).say();
    let mut head = 0u64;
    let mut len = 0u64;
    must(
        GET_ROBUST_LIST,
        [0, &raw mut head as u64, &raw mut len as u64, 0],
    );
    let there = if head == 0 { "no" } else { "yes" };
    Line::of(when).and("a list of locks: ").and(there).say();
    let umask = must(UMASK, [0o22, 0, 0, 0]);
    must(UMASK, [umask as u64, 0, 0, 0]);
    Line::of(when).and("umask: ").number(umask as u64).say();
    for (words, which) in [("open files: ", NOFILE), ("stack: ", STACK)] {
        let mut limit = [0u64; 2];
        must(PRLIMIT64, [0, which, 0, limit.as_mut_ptr() as u64]);
        Line::of(when).and(words).number(limit[0]).say()
    }
}
const fn only(signal: u64) -> u64 {
    1 << (signal - 1)
}
fn change() {
    const RESTART: u64 = 0x1000_0000;
    const SIGINFO: u64 = 4;
    const RESTORER: u64 = 0x0400_0000;
    const NOCLDWAIT: u64 = 2;
    const IGNORE: u64 = 1;
    const HUP: u64 = 1;
    const USR1: u64 = 10;
    const USR2: u64 = 12;
    const TERM: u64 = 15;
    const CHLD: u64 = 17;
    // Nobody ever sends one, so these places needn't be code.
    for (signal, action) in [
        (
            USR1,
            [
                0x40_1000,
                RESTART | SIGINFO | RESTORER,
                0x40_2000,
                only(TERM),
            ],
        ),
        (USR2, [IGNORE, RESTART | RESTORER, 0x40_2000, only(HUP)]),
        (TERM, [0, RESTART, 0, only(USR1)]),
        (CHLD, [IGNORE, NOCLDWAIT, 0, 0]),
        (64, [0x40_1000, 0, 0, 0]),
    ] {
        let action: Action = action;
        must(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, MASK]);
    }
    let mask = only(HUP) | only(USR2) | only(64);
    must(RT_SIGPROCMASK, [0, &raw const mask as u64, 0, MASK]);
    let stack = [0x1234_0000u64, 0, 65536];
    must(SIGALTSTACK, [stack.as_ptr() as u64, 0, 0, 0]);
    must(SET_ROBUST_LIST, [0x1234_0000, 24, 0, 0]);
    must(UMASK, [0o27, 0, 0, 0]);
    for (which, soft, hard) in [(NOFILE, 100, 200), (STACK, 4 << 20, u64::MAX)] {
        let limit: [u64; 2] = [soft, hard];
        must(PRLIMIT64, [0, which, limit.as_ptr() as u64, 0]);
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments there are.
    let again = unsafe { *stack } > 1;
    if again {
        show("after: ");
        exit(0)
    }
    show("at first: ");
    change();
    show("before: ");
    let path = c"/resets".as_ptr() as u64;
    let args = [path, c"again".as_ptr() as u64, 0];
    call(EXECVE, [path, args.as_ptr() as u64, 0, 0]);
    exit(2)
}
