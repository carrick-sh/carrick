#![no_std]
#![no_main]

//! What waits for a program, and which signal it dies of, when signals come in any order.
//!
//! On each line process 1 does one random thing to itself, and then a child does many. Both say what they do before they do it,
//! because that may be their end, and after it what waits for them: sigpending(2). All numbers of signals are decimal, and all sets
//! are hexadecimal with signal 1 as the lowest bit, as the kernel has them.
//!
//! | | |
//! |---|---|
//! | `=SET` | it holds back these from now on, `+SET` these too, and `-SET` no longer these |
//! | `i15`, `d15` | it ignores this signal, or wants the default |
//! | `k15`, `t15` | it sends this signal to its process, or to its thread |
//! | `:SET` | what waits after that |
//! | <code>\|</code> | from here on it's the child. First it says what waits already |
//! | `!15` | process 1 hears that this signal ended the child. `.` is the child's own end |
//!
//! SIGTSTP is always ignored, because nothing here can go on once it has stopped. And process 1 doesn't ignore SIGCHLD, because
//! then no child would wait for it: wait(2).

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
const RT_SIGPENDING: u64 = number(127, 136);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const TKILL: u64 = number(200, 130);
const PRCTL: u64 = number(157, 167);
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

/// Those that end a program: SIGHUP, SIGPIPE, SIGTERM and one without a name. Those that may write a core file: SIGQUIT, SIGABRT,
/// SIGSEGV and SIGSYS. And those that do nothing: SIGCHLD, SIGCONT and SIGWINCH. SIGTSTP would stop it.
const SIGNALS: [u64; 12] = [1, 13, 15, 40, 3, 6, 11, 31, 17, 18, 28, SIGTSTP];
const SIGTSTP: u64 = 20;
const SIGCHLD: u64 = 17;
const DEFAULT: u64 = 0;
const IGNORE: u64 = 1;
const LINES: u64 = 400;

/// The same row of numbers each time: a linear congruential generator, with a multiplier and an increment from Knuth.
struct Chance(u64);
impl Chance {
    /// Below `n`.
    fn next(&mut self, n: usize) -> usize {
        self.0 = (self.0.wrapping_mul(6_364_136_223_846_793_005))
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
    fn signal(&mut self) -> u64 {
        SIGNALS[self.next(SIGNALS.len())]
    }
    /// Each of them with a chance of one in `n`.
    fn set(&mut self, n: usize) -> u64 {
        let mut set = 0;
        for signal in SIGNALS {
            if self.next(n) == 0 {
                set |= 1 << (signal - 1)
            }
        }
        set
    }
}

fn say(words: &[u8]) {
    if call(WRITE, [1, words.as_ptr() as u64, words.len() as u64]) != words.len() as i64 {
        exit(1)
    }
}
/// A letter and a number.
fn says(letter: u8, number: u64, base: u64) {
    let mut line = [0; 32];
    let mut at = line.len();
    let mut rest = number;
    loop {
        at -= 1;
        line[at] = b"0123456789abcdef"[(rest % base) as usize];
        rest /= base;
        if rest == 0 {
            break;
        }
    }
    at -= 1;
    line[at] = letter;
    say(&line[at..])
}

fn wants(signal: u64, action: u64) {
    // sigaction(2). Nobody reads the last three without a handler.
    let action = [action, 0, 0, 0];
    must(call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8]));
}
/// What waits for it now.
fn waits() {
    let mut set = 0u64;
    must(call(RT_SIGPENDING, [&raw mut set as u64, 8]));
    says(b':', set, 16);
    say(b" ")
}
/// One random thing.
fn acts(chance: &mut Chance, me: u64) {
    let mask = |letter, how: u64, set: u64| {
        says(letter, set, 16);
        must(call(RT_SIGPROCMASK, [how, &raw const set as u64, 0, 8]));
    };
    let signal = chance.signal();
    match chance.next(12) {
        0 => mask(b'=', 2, chance.set(2)),
        1 | 2 => mask(b'+', 0, chance.set(4)),
        3 => mask(b'-', 1, chance.set(6)),
        4 if me != 1 || signal != SIGCHLD => {
            says(b'i', signal, 10);
            wants(signal, IGNORE)
        }
        5 if signal != SIGTSTP => {
            says(b'd', signal, 10);
            wants(signal, DEFAULT)
        }
        6..=8 => {
            says(b'k', signal, 10);
            must(call(KILL, [me, signal]));
        }
        _ => {
            says(b't', signal, 10);
            must(call(TKILL, [me, signal]));
        }
    }
    waits()
}

/// Nobody writes a core file for this program or for its children: prctl(2). Some machines start another program for each,
/// also with a limit of 0, and then a run takes minutes: core(5).
fn leaves_no_core() {
    const PR_SET_DUMPABLE: u64 = 4;
    // It's all the same to this program whether the kernel knows that. Only the time depends on it.
    call(PRCTL, [PR_SET_DUMPABLE, 0]);
}

extern "C" fn main(_: *const u64) -> ! {
    leaves_no_core();
    wants(SIGTSTP, IGNORE);
    let mut chance = Chance(1);
    for line in 1..=LINES {
        acts(&mut chance, 1);
        say(b"| ");
        if must(call(CLONE, [SIGCHLD])) == 0 {
            let me = must(call(GETPID, []));
            waits();
            let mut chance = Chance(line);
            for _ in 0..24 {
                acts(&mut chance, me)
            }
            exit(0)
        }
        let mut status = 0u32;
        must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
        // Without the bit for a core file, which depends on the machine: core(5).
        match status & 0x7f {
            0 => say(b". "),
            by => {
                say(b" ");
                says(b'!', by.into(), 10);
                say(b" ")
            }
        }
        waits();
        say(b"\n")
    }
    exit(0)
}
