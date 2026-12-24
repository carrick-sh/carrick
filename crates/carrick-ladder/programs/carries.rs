#![no_std]
#![no_main]

//! What a process still has of its signals once it's another program: what it holds back, what waits for it, and what it wants
//! done. Each row is a child that says all of that, becomes itself, and then looks and lets the signals through. Its parent says how
//! it ended.
//!
//! A signal that waits comes to its thread before one that comes to the process, whatever their numbers are. So each row shows
//! where a signal still waits.
//!
//! In the end there are children that become themselves again and again, until a signal comes at some moment of that.

use core::{arch::asm, hint::spin_loop, panic::PanicInfo};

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
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const TKILL: u64 = number(200, 130);
const GETPID: u64 = number(39, 172);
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
const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGUSR2: u64 = 12;
const SIGTERM: u64 = 15;
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

const DEFAULT: u64 = 0;
const IGNORE: u64 = 1;
/// Nobody ever runs it. It isn't in the new program's memory either.
const HANDLER: u64 = 0x1111;
/// sigaction(2). A handler has to have SA_RESTORER on x86-64.
fn wants(signal: u64, handler: u64) {
    let action = [handler, 0x0400_0000, 0x2222, 0];
    must(call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8]));
}
/// Its handler as a word: `DEFAULT`, `IGNORE` or an address.
fn wanted(signal: u64) -> u64 {
    let mut action = [0u64; 4];
    must(call(
        RT_SIGACTION,
        [signal, 0, action.as_mut_ptr() as u64, 8],
    ));
    action[0]
}
const fn bit(signal: u64) -> u64 {
    1 << (signal - 1)
}
const BLOCK: u64 = 0;
const UNBLOCK: u64 = 1;
/// What was held back before.
fn mask(how: u64, set: u64) -> u64 {
    let mut old = 0u64;
    must(call(
        RT_SIGPROCMASK,
        [how, &raw const set as u64, &raw mut old as u64, 8],
    ));
    old
}
fn waiting() -> u64 {
    let mut set = 0u64;
    must(call(RT_SIGPENDING, [&raw mut set as u64, 8]));
    set
}

/// What a child does before it becomes another program.
#[derive(Clone, Copy)]
struct Row {
    name: &'static [u8],
    /// What it wants done with SIGTERM.
    wants: u64,
    holds_back: u64,
    /// It sends itself this one with `kill`, and the next one with `tkill`.
    to_process: Option<u64>,
    to_thread: Option<u64>,
}
const ALL: u64 = bit(SIGUSR1) | bit(SIGUSR2) | bit(SIGTERM);
const PLAIN: Row = Row {
    name: b"",
    wants: DEFAULT,
    holds_back: ALL,
    to_process: None,
    to_thread: None,
};
const ROWS: [Row; 8] = [
    Row {
        name: b"nothing waits: ",
        ..PLAIN
    },
    Row {
        name: b"one waits for the process: ",
        to_process: Some(SIGTERM),
        ..PLAIN
    },
    Row {
        name: b"one waits for the thread: ",
        to_thread: Some(SIGTERM),
        ..PLAIN
    },
    Row {
        name: b"the higher one for the thread: ",
        to_process: Some(SIGUSR1),
        to_thread: Some(SIGTERM),
        ..PLAIN
    },
    Row {
        name: b"the lower one for the thread: ",
        to_process: Some(SIGTERM),
        to_thread: Some(SIGUSR2),
        ..PLAIN
    },
    Row {
        name: b"a handler for the one that waits: ",
        wants: HANDLER,
        to_process: Some(SIGTERM),
        ..PLAIN
    },
    Row {
        name: b"it's ignored, and waits: ",
        wants: IGNORE,
        to_process: Some(SIGTERM),
        ..PLAIN
    },
    Row {
        name: b"it's ignored, and comes later: ",
        wants: IGNORE,
        holds_back: 0,
        ..PLAIN
    },
];

/// The old program of this row. It gives the new one an argument, so that it knows what it is.
fn before(row: Row) -> ! {
    wants(SIGTERM, row.wants);
    mask(BLOCK, row.holds_back);
    let me = must(call(GETPID, []));
    if let Some(signal) = row.to_process {
        must(call(KILL, [me, signal]));
    }
    if let Some(signal) = row.to_thread {
        must(call(TKILL, [me, signal]));
    }
    becomes_itself(1)
}
/// With so many arguments besides its name. The new program finds out by that what it is.
fn becomes_itself(many: usize) -> ! {
    let path = c"/carries".as_ptr() as u64;
    let mut args = [path; 4];
    args[many + 1] = 0;
    call(EXECVE, [path, args.as_ptr() as u64, 0]);
    exit(2)
}
/// The new one. If nothing ends it, it ends with 7.
fn after() -> ! {
    say(b"  it's ignored: ", (wanted(SIGTERM) == IGNORE) as i64);
    say(b"  it has a handler: ", (wanted(SIGTERM) > IGNORE) as i64);
    say(b"  held back: ", mask(BLOCK, 0) as i64);
    say(b"  waits: ", waiting() as i64);
    mask(UNBLOCK, ALL);
    // Only if it's ignored by now. Otherwise the rows would all end the same way.
    if wanted(SIGTERM) == IGNORE {
        let me = must(call(GETPID, []));
        must(call(KILL, [me, SIGTERM]));
    }
    exit(7)
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack begins: with the number of its arguments.
    match unsafe { *stack } {
        1 => (),
        2 => after(),
        _ => becomes_itself(2),
    }
    for (at, row) in ROWS.iter().enumerate() {
        say(row.name, at as i64);
        let child = must(call(CLONE, [SIGCHLD]));
        if child == 0 {
            before(*row)
        }
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64]));
        say(b"  its status: ", status.into())
    }
    let mut ended = 0;
    for n in 0..400 {
        let signal = if n % 2 == 0 { SIGTERM } else { SIGKILL };
        let child = must(call(CLONE, [SIGCHLD]));
        if child == 0 {
            becomes_itself(2)
        }
        for _ in 0..n * 300 {
            spin_loop()
        }
        must(call(KILL, [child, signal]));
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64]));
        ended += (u64::from(status) == signal) as i64
    }
    say(b"killed as they became another program: ", ended);
    exit(0)
}
