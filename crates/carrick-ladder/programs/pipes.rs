#![no_std]
#![no_main]

//! What a pipe does at its edges: pipe(7). It is full, and a writer waits. Four processes write at once, and no small write is torn. The
//! data ends. The reader goes, before a write or while a writer waits.
//!
//! How much a pipe holds is Linux's default, 16 pages. Linux gives a user less who already has very many pipes and no privilege
//! (pipe(7), `pipe-user-pages-soft`), and in a container root is such a user.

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
const READ: u64 = number(0, 63);
const WRITE: u64 = number(1, 64);
const CLOSE: u64 = number(3, 57);
const RT_SIGACTION: u64 = number(13, 134);
const SCHED_YIELD: u64 = number(24, 124);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);
const PPOLL: u64 = number(271, 73);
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
/// How this child ended: wait(2) has the bits.
fn end_of(child: u64) -> u32 {
    let mut status = 0;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child {
        exit(1)
    }
    status
}
/// How some child ended.
fn end_of_any() -> u32 {
    let mut status = 0;
    must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
    status
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
fn give(to: u64) -> i64 {
    call(WRITE, [to, b".".as_ptr() as u64, 1])
}

/// How much a pipe holds, unless somebody changes it.
const FULL: usize = 65536;
/// Up to this much is written in one piece.
const PIPE_BUF: usize = 4096;
const SIGPIPE: u64 = 13;
const SIG_IGN: u64 = 1;

static mut MEMORY: [u8; 2 * FULL] = [0; 2 * FULL];
fn memory() -> &'static mut [u8; 2 * FULL] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut *(&raw mut MEMORY) }
}
fn write(to: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [to, bytes.as_ptr() as u64, bytes.len() as u64])
}
fn read(from: u64, bytes: &mut [u8]) -> usize {
    must(call(
        READ,
        [from, bytes.as_mut_ptr() as u64, bytes.len() as u64],
    )) as usize
}
/// Until `bytes` is full, or the data ends. How much there was.
fn read_all(from: u64, bytes: &mut [u8]) -> usize {
    let mut len = 0;
    while len < bytes.len() {
        match read(from, &mut bytes[len..]) {
            0 => break,
            more => len += more,
        }
    }
    len
}
/// Whether a write would wait: poll(2), which only looks here.
fn is_full(writing_end: u64) -> bool {
    const POLLOUT: u64 = 4;
    let asked = writing_end | POLLOUT << 32;
    let no_time = [0u64; 2];
    must(call(
        PPOLL,
        [&raw const asked as u64, 1, no_time.as_ptr() as u64],
    )) == 0
}
/// Until the child is in its write, and waits for this process to read.
fn until_it_waits(child: u64, writing_end: u64) {
    const WNOHANG: u64 = 1;
    while !is_full(writing_end) {
        // If it has ended, it never will.
        if call(WAIT4, [child, 0, WNOHANG]) != 0 {
            exit(1)
        }
        call(SCHED_YIELD, []);
    }
}
fn how_it_ended(words: &[u8], end: u32) {
    match end & 0x7f {
        0 => say(words, (end >> 8).into()),
        by => say(words, -i64::from(by)),
    }
}

/// A child writes twice as much as fits, and nobody reads until it waits.
fn a_writer_waits() {
    let ends = pipe();
    let child = fork();
    if child == 0 {
        close(ends[0]);
        for (at, byte) in memory().iter_mut().enumerate() {
            *byte = (at % 251) as u8;
        }
        say(b"a write of 131072 answers ", write(ends[1], memory()));
        exit(0)
    }
    until_it_waits(child, ends[1]);
    close(ends[1]);
    let mut len = 0;
    let mut right = true;
    while len < 2 * FULL {
        let more = read(ends[0], &mut memory()[..3000]);
        if more == 0 {
            break;
        }
        for (at, byte) in memory()[..more].iter().enumerate() {
            right &= *byte == ((len + at) % 251) as u8;
        }
        len += more;
    }
    close(ends[0]);
    // The child first, because it says something too.
    must(-i64::from(end_of(child)));
    say(b"the reader gets ", len as i64);
    say(b"all in order: ", right.into());
}

/// It fills a pipe itself, to the last byte.
fn how_much_fits() {
    let ends = pipe();
    let mut writes = 0;
    while !is_full(ends[1]) {
        must(write(ends[1], &memory()[..PIPE_BUF]));
        writes += 1;
    }
    say(b"writes of 4096 until it is full: ", writes);
    read(ends[0], &mut memory()[..PIPE_BUF - 1]);
    say(
        b"4095 bytes less, and a write would wait: ",
        is_full(ends[1]).into(),
    );
    read(ends[0], &mut memory()[..1]);
    say(
        b"4096 bytes less, and a write would wait: ",
        is_full(ends[1]).into(),
    );
    close(ends[0]);
    close(ends[1]);
}

/// Four children write lines of 512 bytes, each with a letter of its own. The pipe is full most of the time.
fn four_writers() {
    const LINE: usize = 512;
    const LINES: usize = 500;
    let ends = pipe();
    for letter in 0..4 {
        if fork() == 0 {
            close(ends[0]);
            for _ in 0..LINES {
                if write(ends[1], &[letter; LINE]) != LINE as i64 {
                    exit(1)
                }
            }
            exit(0)
        }
    }
    close(ends[1]);
    let mut lines = [0; 4];
    let mut torn = 0;
    let line = &mut memory()[..LINE];
    while read_all(ends[0], line) == LINE {
        let letter = line[0];
        torn += i64::from(line.iter().any(|byte| *byte != letter));
        lines[usize::from(letter)] += 1;
    }
    for lines in lines {
        say(b"lines from one of four writers: ", lines);
    }
    say(b"torn lines: ", torn);
    say(
        b"after the last writer, a read answers ",
        call(READ, [ends[0], line.as_mut_ptr() as u64, 1]),
    );
    close(ends[0]);
    for _ in 0..4 {
        if end_of_any() != 0 {
            exit(1)
        }
    }
}

/// What is in the pipe comes out, even when its writer has gone.
fn the_data_ends() {
    let ends = pipe();
    write(ends[1], b"abc");
    close(ends[1]);
    say(
        b"the writer has gone, and a read answers ",
        read(ends[0], &mut memory()[..16]) as i64,
    );
    say(
        b"and the next one ",
        read(ends[0], &mut memory()[..16]) as i64,
    );
    close(ends[0]);
}

/// A write without a reader: SIGPIPE, or EPIPE for whoever ignores that. `waits` is for a writer that the reader leaves
/// while it waits.
fn the_reader_goes(ignores: bool, waits: bool) {
    let ends = pipe();
    let child = fork();
    if child == 0 {
        if ignores {
            // sigaction(2). Nobody reads the last three without a handler.
            let action = [SIG_IGN, 0, 0, 0];
            must(call(RT_SIGACTION, [SIGPIPE, action.as_ptr() as u64, 0, 8]));
        }
        close(ends[0]);
        // Its answer goes to the parent as the end of a wait can't carry it.
        let answer = if waits {
            write(ends[1], memory())
        } else {
            while !is_full(ends[1]) && write(ends[1], &memory()[..PIPE_BUF]) > 0 {}
            give(ends[1])
        };
        say(b"  a write answers ", answer);
        exit(0)
    }
    if waits {
        until_it_waits(child, ends[1]);
    }
    close(ends[0]);
    close(ends[1]);
    how_it_ended(b"  the writer ends with ", end_of(child));
}

extern "C" fn main(_: *const u64) -> ! {
    how_much_fits();
    a_writer_waits();
    four_writers();
    the_data_ends();
    for waits in [false, true] {
        for ignores in [false, true] {
            say(b"the reader goes while the writer waits: ", waits.into());
            say(b"the writer ignores SIGPIPE: ", ignores.into());
            the_reader_goes(ignores, waits);
        }
    }
    exit(0)
}
