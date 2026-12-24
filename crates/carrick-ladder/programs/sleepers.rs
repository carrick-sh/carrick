#![no_std]
#![no_main]

//! What others see of a writer that sleeps on a full pipe: who goes past it, what is left of it when it is killed, and how the bytes of
//! two long writers mix. pipe(7) doesn't say.
//!
//! Nobody can see that a process sleeps. So each of these has the same answer if the writer comes a little later.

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
const KILL: u64 = number(62, 129);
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
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
fn close_both(ends: [u64; 2]) {
    ends.into_iter().for_each(close);
}

/// How much a pipe holds, unless somebody changes it.
const FULL: usize = 65536;
/// Up to this much is written in one piece.
const PIPE_BUF: usize = 4096;
const SIGKILL: u64 = 9;
const SIGPIPE: u64 = 13;
const SIG_IGN: u64 = 1;

static mut MEMORY: [u8; 3 * FULL] = [0; 3 * FULL];
fn memory() -> &'static mut [u8; 3 * FULL] {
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

/// A child that writes `len` times this letter, and then ends with 0. It says when it begins, and gets time to fall asleep.
fn writer(ends: [u64; 2], letter: u8, len: usize) -> u64 {
    let begins = pipe();
    let child = fork();
    if child == 0 {
        close(ends[0]);
        let bytes = &mut memory()[..len];
        bytes.fill(letter);
        must(write(begins[1], b"."));
        exit((write(ends[1], bytes) != len as i64).into())
    }
    // Then nobody else holds the writing end, and a child that fails doesn't leave us here for ever.
    close(begins[1]);
    if read(begins[0], &mut [0]) != 1 {
        exit(1)
    }
    close(begins[0]);
    time_to_sleep();
    child
}
fn time_to_sleep() {
    for _ in 0..200 {
        call(SCHED_YIELD, []);
    }
}
fn fill(end: u64, len: usize) {
    if write(end, &memory()[..len]) != len as i64 {
        exit(1)
    }
}
/// Reads so many bytes, and says how many of each letter came, one after the other.
fn say_what_comes(end: u64, len: usize) {
    let bytes = &mut memory()[..len];
    let len = read_all(end, bytes);
    let mut rest = &bytes[..len];
    while let Some(&first) = rest.first() {
        let run = rest.iter().take_while(|&&byte| byte == first).count();
        say(&[b' ', b' ', first, b' '], run as i64);
        rest = &rest[run..];
    }
}

/// Only this process reads, and it writes first. If its bytes had to wait for the sleeping writer, both would sleep for ever.
fn a_short_write_goes_past() {
    let ends = pipe();
    memory().fill(b'-');
    fill(ends[1], FULL - 5);
    let long = writer(ends, b'A', PIPE_BUF);
    say(
        b"a write of 5 beside a sleeper answers ",
        write(ends[1], b"BBBBB"),
    );
    say(b"  now a write would wait: ", is_full(ends[1]).into());
    say_what_comes(ends[0], FULL + PIPE_BUF);
    say(b"  the sleeper ends with ", end_of(long).into());
    close_both(ends);
}
/// Nobody else writes, and nobody reads on.
fn a_free_page_goes_to_the_sleeper() {
    let ends = pipe();
    memory().fill(b'-');
    fill(ends[1], FULL);
    let long = writer(ends, b'A', PIPE_BUF);
    let page = &mut memory()[..PIPE_BUF];
    say(
        b"beside a sleeper, a read of a page answers ",
        read(ends[0], page) as i64,
    );
    say(b"  the sleeper ends with ", end_of(long).into());
    say(b"  now a write would wait: ", is_full(ends[1]).into());
    say_what_comes(ends[0], FULL);
    close_both(ends);
}
/// The only reader takes a page, and writes a byte before it reads on. Either it has the free page, or its byte goes behind the
/// sleeper's. So it never sleeps. The sleeper may have to wait until it reads on.
fn a_short_write_beside_a_short_sleeper() {
    let ends = pipe();
    memory().fill(b'-');
    fill(ends[1], FULL);
    let short = writer(ends, b'A', 10);
    let page = &mut memory()[..PIPE_BUF];
    say(
        b"beside a sleeper with 10 bytes, a read of a page answers ",
        read(ends[0], page) as i64,
    );
    say(b"  and then a write of 1 ", write(ends[1], b"B"));
    close(ends[1]);
    say(b"  bytes in the pipe ", read_all(ends[0], memory()) as i64);
    say(b"  the sleeper ends with ", end_of(short).into());
    close(ends[0]);
}
fn a_sleeper_is_killed() {
    let ends = pipe();
    memory().fill(b'-');
    fill(ends[1], FULL);
    let first = writer(ends, b'A', PIPE_BUF);
    let second = writer(ends, b'B', PIPE_BUF);
    must(call(KILL, [first, SIGKILL]));
    say(
        b"the first of two sleepers is killed: ",
        end_of(first).into(),
    );
    say_what_comes(ends[0], FULL + PIPE_BUF);
    say(b"  the second ends with ", end_of(second).into());
    close_both(ends);
}
/// What it has written stays.
fn a_writer_is_killed_in_the_middle() {
    let ends = pipe();
    let first = writer(ends, b'A', 2 * FULL);
    while !is_full(ends[1]) {
        call(SCHED_YIELD, []);
    }
    must(call(KILL, [first, SIGKILL]));
    say(b"a writer is killed in the middle: ", end_of(first).into());
    let second = writer(ends, b'B', 10);
    close(ends[1]);
    say_what_comes(ends[0], 2 * FULL);
    say(b"  the next one ends with ", end_of(second).into());
    close(ends[0]);
}
/// Whose page comes next is anybody's guess, but each page is of one of them.
fn two_long_writers() {
    const PAGES: usize = 40;
    let ends = pipe();
    let both = [b'A', b'B'].map(|letter| writer(ends, letter, PAGES * PIPE_BUF));
    let (mut mixed, mut pages) = (0, [0i64; 2]);
    let page = &mut memory()[..PIPE_BUF];
    for _ in 0..2 * PAGES {
        read_all(ends[0], page);
        let first = page[0];
        mixed += i64::from(page.iter().any(|&byte| byte != first));
        pages[usize::from(first == b'B')] += 1;
    }
    say(b"two long writers, pages of the first ", pages[0]);
    say(b"  of the second ", pages[1]);
    say(b"  mixed ", mixed);
    for child in both {
        say(b"  one ends with ", end_of(child).into());
    }
    close_both(ends);
}
fn everybody_hears_the_end() {
    let ends = pipe();
    let all = [(); 3].map(|_| {
        let child = fork();
        if child == 0 {
            close(ends[1]);
            exit(read(ends[0], &mut memory()[..9]) as u64)
        }
        child
    });
    time_to_sleep();
    close(ends[1]);
    for child in all {
        say(
            b"the last writer goes, and a sleeping reader gets ",
            end_of(child).into(),
        );
    }
    close(ends[0]);

    let ends = pipe();
    // sigaction(2). Nobody reads the last three without a handler.
    let action = [SIG_IGN, 0, 0, 0];
    must(call(RT_SIGACTION, [SIGPIPE, action.as_ptr() as u64, 0, 8]));
    fill(ends[1], FULL);
    let all = [1, PIPE_BUF, FULL].map(|len| {
        let child = fork();
        if child == 0 {
            close(ends[0]);
            exit(-write(ends[1], &memory()[..len]) as u64)
        }
        child
    });
    time_to_sleep();
    close(ends[0]);
    for child in all {
        say(
            b"the last reader goes, and a sleeping writer gets the error ",
            (end_of(child) >> 8).into(),
        );
    }
    close(ends[1]);
}

extern "C" fn main(_: *const u64) -> ! {
    a_short_write_goes_past();
    a_free_page_goes_to_the_sleeper();
    a_short_write_beside_a_short_sleeper();
    a_sleeper_is_killed();
    a_writer_is_killed_in_the_middle();
    two_long_writers();
    everybody_hears_the_end();
    exit(0)
}
