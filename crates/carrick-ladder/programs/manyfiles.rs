#![no_std]
#![no_main]

//! A program that raises its own limit for open files: from 1,024, which it starts with, as far as its hard limit lets it.
//! getrlimit(2) says that this is one more than the highest number that it may get. poll(2) says that no list may have more
//! entries, and here one has all of them. The other calls are dup(2) and fcntl(2).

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
const DUP: u64 = number(32, 23);
const FCNTL: u64 = number(72, 25);
const EXIT_GROUP: u64 = number(231, 94);
const PPOLL: u64 = number(271, 73);
const DUP3: u64 = number(292, 24);
const PRLIMIT64: u64 = number(302, 261);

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

const F_DUPFD: u64 = 0;
const NOFILE: u64 = 7;
const POLLOUT: i16 = 4;
const POLLNVAL: i16 = 32;

/// The hard limit that a program starts with: `programs/surroundings.rs`.
const MOST: usize = 524_288;
/// More than what fits into 2 MiB, which was the longest list that carrick could take.
const MANY: usize = 262_144 + 500;

/// poll(2).
#[derive(Clone, Copy)]
#[repr(C)]
struct Poll {
    descriptor: i32,
    events: i16,
    found: i16,
}
/// Nobody asks about this one, and nobody has looked at it yet.
const UNTOUCHED: Poll = Poll {
    descriptor: -1,
    events: POLLOUT,
    found: 77,
};
/// The end of the program: right behind it there is a hole.
#[repr(C, align(4096))]
struct List([Poll; MOST]);
static mut LIST: List = List(
    [Poll {
        descriptor: 0,
        events: 0,
        found: 0,
    }; MOST],
);

fn raise(to: usize) -> i64 {
    let new = [to as u64, MOST as u64];
    call(PRLIMIT64, [0, NOFILE, new.as_ptr() as u64])
}
/// A look, which takes no time.
fn poll(list: *mut Poll, entries: usize) -> i64 {
    let no_time = [0u64; 2];
    call(
        PPOLL,
        [list as u64, entries as u64, no_time.as_ptr() as u64],
    )
}

fn main(_: *const u64) -> ! {
    let list = (&raw mut LIST).cast::<Poll>();
    // SAFETY: nobody else has it, and each of these is one of its entries.
    let put = |n: usize, one: Poll| unsafe { list.add(n).write_volatile(one) };
    // SAFETY: as above.
    let found = |n: usize| i64::from(unsafe { list.add(n).read_volatile() }.found);
    let all = |one: Poll| (0..MOST).for_each(|n| put(n, one));

    say(b"the last number at first ", call(DUP3, [1, 1023]));
    say(b"  and one more ", call(DUP3, [1, 1024]));
    say(b"a limit of 2000 ", raise(2000));
    say(b"dup3 over 1999 ", call(DUP3, [1, 1999]));
    say(b"dup3 over 2000 ", call(DUP3, [1, 2000]));
    say(b"from 1998 on ", call(FCNTL, [1, F_DUPFD, 1998]));
    say(b"from 1998 on, once more ", call(FCNTL, [1, F_DUPFD, 1998]));
    say(b"from 2000 on ", call(FCNTL, [1, F_DUPFD, 2000]));
    say(b"dup finds the lowest ", call(DUP, [1]));
    all(UNTOUCHED);
    say(b"poll of 2000 ", poll(list, 2000));
    say(b"poll of 2001 ", poll(list, 2001));

    say(b"a limit of 524288 ", raise(MOST));
    say(b"dup3 over 524287 ", call(DUP3, [1, MOST as u64 - 1]));
    say(b"dup3 over 524288 ", call(DUP3, [1, MOST as u64]));
    say(b"over the hard limit ", raise(MOST + 1));

    // One is ready, one isn't open, and nobody asks about the others.
    all(UNTOUCHED);
    let (ready, missing) = (
        Poll {
            descriptor: 1,
            ..UNTOUCHED
        },
        Poll {
            descriptor: 5000,
            ..UNTOUCHED
        },
    );
    put(MANY - 1, ready);
    put(MANY / 2, missing);
    say(b"poll of very many ", poll(list, MANY));
    say(b"  the first ", found(0));
    say(
        b"  the missing one ",
        i64::from(found(MANY / 2) == i64::from(POLLNVAL)),
    );
    say(
        b"  the last ",
        i64::from(found(MANY - 1) == i64::from(POLLOUT)),
    );
    say(b"  behind the last ", found(MANY));

    all(ready);
    say(b"poll of as many as there may be ", poll(list, MOST));
    let told = (0..MOST)
        .filter(|n| found(*n) == i64::from(POLLOUT))
        .count();
    say(b"  all of them are ready ", told as i64);
    say(b"poll of one more ", poll(list, MOST + 1));

    // The last entry is in the hole, so nobody hears of the others.
    all(UNTOUCHED);
    // SAFETY: only an address. The kernel looks there, and nobody else.
    let one_on = unsafe { list.add(MOST - MANY + 1) };
    say(b"poll with its last entry nowhere ", poll(one_on, MANY));
    say(b"  the first one there ", found(MOST - MANY + 1));
    say(
        b"poll of too many, nowhere ",
        call(PPOLL, [8, MOST as u64 + 1, 0]),
    );
    exit(0)
}
