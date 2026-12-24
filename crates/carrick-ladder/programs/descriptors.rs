#![no_std]
#![no_main]

//! What a process does with its descriptors: numbers, close-on-exec, the flags of a file, and what an output is. The calls are
//! close(2), close_range(2), dup(2), fcntl(2), fstat(2), poll(2), read(2) and writev(2). It needs no pipe and no child, so it can run before
//! there are any. pipe(7) says what an output is here, because Docker gives it a pipe.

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
const FSTAT: u64 = number(5, 80);
const WRITEV: u64 = number(20, 66);
const DUP: u64 = number(32, 23);
const FCNTL: u64 = number(72, 25);
const EXIT_GROUP: u64 = number(231, 94);
const PPOLL: u64 = number(271, 73);
const DUP3: u64 = number(292, 24);
const CLOSE_RANGE: u64 = number(436, 436);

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

/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// No program can have anything here.
const KERNELS: u64 = 1 << 63;
const MISSING: u64 = 99;
/// The soft limit that a program starts with: `programs/surroundings.rs`.
const LIMIT: u64 = 1024;

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const O_APPEND: u64 = 0o2000;
const O_NONBLOCK: u64 = 0o4000;
const O_ASYNC: u64 = 0o20000;
const O_DIRECT: u64 = number(0o40000, 0o200000);
const O_CLOEXEC: u64 = 0o2000000;

/// Only the low half of a descriptor counts.
const HIGH: u64 = 1 << 32;

/// `struct stat`, up to the times.
#[repr(C)]
#[cfg(target_arch = "x86_64")]
struct Stat {
    device: u64,
    inode: u64,
    links: u64,
    mode: u32,
    user: u32,
    group: u32,
    _gap: u32,
    which: u64,
    size: i64,
    block: i64,
    blocks: i64,
    _rest: [u64; 9],
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
struct Stat {
    device: u64,
    inode: u64,
    mode: u32,
    links: u32,
    user: u32,
    group: u32,
    which: u64,
    _gap: u64,
    size: i64,
    block: i32,
    _gap_2: i32,
    blocks: i64,
    _rest: [u64; 7],
}
/// poll(2).
#[repr(C)]
struct Poll {
    descriptor: i32,
    events: i16,
    found: i16,
}

fn fcntl(descriptor: u64, command: u64, with: u64) -> i64 {
    call(FCNTL, [descriptor, command, with])
}
fn close(descriptor: u64) -> i64 {
    call(CLOSE, [descriptor])
}
/// Its access mode and what `F_SETFL` can change. The rest of its flags are other bits on each CPU.
fn flags(descriptor: u64) -> i64 {
    match fcntl(descriptor, F_GETFL, 0) {
        flags @ 0.. => flags & (3 | O_APPEND | O_NONBLOCK) as i64,
        why => why,
    }
}
fn stat(descriptor: u64) -> Stat {
    let mut stat = core::mem::MaybeUninit::<Stat>::zeroed();
    if call(FSTAT, [descriptor, stat.as_mut_ptr() as u64]) != 0 {
        exit(1)
    }
    // SAFETY: zeros are numbers too.
    unsafe { stat.assume_init() }
}
fn same_file(one: u64, other: u64) -> i64 {
    let (one, other) = (stat(one), stat(other));
    ((one.device, one.inode) == (other.device, other.inode)).into()
}

fn what_an_output_is() {
    for output in [1, 2] {
        let stat = stat(output);
        say(b"output ", output as i64);
        say(b"  mode ", stat.mode as i64);
        say(b"  links ", stat.links as i64);
        say(b"  user ", stat.user as i64);
        say(b"  group ", stat.group as i64);
        say(b"  which device ", stat.which as i64);
        say(b"  size ", stat.size);
        say(b"  a block ", stat.block as i64);
        say(b"  blocks ", stat.blocks);
        say(b"  flags ", flags(output));
        say(b"  closes on exec ", fcntl(output, F_GETFD, 0));
        say(b"  the same file each time ", same_file(output, output));
        say(b"  the same file as the input ", same_file(output, 0));
    }
    say(b"both outputs are one file ", same_file(1, 2));
    say(b"fstat, nowhere to tell ", call(FSTAT, [1, NOWHERE]));
    say(b"fstat, missing ", call(FSTAT, [MISSING, NOWHERE]));
}
fn numbers() {
    say(b"dup ", call(DUP, [1]));
    say(b"dup ", call(DUP, [0]));
    say(b"  the first is the output ", same_file(1, 3));
    say(b"dup, missing ", call(DUP, [MISSING]));
    say(b"close 3 ", close(3));
    say(b"close it again ", close(3));
    say(b"dup finds it again ", call(DUP, [0]));
    say(b"from 10 on ", fcntl(0, F_DUPFD, 10));
    say(b"from 3 on ", fcntl(0, F_DUPFD, 3));
    say(b"from 10 on ", fcntl(0, F_DUPFD, 10));
    say(b"from the limit on ", fcntl(0, F_DUPFD, LIMIT));
    say(
        b"from the limit on, missing ",
        fcntl(MISSING, F_DUPFD, LIMIT),
    );
    say(b"dup3 1 over 20 ", call(DUP3, [1, 20]));
    say(b"dup3 1 over 10 ", call(DUP3, [1, 10]));
    say(b"  now 10 is the output ", same_file(1, 10));
    say(b"dup3 over itself ", call(DUP3, [1, 1]));
    say(
        b"dup3 over itself, missing ",
        call(DUP3, [MISSING, MISSING]),
    );
    say(b"dup3, missing ", call(DUP3, [MISSING, 10]));
    say(b"dup3 over the limit ", call(DUP3, [1, LIMIT]));
    say(
        b"dup3, no numbers at all ",
        call(DUP3, [u32::MAX as u64, u32::MAX as u64 - 1]),
    );
    say(
        b"dup3 over itself, by its low half ",
        call(DUP3, [1, HIGH | 1]),
    );
    say(
        b"from 30 on, by its low half ",
        fcntl(0, F_DUPFD, HIGH | 30),
    );
    say(b"from below 0 on ", fcntl(0, F_DUPFD, u64::MAX));
    say(b"dup3, wrong flags ", call(DUP3, [MISSING, LIMIT, 1]));
    let mut last = 0;
    let why = loop {
        match call(DUP, [0]) {
            new @ 0.. => last = new,
            why => break why,
        }
    };
    say(b"the last number ", last);
    say(b"  and then ", why);
    say(b"  from 500 on ", fcntl(0, F_DUPFD, 500));
    say(b"  dup, missing ", call(DUP, [LIMIT]));
    say(b"  dup3 1 over 700 ", call(DUP3, [1, 700]));
    say(b"  close 600 ", close(600));
    say(b"  from 601 on ", fcntl(0, F_DUPFD, 601));
    say(b"  from 500 on ", fcntl(0, F_DUPFD, 500));
    for number in 3..LIMIT {
        if close(number) != 0 {
            exit(1)
        }
    }
    say(b"dup, with all closed ", call(DUP, [0]));
    close(3);
}
/// What `F_GETFD` says of the six from 10 on.
fn from_10_to_15() {
    for number in 10..16 {
        say(b"  ", fcntl(number, F_GETFD, 0));
    }
}
fn ranges() {
    const UNSHARE: u64 = 2;
    const CLOEXEC: u64 = 4;
    let range = |first, last, flags| call(CLOSE_RANGE, [first, last, flags]);
    for number in 10..16 {
        call(DUP3, [0, number]);
    }
    say(b"close_range, none are open ", range(20, 30, 0));
    say(b"close_range, backwards ", range(12, 11, 0));
    say(b"close_range, wrong flags ", range(12, 13, 1));
    say(b"close_range 11 to 12, on exec ", range(11, 12, CLOEXEC));
    from_10_to_15();
    say(b"close_range 12 to 13 ", range(12, HIGH | 13, HIGH));
    from_10_to_15();
    say(b"close_range 10, unshared ", range(10, 10, UNSHARE));
    say(b"close_range from 15 on ", range(15, u32::MAX as u64, 0));
    from_10_to_15();
    say(
        b"close_range, no numbers at all ",
        range(1 << 31, u32::MAX as u64, 0),
    );
    say(b"close_range from 3 on ", range(3, u64::MAX, 0));
    from_10_to_15();
}
fn close_on_exec() {
    say(b"F_SETFD ", fcntl(0, F_SETFD, 1));
    say(b"  now ", fcntl(0, F_GETFD, 0));
    say(b"  a dup has ", fcntl(call(DUP, [0]) as u64, F_GETFD, 0));
    let new = fcntl(0, F_DUPFD_CLOEXEC, 0);
    say(b"F_DUPFD_CLOEXEC ", new);
    say(b"  has ", fcntl(new as u64, F_GETFD, 0));
    say(b"dup3 ", call(DUP3, [0, 5, O_CLOEXEC]));
    say(b"  has ", fcntl(5, F_GETFD, 0));
    say(b"dup3 over it ", call(DUP3, [0, 5]));
    say(b"  has ", fcntl(5, F_GETFD, 0));
    say(b"F_SETFD, all but its bit ", fcntl(0, F_SETFD, !1));
    say(b"  now ", fcntl(0, F_GETFD, 0));
    say(b"F_SETFD, missing ", fcntl(MISSING, F_SETFD, 1));
    say(b"F_GETFD, missing ", fcntl(MISSING, F_GETFD, 0));
    for number in 3..6 {
        close(number);
    }
}
fn flags_of_a_file() {
    say(b"the input's flags ", flags(0));
    let dup = call(DUP, [0]) as u64;
    say(b"F_SETFL ", fcntl(dup, F_SETFL, O_APPEND | O_NONBLOCK));
    say(b"  the input's flags ", flags(0));
    say(b"F_SETFL, an access mode ", fcntl(0, F_SETFL, 1));
    say(b"  its dup's flags ", flags(dup));
    say(b"F_SETFL, missing ", fcntl(MISSING, F_SETFL, 0));
    say(
        b"F_SETFL, past the page cache ",
        fcntl(0, F_SETFL, O_DIRECT | O_APPEND),
    );
    say(b"  the input's flags ", flags(0));
    say(
        b"F_SETFL, a signal when it's ready ",
        fcntl(0, F_SETFL, O_ASYNC),
    );
    say(b"F_SETFL, an output ", fcntl(1, F_SETFL, O_NONBLOCK));
    say(b"  its flags ", flags(1));
    say(b"  and back ", fcntl(1, F_SETFL, 0));
    say(b"an unknown command ", fcntl(0, 999, 0));
    say(b"an unknown command, missing ", fcntl(MISSING, 999, 0));
    close(dup);
}
fn bytes() {
    let mut byte = 7u8;
    let at = &raw mut byte as u64;
    say(b"read, in the kernel's half ", call(READ, [0, KERNELS, 1]));
    say(b"read from an output ", call(READ, [1, at, 1]));
    say(b"read nothing from an output ", call(READ, [1, at, 0]));
    say(b"read, missing ", call(READ, [MISSING, KERNELS, 1]));
    let (one, two) = (b"two pieces, ", b"one line\n");
    let mut pieces = [
        [one.as_ptr() as u64, one.len() as u64],
        [NOWHERE, 0],
        [two.as_ptr() as u64, two.len() as u64],
    ];
    let at = pieces.as_ptr() as u64;
    say(b"writev ", call(WRITEV, [1, at, 3]));
    say(b"writev, no pieces ", call(WRITEV, [1, NOWHERE, 0]));
    say(b"writev, too many ", call(WRITEV, [1, NOWHERE, 1025]));
    say(b"writev, no list ", call(WRITEV, [1, NOWHERE, 1]));
    say(b"writev, missing ", call(WRITEV, [MISSING, NOWHERE, 1025]));
    say(b"writev to the input ", call(WRITEV, [0, at, 3]));
    pieces[2] = [NOWHERE, 8];
    let at = (&raw const pieces) as u64;
    say(
        b"writev, the last piece is nowhere ",
        call(WRITEV, [1, at, 3]),
    );
    pieces[2][1] = u64::MAX;
    let at = (&raw const pieces) as u64;
    say(b"writev, a negative length ", call(WRITEV, [1, at, 3]));
}
fn poll(polls: &mut [Poll]) -> i64 {
    let at_once = [0u64; 2];
    let (at, len) = (polls.as_mut_ptr() as u64, polls.len() as u64);
    call(PPOLL, [at, len, &raw const at_once as u64])
}
fn looks() {
    let ask = |descriptor, events| Poll {
        descriptor,
        events,
        found: 0x7777,
    };
    // All that can be asked for, or nothing.
    let mut polls = [
        ask(0, 0x3ff),
        ask(0, 0),
        ask(1, 0x3ff),
        ask(1, 1),
        ask(MISSING as i32, 0),
        ask(-1, 0x3ff),
    ];
    say(b"poll finds ", poll(&mut polls));
    for poll in &polls {
        say(b"  ", poll.found as i64);
    }
    say(b"poll, nobody ", poll(&mut []));
    let (now, wrong) = ([0u64; 2], [0u64, 1_000_000_000]);
    let (now, wrong) = (&raw const now as u64, &raw const wrong as u64);
    say(b"poll, no list ", call(PPOLL, [NOWHERE, 1, now]));
    say(
        b"poll, over the limit ",
        call(PPOLL, [NOWHERE, LIMIT + 1, now]),
    );
    say(
        b"poll, no time ",
        call(PPOLL, [NOWHERE, LIMIT + 1, NOWHERE]),
    );
    say(b"poll, no such time ", call(PPOLL, [NOWHERE, 1, wrong]));
    say(
        b"poll, a mask too short ",
        call(PPOLL, [NOWHERE, 1, now, NOWHERE, 4]),
    );
    say(
        b"poll, no such time, and no mask ",
        call(PPOLL, [NOWHERE, 1, wrong, NOWHERE, 8]),
    );
    say(
        b"poll, without a mask any length will do ",
        call(PPOLL, [0, 0, now, 0, 7]),
    );
    // Nobody can write there.
    static AT_ONCE: [u64; 2] = [0; 2];
    say(
        b"poll, nowhere for the rest of the time ",
        call(PPOLL, [0, 0, &raw const AT_ONCE as u64]),
    );
    let mut time = [1000u64, 0];
    let mut input = ask(0, 1);
    say(
        b"poll for a time ",
        call(PPOLL, [&raw mut input as u64, 1, &raw mut time as u64]),
    );
    let left = time[0] <= 1000 && time[0] >= 900;
    say(b"  most of it is left ", left.into());
    say(
        b"poll, no mask ",
        call(PPOLL, [NOWHERE, LIMIT + 1, now, NOWHERE, 8]),
    );
}
/// arm64 has neither of them.
#[cfg(target_arch = "x86_64")]
fn older_calls() {
    const POLL: u64 = 7;
    const DUP2: u64 = 33;
    say(b"dup2 1 over 7 ", call(DUP2, [1, 7]));
    say(b"  F_SETFD ", fcntl(7, F_SETFD, 1));
    say(b"dup2 over itself ", call(DUP2, [7, 7]));
    say(b"  closes on exec ", fcntl(7, F_GETFD, 0));
    say(
        b"dup2 over itself, missing ",
        call(DUP2, [MISSING, MISSING]),
    );
    say(b"dup2 over the limit ", call(DUP2, [1, LIMIT]));
    close(7);
    let mut input = Poll {
        descriptor: 0,
        events: 1,
        found: 0,
    };
    say(b"poll ", call(POLL, [&raw mut input as u64, 1, 0]));
    say(b"  finds ", input.found as i64);
}

extern "C" fn main(_: *const u64) -> ! {
    what_an_output_is();
    numbers();
    ranges();
    close_on_exec();
    flags_of_a_file();
    bytes();
    looks();
    #[cfg(target_arch = "x86_64")]
    older_calls();
    // Its number is gone, and the file with it.
    say(b"close the errors ", close(2));
    say(b"write there ", call(WRITE, [2, b"x".as_ptr() as u64, 1]));
    say(b"close, missing ", close(MISSING));
    say(b"close, no number at all ", close(u32::MAX as u64));
    exit(0)
}
