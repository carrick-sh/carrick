#![no_std]
#![no_main]

//! What descriptor 0 is, on which every program starts: the null device. null(4) and fstat(2) say what it does, and not what `fstat`
//! says about it.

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
const FSTAT: u64 = number(5, 80);
const FCNTL: u64 = number(72, 25);
const EXIT_GROUP: u64 = number(231, 94);
const PPOLL: u64 = number(271, 73);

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

const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;
/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;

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

extern "C" fn main(_: *const u64) -> ! {
    let mut stat = core::mem::MaybeUninit::<Stat>::zeroed();
    say(b"fstat ", call(FSTAT, [0, stat.as_mut_ptr() as u64]));
    // SAFETY: zeros are numbers too.
    let stat = unsafe { stat.assume_init() };
    say(b"  mode ", stat.mode as i64);
    say(b"  links ", stat.links as i64);
    say(b"  user ", stat.user as i64);
    say(b"  group ", stat.group as i64);
    say(b"  which device ", stat.which as i64);
    say(b"  size ", stat.size);
    say(b"  a block ", stat.block as i64);
    say(b"  blocks ", stat.blocks);
    say(b"fstat, nowhere to tell ", call(FSTAT, [0, NOWHERE]));
    say(b"fstat, a missing descriptor ", call(FSTAT, [99, NOWHERE]));
    say(b"its own flags ", call(FCNTL, [0, F_GETFD]));
    say(b"its file's flags ", call(FCNTL, [0, F_GETFL]));
    let mut byte = 7u8;
    say(b"read ", call(READ, [0, &raw mut byte as u64, 1]));
    say(b"read, nowhere to put it ", call(READ, [0, NOWHERE, 1]));
    say(b"write ", call(WRITE, [0, &raw const byte as u64, 1]));
    let mut poll = Poll {
        descriptor: 0,
        // POLLIN, POLLPRI and POLLOUT.
        events: 7,
        found: 0,
    };
    let at_once = [0u64; 2];
    let looked = call(PPOLL, [&raw mut poll as u64, 1, &raw const at_once as u64]);
    say(b"poll ", looked);
    say(b"  found ", poll.found as i64);
    exit(0)
}
