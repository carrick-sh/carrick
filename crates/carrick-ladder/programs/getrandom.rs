#![no_std]
#![no_main]

//! getrandom(2): each flag, how many bytes come for each length and where they go, and what a program hears that gives a wrong flag
//! or a wrong address. The page doesn't say which of the two mistakes wins, nor what a buffer gets that ends in a hole. Real Linux has
//! answered both. It has also outgrown the page's two largest lengths, 512 bytes and 32 MiB less one.
//!
//! EAGAIN isn't here, because it needs a machine that has just started, and EINTR needs a signal.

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
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);
const PIPE2: u64 = number(293, 59);
const GETRANDOM: u64 = number(318, 278);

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
/// The words and a newline, for the lines below it.
fn title(words: &[u8]) {
    let mut line = [b'\n'; 64];
    line[..words.len()].copy_from_slice(words);
    let len = words.len() as u64 + 1;
    if call(WRITE, [1, line.as_ptr() as u64, len]) != len as i64 {
        exit(1)
    }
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

const GRND_NONBLOCK: u64 = 1;
const GRND_RANDOM: u64 = 2;
/// Linux has no such flag.
const WRONG: u64 = 1 << 31;

const PAGE: usize = 4096;
/// The page says that one call gives a byte less.
const MOST: usize = 32 << 20;
/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// No program can have anything here, whatever its CPU makes of the top bits.
const KERNELS: u64 = (PAGE as u64).wrapping_neg();
/// What a byte is before anything random goes there.
const OLD: u8 = 0xa5;
static READ_ONLY: [u8; 16] = [OLD; 16];

/// All that this program has. It ends with a page, and behind that there is a hole.
#[repr(C, align(4096))]
struct Memory([u8; MOST + 2 * PAGE]);
static mut MEMORY: Memory = Memory([0; MOST + 2 * PAGE]);
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}
fn getrandom(to: u64, len: u64, flags: u64) -> i64 {
    call(GETRANDOM, [to, len, flags])
}
fn into(bytes: &mut [u8], flags: u64) -> i64 {
    getrandom(bytes.as_mut_ptr() as u64, bytes.len() as u64, flags)
}
fn changed(bytes: &[u8]) -> i64 {
    bytes.iter().filter(|byte| **byte != OLD).count() as i64
}

fn flags() {
    for (words, flags) in [
        (&b"no flag "[..], 0),
        (b"GRND_NONBLOCK ", GRND_NONBLOCK),
        (b"GRND_RANDOM ", GRND_RANDOM),
        (b"both ", GRND_NONBLOCK | GRND_RANDOM),
    ] {
        let mut bytes = [OLD; 64];
        say(words, into(&mut bytes, flags));
        say(b"  something came ", (changed(&bytes) > 0).into());
    }
    // The page has a name for the first two only.
    let mut came = 0;
    for bit in 0..34 {
        let mut ask = |flags| {
            let mut bytes = [OLD; 64];
            let answer = into(&mut bytes, flags);
            if answer < 0 {
                came += changed(&bytes)
            }
            answer
        };
        say(b"flag, bit ", bit);
        say(b"  alone ", ask(1 << bit));
        say(b"  with GRND_RANDOM ", ask(1 << bit | GRND_RANDOM));
    }
    say(b"bytes that came although the flag was wrong ", came);
}
/// The place for the bytes has another page on each side, and begins with an odd address.
fn length(len: usize, flags: u64) {
    const FIRST: usize = 2049;
    let behind = FIRST + len..FIRST + len + 1024;
    memory()[..FIRST].fill(OLD);
    memory()[behind.clone()].fill(OLD);
    say(b"  asked for ", len as i64);
    say(b"    came ", into(&mut memory()[FIRST..][..len], flags));
    let beside = changed(&memory()[..FIRST]) + changed(&memory()[behind]);
    say(b"    changed beside it ", beside);
}
fn lengths() {
    for flags in [0, GRND_RANDOM] {
        say(b"lengths, with the flags ", flags as i64);
        for len in [0, 1, 7, 256, 257, 512, 513, PAGE, 1 << 20] {
            length(len, flags)
        }
    }
    title(b"more than the page says that one call gives");
    length(MOST, 0);
}
/// One byte in 256 is what it was before, by chance. In 64 draws, that can't be so each time.
fn each_byte_is_new() {
    for len in [1, 256, 3000] {
        let mut fresh = [false; 3000];
        for _ in 0..64 {
            let bytes = &mut memory()[..len];
            bytes.fill(OLD);
            must(into(bytes, 0));
            for (fresh, byte) in fresh.iter_mut().zip(bytes) {
                *fresh |= *byte != OLD;
            }
        }
        say(b"bytes that a call has to fill ", len as i64);
        let filled = fresh.iter().filter(|fresh| **fresh).count();
        say(b"  and that it fills ", filled as i64);
    }
}
fn nobody_gets_the_same() {
    let mut draws = [[0; 32]; 3];
    for draw in &mut draws[..2] {
        must(into(draw, 0));
    }
    say(b"two draws are the same ", (draws[0] == draws[1]).into());
    // All that `fork` asks of `clone`: a signal when the child ends.
    const SIGCHLD: u64 = 17;
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [out, end] = ends.map(u64::from);
    let child = must(call(CLONE, [SIGCHLD]));
    must(into(&mut draws[0], 0));
    let len = draws[0].len() as u64;
    if child == 0 {
        exit((call(WRITE, [end, draws[0].as_ptr() as u64, len]) != len as i64).into())
    }
    must(call(WAIT4, [child]));
    if call(READ, [out, draws[1].as_mut_ptr() as u64, len]) != len as i64 {
        exit(1)
    }
    say(
        b"a parent and its child draw the same ",
        (draws[0] == draws[1]).into(),
    );
}
fn wrong_places() {
    let hole = memory().as_ptr_range().end as u64;
    for (words, to) in [
        (&b"to address 0"[..], 0),
        (b"to nowhere", NOWHERE),
        (b"to a hole", hole),
        (b"to the last address", u64::MAX),
        (b"to the kernel's memory", KERNELS),
        (
            b"to memory that may only be read",
            READ_ONLY.as_ptr() as u64,
        ),
        (b"to the program's code", main as *const () as u64),
    ] {
        title(words);
        say(b"  a byte ", getrandom(to, 1, 0));
        say(b"  a byte, GRND_RANDOM ", getrandom(to, 1, GRND_RANDOM));
        say(b"  nothing ", getrandom(to, 0, 0));
        say(b"  a byte, a wrong flag ", getrandom(to, 1, WRONG));
        say(b"  nothing, a wrong flag ", getrandom(to, 0, WRONG));
    }
    let there = core::hint::black_box(&READ_ONLY);
    say(b"changed where one may only read ", changed(there));
}
/// Nobody can have a buffer of all these lengths. So it ends in a hole.
fn too_long() {
    let hole = memory().as_ptr_range().end as u64;
    title(b"a hole behind 4096 bytes");
    for (words, len) in [
        (&b"  asked for 4096, came "[..], PAGE as u64),
        (b"  for one more ", PAGE as u64 + 1),
        (b"  for 2^31 - 1 ", i32::MAX as u64),
        (b"  for 2^31 ", 1 << 31),
        (b"  for 2^32 ", 1 << 32),
        (b"  for 2^63 - 1 ", i64::MAX as u64),
        (b"  for 2^63 ", 1 << 63),
        (b"  for 2^64 - 1 ", u64::MAX),
    ] {
        memory()[MOST..].fill(OLD);
        say(words, getrandom(hole - PAGE as u64, len, 0));
        let before = &memory()[MOST..][..PAGE];
        say(b"    changed before them ", changed(before));
    }
}

extern "C" fn main(_: *const u64) -> ! {
    flags();
    lengths();
    each_byte_is_new();
    nobody_gets_the_same();
    wrong_places();
    too_long();
    exit(0)
}
