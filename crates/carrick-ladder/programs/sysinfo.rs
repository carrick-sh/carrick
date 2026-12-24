#![no_std]
#![no_main]

//! sysinfo(2): how long the machine is up, its memory, and how many processes there are. Nearly all of that is the machine's business.
//! So this asks only what holds on each: how the numbers fit together, how much the kernel writes, and that a wrong address is EFAULT.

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
const SYSINFO: u64 = number(99, 179);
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

/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// No program can have anything here, whatever its CPU makes of the top bits.
const KERNELS: u64 = 0xffff_ffff_fff0_0000;
const PAGE: usize = 4096;
/// What a byte is before the kernel writes to it.
const OLD: u8 = 0xa5;
static READ_ONLY: [u8; 256] = [OLD; 256];

/// `struct sysinfo`, on a machine with 64 bits.
#[repr(C)]
#[derive(Clone, Copy)]
struct Info {
    uptime: i64,
    loads: [u64; 3],
    total: u64,
    free: u64,
    shared: u64,
    buffers: u64,
    total_swap: u64,
    free_swap: u64,
    processes: u16,
    _gap: [u16; 3],
    total_high: u64,
    free_high: u64,
    unit: u32,
    _gap_2: u32,
}
const LEN: usize = size_of::<Info>();

/// All that this program has. It ends with a page, and behind that there is a hole.
#[repr(C, align(4096))]
struct Memory([u8; PAGE]);
static mut MEMORY: Memory = Memory([0; PAGE]);
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}
fn changed(bytes: &[u8]) -> i64 {
    bytes.iter().filter(|byte| **byte != OLD).count() as i64
}
fn sysinfo(to: u64) -> i64 {
    call(SYSINFO, [to])
}
fn get() -> Info {
    let mut info = core::mem::MaybeUninit::<Info>::zeroed();
    if sysinfo(info.as_mut_ptr() as u64) != 0 {
        exit(1)
    }
    // SAFETY: zeros are numbers too.
    unsafe { info.assume_init() }
}

fn what_it_writes() {
    say(b"its length ", LEN as i64);
    // The last place where it fits. One byte further it doesn't.
    memory().fill(OLD);
    let last = memory()[PAGE - LEN..].as_mut_ptr() as u64;
    say(b"right before a hole ", sysinfo(last));
    let (before, info) = memory().split_at(PAGE - LEN);
    say(b"  changed before it ", changed(before));
    say(b"  something is written ", (changed(info) > 0).into());
    say(b"a byte too far ", sysinfo(last + 1));
    memory().fill(OLD);
    say(
        b"at an odd address ",
        sysinfo(memory()[1..].as_mut_ptr() as u64),
    );
    let changes = changed(&memory()[..1]) + changed(&memory()[1 + LEN..]);
    say(b"  changed beside it ", changes);
}
fn what_it_says() {
    let (first, info) = (get(), get());
    say(
        b"seconds since the start, below 0 ",
        (info.uptime < 0).into(),
    );
    say(b"  fewer than before ", (info.uptime < first.uptime).into());
    say(b"any memory ", (info.total > 0).into());
    say(
        b"  another amount than before ",
        (info.total != first.total).into(),
    );
    say(b"  how many bytes are in one unit ", info.unit.into());
    let bytes = info.total.wrapping_mul(info.unit.into());
    say(b"  bytes beside whole pages ", (bytes % PAGE as u64) as i64);
    say(
        b"  more is free than there is ",
        (info.free > info.total).into(),
    );
    say(b"  more is shared ", (info.shared > info.total).into());
    say(b"  more is in buffers ", (info.buffers > info.total).into());
    let swap = info.free_swap > info.total_swap;
    say(b"  more swap is free than there is ", swap.into());
    say(b"  high memory ", info.total_high as i64);
    say(b"  free high memory ", info.free_high as i64);
    say(b"no process at all ", (info.processes == 0).into());
    // It has one argument.
    let mut other = info;
    let anything = [
        &raw mut other as u64,
        u64::MAX,
        NOWHERE,
        u64::MAX,
        NOWHERE,
        1,
    ];
    say(
        b"with anything in the other registers ",
        call(SYSINFO, anything),
    );
}
fn wrong_places() {
    title(b"a place that is none");
    let hole = memory().as_ptr_range().end as u64;
    for (words, place) in [
        (&b"  address 0 "[..], 0),
        (b"  nothing is there ", NOWHERE),
        (b"  a hole ", hole),
        (b"  the last address ", u64::MAX),
        (b"  the kernel's memory ", KERNELS),
        (b"  one may only read there ", READ_ONLY.as_ptr() as u64),
        (b"  the program's code ", main as *const () as u64),
    ] {
        say(words, sysinfo(place));
    }
    let there = core::hint::black_box(&READ_ONLY);
    say(b"changed where one may only read ", changed(there));
}

extern "C" fn main(_: *const u64) -> ! {
    what_it_writes();
    what_it_says();
    wrong_places();
    exit(0)
}
