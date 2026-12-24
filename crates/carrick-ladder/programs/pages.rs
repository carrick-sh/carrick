#![no_std]
#![no_main]

//! How a pipe keeps its bytes, asked by one process that never waits: what fits into the last page, what `poll` says, what a copy that
//! runs into a hole leaves behind, and what `pipe2` refuses. pipe(7) says that a pipe has 16 pages, but not what that means for a write
//! of 5 bytes.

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
const MMAP: u64 = number(9, 222);
const MUNMAP: u64 = number(11, 215);
const DUP: u64 = number(32, 23);
const FCNTL: u64 = number(72, 25);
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

const O_CLOEXEC: u64 = 0o2000000;
const O_NONBLOCK: u64 = 0o4000;
const O_APPEND: u64 = 0o2000;
const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;
const F_DUPFD: u64 = 0;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;
const PAGE: usize = 4096;
const FULL: usize = 16 * PAGE;
/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// The soft limit that a program starts with: `programs/surroundings.rs`.
const LIMIT: u64 = 1024;

static mut MEMORY: [u8; 4 * FULL] = [0; 4 * FULL];
fn memory() -> &'static mut [u8; 4 * FULL] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut *(&raw mut MEMORY) }
}
/// A pipe whose ends never wait.
struct Pipe {
    out: u64,
    into: u64,
}
impl Pipe {
    fn new() -> Pipe {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64, O_NONBLOCK]));
        let [out, into] = ends.map(u64::from);
        Pipe { out, into }
    }
    /// One with so many bytes in it, all from one write.
    fn with(len: usize) -> Pipe {
        let pipe = Pipe::new();
        if pipe.write(len) != len as i64 {
            exit(1)
        }
        pipe
    }
    fn write(&self, len: usize) -> i64 {
        call(WRITE, [self.into, memory().as_ptr() as u64, len as u64])
    }
    fn read(&self, len: usize) -> i64 {
        call(READ, [self.out, memory().as_mut_ptr() as u64, len as u64])
    }
    /// What poll(2) finds at the reading end, and at the writing end.
    fn say_look(&self) {
        say(b"    poll, reading end ", look(self.out));
        self.say_look_at_writing_end();
    }
    fn say_look_at_writing_end(&self) {
        say(b"    poll, writing end ", look(self.into));
    }
    fn close(self) {
        close(self.out);
        close(self.into);
    }
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
/// Asks for all that poll(2) has a name for, POLLRDHUP too.
fn look(end: u64) -> i64 {
    let mut asked = end | 0x23ff << 32;
    let no_time = [0u64; 2];
    let args = [&raw mut asked as u64, 1, no_time.as_ptr() as u64];
    must(call(PPOLL, args));
    (asked >> 48) as i64
}

fn the_last_page() {
    let pipe = Pipe::with(FULL - 5);
    say(
        b"5 bytes are free, and a write of 6 answers ",
        pipe.write(6),
    );
    pipe.say_look();
    say(b"  a write of 5000 ", pipe.write(5000));
    say(b"  a write of 4097 ", pipe.write(4097));
    say(b"  a write of 5 ", pipe.write(5));
    say(b"  a write of 4 ", pipe.write(4));
    say(b"  a write of 1 ", pipe.write(1));
    pipe.close();
    let pipe = Pipe::with(FULL - 5);
    say(
        b"5 bytes are free, and a write of 5 answers ",
        pipe.write(5),
    );
    say(b"  a write of 1 ", pipe.write(1));
    pipe.say_look();
    // It has room for 4095 bytes, but not in its last page.
    say(b"  a read of 4095 ", pipe.read(PAGE - 1));
    say(b"  a write of 1 ", pipe.write(1));
    pipe.say_look();
    say(b"  a read of 1 ", pipe.read(1));
    pipe.say_look();
    say(b"  a write of 4097 ", pipe.write(PAGE + 1));
    say(b"  a write of 1 ", pipe.write(1));
    pipe.close();
}
fn pages_and_not_bytes() {
    let pipe = Pipe::new();
    let mut writes = 0;
    while pipe.write(3000) == 3000 {
        writes += 1;
        if writes == 15 {
            say(b"15 writes of 3000 ", writes);
            pipe.say_look();
        }
    }
    say(b"writes of 3000 until one says no ", writes);
    pipe.say_look();
    say(b"  a write of 1097 ", pipe.write(1097));
    say(b"  a write of 1096 ", pipe.write(1096));
    say(b"  a write of 1 ", pipe.write(1));
    pipe.close();
    let pipe = Pipe::new();
    say(b"a write of 200000 ", pipe.write(200_000));
    say(b"  and again ", pipe.write(200_000));
    say(b"  a read of 200000 ", pipe.read(200_000));
    say(b"  and again ", pipe.read(200_000));
    pipe.close();
}
fn ends() {
    let pipe = Pipe::new();
    say(b"an empty pipe, a read ", pipe.read(1));
    pipe.say_look();
    let bad = [pipe.out, NOWHERE, 1];
    say(b"  to nowhere ", call(READ, bad));
    say(b"  nothing to nowhere ", call(READ, [pipe.out, NOWHERE, 0]));
    say(b"  a write of nothing ", pipe.write(0));
    say(
        b"  the wrong end, a read ",
        call(READ, [pipe.into, NOWHERE, 0]),
    );
    say(
        b"  the wrong end, a write ",
        call(WRITE, [pipe.out, NOWHERE, 0]),
    );
    pipe.write(1);
    say(b"with a byte ", 1);
    pipe.say_look();
    close(pipe.into);
    say(b"  no writer, poll ", look(pipe.out));
    say(b"  a read ", pipe.read(9));
    say(b"  poll ", look(pipe.out));
    say(b"  a read ", pipe.read(9));
    say(b"  a read to nowhere ", call(READ, bad));
    close(pipe.out);
    for len in [1, FULL] {
        let pipe = Pipe::with(len);
        close(pipe.out);
        say(b"no reader, and in the pipe ", len as i64);
        say(b"  poll ", look(pipe.into));
        say(b"  a write of nothing ", pipe.write(0));
        close(pipe.into);
    }
}
/// A mapping of two pages, less the second. Where the first ends.
fn hole() -> u64 {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let two = 2 * PAGE as u64;
    let args = [0, two, 3, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let start = must(call(MMAP, args));
    let end = start + PAGE as u64;
    must(call(MUNMAP, [end, PAGE as u64]));
    end
}
/// `before` bytes are in the pipe. A write of `len` has only `good`, and all that is left behind comes out again.
fn a_write_into_a_hole(before: usize, good: usize, len: usize) {
    let pipe = Pipe::with(before);
    // The buffer ends where a hole of its own begins, which may be more than a page behind its start.
    let start = memory_before_a_hole(good);
    say(b"a write into a hole, in the pipe ", before as i64);
    say(b"  good ", good as i64);
    say(b"  of ", len as i64);
    let answer = call(WRITE, [pipe.into, start, len as u64]);
    say(b"  answers ", answer);
    if before == 0 && answer < 0 {
        // Linux 6.12 says that the empty pipe can be read, and 7.0 that it can't. So a record has no place for it.
        // `a_write_that_fails_leaves_an_empty_pipe` in `tests/fake_linux.rs` says what carrick answers.
        pipe.say_look_at_writing_end();
    } else {
        pipe.say_look();
    }
    say(b"  then in the pipe ", pipe.read(FULL));
    pipe.close();
}
/// So many bytes, and behind them nothing is mapped.
fn memory_before_a_hole(good: usize) -> u64 {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let pages = good.div_ceil(PAGE) + 1;
    let len = (pages * PAGE) as u64;
    let start = must(call(MMAP, [0, len, 3, PRIVATE_ANONYMOUS, u64::MAX, 0]));
    let hole = start + len - PAGE as u64;
    must(call(MUNMAP, [hole, PAGE as u64]));
    hole - good as u64
}
fn holes() {
    a_write_into_a_hole(0, 50, 100);
    a_write_into_a_hole(10, 50, 100);
    a_write_into_a_hole(10, 4095, 4096);
    a_write_into_a_hole(0, 4999, 5000);
    a_write_into_a_hole(10, 4999, 5000);
    a_write_into_a_hole(10, 903, 5000);
    a_write_into_a_hole(4000, 4999, 5000);
    a_write_into_a_hole(4000, 9000, 10_000);
    for (writes, len, good) in [(1, 100, 50), (2, 4096, 5000), (3, 3000, 4000), (2, 50, 70)] {
        let pipe = Pipe::new();
        for _ in 0..writes {
            pipe.write(len);
        }
        say(b"a read into a hole, writes ", writes);
        say(b"  of ", len as i64);
        say(b"  good ", good as i64);
        let start = memory_before_a_hole(good);
        say(b"  answers ", call(READ, [pipe.out, start, FULL as u64]));
        say(b"  still in the pipe ", pipe.read(FULL));
        pipe.close();
    }
}
/// `struct stat`, up to the size.
#[repr(C)]
#[cfg(target_arch = "x86_64")]
struct Stat {
    device: u64,
    inode: u64,
    links: u64,
    mode: u32,
    _owner: [u32; 3],
    _which: u64,
    size: i64,
    block: i64,
    _rest: [u64; 10],
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
struct Stat {
    device: u64,
    inode: u64,
    mode: u32,
    links: u32,
    _owner: [u32; 2],
    _which: [u64; 2],
    size: i64,
    block: i32,
    _gap: i32,
    _rest: [u64; 8],
}
fn stat(end: u64) -> Stat {
    let mut stat = core::mem::MaybeUninit::<Stat>::zeroed();
    must(call(FSTAT, [end, stat.as_mut_ptr() as u64]));
    // SAFETY: zeros are numbers too.
    unsafe { stat.assume_init() }
}
fn new_ends() {
    let mut ends = [77u32; 2];
    let at = ends.as_mut_ptr() as u64;
    say(b"pipe2, to nowhere ", call(PIPE2, [NOWHERE]));
    say(
        b"pipe2, wrong flags, to nowhere ",
        call(PIPE2, [NOWHERE, 1]),
    );
    say(b"pipe2, O_APPEND ", call(PIPE2, [at, O_APPEND]));
    say(b"pipe2 ", call(PIPE2, [at, O_CLOEXEC | O_NONBLOCK]));
    for end in ends.map(u64::from) {
        let stat = stat(end);
        say(b"  an end is ", end as i64);
        say(b"    closes on exec ", call(FCNTL, [end, F_GETFD]));
        say(b"    flags ", call(FCNTL, [end, F_GETFL]));
        say(b"    mode ", stat.mode as i64);
        say(b"    links ", stat.links as i64);
        say(b"    size ", stat.size);
        say(b"    a block ", stat.block as i64);
    }
    let [out, into] = ends.map(u64::from);
    let (one, other) = (stat(out), stat(into));
    let same = |one: &Stat, other: &Stat| {
        i64::from((one.device, one.inode) == (other.device, other.inode))
    };
    say(b"  both are one file ", same(&one, &other));
    let more = Pipe::new();
    say(b"  another pipe is it too ", same(&one, &stat(more.out)));
    more.close();
    // Room for the first number, and not for the second.
    let half = hole() - 4;
    say(b"pipe2, room for one of two ", call(PIPE2, [half]));
    // SAFETY: the page is still there.
    let first = unsafe { *(half as *const u32) };
    say(b"  which is written ", first.into());
    say(b"  and the next number is ", must(call(DUP, [0])) as i64);
    // One number is free.
    while call(DUP, [0]) >= 0 {}
    close(LIMIT - 1);
    ends = [77; 2];
    say(
        b"pipe2, one number is free ",
        call(PIPE2, [&raw mut ends as u64]),
    );
    say(b"  written ", ends[0].into());
    say(b"  to nowhere ", call(PIPE2, [NOWHERE]));
    say(b"  wrong flags ", call(PIPE2, [NOWHERE, 1]));
    say(b"  it is still free ", call(FCNTL, [0, F_DUPFD, 500]));
    for number in 3..LIMIT {
        close(number);
    }
}
fn sizes() {
    let pipe = Pipe::with(PAGE + 1);
    let set = |size: u64| call(FCNTL, [pipe.into, F_SETPIPE_SZ, size]);
    say(b"the size ", call(FCNTL, [pipe.out, F_GETPIPE_SZ]));
    say(b"  of something else ", call(FCNTL, [0, F_GETPIPE_SZ]));
    say(b"  less than is in it ", set(1));
    for size in [2 * PAGE as u64, 8193, 65_537, 1 << 20, (1 << 20) + 1] {
        say(b"  asked for ", size as i64);
        say(b"    is ", set(size));
    }
    pipe.read(FULL);
    say(b"  0, and it's empty ", set(0));
    say(b"  a write of 5000 ", pipe.write(5000));
    pipe.close();
}

extern "C" fn main(_: *const u64) -> ! {
    the_last_page();
    pages_and_not_bytes();
    ends();
    holes();
    sizes();
    new_ends();
    exit(0)
}
