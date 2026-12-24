#![no_std]
#![no_main]

//! getpid(2), which is the page of `getppid` too. A process has its parent's number, and that is the number `fork` knows its parent
//! by. If the parent ends, the child gets another one: init, or a process that has asked for that. Both calls always succeed.
//!
//! The page says that the first process of a container has the parent 0. That isn't here, because whoever runs this program decides
//! where it runs. `surroundings` and `pidnsroot` have it.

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
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const GETPPID: u64 = number(110, 173);
const EXIT_GROUP: u64 = number(231, 94);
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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// It has ended with this code, or this program ends with 1.
fn ended(child: u64, code: u32) {
    let mut status = 0u32;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child || status != code << 8 {
        exit(1)
    }
}
/// A pipe that carries one number at a time.
struct Pipe {
    out: u64,
    into: u64,
}
impl Pipe {
    fn new() -> Pipe {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64]));
        let [out, into] = ends.map(u64::from);
        Pipe { out, into }
    }
    fn give(&self, number: u64) {
        if call(WRITE, [self.into, &raw const number as u64, 8]) != 8 {
            exit(1)
        }
    }
    /// Waits until there is one.
    fn take(&self) -> u64 {
        let mut number = 0;
        if call(READ, [self.out, &raw mut number as u64, 8]) != 8 {
            exit(1)
        }
        number
    }
    fn close(self) {
        must(call(CLOSE, [self.out]));
        must(call(CLOSE, [self.into]));
    }
}
fn getpid() -> u64 {
    must(call(GETPID, []))
}
fn getppid() -> u64 {
    must(call(GETPPID, []))
}

fn of_itself() {
    let (me, parent) = (getpid(), getppid());
    say(b"getpid gives 0 ", (me == 0).into());
    say(b"  another number the next time ", (getpid() != me).into());
    say(
        b"getppid gives another number the next time ",
        (getppid() != parent).into(),
    );
    say(b"a process is its own parent ", (me == parent).into());
    // Neither has an argument. What is in the registers is nobody's business.
    let anything = [u64::MAX, 8, 1 << 63, u64::MAX, 8, 1 << 63];
    say(
        b"getpid gives the same with anything in the registers ",
        (call(GETPID, anything) == me as i64).into(),
    );
    say(
        b"getppid gives the same with anything in the registers ",
        (call(GETPPID, anything) == parent as i64).into(),
    );
}
/// `fork` tells the parent its child's number, and `getppid` tells the child its parent's.
fn a_child_and_its_child() {
    let numbers = Pipe::new();
    let me = getpid();
    let child = fork();
    if child == 0 {
        let child = getpid();
        numbers.give(child);
        say(
            b"a child's parent is who made it ",
            (getppid() == me).into(),
        );
        say(b"  its number is its parent's ", (child == me).into());
        let grandchild = fork();
        if grandchild == 0 {
            say(
                b"the child's child has the child for a parent ",
                (getppid() == child).into(),
            );
            say(b"  or that one's parent ", (getppid() == me).into());
            exit(4)
        }
        ended(grandchild, 4);
        say(
            b"the child's parent is still the same ",
            (getppid() == me).into(),
        );
        exit(3)
    }
    let its = numbers.take();
    // It says something too, so this process waits until it has ended.
    ended(child, 3);
    say(
        b"fork gave the number that the child has ",
        (its == child).into(),
    );
    say(
        b"and the parent's number is as before ",
        (getpid() == me).into(),
    );
    numbers.close();
}
/// A child ends, and leaves two of its own behind. They say who their parent is while it lives, and then once it has gone.
fn orphans() {
    let (go, numbers) = (Pipe::new(), Pipe::new());
    let (me, mine) = (getpid(), getppid());
    let child = fork();
    if child == 0 {
        let child = getpid();
        for _ in 0..2 {
            if fork() == 0 {
                numbers.give(getppid());
                go.take();
                numbers.give(getppid());
                exit(0)
            }
            // The next one begins when this one has said it.
            if numbers.take() != child {
                exit(1)
            }
        }
        exit(5)
    }
    ended(child, 5);
    title(b"a child has ended, and its two children live");
    let parents = [(); 2].map(|()| {
        go.give(0);
        numbers.take()
    });
    for parent in parents {
        say(
            b"  one still has it for a parent ",
            (parent == child).into(),
        );
        say(b"  one has none ", (parent == 0).into());
    }
    say(b"  both have the same ", (parents[0] == parents[1]).into());
    // Whoever runs this program may have a process of its own for orphans. If this is the first one of a container, nobody else can
    // be it.
    let first = me == 1;
    say(
        b"  it is this program, if that is the first process, or else another one ",
        ((parents[0] == me) == first).into(),
    );
    say(
        b"this program's own parent is as before ",
        (getppid() == mine).into(),
    );
}

extern "C" fn main(_: *const u64) -> ! {
    of_itself();
    a_child_and_its_child();
    orphans();
    exit(0)
}
