#![no_std]
#![no_main]

//! One byte goes to and fro between two processes, through two pipes, as often as its argument says. Both of them wait for each
//! other all the time. `against-docker` times it, with more rounds than a test takes.

use core::{arch::asm, ffi::CStr, panic::PanicInfo};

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
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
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
/// How many bytes came, 0 or 1.
fn take(from: u64) -> i64 {
    let mut byte = 0u8;
    call(READ, [from, &raw mut byte as u64, 1])
}
fn give(to: u64) -> i64 {
    call(WRITE, [to, b".".as_ptr() as u64, 1])
}

/// How often it does that, and perhaps how many do it at once: so many pairs, or 100 and so many processes that each give a byte to
/// themselves. With any other arguments it ends with 2.
fn rounds(stack: *const u64) -> (i64, i64) {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let (count, second) = unsafe { (*stack, *stack.add(2)) };
    if count != 2 {
        exit(2)
    }
    // SAFETY: there are two, and each is a string.
    let Ok(words) = unsafe { CStr::from_ptr(second as *const _) }.to_str() else {
        exit(2)
    };
    let (rounds, many) = words.split_once(' ').unwrap_or((words, "1"));
    match (rounds.parse(), many.parse()) {
        (Ok(rounds), Ok(many)) => (rounds, many),
        _ => exit(2),
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    let (rounds, many) = rounds(stack);
    if many == 1 {
        a_pair(rounds, true)
    }
    let large = many > 200;
    let alone = many > 100;
    let many = many % 100;
    for _ in 0..many {
        if fork() == 0 {
            if large {
                all_at_once(rounds)
            }
            if alone {
                by_itself(rounds)
            }
            a_pair(rounds, false)
        }
    }
    let mut status = 0u32;
    for _ in 0..many {
        must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
        if status != 0 {
            exit(3)
        }
    }
    exit(0)
}
fn by_itself(rounds: i64) -> ! {
    let mine = pipe();
    let came = (0..rounds).take_while(|_| give(mine[1]) == 1 && take(mine[0]) == 1);
    exit((came.count() as i64 != rounds).into())
}
/// As much as a pipe holds, in one write and one read.
fn all_at_once(rounds: i64) -> ! {
    const ALL: usize = 65536;
    let mine = pipe();
    let mut bytes = [1u8; ALL];
    let place = bytes.as_mut_ptr() as u64;
    let came = (0..rounds).take_while(|_| {
        call(WRITE, [mine[1], place, ALL as u64]) == ALL as i64
            && call(READ, [mine[0], place, ALL as u64]) == ALL as i64
    });
    exit((came.count() as i64 != rounds).into())
}
fn a_pair(rounds: i64, says: bool) -> ! {
    let (there, back) = (pipe(), pipe());
    let child = fork();
    if child == 0 {
        close(there[1]);
        while take(there[0]) == 1 {
            give(back[1]);
        }
        exit(7)
    }
    close(back[1]);
    // It ends with the first byte that doesn't. The pipe would be full some time, and it would wait for ever.
    let came = (0..rounds).take_while(|_| give(there[1]) == 1 && take(back[0]) == 1);
    let came = came.count() as i64;
    close(there[1]);
    let code = i64::from(end_of(child) >> 8);
    if !says {
        exit((came != rounds || code != 7).into())
    }
    say(b"times that the byte came back: ", came);
    say(b"the child ended with ", code);
    exit(0)
}
