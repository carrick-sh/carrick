#![no_std]
#![no_main]

//! Two parents end at the same moment, and each has eighty children. Half of those have ended before, and nobody has waited for them.
//! What the other half do is another thing in each round: they end with their parents, or they have ended before too, or they end only
//! once process 1 has heard of both parents. All of them are process 1's then: pid_namespaces(7).
//!
//! Process 1 waits meanwhile, in one round for anybody, and in the next for each by its number. It hears of each once, with its own
//! code, and of a parent before that one's children. As soon as it has heard of a parent, it can wait for that one's children, so
//! that is never ECHILD.
//!
//! With `crowd`, process 1 ends while its children fork without a pause. They all have to go, or the run would never end.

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
const CLOSE: u64 = number(3, 57);
const WAIT4: u64 = number(61, 260);
const WAITID: u64 = number(247, 95);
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
const ECHILD: i64 = -10;
/// For one child, or for any if that is -1. Its number and its code, or that there is none.
fn wait(for_whom: i64) -> Option<(u32, u32)> {
    let mut status = 0u32;
    let who = call(WAIT4, [for_whom as u64, &raw mut status as u64]);
    if who == ECHILD {
        return None;
    }
    if status & 0xff != 0 {
        exit(97)
    }
    Some((must(who) as u32, status >> 8))
}
/// Until this child has ended. It can still be waited for.
fn has_ended(child: u64) {
    must(has_ended_says(child));
}
fn has_ended_says(child: u64) -> i64 {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    call(WAITID, [P_PID, child, 0, WEXITED | WNOWAIT])
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
/// How many bytes came, 0 or 1.
fn take(from: u64) -> i64 {
    let mut byte = 0u8;
    call(READ, [from, &raw mut byte as u64, 1])
}
/// What the children need, process 1 has tried before there are any. If one of them ended for want of it, process 1 would wait for
/// what that one had to say.
fn try_a_pipe() {
    let [from, to] = pipe();
    if call(WRITE, [to, b".".as_ptr() as u64, 1]) != 1 || take(from) != 1 {
        exit(92)
    }
    close(from);
    close(to)
}
/// Until nobody can write to it any more. Nobody writes.
fn stays_until_closed(from: u64) {
    if take(from) != 0 {
        exit(96)
    }
}

const PARENTS: usize = 2;
/// Of each. So many that leaving them to process 1 takes carrick several holds of a lock, and the other parent can come in between.
const CHILDREN: usize = 80;
const ROUNDS: usize = 60;
/// Each parent, and then its children.
const EACH: usize = CHILDREN + 1;
const ALL: usize = PARENTS * EACH;

/// When a parent's living children end.
#[derive(Clone, Copy, PartialEq)]
enum When {
    /// Before it, as the others.
    Before,
    WithIt,
    /// Once process 1 has heard of both parents.
    Later,
}
/// `go` closes, and the parents end. `later` closes after that. Each says who it is and what its number is.
struct Pipes {
    go: [u64; 2],
    later: [u64; 2],
    numbers: [u64; 2],
}

/// It ends with its own place as its code, and so do its children.
fn parent(place: usize, when: When, pipes: &Pipes) -> ! {
    close(pipes.go[1]);
    close(pipes.later[1]);
    for child in 1..EACH {
        let ends_before = child % 2 == 0 || when == When::Before;
        let its_place = place + child;
        let number = fork();
        if number == 0 {
            if !ends_before {
                stays_until_closed(if when == When::Later {
                    pipes.later[0]
                } else {
                    pipes.go[0]
                })
            }
            exit(its_place as u64)
        }
        if ends_before {
            has_ended(number)
        }
        let line = [its_place as u32, number as u32];
        if call(WRITE, [pipes.numbers[1], line.as_ptr() as u64, 8]) != 8 {
            exit(95)
        }
    }
    stays_until_closed(pipes.go[0]);
    exit(place as u64)
}

/// Says how many process 1 has heard of.
fn round(round: usize) -> usize {
    let when = [When::WithIt, When::Before, When::Later][round / 2 % 3];
    let pipes = Pipes {
        go: pipe(),
        later: pipe(),
        numbers: pipe(),
    };
    // By their places.
    let mut numbers = [0u32; ALL];
    for place in [0, EACH] {
        let number = fork();
        if number == 0 {
            parent(place, when, &pipes)
        }
        numbers[place] = number as u32;
    }
    for _ in 0..PARENTS * CHILDREN {
        let mut line = [0u32; 2];
        if call(READ, [pipes.numbers[0], line.as_mut_ptr() as u64, 8]) != 8 {
            exit(94)
        }
        numbers[line[0] as usize] = line[1];
    }
    close(pipes.go[1]);

    let mut heard = [false; ALL];
    let mut hears = |for_whom: i64| {
        let Some((number, code)) = wait(for_whom) else {
            say(b"nobody is there, and it waits for: ", for_whom);
            exit(1)
        };
        let place = code as usize;
        if place >= ALL || numbers[place] != number || heard[place] {
            say(b"it hears of somebody else, or twice: ", code.into());
            exit(1)
        }
        if !heard[place / EACH * EACH] && place % EACH != 0 {
            say(b"it hears of an orphan before its parent: ", code.into());
            exit(1)
        }
        heard[place] = true;
        place
    };
    if round % 2 == 0 {
        let mut parents = 0;
        for _ in 0..ALL {
            if parents == PARENTS && when == When::Later {
                close(pipes.later[1]);
                parents = 0
            }
            if hears(-1) % EACH == 0 {
                parents += 1
            }
        }
    } else {
        // The parents in the one order or in the other.
        let first = round / 6 % 2 * EACH;
        for parent in [first, EACH - first] {
            hears(numbers[parent].into());
            if parent != first && when == When::Later {
                close(pipes.later[1])
            }
            // Those that have ended before. If the others live, they do so until both parents have gone.
            for child in (2..EACH).step_by(2) {
                hears(numbers[parent + child].into());
            }
        }
        for parent in [first, EACH - first] {
            for child in (1..EACH).step_by(2) {
                hears(numbers[parent + child].into());
            }
        }
    }
    if wait(-1).is_some() {
        say(b"it hears of one too many in round ", round as i64);
        exit(1)
    }
    for end in [
        pipes.go[0],
        pipes.later[0],
        pipes.numbers[0],
        pipes.numbers[1],
    ] {
        close(end)
    }
    if when != When::Later {
        close(pipes.later[1])
    }
    heard.iter().filter(|heard| **heard).count()
}

fn crowd() -> ! {
    const CROWD: i64 = 4;
    let ready = pipe();
    for _ in 0..CROWD {
        if fork() != 0 {
            continue;
        }
        for n in 0u32.. {
            if fork() == 0 {
                exit(0)
            }
            wait(-1);
            if n == 2 && call(WRITE, [ready[1], b".".as_ptr() as u64, 1]) != 1 {
                exit(93)
            }
        }
    }
    for _ in 0..CROWD {
        if take(ready[0]) != 1 {
            exit(92)
        }
    }
    say(
        b"process 1 ends, and so many children go on forking: ",
        CROWD,
    );
    exit(5)
}

extern "C" fn main(stack: *const u64) -> ! {
    try_a_pipe();
    // Nobody is there yet: wait(2).
    if wait(-1).is_some() {
        exit(91)
    }
    // SAFETY: the kernel starts a program with a count of its arguments.
    if unsafe { *stack } > 1 {
        crowd()
    }
    if has_ended_says(1) != ECHILD {
        exit(91)
    }
    let heard: usize = (0..ROUNDS).map(round).sum();
    say(
        b"each once, with its own code, and parents before their orphans: ",
        heard as i64,
    );
    exit(0)
}
