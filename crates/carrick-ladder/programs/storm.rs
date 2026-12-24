#![no_std]
#![no_main]

//! Process 1 forks 2,000 children while earlier ones are still ending. Every fourth one forks again and ends first, so process 1
//! inherits what it leaves. Every fourth one is killed. Each child sends a line through one pipe, and process 1 collects every end.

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
const SCHED_YIELD: u64 = number(24, 124);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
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
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}

const CHILDREN: u64 = 2000;
const SIGKILL: u64 = 9;
const WNOHANG: u64 = 1;
/// What a grandchild ends with. A child ends with less.
const INHERITED: u64 = 101;

/// The words, the number of the child, and a newline: always as long.
const LINE: usize = 19;
fn line(words: &[u8; 14], child: u64) -> [u8; LINE] {
    let digit = |of: u64| b'0' + (child / of % 10) as u8;
    let mut line = [b'\n'; LINE];
    line[..14].copy_from_slice(words);
    line[14..18].copy_from_slice(&[digit(1000), digit(100), digit(10), digit(1)]);
    line
}
fn send(to: u64, line: [u8; LINE]) {
    if call(WRITE, [to, line.as_ptr() as u64, LINE as u64]) != LINE as i64 {
        exit(1)
    }
}

fn child(number: u64, lines: u64, never: u64) -> ! {
    match number % 4 {
        1 => {
            let me = call(GETPID, []);
            if fork() == 0 {
                // Until its parent has ended.
                while call(GETPPID, []) == me {
                    call(SCHED_YIELD, []);
                }
                send(
                    lines,
                    line(
                        if call(GETPPID, []) == 1 {
                            b"I'm inherited "
                        } else {
                            b"I'm lost      "
                        },
                        number,
                    ),
                );
                exit(INHERITED)
            }
            send(lines, line(b"I leave one   ", number));
        }
        2 => {
            send(lines, line(b"I'm waiting   ", number));
            // Process 1 kills it here, or a little before.
            call(READ, [never, &raw const number as u64, 0x1]);
            exit(1)
        }
        _ => send(lines, line(b"I'm a child   ", number)),
    }
    exit(number % 100)
}

/// What process 1 has seen.
#[derive(Default)]
struct Seen {
    lines: [i64; 5],
    /// All the numbers in them.
    numbers: u64,
    codes: u64,
    ended: i64,
    inherited: i64,
    killed: i64,
}
impl Seen {
    /// Reads one line, and says whose it is.
    fn line(&mut self, from: u64) -> u64 {
        let mut bytes = [0u8; LINE];
        let mut len = 0;
        while len < LINE {
            let rest = &mut bytes[len..];
            match must(call(
                READ,
                [from, rest.as_mut_ptr() as u64, rest.len() as u64],
            )) {
                0 => exit(1),
                more => len += more as usize,
            }
        }
        let number = bytes[14..18]
            .iter()
            .fold(0, |number, digit| 10 * number + u64::from(digit - b'0'));
        let kinds = [
            b"I'm a child   ",
            b"I leave one   ",
            b"I'm inherited ",
            b"I'm waiting   ",
        ];
        let which = kinds.iter().position(|words| bytes[..14] == words[..]);
        self.lines[which.unwrap_or(4)] += 1;
        self.numbers += number;
        number
    }
    /// Collects one child, if there is one to collect. The answer of the call.
    fn end(&mut self, options: u64) -> i64 {
        let mut end = 0u32;
        let answer = call(WAIT4, [u64::MAX, &raw mut end as u64, options]);
        if answer > 0 {
            let code = u64::from(end >> 8);
            if u64::from(end) == SIGKILL {
                self.killed += 1;
            } else if code == INHERITED {
                self.inherited += 1;
            } else {
                self.ended += 1;
                self.codes += code;
            }
        }
        answer
    }
}

extern "C" fn main(_: *const u64) -> ! {
    let (lines, never) = (pipe(), pipe());
    // Its own line first. If no line came through, it would wait for its children's for ever.
    send(lines[1], line(b"It works      ", 0));
    Seen::default().line(lines[0]);
    let mut seen = Seen::default();
    for number in 0..CHILDREN {
        let it = fork();
        if it == 0 {
            child(number, lines[1], never[0])
        }
        if number % 4 == 2 {
            while seen.line(lines[0]) != number {}
            must(call(KILL, [it, SIGKILL]));
        }
        seen.end(WNOHANG);
    }
    close(lines[1]);
    // One from each child, and one from each that is inherited.
    while seen.lines.iter().sum::<i64>() < (CHILDREN + CHILDREN / 4) as i64 {
        seen.line(lines[0]);
    }
    let last = loop {
        let answer = seen.end(0);
        if answer < 0 {
            break answer;
        }
    };
    let words: [&[u8]; 5] = [
        b"lines of children: ",
        b"lines of children that leave one: ",
        b"lines of the inherited: ",
        b"lines of those who wait: ",
        b"other lines: ",
    ];
    for (words, lines) in words.iter().zip(seen.lines) {
        say(words, lines);
    }
    say(b"all their numbers together: ", seen.numbers as i64);
    say(b"ended by themselves: ", seen.ended);
    say(b"all their codes together: ", seen.codes as i64);
    say(b"inherited: ", seen.inherited);
    say(b"killed: ", seen.killed);
    say(b"the last wait answers ", last);
    exit(0)
}
