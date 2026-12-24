#![no_std]
#![no_main]

//! Process 1 forks 2,000 children while earlier ones are still ending, up to 16 of its own at once. There are four kinds, and they
//! take turns, always two of a kind so that these can meet each other:
//!
//! - `exit`: sends a line and ends.
//! - `orphan`: forks again and ends first, so process 1 inherits what it leaves.
//! - `kill`: sends a line and sleeps, until process 1 kills it.
//! - `exec`: becomes another program, which is this one with other arguments. That one sends the line.
//!
//! Process 1 collects every end. It knows which child it was by the number that `fork` gave it, and each child ends with a code that
//! follows from its own number. If the two don't belong together it says so, and ends with 1.
//!
//! After every 32 children it waits until nobody is left. So the last of them has to wake it, and no other one can do that by
//! accident. Then it reads what they have said, until their pipe ends. So nobody waits for a line that never comes: it's missing in
//! what process 1 says at the end.
//!
//! `storm KIND...` has only these kinds.
//!
//! `storm places` says where in this file the calls are that should meet each other. Each has only one place, so whoever sees where a
//! program has left for the kernel knows what it wants there.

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
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const EXIT_GROUP: u64 = number(231, 94);
const PIPE2: u64 = number(293, 59);

/// Call `n` from the one place that all calls `N` have. The answer, and the address behind that place, where the program goes on.
/// What isn't given is 0.
#[inline(never)]
fn call_from<const N: u64>(n: u64, args: &[u64]) -> (i64, u64) {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let (answer, place);
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", "2:", "lea {place}, [rip + 2b]", place = out(reg) place, inlateout("rax") n => answer,
            in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2), in("r10") arg(3), in("r8") arg(4),
            out("rcx") _, out("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", "2:", "adr {place}, 2b", place = out(reg) place, in("x8") n, inlateout("x0") arg(0) => answer,
            in("x1") arg(1), in("x2") arg(2), in("x3") arg(3), in("x4") arg(4))
    }
    (answer, place)
}
fn call<const N: u64>(args: &[u64]) -> i64 {
    call_from::<N>(N, args).0
}
fn exit(code: u64) -> ! {
    call::<EXIT_GROUP>(&[code]);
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
    if call::<WRITE>(&[1, line.as_ptr() as u64, line.len() as u64]) != line.len() as i64 {
        exit(1)
    }
}
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call::<CLONE>(&[SIGCHLD]))
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call::<PIPE2>(&[ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call::<CLOSE>(&[end]));
}

const CHILDREN: u64 = 2000;
/// So many children of process 1 live at once. It has to wait for one then, before it forks again.
const AT_ONCE: usize = 16;
/// After so many it waits for all of them.
const UNTIL_DRY: usize = 32;
const SIGKILL: u64 = 9;
/// What a grandchild ends with. A child ends with less.
const INHERITED: u64 = 101;

/// The words, the number of the child, and a newline: always as long.
const LINE: usize = 19;
fn line(words: &[u8; 14], child: u64) -> [u8; LINE] {
    let mut line = [b'\n'; LINE];
    line[..14].copy_from_slice(words);
    line[14..18].copy_from_slice(&digits(child));
    line
}
fn digits(number: u64) -> [u8; 4] {
    [1000, 100, 10, 1].map(|of| b'0' + (number / of % 10) as u8)
}
/// Whoever gets this far ends with a code of its own.
fn send(to: u64, words: &[u8; 14], child: u64) {
    let line = line(words, child);
    if call::<WRITE>(&[to, line.as_ptr() as u64, LINE as u64]) != LINE as i64 {
        exit(1)
    }
}
fn code_of(child: u64) -> u64 {
    child % 100
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Exits,
    LeavesAnOrphan,
    IsKilled,
    Becomes,
}
use Kind::*;
const ALL: [(Kind, &[u8]); 4] = [
    (Exits, b"exit"),
    (LeavesAnOrphan, b"orphan"),
    (IsKilled, b"kill"),
    (Becomes, b"exec"),
];

fn child(kind: Kind, number: u64, lines: u64) -> ! {
    match kind {
        Exits => send(lines, b"I'm a child   ", number),
        LeavesAnOrphan => {
            let parent = pipe();
            if fork() == 0 {
                // Its parent never writes, so this returns once that has ended.
                close(parent[1]);
                let byte = 0u8;
                if call::<READ>(&[parent[0], &raw const byte as u64, 1]) != 0 {
                    exit(1)
                }
                send(lines, b"I'm left over ", number);
                exit(INHERITED)
            }
            send(lines, b"I leave one   ", number)
        }
        IsKilled => {
            // Nobody writes here, not even this process, which has the writing end too.
            let never = pipe();
            send(lines, b"I'm waiting   ", number);
            let byte = 0u8;
            call::<READ>(&[never[0], &raw const byte as u64, 1]);
            exit(1)
        }
        Becomes => {
            // The number and the pipe are all that the next program needs.
            let text = |number| {
                let [a, b, c, d] = digits(number);
                [a, b, c, d, 0]
            };
            let (number, lines) = (text(number), text(lines));
            let path = c"/storm".as_ptr() as u64;
            let args = [
                path,
                c"becomes".as_ptr() as u64,
                number.as_ptr() as u64,
                lines.as_ptr() as u64,
                0,
            ];
            let env = [0u64];
            call::<EXECVE>(&[path, args.as_ptr() as u64, env.as_ptr() as u64]);
            exit(1)
        }
    }
    exit(code_of(number))
}

/// A child of process 1 that nobody has waited for.
#[derive(Clone, Copy)]
struct Own {
    /// What `fork` said.
    pid: u64,
    kind: Kind,
    number: u64,
}
/// What process 1 has seen.
#[derive(Default)]
struct Seen {
    own: [Option<Own>; AT_ONCE],
    lines: [i64; 6],
    /// All the numbers in them.
    numbers: u64,
    codes: u64,
    ended: i64,
    inherited: i64,
    killed: i64,
}
impl Seen {
    /// Reads one line, and says whose it is. `None` if there is no more, and nobody who could write any.
    fn line(&mut self, from: u64) -> Option<u64> {
        let mut bytes = [0u8; LINE];
        let mut len = 0;
        while len < LINE {
            let rest = &mut bytes[len..];
            match must(call::<READ>(&[
                from,
                rest.as_mut_ptr() as u64,
                rest.len() as u64,
            ])) {
                0 if len == 0 => return None,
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
            b"I'm left over ",
            b"I'm waiting   ",
            b"I'm a new one ",
        ];
        let which = kinds.iter().position(|words| bytes[..14] == words[..]);
        self.lines[which.unwrap_or(5)] += 1;
        self.numbers += number;
        Some(number)
    }
    /// `None` if there are as many as there may be.
    fn room(&mut self) -> Option<&mut Option<Own>> {
        self.own.iter_mut().find(|own| own.is_none())
    }
    /// Waits for whoever ends next. The answer of the call.
    fn end(&mut self) -> i64 {
        let mut end = 0u32;
        let answer = call::<WAIT4>(&[u64::MAX, &raw mut end as u64]);
        if answer > 0 {
            let code = u64::from(end >> 8);
            let mut all = self.own.iter_mut();
            let own = all.find(|own| own.is_some_and(|own| own.pid == answer as u64));
            let right = match own.and_then(Option::take) {
                Some(own) if own.kind == IsKilled => u64::from(end) == SIGKILL,
                Some(own) => u64::from(end) == code_of(own.number) << 8,
                None => u64::from(end) == INHERITED << 8,
            };
            if !right {
                say(b"not how this one ended: ", answer);
                say(b"  its status would be ", end.into());
                exit(1)
            }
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

fn storm(kinds: &[Kind]) -> ! {
    let mut seen = Seen::default();
    let kinds = kinds.iter().flat_map(|kind| [kind; 2]).cycle();
    let mut children = (0..CHILDREN).zip(kinds).peekable();
    while children.peek().is_some() {
        let lines = pipe();
        for (number, &kind) in children.by_ref().take(UNTIL_DRY) {
            while seen.room().is_none() {
                must(seen.end());
            }
            // Whoever is to be killed has a pipe of its own. So if it ends before it has said that it's there, process 1 hears that.
            let its = match kind {
                IsKilled => pipe(),
                _ => lines,
            };
            let pid = fork();
            if pid == 0 {
                child(kind, number, its[1])
            }
            if let Some(room) = seen.room() {
                *room = Some(Own { pid, kind, number })
            }
            if kind == IsKilled {
                close(its[1]);
                if seen.line(its[0]) != Some(number) {
                    say(b"it ended too early: ", pid as i64);
                    exit(1)
                }
                close(its[0]);
                // It sleeps now, or will soon.
                must(call::<KILL>(&[pid, SIGKILL]));
            }
        }
        close(lines[1]);
        while seen.end() > 0 {}
        while seen.line(lines[0]).is_some() {}
        close(lines[0]);
    }
    let last = seen.end();
    let words: [&[u8]; 6] = [
        b"lines of children: ",
        b"lines of children that leave one: ",
        b"lines of those that are left over: ",
        b"lines of those that wait: ",
        b"lines of new programs: ",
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
fn places() -> ! {
    // Any call that does nothing will do.
    let place = |from: fn(u64, &[u64]) -> (i64, u64)| from(GETPID, &[]).1 as i64;
    say(b"fork ", place(call_from::<CLONE>));
    say(b"exit ", place(call_from::<EXIT_GROUP>));
    say(b"wait ", place(call_from::<WAIT4>));
    say(b"kill ", place(call_from::<KILL>));
    say(b"exec ", place(call_from::<EXECVE>));
    exit(0)
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let count = unsafe { *stack } as usize;
    let arg = |n: usize| {
        // SAFETY: as above, and each is a string.
        unsafe { CStr::from_ptr(*stack.add(1 + n) as *const _) }.to_bytes()
    };
    let number = |n: usize| {
        let digits = arg(n).iter();
        digits.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'))
    };
    let mut kinds = ALL.map(|(kind, _)| kind);
    match count {
        1 => storm(&kinds),
        2 if arg(1) == b"places" => places(),
        4 if arg(1) == b"becomes" => {
            send(number(3), b"I'm a new one ", number(2));
            exit(code_of(number(2)))
        }
        2..=5 => {
            let asked = count - 1;
            for (n, kind) in kinds[..asked].iter_mut().enumerate() {
                match ALL.iter().find(|(_, name)| *name == arg(1 + n)) {
                    Some((this, _)) => *kind = *this,
                    None => exit(2),
                }
            }
            storm(&kinds[..asked])
        }
        _ => exit(2),
    }
}
