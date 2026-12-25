#![no_std]
#![no_main]

//! Process 1 forks 2,000 children while earlier ones are still ending, up to 16 of its own at once. There are five kinds, and they
//! take turns, always two of a kind so that these can meet each other:
//!
//! - `exit`: sends a line and ends.
//! - `orphan`: forks again and ends first, so process 1 inherits what it leaves.
//! - `kill`: sends a line and sleeps, until process 1 kills it.
//! - `exec`: becomes another program, which is this one with other arguments. That one sends the line.
//! - `strike`: sends a line and becomes this program again and again, until process 1 kills it, which may be in the middle of that.
//!   After 10 times it sleeps, or on one CPU nobody else would get a turn. Nobody counts how many have come so far by then.
//!
//! Process 1 kills each victim only when it needs its place for the next one. So it never waits for one to begin.
//!
//! **A kill falls into a `fork`, and not by luck.** Whoever leaves an orphan waits at a gate of its own, just before its `fork`. When
//! process 1 has somebody to kill, it opens one of these gates, sleeps until that child says that it forks now, and kills. Children
//! that still wait when no kill comes go on like that too. If nobody is going to be killed, there are no gates.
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
    IsStruck,
}
use Kind::*;
impl Kind {
    fn is_a_victim(self) -> bool {
        matches!(self, IsKilled | IsStruck)
    }
}
const ALL: [(Kind, &[u8]); 5] = [
    (Exits, b"exit"),
    (LeavesAnOrphan, b"orphan"),
    (IsKilled, b"kill"),
    (Becomes, b"exec"),
    (IsStruck, b"strike"),
];
/// So many victims live at once.
const VICTIMS: usize = 4;
/// So often one that is struck becomes this program.
const AGAIN: u64 = 10;

/// Until somebody kills it.
fn sleep() -> ! {
    // Nobody writes here, not even this process, which has the writing end too.
    let never = pipe();
    read_byte(never[0]);
    exit(1)
}
/// A number of up to four digits, as an argument.
fn strings(number: u64) -> [u8; 5] {
    let [a, b, c, d] = digits(number);
    [a, b, c, d, 0]
}
fn text(bytes: &[u8; 5]) -> &CStr {
    CStr::from_bytes_with_nul(bytes).unwrap_or_default()
}
/// This program with these arguments. There are three at most.
fn become_this(more: &[&CStr]) -> ! {
    let path = c"/storm".as_ptr() as u64;
    let mut args = [path, 0, 0, 0, 0];
    for (arg, more) in args[1..4].iter_mut().zip(more) {
        *arg = more.as_ptr() as u64
    }
    let env = [0u64];
    call::<EXECVE>(&[path, args.as_ptr() as u64, env.as_ptr() as u64]);
    exit(1)
}
fn again(times: u64) -> ! {
    match times {
        0 => sleep(),
        _ => become_this(&[c"again", text(&strings(times - 1))]),
    }
}

/// Two pipes between process 1 and a child that waits just before its `fork`, and the ends of them that one of the two has.
#[derive(Clone, Copy)]
struct Gate {
    /// A byte in this pipe lets the child go on.
    opens: u64,
    /// A byte in this one says that it forks now. If it has ended before that, the pipe ends.
    forks: u64,
}
impl Gate {
    /// Process 1's ends, and the child's.
    fn both() -> [Gate; 2] {
        let (opens, forks) = (pipe(), pipe());
        [(1, 0), (0, 1)].map(|(its_opens, its_forks)| Gate {
            opens: opens[its_opens],
            forks: forks[its_forks],
        })
    }
    fn close(self) {
        close(self.opens);
        close(self.forks)
    }
    /// The child sleeps until it may go on, and says so.
    fn pass(self) {
        if read_byte(self.opens) != 1 || write_byte(self.forks) != 1 {
            exit(1)
        }
    }
}
fn read_byte(from: u64) -> i64 {
    let mut byte = 0u8;
    call::<READ>(&[from, &raw mut byte as u64, 1])
}
fn write_byte(to: u64) -> i64 {
    let byte = 0u8;
    call::<WRITE>(&[to, &raw const byte as u64, 1])
}

fn child(kind: Kind, number: u64, lines: u64, gate: Option<Gate>) -> ! {
    match kind {
        Exits => send(lines, b"I'm a child   ", number),
        LeavesAnOrphan => {
            let parent = pipe();
            if let Some(gate) = gate {
                gate.pass()
            }
            if fork() == 0 {
                // Its parent never writes, so this returns once that has ended.
                close(parent[1]);
                if read_byte(parent[0]) != 0 {
                    exit(1)
                }
                send(lines, b"I'm left over ", number);
                exit(INHERITED)
            }
            send(lines, b"I leave one   ", number)
        }
        IsKilled => {
            send(lines, b"I'm waiting   ", number);
            sleep()
        }
        Becomes => {
            // The number and the pipe are all that the next program needs.
            become_this(&[c"becomes", text(&strings(number)), text(&strings(lines))])
        }
        IsStruck => {
            send(lines, b"I go on and on", number);
            again(AGAIN)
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
    /// It waits there, or it will soon.
    gate: Option<Gate>,
}
/// One that process 1 is going to kill.
struct Victim {
    pid: u64,
    number: u64,
    /// A pipe of its own. So if it ends before it has said that it's there, process 1 hears that.
    says: u64,
}
fn too_early(pid: u64) -> ! {
    say(b"it ended too early: ", pid as i64);
    exit(1)
}
/// What process 1 has seen.
#[derive(Default)]
struct Seen {
    own: [Option<Own>; AT_ONCE],
    lines: [i64; 7],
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
            b"I go on and on",
        ];
        let which = kinds.iter().position(|words| bytes[..14] == words[..]);
        self.lines[which.unwrap_or(6)] += 1;
        self.numbers += number;
        Some(number)
    }
    /// It has said that it's there, or it says so now. Whatever it does then, it ends. If somebody waits just before its `fork`, that
    /// one forks now.
    fn strikes(&mut self, victim: Victim) {
        if self.line(victim.says) != Some(victim.number) {
            too_early(victim.pid)
        }
        close(victim.says);
        let gate = self.somebody_forks();
        must(call::<KILL>(&[victim.pid, SIGKILL]));
        // Not before the kill, or that comes later.
        if let Some(gate) = gate {
            gate.close()
        }
    }
    /// Opens a gate, and returns when the child there is about to fork. `None` if nobody waits at one.
    fn somebody_forks(&mut self) -> Option<Gate> {
        let mut all = self.own.iter_mut().flatten();
        let (pid, gate) = all.find_map(|own| Some((own.pid, own.gate.take()?)))?;
        if write_byte(gate.opens) != 1 {
            exit(1)
        }
        if read_byte(gate.forks) != 1 {
            too_early(pid)
        }
        Some(gate)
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
                Some(own) if own.kind.is_a_victim() => u64::from(end) == SIGKILL,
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
    let kills = kinds.iter().any(|kind| kind.is_a_victim());
    let kinds = kinds.iter().flat_map(|kind| [kind; 2]).cycle();
    let mut children = (0..CHILDREN).zip(kinds).peekable();
    while children.peek().is_some() {
        let lines = pipe();
        let mut victims = [const { None }; VICTIMS];
        let mut place = 0;
        for (number, &kind) in children.by_ref().take(UNTIL_DRY) {
            if kind.is_a_victim() {
                place = (place + 1) % VICTIMS;
                if let Some(victim) = victims[place].take() {
                    seen.strikes(victim)
                }
            }
            while seen.room().is_none() {
                // Or all of them could be waiting at their gates.
                if let Some(gate) = seen.somebody_forks() {
                    gate.close()
                }
                must(seen.end());
            }
            let its = if kind.is_a_victim() { pipe() } else { lines };
            let gate = (kills && kind == LeavesAnOrphan).then(Gate::both);
            let pid = fork();
            if pid == 0 {
                child(kind, number, its[1], gate.map(|[_, its]| its))
            }
            let gate = gate.map(|[ours, its]| {
                its.close();
                ours
            });
            if let Some(room) = seen.room() {
                *room = Some(Own {
                    pid,
                    kind,
                    number,
                    gate,
                })
            }
            if kind.is_a_victim() {
                close(its[1]);
                let says = its[0];
                victims[place] = Some(Victim { pid, number, says })
            }
        }
        for victim in victims.into_iter().flatten() {
            seen.strikes(victim)
        }
        while let Some(gate) = seen.somebody_forks() {
            gate.close()
        }
        close(lines[1]);
        while seen.end() > 0 {}
        while seen.line(lines[0]).is_some() {}
        close(lines[0]);
    }
    let last = seen.end();
    let words: [&[u8]; 7] = [
        b"lines of children: ",
        b"lines of children that leave one: ",
        b"lines of those that are left over: ",
        b"lines of those that wait: ",
        b"lines of new programs: ",
        b"lines of those that go on: ",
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
        3 if arg(1) == b"again" => again(number(2)),
        2..=6 => {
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
