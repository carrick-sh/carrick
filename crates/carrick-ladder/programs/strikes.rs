#![no_std]
#![no_main]

//! Signals that come at any moment: just as the one that they mean ends, forks, waits for a child, or lets them through.
//!
//! In each round process 1 makes a child, computes for a while, and sends a signal. How long it computes follows from the rounds
//! before: if the child was faster, the next signal comes sooner, and otherwise later. So the two meet again and again, on a
//! fast machine and on a slow one, and a program that met too seldom says so. It needs two CPUs.
//!
//! Nobody takes a CPU from a program that computes: carrick has no time slices before slice 4. So process 1 doesn't sleep between
//! the birth of its child and the signal, and beside it one process at most computes for ever. Otherwise the others could keep
//! every CPU, and process 1 would never come to its `kill`.
//!
//! Each round has to end in one of the ways that kill(2), fork(2) and wait(2) leave open, and nobody may be left after it. The
//! program prints only how many rounds there were, so that is the same each time.

use core::{arch::asm, hint::spin_loop, panic::PanicInfo};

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
const RT_SIGPROCMASK: u64 = number(14, 135);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const PRCTL: u64 = number(157, 167);
const EXIT_GROUP: u64 = number(231, 94);
const WAITID: u64 = number(247, 95);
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
/// This isn't how a round can end.
fn wrong(words: &[u8], number: i64) -> ! {
    say(words, number);
    exit(1)
}

const SIGQUIT: u64 = 3;
const SIGKILL: u64 = 9;
const SIGCHLD: u64 = 17;
const SIGTERM: u64 = 15;
/// The first one may write a core file, so it counts when its target takes it. The other two count when they are sent.
const DEADLY: [u64; 3] = [SIGQUIT, SIGTERM, SIGKILL];
const EVERYBODY: u64 = -1i64 as u64;
const ECHILD: i64 = -10;

/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
fn kill(whom: u64, signal: u64) {
    must(call(KILL, [whom, signal]));
}
/// How a process has ended: wait(2). Whether there is a core file too depends on the machine: core(5).
#[derive(PartialEq, Eq)]
enum End {
    Code(u32),
    Signal(u64),
}
/// `None` if there is nobody.
fn wait(whom: u64) -> Option<End> {
    let mut status = 0u32;
    let got = call(WAIT4, [whom, &raw mut status as u64]);
    if got == ECHILD {
        return None;
    }
    must(got);
    Some(match status & 0x7f {
        0 => End::Code(status >> 8),
        by => End::Signal(by.into()),
    })
}
/// Holds this one back, or lets it through again.
fn holds_back(signal: u64, yes: bool) {
    let set = 1u64 << (signal - 1);
    let how = if yes { 0 } else { 1 };
    must(call(RT_SIGPROCMASK, [how, &raw const set as u64, 0, 8]));
}

/// How a child ends that no signal has ended, and how its own children do.
const WELL: u32 = 7;
const CHILDS: u32 = 3;
fn a_child_that_ends() -> u64 {
    let child = fork();
    if child == 0 {
        exit(CHILDS.into())
    }
    child
}

fn computes(long: u64) {
    for _ in 0..long {
        spin_loop()
    }
}
/// When the signals come, in one row of rounds.
struct Moment {
    /// So long process 1 computes on average.
    about: u64,
    /// So long the other side computes before it does anything. A child that only ends could otherwise be faster than
    /// any `kill`, also than one that comes at once.
    lead: u64,
    random: u64,
    /// So often the signal came first, and so often the child.
    signals: u64,
    childs: u64,
}
impl Moment {
    const fn new() -> Moment {
        Moment {
            about: 1000,
            lead: 0,
            random: 88_172_645_463_325_252,
            signals: 0,
            childs: 0,
        }
    }
    /// Anything from nothing to twice as long as the average.
    fn next(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % (2 * self.about)
    }
    fn passes(&mut self) {
        computes(self.next())
    }
    fn the_signal_was_first(&mut self, it_was: bool) {
        if it_was {
            self.signals += 1;
            self.about += self.about / 8 + 1
        } else {
            self.childs += 1;
            if self.about < 8 {
                self.lead += self.lead / 4 + 64
            }
            self.about -= self.about / 8
        }
    }
    /// Each has to come first now and then, or they haven't met.
    fn ends(&self, words: &[u8], signal: u64) {
        if self.signals < ROUNDS / 10 || self.childs < ROUNDS / 10 {
            say(b"the signal came first ", self.signals as i64);
            wrong(b"the child came first ", self.childs as i64)
        }
        said(words, signal)
    }
}
const ROUNDS: u64 = 300;
fn said(words: &[u8], signal: u64) {
    say(words, signal as i64);
    say(b"  rounds ", ROUNDS as i64)
}

/// The child does this and ends. The signal ends it before that, or finds that it has ended.
fn beside(words: &[u8], signal: u64, mut does: impl FnMut()) -> Moment {
    let mut moment = Moment::new();
    for _ in 0..ROUNDS {
        let child = fork();
        if child == 0 {
            computes(moment.lead);
            does();
            exit(WELL.into())
        }
        moment.passes();
        kill(child, signal);
        match wait(child) {
            Some(End::Signal(by)) if by == signal => moment.the_signal_was_first(true),
            Some(End::Code(WELL)) => moment.the_signal_was_first(false),
            Some(End::Signal(by)) => wrong(b"another signal ", by as i64),
            Some(End::Code(code)) => wrong(b"it ended with ", code.into()),
            None => wrong(b"no child, signal ", signal as i64),
        }
        its_children_end_well()
    }
    moment.ends(words, signal);
    moment
}
/// Those that a child has left are process 1's. No signal has come to them.
fn its_children_end_well() {
    while let Some(end) = wait(EVERYBODY) {
        if end != End::Code(CHILDS) {
            wrong(
                b"a child's child, signal ",
                matches!(end, End::Signal(_)).into(),
            )
        }
    }
}
/// The child makes a call of each kind, once, and then it computes for ever. So if one of the calls swallows the signal, or lets it
/// wait for the next call, nobody ever hears of it, and this program doesn't end.
///
/// The moments are those of a child that only waits.
fn never_lost(signal: u64, mut moment: Moment) {
    for _ in 0..ROUNDS {
        let child = fork();
        if child == 0 {
            computes(moment.lead);
            let its = a_child_that_ends();
            if wait(its) != Some(End::Code(CHILDS)) {
                exit(98)
            }
            holds_back(signal, true);
            let mut bytes = [0u8; 600];
            must(call(GETRANDOM, [bytes.as_mut_ptr() as u64, 600]));
            holds_back(signal, false);
            loop {
                spin_loop()
            }
        }
        moment.passes();
        kill(child, signal);
        if wait(child) != Some(End::Signal(signal)) {
            wrong(b"it outlived signal ", signal as i64)
        }
        its_children_end_well()
    }
    said(b"never lost, signal ", signal)
}
/// Everybody is hit at once, while the last one forks. If its child didn't hear of that, it would go on, and find in the end that the
/// first one has gone.
fn everybody(signal: u64) {
    const LONGEST: u64 = 12;
    let mut moment = Moment::new();
    for _ in 0..ROUNDS {
        let first = fork();
        if first == 0 {
            grows(LONGEST, moment.lead)
        }
        moment.passes();
        kill(EVERYBODY, signal);
        let mut all = 0;
        while let Some(end) = wait(EVERYBODY) {
            if end != End::Signal(signal) {
                wrong(b"somebody outlived signal ", signal as i64)
            }
            all += 1
        }
        moment.the_signal_was_first(all < LONGEST)
    }
    moment.ends(b"everybody, signal ", signal)
}
/// So many processes, each the child of the one before. Each computes for so long before it forks.
fn grows(longest: u64, lead: u64) -> ! {
    const PID: u64 = 1;
    const WEXITED_WNOWAIT: u64 = 4 | 0x0100_0000;
    let first = must(call(GETPID, []));
    for _ in 1..longest {
        computes(lead);
        let next = fork();
        if next != 0 {
            // It only looks, or process 1 couldn't count that one any more.
            must(call(WAITID, [PID, next, 0, WEXITED_WNOWAIT]));
            exit(98)
        }
    }
    while call(KILL, [first, 0]) == 0 {}
    exit(97)
}
/// Two send a signal to everybody at once. Each hits the other one, unless that isn't there yet, has ended already or was faster.
/// The first one computes for a while, so that the second one is there. It has to be hit now and then, and not each time.
fn each_other(signal: u64) {
    let mut moment = Moment::new();
    for _ in 0..ROUNDS {
        let long = moment.next();
        let [first, _] = [long, moment.lead].map(|long| {
            let it = fork();
            if it == 0 {
                computes(long);
                // If the other one has gone for good, nobody is there.
                call(KILL, [EVERYBODY, signal]);
                exit(WELL.into())
            }
            it
        });
        let hit = [first, EVERYBODY].map(|whom| match wait(whom) {
            Some(End::Signal(by)) if by == signal => true,
            Some(End::Code(WELL)) => false,
            _ => wrong(b"another end than by signal ", signal as i64),
        });
        moment.the_signal_was_first(!hit[0])
    }
    moment.ends(b"each other, signal ", signal)
}

/// Nobody writes a core file for this program or for its children: prctl(2). Some machines start another program for each,
/// also with a limit of 0, and then a run takes minutes: core(5).
fn leaves_no_core() {
    const PR_SET_DUMPABLE: u64 = 4;
    // It's all the same to this program whether the kernel knows that. Only the time depends on it.
    call(PRCTL, [PR_SET_DUMPABLE, 0]);
}

/// The others here are found from process 1, and it is the only one that no signal of ours reaches. A child of it would wait for ever.
fn has_to_be_process_1() {
    if call(GETPID, []) != 1 {
        say(b"this has to be process ", 1);
        exit(2)
    }
}

extern "C" fn main(_: *const u64) -> ! {
    has_to_be_process_1();
    leaves_no_core();
    for signal in DEADLY {
        beside(b"beside an exit, signal ", signal, || {});
        beside(b"beside a mask, signal ", signal, || {
            for yes in [true, false, true, false] {
                holds_back(signal, yes)
            }
        });
        let moment = beside(b"beside a wait, signal ", signal, || {
            let child = a_child_that_ends();
            if wait(child) != Some(End::Code(CHILDS)) {
                exit(98)
            }
        });
        beside(b"beside forks, signal ", signal, || {
            for _ in 0..4 {
                a_child_that_ends();
            }
            its_children_end_well()
        });
        never_lost(signal, moment);
        everybody(signal);
        each_other(signal)
    }
    exit(0)
}
