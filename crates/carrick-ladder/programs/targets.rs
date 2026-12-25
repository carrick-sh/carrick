#![no_std]
#![no_main]

//! Whom `kill`, `tkill` and `tgkill` mean, what they answer, and how those end that they have reached.
//!
//! A process is meant by its number, its group or as one of all, and it may compute, sleep, have ended already, have gone for good
//! or be process 1. kill(2) and pid_namespaces(7) leave some of that open.
//!
//! Nobody here has a pipe. So the last one of a [`line`] says that all of them are there with a signal to process 1, which holds
//! that one back and looks for it. Everybody is in process 1's group.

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
const RT_SIGACTION: u64 = number(13, 134);
const RT_SIGPROCMASK: u64 = number(14, 135);
const RT_SIGPENDING: u64 = number(127, 136);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const TKILL: u64 = number(200, 130);
const TGKILL: u64 = number(234, 131);
const PRCTL: u64 = number(157, 167);
const EXIT_GROUP: u64 = number(231, 94);
const WAITID: u64 = number(247, 95);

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
const SIGHUP: u64 = 1;
const SIGINT: u64 = 2;
const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGTERM: u64 = 15;
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// These four do nothing by default, and the next four stop a process: signal(7).
const NOTHING: [u64; 4] = [SIGCHLD, 18, 23, 28];
const STOPS: [u64; 4] = [19, 20, 21, 22];

/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
fn kill(whom: i64, signal: u64) -> i64 {
    call(KILL, [whom as u64, signal])
}
fn tkill(thread: i64, signal: u64) -> i64 {
    call(TKILL, [thread as u64, signal])
}
fn tgkill(process: i64, thread: i64, signal: u64) -> i64 {
    call(TGKILL, [process as u64, thread as u64, signal])
}
const EVERYBODY: i64 = -1;
const OWN_GROUP: i64 = 0;
/// Nobody ever has this number.
const NOBODY: i64 = 4_000_000;

const BLOCK: u64 = 0;
const UNBLOCK: u64 = 1;
fn mask(how: u64, signal: u64) {
    let set = 1u64 << (signal - 1);
    must(call(RT_SIGPROCMASK, [how, &raw const set as u64, 0, 8]));
}
fn waiting() -> u64 {
    let mut set = 0u64;
    must(call(RT_SIGPENDING, [&raw mut set as u64, 8]));
    set
}
fn ignore(signal: u64, yes: bool) {
    // sigaction(2). Nobody reads the last three without a handler.
    let action = [yes as u64, 0, 0, 0];
    must(call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8]));
}

/// Waits until this child has ended, and leaves it for `wait4`.
fn looks_at(child: u64) {
    const PID: u64 = 1;
    const WEXITED_WNOWAIT: u64 = 4 | 0x0100_0000;
    must(call(WAITID, [PID, child, 0, WEXITED_WNOWAIT]));
}
/// So many processes, each the child of the one before. All but the last one sleep until their child has ended, and the last one
/// computes. Says the number of the first, and the others have the numbers after that.
///
/// The sleepers only look. If one signal ends all of them, a sleeper can hear of its child's end before it dies itself, and
/// then nobody else could hear of it any more. Real Linux does that now and then.
fn line(len: u64) -> i64 {
    let first = fork();
    if first == 0 {
        // Only process 1 holds this one back.
        mask(UNBLOCK, SIGUSR1);
        for _ in 1..len {
            let next = fork();
            if next != 0 {
                looks_at(next);
                exit(98)
            }
        }
        must(kill(1, SIGUSR1));
        loop {
            spin_loop()
        }
    }
    while waiting() & 1 << (SIGUSR1 - 1) == 0 {
        spin_loop()
    }
    // Process 1 doesn't die of it, and it no longer waits.
    mask(UNBLOCK, SIGUSR1);
    mask(BLOCK, SIGUSR1);
    first as i64
}
/// Waits for one child, and says how it ended.
fn told(child: i64) {
    let mut status = 0u32;
    must(call(WAIT4, [child as u64, &raw mut status as u64]));
    // Without the bit for a core file, which depends on the machine: core(5).
    match status & 0x7f {
        0 => say(b"  it ended with ", (status >> 8).into()),
        by => say(b"  it was ended by signal ", by.into()),
    }
}
/// The same for a whole line. Once the first one has been waited for, the second one is process 1's.
fn all_told(first: i64, len: i64) {
    for child in first..first + len {
        told(child)
    }
}

fn alone() {
    say(b"kill everybody, and nobody is there ", kill(EVERYBODY, 15));
    say(b"  with signal 0 ", kill(EVERYBODY, 0));
    say(b"  with signal 65 ", kill(EVERYBODY, 65));
    let it = fork();
    if it == 0 {
        say(b"  a child, with signal 0 ", kill(EVERYBODY, 0));
        exit(0)
    }
    told(it as i64);
    say(b"kill its own group, signal 0 ", kill(OWN_GROUP, 0));
    say(b"  with signal 65 ", kill(OWN_GROUP, 65));
    say(b"kill itself, signal 0 ", kill(1, 0));
    say(b"  with signal 65 ", kill(1, 65));
    say(b"  with signal -1 ", kill(1, u64::MAX));
    say(b"kill nobody, signal 65 ", kill(NOBODY, 65));
    say(b"kill nobody's group ", kill(-NOBODY, 15));
    say(b"kill the least number ", kill(i32::MIN.into(), 15));
    say(b"tkill 0 ", tkill(0, 0));
    say(b"tkill -1 ", tkill(-1, 0));
    say(b"tkill nobody, signal 65 ", tkill(NOBODY, 65));
    say(b"tkill itself, signal 0 ", tkill(1, 0));
    say(b"  with signal 65 ", tkill(1, 65));
    say(b"tgkill 0, itself ", tgkill(0, 1, 0));
    say(b"tgkill -1, itself ", tgkill(-1, 1, 0));
    say(b"tgkill itself, 0 ", tgkill(1, 0, 0));
    say(b"tgkill nobody, itself, signal 65 ", tgkill(NOBODY, 1, 65));
    say(b"tgkill itself, nobody ", tgkill(1, NOBODY, 0));
    say(b"tgkill itself, signal 65 ", tgkill(1, 1, 65));
}

/// A child, by each of the three calls. Once somebody has waited for it, its number is nobody's.
fn one_child() {
    let calls: [fn(i64, u64) -> i64; 3] = [kill, tkill, |it, signal| tgkill(it, it, signal)];
    for (n, call) in (1..).zip(calls) {
        say(b"call ", n);
        let it = line(1);
        say(b"  with signal 0 ", call(it, 0));
        say(b"  with signal 65 ", call(it, 65));
        say(b"  tgkill it, process 1's thread ", tgkill(it, 1, 9));
        say(b"  tgkill process 1, its thread ", tgkill(1, it, 9));
        say(b"  with signal 15 ", call(it, SIGTERM));
        say(b"  with signal 9 ", call(it, SIGKILL));
        told(it);
        say(b"  once it has gone ", call(it, 0));
        say(b"  with signal 15 ", call(it, SIGTERM));
    }
}

/// Everybody, or its own group. The first process does it, or a child.
fn many() {
    for whom in [EVERYBODY, OWN_GROUP] {
        let first = line(3);
        say(b"process 1, whom ", whom);
        say(b"  with signal 0 ", kill(whom, 0));
        say(b"  with signal 65 ", kill(whom, 65));
        say(b"  with signal 15 ", kill(whom, SIGTERM));
        all_told(first, 3);

        let first = line(3);
        let caller = fork();
        if caller == 0 {
            say(b"a child, whom ", whom);
            say(b"  with signal 1 ", kill(whom, SIGHUP));
            exit(3)
        }
        told(caller as i64);
        all_told(first, 3);
        say(b"  nobody is left ", kill(EVERYBODY, 0));
    }
}

/// It has ended, and nobody has waited for it.
fn a_zombie() {
    let it = fork();
    if it == 0 {
        exit(3)
    }
    looks_at(it);
    let it = it as i64;
    say(b"kill a zombie, signal 0 ", kill(it, 0));
    say(b"  with signal 65 ", kill(it, 65));
    say(b"  with signal 15 ", kill(it, SIGTERM));
    say(b"  with signal 9 ", kill(it, SIGKILL));
    say(b"  tkill ", tkill(it, SIGKILL));
    say(b"  tgkill ", tgkill(it, it, SIGKILL));
    say(b"  everybody ", kill(EVERYBODY, SIGKILL));
    told(it);
    say(b"  once it has gone ", kill(it, 0));
    say(b"  everybody ", kill(EVERYBODY, 0));
}

/// Its parent has ended, so it's process 1's child now.
fn an_orphan() {
    let first = line(3);
    say(b"kill a parent ", kill(first, SIGTERM));
    told(first);
    say(b"  its child ", kill(first + 1, SIGHUP));
    told(first + 1);
    say(b"  and that one's ", kill(first + 2, SIGINT));
    told(first + 2);
}

/// It had ended before its parent did, so it's process 1's child now, dead already. Process 1 gets a SIGCHLD for it: the parent sends
/// none, because `clone` was asked for none.
fn a_dead_orphan() {
    const WCLONE: u64 = 0x8000_0000;
    mask(BLOCK, SIGCHLD);
    let parent = must(call(CLONE, []));
    if parent == 0 {
        let orphan = fork();
        if orphan == 0 {
            exit(4)
        }
        looks_at(orphan);
        exit(3)
    }
    must(call(WAIT4, [parent, 0, WCLONE]));
    let sigchld = waiting() >> (SIGCHLD - 1) & 1;
    say(b"a dead orphan's SIGCHLD waits ", sigchld as i64);
    mask(UNBLOCK, SIGCHLD);
    told(EVERYBODY)
}

/// Each signal that doesn't stop a process, to one that sleeps and to one that computes. Behind it comes SIGKILL, for those that
/// live on.
///
/// A signal that may write a core file counts only once somebody takes it, and SIGKILL could be faster: #4698. So it comes only
/// behind the four that do nothing.
fn every_signal() {
    for signal in (1..=64).filter(|signal| !STOPS.contains(signal)) {
        let first = line(2);
        for it in [first, first + 1] {
            must(kill(it, signal));
            if NOTHING.contains(&signal) {
                must(kill(it, SIGKILL));
            }
            say(b"signal ", signal as i64);
            told(it)
        }
    }
}

/// What it holds back waits, and what it ignores is gone. It has both from its parent: fork(2).
fn deaf() {
    mask(BLOCK, SIGHUP);
    ignore(SIGTERM, true);
    let it = line(1);
    mask(UNBLOCK, SIGHUP);
    ignore(SIGTERM, false);
    say(b"it holds back signal 1 ", kill(it, SIGHUP));
    say(b"it ignores signal 15 ", kill(it, SIGTERM));
    say(b"signal 2 ", kill(it, SIGINT));
    told(it)
}

/// No signal from inside its container does anything to process 1, but what it holds back waits.
fn the_first_process() {
    let it = fork();
    if it == 0 {
        for signal in 0..=64 {
            must(kill(1, signal));
            must(tkill(1, signal));
        }
        exit(0)
    }
    told(it as i64);
    // Just SIGUSR1.
    say(b"what waits for process 1 ", waiting() as i64);
    for signal in 0..=64 {
        must(kill(1, signal));
        must(tgkill(1, 1, signal));
    }
    say(b"process 1 goes on ", 1)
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

/// Without one of these calls somebody here would never end, and process 1 would wait for ever. So it asks before anybody is there.
fn tries_its_calls() {
    const ENOSYS: i64 = -38;
    let answers = [
        (KILL, kill(1, 0)),
        (TKILL, tkill(1, 0)),
        (TGKILL, tgkill(1, 1, 0)),
    ];
    for (number, answer) in answers {
        if answer == ENOSYS {
            say(b"nobody here ends without call ", number as i64);
            exit(1)
        }
    }
}

extern "C" fn main(_: *const u64) -> ! {
    has_to_be_process_1();
    tries_its_calls();
    leaves_no_core();
    mask(BLOCK, SIGUSR1);
    alone();
    one_child();
    many();
    a_zombie();
    an_orphan();
    a_dead_orphan();
    every_signal();
    deaf();
    the_first_process();
    exit(0)
}
