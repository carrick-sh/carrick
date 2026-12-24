#![no_std]
#![no_main]

//! waitpid(2) and wait4(2), as `wait4` does both. A parent hears which child has ended, and how. Whom it waits for, whether it waits
//! at all and what it hears beside that is for its arguments to say.
//!
//! The page doesn't say which of two mistakes wins, nor whether a child is still there whose end couldn't be told. Real Linux has
//! answered that. If several children have ended, it doesn't say who comes first, so nobody asks that here.
//!
//! Without an argument, it waits for one child or for any, until that one ends. The other questions each have an argument: `options`,
//! `groups`, `usage`, `ignored` for a parent that doesn't want to hear of its children, and `clones` for children that don't end with
//! SIGCHLD. Children that stop, go on or are killed need `kill`, and so does EINTR. They come with the signals.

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
const RT_SIGACTION: u64 = number(13, 134);
const SCHED_YIELD: u64 = number(24, 124);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const SETPGID: u64 = number(109, 154);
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

const SIGCHLD: u64 = 17;
const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOTHREAD: u64 = 1 << 29;
const WALL: u64 = 1 << 30;
const WCLONE: u64 = 1 << 31;
/// But for the last one, which asks for children of another kind.
const EVERY: u64 = WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL;
/// Linux has no such option, not for this call.
const WRONG: u64 = 1 << 10;

const ANY: u64 = u64::MAX;
/// It has no opposite that is a process number too.
const LOWEST: u64 = 1 << 31;
/// More than any process number can be: proc_sys_kernel(5), `pid_max`.
const NOBODY: u64 = 1 << 22;
/// Only the low half of a number counts.
const HIGH: u64 = 1 << 32;
/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// No program can have anything here, whatever its CPU makes of the top bits.
const KERNELS: u64 = 0xffff_ffff_fff0_0000;
/// What is in a place before the kernel writes to it. No child ends like this.
const OLD: u32 = 0x5a5a_5a5a;
static READ_ONLY: u32 = OLD;

/// A child that begins here too. 0 in the child, and the child's number in its parent. It ends with this signal, or with none.
fn clone(signal: u64) -> u64 {
    must(call(CLONE, [signal]))
}
/// A child that ends at once.
fn ends_with(code: u64) -> u64 {
    let child = clone(SIGCHLD);
    if child == 0 {
        exit(code)
    }
    child
}
/// Carries one number at a time.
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
}
/// A child that lives until its parent lets it go.
struct Living {
    child: u64,
    go: Pipe,
}
impl Living {
    fn new(signal: u64, code: u64) -> Living {
        let go = Pipe::new();
        let child = clone(signal);
        if child == 0 {
            // If its parent is gone, nobody can write any more, and it ends.
            must(call(CLOSE, [go.into]));
            go.take();
            exit(code)
        }
        Living { child, go }
    }
    /// From here on it ends, sooner or later.
    fn let_go(self) -> u64 {
        self.go.give(0);
        must(call(CLOSE, [self.go.out]));
        must(call(CLOSE, [self.go.into]));
        self.child
    }
}
fn wait(whom: u64, options: u64) -> (i64, u32) {
    let mut status = OLD;
    let answer = call(WAIT4, [whom, &raw mut status as u64, options]);
    (answer, status)
}
/// It doesn't sleep, but asks until there is another answer than 0.
fn ask_until_it_ends(whom: u64, options: u64) -> (i64, u32) {
    loop {
        match wait(whom, options | WNOHANG) {
            (0, _) => call(SCHED_YIELD, []),
            other => break other,
        };
    }
}
/// 1 if it is this child's number, and what the call has answered if not.
fn is(answer: i64, child: u64) -> i64 {
    if answer == child as i64 { 1 } else { answer }
}
/// Whether the call has told this child's number, and how that one has ended.
fn say_wait(words: &[u8], whom: u64, options: u64, child: u64) {
    say_answer(words, wait(whom, options), child)
}
fn say_answer(words: &[u8], (answer, status): (i64, u32), child: u64) {
    say(words, is(answer, child));
    say(b"    the status ", status.into());
}

/// The status has the lowest 8 bits of what the child has said, in its second byte.
fn how_it_ended() {
    title(b"a child ends with a number, and its parent hears of it");
    for (words, code) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  127 ", 127),
        (b"  128 ", 128),
        (b"  255 ", 255),
        (b"  256 ", 256),
        (b"  257 ", 257),
        (b"  2^31 - 1 ", i32::MAX as u64),
        (b"  -1 ", u64::MAX),
        (b"  2^32 + 3 ", 1 << 32 | 3),
    ] {
        let child = ends_with(code);
        say_wait(words, child, 0, child);
    }
    let child = clone(SIGCHLD);
    if child == 0 {
        // SAFETY: it doesn't come back. Nothing is there, and that is why the child does it.
        unsafe { (NOWHERE as *const u8).read_volatile() };
        exit(0)
    }
    let (answer, status) = wait(child, 0);
    say(b"a child reads where nothing is ", is(answer, child));
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    say(
        b"    the status, without its bit 128 ",
        (status & !128).into(),
    );
}
fn which_one() {
    let last = Living::new(SIGCHLD, 1);
    let first = ends_with(2);
    title(b"two children, and only the second one ends");
    say_wait(b"  a wait for any tells the second ", ANY, 0, first);
    say_wait(b"  once more for the second ", first, 0, first);
    let last = last.let_go();
    say_wait(b"  the first ends too, and a wait for any ", ANY, 0, last);
    say_wait(b"  once more for any ", ANY, 0, last);
    title(b"two children, and both end");
    let (one, other) = (ends_with(3), ends_with(4));
    say_wait(b"  a wait for the second ", other, 0, other);
    say_wait(b"  a wait for the first ", one, 0, one);
    let child = ends_with(5);
    say_wait(
        b"a child by the low half of its number ",
        HIGH | child,
        0,
        child,
    );
    let child = ends_with(6);
    let answer = call(WAIT4, [child]);
    say(b"a wait without a place for the status ", is(answer, child));
    say_wait(b"  once more ", child, 0, child);
}
/// Who is no child of a process that has one.
fn no_child() {
    let (numbers, go) = (Pipe::new(), Pipe::new());
    let me = must(call(GETPID, []));
    let sibling = Living::new(SIGCHLD, 7);
    let child = clone(SIGCHLD);
    if child == 0 {
        let its = Living::new(SIGCHLD, 8);
        title(b"a child waits, and has a child of its own");
        say_wait(b"  for its parent ", me, 0, me);
        say_wait(
            b"  for its parent's other child ",
            sibling.child,
            0,
            sibling.child,
        );
        numbers.give(its.child);
        go.take();
        let its = its.let_go();
        say_wait(
            b"  the child's child has ended for its parent ",
            its,
            0,
            its,
        );
        exit(9)
    }
    let its = numbers.take();
    title(b"a process waits, and has two children");
    say_wait(b"  for its child's child ", its, 0, its);
    say_wait(b"  for itself ", me, 0, me);
    say_wait(b"  for a number that nobody can have ", NOBODY, 0, NOBODY);
    say_wait(b"  for the largest number ", i32::MAX as u64, 0, 0);
    go.give(0);
    say_wait(b"  for its child ", child, 0, child);
    let sibling = sibling.let_go();
    say_wait(b"  for its other child ", sibling, 0, sibling);
}
fn wrong_places() {
    let read_only = &raw const READ_ONLY as u64;
    for (words, bad) in [
        (&b"a place for the status where nothing is"[..], NOWHERE),
        (b"a place in the kernel's memory", KERNELS),
        (b"a place where one may only read", read_only),
    ] {
        title(words);
        let child = ends_with(1);
        let answer = call(WAIT4, [child, bad]);
        say(b"  a wait for a child that ends ", is(answer, child));
        say_wait(b"  and then once more for it ", child, 0, child);
        say(b"  a wait without a child ", call(WAIT4, [ANY, bad]));
    }
    // SAFETY: it is always there.
    let there = unsafe { (&raw const READ_ONLY).read_volatile() };
    say(b"changed where one may only read ", (there != OLD).into());
}

fn options() {
    title(b"no child, and each option alone");
    for bit in 0..33 {
        say(b"  bit ", bit);
        say(b"    ", wait(ANY, 1 << bit).0);
    }
    title(b"a child that lives, and WNOHANG with each other option");
    let living = Living::new(SIGCHLD, 1);
    for bit in 1..33 {
        say(b"  bit ", bit);
        say(b"    ", wait(living.child, WNOHANG | 1 << bit).0);
    }
    say_wait(
        b"WNOHANG and a child that lives ",
        living.child,
        WNOHANG,
        living.child,
    );
    say_wait(b"  any child ", ANY, WNOHANG, living.child);
    say_wait(b"  nobody's number ", NOBODY, WNOHANG, NOBODY);
    say_wait(b"  all that there are ", living.child, EVERY, living.child);
    say_wait(b"a wrong option ", living.child, WRONG, living.child);
    say_wait(b"  beside a right one ", living.child, WNOHANG | WRONG, 0);
    say_wait(b"  and nobody's number ", NOBODY, WRONG, NOBODY);
    say_wait(b"  and the lowest number ", LOWEST, WRONG, LOWEST);
    let bad = [living.child, NOWHERE, WRONG, NOWHERE];
    say(b"  and no place for an answer ", call(WAIT4, bad));
    let bad = [living.child, NOWHERE, WNOHANG, NOWHERE];
    say(
        b"WNOHANG, a child that lives, no place for an answer ",
        call(WAIT4, bad),
    );
    let child = living.let_go();
    let ended = ask_until_it_ends(child, 0);
    say_answer(b"WNOHANG until it ends ", ended, child);
    say_wait(b"  and once more ", child, WNOHANG, child);
    let child = ends_with(2);
    let ended = ask_until_it_ends(ANY, EVERY);
    say_answer(b"any child, with all options that there are ", ended, child);
    let child = ends_with(3);
    say_wait(
        b"a wait that sleeps, with all options but WNOHANG ",
        child,
        EVERY & !WNOHANG,
        child,
    );
}
/// Each process group has the number of the process that began it: setpgid(2).
fn groups() {
    title(b"no child");
    say_wait(b"  a wait for the caller's own group ", 0, 0, 0);
    say_wait(b"  for nobody's group ", NOBODY.wrapping_neg(), 0, 0);
    say_wait(b"  for the lowest number ", LOWEST, 0, 0);
    say_wait(b"  the same, and WNOHANG ", LOWEST, WNOHANG, 0);
    let apart = Living::new(SIGCHLD, 1);
    let group = apart.child.wrapping_neg();
    say(
        b"a child gets a group of its own ",
        call(SETPGID, [apart.child, apart.child]),
    );
    say_wait(b"  a wait for the caller's group ", 0, WNOHANG, apart.child);
    say_wait(b"  for the child's group ", group, WNOHANG, apart.child);
    say_wait(b"  for any child ", ANY, WNOHANG, apart.child);
    let with_it = Living::new(SIGCHLD, 2);
    say(
        b"another one joins it ",
        call(SETPGID, [with_it.child, apart.child]),
    );
    let here = ends_with(3);
    say_wait(
        b"a third one stays, and a wait for the caller's group ",
        0,
        0,
        here,
    );
    say_wait(b"  once more ", 0, 0, here);
    let with_it = with_it.let_go();
    say_wait(
        b"the second one ends, a wait for its group ",
        group,
        0,
        with_it,
    );
    say_wait(
        b"  for a group with its number ",
        with_it.wrapping_neg(),
        0,
        with_it,
    );
    let apart = apart.let_go();
    say_wait(
        b"the first one ends, a wait for its group ",
        group,
        0,
        apart,
    );
    say_wait(b"  once more ", group, 0, apart);
    say_wait(b"  for the lowest number ", LOWEST, 0, 0);
    let late = Living::new(SIGCHLD, 4);
    say(
        b"a child goes to a group of its own ",
        call(SETPGID, [late.child, 0]),
    );
    let late = late.let_go();
    say_wait(
        b"  and ends there, a wait for that group ",
        late.wrapping_neg(),
        0,
        late,
    );
}
/// getrusage(2) has `struct rusage`: the times first, each in seconds and microseconds, and then 14 numbers. How much memory a child has
/// had isn't asked here, because Linux says 0 for a small one, or not.
const NUMBERS: usize = 18;
/// Longer than that, so that one sees whether the kernel stops.
type Usage = [u64; NUMBERS + 2];
const OLD_USAGE: Usage = [0x5a5a_5a5a_5a5a_5a5a; NUMBERS + 2];
fn wait_for(whom: u64, options: u64, status: &mut u32, usage: &mut Usage) -> i64 {
    let places = [&raw mut *status as u64, usage.as_mut_ptr() as u64];
    call(WAIT4, [whom, places[0], options, places[1]])
}
fn usage() {
    let mut usage = OLD_USAGE;
    let mut status = OLD;
    let living = Living::new(SIGCHLD, 1);
    let answer = wait_for(living.child, WNOHANG, &mut status, &mut usage);
    say(b"WNOHANG, a child that lives ", answer);
    say(
        b"  the place for the usage is as before ",
        (usage == OLD_USAGE).into(),
    );
    let child = living.let_go();
    let answer = wait_for(child, 0, &mut status, &mut usage);
    say(b"a child that ends ", is(answer, child));
    say(b"  its status ", status.into());
    say(
        b"  microseconds, below a million, as a program ",
        (usage[1] < 1_000_000).into(),
    );
    say(b"  and in the kernel ", (usage[3] < 1_000_000).into());
    say(
        b"  it has had faults, but no 2^40 ",
        (0 < usage[8] && usage[8] < 1 << 40).into(),
    );
    for (words, at) in [
        (&b"  ru_ixrss "[..], 5),
        (b"  ru_idrss ", 6),
        (b"  ru_isrss ", 7),
        (b"  ru_nswap ", 10),
        (b"  ru_msgsnd ", 13),
        (b"  ru_msgrcv ", 14),
        (b"  ru_nsignals ", 15),
    ] {
        say(words, usage[at] as i64);
    }
    let (numbers, behind) = usage.split_at(NUMBERS);
    let old = |all: &[u64]| all.iter().filter(|word| **word == OLD_USAGE[0]).count() as i64;
    say(b"  numbers that nobody has written ", old(numbers));
    say(
        b"  the memory behind it has changed ",
        behind.len() as i64 - old(behind),
    );
    usage = OLD_USAGE;
    say(b"no child ", wait_for(ANY, 0, &mut status, &mut usage));
    say(
        b"  the place for the usage is as before ",
        (usage == OLD_USAGE).into(),
    );
    let child = ends_with(2);
    let answer = call(WAIT4, [child, 0, 0, usage.as_mut_ptr() as u64]);
    say(b"the usage and no status ", is(answer, child));
    say(b"  it is there ", (usage != OLD_USAGE).into());
    for (words, bad) in [
        (&b"a place for the usage where nothing is "[..], NOWHERE),
        (b"a place in the kernel's memory ", KERNELS),
        (
            b"a place where one may only read ",
            main as *const () as u64,
        ),
    ] {
        let child = ends_with(3);
        status = OLD;
        let answer = call(WAIT4, [child, &raw mut status as u64, 0, bad]);
        say(words, is(answer, child));
        say(b"  the status ", status.into());
        say_wait(b"  and then once more for this child ", child, 0, child);
        usage = OLD_USAGE;
        let child = ends_with(4);
        let answer = call(WAIT4, [child, bad, 0, usage.as_mut_ptr() as u64]);
        say(b"  that is the place for the status ", is(answer, child));
        say(b"    the usage is there ", (usage != OLD_USAGE).into());
    }
}
/// What a parent says about SIGCHLD: a handler or one of these two, and flags. Nobody reads the rest without a handler.
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SA_NOCLDWAIT: u64 = 2;
fn sigaction(signal: u64, handler: u64, flags: u64) {
    let action = [handler, flags, 0, 0];
    must(call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8]));
}
/// Waits until this child has ended, and leaves it there: waitid(2).
fn has_ended(child: u64) {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    let mut info = [0u64; 16];
    let at = info.as_mut_ptr() as u64;
    must(call(WAITID, [P_PID, child, at, WEXITED | WNOWAIT]));
}
fn ignored() {
    for (words, handler, flags) in [
        (&b"SIGCHLD is ignored"[..], SIG_IGN, 0),
        (b"SIGCHLD has SA_NOCLDWAIT", SIG_DFL, SA_NOCLDWAIT),
        (b"both", SIG_IGN, SA_NOCLDWAIT),
    ] {
        let before = ends_with(1);
        has_ended(before);
        title(words);
        sigaction(SIGCHLD, handler, flags);
        say_wait(b"  a child that had ended before ", before, 0, before);
        let child = ends_with(2);
        say_wait(b"  a child that ends ", child, 0, child);
        let (one, other) = (Living::new(SIGCHLD, 3), Living::new(SIGCHLD, 4));
        say_wait(
            b"  WNOHANG, and two children live ",
            ANY,
            WNOHANG,
            one.child,
        );
        let one = one.let_go();
        let ended = ask_until_it_ends(one, 0);
        say_answer(b"  one ends ", ended, one);
        say_wait(
            b"  WNOHANG, and the other one lives ",
            ANY,
            WNOHANG,
            other.child,
        );
        let other = other.let_go();
        say_wait(b"  a wait for any, and that one ends ", ANY, 0, other);
        // It ends while this process ignores the signal, or after that. So it isn't the last one here.
        sigaction(SIGCHLD, SIG_DFL, 0);
        let child = ends_with(5);
        say_wait(b"  as before again, a child that ends ", child, 0, child);
    }
}
/// clone(2): the lowest byte of the flags is the signal that the parent gets at the child's end. For wait4, a child with another one
/// than SIGCHLD is a clone.
fn clones() {
    const SIGUSR1: u64 = 10;
    // It would end this process.
    sigaction(SIGUSR1, SIG_IGN, 0);
    for (words, signal) in [
        (&b"a child that ends with SIGCHLD"[..], SIGCHLD),
        (b"a child that ends with SIGUSR1", SIGUSR1),
        (b"a child that ends without a signal", 0),
    ] {
        title(words);
        let living = Living::new(signal, 1);
        for (words, options) in [
            (&b"  it lives, WNOHANG "[..], 0),
            (b"  and __WCLONE ", WCLONE),
            (b"  and __WALL ", WALL),
            (b"  and both ", WALL | WCLONE),
        ] {
            say(words, wait(living.child, WNOHANG | options).0);
            say(b"    any child ", wait(ANY, WNOHANG | options).0);
        }
        let child = living.let_go();
        // With the right one of these two, a wait for it sleeps until it ends.
        let (right, other) = if signal == SIGCHLD {
            (0, WCLONE)
        } else {
            (WCLONE, 0)
        };
        say_wait(
            b"  it ends, and a wait for the other kind ",
            child,
            other,
            child,
        );
        say_wait(b"  for its own kind ", child, right, child);
        say_wait(b"  once more, for all kinds ", child, WALL, child);
        let child = clone(signal);
        if child == 0 {
            exit(2)
        }
        say_wait(b"  another one, for all kinds ", ANY, WALL, child);
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: how many arguments there are, and then their addresses, the first one's before them. None is empty.
    let first = unsafe { (*stack == 2).then(|| *(*stack.add(2) as *const u8)) };
    match first {
        None => {
            how_it_ended();
            which_one();
            no_child();
            wrong_places();
        }
        Some(b'o') => options(),
        Some(b'g') => groups(),
        Some(b'u') => usage(),
        Some(b'i') => ignored(),
        Some(_) => clones(),
    }
    exit(0)
}
