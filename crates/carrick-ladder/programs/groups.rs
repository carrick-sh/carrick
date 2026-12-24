#![no_std]
#![no_main]

//! Process groups and sessions: what `setpgid`, `getpgid`, `getpgrp`, `setsid` and `getsid` say, also about whoever has ended, and
//! whom a wait for a group finds. credentials(7) and setpgid(2) have the rules, but not which error comes first, nor what a group is
//! after its maker has gone.
//!
//! Only one process does anything at a time, so the lines come in one order.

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
const WRITE: u64 = number(1, 64);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const SETPGID: u64 = number(109, 154);
/// Only x86-64 has it.
const GETPGRP: u64 = 111;
const SETSID: u64 = number(112, 157);
const GETPGID: u64 = number(121, 155);
const GETSID: u64 = number(124, 156);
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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
const WNOHANG: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 1 << 24;
/// What `waitid` waits for.
const PID: u64 = 1;
/// Nobody ever has this number here.
const NOBODY: u64 = 77;
/// What makes a number negative, as whoever means a group writes it.
const fn minus(number: u64) -> u64 {
    number.wrapping_neg()
}

fn setpgid(who: u64, group: u64) -> i64 {
    call(SETPGID, [who, group])
}
fn getpgid(who: u64) -> i64 {
    call(GETPGID, [who])
}
fn getsid(who: u64) -> i64 {
    call(GETSID, [who])
}
fn setsid() -> i64 {
    call(SETSID, [])
}
fn getpid() -> u64 {
    must(call(GETPID, []))
}
fn getpgrp() -> i64 {
    // arm64 hasn't got it.
    if cfg!(target_arch = "x86_64") {
        call(GETPGRP, [])
    } else {
        getpgid(0)
    }
}
fn wait4(child: u64, options: u64) -> i64 {
    call(WAIT4, [child, 0, options, 0])
}
/// A child that has ended, and that nobody has waited for.
fn ended() -> u64 {
    let child = fork();
    if child == 0 {
        exit(0)
    }
    must(call(WAITID, [PID, child, 0, WEXITED | WNOWAIT, 0]));
    child
}
/// 1 if the call says this number, and else what it says.
fn is(answer: i64, number: u64) -> i64 {
    if answer == number as i64 { 1 } else { answer }
}

/// It leads its session, and nobody else is there.
fn the_first_process() {
    say(b"its group ", getpgid(0));
    say(b"its group, the old way ", getpgrp());
    say(b"its session ", getsid(0));
    say(b"group of 1 ", getpgid(1));
    say(b"session of 1 ", getsid(1));
    say(
        b"group of 1, with something above it ",
        getpgid(1 | NOBODY << 32),
    );
    say(b"group of nobody ", getpgid(NOBODY));
    say(b"session of nobody ", getsid(NOBODY));
    say(b"group of -1 ", getpgid(minus(1)));
    say(b"session of -1 ", getsid(minus(1)));
    say(b"a leader to its own group ", setpgid(0, 0));
    say(b"a leader to the group it's in ", setpgid(0, 1));
    say(b"a leader to nobody's group ", setpgid(0, NOBODY));
    say(b"a leader to group -1 ", setpgid(0, minus(1)));
    say(b"nobody to its own group ", setpgid(NOBODY, 0));
    say(b"nobody to nobody's group ", setpgid(NOBODY, NOBODY));
    say(b"nobody to group -1 ", setpgid(NOBODY, minus(1)));
    say(b"-1 to its own group ", setpgid(minus(1), 0));
    say(b"-1 to group 1 ", setpgid(minus(1), 1));
    say(b"a leader begins a session ", setsid());
}

/// Three children that have ended, in one group and out of it.
fn those_that_have_ended() {
    let [a, b, c] = [(); 3].map(|_| ended());
    say(b"group of a child ", getpgid(a));
    say(b"session of a child ", getsid(a));
    say(b"to nobody's group ", setpgid(a, NOBODY));
    say(b"to a sibling's group, which isn't there ", setpgid(a, b));
    say(b"to group -1 ", setpgid(a, minus(1)));
    say(b"to its own group ", setpgid(c, 0));
    say(b"  its group is its own ", is(getpgid(c), c));
    say(b"  again ", setpgid(c, c));
    say(b"a sibling joins ", setpgid(b, c));
    say(b"another one joins ", setpgid(a, c));
    say(
        b"  again, with something above the numbers ",
        setpgid(a | 1 << 32, c | 1 << 32),
    );
    say(b"  its group is the sibling's ", is(getpgid(a), c));
    say(b"  its session is still ", getsid(a));
    say(b"wait for its own group ", wait4(0, WNOHANG));
    say(b"wait for nobody's group ", wait4(minus(NOBODY), WNOHANG));
    // Not whoever joined first, but whoever was born first.
    say(
        b"wait for their group, the first ",
        is(wait4(minus(c), 0), a),
    );
    say(b"  to group 1, now that it has gone ", setpgid(a, 1));
    say(b"  its group ", getpgid(a));
    say(b"  its session ", getsid(a));
    // Whoever made the group goes before its last member.
    say(b"wait for whoever made the group ", is(wait4(c, 0), c));
    say(b"  its group ", getpgid(c));
    let d = ended();
    say(b"a new child joins the group ", setpgid(d, c));
    say(b"wait for their group ", is(wait4(minus(c), 0), b));
    say(b"the new child goes back ", setpgid(d, 1));
    say(b"  and to the group, which has gone ", setpgid(d, c));
    say(b"wait for the group, which has gone ", wait4(minus(c), 0));
    say(b"wait for its own group ", is(wait4(0, 0), d));
}

/// A child with a session, a group and a child of its own.
fn a_session_of_its_own() {
    let child = fork();
    if child == 0 {
        let me = getpid();
        say(b"a child begins a session ", is(setsid(), me));
        say(b"  its group is its own ", is(getpgid(0), me));
        say(b"  its session is its own ", is(getsid(0), me));
        say(b"  again ", setsid());
        say(b"  to group 1 ", setpgid(0, 1));
        say(b"  session of its parent ", getsid(1));
        say(b"  its parent to its own group ", setpgid(1, 0));
        let its = ended();
        say(b"a child in there, its group ", is(getpgid(its), me));
        say(b"  its session ", is(getsid(its), me));
        say(b"  to group 1 ", setpgid(its, 1));
        say(b"  to its own group ", setpgid(its, 0));
        say(b"  back ", setpgid(its, me));
        exit(0)
    }
    must(call(WAITID, [PID, child, 0, WEXITED | WNOWAIT, 0]));
    say(b"from outside, its session ", is(getsid(child), child));
    say(b"  to its own group ", setpgid(child, 0));
    say(b"  to group 1 ", setpgid(child, 1));
    say(b"wait for it ", is(wait4(child, 0), child));
    // Numbers come one after the other.
    let orphan = child + 1;
    say(b"its orphan's group ", is(getpgid(orphan), child));
    say(b"  its session ", is(getsid(orphan), child));
    say(b"  to group 1 ", setpgid(orphan, 1));
    say(b"  to its own group ", setpgid(orphan, 0));
    say(b"group of whoever has gone ", getpgid(child));
    let another = ended();
    say(b"to a group in another session ", setpgid(another, child));
    say(b"wait for the orphan by its group ", {
        is(wait4(minus(child), 0), orphan)
    });
    say(b"wait for the other one ", is(wait4(0, 0), another));
}

/// Whoever leaves a group that it has made, while somebody else stays there.
fn a_group_without_its_maker() {
    let sibling = ended();
    let child = fork();
    if child == 0 {
        let me = getpid();
        say(b"a sibling to its own group ", setpgid(sibling, 0));
        say(b"  its group ", getpgid(sibling));
        say(b"a child to its own group ", setpgid(0, 0));
        say(b"  begins a session ", setsid());
        let its = ended();
        say(b"  goes back to group 1 ", setpgid(0, 1));
        say(b"  its child stays ", is(getpgid(its), me));
        say(b"  begins a session ", setsid());
        say(b"  waits for its own group ", wait4(0, WNOHANG));
        say(b"  waits for its child's ", is(wait4(minus(me), 0), its));
        say(b"  begins a session ", is(setsid(), me));
        exit(0)
    }
    say(b"wait for the child ", is(wait4(child, 0), child));
    say(b"wait for the sibling ", is(wait4(sibling, 0), sibling));
}

/// A child lives, and its parent moves it. The child sees that, and ends.
fn one_that_lives() {
    let child = fork();
    if child == 0 {
        while getpgid(0) == 1 {}
        exit(5)
    }
    let moved = setpgid(child, 0);
    say(b"a child that lives to its own group ", moved);
    // The child would never see it. It goes when this process does.
    must(moved);
    say(b"wait for its old group ", wait4(0, WNOHANG));
    let mut status = 0u32;
    let wait = call(WAIT4, [minus(child), &raw mut status as u64]);
    say(b"wait for its new group ", is(wait, child));
    say(b"  status ", status as i64);
    say(b"nobody is left ", wait4(minus(1), 0));
}

/// All of this is about process 1. In a child the numbers would change from run to run, and nobody would do its part.
fn has_to_be_process_1() {
    if getpid() != 1 {
        say(b"this has to be process ", 1);
        exit(2)
    }
}

extern "C" fn main(_: *const u64) -> ! {
    has_to_be_process_1();
    the_first_process();
    those_that_have_ended();
    a_session_of_its_own();
    a_group_without_its_maker();
    one_that_lives();
    exit(0)
}
