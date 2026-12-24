#![no_std]
#![no_main]

//! get_robust_list(2) and set_robust_list(2): where a thread keeps the locks that somebody has to be told about if it dies. Here the
//! kernel only remembers that place and tells it again. What it does with the list needs a lock, and that is futex(2).
//!
//! The page doesn't say what a program hears that has never set a list, whether the kernel looks at the place that it's given, nor
//! which of two mistakes wins. Real Linux has answered that. EPERM isn't here, because whoever has the privilege doesn't hear it.
//!
//! Without an argument, a process only asks about itself. With `others`, it asks about its child too.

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
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const GETPPID: u64 = number(110, 173);
const GETTID: u64 = number(186, 178);
const EXIT_GROUP: u64 = number(231, 94);
const SET_ROBUST_LIST: u64 = number(273, 99);
const GET_ROBUST_LIST: u64 = number(274, 100);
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

/// `struct robust_list_head`: the first lock, how far a lock is from its place in the list, and one that is just being taken.
#[repr(C)]
struct Head {
    first: u64,
    offset: i64,
    pending: u64,
}
impl Head {
    /// Nobody goes through a list here, so there is nothing in it. Whoever sets one takes it back before this ends.
    fn empty() -> Head {
        Head {
            first: 0,
            offset: 0,
            pending: 0,
        }
    }
    fn at(&self) -> u64 {
        &raw const self.first as u64
    }
}
const LEN: u64 = size_of::<Head>() as u64;
/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// No program can have anything here, whatever its CPU makes of the top bits. It isn't one of the last addresses of all, because
/// Linux 6.12 takes those for errors of its own.
const KERNELS: u64 = 0xffff_ffff_fff0_0000;
/// More than any process number can be: proc_sys_kernel(5), `pid_max`.
const NOBODY: u64 = 1 << 22;
/// Only the low half of a process number counts.
const HIGH: u64 = 1 << 32;
/// What is in a place before the kernel writes to it.
const OLD: u64 = 0x5a5a_5a5a;
static READ_ONLY: u64 = OLD;

/// Two places, one for the list's address and one for its length.
struct Places {
    head: u64,
    len: u64,
}
fn get(of: u64) -> (i64, Places) {
    let mut places = Places {
        head: OLD,
        len: OLD,
    };
    let at = [&raw mut places.head as u64, &raw mut places.len as u64];
    let answer = call(GET_ROBUST_LIST, [of, at[0], at[1]]);
    (answer, places)
}
fn set(head: u64, len: u64) -> i64 {
    call(SET_ROBUST_LIST, [head, len])
}
/// Its answer, and what it has written.
fn say_get(words: &[u8], of: u64) {
    let (answer, places) = get(of);
    say(words, answer);
    say(b"    the list ", places.head as i64);
    say(b"    its length ", places.len as i64);
}

fn a_new_process_has_none() {
    say_get(b"nobody has set a list, get_robust_list ", 0);
}
fn a_list_comes_back() {
    let me = must(call(GETTID, []));
    let (one, other) = (Head::empty(), Head::empty());
    say(b"set_robust_list ", set(one.at(), LEN));
    let is = |words: &[u8], of: u64, head: &Head| {
        let (answer, places) = get(of);
        say(words, answer);
        say(b"    it is this one ", (places.head == head.at()).into());
        say(b"    its length ", places.len as i64);
    };
    is(b"  get_robust_list of thread 0 ", 0, &one);
    is(b"  of the caller by its number ", me, &one);
    is(b"  by the low half of its number ", HIGH | me, &one);
    is(b"  of thread 0, by its low half ", HIGH, &one);
    say(b"another list ", set(other.at(), LEN));
    is(b"  takes its place ", 0, &other);
    title(b"wrong lengths, for the first list");
    for (words, len) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  one less ", LEN - 1),
        (b"  one more ", LEN + 1),
        (b"  twice as much ", 2 * LEN),
        (b"  right in its low half ", HIGH | LEN),
        (b"  the largest number ", u64::MAX),
    ] {
        say(words, set(one.at(), len));
    }
    say(b"  a wrong length, and no list ", set(0, LEN - 1));
    is(b"  the second list is still there ", 0, &other);
    must(set(0, LEN));
}
/// The kernel only remembers the number.
fn any_address_will_do() {
    for (words, head) in [
        (&b"a list at address 0 "[..], 0),
        (b"a list where nothing is ", NOWHERE),
        (b"a list at an odd address ", 0x1001),
        (b"a list in the kernel's memory ", KERNELS),
        (
            b"a list where one may only read ",
            &raw const READ_ONLY as u64,
        ),
    ] {
        say(words, set(head, LEN));
        let (answer, places) = get(0);
        say(b"  get_robust_list ", answer);
        say(
            b"  the same address comes back ",
            (places.head == head).into(),
        );
    }
    must(set(0, LEN));
}
/// The list's address goes to the first place, and its length to the second.
fn wrong_places() {
    let list = Head::empty();
    must(set(list.at(), LEN));
    let (mut good, me) = (OLD, 0);
    let read_only = &raw const READ_ONLY as u64;
    for (words, bad) in [
        (&b"a place at address 0"[..], 0),
        (b"a place where nothing is", NOWHERE),
        (b"a place in the kernel's memory", KERNELS),
        (b"a place where one may only read", read_only),
    ] {
        title(words);
        let at = &raw mut good as u64;
        say(b"  for the list ", call(GET_ROBUST_LIST, [me, bad, at]));
        say(b"    the length is there ", (good == LEN).into());
        good = OLD;
        let at = &raw mut good as u64;
        say(b"  for the length ", call(GET_ROBUST_LIST, [me, at, bad]));
        say(b"    the list is there ", (good == list.at()).into());
        good = OLD;
        say(b"  for both ", call(GET_ROBUST_LIST, [me, bad, bad]));
    }
    // SAFETY: it is always there.
    let there = unsafe { (&raw const READ_ONLY).read_volatile() };
    say(b"changed where one may only read ", (there != OLD).into());
    must(set(0, LEN));
}
fn nobody_there() {
    for (words, of) in [
        (&b"a thread that isn't there "[..], NOBODY),
        (b"the largest number for a thread ", i32::MAX as u64),
        (b"a negative number ", u64::MAX),
        (b"the lowest number ", 1 << 31),
    ] {
        say_get(words, of);
    }
    let bad = [NOBODY, NOWHERE, NOWHERE];
    say(b"  and no place to write to ", call(GET_ROBUST_LIST, bad));
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
/// They have the same user, so each may ask about the other: ptrace(2), PTRACE_MODE_READ_REALCREDS.
fn a_child_and_its_parent() {
    let list = Head::empty();
    must(set(list.at(), LEN));
    let ([asked, ask], [told, tell]) = (pipe(), pipe());
    let me = must(call(GETPID, []));
    let mut byte = 0u8;
    let at = &raw mut byte as u64;
    let child = fork();
    if child == 0 {
        say_get(b"a new child, about itself ", 0);
        let (answer, places) = get(call(GETPPID, []) as u64);
        say(b"  about its parent ", answer);
        say(
            b"    it is the parent's list ",
            (places.head == list.at()).into(),
        );
        say(b"    its length ", places.len as i64);
        // The same address, but this one's own.
        say(b"  it sets one ", set(list.at() + LEN, LEN));
        call(WRITE, [tell, at, 1]);
        call(READ, [asked, at, 1]);
        must(set(0, LEN));
        exit(0)
    }
    if call(READ, [told, at, 1]) != 1 {
        exit(1)
    }
    let (answer, places) = get(child);
    say(b"the parent, about its child ", answer);
    say(
        b"  it is the child's list ",
        (places.head == list.at() + LEN).into(),
    );
    say(b"  its length ", places.len as i64);
    let (answer, places) = get(me);
    say(b"  about itself ", answer);
    say(
        b"  its own list is as before ",
        (places.head == list.at()).into(),
    );
    call(WRITE, [ask, at, 1]);
    must(call(WAIT4, [child]));
    say_get(b"  about its child, which is gone ", child);
    must(set(0, LEN));
}
extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: how many arguments there are, and then their addresses, the first one's before them. None is empty.
    let others = unsafe { *stack == 2 };
    if others {
        a_child_and_its_parent();
        nobody_there();
    } else {
        a_new_process_has_none();
        a_list_comes_back();
        any_address_will_do();
        wrong_places();
    }
    exit(0)
}
