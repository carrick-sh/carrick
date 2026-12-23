#![no_std]
#![no_main]

//! What a program finds when it starts: its numbers, its limits, its descriptors, and what is left of whoever started
//! it. It asks for nothing that a test of ours changes, so its answers say how real Linux ran every other program.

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
const RT_SIGACTION: u64 = number(13, 134);
const RT_SIGPROCMASK: u64 = number(14, 135);
const GETPID: u64 = number(39, 172);
const FCNTL: u64 = number(72, 25);
const GETCWD: u64 = number(79, 17);
const UMASK: u64 = number(95, 166);
const GETUID: u64 = number(102, 174);
const GETGID: u64 = number(104, 176);
const GETPPID: u64 = number(110, 173);
const GETGROUPS: u64 = number(115, 158);
const GETPGID: u64 = number(121, 155);
const GETSID: u64 = number(124, 156);
const CAPGET: u64 = number(125, 90);
const PRCTL: u64 = number(157, 167);
const EXIT_GROUP: u64 = number(231, 94);
const OPENAT: u64 = number(257, 56);
const MKDIRAT: u64 = number(258, 34);
const PRLIMIT64: u64 = number(302, 261);

const F_GETFL: u64 = 3;
const O_ACCMODE: i64 = 3;
const PR_GET_SECCOMP: u64 = 21;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const SIG_IGN: u64 = 1;
/// The limits by their numbers, from getrlimit(2).
const LIMITS: [&[u8]; 16] = [
    b"limit cpu ",
    b"limit fsize ",
    b"limit data ",
    b"limit stack ",
    b"limit core ",
    b"limit rss ",
    b"limit nproc ",
    b"limit nofile ",
    b"limit memlock ",
    b"limit as ",
    b"limit locks ",
    b"limit sigpending ",
    b"limit msgqueue ",
    b"limit nice ",
    b"limit rtprio ",
    b"limit rttime ",
];

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4))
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
/// The words, a number, and a newline, all in one `write`.
fn say(words: &[u8], number: i64) {
    let mut digits = [0; 20];
    let mut left = number.unsigned_abs();
    let mut from = digits.len();
    loop {
        from -= 1;
        digits[from] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    let sign: &[u8] = if number < 0 { b"-" } else { b"" };
    let mut line = [0; 96];
    let mut len = 0;
    for &byte in words.iter().chain(sign).chain(&digits[from..]).chain(b"\n") {
        line[len] = byte;
        len += 1;
    }
    if call(WRITE, [1, line.as_ptr() as u64, len as u64]) != len as i64 {
        exit(1)
    }
}

/// The first number that no process gets: proc(5).
fn pid_max() -> i64 {
    let file = must(call(
        OPENAT,
        [0, c"/proc/sys/kernel/pid_max".as_ptr() as u64],
    ));
    let mut digits = [0u8; 20];
    let count = must(call(
        READ,
        [file, digits.as_mut_ptr() as u64, digits.len() as u64],
    ));
    must(call(CLOSE, [file]));
    let digits = digits[..count as usize].iter();
    let digits = digits.take_while(|digit| digit.is_ascii_digit());
    digits.fold(0, |number, digit| number * 10 + i64::from(digit - b'0'))
}
fn numbers() {
    say(b"pid ", call(GETPID, []));
    say(b"every pid is below ", pid_max());
    say(b"parent ", call(GETPPID, []));
    say(b"group ", call(GETPGID, [0]));
    say(b"session ", call(GETSID, [0]));
    say(b"user ", call(GETUID, []));
    say(b"group id ", call(GETGID, []));
    let mut groups = [0u32; 8];
    let count = call(GETGROUPS, [groups.len() as u64, groups.as_mut_ptr() as u64]);
    say(b"groups ", count);
    for &group in &groups[..must(count) as usize] {
        say(b"in group ", group.into());
    }
    // Nobody else uses it, so nobody sees that it changes.
    say(b"umask ", call(UMASK, [0]));
}
/// Those that are open, and how: 0 to read, 1 to write, 2 for both.
fn descriptors() {
    for (fd, words) in [&b"input "[..], b"output ", b"errors ", b"the next one "]
        .iter()
        .enumerate()
    {
        let flags = call(FCNTL, [fd as u64, F_GETFL]);
        say(words, if flags < 0 { flags } else { flags & O_ACCMODE });
    }
    say(b"closing the next one ", call(CLOSE, [3]));
}
/// No limit at all is -1.
fn limits() {
    for (which, words) in LIMITS.iter().enumerate() {
        let mut limit = [0u64; 2];
        let into = limit.as_mut_ptr() as u64;
        must(call(PRLIMIT64, [0, which as u64, 0, into]));
        let [now, most] = limit;
        say(words, now as i64);
        say(b"  at most ", most as i64);
    }
}
fn signals() {
    let mut blocked = 0u64;
    let into = &raw mut blocked as u64;
    must(call(RT_SIGPROCMASK, [0, 0, into, 8]));
    say(b"blocked signals ", blocked.count_ones().into());
    let mut ignored = 0;
    for signal in 1..=64 {
        // The handler comes first on both CPUs.
        let mut action = [0u64; 4];
        let into = action.as_mut_ptr() as u64;
        must(call(RT_SIGACTION, [signal, 0, into, 8]));
        ignored += i64::from(action[0] == SIG_IGN);
    }
    say(b"ignored signals ", ignored);
}
fn powers() {
    // Version 3, and this process: capget(2).
    let who = [0x2008_0522u32, 0];
    let mut has = [0u32; 6];
    let (who, into) = (who.as_ptr() as u64, has.as_mut_ptr() as u64);
    must(call(CAPGET, [who, into]));
    say(b"capabilities ", has[0].into());
    say(b"and above 31 ", has[3].into());
    say(b"no new ones ", call(PRCTL, [PR_GET_NO_NEW_PRIVS]));
    say(b"filtered calls ", call(PRCTL, [PR_GET_SECCOMP]));
}
fn files() {
    let mut here = [0u8; 64];
    let len = must(call(GETCWD, [here.as_mut_ptr() as u64, here.len() as u64]));
    // Its last byte is a zero.
    say(b"length of the folder's name ", len as i64 - 1);
    let new = c"/new".as_ptr() as u64;
    say(b"a new folder ", call(MKDIRAT, [0, new, 0o755]));
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each and a null pointer, and
    // then the same for the environment.
    let (args, name, mut env) = unsafe {
        let count = *stack;
        (count, *stack.add(1), stack.add(count as usize + 2))
    };
    say(b"arguments ", args as i64);
    // SAFETY: the first is the program's name.
    let own = unsafe { CStr::from_ptr(name as *const _) } == c"/surroundings";
    say(b"the first is its path ", own.into());
    let mut strings = 0;
    // SAFETY: as above.
    while unsafe { *env } != 0 {
        strings += 1;
        // SAFETY: as above.
        env = unsafe { env.add(1) };
    }
    say(b"environment ", strings);
    numbers();
    descriptors();
    limits();
    signals();
    powers();
    files();
    exit(0)
}
