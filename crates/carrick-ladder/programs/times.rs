#![no_std]
#![no_main]

//! `times PROGRAM ARGUMENT...` says how long a program takes on real Linux, from its start until all it wrote has been read and
//! it has ended. It is the other side of `against-docker`, and runs inside the container: Docker takes its own time
//! to start one and to carry its output out. It writes four numbers: the nanoseconds, how many of a CPU's time the
//! program and its reader took meanwhile, the status as `wait` gives it, and how many bytes the program wrote to its
//! standard output. After them comes what Linux has counted for each CPU, first before the program started and then after its end.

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
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
const CLOCK_GETTIME: u64 = number(228, 113);
const EXIT_GROUP: u64 = number(231, 94);
const OPENAT: u64 = number(257, 56);
const DUP3: u64 = number(292, 24);
const PIPE2: u64 = number(293, 59);

const CLOCK_MONOTONIC: u64 = 1;
/// How long this program has had a CPU. What its child had comes from `wait4`.
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

/// As much as a pipe of Linux holds: pipe(7).
const LEN: usize = 64 << 10;
static mut BUFFER: [u8; LEN] = [0; LEN];
/// What Linux has counted, before and after.
static mut COUNTED: [[u8; LEN]; 2] = [[0; LEN]; 2];

/// What isn't given is 0. So `clone` gets no stack and no thread pointer, in whichever order it wants them.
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

fn now(clock: u64) -> u64 {
    let mut time = [0u64; 2];
    must(call(CLOCK_GETTIME, [clock, time.as_mut_ptr() as u64]));
    let [seconds, nanos] = time;
    seconds * 1_000_000_000 + nanos
}
fn say(mut number: u64, end: u8) {
    let mut text = [end; 21];
    let mut at = text.len() - 1;
    loop {
        at -= 1;
        text[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            break;
        }
    }
    let text = &text[at..];
    let done = call(WRITE, [1, text.as_ptr() as u64, text.len() as u64]);
    if done != text.len() as i64 {
        exit(1)
    }
}

/// The first lines of `/proc/stat`, one for each CPU: proc_stat(5). Linux gives as much of it at once as there is room for.
fn counted(into: &mut [u8]) -> &[u8] {
    // A path from the root needs no folder.
    let file = must(call(OPENAT, [0, c"/proc/stat".as_ptr() as u64, 0]));
    let len = must(call(
        READ,
        [file, into.as_mut_ptr() as u64, into.len() as u64],
    ));
    must(call(CLOSE, [file]));
    let all = into.get(..len as usize).unwrap_or_default();
    let cpus = all.split_inclusive(|&byte| byte == b'\n');
    let cpus = cpus.take_while(|line| line.starts_with(b"cpu"));
    all.get(..cpus.map(<[u8]>::len).sum()).unwrap_or_default()
}
fn write_all(mut text: &[u8]) {
    while !text.is_empty() {
        let done = must(call(WRITE, [1, text.as_ptr() as u64, text.len() as u64]));
        text = text.get(done as usize..).unwrap_or_default();
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let (count, program) = unsafe { (*stack, *stack.add(2)) };
    if count < 2 {
        exit(2)
    }
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [read, write] = ends.map(u64::from);

    // SAFETY: nobody else has them, because this program has one thread.
    let [before, after] = unsafe { &mut *(&raw mut COUNTED) };
    let before = counted(before);

    let (start, own) = (now(CLOCK_MONOTONIC), now(CLOCK_PROCESS_CPUTIME_ID));
    let child = must(call(CLONE, [SIGCHLD]));
    if child == 0 {
        must(call(DUP3, [write, 1]));
        must(call(CLOSE, [read]));
        must(call(CLOSE, [write]));
        // Its name and its arguments are ours from the second on, with the zero that ends them.
        // SAFETY: there are two of ours at least.
        let args = unsafe { stack.add(2) } as u64;
        let env = [0u64];
        call(EXECVE, [program, args, env.as_ptr() as u64]);
        exit(127)
    }
    must(call(CLOSE, [write]));
    let mut bytes = 0;
    loop {
        let buffer = (&raw mut BUFFER) as u64;
        match must(call(READ, [read, buffer, LEN as u64])) {
            0 => break,
            more => bytes += more,
        }
    }
    let mut status = 0u32;
    // The seconds and microseconds that it computed, the same for its calls, and 14 more: getrusage(2).
    let mut usage = [0u64; 18];
    let into = usage.as_mut_ptr() as u64;
    must(call(WAIT4, [child, &raw mut status as u64, 0, into]));
    let took = now(CLOCK_MONOTONIC) - start;
    let own = now(CLOCK_PROCESS_CPUTIME_ID) - own;
    let after = counted(after);
    let [user, more_user, system, more_system, ..] = usage;
    let childs = (user + system) * 1_000_000 + more_user + more_system;

    say(took, b' ');
    say(own + childs * 1000, b' ');
    say(status.into(), b' ');
    say(bytes, b'\n');
    write_all(before);
    write_all(after);
    exit(0)
}
