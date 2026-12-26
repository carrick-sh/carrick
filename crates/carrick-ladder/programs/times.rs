#![no_std]
#![no_main]

//! `times [rest=MS | rest-each=MS] STARTS PROGRAM ARGUMENT...` says how long a program takes on real Linux, from its start until all it wrote has been read and
//! it has ended. It is the other side of `against-docker`, and runs inside the container: Docker takes its own time
//! to start one and to carry its output out. When `rest=MS` is given, it sleeps for that many milliseconds once before reading
//! `/proc/stat` and starting the program; when `rest-each=MS` is given, it sleeps for that many milliseconds before each start
//! outside the start's own wall and CPU timers. It writes five numbers: the nanoseconds, how many of a CPU's time the
//! program and its reader took meanwhile, the status as `wait` gives it, how many bytes the program wrote to its
//! standard output, and how many huge pages Linux handed out meanwhile, to anybody.
//!
//! It starts the program as often as it's told, one after the other, and says what they took together. The first one that doesn't end
//! with 0 is the last, and its status counts.
//!
//! The next line is Linux's setting for huge pages, as its file has it, and empty if there is none. After that comes what Linux has
//! counted for each CPU, first before the program started and then after its end.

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
const NANOSLEEP: u64 = number(35, 101);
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
const EINTR: i64 = -4;

/// As much as a pipe of Linux holds: pipe(7).
const LEN: usize = 64 << 10;
static mut BUFFER: [u8; LEN] = [0; LEN];
/// What Linux has counted, before and after, and what else it says.
static mut COUNTED: [[u8; LEN]; 3] = [[0; LEN]; 3];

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

/// What this file says, as much of it as there is room for. Nothing, if there is no such file.
fn read_all<'a>(path: &CStr, into: &'a mut [u8]) -> &'a [u8] {
    // A path from the root needs no folder.
    let file = call(OPENAT, [0, path.as_ptr() as u64, 0]);
    let Ok(file) = u64::try_from(file) else {
        return &[];
    };
    let mut len = 0;
    while let Some(rest) = into.get_mut(len..).filter(|rest| !rest.is_empty()) {
        match must(call(
            READ,
            [file, rest.as_mut_ptr() as u64, rest.len() as u64],
        )) {
            0 => break,
            more => len += more as usize,
        }
    }
    must(call(CLOSE, [file]));
    into.get(..len).unwrap_or_default()
}
/// The first lines of `/proc/stat`, one for each CPU: proc_stat(5).
fn counted(into: &mut [u8]) -> &[u8] {
    let all = read_all(c"/proc/stat", into);
    let cpus = all.split_inclusive(|&byte| byte == b'\n');
    let cpus = cpus.take_while(|line| line.starts_with(b"cpu"));
    all.get(..cpus.map(<[u8]>::len).sum()).unwrap_or_default()
}
/// How many huge pages Linux has handed out at first touches, since its start and to everybody: proc_vmstat(5).
fn huge_pages(into: &mut [u8]) -> u64 {
    let all = read_all(c"/proc/vmstat", into);
    let mut lines = all.split(|&byte| byte == b'\n');
    let number = lines.find_map(|line| line.strip_prefix(b"thp_fault_alloc "));
    let digits = number.unwrap_or_default().iter();
    digits.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'))
}
fn write_all(mut text: &[u8]) {
    while !text.is_empty() {
        let done = must(call(WRITE, [1, text.as_ptr() as u64, text.len() as u64]));
        text = text.get(done as usize..).unwrap_or_default();
    }
}

/// What a program took, or several one after the other.
#[derive(Clone, Copy, Default)]
struct Took {
    nanos: u64,
    /// Of a CPU's time, for it and for its reader.
    cpu: u64,
    status: u32,
    bytes: u64,
}
/// Starts the program with these arguments, the first of which is its name, and reads all that it writes.
fn run(program: u64, args: *const u64) -> Took {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [read, write] = ends.map(u64::from);

    let (start, own) = (now(CLOCK_MONOTONIC), now(CLOCK_PROCESS_CPUTIME_ID));
    let child = must(call(CLONE, [SIGCHLD]));
    if child == 0 {
        must(call(DUP3, [write, 1]));
        must(call(CLOSE, [read]));
        must(call(CLOSE, [write]));
        let env = [0u64];
        call(EXECVE, [program, args as u64, env.as_ptr() as u64]);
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
    let nanos = now(CLOCK_MONOTONIC) - start;
    let own = now(CLOCK_PROCESS_CPUTIME_ID) - own;
    must(call(CLOSE, [read]));
    let [user, more_user, system, more_system, ..] = usage;
    let childs = (user + system) * 1_000_000 + more_user + more_system;
    Took {
        nanos,
        cpu: own + childs * 1000,
        status,
        bytes,
    }
}

fn parse_u64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |all, digit| {
        10 * all + u64::from(digit.wrapping_sub(b'0'))
    })
}

fn sleep_ms(ms: u64) {
    if ms == 0 {
        return;
    }
    let mut want = [ms / 1_000, (ms % 1_000) * 1_000_000];
    let mut left = [0u64; 2];
    loop {
        match call(NANOSLEEP, [want.as_ptr() as u64, left.as_mut_ptr() as u64]) {
            0 => return,
            EINTR => want = left,
            _ => exit(1),
        }
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let count = unsafe { *stack };
    if count < 3 {
        exit(2)
    }
    // SAFETY: there are three at least.
    let first = unsafe { CStr::from_ptr(*stack.add(2) as *const _) }.to_bytes();
    let (rest_once_ms, rest_each_ms, next) = if let Some(ms) = first.strip_prefix(b"rest=") {
        if count < 4 {
            exit(2)
        }
        (parse_u64(ms), 0, 3)
    } else if let Some(ms) = first.strip_prefix(b"rest-each=") {
        if count < 4 {
            exit(2)
        }
        (0, parse_u64(ms), 3)
    } else {
        (0, 0, 2)
    };
    // SAFETY: `next + 1 <= count`, and from `next + 1` on are the program and its arguments, with the zero that ends them.
    let (starts, args) = unsafe {
        (
            CStr::from_ptr(*stack.add(next) as *const _).to_bytes(),
            stack.add(next + 1),
        )
    };
    // SAFETY: as above.
    let program = unsafe { *args };
    let starts = parse_u64(starts);
    sleep_ms(rest_once_ms);

    // SAFETY: nobody else has them, because this program has one thread.
    let [before, after, other] = unsafe { &mut *(&raw mut COUNTED) };
    let huge = huge_pages(other);
    let before = counted(before);
    let mut all = Took::default();
    for _ in 0..starts {
        sleep_ms(rest_each_ms);
        let one = run(program, args);
        all = Took {
            nanos: all.nanos + one.nanos,
            cpu: all.cpu + one.cpu,
            status: one.status,
            bytes: all.bytes + one.bytes,
        };
        if one.status != 0 {
            break;
        }
    }
    let after = counted(after);
    let huge = huge_pages(other) - huge;

    say(all.nanos, b' ');
    say(all.cpu, b' ');
    say(all.status.into(), b' ');
    say(all.bytes, b' ');
    say(huge, b'\n');
    let setting = c"/sys/kernel/mm/transparent_hugepage/enabled";
    let setting = read_all(setting, other);
    write_all(setting.strip_suffix(b"\n").unwrap_or(setting));
    write_all(b"\n");
    write_all(before);
    write_all(after);
    exit(0)
}
