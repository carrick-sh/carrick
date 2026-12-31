#![no_std]
#![no_main]

//! Work that costs the same in every round, so that whoever counts it can say what one round costs.
//!
//! - `costs fork ROUNDS PARENT CHILD READ AFTER`: in each round a child is forked, ends and is collected. The numbers say how many
//!   pages the parent writes to while the child lives, how many the child writes to, how many it only reads, and how many the
//!   parent writes to once the child has gone. Up to 8 each, and no page is among two of them.
//! - `costs pipe ROUNDS`: a byte goes to a child through one pipe and comes back through another.
//! - `costs epoll ROUNDS WATCHED`: the same, and the child waits for its byte at an epoll set. So many descriptors are in that, and only one of
//!   them ever has something.
//! - `costs yield ROUNDS`: a child and its parent live at once, and each gives way to the other.
//! - `costs exec ROUNDS`: what a shell does for `$(program)`. Its child becomes a program that writes a byte into a pipe and ends. The
//!   parent reads up to the end of the pipe, and collects the child. The program is this one: `costs says`.
//! - `costs vfork ROUNDS`: a child has its parent's memory and a stack of its own there. It ends, and only then its parent goes on, and
//!   collects it.
//! - `costs clone3 ROUNDS`: the same as glibc asks for it when it starts a program, with a record.
//!
//! The parent waits for no more than its child's end, and the child for a byte. So nothing in a round depends on who is faster,
//! but for one page: both write to their stack as soon as they go on after the fork, and one of them needs a copy.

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

// `clone` or `clone3`, whichever number it is, for a child in this memory that ends at once with 7. It never uses its stack.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl child_that_ends",
    "child_that_ends:",
    "mov rax, rdx",
    "syscall",
    "test rax, rax",
    "jz 2f",
    "ret",
    "2:",
    "mov edi, 7",
    "mov eax, 231",
    "syscall",
    "ud2",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl child_that_ends",
    "child_that_ends:",
    "mov x8, x2",
    "svc #0",
    "cbz x0, 2f",
    "ret",
    "2:",
    "mov x0, #7",
    "mov x8, #94",
    "svc #0",
    "brk #1",
);
unsafe extern "C" {
    fn child_that_ends(first: u64, second: u64, call: u64) -> i64;
}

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
const SCHED_YIELD: u64 = number(24, 124);
const CLONE: u64 = number(56, 220);
const CLONE3: u64 = 435;
const WAIT4: u64 = number(61, 260);
const EXECVE: u64 = number(59, 221);
const EXIT_GROUP: u64 = number(231, 94);
const DUP3: u64 = number(292, 24);
const PIPE2: u64 = number(293, 59);
const DUP: u64 = number(32, 23);
const EPOLL_CREATE1: u64 = number(291, 20);
const EPOLL_CTL: u64 = number(233, 21);
const EPOLL_PWAIT: u64 = number(281, 22);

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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
///
/// Each of the two has a stack page of its own only once one has written to it. So that is the very next thing that both do.
/// If one of them read there first, as any `ret` does, it would have to ask for the page twice, but only if it was faster than
/// the other one.
fn fork() -> u64 {
    let mut here = 0u8;
    let here = &raw mut here;
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a fork needs no memory of this program's, and `here` is a local.
    unsafe {
        asm!("syscall", "mov byte ptr [{here}], 1", here = in(reg) here, inlateout("rax") CLONE => answer,
            in("rdi") SIGCHLD, in("rsi") 0, in("rdx") 0, in("r10") 0, in("r8") 0, out("rcx") _, out("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above.
    unsafe {
        asm!("svc #0", "strb wzr, [{here}]", here = in(reg) here, in("x8") CLONE,
            inlateout("x0") SIGCHLD => answer, in("x1") 0, in("x2") 0, in("x3") 0, in("x4") 0)
    }
    must(answer)
}
/// How this child ended: wait(2) has the bits.
fn end_of(child: u64) -> u32 {
    let mut status = 0;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child {
        exit(1)
    }
    status
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    pipe_with(0)
}
fn pipe_with(flags: u64) -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, flags]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
/// How many bytes came, 0 or 1.
fn take(from: u64) -> i64 {
    let mut byte = 0u8;
    call(READ, [from, &raw mut byte as u64, 1])
}
fn give(to: u64) -> i64 {
    call(WRITE, [to, b".".as_ptr() as u64, 1])
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
/// So many of each kind.
const MOST: usize = 8;
static mut PAGES: [[Page; MOST]; 4] = [const { [const { Page([0; 4096]) }; MOST] }; 4];
/// Which pages a process touches, and when.
#[derive(Clone, Copy)]
enum Kind {
    Parent,
    Child,
    Read,
    After,
}
fn page(kind: Kind, n: usize) -> *mut u8 {
    // SAFETY: `main` has looked that there are so many. All of it is this program's own, which has one thread.
    unsafe {
        (&raw mut PAGES)
            .cast::<Page>()
            .add(kind as usize * MOST + n)
            .cast()
    }
}
/// To the first `pages` of them.
fn write(kind: Kind, pages: usize) {
    for n in 0..pages {
        // SAFETY: as in `page`. Volatile, because nobody reads it.
        unsafe { page(kind, n).write_volatile(1) }
    }
}
fn forks(rounds: u64, [parent, child, read, after]: [usize; 4]) {
    let gate = pipe();
    for kind in [Kind::Parent, Kind::Child, Kind::Read, Kind::After] {
        write(kind, MOST)
    }
    for _ in 0..rounds {
        let it = fork();
        if it == 0 {
            // It lives until its parent has written to all of its pages.
            if take(gate[0]) != 1 {
                exit(1)
            }
            write(Kind::Child, child);
            for n in 0..read {
                // SAFETY: as in `page`.
                unsafe { page(Kind::Read, n).read_volatile() };
            }
            exit(7)
        }
        write(Kind::Parent, parent);
        if give(gate[1]) != 1 || end_of(it) != 7 << 8 {
            exit(1)
        }
        write(Kind::After, after)
    }
}
/// What makes a child that its parent lends its memory to, and waits for.
const LENDS: u64 = 0x4100;
fn lends(rounds: u64, clone3: bool) {
    /// The child has none of its parent's handlers.
    const CLEAR_SIGHAND: u64 = 1 << 32;
    let stack = page(Kind::Child, 0) as u64;
    let len = 4096;
    write(Kind::Child, 1);
    let record = [
        LENDS | CLEAR_SIGHAND,
        0,
        0,
        0,
        SIGCHLD,
        stack,
        len,
        0,
        0,
        0,
        0,
    ];
    let record_at = record.as_ptr() as u64;
    for _ in 0..rounds {
        // SAFETY: the stack is the child's alone, and the record stays here until it has gone.
        let it = must(unsafe {
            if clone3 {
                child_that_ends(record_at, size_of_val(&record) as u64, CLONE3)
            } else {
                child_that_ends(LENDS | SIGCHLD, stack + len, CLONE)
            }
        });
        if end_of(it) != 7 << 8 {
            exit(1)
        }
    }
}
fn passes(rounds: u64) {
    there_and_back(rounds, |there, back| {
        while take(there) == 1 {
            give(back);
        }
    })
}
/// epoll(7): x86-64 has the program's own number right behind the events.
#[repr(C)]
#[cfg_attr(target_arch = "x86_64", repr(packed))]
struct Event {
    events: u32,
    data: u64,
}
/// The child waits at a set in which so many are.
fn hears(rounds: u64, watched: usize) {
    const ADD: u64 = 1;
    const EPOLLIN: u32 = 1;
    const FOR_EVER: u64 = u64::MAX;
    let quiet = pipe();
    there_and_back(rounds, |there, back| {
        let set = must(call(EPOLL_CREATE1, [0]));
        let mut event = Event {
            events: EPOLLIN,
            data: there,
        };
        let at = &raw mut event as u64;
        must(call(EPOLL_CTL, [set, ADD, there, at]));
        // Nobody ever writes there. Each number is an entry of its own.
        for _ in 1..watched {
            let other = must(call(DUP, [quiet[0]]));
            must(call(EPOLL_CTL, [set, ADD, other, at]));
        }
        while call(EPOLL_PWAIT, [set, at, 1, FOR_EVER, 0, 0]) == 1 && take(there) == 1 {
            give(back);
        }
    })
}
/// A byte goes to a child and comes back. The child does `answers` with the end where it comes from and the one where it goes, until nothing comes any
/// more.
fn there_and_back(rounds: u64, answers: impl FnOnce(u64, u64)) {
    let (there, back) = (pipe(), pipe());
    let it = fork();
    if it == 0 {
        close(there[1]);
        answers(there[0], back[1]);
        exit(7)
    }
    // So that it hears if its child goes too early.
    close(back[1]);
    for _ in 0..rounds {
        if give(there[1]) != 1 || take(back[0]) != 1 {
            exit(1)
        }
    }
    close(there[1]);
    if end_of(it) != 7 << 8 {
        exit(1)
    }
}
fn yields(rounds: u64) {
    let there = pipe();
    let it = fork();
    if it == 0 {
        if give(there[1]) != 1 {
            exit(1)
        }
        gives_way(rounds);
        exit(7)
    }
    close(there[1]);
    // From here on both could go on at any time.
    if take(there[0]) != 1 {
        exit(1)
    }
    gives_way(rounds);
    if end_of(it) != 7 << 8 {
        exit(1)
    }
}
const OUTPUT: u64 = 1;
/// `path` is where this program is.
fn starts(rounds: u64, path: u64) {
    /// The child has both ends of the pipe, and the program that it becomes has only its output.
    const CLOSE_ON_EXEC: u64 = 0o2_000_000;
    let (arguments, nothing) = ([path, c"says".as_ptr() as u64, 0], [0u64]);
    for _ in 0..rounds {
        let ends = pipe_with(CLOSE_ON_EXEC);
        let it = fork();
        if it == 0 {
            must(call(DUP3, [ends[1], OUTPUT, 0]));
            let (arguments, nothing) = (arguments.as_ptr() as u64, nothing.as_ptr() as u64);
            must(call(EXECVE, [path, arguments, nothing]));
        }
        close(ends[1]);
        // The pipe ends once the child has.
        if take(ends[0]) != 1 || take(ends[0]) != 0 || end_of(it) != 7 << 8 {
            exit(1)
        }
        close(ends[0])
    }
}
fn gives_way(rounds: u64) {
    for _ in 0..rounds {
        must(call(SCHED_YIELD, []));
    }
}

/// How many arguments it takes at most, with its own name.
const ARGS: usize = 7;

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let count = unsafe { *stack } as usize;
    if count == 2 {
        // What the child of `costs exec` becomes.
        exit(if give(OUTPUT) == 1 { 7 } else { 1 })
    }
    let mut args = [0u64; ARGS];
    if count < 3 || count > ARGS {
        exit(2)
    }
    for (n, arg) in args.iter_mut().enumerate().take(count).skip(2) {
        // SAFETY: as above, and each is a string.
        let text = unsafe { CStr::from_ptr(*stack.add(1 + n) as *const _) };
        let digits = text.to_bytes().iter();
        *arg = digits.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'));
    }
    // SAFETY: as above.
    let what = unsafe { CStr::from_ptr(*stack.add(2) as *const _) };
    let [_, _, rounds, pages @ ..] = args;
    let pages = pages.map(|n| n as usize);
    match (what.to_bytes(), count) {
        (b"fork", ARGS) if pages.iter().all(|n| *n <= MOST) => forks(rounds, pages),
        (b"pipe", 3..) => passes(rounds),
        (b"epoll", 4..) => hears(rounds, pages[0]),
        (b"vfork", 3..) => lends(rounds, false),
        (b"clone3", 3..) => lends(rounds, true),
        (b"yield", 3..) => yields(rounds),
        // SAFETY: as above, and the first one is the path that it was started by.
        (b"exec", 3..) => starts(rounds, unsafe { *stack.add(1) }),
        _ => exit(2),
    }
    let words = b"every round went well\n";
    must(call(WRITE, [1, words.as_ptr() as u64, words.len() as u64]));
    exit(0)
}
