#![no_std]
#![no_main]

//! `thread_ends HOW N`: so many threads come and go, and each ends in this way. Then process 1 says how many ended as they should, and
//! writes more to its other output than any pipe holds. So whoever doesn't read that finds it still alive, with nothing left to do.
//! `tests/children.rs` counts what the kernel has in use then: `docs/design/SLICE4.md`, 4.16 and section 7.
//!
//! One process makes threads and ends them, again and again:
//!
//! - `return`: each thread's function returns, and the code that started it calls `exit`, as a C library's does. Up to four live at
//!   once. Process 1 waits for each at the word of CLONE_CHILD_CLEARTID: clone(2).
//!
//! And many processes with five threads each. In those that end all at once, one thread computes, one sleeps at a futex for an hour at
//! most, one waits in a pipe's `read`, and the others do what ends the process. The hour never passes. So whoever leaves a sleeper's
//! time behind has something in the clock for long. Each child sees to that before the end comes, and the end comes just
//! after the `clone` of one more thread, which may not have begun yet:
//!
//! - `exit`: all five leave with `exit`, the first one first, and the process ends with the last of them.
//! - `exit_group`: one calls `exit_group`. In every second child that is the first thread, and in the others the fifth one, once the
//!   first thread sleeps at the futex too.
//! - `kill`: process 1 kills the child once it has said that all are there. Its fifth thread makes threads all the time, and each of
//!   those leaves at once.
//! - `execve`: the first thread becomes another program, which is this one with only one argument, and that ends.
//!
//! And one that waits for the end of its input, for a test that runs other programs beside it:
//!
//! - `waits`: one thread computes, one sleeps at a futex, and one reads the input. Once all are there, process 1 says so, and the
//!   process ends when the input ends. `N` doesn't count.
//! - `sleeps`: the same with nobody who computes, so that the whole machine can be idle beside it. One thread sleeps at a futex, one
//!   reads the input, and process 1 waits for both at their words of CLONE_CHILD_CLEARTID. Before that it says that all are there.
//!   When the input ends, the reader wakes the sleeper, both return, and process 1 says how many have heard their wake.
//!
//! And four more. Carrick has the call `rseq` switched off, and `tests/children.rs` says what that one waits for:
//!
//! - `execve_other`: as `execve`, but the fifth thread becomes the other program, once the first one sleeps.
//! - `clone3`, `rseq`, `robust`: as `return`, but each thread is made with `clone3`; registers with `rseq` before it leaves; or holds
//!   a lock on its robust list when it leaves, and process 1 looks that the kernel has said so in the lock's word: get_robust_list(2).

use core::{
    arch::asm,
    ffi::CStr,
    panic::PanicInfo,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};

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
const MMAP: u64 = number(9, 222);
const SCHED_YIELD: u64 = number(24, 124);
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const EXIT: u64 = number(60, 93);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const GETTID: u64 = number(186, 178);
const FUTEX: u64 = number(202, 98);
const EXIT_GROUP: u64 = number(231, 94);
const SET_ROBUST_LIST: u64 = number(273, 99);
const PIPE2: u64 = number(293, 59);
const RSEQ: u64 = number(334, 293);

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
/// This thread alone.
fn leave(code: u64) -> ! {
    call(EXIT, [code]);
    exit(1)
}
/// Its answer, or this program says what the call answered and ends with 1.
fn must(answer: i64) -> u64 {
    if answer < 0 {
        stop(answer)
    }
    answer as u64
}
/// A call has answered what it never should. Nobody would wake whoever waits for what it was to do, so the whole program ends.
fn stop(answer: i64) -> ! {
    say(
        b"this program can't go on. A call has answered -",
        answer.unsigned_abs(),
    );
    exit(1)
}
/// The words, a number and a newline, all in one `write`.
fn say(words: &[u8], number: u64) {
    let mut line = [0; 128];
    let mut at = line.len() - 1;
    line[at] = b'\n';
    let mut rest = number;
    loop {
        at -= 1;
        line[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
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
const SIGKILL: u64 = 9;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
/// How some child ended.
fn end_of_any() -> u32 {
    let mut status = 0;
    must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
    status
}
/// Until it is so. Meanwhile the others get the CPU, if they need this one. It gives the CPU away at least once, so that each run
/// makes the call, and notices if it's refused.
fn until(is_so: impl Fn() -> bool) {
    loop {
        must(call(SCHED_YIELD, []));
        if is_so() {
            return;
        }
    }
}

/// futex(2)
const WAIT: u64 = 0;
const WAKE: u64 = 1;
const REQUEUE: u64 = 3;
const PRIVATE: u64 = 128;
/// Sleeps here for as long as the word is 0, which in this program is for ever.
fn sleep_at(word: &AtomicU32) -> ! {
    loop {
        waits_at(word, WAIT | PRIVATE, 0)
    }
}
/// futex(2) says that a wait comes back with 0 when it was woken, and with EAGAIN if the word isn't what it was. Anything else ends
/// the program.
fn waits_at(word: &AtomicU32, how: u64, was: u32) {
    const EAGAIN: i64 = -11;
    let answer = call(FUTEX, [&raw const *word as u64, how, was.into()]);
    if answer != 0 && answer != EAGAIN {
        stop(answer)
    }
}
/// How many sleep at this word. FUTEX_REQUEUE says how many it has moved, and moving them from there to there changes nothing.
fn sleepers_at(word: &AtomicU32) -> i64 {
    let at = &raw const *word as u64;
    must(call(FUTEX, [at, REQUEUE | PRIVATE, 0, i32::MAX as u64, at])) as i64
}
/// Waits until the kernel has put a 0 at this word of CLONE_CHILD_CLEARTID. Its wake isn't private.
fn gone(word: &AtomicU32) {
    loop {
        let now = word.load(SeqCst);
        if now == 0 {
            return;
        }
        waits_at(word, WAIT, now)
    }
}

/// So much stack for each thread.
const STACK: u64 = 16 << 10;
unsafe extern "C" {
    /// `clone`. Whoever is new takes a function and an argument for it from the top of its stack, and calls `exit` when it returns.
    /// Without a function it calls `exit` at once, and never writes to its stack.
    fn thread_ends_clone(flags: u64, stack: u64, parent: u64, child: u64, tls: u64) -> i64;
    /// `clone3`. The same, and its structure says where the stack is.
    fn thread_ends_clone3(arguments: u64, len: u64) -> i64;
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl thread_ends_clone",
    "thread_ends_clone:",
    "mov r10, rcx",
    "mov eax, 56",
    "jmp 1f",
    ".globl thread_ends_clone3",
    "thread_ends_clone3:",
    "mov eax, 435",
    "1:",
    "syscall",
    "test rax, rax",
    "jz 2f",
    "ret",
    "2:",
    "pop rax",
    "test rax, rax",
    "jz 3f",
    "pop rdi",
    "call rax",
    "3:",
    "xor edi, edi",
    "mov eax, 60",
    "syscall",
    "ud2",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl thread_ends_clone",
    "thread_ends_clone:",
    "mov x9, x3",
    "mov x3, x4",
    "mov x4, x9",
    "mov x8, #220",
    "b 1f",
    ".globl thread_ends_clone3",
    "thread_ends_clone3:",
    "mov x8, #435",
    "1:",
    "svc #0",
    "cbz x0, 2f",
    "ret",
    "2:",
    "ldp x9, x0, [sp], #16",
    "cbz x9, 3f",
    "blr x9",
    "3:",
    "mov x0, #0",
    "mov x8, #93",
    "svc #0",
    "brk #1",
);
const A_THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000;
/// CLONE_PARENT_SETTID and CLONE_CHILD_CLEARTID: a word that a joiner waits at.
const JOINED: u64 = 0x10_0000 | 0x20_0000;

type Does = extern "C" fn(u64);
/// Memory for so many stacks, and nobody else's.
fn stacks(many: u64) -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let len = many * STACK;
    let at = must(call(
        MMAP,
        [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ));
    // Each page is touched now. So whoever counts the frames later finds as many, however many threads have used them.
    for page in (0..len).step_by(4096) {
        // SAFETY: the memory is there, and nobody else has it yet.
        unsafe { ((at + page) as *mut u8).write_volatile(1) }
    }
    at
}
/// The top of the stack in this place, with the function and its argument there.
fn top(stacks: u64, which: u64, does: Option<Does>, with: u64) -> u64 {
    let top = stacks + (which + 1) * STACK - 16;
    let does = does.map_or(0, |does| does as *const () as u64);
    // SAFETY: the memory is there, and the thread that had it before has gone. Those without a function only read there.
    unsafe { (top as *mut [u64; 2]).write([does, with]) };
    top
}
/// A new thread on this stack. The kernel writes its number to `word`, if there is one, and a 0 there once it has gone.
fn thread(stacks: u64, which: u64, does: Option<Does>, with: u64, word: Option<&AtomicU32>) -> i64 {
    let top = top(stacks, which, does, with);
    let (flags, at) = match word {
        Some(word) => (A_THREAD | JOINED, &raw const *word as u64),
        None => (A_THREAD, 0),
    };
    // SAFETY: the stack is its own, and it never returns.
    unsafe { thread_ends_clone(flags, top, at, at, 0) }
}
/// The same with `clone3`.
fn thread3(stacks: u64, which: u64, does: Does, word: &AtomicU32) -> i64 {
    let top = top(stacks, which, Some(does), 0);
    let at = &raw const *word as u64;
    let base = stacks + which * STACK;
    // flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup: clone3(2).
    let args: [u64; 11] = [
        A_THREAD | JOINED,
        0,
        at,
        at,
        0,
        base,
        top - base,
        0,
        0,
        0,
        0,
    ];
    // SAFETY: as above.
    unsafe { thread_ends_clone3(args.as_ptr() as u64, size_of::<[u64; 11]>() as u64) }
}

/// So many threads of `return` live at once.
const AT_ONCE: u64 = 4;
/// Where the kernel puts each one's number, and a 0 when it has gone.
static WORDS: [AtomicU32; AT_ONCE as usize] = [const { AtomicU32::new(0) }; AT_ONCE as usize];
/// So many threads have had all that they should.
static WELL: AtomicU64 = AtomicU64::new(0);
/// Whoever ends by itself ends with this.
const CODE: u64 = 7;
/// Far more than a pipe holds, and all that is on the way there.
const FILL: usize = 256 << 10;

#[derive(Clone, Copy, PartialEq)]
enum How {
    Returns,
    Exits,
    ExitsTheGroup,
    IsKilled,
    Becomes,
    AnotherBecomes,
    Clone3,
    Rseq,
    Robust,
    Waits,
    Sleeps,
}
use How::*;
impl How {
    fn of(word: &[u8]) -> How {
        match word {
            b"return" => Returns,
            b"exit" => Exits,
            b"exit_group" => ExitsTheGroup,
            b"kill" => IsKilled,
            b"execve" => Becomes,
            b"execve_other" => AnotherBecomes,
            b"clone3" => Clone3,
            b"rseq" => Rseq,
            b"robust" => Robust,
            b"waits" => Waits,
            b"sleeps" => Sleeps,
            _ => exit(2),
        }
    }
    /// Whether it's many processes, and not one.
    fn has_children(self) -> bool {
        matches!(
            self,
            Exits | ExitsTheGroup | IsKilled | Becomes | AnotherBecomes
        )
    }
    /// How each child ends, as wait(2) has it.
    fn status(self) -> u32 {
        if self == IsKilled {
            SIGKILL as u32
        } else {
            (CODE as u32) << 8
        }
    }
}

/// A thread of `return` and `clone3`.
extern "C" fn returns(_: u64) {
    WELL.fetch_add(1, SeqCst);
}
/// rseq(2): 32 bytes, and as many in line.
#[repr(C, align(32))]
struct RseqArea([u32; 8]);
extern "C" fn registers(_: u64) {
    const SIGNATURE: u64 = 0x5305_3053;
    let area = RseqArea([0; 8]);
    if call(RSEQ, [&raw const area as u64, 32, 0, SIGNATURE]) == 0 {
        WELL.fetch_add(1, SeqCst);
    }
    // The area is on this stack, and the kernel forgets it when the thread has gone. So the thread never returns.
    leave(0)
}
/// A robust list with one lock on it, and the lock's word: get_robust_list(2).
#[repr(C)]
struct RobustList {
    /// The list's head: the first entry, how far an entry's word is from the entry, and the one that is just being taken.
    head: [u64; 3],
    /// The one entry. It leads back to the head.
    entry: u64,
    word: AtomicU32,
}
/// futex(2): the owner of a robust lock has gone.
const OWNER_DIED: u32 = 0x4000_0000;
/// Where each thread of `robust` keeps its list. Process 1 looks at the word after the thread has gone.
static mut LISTS: [RobustList; AT_ONCE as usize] = [const {
    RobustList {
        head: [0; 3],
        entry: 0,
        word: AtomicU32::new(0),
    }
}; AT_ONCE as usize];
fn list(which: u64) -> *mut RobustList {
    (&raw mut LISTS)
        .cast::<RobustList>()
        .wrapping_add(which as usize)
}
extern "C" fn holds_a_lock(which: u64) {
    // SAFETY: only this thread has this one until it has gone, and process 1 looks only then.
    let list = unsafe { &mut *list(which) };
    let head = &raw const list.head as u64;
    let entry = &raw const list.entry as u64;
    list.entry = head;
    list.head = [entry, (&raw const list.word as u64) - entry, 0];
    // Its own number says that it holds the lock.
    list.word.store(must(call(GETTID, [])) as u32, SeqCst);
    must(call(SET_ROBUST_LIST, [head, 24]));
    leave(0)
}

/// One process makes `all` threads, and each ends.
fn one_process(how: How, all: u64, stacks: u64) {
    let wait_for = |which: u64| {
        gone(&WORDS[which as usize]);
        // SAFETY: the thread that had it has gone.
        if how == Robust && unsafe { &*list(which) }.word.load(SeqCst) == OWNER_DIED {
            WELL.fetch_add(1, SeqCst);
        }
    };
    for n in 0..all {
        let which = n % AT_ONCE;
        if n >= AT_ONCE {
            wait_for(which)
        }
        let word = Some(&WORDS[which as usize]);
        let made = match how {
            Clone3 => thread3(stacks, which, returns, &WORDS[which as usize]),
            Rseq => thread(stacks, which, Some(registers), 0, word),
            Robust => thread(stacks, which, Some(holds_a_lock), which, word),
            _ => thread(stacks, which, Some(returns), 0, word),
        };
        if made < 0 {
            // The number that it says shows how far it came.
            break;
        }
    }
    (0..all.min(AT_ONCE)).for_each(wait_for);
}

/// What the threads of one child share. Each child has a copy of its own.
static COMPUTED: AtomicU64 = AtomicU64::new(0);
/// Whoever sleeps at the futex sleeps here.
static ASLEEP: AtomicU32 = AtomicU32::new(0);
/// The reader is about to read, or reads.
static READS: AtomicU32 = AtomicU32::new(0);
/// So many threads `makes` has made.
static MADE: AtomicU64 = AtomicU64::new(0);
/// For `exit`: they may go.
static GO: AtomicU32 = AtomicU32::new(0);
/// The reading end of a pipe that nobody writes to.
static SILENT: AtomicU64 = AtomicU64::new(0);
/// The stacks of this child.
static STACKS: AtomicU64 = AtomicU64::new(0);

/// So many threads in each child.
const EACH: u64 = 5;
/// The stacks of a child: one for those that `makes` makes, which never write there, one for each thread but the first, and one for
/// the thread that is made just before the end.
const ITS_STACKS: u64 = EACH + 1;
const ONE_MORE: u64 = EACH;

/// A thread of this child on its own stack, which does this.
fn new(which: u64, does: Does) {
    must(thread(STACKS.load(SeqCst), which, Some(does), 0, None));
}
extern "C" fn computes(_: u64) {
    loop {
        COMPUTED.fetch_add(1, SeqCst);
    }
}
extern "C" fn sleeps(_: u64) {
    sleep_at(&ASLEEP)
}
/// The same, but it would go on after an hour, and no run takes that long.
extern "C" fn sleeps_for_an_hour(_: u64) {
    // A timespec: seconds, and nanoseconds.
    let hour = [3600u64, 0];
    let args = [
        &raw const ASLEEP as u64,
        WAIT | PRIVATE,
        0,
        hour.as_ptr() as u64,
    ];
    // Nobody wakes it either, so there is no answer that it should get.
    stop(call(FUTEX, args))
}
extern "C" fn reads(_: u64) {
    READS.store(1, SeqCst);
    let byte = 0u8;
    // Nobody writes there, and this thread has the other end too. So `read` never comes back, unless it has nothing to read from.
    stop(call(READ, [SILENT.load(SeqCst), &raw const byte as u64, 1]))
}
extern "C" fn makes(_: u64) {
    loop {
        must(thread(STACKS.load(SeqCst), 0, None, 0, None));
        MADE.fetch_add(1, SeqCst);
    }
}
/// Once the first thread sleeps beside the one that sleeps anyway, one more thread is made, and the process ends at once.
fn then_one_more() {
    until(|| sleepers_at(&ASLEEP) == 2);
    new(ONE_MORE, sleeps);
}
extern "C" fn ends_the_group(_: u64) {
    then_one_more();
    exit(CODE)
}
fn becomes() -> ! {
    let path = c"/thread_ends".as_ptr() as u64;
    let args = [path, c"became".as_ptr() as u64, 0];
    let env = [0u64];
    call(EXECVE, [path, args.as_ptr() as u64, env.as_ptr() as u64]);
    exit(1)
}
extern "C" fn another_becomes(_: u64) {
    then_one_more();
    becomes()
}
extern "C" fn goes(_: u64) {
    while GO.load(SeqCst) == 0 {
        waits_at(&GO, WAIT | PRIVATE, 0)
    }
    leave(CODE)
}

/// Once process 1 has said that all are there, the reader may read its input, to its end.
fn reads_to_the_end() {
    while GO.load(SeqCst) == 0 {
        waits_at(&GO, WAIT | PRIVATE, 0)
    }
    let mut bytes = [0u8; 64];
    loop {
        match call(READ, [0, bytes.as_mut_ptr() as u64, bytes.len() as u64]) {
            0 => return,
            more if more > 0 => {}
            error => stop(error),
        }
    }
}
/// For `waits`.
extern "C" fn reads_its_input(_: u64) {
    reads_to_the_end();
    // Nobody in this process sleeps there. In one of `sleeps` somebody does, at the same address, and mustn't hear of this.
    must(call(FUTEX, [&raw const WOKEN as u64, WAKE | PRIVATE, 1]));
    exit(CODE)
}
/// For `sleeps`: whoever sleeps at [`WOKEN`] sleeps until its word is 1.
static WOKEN: AtomicU32 = AtomicU32::new(0);
extern "C" fn sleeps_until_it_is_woken(_: u64) {
    // One wait and no loop. If anybody else woke it, it wouldn't count itself.
    let answer = call(FUTEX, [&raw const WOKEN as u64, WAIT | PRIVATE, 0]);
    if answer == 0 && WOKEN.load(SeqCst) == 1 {
        WELL.fetch_add(1, SeqCst);
    }
}
extern "C" fn reads_and_wakes(_: u64) {
    reads_to_the_end();
    WOKEN.store(1, SeqCst);
    let woken = must(call(FUTEX, [&raw const WOKEN as u64, WAKE | PRIVATE, 1]));
    WELL.fetch_add(woken, SeqCst);
}
/// All are there, and the reader may begin.
fn says_so(threads: u64) {
    say(b"all are there: ", threads);
    GO.store(1, SeqCst);
    must(call(FUTEX, [&raw const GO as u64, WAKE | PRIVATE, 1]));
}
/// `sleeps`: nobody computes. Process 1 counts itself too, once it has waited for both.
fn all_sleep(stacks: u64) -> ! {
    const THREADS: u64 = 2;
    must(thread(
        stacks,
        0,
        Some(sleeps_until_it_is_woken),
        0,
        Some(&WORDS[0]),
    ));
    must(thread(stacks, 1, Some(reads_and_wakes), 0, Some(&WORDS[1])));
    until(|| sleepers_at(&WOKEN) == 1 && sleepers_at(&GO) == 1);
    says_so(THREADS + 1);
    WORDS[..THREADS as usize].iter().for_each(gone);
    WELL.fetch_add(1, SeqCst);
    say(b"threads that heard their wake: ", WELL.load(SeqCst));
    exit(CODE)
}
/// `waits`: a computing thread, one that sleeps at a futex, and one that reads this process's input, as in a child of `exit_group`. Once
/// all of them are there, process 1 says so and sleeps at the futex too. The process ends with `exit_group` when its input ends, or
/// when somebody kills it.
fn waits() -> ! {
    STACKS.store(stacks(ITS_STACKS), SeqCst);
    new(1, computes);
    new(2, sleeps_for_an_hour);
    new(3, reads_its_input);
    until(|| COMPUTED.load(SeqCst) > 0 && sleepers_at(&ASLEEP) == 1 && sleepers_at(&GO) == 1);
    says_so(4);
    sleep_at(&ASLEEP)
}

/// The `number`th child, whose threads end in this way. For `kill` it says on a pipe of its own once all of them are where they
/// should be. If it ends before, its parent finds the end of the pipe, and doesn't kill it.
fn child(how: How, number: u64) {
    let ready = if how == IsKilled { pipe() } else { [0; 2] };
    let child = fork();
    if child != 0 {
        if how == IsKilled {
            must(call(CLOSE, [ready[1]]));
            let byte = 0u8;
            if must(call(READ, [ready[0], &raw const byte as u64, 1])) == 1 {
                must(call(KILL, [child, SIGKILL]));
            }
            must(call(CLOSE, [ready[0]]));
        }
        return;
    }
    if how == IsKilled {
        must(call(CLOSE, [ready[0]]));
    }
    STACKS.store(stacks(ITS_STACKS), SeqCst);
    if how == Exits {
        (1..EACH).for_each(|which| new(which, goes));
        until(|| sleepers_at(&GO) == (EACH - 1) as i64);
        GO.store(1, SeqCst);
        call(
            FUTEX,
            [&raw const GO as u64, WAKE | PRIVATE, i32::MAX as u64],
        );
        leave(CODE)
    }
    SILENT.store(pipe()[0], SeqCst);
    new(1, computes);
    new(2, sleeps_for_an_hour);
    new(3, reads);
    until(|| COMPUTED.load(SeqCst) > 0 && sleepers_at(&ASLEEP) == 1 && READS.load(SeqCst) == 1);
    match how {
        ExitsTheGroup if number % 2 == 0 => {
            new(4, sleeps);
            then_one_more();
            exit(CODE)
        }
        ExitsTheGroup => {
            new(4, ends_the_group);
            sleep_at(&ASLEEP)
        }
        IsKilled => {
            new(4, makes);
            until(|| MADE.load(SeqCst) > 0);
            if call(WRITE, [ready[1], c"!".as_ptr() as u64, 1]) != 1 {
                exit(1)
            }
            sleep_at(&ASLEEP)
        }
        Becomes => {
            new(4, sleeps);
            then_one_more();
            becomes()
        }
        _ => {
            new(4, another_becomes);
            sleep_at(&ASLEEP)
        }
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, and then a null pointer.
    let args = unsafe {
        match *stack {
            2 => exit(CODE),
            3 => {}
            _ => exit(2),
        }
        [2, 3].map(|n| CStr::from_ptr(*stack.add(n) as *const _).to_bytes())
    };
    let [how, all] = args;
    let how = How::of(how);
    let digits = all.iter();
    let all = digits.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'));

    // The same for every way and number, before anything is counted.
    let stacks = stacks(AT_ONCE);
    if how.has_children() {
        let children = all / EACH;
        let one_ends = || {
            if end_of_any() == how.status() {
                WELL.fetch_add(EACH, SeqCst);
            }
        };
        for n in 0..children {
            if n >= AT_ONCE {
                one_ends()
            }
            child(how, n);
        }
        (0..children.min(AT_ONCE)).for_each(|_| one_ends());
    } else if how == Waits {
        waits()
    } else if how == Sleeps {
        all_sleep(stacks)
    } else {
        one_process(how, all, stacks);
    }
    say(b"threads that ended as they should: ", WELL.load(SeqCst));
    let dots = [b'.'; 1024];
    let mut left = FILL;
    while left > 0 {
        left -= must(call(WRITE, [2, dots.as_ptr() as u64, dots.len() as u64])) as usize;
    }
    exit(0)
}
