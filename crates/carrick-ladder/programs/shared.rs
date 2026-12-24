//! What the programs from the manual pages need beside their questions. `programs::build` puts this file beside each program, and
//! `mod shared;` takes it in. Nobody needs all of it.
//!
//! **A program always ends, and it says what was wrong,** whatever a kernel answers. So what a question is about is printed as it
//! came, also if it's an error. A call that the program can't do without goes through [`must`]. And a process that waits for
//! another one hears if that is gone, because each side of a [`Pipe`] closes the end that it doesn't use.
#![allow(dead_code)]

use core::{
    arch::asm,
    ffi::CStr,
    panic::{Location, PanicInfo},
};

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let line = info.location().map_or(0, |at| at.line().into());
    say(b"this program is wrong in line ", line);
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {begin}",
    begin = sym begin,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {begin}",
    begin = sym begin,
);
/// How somebody has started this program.
pub struct Start {
    /// The path that it was started by.
    pub path: &'static CStr,
    /// Which of its questions it asks: its argument, or nothing if it has none.
    pub part: &'static [u8],
}
/// The kernel leaves the number of the arguments on the stack, and then their addresses.
extern "C" fn begin(stack: *const u64) -> ! {
    // SAFETY: each address leads to a text with a zero at its end, and none of that ever goes away.
    let argument = |which: usize| unsafe { CStr::from_ptr(*stack.add(1 + which) as *const _) };
    // SAFETY: it's always there.
    let count = unsafe { *stack };
    crate::main(Start {
        path: argument(0),
        part: if count == 2 {
            argument(1).to_bytes()
        } else {
            b""
        },
    });
    exit(0)
}
/// For an argument that nobody knows.
pub fn no_such_part() -> ! {
    title(b"this program has no such part");
    exit(2)
}

/// The number of each call on x86-64 and on arm64, as the `libc` crate has them.
const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
pub const READ: u64 = number(0, 63);
pub const WRITE: u64 = number(1, 64);
pub const CLOSE: u64 = number(3, 57);
pub const FSTAT: u64 = number(5, 80);
pub const MMAP: u64 = number(9, 222);
pub const MPROTECT: u64 = number(10, 226);
pub const RT_SIGACTION: u64 = number(13, 134);
pub const SCHED_YIELD: u64 = number(24, 124);
pub const DUP: u64 = number(32, 23);
pub const GETPID: u64 = number(39, 172);
pub const CLONE: u64 = number(56, 220);
pub const WAIT4: u64 = number(61, 260);
pub const CHDIR: u64 = number(80, 49);
pub const SYSINFO: u64 = number(99, 179);
pub const SETPGID: u64 = number(109, 154);
pub const GETPPID: u64 = number(110, 173);
pub const PRCTL: u64 = number(157, 167);
pub const GETTID: u64 = number(186, 178);
pub const EXIT_GROUP: u64 = number(231, 94);
pub const WAITID: u64 = number(247, 95);
pub const OPENAT: u64 = number(257, 56);
pub const NEWFSTATAT: u64 = number(262, 79);
pub const SET_ROBUST_LIST: u64 = number(273, 99);
pub const GET_ROBUST_LIST: u64 = number(274, 100);
pub const PIPE2: u64 = number(293, 59);
pub const PRLIMIT64: u64 = number(302, 261);
pub const GETRANDOM: u64 = number(318, 278);

/// What isn't given is 0.
pub fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller gives it memory of its own, or an address that is wrong on purpose.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), in("r9") arg(5), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller gives it memory of its own, or an address that is wrong on purpose.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4), in("x5") arg(5))
    }
    answer
}
pub fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// The program can't go on. It says in which of its lines that was, and why.
#[track_caller]
fn stop(why: &[u8], answer: i64) -> ! {
    say(
        b"this program can't go on. It has come to line ",
        Location::caller().line().into(),
    );
    say(why, answer);
    exit(1)
}
/// The answer of a call that the program can't do without.
#[track_caller]
pub fn must(answer: i64) -> u64 {
    if answer < 0 {
        stop(b"  a call that it needs has answered ", answer)
    }
    answer as u64
}

/// The longest line, with its newline.
const LINE: usize = 128;
/// All in one `write`, so that nobody else's line gets into it. If it can't be written, there is nobody to tell.
fn write(line: &[u8]) {
    let len = line.len() as u64;
    if call(WRITE, [1, line.as_ptr() as u64, len]) != len as i64 {
        exit(1)
    }
}
/// The words and a newline, for the lines below it.
pub fn title(words: &[u8]) {
    let mut line = [b'\n'; LINE];
    line[..words.len()].copy_from_slice(words);
    write(&line[..words.len() + 1])
}
/// The words, a number and a newline.
pub fn say(words: &[u8], number: i64) {
    let mut line = [0; LINE];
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
    at -= words.len();
    line[at..][..words.len()].copy_from_slice(words);
    write(&line[at..])
}
/// 1 if a call has answered this number, and 0 if that was another one. If it was an error, that one.
pub fn is(answer: i64, number: u64) -> i64 {
    if answer < 0 {
        answer
    } else {
        (answer as u64 == number).into()
    }
}

pub const PAGE: usize = 4096;
/// Nothing is ever mapped here.
pub const NOWHERE: u64 = 8;
/// No program can have anything here, whatever its CPU makes of the top bits. It isn't one of the last addresses of all, because
/// Linux 6.12 takes those for errors of its own.
pub const KERNELS: u64 = 0xffff_ffff_fff0_0000;
/// More than any process number can be: proc_sys_kernel(5), `pid_max`.
pub const NOBODY: u64 = 1 << 22;
/// In the upper half of an argument of which only the lower half counts.
pub const HIGH: u64 = 1 << 32;
/// What a byte is before the kernel writes to it.
pub const OLD: u8 = 0xa5;
/// All of it is as old, and nobody may write there.
pub static READ_ONLY: [u8; 256] = [OLD; 256];
/// How many bytes somebody has written.
pub fn changed(bytes: &[u8]) -> i64 {
    bytes.iter().filter(|byte| **byte != OLD).count() as i64
}
/// The same for [`READ_ONLY`].
pub fn changed_where_one_may_only_read() -> i64 {
    changed(core::hint::black_box(&READ_ONLY))
}
/// `repr`, so that it ends with a page. If it's all that a program has in its `.bss`, there is a hole behind it.
#[repr(C, align(4096))]
pub struct Memory<const LEN: usize>(pub [u8; LEN]);

/// The signal of a child that ends.
pub const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
#[track_caller]
pub fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// Waits for this child, and says how it has ended: wait(2) has the bits.
#[track_caller]
pub fn end_of(child: u64) -> u32 {
    let mut status = 0u32;
    let answer = call(WAIT4, [child, &raw mut status as u64]);
    if must(answer) != child {
        stop(b"  a wait for one child has told another one: ", answer)
    }
    status
}
/// It ends with this code, or this program can't go on.
#[track_caller]
pub fn ended(child: u64, code: u32) {
    let status = end_of(child);
    if status != code << 8 {
        stop(b"  a child has ended with the status ", status.into())
    }
}

/// Carries one number at a time from one process to another. After a `fork` both processes have a copy of it, and each takes the
/// end that it needs. That closes the other one.
#[derive(Clone, Copy)]
pub struct Pipe {
    out: u64,
    into: u64,
}
impl Pipe {
    #[track_caller]
    pub fn new() -> Pipe {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64]));
        let [out, into] = ends.map(u64::from);
        Pipe { out, into }
    }
    #[track_caller]
    pub fn reader(self) -> Reader {
        must(call(CLOSE, [self.into]));
        Reader(self.out)
    }
    #[track_caller]
    pub fn writer(self) -> Writer {
        must(call(CLOSE, [self.out]));
        Writer(self.into)
    }
    /// For a process that has no use for it.
    #[track_caller]
    pub fn close(self) {
        self.reader().close()
    }
}
pub struct Reader(u64);
impl Reader {
    /// What `read` has answered, and the number.
    fn read(&self) -> (i64, i64) {
        let mut number = 0i64;
        let answer = call(READ, [self.0, &raw mut number as u64, 8]);
        (answer, number)
    }
    /// Waits until there is a number. If nobody is left who could give one, this program can't go on.
    #[track_caller]
    pub fn take(&self) -> i64 {
        match self.read() {
            (8, number) => number,
            (answer, _) => stop(b"  nobody gives it a number. `read` said ", answer),
        }
    }
    /// Waits until somebody gives a number, or nobody is left who could.
    #[track_caller]
    pub fn wait(&self) {
        must(self.read().0);
    }
    #[track_caller]
    pub fn close(self) {
        must(call(CLOSE, [self.0]));
    }
}
pub struct Writer(u64);
impl Writer {
    #[track_caller]
    pub fn give(&self, number: i64) {
        let answer = call(WRITE, [self.0, &raw const number as u64, 8]);
        if answer != 8 {
            stop(b"  nobody takes its number. `write` said ", answer)
        }
    }
    #[track_caller]
    pub fn close(self) {
        must(call(CLOSE, [self.0]));
    }
}

use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};

pub const MUNMAP: u64 = number(11, 215);
pub const MREMAP: u64 = number(25, 216);

pub const RT_SIGPROCMASK: u64 = number(14, 135);
pub const RT_SIGRETURN: u64 = number(15, 139);
pub const KILL: u64 = number(62, 129);
pub const RT_SIGPENDING: u64 = number(127, 136);
pub const SIGALTSTACK: u64 = number(131, 132);
pub const TKILL: u64 = number(200, 130);
pub const TGKILL: u64 = number(234, 131);
pub const GETUID: u64 = number(102, 174);

/// Signals that mean nothing but what programs make of them.
pub const SIGUSR1: u64 = 10;
pub const SIGUSR2: u64 = 12;
pub const SIGKILL: u64 = 9;
pub const SIGSEGV: u64 = 11;
pub const SIGTERM: u64 = 15;
pub const SIGCONT: u64 = 18;
pub const SIGSTOP: u64 = 19;
/// Nobody hears of it who hasn't asked for it.
pub const SIGURG: u64 = 23;
/// The first real-time signal of the kernel, and the last. (A libc keeps some of them for itself.)
pub const FIRST_REAL_TIME: u64 = 32;
pub const LAST_SIGNAL: u64 = 64;

pub const DEFAULT: u64 = 0;
pub const IGNORE: u64 = 1;
pub const SA_SIGINFO: u64 = 4;
pub const SA_RESTORER: u64 = 0x0400_0000;

pub const BLOCK: u64 = 0;
pub const UNBLOCK: u64 = 1;
pub const SET: u64 = 2;
/// How long a set of signals is for the kernel, in bytes.
pub const SET_LEN: u64 = 8;
pub const NONE_AT_ALL: u64 = 0;
pub const EVERY_ONE: u64 = u64::MAX;

/// The set with this signal alone.
pub const fn only(signal: u64) -> u64 {
    1 << (signal - 1)
}
/// The set that is blocked now.
#[track_caller]
pub fn blocked() -> u64 {
    let mut set = 0u64;
    must(call(
        RT_SIGPROCMASK,
        [BLOCK, 0, &raw mut set as u64, SET_LEN],
    ));
    set
}
/// From now on these are blocked, and no others.
#[track_caller]
pub fn block_only(set: u64) {
    must(call(
        RT_SIGPROCMASK,
        [SET, &raw const set as u64, 0, SET_LEN],
    ));
}
/// How many signals are in a set, and then which. If those are most of them, which are not.
pub fn say_set(words: &[u8], set: u64) {
    say(words, set.count_ones().into());
    let (which, those) = if set.count_ones() > 32 {
        (&b"      without "[..], !set)
    } else {
        (&b"      "[..], set)
    };
    for signal in 1..=LAST_SIGNAL {
        if those & only(signal) != 0 {
            say(which, signal as i64);
        }
    }
}

/// What a signal does, as the kernel takes it. A libc has another order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct Action {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}
impl Action {
    /// For the kernel to write to.
    pub const UNKNOWN: Action = Action {
        handler: 0xa5a5,
        flags: 0xa5a5,
        restorer: 0xa5a5,
        mask: 0xa5a5,
    };
    pub const fn plain(handler: u64) -> Action {
        Action {
            handler,
            flags: 0,
            restorer: 0,
            mask: 0,
        }
    }
    /// [`hear`] is its handler. While it runs, no other signal comes, so that it hears of them one after the other.
    pub fn heard(flags: u64) -> Action {
        Action {
            handler: hear as *const () as u64,
            flags: flags | SA_SIGINFO | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: EVERY_ONE,
        }
    }
    #[track_caller]
    pub fn set(&self, signal: u64) {
        let at = &raw const *self as u64;
        must(call(RT_SIGACTION, [signal, at, 0, SET_LEN]));
    }
}
unsafe extern "C" {
    /// Where a handler returns to. It asks the kernel to go on with what the signal has interrupted.
    pub fn back();
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl back", "back:", "mov eax, 15", "syscall", "ud2");
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".globl back", "back:", "mov x8, #139", "svc #0", "brk #1");

/// What the kernel tells about a signal: sigaction(2), `siginfo_t`. The names are those for a signal that somebody has sent.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Info {
    pub signal: i32,
    pub error: i32,
    pub code: i32,
    pub gap: i32,
    pub pid: i32,
    pub uid: u32,
    pub value: u64,
    pub rest: [u64; 12],
}
impl Info {
    pub const EMPTY: Info = Info {
        signal: 0,
        error: 0,
        code: 0,
        gap: 0,
        pid: 0,
        uid: 0,
        value: 0,
        rest: [0; 12],
    };
    /// Whoever has sent it is `pid`, and has this program's user.
    pub fn say(&self, pid: u64) {
        say(b"    signal ", self.signal.into());
        say(b"      errno ", self.error.into());
        say(b"      code ", self.code.into());
        say(
            b"      from whom it should be ",
            (self.pid as u64 == pid).into(),
        );
        let user = must(call(GETUID, []));
        say(
            b"      from the right user ",
            (u64::from(self.uid) == user).into(),
        );
    }
}

/// What handlers have heard. Each process has its own.
pub struct Heard {
    count: AtomicUsize,
    /// No more than that is kept.
    each: [UnsafeCell<(Info, u64)>; 16],
}
// SAFETY: no two threads use it at a time, and a handler that comes in between writes only to an entry that nobody else has yet.
unsafe impl Sync for Heard {}
static HEARD: Heard = Heard {
    count: AtomicUsize::new(0),
    each: [const { UnsafeCell::new((Info::EMPTY, 0)) }; 16],
};
/// The handler. It keeps what it hears, with the set that is blocked while it runs.
pub extern "C" fn hear(_: i32, info: *const Info, _: u64) {
    let which = HEARD.count.load(Ordering::Relaxed);
    if let Some(place) = HEARD.each.get(which) {
        // SAFETY: the kernel has given it a whole one, and nobody else has this entry.
        unsafe { *place.get() = (*info, blocked()) }
    }
    HEARD.count.store(which + 1, Ordering::Relaxed);
}
/// How many signals handlers have heard since the last time that somebody asked for them.
pub fn how_many() -> i64 {
    HEARD.count.load(Ordering::Relaxed) as i64
}
/// Takes what handlers have heard, one after the other as it came, with the set that was blocked at the time.
pub fn heard(mut each: impl FnMut(&Info, u64)) {
    let count = how_many() as usize;
    if count > HEARD.each.len() {
        stop(b"  more signals than it can keep: ", count as i64)
    }
    for place in &HEARD.each[..count] {
        // SAFETY: a handler has written it, and no handler writes to it again before the count is 0.
        let (info, blocked) = unsafe { *place.get() };
        each(&info, blocked)
    }
    HEARD.count.store(0, Ordering::Relaxed);
}
/// Which signals have come to a handler, in this order.
pub fn say_heard(words: &[u8]) {
    say(words, how_many());
    heard(|info, _| say(b"      ", info.signal.into()));
}

pub const EXECVE: u64 = number(59, 221);
/// Runs this program again, in this process, with this argument. Nobody comes back.
#[track_caller]
pub fn again(path: &CStr, part: &CStr) -> ! {
    let arguments = [path.as_ptr(), part.as_ptr(), core::ptr::null()];
    let environment = [core::ptr::null::<u8>()];
    let answer = call(
        EXECVE,
        [
            path.as_ptr() as u64,
            arguments.as_ptr() as u64,
            environment.as_ptr() as u64,
        ],
    );
    stop(b"  it can't run itself again: ", answer)
}

/// A number that a process has together with its children.
#[derive(Clone, Copy)]
pub struct Together(&'static AtomicUsize);
impl Together {
    #[track_caller]
    pub fn new() -> Together {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let at = must(call(MMAP, args));
        // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this number.
        Together(unsafe { &*(at as *const AtomicUsize) })
    }
    pub fn get(self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
    pub fn add(self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub const NANOSLEEP: u64 = number(35, 101);
/// A child that sends its parent a signal every millisecond, until its parent has had enough. So nobody has to know when a call has
/// begun to sleep: if a signal has come too early, the next one comes. In between, the parent gets on.
pub struct Caller {
    child: u64,
    signal: u64,
    enough: Together,
}
impl Caller {
    #[track_caller]
    pub fn new(signal: u64) -> Caller {
        let enough = Together::new();
        let parent = must(call(GETPID, []));
        let millisecond = [0u64, 1_000_000];
        let sleep = || must(call(NANOSLEEP, [millisecond.as_ptr() as u64]));
        // Without these two, the parent would sleep forever.
        must(call(KILL, [parent, 0]));
        sleep();
        let child = fork();
        if child == 0 {
            while enough.get() == 0 {
                must(call(KILL, [parent, signal]));
                sleep();
            }
            exit(0)
        }
        Caller {
            child,
            signal,
            enough,
        }
    }
    /// It may send one more until it has gone. That one is blocked, or it would end the wait for the child.
    #[track_caller]
    pub fn enough(self) {
        self.enough.add();
        let before = blocked();
        block_only(before | only(self.signal));
        ended(self.child, 0);
        block_only(before)
    }
}
/// A handler that does nothing. Its signal only ends a sleep.
pub extern "C" fn nothing(_: i32) {}
impl Pipe {
    /// For a `read` that waits forever: this process has the other end itself, and never writes.
    #[track_caller]
    pub fn silent() -> Reader {
        Reader(Pipe::new().out)
    }
}
impl Reader {
    /// For a call that is asked about the end of a pipe.
    pub fn descriptor(&self) -> u64 {
        self.0
    }
    /// What `read` answers for eight bytes.
    pub fn read_to(&self, number: &mut u64) -> i64 {
        call(READ, [self.0, &raw mut *number as u64, 8])
    }
}

pub const FUTEX: u64 = number(202, 98);
pub const EXIT: u64 = number(60, 93);
/// Another thread of this process. It has the same memory, files and handlers, and a stack of its own.
pub struct Thread {
    pub id: u64,
    /// The kernel puts a 0 here when it has gone: clone(2), CLONE_CHILD_CLEARTID.
    here: &'static AtomicU32,
}
/// A thread needs so much for its stack.
const STACK: usize = 4 * PAGE;
unsafe extern "C" {
    /// `clone`. Whoever is new takes its function and an argument for it from its stack.
    fn new_thread(flags: u64, stack: u64, parent: u64, child: u64, tls: u64) -> i64;
    /// `clone3`. The stack in its structure ends with the same two.
    fn new_thread_3(arguments: u64, len: u64) -> i64;
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl new_thread",
    "new_thread:",
    "mov r10, rcx",
    "mov eax, 56",
    "jmp 1f",
    ".globl new_thread_3",
    "new_thread_3:",
    "mov eax, 435",
    "1:",
    "syscall",
    "test rax, rax",
    "jz 2f",
    "ret",
    "2:",
    "pop rax",
    "pop rdi",
    "call rax",
    "ud2",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl new_thread",
    "new_thread:",
    "mov x9, x3",
    "mov x3, x4",
    "mov x4, x9",
    "mov x8, #220",
    "b 1f",
    ".globl new_thread_3",
    "new_thread_3:",
    "mov x8, #435",
    "1:",
    "svc #0",
    "cbz x0, 2f",
    "ret",
    "2:",
    "ldp x9, x0, [sp], #16",
    "blr x9",
    "brk #1",
);
/// A stack for somebody new who does this, and then ends alone. The answer is where it begins, which is its end. It is never given
/// back.
#[track_caller]
fn a_stack_for(does: extern "C" fn(u64), with: u64) -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    extern "C" fn first(what: *const [u64; 2]) {
        // SAFETY: that is what is put there below, and the function is a `does`.
        let (does, with) = unsafe {
            let [does, with] = *what;
            (core::mem::transmute::<u64, extern "C" fn(u64)>(does), with)
        };
        does(with);
        call(EXIT, []);
    }
    let len = STACK as u64;
    let args = [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let top = must(call(MMAP, args)) + len - 32;
    let what = [
        first as *const () as u64,
        top + 16,
        does as *const () as u64,
        with,
    ];
    // SAFETY: the memory is there, and nobody else has it.
    unsafe { (top as *mut [u64; 4]).write(what) };
    top
}
/// `clone`, for somebody who does this on a stack of its own, and then ends alone. The answer is what the call says.
pub fn clone_does(flags: u64, places: [u64; 3], does: extern "C" fn(u64), with: u64) -> i64 {
    let [parent, child, tls] = places;
    // SAFETY: it has a stack of its own, and never returns.
    unsafe { new_thread(flags, a_stack_for(does, with), parent, child, tls) }
}
/// The structure of `clone3`, with the names of the page.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}
impl CloneArgs {
    pub const FORK: CloneArgs = CloneArgs {
        flags: 0,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: SIGCHLD,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };
    /// `clone3`, for somebody who does this on a stack of its own, and then ends alone.
    pub fn does(mut self, does: extern "C" fn(u64), with: u64) -> i64 {
        let top = a_stack_for(does, with);
        self.stack_size = STACK as u64 - 32;
        self.stack = top - self.stack_size;
        // SAFETY: it has a stack of its own, and never returns.
        unsafe { new_thread_3(&raw const self as u64, size_of::<CloneArgs>() as u64) }
    }
}
pub const CLONE_VM: u64 = 0x100;
pub const CLONE_FS: u64 = 0x200;
pub const CLONE_FILES: u64 = 0x400;
pub const CLONE_SIGHAND: u64 = 0x800;
pub const CLONE_THREAD: u64 = 0x1_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x10_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
/// What makes a thread of the same process.
pub const A_THREAD: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
impl Thread {
    /// It does this, and then it ends.
    #[track_caller]
    pub fn new(does: extern "C" fn(u64), with: u64) -> Thread {
        // A place of its own, which nobody uses again.
        let here = Together::new();
        let number = &raw const *here.0 as u64;
        let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
        // Without this call, nobody could wait for the thread. Whether `join` makes it is luck: the thread may have gone.
        const WAKE: u64 = 1;
        must(call(FUTEX, [number, WAKE, 1]));
        let id = must(clone_does(flags, [number, number, 0], does, with));
        // SAFETY: the page stays there, it has room for this number, and everybody uses it as one.
        let here = unsafe { &*(number as *const AtomicU32) };
        Thread { id, here }
    }
    /// Waits until it has gone.
    #[track_caller]
    pub fn join(self) {
        const WAIT: u64 = 0;
        const EAGAIN: i64 = -11;
        loop {
            let id = self.here.load(Ordering::Acquire);
            if id == 0 {
                return;
            }
            // Another number is there meanwhile, or somebody has woken it.
            let answer = call(FUTEX, [&raw const *self.here as u64, WAIT, id.into()]);
            if answer != EAGAIN && answer != 0 {
                stop(b"  it can't wait for a thread: ", answer)
            }
        }
    }
}

impl Pipe {
    /// Both ends, for the threads of one process. None of them can go alone if something is wrong, so nobody waits in vain.
    pub fn ends(self) -> (Reader, Writer) {
        (Reader(self.out), Writer(self.into))
    }
}

/// Says what a call has answered. If that is an error, this program can't go on: somebody waits for what the call does.
#[track_caller]
pub fn say_must(words: &[u8], answer: i64) {
    say(words, answer);
    must(answer);
}

pub const RT_SIGTIMEDWAIT: u64 = number(128, 137);
pub const RT_SIGQUEUEINFO: u64 = number(129, 138);
pub const RT_SIGSUSPEND: u64 = number(130, 133);
/// Signals that have come, for this thread or its process, and that are blocked.
#[track_caller]
pub fn waiting() -> u64 {
    let mut set = 0u64;
    must(call(RT_SIGPENDING, [&raw mut set as u64, SET_LEN]));
    set
}
/// This process sends itself a signal.
#[track_caller]
pub fn send(signal: u64) {
    let me = must(call(GETPID, []));
    must(call(KILL, [me, signal]));
}
/// Sends a process a signal with this value, as sigqueue(3) does.
#[track_caller]
pub fn queue(process: u64, signal: u64, value: u64) -> i64 {
    const SI_QUEUE: i32 = -1;
    let info = Info {
        code: SI_QUEUE,
        pid: must(call(GETPID, [])) as i32,
        uid: must(call(GETUID, [])) as u32,
        value,
        ..Info::EMPTY
    };
    call(RT_SIGQUEUEINFO, [process, signal, &raw const info as u64])
}

pub const PPOLL: u64 = number(271, 73);
pub const FCNTL: u64 = number(72, 25);
/// Whether somebody could read there without waiting, as `poll` says it: 0 or its bits.
#[track_caller]
pub fn poll(descriptor: u64) -> i64 {
    const POLLIN: u64 = 1;
    // `struct pollfd`: the descriptor, and in the upper half what one asks for. The answer is in the upper quarter.
    let mut one = descriptor & 0xffff_ffff | POLLIN << 32;
    let at_once = [0u64; 2];
    must(call(
        PPOLL,
        [&raw mut one as u64, 1, at_once.as_ptr() as u64],
    ));
    (one >> 48) as i64
}
pub const SIGNALFD4: u64 = number(289, 74);
pub const O_NONBLOCK: u64 = 0x800;
pub const O_CLOEXEC: u64 = 0x8_0000;

/// For a call that arm64 doesn't have. Whoever is on x86-64 goes on.
pub fn only_on_x86() {
    if !cfg!(target_arch = "x86_64") {
        title(b"this CPU's Linux has no such call");
        exit(0)
    }
}
impl Writer {
    /// For a call that is asked about the end of a pipe.
    pub fn descriptor(&self) -> u64 {
        self.0
    }
}

/// Counts what a handler hears, for this process and its children.
#[derive(Clone, Copy)]
pub struct Counts(Together);
static COUNTS: AtomicUsize = AtomicUsize::new(0);
impl Counts {
    #[track_caller]
    pub fn new() -> Counts {
        let counts = Together::new();
        COUNTS.store(&raw const *counts.0 as usize, Ordering::SeqCst);
        Counts(counts)
    }
    /// The handler that counts.
    pub fn action(self, flags: u64) -> Action {
        extern "C" fn count(_: i32) {
            // SAFETY: `new` has put it there, and its page never goes away.
            unsafe { &*(COUNTS.load(Ordering::SeqCst) as *const AtomicUsize) }
                .fetch_add(1, Ordering::SeqCst);
        }
        Action {
            handler: count as *const () as u64,
            flags: flags | SA_RESTORER,
            ..Action::heard(0)
        }
    }
    /// Comes back when the handler has run so often since now.
    #[track_caller]
    pub fn wait_for_more(self, more: usize) {
        let enough = self.0.get() + more;
        while self.0.get() < enough {
            must(call(SCHED_YIELD, []));
        }
    }
}

/// getrlimit(2): no descriptor may get this number, or a higher one. Those that are there stay.
pub const RLIMIT_NOFILE: u64 = 7;
/// So many signals of this user may wait, if something is told with them.
pub const RLIMIT_SIGPENDING: u64 = 11;
/// This process and its children may have no more than that. The most that one may ask for stays as it is.
#[track_caller]
pub fn limit(what: u64, most: u64) {
    let mut both = [0u64; 2];
    let at = &raw mut both as u64;
    must(call(PRLIMIT64, [0, what, 0, at]));
    both[0] = most;
    must(call(PRLIMIT64, [0, what, at]));
}
