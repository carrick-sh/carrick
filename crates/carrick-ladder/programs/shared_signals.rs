//! What the programs about signals, threads and limits need beside `shared.rs`. The build puts it beside each program too, and
//! `mod shared_signals;` takes it in. It's a file of its own so that the other programs don't change with it.
#![allow(dead_code)]

use crate::shared::*;
use core::{
    cell::UnsafeCell,
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};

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

/// Gives up its turn and asks, again and again, until somebody else has done it. It gives up its turn at least once, so that nobody
/// needs luck to make this call. Under `refuses calls` the call waits for whoever listens there, and then a signal
/// ends it.
#[track_caller]
pub fn until(is_so: impl Fn() -> bool) {
    until_some(|| is_so().then_some(()))
}
/// The same, and what has come of it.
#[track_caller]
pub fn until_some<T>(ask: impl Fn() -> Option<T>) -> T {
    loop {
        must(retried(|| call(SCHED_YIELD, [])));
        if let Some(answer) = ask() {
            break answer;
        }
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
        // Until this has blocked it, it still comes.
        let before = block_too(self.signal);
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
        Pipe::ends().0
    }
    /// Both ends, for the threads of one process. None of them can go alone if something is wrong, so nobody waits in vain.
    #[track_caller]
    pub fn ends() -> (Reader, Writer) {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64]));
        let [reader, writer] = ends.map(u64::from);
        (Reader(reader), Writer(writer))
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
    pub fn new_thread(flags: u64, stack: u64, parent: u64, child: u64, tls: u64) -> i64;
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
pub const REALTIME: u64 = 0;
pub const MONOTONIC: u64 = 1;
/// What a clock shows, in nanoseconds.
#[track_caller]
pub fn time_by(clock: u64) -> i64 {
    const CLOCK_GETTIME: u64 = number(228, 113);
    let mut now = [0i64; 2];
    must(call(CLOCK_GETTIME, [clock, &raw mut now as u64]));
    now[0] * 1_000_000_000 + now[1]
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
        until(|| self.0.get() >= enough);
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
    must(call(PRLIMIT64, [0, what, 0, &raw mut both as u64]));
    both[0] = most;
    must(call(PRLIMIT64, [0, what, &raw const both as u64]));
}

/// This child stops, and as soon as it has, it goes on. Between two of these, it gets on for a millisecond.
#[track_caller]
pub fn stop_and_go(child: u64) {
    const WUNTRACED: u64 = 2;
    must(call(KILL, [child, SIGSTOP]));
    let mut status = 0u32;
    must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
    if status != (SIGSTOP as u32) << 8 | 0x7f {
        stop(b"  it hasn't stopped, but ", status.into())
    }
    must(call(KILL, [child, SIGCONT]));
    let millisecond = [0u64, 1_000_000];
    must(call(NANOSLEEP, [millisecond.as_ptr() as u64]));
}
impl Counts {
    /// How many handlers have run since the beginning, in this process and its children.
    pub fn so_far(self) -> usize {
        self.0.get()
    }
}

// epoll(7), for the programs that ask about it.
pub const EPOLL_CREATE1: u64 = number(291, 20);
pub const EPOLL_CTL: u64 = number(233, 21);
pub const EPOLL_PWAIT: u64 = number(281, 22);
pub const ADD: u64 = 1;
pub const DEL: u64 = 2;
pub const MOD: u64 = 3;
pub const EPOLLIN: u32 = 1;
pub const EPOLLPRI: u32 = 2;
pub const EPOLLOUT: u32 = 4;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLEXCLUSIVE: u32 = 1 << 28;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

/// `struct epoll_event`. On x86-64 there is no gap in it.
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy)]
pub struct Event {
    pub events: u32,
    pub data: u64,
}
/// What the program puts there before a call.
pub const OLD_EVENT: Event = Event {
    events: 0xa5a5_a5a5,
    data: 0xa5a5,
};
pub const AT_ONCE: u64 = 0;
pub const FOR_EVER: u64 = -1i64 as u64;

pub struct Epoll(pub u64);
impl Epoll {
    #[track_caller]
    pub fn new() -> Epoll {
        Epoll(must(call(EPOLL_CREATE1, [])))
    }
    pub fn control(&self, does: u64, descriptor: u64, events: u32, data: u64) -> i64 {
        let event = Event { events, data };
        call(
            EPOLL_CTL,
            [self.0, does, descriptor, &raw const event as u64],
        )
    }
    #[track_caller]
    pub fn add(&self, descriptor: u64, events: u32, data: u64) {
        must(self.control(ADD, descriptor, events, data));
    }
    #[track_caller]
    pub fn remove(&self, descriptor: u64) {
        must(self.control(DEL, descriptor, 0, 0));
    }
    pub fn wait_raw(&self, events: u64, count: u64, time: u64) -> i64 {
        call(EPOLL_PWAIT, [self.0, events, count, time])
    }
    /// How many there are, and then each of them. The page doesn't say in which order they come, so they are sorted by their data.
    pub fn say(&self, words: &[u8], count: usize, time: u64) {
        let mut events = [OLD_EVENT; 8];
        let answer = self.wait_raw(events.as_mut_ptr() as u64, count as u64, time);
        say(words, answer);
        let (come, rest) = events.split_at_mut(answer.max(0) as usize);
        come.sort_unstable_by_key(|event| event.data);
        for event in come {
            say(b"      for ", { event.data } as i64);
            say(b"        events ", { event.events }.into());
        }
        if rest.iter().any(|event| { event.data } != { OLD_EVENT.data } || { event.events } != { OLD_EVENT.events }) {
            title(b"      and there is something behind them");
        }
    }
    #[track_caller]
    pub fn close(self) {
        must(call(CLOSE, [self.0]));
    }
}

pub const EINTR: i64 = -4;
/// A handler may end a call. Then it's made again.
pub fn retried(mut ask: impl FnMut() -> i64) -> i64 {
    loop {
        let answer = ask();
        if answer != EINTR {
            break answer;
        }
    }
}
/// Blocks this one too, and says what was blocked before. The signal may come meanwhile. Under `refuses calls` the call waits for whoever
/// listens there, and then a signal ends it.
#[track_caller]
fn block_too(signal: u64) -> u64 {
    let (its, mut before) = (only(signal), 0u64);
    let [its, place] = [&raw const its as u64, &raw mut before as u64];
    must(retried(|| {
        call(RT_SIGPROCMASK, [BLOCK, its, place, SET_LEN])
    }));
    before
}

/// A child does this. It has no children itself, whatever this program has, so that a wait for any child asks about its own.
#[track_caller]
pub fn without_children(does: fn()) {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    ended(child, 0)
}

pub const CLONE_VFORK: u64 = 0x4000;
pub const CLONE_SETTLS: u64 = 0x8_0000;
/// What this thread has in its thread register: which one that is depends on the CPU.
#[track_caller]
pub fn tls() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        const ARCH_PRCTL: u64 = 158;
        const ARCH_GET_FS: u64 = 0x1003;
        let mut fs = 0u64;
        must(call(ARCH_PRCTL, [ARCH_GET_FS, &raw mut fs as u64]));
        fs
    }
    #[cfg(target_arch = "aarch64")]
    {
        let tls;
        // SAFETY: that only reads the register.
        unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) tls) };
        tls
    }
}

/// `clone`, `execve` and the end of a process beside threads that are in a call. A futex says how many sleep at it. About the other
/// calls nobody can ask that. So whoever is about to make one says so, and has some time to get there. **What Linux answers is the
/// same if it is late,** and only a wrong kernel may then go unnoticed.
#[track_caller]
pub fn a_moment() {
    let end = time_by(MONOTONIC) + 2_000_000;
    until(|| time_by(MONOTONIC) >= end);
}
const F_SETPIPE_SZ: u64 = 1031;
/// Threads that wait for what never comes, each in another call, and one that computes. If one comes back, its process ends with 98.
pub struct Sleepers {
    pub threads: [Thread; Sleepers::ALL],
    /// The one that a thread waits for. It ends when this process does, or runs another program.
    pub child: u64,
}
static ABOUT_TO_SLEEP: AtomicUsize = AtomicUsize::new(0);
static NEVER_WOKEN: AtomicU32 = AtomicU32::new(0);
impl Sleepers {
    pub const ALL: usize = 6;
    /// All are there when this comes back. If they take turns, nobody computes for long or looks at a clock, and one CPU needs no slices.
    #[track_caller]
    pub fn begin(take_turns: bool) -> Sleepers {
        /// For a sleeper: its call has come back.
        fn back(answer: i64) -> ! {
            say(
                b"  nobody has woken this thread, and its call has answered ",
                answer,
            );
            exit(98)
        }
        fn is_ready() {
            ABOUT_TO_SLEEP.fetch_add(1, Ordering::SeqCst);
        }
        extern "C" fn sleeps_on_a_number(_: u64) {
            is_ready();
            back(call(FUTEX, [&raw const NEVER_WOKEN as u64, 128]))
        }
        extern "C" fn reads(from: u64) {
            is_ready();
            back(call(READ, [from, &mut 0u64 as *mut u64 as u64, 8]))
        }
        extern "C" fn writes(to: u64) {
            static ROOM: Memory<PAGE> = Memory([0; PAGE]);
            let at = &raw const ROOM as u64;
            must(call(WRITE, [to, at, PAGE as u64]));
            is_ready();
            back(call(WRITE, [to, at, 1]))
        }
        extern "C" fn waits_for(child: u64) {
            is_ready();
            back(call(WAIT4, [child]))
        }
        extern "C" fn sleeps(_: u64) {
            is_ready();
            back(call(NANOSLEEP, [[1000u64, 0].as_ptr() as u64]))
        }
        extern "C" fn computes(take_turns: u64) {
            is_ready();
            loop {
                if take_turns != 0 {
                    must(call(SCHED_YIELD, []));
                }
            }
        }
        ABOUT_TO_SLEEP.store(0, Ordering::SeqCst);
        let mut ends = [[0u32; 2]; 3];
        for pipe in &mut ends {
            must(call(PIPE2, [pipe.as_mut_ptr() as u64, O_CLOEXEC]));
        }
        let [stays, silent, full] = ends.map(|pipe| pipe.map(u64::from));
        let child = fork();
        if child == 0 {
            // Its parent has the other end alone, so this comes back when that one has gone.
            must(call(CLOSE, [stays[1]]));
            must(call(READ, [stays[0], &mut 0u64 as *mut u64 as u64, 8]));
            exit(0)
        }
        must(call(FCNTL, [full[1], F_SETPIPE_SZ, PAGE as u64]));
        let threads = [
            Thread::new(sleeps_on_a_number, 0),
            Thread::new(reads, silent[0]),
            Thread::new(writes, full[1]),
            Thread::new(waits_for, child),
            Thread::new(sleeps, 0),
            Thread::new(computes, take_turns.into()),
        ];
        let are_ready = || ABOUT_TO_SLEEP.load(Ordering::SeqCst) == Sleepers::ALL;
        until(|| are_ready() && Sleepers::on_the_number() == 1);
        if !take_turns {
            a_moment()
        }
        Sleepers { threads, child }
    }
    /// How many of them sleep at the futex: 1, as long as they live.
    #[track_caller]
    pub fn on_the_number() -> u64 {
        const REQUEUE_PRIVATE: u64 = 3 | 128;
        let at = &raw const NEVER_WOKEN as u64;
        must(call(FUTEX, [at, REQUEUE_PRIVATE, 0, 1, at]))
    }
}
/// Only this thread ends: exit(2).
pub fn leave(code: u64) -> ! {
    call(EXIT, [code]);
    loop {}
}
/// For the first thread, which nobody else can wait for: a thread's place for its number, clone(2), CLONE_CHILD_CLEARTID.
pub const SET_TID_ADDRESS: u64 = number(218, 96);
/// This thread's place is here from now on. The kernel writes a 0 there when it has gone, if others have the same memory still.
#[track_caller]
pub fn leaves_a_mark(here: &'static AtomicU32) {
    here.store(1, Ordering::SeqCst);
    must(call(SET_TID_ADDRESS, [&raw const *here as u64]));
}
/// wait(2)
pub const WNOHANG: u64 = 1;
/// What a wait for this child says that doesn't wait: 0 if it hasn't ended.
pub fn not_yet(child: u64) -> i64 {
    call(WAIT4, [child, 0, WNOHANG])
}
/// Waits until this thread of this process has gone, by its number. For one that has no place, or whose place is what is asked about.
#[track_caller]
pub fn has_left(thread: u64) {
    const ESRCH: i64 = -3;
    let me = must(call(GETPID, []));
    until(|| match call(TGKILL, [me, thread, 0]) {
        ESRCH => true,
        answer => must(answer) != 0,
    });
}
/// A process and its child, which tell each other how far they are. If one of them has gone, the other one stops, and doesn't wait for
/// ever.
pub struct Talk {
    pub from: Reader,
    pub to: Writer,
}
impl Talk {
    /// A child that does this, and its number.
    #[track_caller]
    pub fn with(child: impl FnOnce(&Talk)) -> (u64, Talk) {
        let (from_child, to_parent) = Pipe::ends();
        let (from_parent, to_child) = Pipe::ends();
        let id = fork();
        if id == 0 {
            from_child.close();
            to_child.close();
            let (from, to) = (from_parent, to_parent);
            child(&Talk { from, to });
            exit(0)
        }
        from_parent.close();
        to_parent.close();
        let (from, to) = (from_child, to_child);
        (id, Talk { from, to })
    }
    /// The other one may go on.
    #[track_caller]
    pub fn say(&self) {
        self.to.give(1)
    }
    /// Waits until the other one says so.
    #[track_caller]
    pub fn hear(&self) {
        self.from.take();
    }
    #[track_caller]
    pub fn close(self) {
        self.from.close();
        self.to.close();
    }
}
impl CloneArgs {
    /// The same as [`does`](CloneArgs::does), and its stack ends so many bytes lower, up to 16.
    pub fn does_lower(mut self, less: u64, does: extern "C" fn(u64), with: u64) -> i64 {
        let lower = a_lower_stack_for(less, does, with);
        self.stack_size = STACK as u64 - 64;
        self.stack = lower - self.stack_size;
        // SAFETY: it has a stack of its own, and never returns.
        unsafe { new_thread_3(&raw const self as u64, size_of::<CloneArgs>() as u64) }
    }
}
/// Its end. Up to 16 bytes lower than that of others.
fn a_lower_stack_for(less: u64, does: extern "C" fn(u64), with: u64) -> u64 {
    let top = a_stack_for(does, with);
    let lower = top - less;
    // SAFETY: the stack is there, and nobody runs on it yet. These two are what a new one takes from it. What the second one points to
    // is 16 bytes higher, so it stays.
    unsafe { (lower as *mut [u64; 2]).write((top as *const [u64; 2]).read()) };
    lower
}
/// The same as [`clone_does`] without a place for anything, and its stack ends so many bytes lower, up to 16.
pub fn clone_does_lower(flags: u64, less: u64, does: extern "C" fn(u64), with: u64) -> i64 {
    // SAFETY: it has a stack of its own, and never returns.
    unsafe { new_thread(flags, a_lower_stack_for(less, does, with), 0, 0, 0) }
}
