#![no_std]
#![no_main]

//! What a handler does to a call that sleeps: signal(7), "Interruption of system calls and library functions by signal handlers", and
//! sigsuspend(2).
//!
//! - `cuts` asks what each call answers, with `SA_RESTART` and without, and what the handler finds in its frame meanwhile.
//! - `cuts pause` asks the same of `pause` and `poll`, which only x86-64 has.
//! - `cuts never` asks which calls no signal cuts short, however many come.
//! - `cuts masks` asks what is held back before a sleep, in its handlers and behind it.
//! - `cuts news` asks what a handler for SIGCHLD hears about the child, and which one if there are two.
//! - `cuts orphans` asks that about a child that leaves another one behind. It has to be process 1.
//! - `cuts last-signal` asks both again about a child whose last signal is another one than SIGCHLD. It has to be process 1 too.
//!
//! `cut_short` asks more calls, and looks into `/proc` for whether one sleeps. This one goes without, so it runs without `/proc` and without
//! a clock: whoever sends signals does so until one has found the program in the very instruction that makes the call.

use core::{
    mem::offset_of,
    sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering::SeqCst},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SA_RESTART: u64 = 0x1000_0000;
const READV: u64 = number(19, 65);
const WRITEV: u64 = number(20, 66);
const EINTR: i64 = -4;

/// `ucontext_t`, as far as anybody needs it here.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct Context {
    before: [u64; 18],
    /// What the call has answered, or its number if it's to be made once more.
    answer: u64,
    between: [u64; 2],
    pc: u64,
    behind: [u64; 15],
    mask: u64,
}
#[cfg(target_arch = "aarch64")]
#[repr(C)]
struct Context {
    before: [u64; 5],
    mask: u64,
    between: [u64; 17],
    /// The same, or the call's first argument.
    answer: u64,
    general: [u64; 31],
    pc: u64,
}
const _: () = {
    let [mask, answer, pc] = [
        offset_of!(Context, mask),
        offset_of!(Context, answer),
        offset_of!(Context, pc),
    ];
    if cfg!(target_arch = "x86_64") {
        assert!(mask == 296 && answer == 144 && pc == 168);
    } else {
        assert!(mask == 40 && answer == 184 && pc == 440);
    }
};
type Handler = extern "C" fn(i32, &Info, &Context);
fn hears(signal: u64, handler: Handler, flags: u64, mask: u64) {
    Action {
        handler: handler as *const () as u64,
        mask,
        ..Action::heard(flags)
    }
    .set(signal)
}

unsafe extern "C" {
    /// A call, with its six arguments there. Only here a signal cuts one short.
    fn makes(number: u64, arguments: *const u64) -> i64;
    /// The instruction that makes it.
    static the_call: u8;
    /// And the next one.
    static behind_it: u8;
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl makes, the_call, behind_it",
    "makes:",
    "mov rax, rdi",
    "mov r10, [rsi + 24]",
    "mov r8, [rsi + 32]",
    "mov r9, [rsi + 40]",
    "mov rdi, [rsi]",
    "mov rdx, [rsi + 16]",
    "mov rsi, [rsi + 8]",
    "the_call:",
    "syscall",
    "behind_it:",
    "ret",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl makes, the_call, behind_it",
    "makes:",
    "mov x8, x0",
    "mov x6, x1",
    "ldp x0, x1, [x6]",
    "ldp x2, x3, [x6, #16]",
    "ldp x4, x5, [x6, #32]",
    "the_call:",
    "svc #0",
    "behind_it:",
    "ret",
);

/// What the program and its children have together.
#[repr(C)]
struct Seen {
    /// So many handlers have begun.
    begun: AtomicUsize,
    /// So many of them have found the program in its call.
    cut: AtomicUsize,
    /// How the last of those has found it.
    how: AtomicUsize,
    /// 1 once the call has come back.
    is_back: AtomicUsize,
    /// Where the last handler has found the program.
    at: AtomicU64,
    /// So many handlers, one behind the other, have found it just there.
    stands: AtomicUsize,
    /// So many steps the program has made, if it counts them.
    steps: AtomicUsize,
}
impl Seen {
    /// It's to be made once more.
    const ONCE_MORE: usize = 1;
    /// It has answered EINTR already.
    const EINTR: usize = 2;

    #[track_caller]
    fn new() -> &'static Seen {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let at = must(call(MMAP, args)) as *mut Seen;
        SEEN.store(at, SeqCst);
        seen()
    }
    /// Sends SIGUSR1 to the program until it's enough. The next one comes once the handler of the last one runs, whether that has found the
    /// program in its call or before it or behind it.
    ///
    /// The program has to get on in between. On some CPUs the way back from a handler takes longer than all this. Then one more would always
    /// wait at its end, and the program would never come to its next instruction. So whenever a handler finds it where the last one has,
    /// this waits twice as long before the next one.
    #[track_caller]
    fn sends(&self, to: u64, enough: impl Fn() -> bool) {
        while !enough() {
            self.sends_one(to);
            for _ in 0..1u64 << self.stands.load(SeqCst).min(32) {
                core::hint::spin_loop()
            }
        }
    }
    #[track_caller]
    fn sends_one(&self, to: u64) {
        let before = self.begun.load(SeqCst);
        must(call(KILL, [to, SIGUSR1]));
        until(|| self.begun.load(SeqCst) != before)
    }
}
static SEEN: AtomicPtr<Seen> = AtomicPtr::new(core::ptr::null_mut());
fn seen() -> &'static Seen {
    // SAFETY: `Seen::new` has put it there, all 0, and its page never goes away.
    unsafe { &*SEEN.load(SeqCst) }
}
extern "C" fn cuts(_: i32, _: &Info, context: &Context) {
    let seen = seen();
    if context.pc == &raw const the_call as u64 {
        seen.how.store(Seen::ONCE_MORE, SeqCst);
        seen.cut.fetch_add(1, SeqCst);
    } else if context.pc == &raw const behind_it as u64 && context.answer as i64 == EINTR {
        seen.how.store(Seen::EINTR, SeqCst);
        seen.cut.fetch_add(1, SeqCst);
    }
    if seen.at.swap(context.pc, SeqCst) == context.pc {
        seen.stands.fetch_add(1, SeqCst);
    } else {
        seen.stands.store(0, SeqCst)
    }
    seen.begun.fetch_add(1, SeqCst);
}

/// What the calls wait for.
struct Things {
    /// Nothing is in there.
    empty: Pipe2,
    /// There is no room in there.
    full: Pipe2,
    /// The child ends when it finds something here.
    tells: Pipe2,
    child: u64,
}
/// Both ends, for this process and its children. All have both, so nobody hears of an end.
#[derive(Clone, Copy)]
struct Pipe2 {
    out: u64,
    into: u64,
}
/// So much goes into a pipe: pipe(7).
const ROOM: usize = 16 * PAGE;
static BYTES: Memory<ROOM> = Memory([b'x'; ROOM]);
static mut TAKEN: Memory<ROOM> = Memory([0; ROOM]);
impl Pipe2 {
    #[track_caller]
    fn new() -> Pipe2 {
        let (reader, writer) = Pipe::ends();
        Pipe2 {
            out: reader.descriptor(),
            into: writer.descriptor(),
        }
    }
    #[track_caller]
    fn gives(self) {
        let bytes = &raw const BYTES as u64;
        if must(call(WRITE, [self.into, bytes, 8])) != 8 {
            stop(b"  a pipe doesn't take 8 bytes: ", 0)
        }
    }
    /// At most so many bytes. It says how many.
    #[track_caller]
    fn takes(self, len: usize) -> u64 {
        must(call(READ, [self.out, &raw mut TAKEN as u64, len as u64]))
    }
    #[track_caller]
    fn close(self) {
        must(call(CLOSE, [self.out]));
        must(call(CLOSE, [self.into]));
    }
}
impl Things {
    #[track_caller]
    fn new() -> Things {
        let [empty, full, tells] = [(); 3].map(|_| Pipe2::new());
        let bytes = &raw const BYTES as u64;
        if must(call(WRITE, [full.into, bytes, ROOM as u64])) != ROOM as u64 {
            stop(b"  a pipe has less room than it says: ", 0)
        }
        let child = fork();
        if child == 0 {
            tells.takes(8);
            exit(0)
        }
        Things {
            empty,
            full,
            tells,
            child,
        }
    }
    /// The calls that sleep now have what they wait for.
    #[track_caller]
    fn come(&self) {
        self.empty.gives();
        self.full.takes(PAGE);
        self.tells.gives();
    }
    #[track_caller]
    fn close(self) {
        // Whoever has asked for the child may have it already.
        call(WAIT4, [self.child]);
        for pipe in [self.empty, self.full, self.tells] {
            pipe.close()
        }
    }
}

/// Makes this call, while a child sends SIGUSR1. Once ten have found the program in its call, what it waits for comes. If the call comes
/// back before, it has answered.
#[track_caller]
fn asks(nr: u64, arguments: [u64; 6], flags: u64, comes: impl FnOnce()) -> i64 {
    /// The first one may have come just before the call. The others haven't.
    const ENOUGH: usize = 10;
    let seen = Seen::new();
    hears(SIGUSR1, cuts, flags, NONE_AT_ALL);
    let me = must(call(GETPID, []));
    let sender = fork();
    if sender == 0 {
        seen.sends(me, || {
            seen.is_back.load(SeqCst) != 0 || seen.cut.load(SeqCst) >= ENOUGH
        });
        comes();
        exit(0)
    }
    // SAFETY: each caller gives it memory of its own.
    let answer = unsafe { makes(nr, arguments.as_ptr()) };
    seen.is_back.store(1, SeqCst);
    let mut status = 0u32;
    // One more may still come.
    let ended = retried(|| call(WAIT4, [sender, &raw mut status as u64]));
    if must(ended) != sender || status != 0 {
        stop(
            b"  whoever sends the signals has ended with ",
            status.into(),
        )
    }
    answer
}
fn says(words: &[u8], answer: i64) {
    say(words, answer);
    match seen().how.load(SeqCst) {
        Seen::ONCE_MORE => title(b"      in its frame, the call is to be made once more"),
        Seen::EINTR => title(b"      in its frame, the call has answered EINTR"),
        _ => title(b"      no handler has found it there"),
    }
}
const SORTS: [(&[u8], u64); 2] = [
    (b"  a handler ", 0),
    (b"  a handler with SA_RESTART ", SA_RESTART),
];

fn each_call() {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    let mut into = [0u64; 1];
    let from = [7u64; 1];
    let [into, from] = [&raw mut into as u64, &raw const from as u64];
    let pieces = [[into, 8], [from, 8]];
    let [to_read, to_write] = [&raw const pieces[0] as u64, &raw const pieces[1] as u64];
    let mut info = [OLD; 128];
    let news = &raw mut info as u64;
    let none = NONE_AT_ALL;
    let set = &raw const none as u64;
    let mut list = [0u64; 1];
    let list = &raw mut list as u64;
    type Arguments<'a> = &'a dyn Fn(&Things) -> [u64; 6];
    let calls: [(&[u8], u64, Arguments); 8] = [
        (b"read", READ, &|its| [its.empty.out, into, 8, 0, 0, 0]),
        (b"readv", READV, &|its| [its.empty.out, to_read, 1, 0, 0, 0]),
        (b"write", WRITE, &|its| [its.full.into, from, 8, 0, 0, 0]),
        (b"writev", WRITEV, &|its| {
            [its.full.into, to_write, 1, 0, 0, 0]
        }),
        (b"waitid", WAITID, &|its| {
            [P_PID, its.child, news, WEXITED, 0, 0]
        }),
        (b"rt_sigsuspend", RT_SIGSUSPEND, &|_| {
            [set, SET_LEN, 0, 0, 0, 0]
        }),
        (b"ppoll", PPOLL, &|its| {
            its.empty.asks_whether_there_is_something(list);
            [list, 1, 0, 0, 0, 0]
        }),
        // The last one, because its answer is a number that nobody knows before.
        (b"wait4", WAIT4, &|its| [its.child, 0, 0, 0, 0, 0]),
    ];
    for (words, nr, arguments) in calls {
        title(words);
        for (sort, flags) in SORTS {
            let things = Things::new();
            info_is_old(news);
            let answer = asks(nr, arguments(&things), flags, || things.come());
            let is_its_child = nr == WAIT4 && answer == things.child as i64;
            says(sort, if is_its_child { 1 } else { answer });
            if nr == WAITID {
                // SAFETY: it's this function's own, and nobody writes to it now.
                let info = unsafe { &*(news as *const [u8; 128]) };
                // What happened, a gap, and who it was: sigaction(2), `siginfo_t`.
                let (what, rest) = info.split_at(12);
                let (gap, rest) = rest.split_at(4);
                let (who, rest) = rest.split_at(12);
                let nobody = what.iter().chain(who).all(|byte| *byte == 0);
                say(b"      it tells of nobody ", nobody.into());
                let others = changed(gap) + changed(rest);
                say(b"      other bytes that it has written ", others);
            }
            if nr == PPOLL {
                say_found(list)
            }
            if answer == EINTR {
                // The sender has done it, or nobody has.
                things.come_if_nobody_has();
            }
            things.close();
        }
    }
}
fn info_is_old(at: u64) {
    // SAFETY: whoever has it only looks at it through this address.
    unsafe { (at as *mut [u8; 128]).write_volatile([OLD; 128]) }
}
impl Things {
    /// The child has to end. It doesn't matter if it hears that twice.
    fn come_if_nobody_has(&self) {
        self.tells.gives()
    }
}

/// `struct pollfd` is a word: the descriptor, what one asks, and in the upper quarter what the kernel has found.
const LISTS_FOUND: u32 = 48;
impl Pipe2 {
    /// Before the call, there is something at the answer's place that no call would find.
    fn asks_whether_there_is_something(self, list: u64) {
        const IN: u64 = 1;
        const UNKNOWN: u64 = 0xa5a5;
        let one = self.out | IN << 32 | UNKNOWN << LISTS_FOUND;
        // SAFETY: the caller has the word, and looks at it only through this address.
        unsafe { (list as *mut u64).write_volatile(one) }
    }
}
fn say_found(list: u64) {
    // SAFETY: as above.
    let one = unsafe { (list as *const u64).read_volatile() };
    say(b"      it has found ", (one >> LISTS_FOUND) as i64)
}

/// `pause` has no arguments and no set, and `poll` takes no set.
fn asks_the_old_ones() {
    const PAUSE: u64 = 34;
    const POLL: u64 = 7;
    const FOR_EVER: u64 = -1i64 as u64;
    title(b"pause");
    for (sort, flags) in SORTS {
        says(sort, asks(PAUSE, [0; 6], flags, || ()));
    }
    title(b"poll");
    let mut list = [0u64; 1];
    let list = &raw mut list as u64;
    for (sort, flags) in SORTS {
        let pipe = Pipe2::new();
        pipe.asks_whether_there_is_something(list);
        let arguments = [list, 1, FOR_EVER, 0, 0, 0];
        says(sort, asks(POLL, arguments, flags, || pipe.gives()));
        say_found(list);
        pipe.close()
    }
}

/// A `write` that is larger than its pipe. Somebody has taken a byte of it, so it's in the middle. Then the signals come.
fn a_part() {
    const LEN: u64 = 2 * ROOM as u64;
    static MANY: Memory<{ 2 * ROOM }> = Memory([b'y'; 2 * ROOM]);
    title(b"write, and a part has gone in");
    for (sort, flags) in SORTS {
        let seen = Seen::new();
        hears(SIGUSR1, cuts, flags, NONE_AT_ALL);
        let me = must(call(GETPID, []));
        let (pipe, count) = (Pipe::new(), Together::new());
        let reader = fork();
        if reader == 0 {
            let from = pipe.reader().0;
            let takes = |len: usize| must(call(READ, [from, &raw mut TAKEN as u64, len as u64]));
            let mut all = takes(1);
            seen.sends(me, || seen.is_back.load(SeqCst) != 0);
            // Until the other end is closed.
            loop {
                match takes(ROOM) {
                    0 => break,
                    some => all += some,
                }
            }
            // The page is shared, and it begins at 0.
            for _ in 0..all / PAGE as u64 {
                count.add()
            }
            exit(all % PAGE as u64)
        }
        let into = pipe.writer();
        let arguments = [into.0, &raw const MANY as u64, LEN, 0, 0, 0];
        // SAFETY: nobody writes to these bytes.
        let answer = unsafe { makes(WRITE, arguments.as_ptr()) };
        seen.is_back.store(1, SeqCst);
        must(retried(|| match call(CLOSE, [into.0]) {
            // It's closed all the same: close(2).
            EINTR => 0,
            answer => answer,
        }));
        let mut status = 0u32;
        must(retried(|| call(WAIT4, [reader, &raw mut status as u64])));
        say(sort, answer);
        let came = count.get() as i64 * PAGE as i64 + i64::from(status >> 8);
        say(b"      bytes that have come ", came);
    }
}

/// While a child sends one signal after the other, each of these calls is made so often. None of them may say EINTR.
fn never() {
    const ROUNDS: usize = 200;
    const GETDENTS64: u64 = number(217, 61);
    const LSEEK: u64 = number(8, 62);
    const AT_FDCWD: u64 = -100i64 as u64;
    const DIRECTORY: u64 = number(0o200_000, 0o40_000);
    const EISDIR: i64 = -21;
    let folder = must(call(OPENAT, [AT_FDCWD, c"/".as_ptr() as u64, DIRECTORY]));
    let entries = &raw mut TAKEN as u64;
    // All that it has, or an error. Linux may stop between two names when a signal comes, and the next call goes on there.
    let lists = || {
        let mut all = call(LSEEK, [folder, 0, 0]);
        while all >= 0 {
            match call(GETDENTS64, [folder, entries, ROOM as u64]) {
                0 => break,
                some if some < 0 => return some,
                some => all += some,
            }
        }
        all
    };
    let whole = lists();
    must(whole);
    let seen = Seen::new();
    hears(SIGUSR1, cuts, 0, NONE_AT_ALL);
    let me = must(call(GETPID, []));
    let sender = fork();
    if sender == 0 {
        // One in each round, and each time somewhere else in there.
        for n in 0u64.. {
            let round = seen.steps.load(SeqCst);
            for _ in 0..n % 64 * 32 {
                core::hint::spin_loop()
            }
            seen.sends_one(me);
            let is_back = || seen.is_back.load(SeqCst) != 0;
            until(|| is_back() || seen.steps.load(SeqCst) != round);
            if is_back() {
                break;
            }
        }
        exit(0)
    }
    title(b"signals come all the time, and their handler has no SA_RESTART");
    let each = |words: &[u8], does: &mut dyn FnMut() -> bool| {
        let first = seen.begun.load(SeqCst);
        let (mut rounds, mut wrong) = (0, 0);
        // As many handlers have to run meanwhile.
        while rounds < ROUNDS || seen.begun.load(SeqCst) - first < ROUNDS {
            rounds += 1;
            seen.steps.fetch_add(1, SeqCst);
            wrong += i64::from(!does());
            // With one CPU, whoever sends them needs a turn.
            must(call(SCHED_YIELD, []));
        }
        say(words, wrong);
    };
    each(b"  forks that have failed ", &mut || {
        let child = call(CLONE, [SIGCHLD]);
        if child == 0 {
            exit(0)
        }
        child > 0 && retried(|| call(WAIT4, [child as u64])) == child
    });
    each(
        b"  lists of a folder that say less than before ",
        &mut || lists() == whole,
    );
    each(b"  reads of a folder that don't say EISDIR ", &mut || {
        // At the end of a folder, some file systems have a place that is too large for `read`, and it's EINVAL.
        call(LSEEK, [folder, 0, 0]) == 0 && call(READ, [folder, entries, 8]) == EISDIR
    });
    seen.is_back.store(1, SeqCst);
    must(retried(|| call(WAIT4, [sender])));
}

/// What a handler has seen, for whoever says it afterwards.
struct Row {
    signal: AtomicU64,
    /// What is held back while it runs.
    meanwhile: AtomicU64,
    /// What its frame says.
    frame: AtomicU64,
}
static ROWS: [Row; 4] = [const {
    Row {
        signal: AtomicU64::new(0),
        meanwhile: AtomicU64::new(0),
        frame: AtomicU64::new(0),
    }
}; 4];
static COUNT: AtomicUsize = AtomicUsize::new(0);
extern "C" fn looks(signal: i32, _: &Info, context: &Context) {
    let row = &ROWS[COUNT.fetch_add(1, SeqCst)];
    row.meanwhile.store(blocked(), SeqCst);
    row.frame.store(context.mask, SeqCst);
    row.signal.store(signal as u64, SeqCst);
}
fn say_rows(answer: i64) {
    say(b"  it says ", answer);
    for row in &ROWS[..COUNT.swap(0, SeqCst)] {
        say(b"  a handler for ", row.signal.load(SeqCst) as i64);
        say_set(b"    held back meanwhile ", row.meanwhile.load(SeqCst));
        say_set(b"    its frame has ", row.frame.load(SeqCst));
    }
    say_set(b"  held back behind it ", blocked());
    say_set(b"  these wait ", waiting());
}
fn suspends(set: u64) -> i64 {
    call(RT_SIGSUSPEND, [&raw const set as u64, SET_LEN])
}
const SIGHUP: u64 = 1;
const SIGINT: u64 = 2;
/// `ppoll` has its set only for as long as it sleeps: poll(2). What is there wins over a signal, and that goes on waiting.
fn masks_of_ppoll() {
    let before = only(SIGHUP) | only(SIGUSR1) | only(SIGUSR2);
    let pipe = Pipe2::new();
    let polls = |set: u64| {
        let mut list = [0u64; 1];
        let list = &raw mut list as u64;
        pipe.asks_whether_there_is_something(list);
        let answer = call(PPOLL, [list, 1, 0, &raw const set as u64, SET_LEN]);
        say_rows(answer);
        say_found(list)
    };
    title(b"ppoll, and SIGUSR1 has come");
    send(SIGUSR1);
    polls(only(SIGINT));
    title(b"SIGUSR1 has come, and there is something to read");
    send(SIGUSR1);
    pipe.gives();
    polls(only(SIGINT));
    pipe.takes(8);
    title(b"SIGUSR1 is still there");
    polls(only(SIGINT));
    let me = must(call(GETPID, []));
    let sends = || {
        let child = fork();
        if child == 0 {
            must(call(KILL, [me, SIGUSR1]));
            pipe.gives();
            exit(0)
        }
        child
    };
    title(b"ppoll holds SIGUSR1 back too. A child sends that, and then something to read");
    let child = sends();
    polls(only(SIGINT) | only(SIGUSR1));
    ended(child, 0);
    pipe.takes(8);
    title(b"SIGUSR1 is still there");
    polls(only(SIGINT));
    title(b"the same child, but the program itself doesn't hold SIGUSR1 back");
    block_only(only(SIGHUP));
    let child = sends();
    polls(only(SIGINT) | only(SIGUSR1));
    ended(child, 0);
    pipe.close();
    block_only(before)
}
fn masks() {
    const SIGALRM: u64 = 14;
    const SA_ONSTACK: u64 = 0x0800_0000;
    let before = only(SIGHUP) | only(SIGUSR1) | only(SIGUSR2);
    hears(SIGUSR1, looks, 0, only(SIGTERM));
    hears(SIGUSR2, looks, 0, only(SIGALRM));
    block_only(before);
    title(b"rt_sigsuspend, and SIGUSR1 has come");
    send(SIGUSR1);
    say_rows(suspends(only(SIGINT)));
    title(b"SIGUSR1 and SIGUSR2 have come");
    send(SIGUSR1);
    send(SIGUSR2);
    say_rows(suspends(only(SIGINT)));
    title(b"the same, and each handler holds back both");
    hears(SIGUSR1, looks, 0, only(SIGTERM) | only(SIGUSR2));
    hears(SIGUSR2, looks, 0, only(SIGALRM) | only(SIGUSR1));
    send(SIGUSR1);
    send(SIGUSR2);
    say_rows(suspends(only(SIGINT)));
    title(b"SIGUSR2 has come, and the sleep holds that back too. A child sends SIGUSR1");
    send(SIGUSR2);
    let me = must(call(GETPID, []));
    let child = fork();
    if child == 0 {
        must(call(KILL, [me, SIGUSR1]));
        exit(0)
    }
    say_rows(suspends(only(SIGINT) | only(SIGUSR2)));
    ended(child, 0);
    suspends(!only(SIGUSR2));
    COUNT.store(0, SeqCst);
    masks_of_ppoll();
    title(b"SIGUSR1's handler has no room for a frame, and SIGSEGV has a handler");
    // `stack_t` for a stack where nobody may write.
    const ONLY_READ: u64 = 1;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const LEN: u64 = 1 << 16;
    let nobody_writes = must(call(
        MMAP,
        [0, LEN, ONLY_READ, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ));
    let stack = [nobody_writes, 0, LEN];
    must(call(SIGALTSTACK, [stack.as_ptr() as u64, 0]));
    hears(SIGSEGV, looks, 0, only(SIGTERM));
    hears(SIGUSR1, looks, SA_ONSTACK, only(SIGALRM));
    send(SIGUSR1);
    say_rows(suspends(only(SIGINT)));
}

/// What a handler for a child's end hears.
fn say_news(children: &[u64]) {
    say(b"  handlers that have run ", how_many());
    heard(|info, _| {
        say(b"    signal ", info.signal.into());
        say(b"      errno ", info.error.into());
        say(b"      code ", info.code.into());
        let which = children.iter().position(|child| *child == info.pid as u64);
        say(b"      child ", which.map_or(0, |at| at as i64 + 1));
        let user = must(call(GETUID, []));
        say(
            b"      from the right user ",
            (u64::from(info.uid) == user).into(),
        );
        say(b"      status ", i64::from(info.value as i32));
    });
}
/// It ends once it has, and stays there.
fn has_ended(child: u64) {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    const WALL: u64 = 1 << 30;
    must(call(WAITID, [P_PID, child, 0, WEXITED | WNOWAIT | WALL]));
}
fn child(signal: u64, does: impl FnOnce()) -> u64 {
    let child = must(call(CLONE, [signal]));
    if child == 0 {
        does();
        exit(7)
    }
    child
}
fn goes(child: u64) {
    const WALL: u64 = 1 << 30;
    must(call(WAIT4, [child, 0, WALL]));
}
fn hears_of(words: &[u8], signal: u64, does: impl FnOnce()) {
    title(words);
    block_only(only(signal));
    let one = child(signal, does);
    has_ended(one);
    block_only(NONE_AT_ALL);
    say_news(&[one]);
    goes(one);
}
fn news() {
    let clean = only(SIGCHLD);
    Action::heard(0).set(SIGCHLD);
    hears_of(b"a child ends with 7", SIGCHLD, || ());
    hears_of(b"SIGTERM ends it", SIGCHLD, || {
        Action::plain(DEFAULT).set(SIGTERM);
        send(SIGTERM)
    });
    title(b"two children have ended, first the one and then the other");
    block_only(clean);
    let two = [0, 1].map(|_| {
        let one = child(SIGCHLD, || ());
        has_ended(one);
        one
    });
    block_only(NONE_AT_ALL);
    say_news(&two);
    two.into_iter().for_each(goes);
    title(b"the program has sent itself SIGCHLD, and then a child ends");
    block_only(clean);
    send(SIGCHLD);
    let one = child(SIGCHLD, || ());
    has_ended(one);
    block_only(NONE_AT_ALL);
    say_news(&[one]);
    goes(one);
    title(b"SIGCHLD is ignored when a child ends, and then it has a handler");
    block_only(clean);
    Action::plain(IGNORE).set(SIGCHLD);
    child(SIGCHLD, || ());
    say(b"  a wait says ", call(WAIT4, [u64::MAX]));
    Action::heard(0).set(SIGCHLD);
    block_only(NONE_AT_ALL);
    say_news(&[]);
}
/// A child ends that has a child of its own, and that one has ended before. Process 1 gets it, and one SIGCHLD.
fn orphans(words: &[u8], signal: u64) {
    title(words);
    block_only(only(SIGCHLD) | only(signal));
    let tells = Pipe::new();
    let parent = child(signal, || {
        Action::plain(DEFAULT).set(SIGCHLD);
        let its = child(SIGCHLD, || exit(9));
        has_ended(its);
        tells.writer().give(its as i64);
    });
    let its = tells.reader().take() as u64;
    // Both are there once the parent has ended.
    has_ended(parent);
    has_ended(its);
    say_set(b"  these wait ", waiting());
    block_only(NONE_AT_ALL);
    say_news(&[parent, its]);
    goes(parent);
    goes(its);
}
fn has_to_be_the_first() {
    if must(call(GETPID, [])) != 1 {
        title(b"this has to be process 1");
        exit(2)
    }
}

fn main(start: Start) {
    block_only(NONE_AT_ALL);
    match start.part {
        b"" => {
            each_call();
            a_part()
        }
        b"pause" => {
            only_on_x86();
            asks_the_old_ones()
        }
        b"never" => never(),
        b"masks" => masks(),
        b"news" => news(),
        b"orphans" => {
            has_to_be_the_first();
            Action::heard(0).set(SIGCHLD);
            orphans(b"a child leaves one that has ended", SIGCHLD)
        }
        b"last-signal" => {
            has_to_be_the_first();
            for signal in [SIGCHLD, SIGUSR1] {
                Action::heard(0).set(signal)
            }
            hears_of(b"a child's last signal is SIGUSR1", SIGUSR1, || ());
            orphans(b"it leaves one that has ended", SIGUSR1)
        }
        _ => no_such_part(),
    }
}
