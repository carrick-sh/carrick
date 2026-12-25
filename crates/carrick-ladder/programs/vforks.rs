#![no_std]
#![no_main]

//! vfork(2) makes a child in its parent's memory. The parent sleeps until the child ends or becomes another program. `vfork` is
//! `clone` with CLONE_VM, CLONE_VFORK and SIGCHLD, and arm64 has only that. glibc's `posix_spawn` gives the child a stack as well.
//!
//! The page leaves open what a kill of the parent does, and what is still each one's own. Real Linux has answered that. `clone vfork`
//! asks for more: who else has to wait.

use core::arch::asm;
use core::ffi::CStr;
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const BRK: u64 = number(12, 214);
const UMASK: u64 = number(95, 166);
const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const WNOHANG: u64 = 1;
const GET_DUMPABLE: u64 = 3;
const SET_DUMPABLE: u64 = 4;
const RLIMIT_CORE: u64 = 4;
const GETPGID: u64 = number(121, 155);
/// `dup2`, and `dup3` without flags.
const DUP_TO: u64 = number(33, 24);
const LIKE_VFORK: u64 = CLONE_VM | CLONE_VFORK | SIGCHLD;

/// How a program asks for such a child.
#[derive(Clone, Copy)]
enum How {
    /// On its parent's stack. The parent's own part of that is above, and it sleeps.
    Clone,
    /// Only x86-64 has the call.
    #[cfg(target_arch = "x86_64")]
    Vfork,
    /// As glibc's `posix_spawn` does.
    WithAStack,
}
/// The child does this, and then ends with 0. The answer is the child's number.
#[track_caller]
fn child(how: How, does: extern "C" fn(u64), with: u64) -> u64 {
    let (n, flags) = match how {
        How::Clone => (CLONE, LIKE_VFORK),
        #[cfg(target_arch = "x86_64")]
        How::Vfork => (58, 0),
        How::WithAStack => return must(clone_does(LIKE_VFORK, [0; 3], does, with)),
    };
    let answer: i64;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the child never comes back from its function, and writes only below this stack's end. It has registers of its own.
    unsafe {
        asm!("syscall", "test rax, rax", "jnz 2f", "mov rdi, r12", "call r13", "ud2", "2:",
            inlateout("rax") n => answer, in("rdi") flags, in("rsi") 0, in("rdx") 0, in("r10") 0, in("r8") 0,
            in("r12") with, in("r13") does, lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the child never comes back from its function, and writes only below this stack's end. It has registers of its own.
    unsafe {
        asm!("svc #0", "cbnz x0, 2f", "mov x0, x9", "blr x10", "brk #1", "2:",
            in("x8") n, inlateout("x0") flags => answer, in("x1") 0, in("x2") 0, in("x3") 0, in("x4") 0,
            in("x9") with, in("x10") does)
    }
    must(answer)
}

/// Everybody in this memory has them.
static WORD: AtomicU64 = AtomicU64::new(0);
static PLACE: AtomicU64 = AtomicU64::new(0);
fn word() -> i64 {
    WORD.load(SeqCst) as i64
}
extern "C" fn writes(what: u64) {
    WORD.store(what, SeqCst);
    exit(0)
}
fn each_way() {
    title(b"the parent goes on once its child has ended, and finds what that has written");
    // Both CPUs say the same here, though one of them has a way more.
    #[cfg(target_arch = "x86_64")]
    let without_a_stack = [How::Clone, How::Vfork];
    #[cfg(target_arch = "aarch64")]
    let without_a_stack = [How::Clone];
    let finds = |how, n| {
        let one = child(how, writes, n);
        // It hasn't waited for it yet.
        let found = word();
        ended(one, 0);
        found == n as i64
    };
    let all = (1..).zip(without_a_stack).all(|(n, how)| finds(how, n));
    say(b"  on its parent's stack ", all.into());
    say(b"  on its own ", finds(How::WithAStack, 9).into())
}
/// The child changes something of each kind.
extern "C" fn changes_all(pipe: u64) {
    let at = must(call(
        MMAP,
        [0, PAGE as u64, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ));
    // SAFETY: the page is new.
    unsafe { (at as *mut u8).write_volatile(b'c') };
    PLACE.store(at, SeqCst);
    let heap = must(call(BRK, [0]));
    must(call(BRK, [heap + PAGE as u64]));
    Action::plain(IGNORE).set(SIGTERM);
    block_only(only(SIGUSR1));
    must(call(CLOSE, [pipe]));
    call(UMASK, [0o77]);
    limit(RLIMIT_NOFILE, 9);
    must(call(SETPGID, [0, 0]));
    must(call(PRCTL, [SET_DUMPABLE, 0]));
    exit(0)
}
fn may_leave_a_core_is(value: i64) -> i64 {
    i64::from(call(PRCTL, [GET_DUMPABLE]) == value)
}
fn what_is_whose() {
    title(b"what the parent has of it if its child");
    let mut before = Action::UNKNOWN;
    let mut own = [0u64; 2];
    let limits = |into: &mut [u64; 2]| {
        must(call(
            PRLIMIT64,
            [0, RLIMIT_NOFILE, 0, into.as_mut_ptr() as u64],
        ));
    };
    limits(&mut own);
    let (reader, _writer) = Pipe::ends();
    let heap = must(call(BRK, [0]));
    let group = must(call(GETPGID, [0]));
    let one = child(How::WithAStack, changes_all, reader.descriptor());
    ended(one, 0);
    see(b"  maps a page ", PLACE.load(SeqCst), 1);
    say(
        b"  makes the heap longer by so many bytes ",
        (must(call(BRK, [0])) - heap) as i64,
    );
    must(call(
        RT_SIGACTION,
        [SIGTERM, 0, &raw mut before as u64, SET_LEN],
    ));
    say(b"  ignores a signal ", i64::from(before.handler == IGNORE));
    say(
        b"  holds one back ",
        i64::from(blocked() & only(SIGUSR1) != 0),
    );
    let mut stat = [0u8; 256];
    let answer = call(FSTAT, [reader.descriptor(), stat.as_mut_ptr() as u64]);
    say(b"  closes a pipe ", i64::from(answer != 0));
    let mask = call(UMASK, [0o22]);
    say(
        b"  changes the mask for new files ",
        i64::from(mask == 0o77),
    );
    let mut now = [0u64; 2];
    limits(&mut now);
    say(b"  changes a limit ", i64::from(now != own));
    say(
        b"  moves to a group of its own ",
        i64::from(must(call(GETPGID, [0])) != group),
    );
    // PR_SET_DUMPABLE(2const) says it of the process, and on real Linux it goes with the memory.
    say(b"  says that there may be no core file ", may_leave_a_core_is(0));
    must(call(PRCTL, [SET_DUMPABLE, 1]));
}

/// Two pipes, for a child whose parent sleeps, and somebody else.
struct Line {
    here: Pipe,
    goes_on: Pipe,
    /// For its end: nobody can write there once it has gone.
    lives: Pipe,
}
static LINE: AtomicU64 = AtomicU64::new(0);
fn line() -> &'static Line {
    // SAFETY: `asks_beside` puts it there, and keeps it until nobody needs it.
    unsafe { &*(LINE.load(SeqCst) as *const Line) }
}
/// It says that it's there, waits, and says what it finds in the memory then.
extern "C" fn waits_there(_: u64) {
    WORD.store(5, SeqCst);
    let line = line();
    line.here.writer().give(1);
    line.goes_on.reader().take();
    line.lives.writer().give(word());
    exit(7)
}
extern "C" fn lends_again(_: u64) {
    child(How::WithAStack, waits_there, 0);
    exit(6)
}
/// A process that sleeps in a `vfork`, and its child, which waits. This one can do what it wants beside them.
#[track_caller]
fn beside_a_sleeper(does: impl FnOnce(u64, &dyn Fn(), &dyn Fn() -> i64)) {
    let line = Line {
        here: Pipe::new(),
        goes_on: Pipe::new(),
        lives: Pipe::new(),
    };
    LINE.store(&raw const line as u64, SeqCst);
    let sleeper = fork();
    if sleeper == 0 {
        child(How::Clone, waits_there, 0);
        exit(6)
    }
    let Line {
        here,
        goes_on,
        lives,
    } = line;
    let (here, goes_on, lives) = (here.reader(), goes_on.writer(), lives.reader());
    here.take();
    does(sleeper, &|| goes_on.give(1), &|| {
        // Then it ends, and so has everybody who could write there.
        let found = lives.take();
        lives.wait();
        found
    });
    here.close();
    goes_on.close();
    lives.close()
}
const KILLS: [(&[u8], u64); 3] = [
    (b"SIGKILL", SIGKILL),
    (b"SIGTERM", SIGTERM),
    // It may leave a core dump, so the thread takes it itself.
    (b"SIGQUIT", 3),
];
fn a_parent_is_killed() {
    for (words, signal) in KILLS {
        beside_a_sleeper(|sleeper, let_go, childs_end| {
            title(words);
            let mut status = 0u32;
            must(call(KILL, [sleeper, signal]));
            if signal != 3 {
                say(b"  the parent has ended with ", end_of(sleeper).into());
                let_go();
                say(b"  its child is in the memory, and finds ", childs_end());
                return;
            }
            let ends = call(WAIT4, [sleeper, &raw mut status as u64, WNOHANG]);
            say(
                b"  the parent has ended before its child ",
                i64::from(ends != 0),
            );
            let_go();
            say(b"  its child is in the memory, and finds ", childs_end());
            say(
                b"  the parent has ended with ",
                (end_of(sleeper) & 0x7f).into(),
            )
        })
    }
}
/// The first one's child has a child in the same memory. Somebody kills the one in the middle.
fn the_middle_is_killed() {
    title(b"three in one memory, and the one in the middle is killed");
    let line = Line {
        here: Pipe::new(),
        goes_on: Pipe::new(),
        lives: Pipe::new(),
    };
    LINE.store(&raw const line as u64, SeqCst);
    let number = Pipe::new();
    let first = fork();
    if first == 0 {
        // The number of the middle one goes to the program itself, which has a copy of this memory.
        NUMBER.store(number.writer().0, SeqCst);
        let middle = child(How::WithAStack, says_who_it_is, 0);
        // If the middle one had no number to give, the program hears that now, and doesn't wait for it.
        Writer(NUMBER.load(SeqCst)).close();
        say(b"  the first one goes on, and finds ", word());
        WORD.store(8, SeqCst);
        say(b"  the middle has ended with ", end_of(middle).into());
        line.goes_on.writer().give(1);
        let lives = line.lives.reader();
        say(b"  the last one finds ", lives.take());
        lives.wait();
        exit(0)
    }
    // If anything here fails, this program ends, and with it its container and all who still wait in there.
    // The first one waits until nobody can write there any more, also if somebody is lost on the way.
    line.goes_on.close();
    line.lives.close();
    let middle = number.reader().take() as u64;
    line.here.reader().take();
    must(call(KILL, [middle, SIGKILL]));
    ended(first, 0)
}
static NUMBER: AtomicU64 = AtomicU64::new(0);
extern "C" fn says_who_it_is(_: u64) {
    Writer(NUMBER.load(SeqCst)).give(must(call(GETPID, [])) as i64);
    lends_again(0)
}
/// Its path, for a child.
static PATH: AtomicU64 = AtomicU64::new(0);
extern "C" fn becomes_another(pipe: u64) {
    WORD.store(1, SeqCst);
    // There is no such program.
    let nothing = [0u64; 1];
    let list = nothing.as_ptr() as u64;
    let answer = call(EXECVE, [c"/nobody/is/here".as_ptr() as u64, list, list]);
    WORD.store(answer.unsigned_abs(), SeqCst);
    must(call(PRCTL, [SET_DUMPABLE, 0]));
    // The next program reads there until nobody can write any more.
    must(call(DUP_TO, [pipe, FOR_LATER, 0]));
    // SAFETY: it's the program's own, which nobody changes.
    let path = unsafe { CStr::from_ptr(PATH.load(SeqCst) as *const _) };
    again(path, c"later")
}
const FOR_LATER: u64 = 100;
fn an_execve(path: &CStr) {
    title(b"the child wants a program that isn't there, and then becomes one that waits");
    PATH.store(path.as_ptr() as u64, SeqCst);
    let (reader, writer) = Pipe::ends();
    // The next program must not have it, or it would wait for itself.
    must(call(FCNTL, [writer.descriptor(), 2, 1]));
    let one = child(How::Clone, becomes_another, reader.descriptor());
    say(b"  the parent goes on, and finds ", word());
    say(b"  its child hasn't ended ", call(WAIT4, [one, 0, WNOHANG]));
    // The next program has a memory of its own, and there it's 1 again.
    say(b"  there may still be no core file ", may_leave_a_core_is(0));
    writer.close();
    ended(one, 0);
    must(call(PRCTL, [SET_DUMPABLE, 1]));
}
extern "C" fn touches_nothing(_: u64) {
    // SAFETY: nobody has that page, and the process is to end of it.
    unsafe { (NOWHERE as *mut u64).write_volatile(1) }
}
/// Its own child is a plain one: it has a copy.
extern "C" fn forks_there(_: u64) {
    let one = fork();
    if one == 0 {
        WORD.store(99, SeqCst);
        exit(0)
    }
    ended(one, 0);
    exit(0)
}
fn other_ends() {
    limit(RLIMIT_CORE, 0);
    title(b"the parent goes on");
    say(
        b"  if the child makes a mistake, which is ",
        (end_of(child(How::Clone, touches_nothing, 0)) & 0x7f).into(),
    );
    WORD.store(3, SeqCst);
    ended(child(How::WithAStack, forks_there, 0), 0);
    say(b"  if the child has forked, and finds ", word());
}

fn main(start: Start) {
    match start.part {
        b"" => {
            each_way();
            what_is_whose();
            an_execve(start.path);
            other_ends();
            a_parent_is_killed();
            the_middle_is_killed()
        }
        b"later" => {
            let mut nothing = 0u64;
            must(call(READ, [FOR_LATER, &raw mut nothing as u64, 8]));
            say(b"  the next program may leave a core file ", may_leave_a_core_is(1));
        }
        _ => no_such_part(),
    }
}
