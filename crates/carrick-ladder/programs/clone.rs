#![no_std]
#![no_main]

//! clone(2) asks for a child, and says what it shares with whoever has asked. Real Linux says what the page leaves open.
//!
//! - `clone` asks for processes with a memory of their own.
//! - `clone pidfd` asks for a descriptor that stands for the child: CLONE_PIDFD.
//! - `clone lends` asks what two processes in one memory have together, and what each has of its own: CLONE_VM.
//! - `clone clears` asks who writes a 0 where the child wants it: CLONE_CHILD_CLEARTID.
//! - `clone shares` asks for more that two processes have together: CLONE_FILES, CLONE_FS and CLONE_SIGHAND.
//! - `clone folder` asks for one folder and one umask that two processes have together, and for nothing else: CLONE_FS.
//! - `clone parent` asks for a sibling: CLONE_PARENT.
//! - `clone vfork` asks who has to wait: CLONE_VFORK.
//! - `clone old` asks the same of a call that only x86-64 has: vfork(2).
//! - `clone old-signals` asks what a signal does meanwhile to whoever waits there.
//! - `clone threads` asks for threads, and how they end.
//! - `clone signals` asks who hears of the end.
//! - `clone stack` asks what a child has of a stack for handlers.
//!
//! Flags for a new namespace aren't asked. A user who has no rights gets EPERM for them, and in a container of Docker everybody does.

use core::ffi::CStr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const MUNMAP: u64 = number(11, 215);

const UMASK: u64 = if cfg!(target_arch = "x86_64") {
    95
} else {
    166
};
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_PTRACE: u64 = 0x2000;
const CLONE_PARENT: u64 = 0x8000;
const CLONE_SYSVSEM: u64 = 0x4_0000;
const CLONE_DETACHED: u64 = 0x40_0000;
const CLONE_UNTRACED: u64 = 0x80_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
const CLONE_IO: u64 = 0x8000_0000;
const GETCWD: u64 = number(79, 17);
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const FD_CLOEXEC: u64 = 1;
/// Options of `wait4`: only a child that sends no SIGCHLD, and any child.
const GETPGID: u64 = number(121, 155);
const GETSID: u64 = number(124, 156);
const WCLONE: u64 = 0x8000_0000;
const WALL: u64 = 0x4000_0000;

/// Without a stack: a child goes on with a copy of this one's.
fn clone(flags: u64, parent: u64, child: u64) -> i64 {
    let mut args = [flags, 0, parent, 0, child];
    if cfg!(target_arch = "x86_64") {
        args.swap(3, 4);
    }
    call(CLONE, args)
}
/// The same, and the child does this.
fn forks(flags: u64, does: impl FnOnce()) -> i64 {
    let child = clone(flags, 0, 0);
    if child == 0 {
        does();
        exit(0)
    }
    child
}
/// Waits for this child, which has ended with 0 if all is well.
fn wait(child: i64, options: u64) -> i64 {
    let mut status = 0u32;
    let answer = call(WAIT4, [child as u64, &raw mut status as u64, options]);
    if answer < 0 {
        return answer;
    }
    must(if status == 0 { 0 } else { -i64::from(status) });
    is(answer, child as u64)
}
fn fresh() -> AtomicU32 {
    AtomicU32::new(7)
}
fn at(number: &AtomicU32) -> u64 {
    &raw const *number as u64
}
fn get(number: &AtomicU32) -> u64 {
    number.load(Ordering::SeqCst).into()
}

fn mistakes() {
    title(b"flags that don't go together");
    for (words, flags) in [
        (&b"  CLONE_SIGHAND without CLONE_VM "[..], CLONE_SIGHAND),
        (b"  CLONE_THREAD alone ", CLONE_THREAD),
        (b"  CLONE_THREAD and CLONE_VM ", CLONE_THREAD | CLONE_VM),
        (
            b"  CLONE_THREAD and CLONE_SIGHAND ",
            CLONE_THREAD | CLONE_SIGHAND,
        ),
        (
            b"  CLONE_PIDFD and CLONE_DETACHED ",
            CLONE_PIDFD | CLONE_DETACHED,
        ),
        (
            b"  CLONE_PIDFD and CLONE_PARENT_SETTID ",
            CLONE_PIDFD | CLONE_PARENT_SETTID,
        ),
    ] {
        // If there is a child after all, it goes at once.
        say(words, forks(flags | SIGCHLD, || ()));
    }
    title(b"no child has come of it");
    say(b"  a wait for any ", call(WAIT4, [u64::MAX, 0, WALL]));
}
fn signal_at_the_end() {
    for (words, flags) in [
        (&b"a child that says SIGCHLD when it ends"[..], SIGCHLD),
        (b"a child that says nothing", 0),
        // Nobody listens, and then nothing happens: signal(7).
        (b"a child that says SIGURG", SIGURG),
        // Not 65: Linux 6.12 takes any number, and 7.3 only one of a signal.
        (
            b"a child that says SIGCHLD, and 2^40 is in the flags",
            SIGCHLD | 1 << 40,
        ),
    ] {
        title(words);
        let child = forks(flags, || ());
        must(child);
        let own = flags & 0xff == SIGCHLD;
        say(
            b"  a wait for the others ",
            wait(child, if own { WCLONE } else { 0 }),
        );
        say(
            b"  a wait for such ",
            wait(child, if own { 0 } else { WCLONE }),
        );
        let child = forks(flags, || ());
        say(b"  a wait for all ", wait(child, WALL));
    }
}
fn numbers() {
    let me = must(call(GETPID, []));
    title(b"who the child is");
    let pipe = Pipe::new();
    let child = forks(SIGCHLD, || {
        let own = must(call(GETPID, []));
        say(
            b"  its thread has the same number ",
            is(call(GETTID, []), own),
        );
        say(b"  its parent is who has asked ", is(call(GETPPID, []), me));
        pipe.writer().give(own as i64);
    });
    must(child);
    let own = pipe.reader().take();
    ended(child as u64, 0);
    say(b"  the answer is its number ", is(child, own as u64));
    for (words, flags) in [
        (&b"CLONE_PARENT_SETTID"[..], CLONE_PARENT_SETTID),
        (b"CLONE_CHILD_SETTID", CLONE_CHILD_SETTID),
        (b"neither", 0),
    ] {
        title(words);
        let (parent, own) = (fresh(), fresh());
        let child = clone(flags | SIGCHLD, at(&parent), at(&own));
        if child == 0 {
            let me = must(call(GETPID, []));
            say(
                b"  the child sees its number where its parent wants it ",
                (get(&parent) == me).into(),
            );
            say(
                b"    and where it wants it itself ",
                (get(&own) == me).into(),
            );
            exit(0)
        }
        must(child);
        ended(child as u64, 0);
        say(
            b"  its parent sees it where it wants it ",
            (get(&parent) == child as u64).into(),
        );
        say(
            b"    and where the child wants it ",
            (get(&own) == child as u64).into(),
        );
    }
    title(b"there is no place for it");
    for (words, flags) in [
        (&b"  CLONE_PARENT_SETTID"[..], CLONE_PARENT_SETTID),
        (b"  CLONE_CHILD_SETTID", CLONE_CHILD_SETTID),
        (b"  CLONE_CHILD_CLEARTID", CLONE_CHILD_CLEARTID),
    ] {
        title(words);
        for (words, place) in [
            (&b"    nowhere "[..], NOWHERE),
            (b"    in the kernel ", KERNELS),
        ] {
            let child = clone(flags | SIGCHLD, place, place);
            if child == 0 {
                exit(0)
            }
            say(words, wait(child, 0));
        }
    }
}
fn pidfd() {
    title(b"CLONE_PIDFD");
    let free = || {
        let free = must(call(DUP, [1]));
        must(call(CLOSE, [free]));
        free
    };
    let place = fresh();
    let (ready, end) = (Pipe::new(), Pipe::new());
    let next = free();
    let child = clone(CLONE_PIDFD | SIGCHLD, at(&place), 0);
    if child == 0 {
        say(
            b"  the child sees nothing there ",
            (get(&place) == 7).into(),
        );
        say(
            b"  it has no such descriptor ",
            call(FCNTL, [next, F_GETFD]),
        );
        ready.writer().give(1);
        end.reader().take();
        exit(0)
    }
    must(child);
    ready.reader().take();
    let pidfd = get(&place);
    let end = end.writer();
    say(
        b"  it's the first number that is free ",
        (pidfd == next).into(),
    );
    say(
        b"  it goes with an `execve` ",
        call(FCNTL, [pidfd, F_GETFD]),
    );
    say(b"  while the child runs, one can read there ", poll(pidfd));
    end.give(1);
    let wait_there = |options: u64| {
        const P_PIDFD: u64 = 3;
        const WEXITED: u64 = 4;
        // `siginfo_t`: signal, 0, code, 0, process, user, status.
        let mut info = [0u32; 32];
        let args = [P_PIDFD, pidfd, &raw mut info as u64, WEXITED | options];
        let answer = call(WAITID, args);
        (answer, i64::from(info[4]) == child)
    };
    const WNOWAIT: u64 = 0x100_0000;
    say(
        b"  a wait for it, and it stays there ",
        wait_there(WNOWAIT).0,
    );
    say(b"    one can read there now ", poll(pidfd));
    let (answer, this) = wait_there(0);
    say(b"  another wait ", answer);
    say(b"    it was this child ", this.into());
    say(b"  one more ", wait_there(0).0);
    must(call(CLOSE, [pidfd]));
    pidfd_of_a_thread();
    let next = free();
    for (words, place) in [
        (&b"  nowhere "[..], NOWHERE),
        (b"  in the kernel ", KERNELS),
    ] {
        let child = clone(CLONE_PIDFD | SIGCHLD, place, 0);
        if child == 0 {
            exit(0)
        }
        say(words, child);
        say(
            b"    a wait for any child ",
            call(WAIT4, [u64::MAX, 0, WALL]),
        );
    }
    say(b"  no descriptor has come of it ", (free() == next).into());
    // Both are wrong: the flags, and the place.
    let flags = CLONE_PIDFD | CLONE_PARENT_SETTID | SIGCHLD;
    let child = clone(flags, NOWHERE, 0);
    if child == 0 {
        exit(0)
    }
    say(b"  nowhere, and with CLONE_PARENT_SETTID ", child);
    limit(RLIMIT_NOFILE, 0);
    let child = clone(CLONE_PIDFD | SIGCHLD, at(&place), 0);
    if child == 0 {
        exit(0)
    }
    say(b"  this process may have no more descriptors ", child);
    say(
        b"    a wait for any child ",
        call(WAIT4, [u64::MAX, 0, WALL]),
    );
}
/// Since Linux 6.9 a thread can have such a descriptor too.
fn pidfd_of_a_thread() {
    static ENDS: AtomicU32 = AtomicU32::new(0);
    extern "C" fn waits(_: u64) {
        until(|| ENDS.load(Ordering::SeqCst) != 0);
    }
    let place = fresh();
    let flags = A_THREAD | CLONE_PIDFD;
    let thread = clone_does(flags, [at(&place), 0, 0], waits, 0);
    say(b"  a thread has one too ", (thread > 0).into());
    must(thread);
    let pidfd = get(&place);
    say(
        b"    it goes with an `execve` ",
        call(FCNTL, [pidfd, F_GETFD]),
    );
    say(
        b"    while the thread runs, one can read there ",
        poll(pidfd),
    );
    ENDS.store(1, Ordering::SeqCst);
    // First one can read there. When nothing of the thread is left, a moment later, POLLHUP comes to that.
    const POLLHUP: i64 = 16;
    let after = until_some(|| Some(poll(pidfd)).filter(|events| events & POLLHUP != 0));
    say(b"    and after its end ", after);
    say(b"    a wait for it ", {
        const P_PIDFD: u64 = 3;
        const WEXITED: u64 = 4;
        call(WAITID, [P_PIDFD, pidfd, 0, WEXITED | WALL])
    });
    must(call(CLOSE, [pidfd]));
}
fn without_effect() {
    title(b"flags that do nothing here");
    for (words, flags) in [
        (&b"  CLONE_DETACHED "[..], CLONE_DETACHED),
        (b"  CLONE_PTRACE ", CLONE_PTRACE),
        (b"  CLONE_UNTRACED ", CLONE_UNTRACED),
        (b"  CLONE_IO ", CLONE_IO),
        (b"  CLONE_SYSVSEM ", CLONE_SYSVSEM),
    ] {
        say(words, wait(forks(flags | SIGCHLD, || ()), 0));
    }
}

/// What a child changes, for whoever has asked for it to look at.
static CHANGED: AtomicU32 = AtomicU32::new(0);
/// A page that both have when the child begins.
static PLACE: AtomicU64 = AtomicU64::new(0);
/// Descriptors that both have when the child begins.
static CLOSED: AtomicU32 = AtomicU32::new(0);
static FLAGGED: AtomicU32 = AtomicU32::new(0);
extern "C" fn changes_all(_: u64) {
    CHANGED.store(1, Ordering::SeqCst);
    must(call(MUNMAP, [PLACE.load(Ordering::SeqCst), PAGE as u64]));
    must(call(DUP, [1]));
    must(call(CLOSE, [get(&CLOSED)]));
    must(call(FCNTL, [get(&FLAGGED), F_SETFD, FD_CLOEXEC]));
    must(call(FCNTL, [get(&FLAGGED), F_SETFL, O_NONBLOCK]));
    must(call(UMASK, [0o77]));
    Action::plain(IGNORE).set(SIGUSR2);
    block_only(only(SIGUSR2));
}
/// A new program has descriptors of its own, whoever its process had them together with.
fn until_a_new_program(path: &CStr) {
    title(b"CLONE_FILES, and the child runs another program");
    must(call(DUP3, [1, FOR_LATER, 0]));
    must(call(DUP3, [1, FOR_LATER + 1, O_CLOEXEC]));
    let child = forks(CLONE_FILES | SIGCHLD, || again(path, c"closes"));
    ended(must(child), 0);
    let there = |descriptor: u64| call(FCNTL, [descriptor, F_GETFD]).min(0);
    say(b"  its parent has the first one ", there(FOR_LATER));
    say(b"    and the second one ", there(FOR_LATER + 1));
}
fn closes() {
    let there = |descriptor: u64| call(FCNTL, [descriptor, F_GETFD]).min(0);
    say(
        b"  the new program has a descriptor of before ",
        there(FOR_LATER),
    );
    say(
        b"    and one that goes with an `execve` ",
        there(FOR_LATER + 1),
    );
    must(call(CLOSE, [FOR_LATER]));
}
/// It goes to this folder, and has this umask from now on.
fn moves(path: &CStr, mask: u64) {
    must(call(CHDIR, [path.as_ptr() as u64]));
    must(call(UMASK, [mask]));
}
/// Where it is, and its umask, which nobody can ask for without setting it.
fn is_here(words: &[u8]) {
    let mut path = [OLD; 64];
    let len = must(call(GETCWD, [path.as_mut_ptr() as u64, 64])) as usize;
    let known = [&b"/\0"[..], b"/dev\0", b"/proc\0"];
    let place = known.iter().position(|one| *one == &path[..len]);
    title(words);
    say(
        b"    the folder ",
        place.map_or(-1, |place| place as i64 + 1),
    );
    let mask = must(call(UMASK, [0]));
    must(call(UMASK, [mask]));
    say(b"    the umask ", mask as i64);
}
extern "C" fn goes_to_dev(_: u64) {
    moves(c"/dev", 0o77)
}
/// Whoever changes something says so before anybody looks. So nothing here depends on who is faster.
fn folder(path: &CStr) {
    title(b"the folder: 1 is /, 2 is /dev, and 3 is /proc. The umask 18 is 022, 23 is 027, and 63 is 077");
    for (words, flags) in [
        (&b"CLONE_FS. The child goes to /dev"[..], CLONE_FS),
        (b"CLONE_FS and CLONE_VFORK", CLONE_FS | CLONE_VFORK),
        (b"nothing", 0),
    ] {
        title(words);
        moves(c"/", 0o22);
        let child = must(forks(flags | SIGCHLD, || moves(c"/dev", 0o77)));
        ended(child, 0);
        is_here(b"  its parent, after it has ended");
    }
    // In its parent's memory, so on a stack of its own.
    for (words, flags) in [
        (&b"CLONE_FS and CLONE_VM"[..], CLONE_FS | CLONE_VM),
        (b"CLONE_VM", CLONE_VM),
    ] {
        title(words);
        moves(c"/", 0o22);
        let child = must(clone_does(flags | SIGCHLD, [0; 3], goes_to_dev, 0));
        ended(child, 0);
        is_here(b"  its parent, after it has ended");
    }
    title(b"CLONE_FS. The parent goes to /proc while the child is there");
    moves(c"/", 0o22);
    let go = Pipe::new();
    let child = must(forks(CLONE_FS | SIGCHLD, || {
        go.reader().take();
        is_here(b"  the child");
    }));
    moves(c"/proc", 0o27);
    go.writer().give(0);
    ended(child, 0);

    title(b"CLONE_FS twice, and the one in the middle has ended");
    moves(c"/", 0o22);
    let (go, done) = (Pipe::new(), Pipe::new());
    let middle = must(forks(CLONE_FS | SIGCHLD, || {
        must(forks(CLONE_FS | SIGCHLD, || {
            go.reader().take();
            moves(c"/dev", 0o77);
            done.writer().give(0)
        }));
    }));
    ended(middle, 0);
    go.writer().give(0);
    done.reader().take();
    is_here(b"  the first one, after the last one has gone to /dev");

    title(b"CLONE_FS, and the child has a child of its own without it");
    moves(c"/", 0o22);
    let child = must(forks(CLONE_FS | SIGCHLD, || {
        ended(must(forks(SIGCHLD, || moves(c"/dev", 0o77))), 0);
        is_here(b"  the child, after its own has gone to /dev");
    }));
    ended(child, 0);
    is_here(b"  its parent");

    title(b"CLONE_FS, and the child runs another program");
    moves(c"/proc", 0o27);
    let child = must(forks(CLONE_FS | SIGCHLD, || again(path, c"moves")));
    ended(child, 0);
    is_here(b"  its parent, after the new program has gone to /dev");
}
fn new_program_moves() {
    is_here(b"  the new program");
    moves(c"/dev", 0o77)
}
/// Without CLONE_FILES, CLONE_FS and CLONE_SIGHAND.
fn lends() {
    shares(&[
        (b"CLONE_VM", CLONE_VM),
        (b"CLONE_VM and CLONE_VFORK", CLONE_VM | CLONE_VFORK),
        (b"CLONE_VFORK", CLONE_VFORK),
        (b"nothing", 0),
    ])
}
fn shares(kinds: &[(&[u8], u64)]) {
    let mut old = Action::UNKNOWN;
    for &(words, flags) in kinds {
        title(words);
        CHANGED.store(0, Ordering::SeqCst);
        let args = [0, PAGE as u64, 3, 0x22, u64::MAX, 0];
        PLACE.store(must(call(MMAP, args)), Ordering::SeqCst);
        CLOSED.store(must(call(DUP, [1])) as u32, Ordering::SeqCst);
        must(call(UMASK, [0o22]));
        Action::plain(DEFAULT).set(SIGUSR2);
        block_only(NONE_AT_ALL);
        let (reader, writer) = Pipe::ends();
        FLAGGED.store(reader.descriptor() as u32, Ordering::SeqCst);
        // The next descriptor that anybody opens.
        let next = must(call(DUP, [1]));
        must(call(CLOSE, [next]));
        let child = must(clone_does(flags | SIGCHLD, [0; 3], changes_all, 0));
        ended(child, 0);
        say(
            b"  memory that the child has changed ",
            CHANGED.load(Ordering::SeqCst).into(),
        );
        let there = |number: u64| (call(FCNTL, [number, F_GETFD]) >= 0).into();
        // The call has no use for the page, and can't write there if it has gone.
        let page = PLACE.load(Ordering::SeqCst);
        say(
            b"  a page that it has given back ",
            call(RT_SIGPENDING, [page, SET_LEN]),
        );
        say(b"  a descriptor that it has opened is there ", there(next));
        say(
            b"  one that it has closed is still there ",
            there(get(&CLOSED)),
        );
        let flagged = get(&FLAGGED);
        say(
            b"  one that goes with an `execve` now ",
            call(FCNTL, [flagged, F_GETFD]),
        );
        let flags = must(call(FCNTL, [flagged, F_GETFL]));
        say(
            b"    nobody waits for this pipe any more ",
            (flags & O_NONBLOCK != 0).into(),
        );
        reader.close();
        writer.close();
        say(b"  the umask that it has set: 63 ", call(UMASK, [0o22]));
        must(call(
            RT_SIGACTION,
            [SIGUSR2, 0, &raw mut old as u64, SET_LEN],
        ));
        say(
            b"  what it wants to happen with a signal ",
            (old.handler == IGNORE).into(),
        );
        say(b"  what it blocks ", blocked() as i64);
        call(CLOSE, [next]);
        call(CLOSE, [get(&CLOSED)]);
    }
}
/// "Clear (zero) the child thread ID when the child exits, and do a wakeup on the futex at that address."
fn clears() {
    extern "C" fn ends_when_somebody_sleeps(place: u64) {
        const REQUEUE: u64 = 3;
        const ALL: u64 = i32::MAX as u64;
        // That says how many it has moved, and moving them from here to here changes nothing.
        let sleeps = || must(call(FUTEX, [place, REQUEUE, 0, ALL, place])) != 0;
        // If nobody can sleep there, its parent says so with a 0.
        // SAFETY: the page is there for as long as anybody.
        let number = || unsafe { &*(place as *const AtomicU32) }.load(Ordering::SeqCst);
        until(|| place == 0 || sleeps() || number() == 0);
    }
    title(b"CLONE_CHILD_CLEARTID, and the child ends. The number was 7, and both have it");
    for (words, flags) in [
        (&b"  nothing else is together "[..], 0),
        (b"  CLONE_VM ", CLONE_VM),
    ] {
        const SHARED_ANONYMOUS: u64 = 0x21;
        let args = [0, PAGE as u64, 3, SHARED_ANONYMOUS, u64::MAX, 0];
        let place = must(call(MMAP, args));
        // SAFETY: the page is there from now on, and everybody uses it as this number.
        let number = unsafe { &*(place as *const AtomicU32) };
        number.store(7, Ordering::SeqCst);
        let flags = flags | CLONE_CHILD_CLEARTID | SIGCHLD;
        let begins = |with: u64| {
            must(clone_does(
                flags,
                [0, place, 0],
                ends_when_somebody_sleeps,
                with,
            ))
        };
        ended(begins(0), 0);
        say(words, get(number) as i64);
        if get(number) == 0 {
            number.store(7, Ordering::SeqCst);
            let child = begins(place);
            say(
                b"    whoever sleeps there is woken ",
                call(FUTEX, [place, 0, 7]),
            );
            number.store(0, Ordering::SeqCst);
            ended(child, 0);
        }
    }
}

fn parent() {
    let me = must(call(GETPID, []));
    for (words, middle) in [
        (
            &b"a child that says SIGCHLD when it ends asks for a sibling"[..],
            SIGCHLD,
        ),
        (b"a child that says nothing asks for a sibling", 0),
    ] {
        title(words);
        for (words, signal) in [
            (&b"  one that says nothing"[..], 0),
            (b"  one that says SIGCHLD", SIGCHLD),
        ] {
            title(words);
            let pipe = Pipe::new();
            // The first process of a container may not do that, so a child does it.
            let middle = must(forks(middle, || {
                let sibling = clone(CLONE_PARENT | signal, 0, 0);
                if sibling == 0 {
                    exit((call(GETPPID, []) != me as i64).into())
                }
                pipe.writer().give(sibling);
                exit(wait(sibling, WALL).unsigned_abs())
            }));
            let sibling = pipe.reader().take();
            must(sibling);
            say(
                b"    a wait for children that say SIGCHLD ",
                wait(sibling, 0),
            );
            say(b"    a wait for the others ", wait(sibling, WCLONE));
            let mut status = 0u32;
            must(call(WAIT4, [middle, &raw mut status as u64, WALL]));
            say(
                b"    its sibling waited for it, and that was error ",
                (status >> 8).into(),
            );
        }
    }
}

/// So long that whoever doesn't wait has gone on. A machine that is very busy may need longer for that: then a wrong kernel can pass, but a
/// right one never fails.
fn a_while() {
    must(call(NANOSLEEP, [[0u64, 20_000_000].as_ptr() as u64]));
}
static DONE: AtomicU32 = AtomicU32::new(0);
fn vfork(path: &CStr) {
    title(b"CLONE_VFORK. Its child takes a while");
    let done = Together::new();
    let child = forks(CLONE_VFORK | SIGCHLD, || {
        a_while();
        done.add();
    });
    must(child);
    say(b"  its child is through with it ", done.get() as i64);
    ended(child as u64, 0);
    extern "C" fn takes_a_while(_: u64) {
        a_while();
        DONE.store(1, Ordering::SeqCst);
    }
    let child = must(clone_does(
        CLONE_VFORK | CLONE_VM | SIGCHLD,
        [0; 3],
        takes_a_while,
        0,
    ));
    say(
        b"  the same with CLONE_VM ",
        DONE.load(Ordering::SeqCst).into(),
    );
    ended(child, 0);
    title(b"  its child runs another program after a while");
    let done = Together::new();
    let (reader, writer) = Pipe::ends();
    let child = forks(CLONE_VFORK | SIGCHLD, || {
        a_while();
        done.add();
        must(call(DUP3, [reader.descriptor(), FOR_LATER, 0]));
        must(call(CLOSE, [writer.descriptor()]));
        again(path, c"later")
    });
    must(child);
    say(b"    it's through with this one ", done.get() as i64);
    say(
        b"    it hasn't ended ",
        call(WAIT4, [child as u64, 0, WNOHANG]),
    );
    // It ends when nobody can write to it any more.
    writer.close();
    ended(child as u64, 0);
    title(b"  another thread goes on meanwhile. The child waits for it");
    let (reader, writer) = Pipe::ends();
    // Only the first thread asks for a child, so the other one begins before.
    let ready = Pipe::ends();
    struct Both {
        ready: Reader,
        writer: Writer,
    }
    /// It gives the child what that waits for.
    extern "C" fn waits_and_gives(both: u64) {
        // SAFETY: the first thread keeps it until this one has gone.
        let both = unsafe { &*(both as *const Both) };
        both.ready.take();
        both.writer.give(3);
    }
    let both = Both {
        ready: ready.0,
        writer,
    };
    let thread = Thread::new(waits_and_gives, &raw const both as u64);
    let child = forks(CLONE_VFORK | SIGCHLD, || {
        ready.1.give(1);
        say(b"    the thread has said ", reader.take());
    });
    must(child);
    ended(child as u64, 0);
    thread.join();
    vfork_and_threads()
}
/// The page says that the parent goes on when the child has ended or has another program. It doesn't say what that means if the child has a
/// thread of its own, or if somebody else ends the process that waits.
fn vfork_and_threads() {
    /// The child's thread, or its first one, has something to wait for. If nobody ever comes, it goes on after so many seconds, and the
    /// answers differ.
    static WORD: AtomicU32 = AtomicU32::new(0);
    static AFTER: AtomicU32 = AtomicU32::new(0);
    extern "C" fn waits_for_the_word(_: u64) {
        let a_long_time = [10u64, 0];
        let args = [&raw const WORD as u64, 0, 0, a_long_time.as_ptr() as u64];
        if WORD.load(Ordering::SeqCst) == 0 {
            call(FUTEX, args);
        }
        AFTER.store(1, Ordering::SeqCst)
    }
    let after = || AFTER.load(Ordering::SeqCst).into();
    title(b"  its child has a thread, and leaves alone");
    extern "C" fn leaves_its_thread(_: u64) {
        Thread::new(waits_for_the_word, 0);
    }
    let kind = CLONE_VFORK | CLONE_VM | SIGCHLD;
    let child = must(clone_does(kind, [0; 3], leaves_its_thread, 0));
    say(
        b"    its thread is through before this one goes on ",
        after(),
    );
    say(
        b"    the child has ended ",
        call(WAIT4, [child, 0, WNOHANG]),
    );
    WORD.store(1, Ordering::SeqCst);
    must(call(FUTEX, [&raw const WORD as u64, 1, 1]));
    ended(child, 0);

    title(b"  its child has a thread, and that leaves alone");
    DONE.store(0, Ordering::SeqCst);
    extern "C" fn nothing_at_all(_: u64) {}
    extern "C" fn outlives_its_thread(_: u64) {
        Thread::new(nothing_at_all, 0).join();
        a_while();
        DONE.store(1, Ordering::SeqCst)
    }
    let child = must(clone_does(kind, [0; 3], outlives_its_thread, 0));
    say(
        b"    the child is through before this one goes on ",
        DONE.load(Ordering::SeqCst).into(),
    );
    ended(child, 0);

    title(b"  a process waits for its child, and another thread of it says 7 with `exit_group`");
    struct Ends {
        /// The child is there.
        begun: (Reader, Writer),
        /// Its parent has ended.
        over: (Reader, Writer),
        /// What the child says then.
        seen: (Reader, Writer),
    }
    let ends = Ends {
        begun: Pipe::ends(),
        over: Pipe::ends(),
        seen: Pipe::ends(),
    };
    extern "C" fn ends_them(ends: u64) {
        // SAFETY: the first thread has it on its stack, and stays in its call.
        let ends = unsafe { &*(ends as *const Ends) };
        ends.begun.0.take();
        exit(7)
    }
    extern "C" fn goes_on(ends: u64) {
        // SAFETY: as above, and the memory stays as long as this one has it.
        let ends = unsafe { &*(ends as *const Ends) };
        let parent = must(call(GETPPID, []));
        ends.begun.1.give(1);
        ends.over.0.take();
        let has_another = is(call(GETPPID, []), parent) == 0;
        ends.seen.1.give(has_another.into())
    }
    let process = fork();
    if process == 0 {
        let ends = &raw const ends as u64;
        Thread::new(ends_them, ends);
        clone_does(kind, [0; 3], goes_on, ends);
        exit(1)
    }
    // Or this one would wait for a child that is gone.
    let Ends { over, seen, .. } = ends;
    seen.1.close();
    say(b"    its end ", end_of(process).into());
    over.1.give(1);
    say(
        b"    its child goes on, and has another parent ",
        seen.0.take(),
    )
}
/// The end of a pipe, for the program that runs after an `execve`.
const FOR_LATER: u64 = 100;
const DUP3: u64 = if cfg!(target_arch = "x86_64") {
    292
} else {
    24
};
const WNOHANG: u64 = 1;
fn later() {
    let mut nothing = 0;
    let args = [FOR_LATER, &raw mut nothing as u64, 8];
    must(call(READ, args));
}

/// `vfork`, and its child does this. It is on the same stack, and never comes back.
fn vforks(does: extern "C" fn(u64) -> !, with: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        const VFORK: i64 = 58;
        let answer: i64;
        // SAFETY: what the child puts on the stack is below everything that this one has there, and this one goes on after it.
        unsafe {
            core::arch::asm!(
                "syscall",
                "test rax, rax",
                "jnz 2f",
                "call {does}",
                "2:",
                does = in(reg) does,
                in("rdi") with,
                inout("rax") VFORK => answer,
                out("rcx") _,
                out("r11") _,
            )
        };
        must(answer)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = (does, with);
        only_on_x86();
        0
    }
}
fn old(path: &CStr) {
    only_on_x86();
    let me = must(call(GETPID, []));
    /// Where a child leaves something for its parent.
    static SEEN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    let seen = |which: usize| SEEN[which].load(Ordering::SeqCst);

    title(b"vfork. Its child takes a while, and closes a descriptor");
    let (reader, writer) = Pipe::ends();
    extern "C" fn closes(writer: u64) -> ! {
        a_while();
        must(call(CLOSE, [writer]));
        SEEN[0].store(must(call(GETPID, [])), Ordering::SeqCst);
        SEEN[1].store(must(call(GETPPID, [])), Ordering::SeqCst);
        exit(3)
    }
    block_only(only(SIGCHLD));
    let child = vforks(closes, writer.descriptor());
    say(b"  what it has written is there ", (seen(0) != 0).into());
    say(b"  the answer is its number ", (seen(0) == child).into());
    say(b"  this is its parent ", (seen(1) == me).into());
    say(b"  it ends with ", end_of(child).into());
    say_set(b"    waiting ", waiting());
    writer.give(5);
    say(b"  the descriptor is still there ", reader.take());
    block_only(NONE_AT_ALL);

    title(b"its child kills itself");
    extern "C" fn kills_itself(_: u64) -> ! {
        a_while();
        SEEN[2].store(1, Ordering::SeqCst);
        send(SIGKILL);
        exit(1)
    }
    let child = vforks(kills_itself, 0);
    say(b"  it was ready to ", seen(2) as i64);
    say(b"  it ends with ", end_of(child).into());

    title(b"its child runs another program after a while");
    struct Next<'a> {
        path: &'a CStr,
        reader: u64,
        writer: u64,
    }
    extern "C" fn becomes_another(next: u64) -> ! {
        // SAFETY: its parent has put it there, and doesn't go on before this one has another memory.
        let next = unsafe { &*(next as *const Next) };
        a_while();
        must(call(DUP3, [next.reader, FOR_LATER, 0]));
        must(call(CLOSE, [next.writer]));
        SEEN[2].store(2, Ordering::SeqCst);
        again(next.path, c"later")
    }
    let next = Next {
        path,
        reader: reader.descriptor(),
        writer: writer.descriptor(),
    };
    let child = vforks(becomes_another, &raw const next as u64);
    say(b"  it's through with this one ", (seen(2) == 2).into());
    say(b"  it hasn't ended ", call(WAIT4, [child, 0, WNOHANG]));
    // It ends when nobody can write to it any more.
    writer.close();
    say(b"  it ends with ", end_of(child).into());
}
fn old_signals() {
    only_on_x86();
    /// How many signals the parent has heard while its child had its memory.
    static MEANWHILE: AtomicU64 = AtomicU64::new(NEVER);
    const NEVER: u64 = 99;
    title(b"the child ignores SIGUSR1, and sends it to its parent");
    extern "C" fn sends(parent: u64) -> ! {
        Action::plain(IGNORE).set(SIGUSR1);
        must(call(KILL, [parent, SIGUSR1]));
        a_while();
        // The handler would write to the memory that both have.
        MEANWHILE.store(how_many() as u64, Ordering::SeqCst);
        exit(0)
    }
    Action::heard(0).set(SIGUSR1);
    let child = vforks(sends, must(call(GETPID, [])));
    say(
        b"  a while later, its parent has heard ",
        MEANWHILE.load(Ordering::SeqCst) as i64,
    );
    say_heard(b"  after that, it has heard ");
    ended(child, 0);

    title(b"the child sends SIGKILL to its parent");
    let (word, says) = Pipe::ends();
    let (hears, tells) = Pipe::ends();
    let parent = fork();
    if parent == 0 {
        says.close();
        struct Ends(Reader, Writer);
        extern "C" fn kills_its_parent(ends: u64) -> ! {
            let parent = must(call(GETPPID, []));
            // SAFETY: its parent has put it there, and the memory stays for this one.
            let Ends(word, tells) = unsafe { &*(ends as *const Ends) };
            must(call(KILL, [parent, SIGKILL]));
            word.take();
            tells.give((is(call(GETPPID, []), parent) == 0).into());
            exit(0)
        }
        let ends = Ends(word, tells);
        vforks(kills_its_parent, &raw const ends as u64);
        exit(1)
    }
    tells.close();
    say(b"  its parent ends with ", end_of(parent).into());
    says.give(0);
    say(b"  it goes on, and has another parent ", hears.take());
}

/// What a thread has seen.
static PROCESS: AtomicU64 = AtomicU64::new(0);
static PARENT: AtomicU64 = AtomicU64::new(0);
static THREAD: AtomicU64 = AtomicU64::new(0);
static TLS: AtomicU64 = AtomicU64::new(0);
extern "C" fn looks(_: u64) {
    PROCESS.store(must(call(GETPID, [])), Ordering::SeqCst);
    PARENT.store(must(call(GETPPID, [])), Ordering::SeqCst);
    THREAD.store(must(call(GETTID, [])), Ordering::SeqCst);
    TLS.store(tls(), Ordering::SeqCst);
}
/// What a call has answered that may say no, but not for want of memory: then this program can't go on.
#[track_caller]
fn has_memory(answer: i64) -> i64 {
    const EAGAIN: i64 = -11;
    const ENOMEM: i64 = -12;
    if [EAGAIN, ENOMEM].contains(&answer) {
        must(answer);
    }
    answer
}
/// A process that ends with this code and this signal, or this program can't go on.
#[track_caller]
fn status(words: &[u8], (code, signal): (u32, u32), does: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        does();
        exit(99)
    }
    let status = end_of(child);
    // Whether there is a picture of its memory depends on the machine.
    let end = (status >> 8, status & 0x7f);
    say(words, end.0.into());
    say(b"    signal ", end.1.into());
    if end != (code, signal) {
        stop(
            b"  that isn't what it was to end with. Its status is ",
            status.into(),
        )
    }
}
fn threads(path: &CStr) {
    let me = must(call(GETPID, []));
    title(b"a thread");
    let thread = Thread::new(looks, 0);
    let id = thread.id;
    thread.join();
    let get = |number: &AtomicU64| number.load(Ordering::SeqCst);
    say(b"  its process is this one ", (get(&PROCESS) == me).into());
    say(
        b"  its parent is this one's ",
        is(call(GETPPID, []), get(&PARENT)),
    );
    say(b"  the answer is its number ", (get(&THREAD) == id).into());
    say(
        b"  the first thread has this number too ",
        (id == me).into(),
    );
    say(
        b"  its thread register is the same ",
        (get(&TLS) == tls()).into(),
    );
    // The kernel puts a 0 there when the thread has gone.
    let begin = |flags: u64, tls: u64| {
        let here = AtomicU32::new(1);
        let at = &raw const here as u64;
        let id = clone_does(
            A_THREAD | CLONE_CHILD_CLEARTID | flags,
            [at, at, tls],
            looks,
            0,
        );
        until(|| id <= 0 || here.load(Ordering::SeqCst) == 0);
        id
    };
    let place = 0u64;
    let own = &raw const place as u64;
    must(begin(CLONE_SETTLS, own));
    say(
        b"  with CLONE_SETTLS, it's what one asks for ",
        (get(&TLS) == own).into(),
    );
    say(
        b"    and this one's is still the old one ",
        (tls() != own).into(),
    );
    let id = begin(CLONE_SETTLS, KERNELS);
    say(
        b"  an address that no program can have ",
        has_memory(id).min(1),
    );
    let thread = begin(SIGCHLD, 0);
    must(thread);
    say(
        b"  one that says SIGCHLD has another process ",
        (get(&PROCESS) != me).into(),
    );
    say(b"    a wait for it ", wait(thread, WALL));

    title(b"calls that want a process, or a thread, and get the number of one that isn't its process's first");
    static ENOUGH: AtomicU32 = AtomicU32::new(0);
    extern "C" fn waits(_: u64) {
        while ENOUGH.load(Ordering::SeqCst) == 0 {
            call(FUTEX, [&raw const ENOUGH as u64]);
        }
    }
    let thread = Thread::new(waits, 0);
    let id = thread.id;
    let own = |which| must(call(which, [0]));
    say(b"  getpgid ", is(call(GETPGID, [id]), own(GETPGID)));
    say(b"  getsid ", is(call(GETSID, [id]), own(GETSID)));
    say(b"  setpgid ", call(SETPGID, [id, 0]));
    say(
        b"    into the group with this number ",
        call(SETPGID, [0, id]),
    );
    const RLIMIT_NOFILE: u64 = 7;
    let mut limits = [0u64; 2];
    let args = [id, RLIMIT_NOFILE, 0, limits.as_mut_ptr() as u64];
    say(b"  prlimit64 ", call(PRLIMIT64, args));
    let mut list = [0u64; 2];
    let [head, len] = [0, 1].map(|which| &raw mut list[which] as u64);
    say(
        b"  get_robust_list ",
        call(GET_ROBUST_LIST, [id, head, len]),
    );
    say(b"  a wait for it ", wait(id as i64, WALL));
    ENOUGH.store(1, Ordering::SeqCst);
    must(call(FUTEX, [&raw const ENOUGH as u64, 1, 1]));
    thread.join();

    title(b"a thread asks for a child");
    static CHILD: AtomicU64 = AtomicU64::new(0);
    extern "C" fn asks(_: u64) {
        let process = must(call(GETPID, []));
        let pipe = Pipe::new();
        let child = fork();
        if child == 0 {
            say(
                b"  the child's parent is the process ",
                is(call(GETPPID, []), process),
            );
            say(
                b"  it has one thread, and that has its number ",
                is(call(GETTID, []), must(call(GETPID, []))),
            );
            pipe.writer().give(1);
            exit(0)
        }
        pipe.reader().take();
        CHILD.store(child, Ordering::SeqCst);
        until(|| CHILD.load(Ordering::SeqCst) == 0);
    }
    const WNOTHREAD: u64 = 0x2000_0000;
    let thread = Thread::new(asks, 0);
    let child = until_some(|| Some(get(&CHILD) as i64).filter(|child| *child != 0));
    say(
        b"  the first thread waits for its own children only ",
        wait(child, WNOTHREAD),
    );
    say(b"  it waits for this child ", wait(child, 0));
    CHILD.store(0, Ordering::SeqCst);
    thread.join();

    let sleep = || loop {
        let word = AtomicU32::new(0);
        must(call(FUTEX, [&raw const word as u64]));
    };
    extern "C" fn sleeps(_: u64) {
        let word = AtomicU32::new(0);
        loop {
            must(call(FUTEX, [&raw const word as u64]));
        }
    }
    title(b"how a process with threads ends, and its code");
    status(
        b"  another thread says 7 with `exit_group` ",
        (7, 0),
        || {
            extern "C" fn ends(_: u64) {
                exit(7)
            }
            Thread::new(sleeps, 0);
            Thread::new(ends, 0);
            sleep()
        },
    );
    status(
        b"  the first one says it, and the others sleep ",
        (7, 0),
        || {
            Thread::new(sleeps, 0);
            Thread::new(sleeps, 0);
            exit(7)
        },
    );
    // `Thread::new` gives it a page in which the kernel puts a 0 when it has gone. The first thread asks for the same.
    static FIRST: AtomicU32 = AtomicU32::new(1);
    static PIPES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    const SET_TID_ADDRESS: u64 = if cfg!(target_arch = "x86_64") {
        218
    } else {
        96
    };
    /// `exit` ends one thread.
    fn leave(code: u64) -> ! {
        call(EXIT, [code]);
        loop {}
    }
    extern "C" fn goes_last(_: u64) {
        until(|| FIRST.load(Ordering::SeqCst) == 0);
        let [told, tells] = [0, 1].map(|which| PIPES[which].load(Ordering::SeqCst));
        let number = 1u64;
        let at = &raw const number as u64;
        must(call(WRITE, [tells, at, 8]));
        must(call(READ, [told, at, 8]));
        leave(5)
    }
    let ((told, tell), (hear, tells)) = (Pipe::ends(), Pipe::ends());
    PIPES[0].store(told.descriptor(), Ordering::SeqCst);
    PIPES[1].store(tells.descriptor(), Ordering::SeqCst);
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [tell.descriptor()]));
        must(call(SET_TID_ADDRESS, [&raw const FIRST as u64]));
        Thread::new(goes_last, 0);
        leave(3)
    }
    tells.close();
    told.close();
    hear.take();
    say(
        b"  the first one has said 3 with `exit`. The process has ended ",
        call(WAIT4, [child, 0, WNOHANG]),
    );
    tell.give(1);
    let status_of_both = end_of(child);
    say(
        b"    the last one says 5, and that is the end. Its code ",
        (status_of_both >> 8).into(),
    );
    say(b"    signal ", (status_of_both & 0x7f).into());
    if status_of_both != 5 << 8 {
        stop(
            b"  that isn't what it was to end with. Its status is ",
            status_of_both.into(),
        )
    }
    let (hears, tells) = Pipe::ends();
    PIPES[0].store(tells.descriptor(), Ordering::SeqCst);
    status(
        b"  another one writes nowhere ",
        (0, SIGSEGV as u32),
        || {
            no_core_dumps();
            extern "C" fn fails(_: u64) {
                // It has come so far. If it fails before, that is something else.
                Writer(PIPES[0].load(Ordering::SeqCst)).give(1);
                // SAFETY: it isn't. Nothing is there, and that is what this is for.
                unsafe { (NOWHERE as *mut u64).write_volatile(0) }
            }
            Thread::new(sleeps, 0);
            Thread::new(fails, 0);
            sleep()
        },
    );
    tells.close();
    hears.take();

    title(b"a thread runs another program");
    static PATH: AtomicU64 = AtomicU64::new(0);
    PATH.store(&raw const path as u64, Ordering::SeqCst);
    extern "C" fn runs(_: u64) {
        // SAFETY: the first thread has it on its stack, and sleeps for ever.
        let path = unsafe { *(PATH.load(Ordering::SeqCst) as *const &CStr) };
        again(path, c"after")
    }
    let child = fork();
    if child == 0 {
        Thread::new(sleeps, 0);
        Thread::new(runs, 0);
        sleep()
    }
    ended(child, 0);
}
/// After an `execve` by a thread that wasn't the first one. Its parent waits for the process with the old number.
fn after() {
    let me = must(call(GETPID, []));
    say(b"  it's the first thread now ", is(call(GETTID, []), me));
}

/// `siginfo_t` of a child that has ended. If nothing has come, nobody says anything.
fn say_end(info: &Info, child: i64) {
    say(b"    signal ", info.signal.into());
    say(b"      code ", info.code.into());
    say(
        b"      it's this child ",
        (i64::from(info.pid) == child).into(),
    );
    say(b"      its code at the end ", (info.value as u32).into());
}
fn signals() {
    for signal in [SIGCHLD, SIGUSR1, SIGURG, LAST_SIGNAL] {
        Action::heard(0).set(signal);
    }
    // They come when this program has waited, and don't end its wait.
    block_only(EVERY_ONE);
    let hears = |child: i64| {
        block_only(NONE_AT_ALL);
        block_only(EVERY_ONE);
        heard(|info, _| say_end(info, child))
    };
    title(b"what its parent hears when a child ends with 4");
    for (words, flags) in [
        (&b"  the child says SIGCHLD"[..], SIGCHLD),
        (b"  SIGUSR1", SIGUSR1),
        (b"  64", LAST_SIGNAL),
        (b"  nothing", 0),
    ] {
        title(words);
        let child = forks(flags, || exit(4));
        let mut status = 0u32;
        must(call(WAIT4, [must(child), &raw mut status as u64, WALL]));
        // A child tells its parent before the parent can find it: the signal is there already.
        hears(child);
    }
    title(b"a sibling ends. Whoever has asked for it says SIGUSR1 itself when it ends");
    let (pipe, stay) = (Pipe::new(), Pipe::new());
    let middle = forks(SIGUSR1, || {
        let sibling = clone(CLONE_PARENT | SIGURG, 0, 0);
        if sibling == 0 {
            exit(4)
        }
        pipe.writer().give(sibling);
        // Its parent ends it when that has heard of the sibling, or by going itself.
        stay.reader().wait();
    });
    must(middle);
    let stay = stay.writer();
    let sibling = pipe.reader().take();
    must(call(WAIT4, [must(sibling), 0, WALL]));
    title(b"  their parent hears");
    hears(sibling);
    must(call(KILL, [middle as u64, SIGKILL]));
    must(call(WAIT4, [middle as u64, 0, WALL]));
    stay.close();
    title(b"  and when the other one is killed");
    hears(middle);
    title(b"a thread ends, and it says SIGUSR1");
    let here = AtomicU32::new(1);
    let place = &raw const here as u64;
    extern "C" fn nothing_at_all(_: u64) {}
    must(clone_does(
        A_THREAD | CLONE_CHILD_CLEARTID | SIGUSR1,
        [place; 3],
        nothing_at_all,
        0,
    ));
    until(|| here.load(Ordering::SeqCst) == 0);
    hears(0);
    title(b"a process with two threads ends");
    let child = forks(SIGCHLD, || {
        Thread::new(nothing_at_all, 0).join();
        exit(4)
    });
    ended(must(child), 4);
    hears(child);
}
fn stack() {
    title(b"a stack for handlers. Whether the child has one");
    static ROOM: Memory<{ 16 * PAGE }> = Memory([0; 16 * PAGE]);
    const SS_DISABLE: u64 = 2;
    /// `stack_t`: where it is, flags, how large.
    type Stack = [u64; 3];
    let stack: Stack = [&raw const ROOM as u64, 0, 16 * PAGE as u64];
    must(call(SIGALTSTACK, [&raw const stack as u64]));
    extern "C" fn has_one(_: u64) {
        let mut stack: Stack = [0; 3];
        must(call(SIGALTSTACK, [0, &raw mut stack as u64]));
        exit((stack[1] != SS_DISABLE && stack[0] != 0).into())
    }
    for (words, flags) in [
        (&b"  a `fork` "[..], 0),
        (b"  CLONE_VM ", CLONE_VM),
        (b"  CLONE_VM and CLONE_VFORK ", CLONE_VM | CLONE_VFORK),
        (b"  CLONE_VFORK ", CLONE_VFORK),
    ] {
        let child = must(clone_does(flags, [0; 3], has_one, 0));
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64, WALL]));
        say(words, (status >> 8).into());
    }
    must(call(SIGALTSTACK, [0, 0]));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            without_children(mistakes);
            signal_at_the_end();
            numbers();
            without_effect();
        }
        b"pidfd" => without_children(pidfd),
        b"lends" => lends(),
        b"clears" => clears(),
        b"shares" => {
            shares(&[
                (b"CLONE_VM and CLONE_FILES", CLONE_VM | CLONE_FILES),
                (b"CLONE_VM and CLONE_FS", CLONE_VM | CLONE_FS),
                (b"CLONE_VM and CLONE_SIGHAND", CLONE_VM | CLONE_SIGHAND),
            ]);
            until_a_new_program(start.path);
        }
        b"closes" => closes(),
        b"folder" => folder(start.path),
        b"moves" => new_program_moves(),
        b"parent" => parent(),
        b"vfork" => vfork(start.path),
        b"old" => old(start.path),
        b"old-signals" => old_signals(),
        b"later" => later(),
        b"threads" => threads(start.path),
        b"after" => after(),
        b"signals" => signals(),
        b"stack" => stack(),
        _ => no_such_part(),
    }
}
