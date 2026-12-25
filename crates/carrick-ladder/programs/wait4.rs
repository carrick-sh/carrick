#![no_std]
#![no_main]

//! waitpid(2) and wait4(2), as `wait4` does both. A parent hears which child has ended, and how. Whom it waits for, whether it waits
//! at all and what it hears beside that is for its arguments to say.
//!
//! The page doesn't say which of two mistakes wins, nor whether a child is still there whose end couldn't be told. Real Linux has
//! answered that. If several children have ended, it doesn't say who comes first, so nobody asks that here.
//!
//! Without an argument, it waits for one child or for any, until that one ends. The other questions each have an argument: `options`,
//! `groups`, `usage`, `ignored` for a parent that doesn't want to hear of its children, `clones` and `clones-usr1` for children that
//! end without a signal or with another one than SIGCHLD, `last-signals` for what such a signal does to the parent, `after-exec` for
//! what becomes of it when the child or its parent runs another program, and `signals` for children that stop, go on or are killed, and
//! for a wait that a handler interrupts.

mod shared;
mod shared_signals;
use core::ffi::CStr;
use shared::*;
use shared_signals::*;

const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOTHREAD: u64 = 1 << 29;
const WALL: u64 = 1 << 30;
const WCLONE: u64 = 1 << 31;
/// But for the last one, which asks for children of another kind.
const EVERY: u64 = WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL;
/// Linux has no such option, not for this call.
const WRONG: u64 = 1 << 10;

const ANY: u64 = u64::MAX;
/// It has no opposite that is a process number too.
const LOWEST: u64 = 1 << 31;
/// What is in a place before the kernel writes to it. No child ends like this.
const OLD: u32 = 0x5a5a_5a5a;
static READ_ONLY: u32 = OLD;

/// A child that begins here too. 0 in the child, and the child's number in its parent. It ends with this signal, or with none.
fn clone(signal: u64) -> u64 {
    must(call(CLONE, [signal]))
}
/// A child that ends at once.
fn ends_with(code: u64) -> u64 {
    let child = clone(SIGCHLD);
    if child == 0 {
        exit(code)
    }
    child
}
/// A child that lives until its parent lets it go, or has gone itself.
struct Living {
    child: u64,
    go: Writer,
}
impl Living {
    fn new(signal: u64, code: u64) -> Living {
        let go = Pipe::new();
        let child = clone(signal);
        if child == 0 {
            go.reader().wait();
            exit(code)
        }
        Living {
            child,
            go: go.writer(),
        }
    }
    /// From here on it ends, sooner or later.
    fn let_go(self) -> u64 {
        self.go.give(0);
        self.go.close();
        self.child
    }
}
fn wait(whom: u64, options: u64) -> (i64, u32) {
    let mut status = OLD;
    let answer = call(WAIT4, [whom, &raw mut status as u64, options]);
    (answer, status)
}
/// A wait that must find nobody, while a child lives that only this process can let go. If a kernel finds that one all the same, this
/// must not sleep. So it sleeps only after a wait that doesn't has found nobody.
///
/// Without an argument, the program does without WNOHANG. There, all other children have been let go before such a wait.
fn wait_for_nobody(whom: u64, options: u64) -> (i64, u32) {
    match wait(whom, options | WNOHANG) {
        (..0, _) => wait(whom, options),
        somebody => somebody,
    }
}
fn say_nobody(words: &[u8], whom: u64, options: u64) {
    let (answer, status) = wait_for_nobody(whom, options);
    say(words, answer);
    say(b"    the status ", status.into());
}
/// Whether the call has told this child's number, and how that one has ended.
fn say_wait(words: &[u8], whom: u64, options: u64, child: u64) {
    let (answer, status) = wait(whom, options);
    say(words, is(answer, child));
    say(b"    the status ", status.into());
}

/// The status has the lowest 8 bits of what the child has said, in its second byte.
fn how_it_ended() {
    title(b"a child ends with a number, and its parent hears of it");
    for (words, code) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  127 ", 127),
        (b"  128 ", 128),
        (b"  255 ", 255),
        (b"  256 ", 256),
        (b"  257 ", 257),
        (b"  2^31 - 1 ", i32::MAX as u64),
        (b"  -1 ", u64::MAX),
        (b"  2^32 + 3 ", 1 << 32 | 3),
    ] {
        let child = ends_with(code);
        say_wait(words, child, 0, child);
    }
    let child = clone(SIGCHLD);
    if child == 0 {
        // SAFETY: it doesn't come back. Nothing is there, and that is why the child does it.
        unsafe { (NOWHERE as *const u8).read_volatile() };
        exit(0)
    }
    let (answer, status) = wait(child, 0);
    say(b"a child reads where nothing is ", is(answer, child));
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    say(
        b"    the status, without its bit 128 ",
        (status & !128).into(),
    );
}
fn which_one() {
    let last = Living::new(SIGCHLD, 1);
    let first = ends_with(2);
    title(b"two children, and only the second one ends");
    say_wait(b"  a wait for any tells the second ", ANY, 0, first);
    let last = last.let_go();
    title(b"the first one ends too");
    say_wait(b"  once more for the second ", first, 0, first);
    say_wait(b"  a wait for any ", ANY, 0, last);
    say_wait(b"  once more for any ", ANY, 0, last);
    title(b"two children, and both end");
    let (one, other) = (ends_with(3), ends_with(4));
    say_wait(b"  a wait for the second ", other, 0, other);
    say_wait(b"  a wait for the first ", one, 0, one);
    title(b"one child");
    let child = ends_with(5);
    say_wait(b"  by the low half of its number ", HIGH | child, 0, child);
    let child = ends_with(6);
    let answer = call(WAIT4, [child]);
    say(b"  without a place for the status ", is(answer, child));
    say_wait(b"  once more ", child, 0, child);
}
/// Who is no child of a process that has one.
fn no_child() {
    let (numbers, go) = (Pipe::new(), Pipe::new());
    let me = must(call(GETPID, []));
    let sibling = ends_with(7);
    let child = clone(SIGCHLD);
    if child == 0 {
        let (numbers, go) = (numbers.writer(), go.reader());
        let its = ends_with(8);
        title(b"a child waits, and has a child of its own");
        say_wait(b"  for its parent ", me, 0, me);
        say_wait(b"  for its parent's other child ", sibling, 0, sibling);
        numbers.give(its as i64);
        go.take();
        say_wait(b"  for its own child ", its, 0, its);
        exit(9)
    }
    let (numbers, go) = (numbers.reader(), go.writer());
    let its = numbers.take() as u64;
    title(b"a process waits, and has two children");
    say_wait(
        b"  for its child's child, which is still there ",
        its,
        0,
        its,
    );
    go.give(0);
    // The child writes one more line, and this process must not write then.
    say_wait(b"  for its child ", child, 0, child);
    say_wait(b"  for itself ", me, 0, me);
    say_wait(b"  for a number that nobody can have ", NOBODY, 0, NOBODY);
    say_wait(b"  for the largest number ", i32::MAX as u64, 0, 0);
    say_wait(b"  for its other child ", sibling, 0, sibling);
}
fn wrong_places() {
    let read_only = &raw const READ_ONLY as u64;
    for (words, bad) in [
        (&b"a place for the status where nothing is"[..], NOWHERE),
        (b"a place in the kernel's memory", KERNELS),
        (b"a place where one may only read", read_only),
    ] {
        title(words);
        let child = ends_with(1);
        let answer = call(WAIT4, [child, bad]);
        say(b"  a wait for a child that ends ", is(answer, child));
        say_wait(b"  and then once more for it ", child, 0, child);
        say(b"  a wait without a child ", call(WAIT4, [ANY, bad]));
    }
    // SAFETY: it is always there.
    let there = unsafe { (&raw const READ_ONLY).read_volatile() };
    say(b"changed where one may only read ", (there != OLD).into());
}

fn options() {
    title(b"no child, and each option alone");
    for bit in 0..33 {
        say(b"  bit ", bit);
        say(b"    ", wait_for_nobody(ANY, 1 << bit).0);
    }
    title(b"a child that lives, and WNOHANG with each other option");
    let living = Living::new(SIGCHLD, 1);
    for bit in 1..33 {
        say(b"  bit ", bit);
        say(b"    ", wait(living.child, WNOHANG | 1 << bit).0);
    }
    say_wait(
        b"WNOHANG and a child that lives ",
        living.child,
        WNOHANG,
        living.child,
    );
    say_wait(b"  any child ", ANY, WNOHANG, living.child);
    say_wait(b"  nobody's number ", NOBODY, WNOHANG, NOBODY);
    say_wait(b"  all that there are ", living.child, EVERY, living.child);
    say_nobody(b"a wrong option ", living.child, WRONG);
    say_nobody(b"  beside a right one ", living.child, WNOHANG | WRONG);
    say_nobody(b"  and nobody's number ", NOBODY, WRONG);
    say_nobody(b"  and the lowest number ", LOWEST, WRONG);
    let bad = [living.child, NOWHERE, WNOHANG | WRONG, NOWHERE];
    say(b"  and no place for an answer ", call(WAIT4, bad));
    let bad = [living.child, NOWHERE, WNOHANG];
    say(
        b"WNOHANG, a child that lives, no place for its status ",
        call(WAIT4, bad),
    );
    let child = living.let_go();
    has_ended(child);
    say_wait(b"WNOHANG, and it has ended ", child, WNOHANG, child);
    say_nobody(b"  and once more ", child, WNOHANG);
    let child = ends_with(2);
    has_ended(child);
    say_wait(
        b"any child, with all options that there are ",
        ANY,
        EVERY,
        child,
    );
    let child = ends_with(3);
    say_wait(
        b"a wait that sleeps, with all options but WNOHANG ",
        child,
        EVERY & !WNOHANG,
        child,
    );
}
/// Each process group has the number of the process that began it: setpgid(2).
fn groups() {
    title(b"no child");
    say_nobody(b"  a wait for the caller's own group ", 0, 0);
    say_nobody(b"  for nobody's group ", NOBODY.wrapping_neg(), 0);
    say_nobody(b"  for the lowest number ", LOWEST, 0);
    say_nobody(b"  the same, and WNOHANG ", LOWEST, WNOHANG);
    let apart = Living::new(SIGCHLD, 1);
    let group = apart.child.wrapping_neg();
    say(
        b"a child gets a group of its own ",
        call(SETPGID, [apart.child, apart.child]),
    );
    say_wait(b"  a wait for the caller's group ", 0, WNOHANG, apart.child);
    say_wait(b"  for the child's group ", group, WNOHANG, apart.child);
    say_wait(b"  for any child ", ANY, WNOHANG, apart.child);
    let with_it = Living::new(SIGCHLD, 2);
    say(
        b"another one joins it ",
        call(SETPGID, [with_it.child, apart.child]),
    );
    let here = ends_with(3);
    say_wait(
        b"a third one stays, and a wait for the caller's group ",
        0,
        0,
        here,
    );
    say_nobody(b"  once more ", 0, 0);
    let with_it = with_it.let_go();
    // If a kernel hasn't let it into that group, only the first one is there, and a wait that sleeps would never end.
    has_ended(with_it);
    say_wait(
        b"the second one ends, a wait for its group ",
        group,
        WNOHANG,
        with_it,
    );
    say_nobody(b"  for a group with its number ", with_it.wrapping_neg(), 0);
    let apart = apart.let_go();
    say_wait(
        b"the first one ends, a wait for its group ",
        group,
        0,
        apart,
    );
    say_nobody(b"  once more ", group, 0);
    say_nobody(b"  for the lowest number ", LOWEST, 0);
    let late = Living::new(SIGCHLD, 4);
    say(
        b"a child goes to a group of its own ",
        call(SETPGID, [late.child, 0]),
    );
    let late = late.let_go();
    say_wait(
        b"  and ends there, a wait for that group ",
        late.wrapping_neg(),
        0,
        late,
    );
}
/// getrusage(2) has `struct rusage`: the times first, each in seconds and microseconds, and then 14 numbers. How much memory a child has
/// had isn't asked here, because Linux says 0 for a small one, or not.
const NUMBERS: usize = 18;
/// Longer than that, so that one sees whether the kernel stops.
type Usage = [u64; NUMBERS + 2];
const OLD_USAGE: Usage = [0x5a5a_5a5a_5a5a_5a5a; NUMBERS + 2];
fn wait_for(whom: u64, options: u64, status: &mut u32, usage: &mut Usage) -> i64 {
    let places = [&raw mut *status as u64, usage.as_mut_ptr() as u64];
    call(WAIT4, [whom, places[0], options, places[1]])
}
fn usage() {
    let mut usage = OLD_USAGE;
    let mut status = OLD;
    let living = Living::new(SIGCHLD, 1);
    let answer = wait_for(living.child, WNOHANG, &mut status, &mut usage);
    say(b"WNOHANG, a child that lives ", answer);
    say(
        b"  the place for the usage is as before ",
        (usage == OLD_USAGE).into(),
    );
    let bad = [living.child, NOWHERE, WNOHANG, NOWHERE];
    say(b"  no place for an answer ", call(WAIT4, bad));
    let child = living.let_go();
    let answer = wait_for(child, 0, &mut status, &mut usage);
    say(b"a child that ends ", is(answer, child));
    say(b"  its status ", status.into());
    say(
        b"  microseconds, below a million, as a program ",
        (usage[1] < 1_000_000).into(),
    );
    say(b"  and in the kernel ", (usage[3] < 1_000_000).into());
    say(
        b"  it has had faults, but no 2^40 ",
        (0 < usage[8] && usage[8] < 1 << 40).into(),
    );
    for (words, at) in [
        (&b"  ru_ixrss "[..], 5),
        (b"  ru_idrss ", 6),
        (b"  ru_isrss ", 7),
        (b"  ru_nswap ", 10),
        (b"  ru_msgsnd ", 13),
        (b"  ru_msgrcv ", 14),
        (b"  ru_nsignals ", 15),
    ] {
        say(words, usage[at] as i64);
    }
    let (numbers, behind) = usage.split_at(NUMBERS);
    let old = |all: &[u64]| all.iter().filter(|word| **word == OLD_USAGE[0]).count() as i64;
    say(b"  numbers that nobody has written ", old(numbers));
    say(
        b"  the memory behind it has changed ",
        behind.len() as i64 - old(behind),
    );
    usage = OLD_USAGE;
    say(b"no child ", wait_for(ANY, 0, &mut status, &mut usage));
    say(
        b"  the place for the usage is as before ",
        (usage == OLD_USAGE).into(),
    );
    let child = ends_with(2);
    let answer = call(WAIT4, [child, 0, 0, usage.as_mut_ptr() as u64]);
    say(b"the usage and no status ", is(answer, child));
    say(b"  it is there ", (usage != OLD_USAGE).into());
    for (words, bad) in [
        (&b"a place for the usage where nothing is "[..], NOWHERE),
        (b"a place in the kernel's memory ", KERNELS),
        (
            b"a place where one may only read ",
            main as *const () as u64,
        ),
    ] {
        let child = ends_with(3);
        status = OLD;
        let answer = call(WAIT4, [child, &raw mut status as u64, 0, bad]);
        say(words, is(answer, child));
        say(b"  the status ", status.into());
        say_wait(b"  and then once more for this child ", child, 0, child);
        usage = OLD_USAGE;
        let child = ends_with(4);
        let answer = call(WAIT4, [child, bad, 0, usage.as_mut_ptr() as u64]);
        say(b"  that is the place for the status ", is(answer, child));
        say(b"    the usage is there ", (usage != OLD_USAGE).into());
    }
}
/// What a parent says about SIGCHLD: a handler or one of these two, and flags. Nobody reads the rest without a handler.
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SA_NOCLDWAIT: u64 = 2;
fn sigaction(signal: u64, handler: u64, flags: u64) {
    let action = [handler, flags, 0, 0];
    must(call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8]));
}
fn ignored() {
    for (words, handler, flags) in [
        (&b"SIGCHLD is ignored"[..], SIG_IGN, 0),
        (b"SIGCHLD has SA_NOCLDWAIT", SIG_DFL, SA_NOCLDWAIT),
        (b"both", SIG_IGN, SA_NOCLDWAIT),
    ] {
        let before = ends_with(1);
        has_ended(before);
        title(words);
        sigaction(SIGCHLD, handler, flags);
        say_wait(b"  a child that had ended before ", before, 0, before);
        let child = ends_with(2);
        say_wait(b"  a child that ends ", child, 0, child);
        let (one, other) = (Living::new(SIGCHLD, 3), Living::new(SIGCHLD, 4));
        say_wait(
            b"  WNOHANG, and two children live ",
            ANY,
            WNOHANG,
            one.child,
        );
        let one = one.let_go();
        has_ended(one);
        say_wait(b"  WNOHANG for one that has ended ", one, WNOHANG, one);
        say_wait(
            b"  WNOHANG, and the other one lives ",
            ANY,
            WNOHANG,
            other.child,
        );
        let other = other.let_go();
        say_wait(b"  a wait for any, and that one ends ", ANY, 0, other);
        // It ends while this process ignores the signal, or after that. So it isn't the last one here.
        sigaction(SIGCHLD, SIG_DFL, 0);
        let child = ends_with(5);
        say_wait(b"  as before again, a child that ends ", child, 0, child);
    }
}
/// clone(2): the lowest byte of the flags is the signal that the parent gets at the child's end. For wait4, a child with another one
/// than SIGCHLD is a clone.
fn clones<const N: usize>(each: [(&[u8], u64); N]) {
    for (words, signal) in each {
        title(words);
        let living = Living::new(signal, 1);
        for (words, options) in [
            (&b"  it lives, WNOHANG "[..], 0),
            (b"  and __WCLONE ", WCLONE),
            (b"  and __WALL ", WALL),
            (b"  and both ", WALL | WCLONE),
        ] {
            say(words, wait(living.child, WNOHANG | options).0);
            say(b"    any child ", wait(ANY, WNOHANG | options).0);
        }
        let child = living.let_go();
        // With the right one of these two, a wait for it sleeps until it ends.
        let (right, other) = if signal == SIGCHLD {
            (0, WCLONE)
        } else {
            (WCLONE, 0)
        };
        say_wait(
            b"  it ends, and a wait for the other kind ",
            child,
            other,
            child,
        );
        say_wait(b"  for its own kind ", child, right, child);
        say_wait(b"  once more, for all kinds ", child, WALL, child);
        let child = clone(signal);
        if child == 0 {
            exit(2)
        }
        say_wait(b"  another one, for all kinds ", ANY, WALL, child);
    }
}

/// Waits until that has happened to this child, or to any, and leaves it to be told again: waitid(2).
fn has(child: u64, what: u64) {
    const P_ALL: u64 = 0;
    const P_PID: u64 = 1;
    const WNOWAIT: u64 = 1 << 24;
    let whom = if child == ANY { P_ALL } else { P_PID };
    must(call(WAITID, [whom, child, 0, what | WNOWAIT]));
}
const WEXITED: u64 = 4;

/// clone(2) says that a child can send its parent any signal when it ends, and not what that does. On real Linux it does what it would
/// if `kill` had sent it. This has to be the first process of its container: it gets the children that others leave behind, and lives through
/// each signal without a handler.
fn last_signals() {
    if must(call(GETPID, [])) != 1 {
        title(b"this has to be process 1");
        exit(2)
    }
    let one = |signal: u64, code: u64| {
        let child = clone(signal);
        if child == 0 {
            exit(code)
        }
        has(child, WEXITED | WALL);
        child
    };
    block_only(NONE_AT_ALL);
    title(b"a parent waits, and its child ends with a signal for it");
    for signal in [
        SIGTERM,
        SIGUSR1,
        SIGKILL,
        LAST_SIGNAL,
        SIGCONT,
        SIGURG,
        SIGCHLD,
    ] {
        let parent = clone(SIGCHLD);
        if parent == 0 {
            one(signal, 1);
            exit(7)
        }
        say(b"  signal ", signal as i64);
        say_wait(b"    how that has ended ", parent, 0, parent);
        // Its own child, unless it has none any more.
        say(b"    and the child ", wait(ANY, 0).1.into());
    }
    title(b"a parent ignores it, and sleeps in a wait for the child");
    Action::plain(IGNORE).set(SIGUSR1);
    let child = Living::new(SIGUSR1, 3).let_go();
    say_wait(b"  ", child, WALL, child);
    let both = only(SIGUSR1) | only(SIGCHLD);
    block_only(both);
    title(b"SIGCHLD is held back, and a child ends without a signal");
    let child = one(0, 2);
    say_set(b"  these wait ", waiting());
    say_wait(b"  the child ", child, WALL, child);
    title(b"both are held back. One is ignored, and the child leaves an orphan");
    let child = clone(SIGUSR1);
    if child == 0 {
        // Process 1 hears of this one by SIGCHLD all the same.
        one(SIGUSR1, 5);
        exit(4)
    }
    has(child, WEXITED | WALL);
    say_set(b"  these wait ", waiting());
    say_wait(b"  the child ", child, WALL, child);
    say(b"  the orphan ", wait(ANY, 0).1.into());
    title(b"both are ignored");
    for signal in [SIGUSR1, SIGCHLD] {
        Action::plain(IGNORE).set(signal)
    }
    say_set(b"  these wait ", waiting());
    let child = one(SIGUSR1, 6);
    say_wait(b"  a child ", child, WALL, child);
    let child = clone(SIGCHLD);
    if child == 0 {
        exit(6)
    }
    say(b"  one with SIGCHLD ", wait(child, 0).0);
    say_set(b"  these wait ", waiting());
    title(b"process 1 of a container has no handler, and lives");
    Action::plain(DEFAULT).set(SIGUSR1);
    block_only(NONE_AT_ALL);
    for signal in [SIGTERM, SIGKILL, SIGSTOP] {
        let child = one(signal, 8);
        say_wait(b"  ", child, WALL, child);
    }
}

/// execve(2) says that the last signal is SIGCHLD again once a child runs another program. It doesn't say what becomes of the children
/// that the caller has already, nor what an `execve` does that fails.
fn after_exec(path: &'static CStr) {
    block_only(only(SIGTERM) | only(SIGCHLD));
    let child_that = |does: fn(&'static CStr)| {
        let child = clone(SIGTERM);
        if child == 0 {
            does(path);
            exit(3)
        }
        what_it_sends(child);
        // Whatever still waits is thrown away.
        for signal in [SIGTERM, SIGCHLD] {
            Action::plain(IGNORE).set(signal);
            Action::plain(DEFAULT).set(signal);
        }
    };
    title(b"a child with SIGTERM ends");
    child_that(|_| ());
    title(b"its execve fails, and it ends");
    child_that(|_| {
        let nowhere = c"/no such file".as_ptr();
        say(b"  its execve ", call(EXECVE, [nowhere as u64]))
    });
    title(b"it runs another program, and that ends");
    child_that(|path| again(path, c"ends"));
    title(b"its parent runs another program, and then it ends");
    let parent = fork();
    if parent == 0 {
        // The new program has the pipe's end too, and learns its number from its argument.
        let go = Living::new(SIGTERM, 3).go;
        let part = [LETS_GO, b'0' + go.0 as u8, 0];
        let part = CStr::from_bytes_with_nul(&part);
        again(path, part.unwrap_or(c"no number"))
    }
    ended(parent, 0);
}
const LETS_GO: u8 = b'>';
/// This child ends, or the only one. Which signal comes, and does a wait see it that asks for ordinary children only?
fn what_it_sends(child: u64) {
    has(child, WEXITED | WALL);
    say_set(b"  these wait ", waiting());
    let (answer, status) = wait(child, 0);
    say(b"  a plain wait ", answer.min(1));
    say(b"    the status ", status.into());
    say(b"  one for all kinds ", wait(child, WALL).0.min(1));
}

fn signals() {
    let send = |child: u64, signal: u64| _ = must(call(KILL, [child, signal]));
    block_only(NONE_AT_ALL);
    for signal in [SIGTERM, SIGUSR1, LAST_SIGNAL, SIGCHLD] {
        Action::plain(DEFAULT).set(signal);
    }
    title(b"a signal ends a child");
    for signal in [SIGTERM, SIGUSR1, SIGKILL, LAST_SIGNAL] {
        let Living { child, go: _go } = Living::new(SIGCHLD, 0);
        send(child, signal);
        say_wait(b"  its parent waits ", child, 0, child);
    }
    title(b"a child is stopped");
    let Living { child, go: _go } = Living::new(SIGCHLD, 0);
    let say_look = |words: &[u8], options: u64| say_wait(words, child, options | WNOHANG, child);
    send(child, SIGSTOP);
    has(child, WUNTRACED);
    say_look(b"  no option ", 0);
    say_look(b"  WCONTINUED ", WCONTINUED);
    say_wait(b"  WUNTRACED, for any child ", ANY, WUNTRACED, child);
    say_look(b"  once more ", WUNTRACED);
    title(b"it goes on");
    send(child, SIGCONT);
    has(child, WCONTINUED);
    say_look(b"  no option ", 0);
    say_look(b"  WUNTRACED ", WUNTRACED);
    say_wait(b"  WCONTINUED, for any child ", ANY, WCONTINUED, child);
    say_look(b"  once more ", WCONTINUED);
    title(b"it's stopped and goes on, and nobody waits in between");
    send(child, SIGSTOP);
    has(child, WUNTRACED);
    send(child, SIGCONT);
    has(child, WCONTINUED);
    say_look(b"  WUNTRACED ", WUNTRACED);
    say_look(b"  WUNTRACED and WCONTINUED ", WUNTRACED | WCONTINUED);
    say_look(b"  once more ", WUNTRACED | WCONTINUED);
    title(b"it's stopped and killed, and nobody waits in between");
    send(child, SIGSTOP);
    has(child, WUNTRACED);
    send(child, SIGKILL);
    has(child, WEXITED);
    say_look(b"  WUNTRACED ", WUNTRACED);
    title(b"SIGCHLD has a handler. A wait hears of its child all the same");
    Action::heard(0).set(SIGCHLD);
    let child = ends_with(5);
    say_wait(b"  ", child, 0, child);
    say_heard(b"  heard ");
    // From here on no end of a child interrupts a call. Under `refuses calls`, each one waits for whoever listens there.
    Action::plain(DEFAULT).set(SIGCHLD);
    title(b"another signal comes again and again");
    let counts = Counts::new();
    counts.action(0).set(SIGUSR1);
    let living = Living::new(SIGCHLD, 6);
    let caller = Caller::new(SIGUSR1);
    let (answer, status) = wait(living.child, 0);
    // Nor does this signal from here on, but it can still end this very call.
    const EINTR: i64 = -4;
    let goes_on = counts.action(SA_RESTART);
    let goes_on = &raw const goes_on as u64;
    while call(RT_SIGACTION, [SIGUSR1, goes_on, 0, SET_LEN]) == EINTR {}
    caller.enough();
    say(b"  ", answer);
    say(b"    the status ", status.into());
    let child = living.let_go();
    say_wait(b"  nobody sends it any more ", child, 0, child);
    counts.action(SA_RESTART).set(SIGUSR1);
    let caller = Caller::new(SIGUSR1);
    let child = clone(SIGCHLD);
    if child == 0 {
        // Its parent hears some more first.
        counts.wait_for_more(20);
        exit(7)
    }
    say_wait(b"  with SA_RESTART ", child, 0, child);
    caller.enough();
}
const SA_RESTART: u64 = 0x1000_0000;

fn main(start: Start) {
    match start.part {
        b"" => {
            how_it_ended();
            which_one();
            no_child();
            wrong_places();
        }
        b"options" => options(),
        b"groups" => groups(),
        b"usage" => usage(),
        b"ignored" => ignored(),
        b"clones" => clones([
            (b"a child that ends with SIGCHLD", SIGCHLD),
            (b"a child that ends without a signal", 0),
        ]),
        b"clones-usr1" => {
            // It would end this process.
            sigaction(SIGUSR1, SIG_IGN, 0);
            clones([(b"a child that ends with SIGUSR1", SIGUSR1)])
        }
        b"last-signals" => last_signals(),
        b"after-exec" => after_exec(start.path),
        b"ends" => exit(4),
        [LETS_GO, number @ b'0'..=b'9'] => {
            let go = Writer((number - b'0').into());
            go.give(0);
            go.close();
            // Nobody has told it which child it has.
            what_it_sends(ANY)
        }
        b"signals" => signals(),
        _ => no_such_part(),
    }
}
