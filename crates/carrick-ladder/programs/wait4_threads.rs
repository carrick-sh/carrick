#![no_std]
#![no_main]

//! wait(2) in a process with several threads. The page says: "since Linux 2.4, a thread can, and by default will, wait on children of
//! other threads in the same thread group", and `__WNOTHREAD` is for whoever doesn't want that. It doesn't say who hears of a child that
//! two threads wait for, or what a sleeper hears whose last child somebody else has taken. Real Linux has answered that.
//!
//! Who of two gets a child is open, so nobody prints that: it says how many have got one, and how many heard of none.
//!
//! What becomes of a sleeper whose group loses its last child to another group is for `regroup`: Linux lets it sleep on. So here a child
//! only comes to the group that a thread waits for.
//!
//! - `wait4_threads` asks each question once.
//! - `wait4_threads crowd` lets six threads wait for many children that end at once.
//! - `wait4_threads whose` asks which thread's child one is, when `__WNOTHREAD` wants to know: also once its thread has gone, and for an
//!   orphan.
//! - `wait4_threads order` asks in which order a wait finds the children of several threads.
//!   If their process ends, its threads go in any order, and so do the children come to another process. Nobody asks about that here.
//! - `wait4_threads sleeps` asks what wakes a thread that sleeps with `__WNOTHREAD`, and `wait4_threads group` asks that about one which
//!   waits for a group. Each looks for half a second whether a sleeper sleeps on. They are cases of their own, so that no other question
//!   takes so long at each place where `tests/stumble.rs` lets it stumble.
//! - `wait4_threads older` asks what a child sends when it ends that is older than its parent's execve(2), also once another thread has it.
//! - `wait4_threads sibling` asks the same about a sibling that a child has made with CLONE_PARENT.

use core::ffi::CStr;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const ECHILD: i64 = -10;
const ANY: u64 = -1i64 as u64;
const WNOTHREAD: u64 = 0x2000_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 1 << 24;
const P_PID: u64 = 1;
const DUP3: u64 = number(292, 24);

/// A thread that waits, and what it has heard.
struct Waiter {
    whom: AtomicU64,
    options: AtomicU64,
    answer: AtomicI64,
    status: AtomicU32,
}
static WAITERS: [Waiter; 3] = [const {
    Waiter {
        whom: AtomicU64::new(0),
        options: AtomicU64::new(0),
        answer: AtomicI64::new(0),
        status: AtomicU32::new(0),
    }
}; 3];
static ABOUT_TO_WAIT: AtomicUsize = AtomicUsize::new(0);
/// So many threads wait like this. They sleep by now, or are about to. The answers are the same if one is late.
#[track_caller]
fn wait_here<const MANY: usize>(whom: u64, options: u64) -> [Thread; MANY] {
    extern "C" fn waits(which: u64) {
        let of = &WAITERS[which as usize];
        let mut status = 0u32;
        let (whom, options) = (
            of.whom.load(Ordering::SeqCst),
            of.options.load(Ordering::SeqCst),
        );
        ABOUT_TO_WAIT.fetch_add(1, Ordering::SeqCst);
        let answer = call(WAIT4, [whom, &raw mut status as u64, options]);
        of.answer.store(answer, Ordering::SeqCst);
        of.status.store(status, Ordering::SeqCst);
    }
    ABOUT_TO_WAIT.store(0, Ordering::SeqCst);
    let threads = core::array::from_fn(|which| {
        WAITERS[which].whom.store(whom, Ordering::SeqCst);
        WAITERS[which].options.store(options, Ordering::SeqCst);
        Thread::new(waits, which as u64)
    });
    until(|| ABOUT_TO_WAIT.load(Ordering::SeqCst) == MANY);
    a_moment();
    threads
}
/// What they have all heard, once they are done: how many got one of these children, how many heard that there is none, and the sum of
/// the ends they were told.
#[track_caller]
fn say_all<const MANY: usize>(threads: [Thread; MANY], children: &[u64]) {
    threads.into_iter().for_each(Thread::join);
    let heard = || {
        WAITERS[..MANY]
            .iter()
            .map(|of| of.answer.load(Ordering::SeqCst))
    };
    let got = heard()
        .filter(|&answer| children.iter().any(|&child| answer == child as i64))
        .count();
    let none = heard().filter(|&answer| answer == ECHILD).count();
    say(b"    have got one ", got as i64);
    say(b"    heard that there is none ", none as i64);
    say(
        b"    the ends together ",
        WAITERS[..MANY]
            .iter()
            .map(|of| i64::from(of.status.load(Ordering::SeqCst)))
            .sum(),
    );
    if got + none != MANY {
        heard().for_each(|answer| say(b"    an answer ", answer))
    }
}

/// A child that ends with this code when somebody says so, or when nobody can say it any more.
struct Child {
    id: u64,
    go: Writer,
}
impl Child {
    #[track_caller]
    fn new(code: u64) -> Child {
        let (hears, go) = Pipe::ends();
        let id = fork();
        if id == 0 {
            must(call(CLOSE, [go.0]));
            hears.take();
            exit(code)
        }
        hears.close();
        Child { id, go }
    }
    /// It ends now. Whoever waits for it hears of it.
    #[track_caller]
    fn ends(self) {
        self.go.give(1);
        self.go.close();
    }
}
/// A child of another thread, which has a place for the number.
static MADE: AtomicU64 = AtomicU64::new(0);
static STEP: AtomicU32 = AtomicU32::new(0);
extern "C" fn makes_one(code: u64) {
    let child = fork();
    if child == 0 {
        exit(code)
    }
    MADE.store(child, Ordering::SeqCst);
    STEP.store(1, Ordering::SeqCst);
}

fn whose_child_it_is() {
    title(b"another thread's child has ended");
    extern "C" fn makes_and_takes(code: u64) {
        makes_one(code);
        until(|| STEP.load(Ordering::SeqCst) == 2);
        let child = MADE.load(Ordering::SeqCst);
        say(
            b"  its own thread, with __WNOTHREAD ",
            is(call(WAIT4, [child, 0, WNOTHREAD]), child),
        );
    }
    let thread = Thread::new(makes_and_takes, 1);
    until(|| STEP.load(Ordering::SeqCst) == 1);
    let child = MADE.load(Ordering::SeqCst);
    has_ended(child);
    say(
        b"  this thread, with __WNOTHREAD ",
        call(WAIT4, [child, 0, WNOTHREAD]),
    );
    say(b"    for any child ", call(WAIT4, [ANY, 0, WNOTHREAD]));
    say(
        b"    and with WNOHANG ",
        call(WAIT4, [ANY, 0, WNOTHREAD | WNOHANG]),
    );
    let mut info = Info::EMPTY;
    let at = &raw mut info as u64;
    say(
        b"    waitid ",
        call(WAITID, [P_PID, child, at, WEXITED | WNOTHREAD]),
    );
    STEP.store(2, Ordering::SeqCst);
    thread.join();
    say(b"  then there is none ", call(WAIT4, [child]));

    STEP.store(0, Ordering::SeqCst);
    let thread = Thread::new(makes_one, 2);
    until(|| STEP.load(Ordering::SeqCst) == 1);
    let child = MADE.load(Ordering::SeqCst);
    say(b"  this thread, without it ", end_of(child).into());
    thread.join();

    title(b"a child whose own thread has gone");
    STEP.store(0, Ordering::SeqCst);
    let thread = Thread::new(makes_one, 3);
    let id = thread.id;
    thread.join();
    has_left(id);
    let child = MADE.load(Ordering::SeqCst);
    has_ended(child);
    let mut status = 0u32;
    let answer = call(WAIT4, [child, &raw mut status as u64, WNOTHREAD]);
    say(
        b"  the only thread left, with __WNOTHREAD ",
        is(answer, child),
    );
    say(b"    its end ", status.into());

    title(b"a thread isn't a child");
    static STAYS: AtomicU32 = AtomicU32::new(0);
    extern "C" fn stays(_: u64) {
        until(|| STAYS.load(Ordering::SeqCst) == 1)
    }
    let thread = Thread::new(stays, 0);
    for (words, options) in [
        (&b"  wait4 "[..], 0),
        (b"  with __WCLONE ", WCLONE),
        (b"  with __WALL ", WALL),
    ] {
        say(words, call(WAIT4, [thread.id, 0, options]))
    }
    STAYS.store(1, Ordering::SeqCst);
    thread.join();
}

fn several_wait() {
    title(b"two threads wait for one child");
    title(b"  by its number");
    let child = Child::new(1);
    let (id, waiters) = (child.id, wait_here::<2>(child.id, 0));
    child.ends();
    say_all(waiters, &[id]);
    title(b"  for any");
    let child = Child::new(2);
    let (id, waiters) = (child.id, wait_here::<2>(ANY, 0));
    child.ends();
    say_all(waiters, &[id]);

    title(b"three threads wait for any, and two children end");
    let children = [Child::new(1), Child::new(2)];
    let (ids, waiters) = (
        children.each_ref().map(|child| child.id),
        wait_here::<3>(ANY, 0),
    );
    children.into_iter().for_each(Child::ends);
    say_all(waiters, &ids);

    title(b"two threads look with WNOWAIT, and leave it there");
    let child = Child::new(4);
    let id = child.id;
    static WHOM: AtomicU64 = AtomicU64::new(0);
    static LOOKED: AtomicU32 = AtomicU32::new(0);
    extern "C" fn looks(_: u64) {
        let mut info = Info::EMPTY;
        let at = &raw mut info as u64;
        ABOUT_TO_WAIT.fetch_add(1, Ordering::SeqCst);
        must(call(
            WAITID,
            [P_PID, WHOM.load(Ordering::SeqCst), at, WEXITED | WNOWAIT],
        ));
        if info.signal == SIGCHLD as i32 {
            LOOKED.fetch_add(1, Ordering::SeqCst);
        }
    }
    WHOM.store(id, Ordering::SeqCst);
    ABOUT_TO_WAIT.store(0, Ordering::SeqCst);
    let both = [0; 2].map(|_| Thread::new(looks, 0));
    until(|| ABOUT_TO_WAIT.load(Ordering::SeqCst) == 2);
    a_moment();
    child.ends();
    both.into_iter().for_each(Thread::join);
    say(
        b"    have heard of it ",
        LOOKED.load(Ordering::SeqCst).into(),
    );
    say(b"    its end ", end_of(id).into());
}

/// The only child ends, and leaves an orphan that has ended before. Both come to those who sleep at once.
fn an_orphan_comes_with_it() {
    title(b"three threads wait for any. Their only child ends, and leaves an orphan that has ended already");
    const PR_SET_CHILD_SUBREAPER: u64 = 36;
    let process = fork();
    if process == 0 {
        must(call(PRCTL, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]));
        let ((hears, says), (told, go)) = (Pipe::ends(), Pipe::ends());
        let child = fork();
        if child == 0 {
            must(call(CLOSE, [go.0]));
            let orphan = fork();
            if orphan == 0 {
                exit(2)
            }
            has_ended(orphan);
            says.give(orphan as i64);
            told.take();
            exit(1)
        }
        // Before it listens, or it would never hear that nobody is left who could tell.
        says.close();
        let orphan = hears.take() as u64;
        let waiters = wait_here::<3>(ANY, 0);
        go.give(1);
        say_all(waiters, &[child, orphan]);
        exit(0)
    }
    ended(process, 0)
}

/// What a thread that sleeps hears of what another one does meanwhile.
fn meanwhile() {
    title(b"a thread waits for any child. Another thread");
    title(b"  makes one more, which ends first");
    let stays = Child::new(1);
    let waiters = wait_here::<1>(ANY, 0);
    let child = Child::new(2);
    let id = child.id;
    child.ends();
    say_all(waiters, &[id]);
    let id = stays.id;
    stays.ends();
    ended(id, 1);

    title(b"  ignores SIGCHLD, and then its last child ends");
    let child = Child::new(3);
    let (id, waiters) = (child.id, wait_here::<1>(ANY, 0));
    Action::plain(IGNORE).set(SIGCHLD);
    child.ends();
    say_all(waiters, &[id]);
    Action::plain(DEFAULT).set(SIGCHLD);

    title(b"  waits for that child by its number");
    let child = Child::new(4);
    let (id, waiters) = (child.id, wait_here::<1>(ANY, 0));
    child.ends();
    // Either of them gets it, and the other one hears of none.
    let mut status = 0u32;
    let answer = call(WAIT4, [id, &raw mut status as u64, 0]);
    waiters.into_iter().for_each(Thread::join);
    let other = WAITERS[0].answer.load(Ordering::SeqCst);
    let (this, that) = (answer == id as i64, other == id as i64);
    say(b"    one has got it ", (this != that).into());
    say(b"    the other heard ", if this { other } else { answer });
    say(
        b"    the ends together ",
        i64::from(status + WAITERS[0].status.load(Ordering::SeqCst)),
    );

    title(b"a thread waits for a group. Another thread");
    let stays = Child::new(5);
    must(call(SETPGID, [stays.id, stays.id]));
    title(b"  moves a child there, and that ends");
    let child = Child::new(7);
    let waiters = wait_here::<1>((stays.id as i64).wrapping_neg() as u64, 0);
    let id = child.id;
    must(call(SETPGID, [id, stays.id]));
    child.ends();
    say_all(waiters, &[id]);
    let id = stays.id;
    stays.ends();
    ended(id, 5);
}

/// Six threads each wait until there is no child left. Every child is heard of once, whoever makes it, and with its own code.
fn crowd() {
    const ROUNDS: u64 = 50;
    const CHILDREN: u64 = 30;
    static GOT: AtomicU32 = AtomicU32::new(0);
    static CODES: AtomicU32 = AtomicU32::new(0);
    static WRONG: AtomicU32 = AtomicU32::new(0);
    extern "C" fn waits(_: u64) {
        loop {
            let mut status = 0u32;
            match call(WAIT4, [ANY, &raw mut status as u64, 0]) {
                ECHILD => return,
                answer if answer > 0 => {
                    GOT.fetch_add(1, Ordering::SeqCst);
                    CODES.fetch_add(status >> 8, Ordering::SeqCst);
                }
                _ => {
                    WRONG.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
        }
    }
    title(b"six threads wait for thirty children that end at once");
    for _ in 0..ROUNDS {
        // They all end when their parent has closed its end.
        let (hears, go) = Pipe::ends();
        for code in 0..CHILDREN {
            if fork() == 0 {
                must(call(CLOSE, [go.0]));
                hears.wait();
                exit(code)
            }
        }
        hears.close();
        let threads = [0; 6].map(|_| Thread::new(waits, 0));
        go.close();
        threads.into_iter().for_each(Thread::join);
    }
    say(
        b"  children, in all rounds ",
        GOT.load(Ordering::SeqCst).into(),
    );
    say(
        b"  their codes together ",
        CODES.load(Ordering::SeqCst).into(),
    );
    say(b"  other answers ", WRONG.load(Ordering::SeqCst).into());

    title(b"three threads each make children, and wait for any");
    static DONE: AtomicU32 = AtomicU32::new(0);
    static NONE: AtomicU32 = AtomicU32::new(0);
    extern "C" fn makes_and_waits(_: u64) {
        for _ in 0..ROUNDS * 4 {
            if fork() == 0 {
                exit(1)
            }
            // Another thread may have taken this one, and this thread takes another one's. Or there is none just now.
            let mut status = 0u32;
            match call(WAIT4, [ANY, &raw mut status as u64, 0]) {
                ECHILD => NONE.fetch_add(1, Ordering::SeqCst),
                answer if answer > 0 && status == 0x100 => DONE.fetch_add(1, Ordering::SeqCst),
                _ => WRONG.fetch_add(1, Ordering::SeqCst),
            };
        }
    }
    [0; 3]
        .map(|_| Thread::new(makes_and_waits, 0))
        .into_iter()
        .for_each(Thread::join);
    say(
        b"  nobody heard of none ",
        (NONE.load(Ordering::SeqCst) == 0).into(),
    );
    say(b"  children ", DONE.load(Ordering::SeqCst).into());
    say(b"  other answers ", WRONG.load(Ordering::SeqCst).into());
    say(b"  then there is none ", call(WAIT4, [ANY]));
}

/// What one of four threads does for whoever asks. That is the process's second thread, and these are its first one, its third, its fourth
/// and its fifth.
#[derive(Clone, Copy)]
enum Does {
    /// It makes a child, which ends at once.
    Child = 1,
    /// It makes a child, which ends once somebody writes into the pipe at [`GO`].
    LongChild,
    /// Its child makes a sibling with CLONE_PARENT, and ends.
    Sibling,
    /// Its child makes a child, and ends.
    Orphan,
    /// Whether it sees this child with `__WNOTHREAD`, which stays.
    Sees,
    /// It waits for any with `__WNOTHREAD`.
    Waits,
    /// It waits for any.
    WaitsForAll,
    /// It waits for one of this group with `__WNOTHREAD`.
    WaitsForGroup,
    /// Once this thread has gone, it says in which order it gets those in [`IN_ORDER`], and the process ends.
    Takes,
    Leaves,
}
struct Asked {
    /// 0 if there is nothing to do.
    does: AtomicU64,
    with: AtomicU64,
    answer: AtomicI64,
}
static ASKED: [Asked; 4] = [const {
    Asked {
        does: AtomicU64::new(0),
        with: AtomicU64::new(0),
        answer: AtomicI64::new(0),
    }
}; 4];
/// The reading end of a pipe.
static GO: AtomicU64 = AtomicU64::new(0);
const CLONE_PARENT: u64 = 0x8000;

fn makes(does: impl FnOnce()) -> u64 {
    let child = fork();
    if child == 0 {
        does();
        exit(7)
    }
    child
}
/// The child makes another process, and ends. This says who that is. The child itself has been waited for.
fn makes_through_a_child(flags: u64) -> u64 {
    let (hears, says) = Pipe::ends();
    let child = makes(|| {
        let another = must(call(CLONE, [flags]));
        if another != 0 {
            says.give(another as i64);
        }
    });
    // Before it listens, or it would never hear that nobody is left who could tell.
    says.close();
    let another = hears.take() as u64;
    must(call(WAIT4, [child, 0, 0]));
    hears.close();
    another
}
extern "C" fn serves(which: u64) {
    let asked = &ASKED[which as usize];
    loop {
        until(|| asked.does.load(Ordering::SeqCst) != 0);
        let with = asked.with.load(Ordering::SeqCst);
        let is = |does: Does| asked.does.load(Ordering::SeqCst) == does as u64;
        let answer = if is(Does::Child) {
            makes(|| ()) as i64
        } else if is(Does::LongChild) {
            makes(|| {
                Reader(GO.load(Ordering::SeqCst)).take();
            }) as i64
        } else if is(Does::Sibling) {
            makes_through_a_child(CLONE_PARENT | SIGCHLD) as i64
        } else if is(Does::Orphan) {
            makes_through_a_child(SIGCHLD) as i64
        } else if is(Does::Sees) {
            sees(with)
        } else if is(Does::Waits) {
            ABOUT_TO_WAIT.fetch_add(1, Ordering::SeqCst);
            call(WAIT4, [ANY, 0, WNOTHREAD])
        } else if is(Does::WaitsForAll) {
            call(WAIT4, [ANY, 0, 0])
        } else if is(Does::WaitsForGroup) {
            ABOUT_TO_WAIT.fetch_add(1, Ordering::SeqCst);
            call(WAIT4, [(with as i64).wrapping_neg() as u64, 0, WNOTHREAD])
        } else if is(Does::Takes) {
            has_left(with);
            let all = IN_ORDER.each_ref().map(|one| one.load(Ordering::SeqCst));
            for _ in all {
                say(
                    b"    it gets number ",
                    place(call(WAIT4, [ANY, 0, WNOTHREAD]), &all),
                );
            }
            exit(0)
        } else {
            return;
        };
        asked.answer.store(answer, Ordering::SeqCst);
        asked.does.store(0, Ordering::SeqCst);
    }
}
fn begin(which: usize, does: Does, with: u64) {
    ASKED[which].with.store(with, Ordering::SeqCst);
    ASKED[which].does.store(does as u64, Ordering::SeqCst);
}
fn is_done(which: usize) -> bool {
    ASKED[which].does.load(Ordering::SeqCst) == 0
}
fn ask(which: usize, does: Does) -> u64 {
    begin(which, does, 0);
    answer(which) as u64
}
fn answer(which: usize) -> i64 {
    until(|| is_done(which));
    ASKED[which].answer.load(Ordering::SeqCst)
}
/// It ends, and there is nothing left of it that anybody could still find.
fn leaves(which: usize, number: u64) {
    begin(which, Does::Leaves, 0);
    has_left(number);
}
const NAMES: [&[u8]; 4] = [
    b"    the first thread ",
    b"    the third ",
    b"    the fourth ",
    b"    the fifth ",
];
/// What these threads hear of this child, which has ended, and the one that asks. It's the second thread.
fn who_sees<const N: usize>(words: &[u8], child: u64, threads: [usize; N]) {
    title(words);
    has_ended(child);
    for which in threads {
        begin(which, Does::Sees, child);
        say(NAMES[which], answer(which));
    }
    say(b"    the second, which asks ", sees(child));
}
/// Whether this thread sees this child with `__WNOTHREAD`, which stays.
fn sees(child: u64) -> i64 {
    let mut info = Info::EMPTY;
    let how = WEXITED | WNOWAIT | WNOHANG | WNOTHREAD;
    call(WAITID, [P_PID, child, &raw mut info as u64, how])
}
/// `asks` runs in a thread of its own in a new process, beside these four. It gets their numbers.
fn beside_four(asks: extern "C" fn(u64)) {
    let process = fork();
    if process == 0 {
        // The thread that asks waits until all are there.
        Thread::new(asks, 0);
        for which in 1..4 {
            let thread = Thread::new(serves, which);
            NUMBERS[which as usize].store(thread.id, Ordering::SeqCst);
        }
        NUMBERS[0].store(must(call(GETPID, [])), Ordering::SeqCst);
        serves(0);
        leave(0)
    }
    ended(process, 0)
}
static NUMBERS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
fn numbers() -> [u64; 4] {
    until(|| NUMBERS[0].load(Ordering::SeqCst) != 0);
    NUMBERS.each_ref().map(|one| one.load(Ordering::SeqCst))
}

extern "C" fn asks_who_gets_it(_: u64) {
    let numbers = numbers();
    let child = ask(2, Does::Child);
    who_sees(b"  the fourth thread's child", child, [0, 1, 2, 3]);
    let another = ask(3, Does::Child);
    leaves(2, numbers[2]);
    who_sees(b"  the fourth one has gone", child, [0, 1, 3]);
    who_sees(b"  and the fifth one's child", another, [0, 1, 3]);
    let its_own = ask(0, Does::Child);
    has_ended(its_own);
    // Its first thread stays there until the process ends, though it runs no more.
    begin(0, Does::Leaves, 0);
    a_moment();
    // It has gone once somebody else has its child.
    until(|| {
        let mut others = [1, 3].into_iter().filter(|&which| {
            begin(which, Does::Sees, its_own);
            answer(which) == 0
        });
        sees(its_own) == 0 || others.next().is_some()
    });
    who_sees(
        b"  the first one has gone too, and this was its own",
        its_own,
        [1, 3],
    );
    who_sees(b"  this it had from the fourth one", child, [1, 3]);
    exit(0)
}
extern "C" fn asks_about_a_sibling(_: u64) {
    // Before the pipe: nobody would hear of a child that can't write.
    title(b"five threads, and who sees a sibling with __WNOTHREAD");
    numbers();
    let sibling = ask(2, Does::Sibling);
    who_sees(
        b"  the fourth thread's child has made a sibling",
        sibling,
        [0, 1, 2, 3],
    );
    exit(0)
}
extern "C" fn asks_about_an_orphan(_: u64) {
    const PR_SET_CHILD_SUBREAPER: u64 = 36;
    let numbers = numbers();
    must(call(PRCTL, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]));
    let orphan = ask(2, Does::Orphan);
    who_sees(
        b"  the fourth thread's child has left an orphan",
        orphan,
        [0, 1, 2, 3],
    );
    leaves(2, numbers[2]);
    who_sees(b"  the fourth one has gone", orphan, [0, 1, 3]);
    exit(0)
}
/// A place in the list of these.
fn place(of: i64, among: &[u64]) -> i64 {
    let at = among.iter().position(|&child| child as i64 == of);
    at.map_or(of, |at| at as i64 + 1)
}
extern "C" fn asks_in_which_order(_: u64) {
    let numbers = numbers();
    let made_by = |threads: [usize; 5]| {
        threads.map(|which| {
            let child = ask(which, Does::Child);
            has_ended(child);
            child
        })
    };
    title(b"  children of the fourth thread, the first, the fourth, the third, the first");
    title(b"  the first one waits for any of them");
    let all = made_by([2, 0, 2, 1, 0]);
    for _ in all {
        say(
            b"    it gets number ",
            place(ask(0, Does::WaitsForAll) as i64, &all),
        );
    }
    title(b"  the fourth one waits for any of them");
    let all = made_by([2, 0, 2, 1, 0]);
    for _ in all {
        say(
            b"    it gets number ",
            place(ask(2, Does::WaitsForAll) as i64, &all),
        );
    }
    title(b"  the fourth one goes, and the first one waits for its own");
    let all = made_by([2, 0, 2, 1, 0]);
    leaves(2, numbers[2]);
    for _ in 0..4 {
        say(
            b"    it gets number ",
            place(ask(0, Does::Waits) as i64, &all),
        );
    }
    say(b"    then ", ask(0, Does::Waits) as i64);
    exit(0)
}
extern "C" fn asks_in_which_order_later(_: u64) {
    let numbers = numbers();
    let made_by = |which: usize| {
        let child = ask(which, Does::Child);
        has_ended(child);
        child
    };
    let own = || {
        let child = makes(|| ());
        has_ended(child);
        child
    };
    title(
        b"  children of the fifth, the fourth, the third, the first, the second. The fourth waits",
    );
    let all = [made_by(3), made_by(2), made_by(1), made_by(0), own()];
    for _ in all {
        say(
            b"    it gets number ",
            place(ask(2, Does::WaitsForAll) as i64, &all),
        );
    }
    title(b"  children of the third and the first. The third goes. The first makes one more, and waits");
    let all = [made_by(1), made_by(0)];
    leaves(1, numbers[1]);
    let all = [all[0], all[1], made_by(0)];
    for _ in all {
        say(
            b"    it gets number ",
            place(ask(0, Does::Waits) as i64, &all),
        );
    }
    title(b"  children of the fifth, the first and the second. The first two go, and the second waits");
    let all = [made_by(3), made_by(0), own()];
    leaves(3, numbers[3]);
    begin(0, Does::Leaves, 0);
    until(|| sees(all[1]) == 0);
    for _ in all {
        say(
            b"    it gets number ",
            place(call(WAIT4, [ANY, 0, WNOTHREAD]), &all),
        );
    }
    title(b"  the first one has gone. The child of the fourth thread leaves an orphan");
    const PR_SET_CHILD_SUBREAPER: u64 = 36;
    must(call(PRCTL, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]));
    let orphan = ask(2, Does::Orphan);
    has_ended(orphan);
    begin(2, Does::Sees, orphan);
    say(b"    the fourth ", answer(2));
    say(b"    the second, which asks ", sees(orphan));
    exit(0)
}
static IN_ORDER: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
extern "C" fn asks_what_the_next_one_gets(_: u64) {
    numbers();
    title(b"  children of the second, the first and the first. These two go, one after the other, and the third waits");
    let own = makes(|| ());
    has_ended(own);
    let [one, other] = [0; 2].map(|_| {
        let child = ask(0, Does::Child);
        has_ended(child);
        child
    });
    for (at, child) in IN_ORDER.iter().zip([own, one, other]) {
        at.store(child, Ordering::SeqCst)
    }
    begin(0, Does::Leaves, 0);
    until(|| sees(one) == 0 && sees(other) == 0);
    begin(1, Does::Takes, must(call(GETTID, [])));
}
/// Whether this thread has an answer already. If not, it gets half a second.
fn has_heard(which: usize) -> bool {
    let end = time_by(MONOTONIC) + 500_000_000;
    until(|| is_done(which) || time_by(MONOTONIC) > end);
    is_done(which)
}
extern "C" fn asks_a_sleeper(_: u64) {
    let numbers = numbers();
    let (hears, says) = Pipe::ends();
    GO.store(hears.0, Ordering::SeqCst);
    let sleeps = |which| {
        ABOUT_TO_WAIT.store(0, Ordering::SeqCst);
        begin(which, Does::Waits, 0);
        until(|| ABOUT_TO_WAIT.load(Ordering::SeqCst) == 1);
        a_moment();
    };
    title(b"  the third one sleeps, and the first one takes its last child");
    let child = ask(1, Does::LongChild);
    sleeps(1);
    begin(0, Does::WaitsForAll, 0);
    a_moment();
    says.give(1);
    // Whoever is first gets it, and both may be.
    let (first, second) = (answer(0), answer(1));
    let got = |answer| i64::from(answer == child as i64);
    say(b"    have got it ", got(first) + got(second));
    say(
        b"    heard that there is none ",
        [first, second].iter().filter(|&&it| it == ECHILD).count() as i64,
    );

    title(b"  the third one sleeps, and another one's child ends");
    let child = ask(1, Does::LongChild);
    sleeps(1);
    let another = ask(3, Does::Child);
    has_ended(another);
    say(b"    it has heard of that ", has_heard(1).into());
    says.give(1);
    say(b"    it gets its own ", is(answer(1), child));
    say(
        b"    the fifth one gets the other ",
        is(ask(3, Does::Waits) as i64, another),
    );

    title(b"  the first one sleeps, and the fourth one goes, whose child has ended");
    let child = ask(0, Does::LongChild);
    let another = ask(2, Does::Child);
    has_ended(another);
    sleeps(0);
    leaves(2, numbers[2]);
    says.give(1);
    has_ended(child);
    let all = [child, another];
    // Which one comes first is no question here: Linux lets it sleep until its own ends, and somebody else may tell it at once.
    let got = [answer(0), ask(0, Does::Waits) as i64];
    let mut places = got.map(|child| place(child, &all));
    places.sort_unstable();
    say(b"    it gets ", places[0]);
    say(b"    and ", places[1]);
    say(b"    and then ", ask(0, Does::Waits) as i64);

    title(b"  the first one sleeps, and the fifth one goes, whose child ends after that");
    let child = ask(3, Does::LongChild);
    let own = ask(0, Does::LongChild);
    sleeps(0);
    leaves(3, numbers[3]);
    // One of them hears this, and the other one stays. Whoever it is, the first thread hears of its end.
    says.give(1);
    let got = answer(0);
    say(
        b"    it gets one of the two ",
        (got == child as i64 || got == own as i64).into(),
    );
    says.give(1);
    let rest = child as i64 + own as i64 - got;
    say(
        b"    and then the other ",
        is(ask(0, Does::Waits) as i64, rest as u64),
    );
    exit(0)
}
extern "C" fn asks_a_sleeper_for_a_group(_: u64) {
    numbers();
    let (hears, says) = Pipe::ends();
    GO.store(hears.0, Ordering::SeqCst);
    // The two children read until somebody kills them. If `read` is refused, each ends as soon as it runs. One that does so while it's in
    // the other group wakes nobody, and it wakes nobody either when it comes back: `moved_late`. So this would never end on Linux.
    says.give(1);
    hears.take();
    title(b"  the third one sleeps, and its child goes to another group. Another thread's child of the old group ends");
    let leads = ask(3, Does::LongChild);
    must(call(SETPGID, [leads, leads]));
    let child = ask(1, Does::LongChild);
    must(call(SETPGID, [child, leads]));
    ABOUT_TO_WAIT.store(0, Ordering::SeqCst);
    begin(1, Does::WaitsForGroup, leads);
    until(|| ABOUT_TO_WAIT.load(Ordering::SeqCst) == 1);
    a_moment();
    must(call(SETPGID, [child, child]));
    must(call(KILL, [leads, SIGKILL]));
    has_ended(leads);
    say(b"    it has heard of that ", has_heard(1).into());
    // It comes back, or nobody would ever wake whoever sleeps on.
    must(call(SETPGID, [child, leads]));
    must(call(KILL, [child, SIGKILL]));
    has_ended(child);
    say(b"    it gets its own ", is(answer(1), child));
    exit(0)
}
extern "C" fn becomes_another(path: u64) {
    let numbers = numbers();
    for which in 0..4 {
        let child = ask(which, Does::Child);
        has_ended(child);
    }
    let _ = numbers;
    let arguments = [PATH.load(Ordering::SeqCst), c"counts".as_ptr() as u64, 0u64];
    call(EXECVE, [arguments[0], arguments.as_ptr() as u64, path]);
    exit(1)
}
static PATH: AtomicU64 = AtomicU64::new(0);
fn counts() {
    let mine = (0..9).take_while(|_| call(WAIT4, [ANY, 0, WNOTHREAD]) > 0);
    say(
        b"  the new program has with __WNOTHREAD ",
        mine.count() as i64,
    );
}
/// The writing ends of the pipes that these children read, from this number on. They are there in the new program too.
const ENDS: u64 = 100;
/// What the children send when they end. The last one's parent ignores SIGCHLD by then.
const SENDS: [u64; 4] = [SIGUSR1, 0, SIGCHLD, 0];
/// It makes these children, and becomes another program.
extern "C" fn has_older_ones(part: u64) {
    let pipes = SENDS.map(|_| Pipe::ends());
    for (which, (_, says)) in (0..).zip(&pipes) {
        must(call(DUP3, [says.descriptor(), ENDS + which, 0]));
        must(call(CLOSE, [says.descriptor()]));
    }
    for (signal, (hears, _)) in SENDS.iter().zip(&pipes) {
        if must(call(CLONE, [*signal])) == 0 {
            for which in 0..SENDS.len() as u64 {
                must(call(CLOSE, [ENDS + which]));
            }
            // Until nobody can write any more.
            hears.wait();
            exit(0)
        }
    }
    let path = PATH.load(Ordering::SeqCst);
    let arguments = [path, part, 0u64];
    must(call(EXECVE, [path, arguments.as_ptr() as u64, 0]));
    exit(1)
}
fn with_older_ones(part: &CStr) {
    let process = fork();
    if process == 0 {
        // Whatever comes waits here until somebody asks.
        block_only(only(SIGUSR1) | only(SIGCHLD));
        Thread::new(has_older_ones, part.as_ptr() as u64);
        loop {
            call(FUTEX, [&raw const STEP as u64]);
        }
    }
    ended(process, 0)
}
extern "C" fn what_the_older_ones_send(_: u64) {
    // The other thread has gone once this one has its children.
    until(|| match call(WAIT4, [ANY, 0, WNOTHREAD | WNOHANG | WALL]) {
        ECHILD => false,
        0 => true,
        child => stop(b"  a child has ended too early: ", child),
    });
    for (which, words) in (0..).zip([
        &b"    one that was to send SIGUSR1 sends "[..],
        b"    one that was to send nothing ",
        b"    one that was to send SIGCHLD ",
        b"    SIGCHLD is ignored, and the last one ends ",
    ]) {
        let is_ignored = which == 3;
        if is_ignored {
            Action::plain(IGNORE).set(SIGCHLD);
        }
        must(call(CLOSE, [ENDS + which]));
        let mut status = 0u32;
        let answer = call(WAIT4, [ANY, &raw mut status as u64, WALL]);
        if status != 0 {
            stop(b"  a child has ended with the status ", status.into())
        }
        if is_ignored {
            say(words, answer);
            break;
        }
        must(answer);
        // Both are blocked, so one that has come is still there.
        let come = waiting();
        if come.count_ones() != 1 {
            stop(
                b"  one signal was to come, and here are ",
                come.count_ones().into(),
            )
        }
        let signal = u64::from(come.trailing_zeros()) + 1;
        say(words, signal as i64);
        // Whoever ignores one that waits has it no more: sigaction(2).
        for wish in [IGNORE, DEFAULT] {
            Action::plain(wish).set(signal);
        }
    }
    exit(0)
}
fn older_ones_go_on(leaves_them: bool) {
    if !leaves_them {
        what_the_older_ones_send(0)
    }
    Thread::new(what_the_older_ones_send, 0);
    leave(0)
}
fn whose(start: &Start) {
    title(b"five threads, and who sees a child with __WNOTHREAD");
    beside_four(asks_who_gets_it);
    beside_four(asks_about_an_orphan);
    title(
        b"each of the others has a child, and the second one, which has none, runs another program",
    );
    PATH.store(start.path.as_ptr() as u64, Ordering::SeqCst);
    beside_four(becomes_another);
}
fn order() {
    title(b"five threads, and in which order a wait finds their children");
    beside_four(asks_in_which_order);
    beside_four(asks_in_which_order_later);
    beside_four(asks_what_the_next_one_gets);
}
fn sleeps() {
    title(b"five threads, and who sleeps with __WNOTHREAD");
    beside_four(asks_a_sleeper);
}
fn sleeps_for_a_group() {
    title(b"five threads, and one sleeps with __WNOTHREAD for a group");
    beside_four(asks_a_sleeper_for_a_group);
}
fn older(start: &Start) {
    PATH.store(start.path.as_ptr() as u64, Ordering::SeqCst);
    title(
        b"the second thread has children, and runs another program. What they send when they end",
    );
    with_older_ones(c"sends");
    title(b"  the thread that has them goes before that");
    with_older_ones(c"sends-later");
}

fn main(start: Start) {
    match start.part {
        b"" => {
            whose_child_it_is();
            several_wait();
            an_orphan_comes_with_it();
            meanwhile();
        }
        b"crowd" => crowd(),
        b"whose" => whose(&start),
        b"order" => order(),
        b"sleeps" => sleeps(),
        b"group" => sleeps_for_a_group(),
        b"sibling" => beside_four(asks_about_a_sibling),
        b"counts" => counts(),
        b"older" => older(&start),
        b"sends" => older_ones_go_on(false),
        b"sends-later" => older_ones_go_on(true),
        _ => no_such_part(),
    }
}
