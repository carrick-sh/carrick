#![no_std]
#![no_main]

//! A process whose first thread has gone, and others go on: exit(2) ends "only the calling thread". wait(2) tells of the process when all
//! have gone, and until then its number stands for it. Real Linux says what the pages leave open: what a call says that names the first
//! thread, whom a signal reaches, and who runs a new program.
//!
//! - `first_thread` asks what others see of it, and what the thread can do that is left.
//! - `first_thread signals` asks who hears a signal for the process, and what a stop does.
//! - `first_thread pidfd` asks when a descriptor for the process says that it has ended.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETPGID: u64 = number(121, 155);
const SCHED_GETAFFINITY: u64 = number(204, 123);
const PIDFD_OPEN: u64 = number(434, 434);
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;

/// The kernel puts a 0 here when the first thread has gone.
static FIRST: AtomicU32 = AtomicU32::new(1);
/// The second thread begins with this. The first one is only left as the number of its process then.
extern "C" fn goes_on(does: u64) {
    until(|| FIRST.load(Ordering::SeqCst) == 0);
    // SAFETY: `without_first` has made it from such a function.
    let does = unsafe { core::mem::transmute::<u64, fn(&Talk)>(does) };
    // SAFETY: it's on the first thread's stack. That one never comes back from there, and the memory stays.
    does(unsafe { &*(TALK.load(Ordering::SeqCst) as *const Talk) })
}
static TALK: AtomicU64 = AtomicU64::new(0);
/// A child whose first thread leaves with 3, and whose second one then does this.
#[track_caller]
fn without_first(does: fn(&Talk)) -> (u64, Talk) {
    before_it_leaves(|| (), does)
}
/// The same, and the first thread does something before.
#[track_caller]
fn before_it_leaves(first: impl FnOnce(), does: fn(&Talk)) -> (u64, Talk) {
    Talk::with(|talk| {
        first();
        TALK.store(&raw const *talk as u64, Ordering::SeqCst);
        leaves_a_mark(&FIRST);
        Thread::new(goes_on, does as *const () as u64);
        leave(3)
    })
}

/// `siginfo_t` from waitid(2), and what the call says.
fn look(child: u64, options: u64) -> (i64, Info) {
    const P_PID: u64 = 1;
    let mut info = Info::EMPTY;
    let at = &raw mut info as u64;
    (call(WAITID, [P_PID, child, at, options]), info)
}
fn others_see() {
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    title(b"its parent asks");
    block_only(only(SIGCHLD));
    let (child, its) = without_first(|parent| {
        parent.say();
        parent.hear();
        leave(5)
    });
    its.hear();
    say(b"  wait4 says ", not_yet(child));
    let (answer, info) = look(child, WEXITED | WNOHANG | WNOWAIT);
    say(b"  waitid ", answer);
    say(b"    and tells of the signal ", info.signal.into());
    say_set(b"  signals that have come ", waiting());
    say(b"  kill, and nothing is sent ", call(KILL, [child, 0]));
    say(b"  tkill ", call(TKILL, [child, 0]));
    say(b"  tgkill ", call(TGKILL, [child, child, 0]));
    let me = must(call(GETPID, []));
    let group = must(call(GETPGID, [me]));
    say(
        b"  it's in this one's group ",
        is(call(GETPGID, [child]), group),
    );
    say(b"  setpgid ", call(SETPGID, [child, child]));
    say(b"    it's in its own ", is(call(GETPGID, [child]), child));
    let mut limits = [0u64; 2];
    say(
        b"  prlimit64 ",
        call(PRLIMIT64, [child, RLIMIT_NOFILE, 0, &raw mut limits as u64]),
    );
    let mut cpus = [0u64; 128];
    let affinity = call(
        SCHED_GETAFFINITY,
        [child, size_of_val(&cpus) as u64, cpus.as_mut_ptr() as u64],
    );
    say(
        b"  sched_getaffinity has an answer ",
        if affinity > 0 { 1 } else { affinity },
    );
    let (mut list, mut len) = (1u64, 1u64);
    let places = [&raw mut list as u64, &raw mut len as u64];
    say(
        b"  get_robust_list ",
        call(GET_ROBUST_LIST, [child, places[0], places[1]]),
    );
    say(b"    there is none ", (list == 0).into());
    its.say();
    say(
        b"the last one leaves with 5. Its end ",
        end_of(child).into(),
    );
    say_set(b"  signals that have come ", waiting());
    block_only(NONE_AT_ALL);
    its.close();
}

/// A child of the first thread, which now has gone.
static CHILD: AtomicU64 = AtomicU64::new(0);
fn is_left() {
    title(b"the thread that is left asks");
    NUMBERS[1].store(must(call(GETPID, [])), Ordering::SeqCst);
    let has_a_child = || {
        NUMBERS[0].store(must(call(GETPID, [])), Ordering::SeqCst);
        let own = fork();
        if own == 0 {
            exit(6)
        }
        CHILD.store(own, Ordering::SeqCst);
    };
    fn asks(_: &Talk) {
        let [process, parent] = NUMBERS
            .each_ref()
            .map(|number| number.load(Ordering::SeqCst));
        say(b"  getpid is as before ", is(call(GETPID, []), process));
        say(b"  getppid ", is(call(GETPPID, []), parent));
        say(b"  gettid is the process's ", is(call(GETTID, []), process));
        say(
            b"  the first one's child is its own too, and has ended with ",
            end_of(CHILD.load(Ordering::SeqCst)).into(),
        );
        let child = fork();
        if child == 0 {
            say(
                b"  its own child has the process for its parent ",
                is(call(GETPPID, []), process),
            );
            exit(0)
        }
        ended(child, 0);
        block_only(only(SIGUSR1) | only(SIGUSR2));
        say(
            b"  a signal for the process ",
            call(KILL, [process, SIGUSR1]),
        );
        say(
            b"  one for the first thread ",
            call(TGKILL, [process, process, SIGUSR2]),
        );
        say_set(b"    waiting are ", waiting());
        extern "C" fn sets(_: u64) {
            say_set(b"    for a new thread ", waiting())
        }
        Thread::new(sets, 0).join();
        block_only(only(SIGUSR1) | only(SIGUSR2) | only(SIGTERM));
        let (reader, writer) = Pipe::ends();
        writer.give(must(call(GETPPID, [])) as i64);
        must(call(DUP3, [reader.descriptor(), PARENT, 0]));
        again(path(), c"after")
    }
    let (child, its) = before_it_leaves(has_a_child, asks);
    say(b"  the new program's end ", end_of(child).into());
    its.close();
}
/// The number of the process, and its parent's.
static NUMBERS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static PATH: AtomicU64 = AtomicU64::new(0);
fn path() -> &'static CStr {
    // SAFETY: `main` has put it there, and it stays.
    unsafe { *(PATH.load(Ordering::SeqCst) as *const &CStr) }
}
const DUP3: u64 = number(292, 24);
/// The new program finds its parent's number in the pipe that ends here.
const PARENT: u64 = 100;
/// The thread that was left has run another program.
fn after() {
    title(b"  it runs another program");
    say(
        b"    this has the process's number ",
        is(call(GETTID, []), must(call(GETPID, []))),
    );
    say(
        b"    its parent is the same as before ",
        is(call(GETPPID, []), Reader(PARENT).take() as u64),
    );
    say_set(b"    waiting are ", waiting());
    exit(4)
}

fn its_ends() {
    fn sleeps() {
        let word = AtomicU32::new(0);
        loop {
            must(call(FUTEX, [&raw const word as u64]));
        }
    }
    for (words, signal, does) in [
        (
            &b"it says 7 with `exit_group` "[..],
            0,
            (|_| exit(7)) as fn(&Talk),
        ),
        (b"its parent kills it ", SIGKILL, |parent| {
            parent.say();
            sleeps()
        }),
        (b"its parent sends SIGTERM ", SIGTERM, |parent| {
            parent.say();
            sleeps()
        }),
        (b"it sends SIGTERM to the process ", 0, |_| {
            send(SIGTERM);
            exit(96)
        }),
    ] {
        let (child, its) = without_first(does);
        if signal != 0 {
            its.hear();
            must(call(KILL, [child, signal]));
        }
        say(words, end_of(child).into());
        its.close();
    }
}

/// The thread that is left has a handler, and hears the process's signals.
fn signals() {
    title(b"a handler, and the parent sends signals");
    let (child, its) = without_first(|parent| {
        Action::heard(0).set(SIGUSR1);
        Action::heard(0).set(SIGUSR2);
        Action::heard(0).set(SIGURG);
        // The first thread would have heard it here.
        parent.say();
        until(|| how_many() == 1);
        parent.say();
        until(|| how_many() == 2);
        // Its parent has a line of its own to write first.
        parent.hear();
        say_heard(b"  the thread that is left has heard ");
        exit(4)
    });
    its.hear();
    say_must(b"  kill ", call(KILL, [child, SIGUSR1]));
    its.hear();
    say(
        b"  tgkill for the first one ",
        call(TGKILL, [child, child, SIGUSR2]),
    );
    say_must(b"  kill, another signal ", call(KILL, [child, SIGURG]));
    its.say();
    say(b"  its end ", end_of(child).into());
    its.close();

    title(b"it is stopped");
    let counts = Together::new();
    static COUNTS_HERE: AtomicU64 = AtomicU64::new(0);
    COUNTS_HERE.store(&raw const counts as u64, Ordering::SeqCst);
    let (child, its) = without_first(|parent| {
        // SAFETY: the page is there for both.
        let counts = unsafe { *(COUNTS_HERE.load(Ordering::SeqCst) as *const Together) };
        parent.say();
        loop {
            counts.add()
        }
    });
    its.hear();
    until(|| counts.get() > 0);
    must(call(KILL, [child, SIGSTOP]));
    let waits = |options: u64| {
        let mut status = 0u32;
        let answer = call(WAIT4, [child, &raw mut status as u64, options]);
        say(
            b"  its parent waits, and it's this child ",
            is(answer, child),
        );
        say(b"    the status ", status.into());
    };
    waits(WUNTRACED);
    let before = counts.get();
    a_moment();
    say(b"  it counts still ", (counts.get() != before).into());
    must(call(KILL, [child, SIGCONT]));
    waits(WCONTINUED);
    until(|| counts.get() != before);
    say(b"  and again ", 1);
    must(call(KILL, [child, SIGKILL]));
    say(b"  its end ", end_of(child).into());
    its.close();
}
fn pidfd() {
    title(b"a descriptor for the process");
    let (child, its) = without_first(|parent| {
        parent.say();
        parent.hear();
        leave(5)
    });
    its.hear();
    let descriptor = call(PIDFD_OPEN, [child, 0]);
    say(b"  there is one ", (must(descriptor) > 0).into());
    let descriptor = descriptor as u64;
    say(b"  poll ", poll(descriptor));
    its.say();
    has_ended(child);
    say(b"  the last one has gone. poll ", poll(descriptor));
    say(b"    its end ", end_of(child).into());
}

fn main(start: Start) {
    PATH.store(&raw const start.path as u64, Ordering::SeqCst);
    match start.part {
        b"" => {
            others_see();
            is_left();
            its_ends();
        }
        b"after" => after(),
        b"signals" => signals(),
        b"pidfd" => pidfd(),
        _ => no_such_part(),
    }
}
