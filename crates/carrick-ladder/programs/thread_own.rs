#![no_std]
#![no_main]

//! What each thread of a process has for itself, and what they all have together. clone(2) names most of it, and prctl(2) says "calling
//! thread" or "calling process". Whether a new thread begins with what its creator has, the pages say only now and then.
//!
//! - `thread_own` has two threads that each set such a thing, and look at what the other one has.
//! - `thread_own family` asks whom PR_SET_PDEATHSIG means by a "parent": a thread, or its process.
//! - `thread_own leaves` asks what becomes of a signal for the process while one of its threads leaves. signal(7) says that "the kernel
//!   chooses an arbitrary thread" of those that don't block it, and not whether one that is leaving still counts.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETPGID: u64 = number(121, 155);
const SETSID: u64 = number(112, 157);
const GETSID: u64 = number(124, 156);
const GETCWD: u64 = number(79, 17);
const UMASK: u64 = number(95, 166);

/// The operations of prctl(2), without the PR_ before them.
const SET_PDEATHSIG: u64 = 1;
const GET_PDEATHSIG: u64 = 2;
const GET_DUMPABLE: u64 = 3;
const GET_KEEPCAPS: u64 = 7;
const SET_KEEPCAPS: u64 = 8;
const SET_NAME: u64 = 15;
const GET_NAME: u64 = 16;
const SET_TIMERSLACK: u64 = 29;
const GET_TIMERSLACK: u64 = 30;
const SET_CHILD_SUBREAPER: u64 = 36;
const GET_CHILD_SUBREAPER: u64 = 37;
const SET_NO_NEW_PRIVS: u64 = 38;
const GET_NO_NEW_PRIVS: u64 = 39;
fn prctl(operation: u64, value: u64) -> i64 {
    call(PRCTL, [operation, value, 0, 0, 0])
}
/// For an operation that puts its answer somewhere.
#[track_caller]
fn placed(operation: u64) -> i64 {
    let mut number = 0i32;
    must(prctl(operation, &raw mut number as u64));
    number.into()
}

/// Something that one can set and look at. What it is after it was set to 1 or 2 is for each to say.
struct Thing {
    words: &'static [u8],
    set: fn(u64),
    get: fn() -> i64,
}
/// `stack_t` from sigaltstack(2)
#[repr(C)]
struct Stack {
    at: u64,
    flags: i32,
    size: u64,
}
static mut STACK: Memory<{ 16 * PAGE }> = Memory([0; 16 * PAGE]);
/// Two lists of locks that are empty. Nobody goes through them: each thread takes its list back.
static LISTS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
const LIST_LEN: u64 = 24;

const OF_ITS_OWN: [Thing; 7] = [
    Thing {
        words: b"signals that it blocks",
        set: |which| block_only(only(which)),
        get: || blocked() as i64,
    },
    Thing {
        words: b"its stack for handlers, so many pages",
        set: |which| {
            let stack = Stack {
                at: &raw const STACK as u64,
                flags: 0,
                size: (3 + which) * PAGE as u64,
            };
            must(call(SIGALTSTACK, [&raw const stack as u64]));
        },
        get: || {
            let mut stack = Stack {
                at: 0,
                flags: 0,
                size: 0,
            };
            must(call(SIGALTSTACK, [0, &raw mut stack as u64]));
            (stack.size / PAGE as u64) as i64
        },
    },
    Thing {
        words: b"PR_SET_NAME",
        set: |which| {
            must(prctl(
                SET_NAME,
                [&b"1\0"[..], b"2\0"][which as usize - 1].as_ptr() as u64,
            ));
        },
        get: || {
            let mut name = [0u8; 16];
            must(prctl(GET_NAME, name.as_mut_ptr() as u64));
            i64::from(name[0]) - i64::from(b'0')
        },
    },
    Thing {
        words: b"PR_SET_PDEATHSIG",
        set: |which| {
            must(prctl(SET_PDEATHSIG, which));
        },
        get: || placed(GET_PDEATHSIG),
    },
    Thing {
        words: b"PR_SET_TIMERSLACK",
        set: |which| {
            must(prctl(SET_TIMERSLACK, 60_000 + which));
        },
        get: || prctl(GET_TIMERSLACK, 0),
    },
    Thing {
        words: b"PR_SET_KEEPCAPS, 1 and then 0",
        set: |which| {
            must(prctl(SET_KEEPCAPS, 2 - which));
        },
        get: || prctl(GET_KEEPCAPS, 0),
    },
    Thing {
        words: b"its list of locks",
        set: |which| {
            let list = &raw const LISTS[which as usize - 1] as u64;
            must(call(SET_ROBUST_LIST, [list, LIST_LEN]));
        },
        get: || {
            let (mut list, mut len) = (0u64, 0u64);
            must(call(
                GET_ROBUST_LIST,
                [0, &raw mut list as u64, &raw mut len as u64],
            ));
            LISTS
                .iter()
                .position(|one| &raw const *one as u64 == list)
                .map_or(0, |at| at as i64 + 1)
        },
    },
];

const TOGETHER: [Thing; 8] = [
    Thing {
        words: b"the working folder, by the length of its path",
        set: |which| {
            must(call(
                CHDIR,
                [[&b"/\0"[..], b"/dev\0"][which as usize - 1].as_ptr() as u64],
            ));
        },
        get: || {
            let mut path = [0u8; 256];
            call(
                GETCWD,
                [path.as_mut_ptr() as u64, size_of_val(&path) as u64],
            )
        },
    },
    Thing {
        words: b"the umask",
        set: |which| {
            must(call(UMASK, [which]));
        },
        get: || {
            // The only way to look is to set another one.
            let now = must(call(UMASK, [0]));
            must(call(UMASK, [now]));
            now as i64
        },
    },
    Thing {
        words: b"what becomes of SIGUSR1: ignored, and then as at the start",
        set: |which| Action::plain(2 - which).set(SIGUSR1),
        get: || {
            let mut now = Action::UNKNOWN;
            must(call(
                RT_SIGACTION,
                [SIGUSR1, 0, &raw mut now as u64, SET_LEN],
            ));
            now.handler as i64
        },
    },
    Thing {
        words: b"RLIMIT_NOFILE",
        set: |which| {
            let mut now = [0u64; 2];
            let at = &raw mut now as u64;
            must(call(PRLIMIT64, [0, RLIMIT_NOFILE, 0, at]));
            let new = [100 + which, now[1]];
            must(call(
                PRLIMIT64,
                [0, RLIMIT_NOFILE, &raw const new as u64, 0],
            ));
        },
        get: || {
            let mut limits = [0u64; 2];
            must(call(
                PRLIMIT64,
                [0, RLIMIT_NOFILE, 0, &raw mut limits as u64],
            ));
            limits[0] as i64
        },
    },
    Thing {
        words: b"PR_SET_DUMPABLE, 1 and then 0",
        set: |which| {
            must(prctl(PR_SET_DUMPABLE, 2 - which));
        },
        get: || prctl(GET_DUMPABLE, 0),
    },
    Thing {
        words: b"PR_SET_CHILD_SUBREAPER, 1 and then 0",
        set: |which| {
            must(prctl(SET_CHILD_SUBREAPER, 2 - which));
        },
        get: || placed(GET_CHILD_SUBREAPER),
    },
    Thing {
        words: b"a descriptor: 1 while it is open",
        set: |which| {
            if which == 1 {
                FILE.store(must(call(DUP, [1])), Ordering::SeqCst)
            } else {
                must(call(CLOSE, [FILE.load(Ordering::SeqCst)]));
            }
        },
        get: || {
            // A copy, which goes again.
            let copy = call(DUP, [FILE.load(Ordering::SeqCst)]);
            if copy < 0 {
                return copy;
            }
            must(call(CLOSE, [copy as u64]));
            1
        },
    },
    Thing {
        words: b"the group and the session: 1 and 2 when it leads them",
        set: |which| {
            must(if which == 1 { 0 } else { call(SETSID, []) });
        },
        get: || {
            let me = must(call(GETPID, [])) as i64;
            i64::from(call(GETPGID, [0]) == me) + i64::from(call(GETSID, [0]) == me)
        },
    },
];
static FILE: AtomicU64 = AtomicU64::new(0);

static STEP: AtomicU32 = AtomicU32::new(0);
fn step(number: u32) {
    until(|| STEP.load(Ordering::SeqCst) == number)
}
/// The first thread sets each to 1. Then the second one looks and sets it to 2, and both look.
fn ask(things: &'static [Thing]) {
    static THINGS: AtomicU64 = AtomicU64::new(0);
    extern "C" fn other(_: u64) {
        // SAFETY: the first thread waits for this one, and it's always there.
        let thing = unsafe { &*(THINGS.load(Ordering::SeqCst) as *const Thing) };
        say(b"  a new thread has ", (thing.get)());
        (thing.set)(2);
        say(b"    it sets another one, and has ", (thing.get)());
        STEP.store(1, Ordering::SeqCst);
        step(2);
    }
    for thing in things {
        title(thing.words);
        (thing.set)(1);
        say(b"  the first thread has ", (thing.get)());
        THINGS.store(&raw const *thing as u64, Ordering::SeqCst);
        STEP.store(0, Ordering::SeqCst);
        let thread = Thread::new(other, 0);
        step(1);
        say(b"  the first one has ", (thing.get)());
        STEP.store(2, Ordering::SeqCst);
        thread.join();
    }
}

/// Signals that wait, and the promise that can't be taken back. These need more than one number.
fn others() {
    title(b"signals that wait");
    block_only(only(SIGUSR1) | only(SIGUSR2) | only(SIGURG));
    let (me, thread) = (must(call(GETPID, [])), must(call(GETTID, [])));
    say(
        b"  one for the first thread ",
        call(TGKILL, [me, thread, SIGUSR1]),
    );
    say(b"  one for the process ", call(KILL, [me, SIGUSR2]));
    say_set(b"  the first thread has ", waiting());
    extern "C" fn has(_: u64) {
        say_set(b"  a new thread has ", waiting());
        let (me, thread) = (must(call(GETPID, [])), must(call(GETTID, [])));
        say(
            b"    one for this thread ",
            call(TGKILL, [me, thread, SIGURG]),
        );
        say_set(b"    now it has ", waiting());
        STEP.store(1, Ordering::SeqCst);
        step(2);
    }
    STEP.store(0, Ordering::SeqCst);
    let thread = Thread::new(has, 0);
    step(1);
    say_set(b"  the first thread has ", waiting());
    STEP.store(2, Ordering::SeqCst);
    thread.join();
    say_set(b"  the other one has gone. It has ", waiting());

    title(b"PR_SET_NO_NEW_PRIVS");
    // Whoever started this may have said so already.
    let before = prctl(GET_NO_NEW_PRIVS, 0);
    extern "C" fn says_so(_: u64) {
        say(b"  a thread says so ", prctl(SET_NO_NEW_PRIVS, 1));
        say(b"    it has it ", prctl(GET_NO_NEW_PRIVS, 0));
        extern "C" fn has(_: u64) {
            say(
                b"    a thread that it makes has it ",
                prctl(GET_NO_NEW_PRIVS, 0),
            )
        }
        Thread::new(has, 0).join();
    }
    Thread::new(says_so, 0).join();
    say(
        b"  the first one is as before ",
        (prctl(GET_NO_NEW_PRIVS, 0) == before).into(),
    );
}

/// PR_SET_PDEATHSIG(2const): "the signal that the calling process will get when its parent dies". "Warning: the 'parent' in this case is
/// considered to be the thread that created this process."
fn family() {
    static TALKS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static CHILDREN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static PROCESS: AtomicU64 = AtomicU64::new(0);
    /// A child of this thread, which wants SIGUSR1. Whenever it is told to, it says what has come.
    #[track_caller]
    fn makes(which: usize) -> (u64, Talk) {
        PROCESS.store(must(call(GETPID, [])), Ordering::SeqCst);
        Talk::with(|parent| {
            block_only(only(SIGUSR1));
            must(prctl(SET_PDEATHSIG, SIGUSR1));
            parent.say();
            loop {
                parent.hear();
                say_set(
                    [
                        &b"  the first thread's child has heard "[..],
                        b"  the other thread's child has heard ",
                    ][which],
                    waiting(),
                );
                say(
                    b"    its parent is as before ",
                    is(call(GETPPID, []), PROCESS.load(Ordering::SeqCst)),
                );
                parent.say();
            }
        })
    }
    fn asks(talk: &Talk) {
        talk.say();
        talk.hear();
    }
    /// It ends as soon as it has made a child.
    extern "C" fn makes_one(_: u64) {
        let (id, talk) = makes(1);
        talk.hear();
        CHILDREN[1].store(id, Ordering::SeqCst);
        for (place, end) in TALKS.iter().zip([talk.from.0, talk.to.0]) {
            place.store(end, Ordering::SeqCst)
        }
        STEP.store(1, Ordering::SeqCst);
        step(2);
    }
    fn others_talk() -> Talk {
        let [from, to] = TALKS.each_ref().map(|end| end.load(Ordering::SeqCst));
        Talk {
            from: Reader(from),
            to: Writer(to),
        }
    }
    title(b"two threads have a child each");
    let (first, talk) = makes(0);
    talk.hear();
    STEP.store(0, Ordering::SeqCst);
    let thread = Thread::new(makes_one, 0);
    step(1);
    let (second, others) = (CHILDREN[1].load(Ordering::SeqCst), others_talk());
    asks(&talk);
    asks(&others);
    title(b"the other thread ends");
    let id = thread.id;
    STEP.store(2, Ordering::SeqCst);
    thread.join();
    has_left(id);
    asks(&talk);
    asks(&others);
    for child in [first, second] {
        must(call(KILL, [child, SIGKILL]));
        say(
            b"  its process still hears of the end ",
            end_of(child).into(),
        );
    }
    talk.close();
    others.close();
}

/// Each question is asked in several rounds. How far the thread is by then differs, and the answer never does.
fn leaves() {
    const ROUNDS: u32 = 10;
    static HANDLED: AtomicU32 = AtomicU32::new(0);
    extern "C" fn counts(_: i32) {
        HANDLED.fetch_add(1, Ordering::SeqCst);
    }
    extern "C" fn at_once(_: u64) {}
    extern "C" fn when_told(_: u64) {
        step(1)
    }
    extern "C" fn stays(_: u64) {
        step(2)
    }
    let send = || must(call(KILL, [must(call(GETPID, [])), SIGUSR2]));

    // Nobody handles it, so whoever takes it ends the process.
    title(b"a thread has cleared its number, and the only other one blocks the signal");
    let mut taken = 0;
    for _ in 0..ROUNDS {
        block_only(NONE_AT_ALL);
        let thread = Thread::new(at_once, 0);
        block_only(only(SIGUSR2));
        thread.join();
        send();
        let (set, now) = (only(SIGUSR2), [0u64; 2]);
        let args = [&raw const set as u64, 0, &raw const now as u64, SET_LEN];
        taken += u32::from(call(RT_SIGTIMEDWAIT, args) == SIGUSR2 as i64);
    }
    say(b"  it waits for the process, so many times ", taken.into());

    let handler = counts as *const () as u64;
    let action = Action {
        handler,
        flags: SA_RESTORER,
        ..Action::heard(0)
    };
    action.set(SIGUSR2);
    // Either the thread handles it, or it waits until the other one lets it through.
    title(b"the signal comes while the thread leaves, and the only other one blocks it");
    for _ in 0..ROUNDS {
        block_only(NONE_AT_ALL);
        STEP.store(0, Ordering::SeqCst);
        let thread = Thread::new(when_told, 0);
        block_only(only(SIGUSR2));
        STEP.store(1, Ordering::SeqCst);
        send();
        thread.join();
        block_only(NONE_AT_ALL);
    }
    let handled = || HANDLED.swap(0, Ordering::SeqCst).into();
    say(b"  one of them handles it, so many times ", handled());

    title(b"the same, and a third one doesn't block it");
    STEP.store(0, Ordering::SeqCst);
    let third = Thread::new(stays, 0);
    for round in 0..ROUNDS {
        block_only(NONE_AT_ALL);
        let thread = Thread::new(in_its_round, round.into());
        block_only(only(SIGUSR2));
        ROUND.store(round + 1, Ordering::SeqCst);
        send();
        thread.join();
        // If it was lost, this ends all the same.
        let end = time_by(MONOTONIC) + 10_000_000_000;
        until(|| HANDLED.load(Ordering::SeqCst) > round || time_by(MONOTONIC) > end);
    }
    say(b"  one of them handles it, so many times ", handled());
    say_set(b"  the first one has ", waiting());
    STEP.store(2, Ordering::SeqCst);
    third.join();
    static ROUND: AtomicU32 = AtomicU32::new(0);
    extern "C" fn in_its_round(round: u64) {
        until(|| u64::from(ROUND.load(Ordering::SeqCst)) > round)
    }
}

fn main(start: Start) {
    match start.part {
        // A child does it: process 1 may lead a session already.
        b"" => without_children(|| {
            ask(&OF_ITS_OWN);
            block_only(NONE_AT_ALL);
            others();
            ask(&TOGETHER);
        }),
        b"family" => family(),
        b"leaves" => leaves(),
        _ => no_such_part(),
    }
}
