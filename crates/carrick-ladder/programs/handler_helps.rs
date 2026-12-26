#![no_std]
#![no_main]

//! A handler does what the call waits for that it has interrupted. Shells take their children in a handler of SIGCHLD, and programs write to
//! a pipe of their own, so that their `poll` comes back. signal(7) says that a call with SA_RESTART begins again. So it finds the world as
//! the handler has left it. Without that flag it says EINTR, whatever there is by now.
//!
//! `/proc` says when the call waits, and only then the signal comes.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_caught;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_caught::*;
use shared_signals::*;

const DUP3: u64 = number(292, 24);
const SA_RESTART: u64 = 0x1000_0000;
const F_SETPIPE_SZ: u64 = 1031;
const PAGE_LEN: u64 = PAGE as u64;

/// What the calls and the handlers use. Each row makes all of it anew, before its child.
struct Things {
    empty: AtomicU64,
    /// The other end of that.
    fills: AtomicU64,
    full: AtomicU64,
    /// The other end of that.
    drains: AtomicU64,
    /// A pipe with a number in it.
    second: AtomicU64,
    word: AtomicU64,
    /// Whoever the caller waits for ends when a number comes here.
    ends: AtomicU64,
    /// Its number.
    child: AtomicU64,
    /// What the handler has done, and what came of it.
    done: AtomicU64,
}
static THINGS: Things = Things {
    empty: AtomicU64::new(0),
    fills: AtomicU64::new(0),
    full: AtomicU64::new(0),
    drains: AtomicU64::new(0),
    second: AtomicU64::new(0),
    word: AtomicU64::new(0),
    ends: AtomicU64::new(0),
    child: AtomicU64::new(0),
    done: AtomicU64::new(0),
};
fn get(place: &AtomicU64) -> u64 {
    place.load(Ordering::SeqCst)
}
fn set(place: &AtomicU64, number: u64) {
    place.store(number, Ordering::SeqCst)
}
static ROOM: Memory<PAGE> = Memory([b'x'; PAGE]);
#[track_caller]
fn makes_things() {
    let (empty, full, second) = (Pipe::ends(), Pipe::ends(), Pipe::ends());
    must(call(FCNTL, [full.1.0, F_SETPIPE_SZ, PAGE_LEN]));
    must(call(WRITE, [full.1.0, &raw const ROOM as u64, PAGE_LEN]));
    second.1.give(22);
    for (place, number) in [
        (&THINGS.empty, empty.0.0),
        (&THINGS.fills, empty.1.0),
        (&THINGS.full, full.1.0),
        (&THINGS.drains, full.0.0),
        (&THINGS.second, second.0.0),
    ] {
        set(place, number)
    }
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE_LEN, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    set(&THINGS.word, must(call(MMAP, args)));
}
/// What it has read, or why not.
fn read(from: u64) -> i64 {
    let mut number = 0i64;
    let answer = call(READ, [from, &raw mut number as u64, 8]);
    if answer == 8 { number } else { answer }
}
fn poll_for_ever() -> i64 {
    const POLLIN: u64 = 1;
    let list = [get(&THINGS.empty) | POLLIN << 32];
    call(PPOLL, [list.as_ptr() as u64, 1, 0, 0, SET_LEN])
}
fn has_a_child() {
    let (hears, tells) = Pipe::ends();
    let child = fork();
    if child == 0 {
        hears.take();
        exit(0)
    }
    set(&THINGS.ends, tells.0);
    set(&THINGS.child, child);
}
fn waits() -> i64 {
    let answer = call(WAIT4, [u64::MAX]);
    if answer > 0 { 1 } else { answer }
}
fn word() -> &'static core::sync::atomic::AtomicU32 {
    // SAFETY: the page is there, and everybody uses it as this.
    unsafe { &*(get(&THINGS.word) as *const core::sync::atomic::AtomicU32) }
}

struct Row {
    words: &'static [u8],
    number: u64,
    before: fn(),
    makes: fn() -> i64,
    /// What the handler does.
    helps: fn() -> i64,
    /// For a call that still waits afterwards.
    ends: fn(),
}
fn nothing() {}
fn fills() {
    Writer(get(&THINGS.fills)).give(33)
}
const ROWS: [Row; 12] = [
    Row {
        words: b"read, and the handler writes 11",
        number: READ,
        before: nothing,
        makes: || read(get(&THINGS.empty)),
        helps: || {
            Writer(get(&THINGS.fills)).give(11);
            0
        },
        ends: fills,
    },
    Row {
        words: b"  it reads itself what somebody has written",
        number: READ,
        before: nothing,
        makes: || read(get(&THINGS.empty)),
        helps: || {
            Writer(get(&THINGS.fills)).give(11);
            read(get(&THINGS.empty))
        },
        ends: fills,
    },
    Row {
        words: b"  it closes the descriptor",
        number: READ,
        before: nothing,
        makes: || read(get(&THINGS.empty)),
        helps: || call(CLOSE, [get(&THINGS.empty)]),
        ends: fills,
    },
    Row {
        words: b"  it puts another pipe there, with 22 in it",
        number: READ,
        before: nothing,
        makes: || read(get(&THINGS.empty)),
        helps: || i64::from(call(DUP3, [get(&THINGS.second), get(&THINGS.empty), 0]) >= 0),
        ends: fills,
    },
    Row {
        words: b"write, and the handler makes room",
        number: WRITE,
        before: nothing,
        makes: || call(WRITE, [get(&THINGS.full), &raw const ROOM as u64, 8]),
        helps: || {
            let mut room = [0u8; PAGE];
            call(
                READ,
                [get(&THINGS.drains), room.as_mut_ptr() as u64, PAGE_LEN],
            )
        },
        ends: nothing,
    },
    Row {
        words: b"  it closes the only other end, and ignores SIGPIPE",
        number: WRITE,
        before: nothing,
        makes: || call(WRITE, [get(&THINGS.full), &raw const ROOM as u64, 8]),
        helps: || {
            const SIGPIPE: u64 = 13;
            Action::plain(IGNORE).set(SIGPIPE);
            call(CLOSE, [get(&THINGS.drains)])
        },
        ends: nothing,
    },
    Row {
        words: b"wait4, and the handler takes the only child",
        number: WAIT4,
        before: has_a_child,
        makes: waits,
        helps: || {
            Writer(get(&THINGS.ends)).give(1);
            let child = get(&THINGS.child);
            i64::from(call(WAIT4, [child]) == child as i64)
        },
        ends: nothing,
    },
    Row {
        words: b"  it lets the child end, and leaves it there",
        number: WAIT4,
        before: has_a_child,
        makes: waits,
        helps: || {
            Writer(get(&THINGS.ends)).give(1);
            has_ended(get(&THINGS.child));
            0
        },
        ends: nothing,
    },
    Row {
        words: b"FUTEX_WAIT, and the handler changes the number",
        number: FUTEX,
        before: nothing,
        makes: || call(FUTEX, [get(&THINGS.word)]),
        helps: || {
            word().store(1, Ordering::SeqCst);
            0
        },
        ends: nothing,
    },
    Row {
        words: b"  it wakes everybody who sleeps there",
        number: FUTEX,
        before: nothing,
        makes: || call(FUTEX, [get(&THINGS.word)]),
        helps: || call(FUTEX, [get(&THINGS.word), 1, i32::MAX as u64]),
        ends: || {
            until(|| must(call(FUTEX, [get(&THINGS.word), 1, 1])) == 1);
        },
    },
    Row {
        words: b"ppoll, and the handler writes what it waits for",
        number: PPOLL,
        before: nothing,
        makes: poll_for_ever,
        helps: || {
            Writer(get(&THINGS.fills)).give(11);
            0
        },
        ends: nothing,
    },
    Row {
        words: b"  and then somebody calls it again",
        number: PPOLL,
        before: nothing,
        makes: || {
            let answer = poll_for_ever();
            if answer == -4 {
                poll_for_ever()
            } else {
                answer
            }
        },
        helps: || {
            Writer(get(&THINGS.fills)).give(11);
            0
        },
        ends: nothing,
    },
];

/// What the handler does in this row.
static HELPS: AtomicU64 = AtomicU64::new(0);
extern "C" fn handler(_: i32) {
    // SAFETY: `main` has put such a function there.
    let helps = unsafe { core::mem::transmute::<u64, fn() -> i64>(get(&HELPS)) };
    set(&THINGS.done, helps() as u64);
    is_handled(0);
}
fn row(row: &Row, flags: u64) {
    makes_things();
    set(&HELPS, row.helps as *const () as u64);
    let ready = || {
        (row.before)();
        Action {
            handler: handler as *const () as u64,
            flags: flags | SA_RESTORER,
            ..Action::heard(0)
        }
        .set(SIGUSR1)
    };
    let makes = || {
        let answer = (row.makes)();
        say(b"    what the handler did said ", get(&THINGS.done) as i64);
        answer
    };
    let one = Caught::new(row.number, ready, makes);
    // From now on only the caller has this end of the pipe that is full.
    must(call(CLOSE, [get(&THINGS.drains)]));
    one.hears(SIGUSR1);
    one.has_handled(1);
    if one.sleeps() {
        title(b"    it waits still, and somebody else helps");
        (row.ends)()
    }
    say(b"    the call says ", one.answer());
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    for one in &ROWS {
        title(one.words);
        for (words, flags) in [
            (&b"   without SA_RESTART"[..], 0),
            (b"   with SA_RESTART", SA_RESTART),
        ] {
            title(words);
            let child = fork();
            if child == 0 {
                row(one, flags);
                exit(0)
            }
            ended(child, 0)
        }
    }
}
