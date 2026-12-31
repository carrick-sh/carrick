#![no_std]
#![no_main]

//! A signal comes while a call waits. signal(7) has a list: which calls go on after a handler with SA_RESTART, which never do, and which
//! hear EINTR after a stop, even without a handler. Real Linux says whether that is so, and what becomes of a call that has done a part
//! of its work already.
//!
//! - `cut_short` asks this of each call that waits.
//! - `cut_short part` asks it of a `write` that has written a part.
//!
//! Nobody guesses whether a call waits: `/proc` says so, and only then the signal comes. How sleeps are cut short is in `nanosleep` and
//! `clock_nanosleep`.

mod shared;
mod shared_caught;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_caught::*;
use shared_signals::*;

const READV: u64 = number(19, 65);
const WRITEV: u64 = number(20, 66);
const PSELECT6: u64 = number(270, 72);
const EVENTFD2: u64 = number(290, 19);
const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);
const F_SETPIPE_SZ: u64 = 1031;
const SA_RESTART: u64 = 0x1000_0000;
const PAGE_LEN: u64 = PAGE as u64;
const A_THOUSAND_SECONDS: [i64; 2] = [1000, 0];
/// What the calls wait for. Each row makes all of it anew.
struct Things {
    /// Nothing is in there.
    empty: (Reader, Writer),
    /// There is no room in there.
    full: (Reader, Writer),
    /// Somebody else ends when a number comes.
    tells: (Reader, Writer),
    epoll: Epoll,
    /// Its number is 0.
    event: u64,
    /// Its number is the largest one.
    event_full: u64,
    /// It expires in a thousand seconds.
    timer: u64,
    /// Everybody has this number.
    word: u64,
}
static ROOM: Memory<{ 3 * PAGE }> = Memory([b'x'; 3 * PAGE]);
impl Things {
    #[track_caller]
    fn new() -> Things {
        let (empty, full, tells) = (Pipe::ends(), Pipe::ends(), Pipe::ends());
        must(call(FCNTL, [full.1.0, F_SETPIPE_SZ, PAGE_LEN]));
        must(call(WRITE, [full.1.0, &raw const ROOM as u64, PAGE_LEN]));
        let epoll = Epoll::new();
        epoll.add(empty.0.0, EPOLLIN, 0);
        let event = must(call(EVENTFD2, [0, 0]));
        let event_full = must(call(EVENTFD2, [0, 0]));
        Writer(event_full).give(-2);
        let timer = must(call(TIMERFD_CREATE, [MONOTONIC, 0]));
        let things = Things {
            empty,
            full,
            tells,
            epoll,
            event,
            event_full,
            timer,
            word: page(),
        };
        things.set_timer([0, 0, 1000, 0]);
        things
    }
    fn set_timer(&self, time: [u64; 4]) {
        must(call(
            TIMERFD_SETTIME,
            [self.timer, 0, time.as_ptr() as u64, 0],
        ));
    }
}
#[track_caller]
fn page() -> u64 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    must(call(
        MMAP,
        [0, PAGE_LEN, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
    ))
}

/// A call that waits.
struct Waits {
    words: &'static [u8],
    number: u64,
    /// Whoever makes the call does this before.
    before: fn(&Things),
    makes: fn(&Things) -> i64,
    /// Somebody else does this, and the call comes back.
    ends: fn(&Things, &Caught),
}
/// `struct pollfd`
fn poll_for_ever(things: &Things, time: u64) -> i64 {
    const POLLIN: u64 = 1;
    let list = [things.empty.0.0 | POLLIN << 32];
    call(PPOLL, [list.as_ptr() as u64, 1, time, 0, SET_LEN])
}
fn read(from: u64) -> i64 {
    let mut number = 0u64;
    call(READ, [from, &raw mut number as u64, 8])
}
fn nothing(_: &Things) {}
/// The child of the one that calls. It ends when it hears a number.
fn has_a_child(things: &Things) {
    if fork() == 0 {
        things.tells.0.take();
        exit(0)
    }
}
fn fills(things: &Things, _: &Caught) {
    things.empty.1.give(1)
}
fn drains(things: &Things, _: &Caught) {
    let mut room = [0u8; PAGE];
    must(call(
        READ,
        [things.full.0.0, room.as_mut_ptr() as u64, PAGE_LEN],
    ));
}
fn child_ends(things: &Things, _: &Caught) {
    things.tells.1.give(1)
}
/// Only whoever sleeps can be woken.
fn wakes(things: &Things, one: &Caught) {
    const REQUEUE: u64 = 3;
    const WAKE: u64 = 1;
    let word = things.word;
    until(|| {
        one.is_there();
        one.said().is_some() || must(call(FUTEX, [word, REQUEUE, 0, 1, word])) == 1
    });
    must(call(FUTEX, [word, WAKE, 1]));
}
const CALLS: [Waits; 14] = [
    Waits {
        words: b"read, from an empty pipe",
        number: READ,
        before: nothing,
        makes: |things| read(things.empty.0.0),
        ends: fills,
    },
    Waits {
        words: b"readv",
        number: READV,
        before: nothing,
        makes: |things| {
            let mut number = 0u64;
            let list = [&raw mut number as u64, 8];
            call(READV, [things.empty.0.0, list.as_ptr() as u64, 1])
        },
        ends: fills,
    },
    Waits {
        words: b"write, to a full pipe",
        number: WRITE,
        before: nothing,
        makes: |things| call(WRITE, [things.full.1.0, &raw const ROOM as u64, 8]),
        ends: drains,
    },
    Waits {
        words: b"wait4",
        number: WAIT4,
        before: has_a_child,
        makes: |_| {
            let answer = call(WAIT4, [u64::MAX]);
            if answer > 0 { 1 } else { answer }
        },
        ends: child_ends,
    },
    Waits {
        words: b"waitid",
        number: WAITID,
        before: has_a_child,
        makes: |_| {
            const P_ALL: u64 = 0;
            const WEXITED: u64 = 4;
            call(WAITID, [P_ALL, 0, 0, WEXITED])
        },
        ends: child_ends,
    },
    Waits {
        words: b"ppoll, for ever",
        number: PPOLL,
        before: nothing,
        makes: |things| poll_for_ever(things, 0),
        ends: fills,
    },
    Waits {
        words: b"ppoll, for a thousand seconds",
        number: PPOLL,
        before: nothing,
        makes: |things| {
            let time = A_THOUSAND_SECONDS;
            poll_for_ever(things, time.as_ptr() as u64)
        },
        ends: fills,
    },
    Waits {
        words: b"pselect6",
        number: PSELECT6,
        before: nothing,
        makes: |things| {
            let descriptor = things.empty.0.0;
            let set = [1u64 << descriptor];
            call(PSELECT6, [descriptor + 1, set.as_ptr() as u64])
        },
        ends: fills,
    },
    Waits {
        words: b"epoll_pwait",
        number: EPOLL_PWAIT,
        before: nothing,
        makes: |things| {
            let mut event = OLD_EVENT;
            things.epoll.wait_raw(&raw mut event as u64, 1, FOR_EVER)
        },
        ends: fills,
    },
    Waits {
        words: b"FUTEX_WAIT, for ever",
        number: FUTEX,
        before: nothing,
        makes: |things| call(FUTEX, [things.word]),
        ends: wakes,
    },
    Waits {
        words: b"FUTEX_WAIT, for a thousand seconds",
        number: FUTEX,
        before: nothing,
        makes: |things| {
            let time = A_THOUSAND_SECONDS;
            call(FUTEX, [things.word, 0, 0, time.as_ptr() as u64])
        },
        ends: wakes,
    },
    Waits {
        words: b"read, from an eventfd",
        number: READ,
        before: nothing,
        makes: |things| read(things.event),
        ends: |things, _| Writer(things.event).give(1),
    },
    Waits {
        words: b"write, to an eventfd that is full",
        number: WRITE,
        before: nothing,
        makes: |things| {
            let number = 1u64;
            call(WRITE, [things.event_full, &raw const number as u64, 8])
        },
        ends: |things, _| {
            Reader(things.event_full).take();
        },
    },
    Waits {
        words: b"read, from a timer",
        number: READ,
        before: nothing,
        makes: |things| read(things.timer),
        ends: |things, _| things.set_timer([0, 0, 0, 1]),
    },
];

/// What comes while the call waits.
struct Comes {
    words: &'static [u8],
    /// Whoever makes the call has got ready for it.
    ready: fn(),
    /// It comes, and has done what it does.
    comes: fn(&Caught),
}
fn handles(flags: u64) {
    Action {
        flags: flags | SA_RESTORER,
        ..Action {
            handler: is_handled as *const () as u64,
            ..Action::heard(0)
        }
    }
    .set(SIGUSR1)
}
const COMES: [Comes; 7] = [
    Comes {
        words: b"  a handler ",
        ready: || handles(0),
        comes: |one| {
            one.hears(SIGUSR1);
            one.has_handled(1)
        },
    },
    Comes {
        words: b"  a handler with SA_RESTART ",
        ready: || handles(SA_RESTART),
        comes: |one| {
            one.hears(SIGUSR1);
            one.has_handled(1)
        },
    },
    Comes {
        words: b"  a signal that is ignored ",
        ready: || Action::plain(IGNORE).set(SIGUSR1),
        comes: |one| one.hears(SIGUSR1),
    },
    Comes {
        words: b"  one that does nothing by default ",
        ready: || (),
        comes: |one| one.hears(SIGURG),
    },
    Comes {
        words: b"  one that is blocked ",
        ready: || {
            handles(0);
            block_only(only(SIGUSR1))
        },
        comes: |one| one.hears(SIGUSR1),
    },
    Comes {
        words: b"  SIGSTOP and SIGCONT ",
        ready: || (),
        comes: |one| {
            one.stops();
            one.hears(SIGCONT)
        },
    },
    Comes {
        words: b"  the same, and SIGCONT has a handler with SA_RESTART ",
        ready: || {
            Action {
                handler: is_handled as *const () as u64,
                flags: SA_RESTART | SA_RESTORER,
                ..Action::heard(0)
            }
            .set(SIGCONT)
        },
        comes: |one| {
            one.stops();
            one.hears(SIGCONT);
            one.has_handled(1)
        },
    },
];

/// Everything that this makes goes with it.
#[track_caller]
fn in_a_child(does: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    ended(child, 0)
}
fn each() {
    for waits in &CALLS {
        title(waits.words);
        for comes in &COMES {
            in_a_child(|| {
                let things = Things::new();
                let one = Caught::new(
                    waits.number,
                    || {
                        (waits.before)(&things);
                        (comes.ready)()
                    },
                    || (waits.makes)(&things),
                );
                (comes.comes)(&one);
                if one.sleeps() {
                    (waits.ends)(&things, &one)
                }
                say(comes.words, one.answer())
            })
        }
    }
}

/// The pipe has room for one page, and somebody writes three. So the call sleeps with a part of its work done.
fn parts() {
    const PAGES: usize = 3;
    fn write(to: u64) -> i64 {
        call(WRITE, [to, &raw const ROOM as u64, PAGES as u64 * PAGE_LEN])
    }
    /// The same bytes from two places. The first one ends in the middle of a page.
    fn writev(to: u64) -> i64 {
        let (at, first) = (&raw const ROOM as u64, PAGE_LEN + 100);
        let list = [at, first, at + first, PAGES as u64 * PAGE_LEN - first];
        call(WRITEV, [to, list.as_ptr() as u64, 2])
    }
    let mut room = [0u8; PAGE];
    let room = room.as_mut_ptr() as u64;
    for (words, number, makes) in [
        (&b"write"[..], WRITE, write as fn(u64) -> i64),
        (b"writev", WRITEV, writev),
    ] {
        for taken in [0, 1] {
            title(words);
            say(b"  pages that somebody has taken before ", taken);
            for comes in &COMES {
                in_a_child(|| {
                    let (reader, writer) = Pipe::ends();
                    must(call(FCNTL, [writer.0, F_SETPIPE_SZ, PAGE_LEN]));
                    let one = Caught::new(number, || (comes.ready)(), || makes(writer.0));
                    for _ in 0..taken {
                        must(call(READ, [reader.0, room, PAGE_LEN]));
                        // The pipe is full again before it sleeps the next time.
                        until(|| poll(reader.0) == 1);
                        one.sleeps();
                    }
                    (comes.comes)(&one);
                    // Now somebody takes all that comes.
                    let mut so_many = taken * PAGE as i64;
                    loop {
                        let is_back = one.said().is_some();
                        if poll(reader.0) == 1 {
                            so_many += must(call(READ, [reader.0, room, PAGE_LEN])) as i64;
                        } else if is_back {
                            break;
                        }
                    }
                    say(comes.words, one.answer());
                    say(b"      bytes that have come ", so_many);
                })
            }
        }
    }
}

fn main(start: Start) {
    match start.part {
        b"" => each(),
        b"part" => parts(),
        _ => no_such_part(),
    }
}
