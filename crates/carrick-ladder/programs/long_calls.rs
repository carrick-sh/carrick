#![no_std]
#![no_main]

//! A program makes a call that takes long, and somebody else wants its CPU: fork(2) with many mappings, and close_range(2) with many
//! descriptors. No page says how long another process may have to wait. But signal(7) says what SIGKILL does, and whoever made
//! the call can't get out of that.
//!
//! - `long_calls` makes both calls with few of each, and looks whether they have done all of their work.
//! - `long_calls fork`, `close` and `computes` are for a machine with one CPU, so nobody asks Linux about them: `tests/killed_calls.rs`.
//!   There another process always wants the CPU. As soon as it has a turn after the call has begun, it looks whether that is over,
//!   and kills whoever made it. `computes` makes no call at all, and shows how long one waits then.
//!
//! **Has the fork begun?** It takes a number for its child first, and copies the memory after that. So the other process makes children of
//! its own, until one of them has the number after the next.
//!
//! **Does the close end by the kill?** Two sleepers tell, each at one of the last two descriptors in the range. The call goes from the
//! lowest to the highest. At the end of a process ours closes them from the highest to the lowest. So if the very last one goes first, the
//! call hasn't come there.

use core::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const CLOSE_RANGE: u64 = 436;
const F_DUPFD: u64 = 0;
const FEW: u64 = 300;
/// Linux allows 65,530 mappings unless somebody asks for more, and a machine of ours would allow more too.
const MAPPINGS: u64 = 60_000;
const DESCRIPTORS: u64 = 200_000;

/// What all the processes see.
#[derive(Clone, Copy)]
struct Seen(&'static [AtomicU64; 9]);
impl Seen {
    #[track_caller]
    fn new() -> Seen {
        let page = must(call(MMAP, [0, PAGE as u64, 3, 0x21, u64::MAX, 0]));
        // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this.
        Seen(unsafe { &*(page as *const [AtomicU64; 9]) })
    }
    fn set(self, what: What, to: u64) {
        self.0[what as usize].store(to, Ordering::SeqCst)
    }
    fn get(self, what: What) -> u64 {
        self.0[what as usize].load(Ordering::SeqCst)
    }
    /// Now, for somebody else to read.
    fn notes(self, what: What) {
        self.set(what, time_by(MONOTONIC) as u64)
    }
    fn between(self, from: What, to: What) -> i64 {
        (self.get(to) as i64 - self.get(from) as i64) / 1000
    }
}
/// The place of each number there.
#[derive(Clone, Copy)]
enum What {
    Begins,
    /// The call is over, and whoever made it goes on.
    Over,
    /// The child of the long fork has run.
    Child,
    /// The other process had its turn in the middle.
    Middle,
    Killed,
    Gone,
    /// So many of the two sleepers have woken.
    Woken,
    /// The one at the very last descriptor was the first of them.
    LastFirst,
}

/// Each has other rights than its neighbours, or they would be one.
fn maps(many: u64) {
    for n in 0..many {
        let may = 1 + 2 * (n % 2);
        must(call(MMAP, [0, PAGE as u64, may, 0x22, u64::MAX, 0]));
    }
}
/// The first and the last writing end of a pipe, and very many others between them. From now on this process has only these, and what it
/// had below them.
struct Many {
    first: Reader,
    last: Reader,
}
impl Many {
    /// Both pipes, before anybody else is there. Nobody waits at them.
    fn pipes() -> (Many, [Writer; 2]) {
        let one = || {
            let mut ends = [0u32; 2];
            must(call(PIPE2, [ends.as_mut_ptr() as u64, O_NONBLOCK]));
            let [reader, writer] = ends.map(u64::from);
            (Reader(reader), Writer(writer))
        };
        let ((first, tells_first), (last, tells_last)) = (one(), one());
        (Many { first, last }, [tells_first, tells_last])
    }
    /// Whether nobody has the writing end any more.
    fn is_closed(end: &Reader) -> bool {
        const EAGAIN: i64 = -11;
        let mut byte = 0u64;
        match call(READ, [end.0, &raw mut byte as u64, 1]) {
            0 => true,
            EAGAIN => false,
            other => stop(b"  a pipe says ", other),
        }
    }
    /// The number of the first one to close. If there are more writing ends, they are the very last ones, and no longer where they were.
    fn has(ends: [Writer; 2], more: Option<[Writer; 2]>, many: u64) -> u64 {
        const LOWEST: u64 = 20;
        let most = [LOWEST + many + 20; 2];
        must(call(
            PRLIMIT64,
            [0, RLIMIT_NOFILE, &raw const most as u64, 0],
        ));
        let [first, last] = ends;
        let up = |end: &Writer| must(call(FCNTL, [end.0, F_DUPFD, LOWEST]));
        let begins = up(&first);
        for _ in 0..many {
            up(&Writer(1));
        }
        up(&last);
        for end in more.into_iter().flatten() {
            up(&end);
            end.close()
        }
        first.close();
        last.close();
        begins
    }
}

fn few() {
    title(b"a fork with 300 mappings");
    maps(FEW);
    let own = 0x5au64;
    let child = fork();
    if child == 0 {
        exit(if own == 0x5a { 3 } else { 4 })
    }
    let end = end_of(child);
    say(b"  its child's end ", end.into());
    if end != 3 << 8 {
        stop(b"  that is another end than it should have: ", end.into())
    }
    title(b"`close_range` with 300 descriptors");
    let (many, ends) = Many::pipes();
    let from = Many::has(ends, None, FEW);
    say(
        b"  the first one is closed ",
        Many::is_closed(&many.first).into(),
    );
    say(
        b"  the call ",
        call(CLOSE_RANGE, [from, u64::from(u32::MAX), 0]),
    );
    say(
        b"  the first one is closed ",
        Many::is_closed(&many.first).into(),
    );
    say(b"  and the last one ", Many::is_closed(&many.last).into());
}

#[derive(Clone, Copy, PartialEq)]
enum Long {
    Fork,
    Close,
    Computes,
}
/// Two pipes, and at each one somebody who sleeps until nobody has its writing end any more.
struct Sleepers {
    /// The end of the last but one, and of the last.
    ends: [Writer; 2],
    both: [u64; 2],
}
impl Sleepers {
    /// Both sleep when this comes back, because there is one CPU: each has told that it's about to, and then everybody has had a turn.
    fn new(seen: Seen, not_theirs: &[Writer; 2]) -> Sleepers {
        let pipe = || {
            let mut ends = [0u32; 2];
            must(call(PIPE2, [ends.as_mut_ptr() as u64, 0]));
            let [reader, writer] = ends.map(u64::from);
            (Reader(reader), Writer(writer))
        };
        let (one, last, told) = (pipe(), pipe(), pipe());
        let both = [(&one.0, false), (&last.0, true)].map(|(at, is_last)| {
            let child = fork();
            if child == 0 {
                told.1.give(1);
                for end in not_theirs.iter().chain([&one.1, &last.1, &told.1]) {
                    must(call(CLOSE, [end.0]));
                }
                let mut byte = 0u64;
                let answer = call(READ, [at.0, &raw mut byte as u64, 1]);
                if answer != 0 {
                    stop(b"  a pipe that nobody writes to says ", answer)
                }
                if seen.0[What::Woken as usize].fetch_add(1, Ordering::SeqCst) == 0 {
                    seen.set(What::LastFirst, is_last.into())
                }
                exit(0)
            }
            child
        });
        for _ in both {
            told.0.take();
        }
        for _ in both {
            must(call(SCHED_YIELD, []));
        }
        for end in [one.0, last.0, told.0] {
            end.close()
        }
        told.1.close();
        Sleepers {
            ends: [one.1, last.1],
            both,
        }
    }
}
/// Whoever makes the call. It has what it needs, and tells so. Then it gives way, so it begins the call with a new slice.
fn makes(
    long: Long,
    seen: Seen,
    ends: [Writer; 2],
    sleepers: Option<Sleepers>,
    ready: Writer,
) -> ! {
    let mut from = 0;
    match long {
        Long::Fork => maps(MAPPINGS),
        Long::Close => {
            let last = sleepers.map(|sleepers| sleepers.ends);
            from = Many::has(ends, last, DESCRIPTORS)
        }
        Long::Computes => {}
    }
    ready.give(1);
    must(call(SCHED_YIELD, []));
    seen.notes(What::Begins);
    match long {
        Long::Fork => {
            if fork() == 0 {
                seen.set(What::Child, 1);
                exit(0)
            }
        }
        Long::Close => {
            must(call(CLOSE_RANGE, [from, u64::from(u32::MAX), 0]));
        }
        Long::Computes => loop {
            core::hint::spin_loop()
        },
    }
    seen.notes(What::Over);
    loop {
        must(call(SCHED_YIELD, []));
    }
}
/// The other one. It always wants the CPU, and has it only if the call gives way, or is over.
fn wants_a_turn(long: Long, seen: Seen, many: &Many, maker: u64, ready: Reader) -> ! {
    ready.take();
    let number = Cell::new(must(call(GETPID, [])));
    // It may have lost its CPU between the note and the call. So the call itself has to show that it has begun.
    until(|| {
        seen.get(What::Begins) != 0
            && match long {
                Long::Computes => true,
                Long::Close => Many::is_closed(&many.first),
                Long::Fork => {
                    let child = fork();
                    if child == 0 {
                        exit(0)
                    }
                    ended(child, 0);
                    child != number.replace(child) + 1
                }
            }
    });
    seen.notes(What::Killed);
    let is_over = seen.get(What::Over) != 0 || (long == Long::Close && Many::is_closed(&many.last));
    seen.set(What::Middle, (!is_over).into());
    must(call(KILL, [maker, SIGKILL]));
    exit(0)
}
fn long(long: Long) {
    let seen = Seen::new();
    let (many, ends) = Many::pipes();
    let (told, tell) = {
        let mut both = [0u32; 2];
        must(call(PIPE2, [both.as_mut_ptr() as u64]));
        let [told, tell] = both.map(u64::from);
        (Reader(told), Writer(tell))
    };
    let sleepers = (long == Long::Close).then(|| Sleepers::new(seen, &ends));
    let maker = fork();
    if maker == 0 {
        told.close();
        makes(long, seen, ends, sleepers, tell)
    }
    tell.close();
    let sleep = sleepers.map(|sleepers| {
        sleepers.ends.into_iter().for_each(Writer::close);
        sleepers.both
    });
    ends.into_iter().for_each(Writer::close);
    let other = fork();
    if other == 0 {
        wants_a_turn(long, seen, &many, maker, told)
    }
    let end = end_of(maker);
    seen.notes(What::Gone);
    ended(other, 0);
    for sleeper in sleep.iter().flatten() {
        ended(*sleeper, 0)
    }
    say(b"its end ", end.into());
    say(
        b"another process had a turn in the middle ",
        seen.get(What::Middle) as i64,
    );
    say(b"the call came back ", (seen.get(What::Over) != 0).into());
    if sleep.is_some() {
        say(
            b"the end of the process closed the last one ",
            seen.get(What::LastFirst) as i64,
        )
    }
    say(b"its child has run ", seen.get(What::Child) as i64);
    say(b"another child is there ", call(WAIT4, [u64::MAX, 0, 0]));
    say(
        b"microseconds until that turn ",
        seen.between(What::Begins, What::Killed),
    );
    say(
        b"microseconds until it had gone ",
        seen.between(What::Killed, What::Gone),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => few(),
        b"fork" => long(Long::Fork),
        b"close" => long(Long::Close),
        b"computes" => long(Long::Computes),
        _ => no_such_part(),
    }
}
