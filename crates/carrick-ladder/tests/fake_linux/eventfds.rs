//! eventfd(2): who sleeps at one, and what lets them go on. `eventfd2-waits` in `programs` has asked real Linux. What nobody has to wait for is in
//! `eventfd2`.
//!
//! Each time the sleeper is asleep before anybody does anything about it.
use super::cuts::{SORTS, USR1, number};
use super::polls::{NOTHING, Which};
use super::*;

pub(super) const EVENTFD2: u64 = 290;
/// The first free descriptor.
const ONE: u32 = 3;
/// The largest number that anybody can have there.
pub(super) const MOST: u64 = u64::MAX - 1;

/// It has these two alone, and none for normal data, as a pipe has.
const SOMETHING: u64 = 1;
const ROOM: u64 = 4;

impl Family {
    fn has_an_eventfd(&mut self) {
        self.asks([EVENTFD2, 0, 0], bytes(ONE as usize))
    }
    fn adds_to_it(&mut self, number: u64, answer: Answer) {
        self.0.push(Step::Store(FAR, number));
        self.moves(WRITE, [ONE, 8], FAR, answer)
    }
    fn takes_from_it(&mut self, number: u64) {
        self.moves(READ, [ONE, 8], FAR, bytes(8));
        self.finds_at(FAR, number)
    }
}
fn adds<const N: u64>(all: &mut Family) {
    all.adds_to_it(N, bytes(8))
}
fn takes<const N: u64>(all: &mut Family) {
    all.takes_from_it(N)
}

struct Row {
    name: &'static str,
    first: fn(&mut Family),
    sleeper: fn(&mut Family),
    comes: fn(&mut Family),
    /// What is there once the sleeper has ended.
    is_left: fn(&mut Family),
}
fn is_left<const N: u64>(all: &mut Family) {
    all.takes_from_it(N);
    nothing_is_left(all)
}
fn nothing_is_left(all: &mut Family) {
    all.polls(ONE.into(), IN, NOTHING)
}
const ROWS: [Row; 5] = [
    Row {
        name: "a read, until there is something",
        first: |_| (),
        sleeper: takes::<3>,
        comes: |all| {
            // Nothing has come with this one.
            all.adds_to_it(0, bytes(8));
            all.adds_to_it(3, bytes(8))
        },
        is_left: nothing_is_left,
    },
    Row {
        name: "a write, until there is room for all of it",
        first: adds::<MOST>,
        sleeper: adds::<2>,
        comes: takes::<MOST>,
        is_left: is_left::<2>,
    },
    Row {
        name: "a poll, until there is something",
        first: |_| (),
        sleeper: |all| all.sleeps_until(Which::Poll, ONE, IN, SOMETHING),
        comes: adds::<3>,
        is_left: is_left::<3>,
    },
    // There is room, and something to read too. It's before the next one, where the sleeper may look before or after the last write.
    Row {
        name: "a poll, until a semaphore has room",
        first: |all| {
            const EFD_SEMAPHORE: u64 = 1;
            all.does([CLOSE, ONE.into(), 0]);
            all.asks([EVENTFD2, 0, EFD_SEMAPHORE], bytes(ONE as usize));
            all.adds_to_it(MOST, bytes(8))
        },
        sleeper: |all| all.sleeps_until(Which::Poll, ONE, OUT, ROOM),
        comes: takes::<1>,
        is_left: |all| all.polls(ONE.into(), IN, SOMETHING),
    },
    Row {
        name: "a poll, until there is room",
        first: adds::<MOST>,
        sleeper: |all| all.sleeps_until(Which::Poll, ONE, OUT, ROOM),
        comes: |all| {
            all.takes_from_it(MOST);
            all.adds_to_it(1, bytes(8))
        },
        is_left: is_left::<1>,
    },
];
#[test]
fn whoever_sleeps_at_an_eventfd_goes_on() {
    alone("eventfds::whoever_sleeps_at_an_eventfd_goes_on", || {
        let mut one = OneByOne::new();
        for row in &ROWS {
            let mut all = Family::new();
            let sleeper = all.here();
            (row.sleeper)(&mut all);
            all.ends();
            let begins = all.here();
            all.has_an_eventfd();
            (row.first)(&mut all);
            all.forks(sleeper, 2);
            all.comes_to(FIRST);
            (row.comes)(&mut all);
            all.waits_for_a_good_one(2);
            (row.is_left)(&mut all);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, (EXITED, Gaps::NONE), "{}", row.name)
        }
        stop(one.host)
    })
}
/// A handler ends the sleep with EINTR. With `SA_RESTART` the call is made again, and gets what comes later.
#[test]
fn a_handler_ends_a_sleep_at_an_eventfd() {
    alone("eventfds::a_handler_ends_a_sleep_at_an_eventfd", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            for reads in [true, false] {
                let is_over = flags & SA_RESTART == 0;
                let mut all = Family::new();
                let handler = all.handler_marks(HANDLED, 1);
                let sleeper = all.here();
                match (reads, is_over) {
                    (true, true) => {
                        all.moves(READ, [ONE, 8], FAR, Errno::EINTR.into());
                        all.takes_from_it(3)
                    }
                    (true, false) => all.takes_from_it(3),
                    (false, true) => {
                        all.adds_to_it(3, Errno::EINTR.into());
                        all.adds_to_it(3, bytes(8))
                    }
                    (false, false) => all.adds_to_it(3, bytes(8)),
                }
                all.finds_at(HANDLED, 1);
                all.ends();
                let begins = all.here();
                all.has_an_eventfd();
                if !reads {
                    all.adds_to_it(MOST, bytes(8))
                }
                all.catches(USR1, handler, flags, 0);
                all.forks(sleeper, 2);
                all.comes_to(FIRST);
                all.does([KILL, 2, number(USR1)]);
                all.comes_to(SECOND);
                if reads {
                    all.adds_to_it(3, bytes(8))
                } else {
                    all.takes_from_it(MOST)
                }
                all.waits_for_a_good_one(2);
                all.ends();
                let end = one.goes_through(&all, begins, &[FIRST, SECOND]);
                let name = format!("{sort}, it reads: {reads}");
                assert_eq!(end, (EXITED, Gaps::NONE), "{name}")
            }
        }
        stop(one.host)
    })
}
/// The first piece of a `writev` is in, and the second sleeps until there is room. A handler ends that, and the answer is what the first one brought,
/// also with `SA_RESTART`. Made again, the call would add it twice.
#[test]
fn a_handler_ends_a_writev() {
    alone("eventfds::a_handler_ends_a_writev", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            for (n, number) in [1, MOST].into_iter().enumerate() {
                let here = FAR + 8 * n as u64;
                all.0.push(Step::Store(here, number));
                all.0.push(Step::Store(LIST + 16 * n as u64, here));
                all.0.push(Step::Store(LIST + 16 * n as u64 + 8, 8));
            }
            all.moves(WRITEV, [ONE, 2], LIST, bytes(8));
            all.finds_at(HANDLED, 1);
            all.ends();
            let begins = all.here();
            all.has_an_eventfd();
            all.catches(USR1, handler, flags, 0);
            all.forks(sleeper, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number(USR1)]);
            all.waits_for_a_good_one(2);
            all.takes_from_it(1);
            all.polls(ONE.into(), IN, NOTHING);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(
                end,
                (EXITED, Gaps::NONE),
                "{sort}: the first piece is there"
            )
        }
        stop(one.host)
    })
}
/// Somebody is killed while it sleeps there, and takes nothing along. Nothing of it is left: [`stop`] looks.
/// No mistake: the sleep and the kill are the core's, and its models have theirs. An eventfd adds nothing to them.
#[test]
fn whoever_sleeps_at_an_eventfd_is_killed() {
    let mut all = Family::new();
    let sleeper = all.here();
    all.takes_from_it(3);
    all.ends();
    let begins = all.here();
    all.has_an_eventfd();
    all.forks(sleeper, 2);
    all.comes_to(FIRST);
    all.does([KILL, 2, SIGKILL]);
    all.waits_for_one_that(2, SIGKILL);
    all.adds_to_it(3, bytes(8));
    all.takes_from_it(3);
    all.ends();
    alone("eventfds::whoever_sleeps_at_an_eventfd_is_killed", || {
        in_this_order(all, begins, &[FIRST])
    })
}
/// Exact counts for one round of `eventfd` write and read between two processes on one CPU:
/// parent writes A and sleeps on B; child reads A and writes B.
/// No mistake: exact work counts; any extra call, copy, switch, sleep, wake, fault or host trip fails this test directly.
#[test]
fn round_between_two_processes_exact_counts() {
    const A: u32 = ONE;
    const B: u32 = ONE + 1;
    let build = |rounds: usize| {
        let mut all = Family::new();
        let child = all.here();
        for _ in 0..rounds {
            all.moves(READ, [A, 8], FAR, bytes(8));
            all.finds_at(FAR, 1);
            all.0.push(Step::Store(FAR, 1));
            all.moves(WRITE, [B, 8], FAR, bytes(8));
        }
        all.ends();
        let begins = all.here();
        all.0.push(Step::Store(FAR, 1));
        all.asks([EVENTFD2, 0, 0], bytes(A as usize));
        all.asks([EVENTFD2, 0, 0], bytes(B as usize));
        all.forks(child, 2);
        for _ in 0..rounds {
            all.0.push(Step::Store(FAR, 1));
            all.moves(WRITE, [A, 8], FAR, bytes(8));
            all.moves(READ, [B, 8], FAR, bytes(8));
            all.finds_at(FAR, 1);
        }
        all.waits_for_a_good_one(2);
        all.ends();
        program(&all.0, begins.0)
    };
    alone("eventfds::round_between_two_processes_exact_counts", || {
        // Keep both unrolled programs within one code page so launch overhead is identical.
        const EXTRA: i64 = 4;
        let mut host = linux_with(1);
        host.stop_the_clock();
        let mut slow = Slow::new(PAGE);
        let mut run_rounds = |job: u32, rounds: usize| -> Vec<u64> {
            let elf = build(rounds);
            let before = host.counts();
            launch_linux(&mut host, job, [0; 3], &elf);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, EXITED)), "rounds={rounds}");
            let after = host.counts();
            after
                .iter()
                .zip(before.iter())
                .map(|(a, b)| a - b)
                .collect()
        };
        let _warm = run_rounds(1, 2);
        let one = run_rounds(2, 2);
        let more = run_rounds(3, 2 + EXTRA as usize);
        stop(host);
        let diff = |what: Count| more[what as usize] as i64 - one[what as usize] as i64;
        assert_eq!(diff(Count::Call), 4 * EXTRA, "4 syscalls per round");
        assert_eq!(diff(Count::Copy), 4 * EXTRA, "4 8-byte copies per round");
        assert_eq!(diff(Count::Switch), 2 * EXTRA, "2 switches per round");
        assert_eq!(diff(Count::Slept), 2 * EXTRA, "2 sleeps per round");
        for zero in [
            Count::Wake,
            Count::Fault,
            Count::Request,
            Count::Reply,
            Count::FrameOut,
            Count::PieceOut,
        ] {
            assert_eq!(diff(zero), 0, "{zero:?} must stay 0 per round");
        }
    })
}
