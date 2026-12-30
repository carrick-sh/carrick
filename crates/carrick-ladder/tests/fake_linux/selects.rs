//! `select` and `pselect6`: descriptors in three sets of bits, select(2). `select` in `programs` asks real Linux what each mistake says and which of
//! them wins. Here is what it can't say: who sleeps, at which tick a time ends, and what is in a set word by word.
//!
//! How they sleep is `poll`'s, so `polls.rs` and `poll_lists.rs` have the rest of it.
use super::cuts::{INTO, OUT_OF, USR1, number};
use super::poll_lists::{FROM, TIME, TO, forks_a_sleeper, half, has_two_pipes, is_about_to_sleep};
use super::polls::UNKNOWN;
use super::sleeping::{HZ, InTime, somebody_comes};
use super::*;

const SELECT: u64 = 23;
const PSELECT6: u64 = 270;
/// Where the three sets are. Each has room for the descriptors below 192, and one word more.
const SETS: [u64; 3] = [OWN + 0x600, OWN + 0x620, OWN + 0x640];
const MOST: u32 = 192;

/// All three, to read, to write and special: the descriptors in each.
pub(super) type Three = [&'static [u32]; 3];
/// The seconds, and the rest of a second as the call counts it.
type Time = [u64; 2];
/// Which call, how many descriptors it means, and its time before and behind the call.
#[derive(Clone, Copy, Debug)]
pub(super) struct Asks {
    call: u64,
    below: u32,
    time: Option<[Time; 2]>,
}
pub(super) const FOR_EVER: Asks = Asks {
    call: PSELECT6,
    below: 9,
    time: None,
};
fn word(set: &[u32], nth: u32) -> u64 {
    let its = set.iter().filter(|fd| *fd / 64 == nth);
    its.fold(0, |word, fd| word | 1 << (fd % 64))
}
impl Family {
    /// It asks for these, and `found` is in the sets afterwards, or what was there before if that is `None`.
    pub(super) fn selects(
        &mut self,
        asks: Asks,
        sets: Three,
        answer: Answer,
        found: Option<Three>,
    ) {
        let Asks { call, below, time } = asks;
        for (set, at) in sets.iter().zip(SETS) {
            for nth in 0..MOST / 64 {
                self.0
                    .push(Step::Store(at + 8 * u64::from(nth), word(set, nth)))
            }
            self.0.push(Step::Store(at + u64::from(MOST / 8), UNKNOWN))
        }
        let mut time_at = 0;
        if let Some([[secs, rest], _]) = time {
            self.0.push(Step::Store(TIME, secs));
            self.0.push(Step::Store(TIME + 8, rest));
            time_at = half(TIME)
        }
        let [read, write, special] = SETS.map(half);
        self.asks(
            [
                with_a_fifth(call, time_at),
                with_a_third(below, write),
                with_a_fourth(read, special),
            ],
            answer,
        );
        for ((before, found), at) in sets.iter().zip(found.unwrap_or(sets)).zip(SETS) {
            for nth in 0..MOST / 64 {
                let is_asked = nth * 64 < below;
                let its = word(if is_asked { found } else { before }, nth);
                self.finds_at(at + 8 * u64::from(nth), its)
            }
            self.finds_at(at + u64::from(MOST / 8), UNKNOWN)
        }
        if let Some([_, [secs, rest]]) = time {
            self.finds_at(TIME, secs);
            self.finds_at(TIME + 8, rest)
        }
    }
}

struct Row {
    name: &'static str,
    first: fn(&mut Family),
    /// What the sleeper does itself before it sleeps.
    itself: fn(&mut Family),
    comes: fn(&mut Family),
    sets: Three,
    found: Three,
}
const ROWS: [Row; 5] = [
    Row {
        name: "a byte comes",
        first: |_| (),
        itself: |_| (),
        comes: |all| all.gives_a_byte(),
        sets: [&[FROM, OUT_OF], &[], &[FROM, OUT_OF]],
        found: [&[OUT_OF], &[], &[]],
    },
    Row {
        name: "there is room",
        first: |all| all.fills_the_pipe(),
        itself: |_| (),
        comes: |all| all.takes_a_page(),
        sets: [&[FROM], &[INTO], &[]],
        found: [&[], &[INTO], &[]],
    },
    Row {
        name: "the last writer goes",
        first: |_| (),
        itself: |all| all.closes(INTO),
        comes: |all| all.closes(INTO),
        sets: [&[OUT_OF], &[OUT_OF], &[OUT_OF]],
        found: [&[OUT_OF], &[], &[]],
    },
    Row {
        name: "the last reader goes",
        first: |all| all.fills_the_pipe(),
        itself: |all| all.closes(OUT_OF),
        comes: |all| all.closes(OUT_OF),
        sets: [&[INTO], &[INTO], &[INTO]],
        found: [&[INTO], &[INTO], &[]],
    },
    Row {
        name: "both ends of one at once",
        first: |all| all.fills_the_pipe(),
        itself: |_| (),
        comes: |all| {
            all.moves(WRITE, [TO, 1], FAR, bytes(1));
            all.takes_a_page()
        },
        sets: [&[FROM], &[INTO], &[]],
        found: [&[FROM], &[INTO], &[]],
    },
];
#[test]
fn a_select_sleeps_until_something_comes() {
    alone("selects::a_select_sleeps_until_something_comes", || {
        let mut one = OneByOne::on(linux_then(1));
        for (call, row) in [SELECT, PSELECT6]
            .into_iter()
            .flat_map(|call| ROWS.iter().map(move |row| (call, row)))
        {
            let mut all = Family::new();
            let sleeper = all.here();
            (row.itself)(&mut all);
            is_about_to_sleep(&mut all);
            let how_many = row.found.iter().map(|set| set.len()).sum();
            let asks = Asks { call, ..FOR_EVER };
            all.selects(asks, row.sets, bytes(how_many), Some(row.found));
            all.ends();
            let begins = all.here();
            has_two_pipes(&mut all);
            (row.first)(&mut all);
            forks_a_sleeper(&mut all, sleeper);
            all.comes_to(FIRST);
            (row.comes)(&mut all);
            all.waits_for_a_good_one(2);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, (EXITED, Gaps::NONE), "{call}: {}", row.name)
        }
        stop(one.host)
    })
}
/// Its input has no room for anybody, and nothing is special about that or about its output. So nobody hears of these, and the `select` sleeps until
/// something else comes.
#[test]
fn what_never_comes_holds_nobody_up() {
    let mut all = Family::new();
    let sleeper = all.here();
    is_about_to_sleep(&mut all);
    let sets: Three = [&[OUT_OF], &[0], &[0, 1]];
    let found: Three = [&[OUT_OF], &[], &[]];
    all.selects(FOR_EVER, sets, bytes(1), Some(found));
    all.ends();
    let begins = all.here();
    has_two_pipes(&mut all);
    forks_a_sleeper(&mut all, sleeper);
    all.comes_to(FIRST);
    all.gives_a_byte();
    all.waits_for_a_good_one(2);
    all.ends();
    alone("selects::what_never_comes_holds_nobody_up", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        launch_linux(&mut host, 1, [1, 0, 0], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// Somebody closes one while another thread sleeps at it. That wakes nobody. When something else comes, the closed one is in each set that has asked
/// for it. One that was closed before is EBADF, and the sets stay as they were. Linux 6.12 said both.
#[test]
fn a_descriptor_goes_while_somebody_selects_it() {
    let mut all = Family::new();
    let sleeper = all.here();
    let sets: Three = [&[FROM, OUT_OF], &[], &[FROM, OUT_OF]];
    let found: Three = [&[FROM, OUT_OF], &[], &[OUT_OF]];
    all.selects(FOR_EVER, sets, bytes(3), Some(found));
    all.selects(FOR_EVER, sets, Errno::EBADF.into(), None);
    all.leaves();
    let begins = all.here();
    has_two_pipes(&mut all);
    all.adds(sleeper, 2, threads::NUMBER);
    all.comes_to(FIRST);
    all.closes(OUT_OF);
    all.comes_to(SECOND);
    all.moves(WRITE, [TO, 1], FAR, bytes(1));
    all.computes_until(threads::NUMBER.into(), 0);
    all.ends();
    alone(
        "selects::a_descriptor_goes_while_somebody_selects_it",
        || in_this_order(all, begins, &[FIRST, SECOND]),
    )
}
/// Only the descriptors below the first argument count. Whole words come back: a bit above that number is gone behind the call, and the words that
/// the call has no business with are as they were.
#[test]
fn a_select_goes_by_its_first_argument() {
    const SECOND_WORD: u32 = 100;
    const THIRD_WORD: u32 = 130;
    const ALL: Three = [&[FROM, SECOND_WORD, THIRD_WORD], &[], &[]];
    const F_DUPFD: u64 = 0;
    const OPEN: &[u32] = &[SECOND_WORD, THIRD_WORD];
    let rows: [(&[u32], u32, Option<Three>, usize); 9] = [
        (OPEN, FROM, Some([&[]; 3]), 0),
        (OPEN, FROM + 1, Some([&[FROM], &[], &[]]), 1),
        (OPEN, SECOND_WORD, Some([&[FROM], &[], &[]]), 1),
        (
            OPEN,
            SECOND_WORD + 1,
            Some([&[FROM, SECOND_WORD], &[], &[]]),
            2,
        ),
        (OPEN, THIRD_WORD, Some([&[FROM, SECOND_WORD], &[], &[]]), 2),
        (OPEN, THIRD_WORD + 1, Some(ALL), 3),
        // There is none above it, and nobody asks for more than there are.
        (OPEN, MOST, Some(ALL), 3),
        (OPEN, 0, None, 0),
        // Nobody has the two others, and no open one comes behind them. So they are no EBADF, and nobody writes to their words.
        (&[], MOST, Some(ALL), 1),
    ];
    alone("selects::a_select_goes_by_its_first_argument", || {
        let mut one = OneByOne::new();
        for (open, below, found, how_many) in rows {
            let what = if open.is_empty() {
                "only the first is open"
            } else {
                "all are open"
            };
            let mut all = Family::new();
            let begins = all.here();
            has_two_pipes(&mut all);
            all.moves(WRITE, [TO, 1], FAR, bytes(1));
            for &fd in open {
                all.asks([FCNTL, with_a_third(FROM, fd), F_DUPFD], bytes(fd as usize))
            }
            let asks = Asks {
                below,
                time: Some([[0; 2]; 2]),
                ..FOR_EVER
            };
            all.selects(asks, ALL, bytes(how_many), found);
            all.ends();
            let end = one.goes_through(&all, begins, &[]);
            assert_eq!(end, (EXITED, Gaps::NONE), "below {below}, {what}")
        }
        stop(one.host)
    })
}
/// A `select` of hundreds of descriptors gives way in the middle: [`a_long_call`]. All of them are ends to write to, so none is ever in a set to
/// read.
#[test]
fn a_long_select_gives_way() {
    const WRITES: u32 = 4;
    const LAST: u32 = 600;
    const SET: u64 = OWN + 0x680;
    alone("selects::a_long_select_gives_way", || {
        let comes = |all: &mut Family| {
            all.0.push(Step::Call([DUP, WRITES.into(), 0]));
            let last = Answer::from(Fd::new(LAST.into()).expect("a descriptor"));
            let n = last.register();
            all.0.push(Step::Until { back: 1, n });
            let these: Vec<_> = (WRITES..=LAST).collect();
            for nth in 0..=LAST / 64 {
                let its = word(&these, nth);
                all.0.push(Step::Store(SET + 8 * u64::from(nth), its))
            }
            all.0.push(Step::Store(TIME, 0));
            all.0.push(Step::Store(TIME + 8, 0))
        };
        let selects = |all: &mut Family, _| {
            let call = [
                with_a_fifth(PSELECT6, half(TIME)),
                with_a_third(LAST + 1, 0),
                with_a_fourth(half(SET), 0),
            ];
            all.asks(call, bytes(0))
        };
        // The fork has left this page to both, and a look that has to copy it first could give way there.
        let uses = |all: &mut Family| all.0.push(Step::Store(OWN, 0));
        let program = a_long_call(comes, uses, |_| (), selects);
        let each = [(String::from("a long select gives way"), program)];
        let mut host = linux_then(1);
        long_calls(&mut host, each, &[FIRST], EXITED, |_, _, _| ());
        stop(host)
    })
}
/// Nothing comes. The call ends with the first tick that isn't too early. The sets are empty then, and no time is left. `select` counts microseconds,
/// and may have more than a second of them.
#[test]
fn the_time_of_a_select_ends_with_its_tick() {
    const EMPTY: Three = [&[]; 3];
    let lists: Three = [&[FROM, OUT_OF], &[], &[INTO]];
    alone("selects::the_time_of_a_select_ends_with_its_tick", || {
        let mut machine = InTime::new(1);
        for (call, time, sets, ticks) in [
            (PSELECT6, [5, 0], lists, 5 * HZ),
            (PSELECT6, [0, 20_000_000], EMPTY, HZ / 50),
            (SELECT, [0, 20_000], lists, HZ / 50),
            (SELECT, [1, 2_000_000], lists, 3 * HZ),
        ] {
            let name = format!("{call}: {time:?}");
            machine.next_second();
            let mut all = Family::new();
            let begins = all.here();
            has_two_pipes(&mut all);
            let time = Some([time, [0; 2]]);
            let asks = Asks {
                call,
                time,
                ..FOR_EVER
            };
            all.selects(asks, sets, bytes(0), Some(EMPTY));
            all.ends();
            let (end, gaps) = machine.one.goes_through(&all, begins, &[]);
            let job = machine.one.ran;
            assert_eq!(end, News::Loaded, "{name}: it doesn't sleep");
            assert_eq!(gaps, Gaps::NONE, "{name}");
            machine.passes(ticks - 1);
            somebody_comes(&mut machine.one);
            assert!(!machine.has_ended_well(job), "{name}: a tick too early");
            machine.passes(1);
            somebody_comes(&mut machine.one);
            assert!(machine.has_ended_well(job), "{name}: a tick too late")
        }
        stop(machine.one.host)
    })
}
/// A handler ends the sleep with EINTR, and `SA_RESTART` changes nothing about that. The sets say what the program has asked, unlike `poll`'s list, and
/// the time says what is left.
#[test]
fn a_handler_ends_a_select() {
    alone("selects::a_handler_ends_a_select", || {
        let mut machine = InTime::new(1);
        for (call, flags) in [(SELECT, 0), (SELECT, SA_RESTART), (PSELECT6, SA_RESTART)] {
            machine.next_second();
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            is_about_to_sleep(&mut all);
            let asks = Asks {
                call,
                time: Some([[5, 0], [3, 0]]),
                ..FOR_EVER
            };
            let sets: Three = [&[FROM, OUT_OF], &[], &[]];
            all.selects(asks, sets, Errno::EINTR.into(), None);
            all.finds_at(HANDLED, 1);
            all.ends();
            let begins = all.here();
            has_two_pipes(&mut all);
            all.catches(USR1, handler, flags, 0);
            forks_a_sleeper(&mut all, sleeper);
            all.comes_to(FIRST);
            all.does([KILL, 2, number(USR1)]);
            all.waits_for_a_good_one(2);
            all.ends();
            let places = [(FIRST, Ticks(2 * HZ))];
            let (end, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
            machine.now += 2 * HZ;
            assert_eq!((end, gaps), (EXITED, Gaps::NONE), "{call}, flags {flags:x}")
        }
        stop(machine.one.host)
    })
}
/// As `poll_lists::a_stop_holds_up_the_time_of_a_ppoll`: a process stops one second after its call for five began, and stands for two or for seven. Then
/// four are left, for `pselect6` and for `select` *(record: `stopmatrix-clocks`)*. If a handler comes meanwhile, the call says so and ends.
#[test]
fn a_stop_holds_up_the_time_of_a_select() {
    alone("selects::a_stop_holds_up_the_time_of_a_select", || {
        let mut machine = InTime::new(1);
        for (call, stands, handler_comes) in [
            (SELECT, 2, false),
            (SELECT, 7, false),
            (SELECT, 7, true),
            (PSELECT6, 2, false),
            (PSELECT6, 7, false),
            (PSELECT6, 7, true),
        ] {
            let name =
                format!("{call} stands for {stands} seconds, with a handler: {handler_comes}");
            let sets: Three = [&[OUT_OF], &[], &[]];
            let (answer, left, found): (_, _, Option<Three>) = match handler_comes {
                true => (Errno::EINTR.into(), [4, 0], None),
                false => (bytes(0), [0, 0], Some([&[], &[], &[]])),
            };
            let asks = Asks {
                call,
                below: 9,
                time: Some([[5, 0], left]),
            };
            machine.next_second();
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            is_about_to_sleep(&mut all);
            all.selects(asks, sets, answer, found);
            all.ends();
            let begins = all.here();
            has_two_pipes(&mut all);
            all.catches(USR1, handler, SA_RESTART, 0);
            forks_a_sleeper(&mut all, sleeper);
            all.comes_to(FIRST);
            all.does([KILL, 2, Signal::SIGSTOP.get().into()]);
            all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
            all.comes_to(SECOND);
            if handler_comes {
                all.does([KILL, 2, number(USR1)])
            }
            all.does([KILL, 2, Signal::SIGCONT.get().into()]);
            all.waits_for_a_good_one(2);
            all.ends();
            let places = [(FIRST, Ticks(HZ)), (SECOND, Ticks(stands * HZ))];
            let (_, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
            let job = machine.one.ran;
            machine.now += (1 + stands) * HZ;
            assert_eq!(gaps, Gaps::NONE, "{name}");
            if !handler_comes {
                machine.passes(4 * HZ - 1);
                somebody_comes(&mut machine.one);
                assert!(!machine.has_ended_well(job), "{name}: a tick too early");
                machine.passes(1);
                somebody_comes(&mut machine.one)
            }
            assert!(machine.has_ended_well(job), "{name}: how the parent ended")
        }
        stop(machine.one.host)
    })
}

/// As the case above, but the call may only read its time. It would be made again with what is left, and can't write that. So it says EINTR once its
/// process goes on *(records: `stop_short-ppoll`, `stop_short-select`)*.
#[test]
fn a_time_that_nobody_may_write_ends_a_call_behind_a_stop() {
    const ONE_PAGE: [u32; 2] = [0x3000_0000, PAGE as u32];
    const TIME_THERE: u64 = ONE_PAGE[0] as u64;
    const READ_ONLY: u32 = 1;
    let time = half(TIME_THERE);
    let calls = [
        ("ppoll", [PPOLL, with_a_third(0, time), 0]),
        ("select", [with_a_fifth(SELECT, time), 0, 0]),
        ("pselect6", [with_a_fifth(PSELECT6, time), 0, 0]),
    ];
    let name = "selects::a_time_that_nobody_may_write_ends_a_call_behind_a_stop";
    alone(name, || {
        let mut machine = InTime::new(1);
        for (name, call) in calls {
            machine.next_second();
            let mut all = Family::new();
            let sleeper = all.here();
            all.maps(ONE_PAGE, 3, 0, true);
            all.0.push(Step::Store(TIME_THERE, 5));
            all.allows(ONE_PAGE, READ_ONLY, true);
            is_about_to_sleep(&mut all);
            all.asks(call, Errno::EINTR.into());
            all.finds_at(TIME_THERE, 5);
            all.ends();
            let begins = all.here();
            has_two_pipes(&mut all);
            forks_a_sleeper(&mut all, sleeper);
            all.comes_to(FIRST);
            all.does([KILL, 2, Signal::SIGSTOP.get().into()]);
            all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
            all.comes_to(SECOND);
            all.does([KILL, 2, Signal::SIGCONT.get().into()]);
            all.waits_for_a_good_one(2);
            all.ends();
            let places = [(FIRST, Ticks(HZ)), (SECOND, Ticks(HZ))];
            let (end, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
            machine.now += 2 * HZ;
            assert_eq!(
                (end, gaps),
                (EXITED, Gaps::NONE),
                "{name}: how the parent ended"
            )
        }
        stop(machine.one.host)
    })
}
