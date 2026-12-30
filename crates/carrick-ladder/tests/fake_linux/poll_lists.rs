//! `poll` and `ppoll` for many descriptors, for none, and with a time: poll(2). `poll-waits` in `programs` asks real Linux, which can't say at
//! which tick a time ends, nor who comes first.
use super::cuts::{INTO, OUT_OF, USR1, number, set};
use super::polls::{NOTHING, POLL, UNKNOWN};
use super::sleeping::{HZ, InTime, somebody_comes};
use super::*;

/// The pipe that the list has beside [`OUT_OF`] and [`INTO`].
pub(super) const FROM: u32 = 3;
pub(super) const TO: u32 = 4;
/// One more, for [`is_about_to_sleep`].
const HEARS: u32 = 7;
const SAYS: u32 = 8;
const NVAL: u64 = 0x20;
/// So many milliseconds of `poll`.
const FOR_EVER: u32 = u32::MAX;
/// The time of `ppoll`, and its set.
pub(super) const TIME: u64 = OWN + 0x4c0;
const SET_AT: u64 = OWN + 0x480;

/// A descriptor, what the list asks about it, and what it says in the end.
type One = [u64; 3];
const fn one(fd: u32, asked: u64, found: u64) -> One {
    [fd as u64, asked, found]
}
pub(super) fn half(at: u64) -> u32 {
    u32::try_from(at).expect("half a register")
}
/// How long it waits, by which call.
#[derive(Clone, Copy, Debug)]
enum Waits {
    Poll(u32),
    /// The seconds before and behind the call.
    Ppoll(u64, [u64; 2]),
    /// The same with a set that holds nothing back.
    WithASet(u64, [u64; 2]),
}
impl Family {
    /// It asks about all of these at once.
    fn asks_about(&mut self, waits: Waits, all: &[One], answer: Answer) {
        let places = || (LIST..).step_by(8);
        for ([fd, asked, _], at) in all.iter().zip(places()) {
            self.0
                .push(Step::Store(at, fd | asked << 32 | UNKNOWN << 48))
        }
        let count = all.len() as u64;
        let mut is_left = None;
        let call = match waits {
            Waits::Poll(time) => [POLL, with_a_third(half(LIST), time), count],
            Waits::Ppoll(seconds, left) | Waits::WithASet(seconds, left) => {
                self.0.push(Step::Store(TIME, seconds));
                self.0.push(Step::Store(TIME + 8, 0));
                is_left = Some(left);
                let list = with_a_third(half(LIST), half(TIME));
                if let Waits::WithASet(..) = waits {
                    self.0.push(Step::Store(SET_AT, set(&[])));
                    let count = with_a_fourth(half(count), half(SET_AT));
                    [with_a_fifth(PPOLL, SET), list, count]
                } else {
                    [PPOLL, list, count]
                }
            }
        };
        self.asks(call, answer);
        for ([fd, asked, found], at) in all.iter().zip(places()) {
            self.finds_at(at, fd | asked << 32 | found << 48)
        }
        for (left, at) in is_left.into_iter().flatten().zip((TIME..).step_by(8)) {
            self.finds_at(at, left)
        }
    }
    /// There is one CPU. So whoever has been woken looks now, and sleeps again before this one goes on.
    fn lets_others_run(&mut self) {
        self.does([SCHED_YIELD, 0, 0])
    }
    fn waits_for_these(&mut self, all: &[One]) {
        let ready = all.iter().filter(|[_, _, found]| *found != NOTHING).count();
        self.asks_about(Waits::Poll(FOR_EVER), all, bytes(ready))
    }
}
pub(super) fn has_two_pipes(all: &mut Family) {
    all.pipes(OWN, 0, [FROM, TO]);
    all.pipes(OWN, 0, [OUT_OF, INTO])
}
/// The one that says so has the only CPU, and nobody takes that away. So it's asleep before whoever waits for it here goes on.
pub(super) fn is_about_to_sleep(all: &mut Family) {
    all.moves(WRITE, [SAYS, 1], FAR, bytes(1))
}
/// A child that says that it's about to sleep, and does.
pub(super) fn forks_a_sleeper(all: &mut Family, sleeper: Begin) {
    all.pipes(OWN, 0, [HEARS, SAYS]);
    all.forks(sleeper, 2);
    all.moves(READ, [HEARS, 1], FAR, bytes(1))
}

/// What a sleeper asks for, what its parent does then, and what the list says.
struct Row {
    name: &'static str,
    first: fn(&mut Family),
    /// What the sleeper does itself before it sleeps.
    itself: fn(&mut Family),
    comes: &'static [fn(&mut Family)],
    list: &'static [One],
}
const NOBODY: u32 = u32::MAX;
const ROWS: [Row; 7] = [
    Row {
        name: "the first one's bytes come",
        first: |_| (),
        itself: |_| (),
        comes: &[|all| all.moves(WRITE, [TO, 1], FAR, bytes(1))],
        list: &[one(FROM, IN, IN), one(OUT_OF, IN, NOTHING)],
    },
    Row {
        name: "the last one's bytes come",
        first: |_| (),
        itself: |_| (),
        comes: &[|all| all.gives_a_byte()],
        list: &[
            one(FROM, IN, NOTHING),
            one(NOBODY, IN, NOTHING),
            one(OUT_OF, IN, IN),
        ],
    },
    Row {
        name: "both ends of a pipe",
        first: |all| all.fills_the_pipe(),
        itself: |_| (),
        comes: &[|all| all.takes_a_page()],
        list: &[one(INTO, OUT, OUT), one(FROM, IN, NOTHING)],
    },
    Row {
        name: "the same one twice",
        first: |_| (),
        itself: |_| (),
        comes: &[|all| all.gives_a_byte()],
        list: &[
            one(OUT_OF, IN, IN),
            one(OUT_OF, NOTHING, NOTHING),
            one(OUT_OF, IN, IN),
        ],
    },
    Row {
        name: "beside one of which nothing ever comes",
        first: |_| (),
        itself: |_| (),
        comes: &[|all| all.gives_a_byte()],
        // The null device has all that anybody asks for, and nobody asks here.
        list: &[one(0, NOTHING, NOTHING), one(OUT_OF, IN, IN)],
    },
    Row {
        name: "somebody else has the byte before it looks",
        first: |_| (),
        itself: |_| (),
        // There is one CPU, and nobody else has it before the byte is gone.
        comes: &[
            |all| {
                all.gives_a_byte();
                all.takes_a_byte();
                all.lets_others_run()
            },
            |all| all.moves(WRITE, [TO, 1], FAR, bytes(1)),
        ],
        list: &[one(OUT_OF, IN, NOTHING), one(FROM, IN, IN)],
    },
    Row {
        name: "the last writer of one goes, and nobody asks for that",
        first: |_| (),
        itself: |all| all.closes(INTO),
        comes: &[|all| all.closes(INTO)],
        list: &[one(FROM, IN, NOTHING), one(OUT_OF, NOTHING, HUP)],
    },
];
/// Something of one line lets it go on, and the list says what of all of them is there then.
#[test]
fn a_poll_of_several_sleeps_until_one_comes() {
    alone(
        "poll_lists::a_poll_of_several_sleeps_until_one_comes",
        || {
            let mut one = OneByOne::on(linux_then(1));
            for row in &ROWS {
                let mut all = Family::new();
                let sleeper = all.here();
                (row.itself)(&mut all);
                is_about_to_sleep(&mut all);
                all.waits_for_these(row.list);
                all.ends();
                let begins = all.here();
                has_two_pipes(&mut all);
                (row.first)(&mut all);
                forks_a_sleeper(&mut all, sleeper);
                let mut places = Vec::new();
                for (at, comes) in (FIRST..).step_by(8).zip(row.comes) {
                    all.comes_to(at);
                    places.push(at);
                    comes(&mut all)
                }
                all.waits_for_a_good_one(2);
                all.ends();
                let end = one.goes_through(&all, begins, &places);
                assert_eq!(end, (EXITED, Gaps::NONE), "{}", row.name)
            }
            stop(one.host)
        },
    )
}
/// One thread sleeps at two descriptors. Another one closes the first of them, and then something of the second comes. The list says that the
/// first is none any more, as real Linux did: `epoll_numbers threads`.
#[test]
fn a_descriptor_goes_while_somebody_polls_it() {
    let mut all = Family::new();
    let sleeper = all.here();
    all.waits_for_these(&[one(OUT_OF, IN, NVAL), one(FROM, IN, IN)]);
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
        "poll_lists::a_descriptor_goes_while_somebody_polls_it",
        || in_this_order(all, begins, &[FIRST, SECOND]),
    )
}
/// The longest list that a program may have by default, but for a few. Something of the last one comes.
#[test]
fn a_poll_of_very_many_sleeps_until_one_comes() {
    const MANY: usize = 1_000;
    let list_at = FAR;
    let entry = |fd: u32, found: u64| one(fd, IN, found);
    let mut list = [word(entry(FROM, UNKNOWN)); MANY];
    list[MANY - 1] = word(entry(OUT_OF, UNKNOWN));
    let at = |n: usize| list_at + 8 * n as u64;
    let mut all = Family::new();
    let sleeper = all.here();
    all.asks(
        [POLL, with_a_third(half(list_at), FOR_EVER), MANY as u64],
        bytes(1),
    );
    for n in [0, 511, 512, MANY - 2] {
        all.finds_at(at(n), word(entry(FROM, NOTHING)))
    }
    all.finds_at(at(MANY - 1), word(entry(OUT_OF, IN)));
    all.ends();
    let begins = all.here();
    has_two_pipes(&mut all);
    all.forks(sleeper, 2);
    all.comes_to(FIRST);
    all.moves(WRITE, [INTO, 1], OWN, bytes(1));
    all.waits_for_a_good_one(2);
    all.ends();
    alone(
        "poll_lists::a_poll_of_very_many_sleeps_until_one_comes",
        || {
            let (mut host, mut slow) = (linux(), Slow::new(PAGE));
            host.hold(FIRST);
            let program = program_with(bytes_of(&list), &all.0, begins.0);
            launch_linux(&mut host, 1, [0; 3], &program);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
            stop(host)
        },
    )
}
/// Somebody sleeps in a `poll` that has one pipe in it a thousand times, and a byte comes. No hold looks at more lines than a portion has.
#[test]
fn a_wake_looks_at_a_portion_of_a_long_list() {
    const LINES: usize = 1_000;
    let [fd, asked, _] = one(FROM, IN, NOTHING);
    let list = [fd | asked << 32; LINES];
    let mut all = Family::new();
    let sleeper = all.here();
    all.asks(
        [POLL, with_a_third(half(FAR), FOR_EVER), LINES as u64],
        bytes(LINES),
    );
    all.ends();
    let begins = all.here();
    has_two_pipes(&mut all);
    all.forks(sleeper, 2);
    all.comes_to(FIRST);
    all.moves(WRITE, [TO, 1], OWN, bytes(1));
    all.comes_to(SECOND);
    all.waits_for_a_good_one(2);
    all.ends();
    alone(
        "poll_lists::a_wake_looks_at_a_portion_of_a_long_list",
        || {
            let (mut host, mut slow) = (linux(), Slow::new(PAGE));
            host.hold(FIRST);
            host.hold(SECOND);
            let program = program_with(bytes_of(&list), &all.0, begins.0);
            launch_linux(&mut host, 1, [0; 3], &program);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            _ = host.take_most_looks();
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, SECOND);
            let looks = host.take_most_looks();
            assert_eq!(looks, 64, "looks in one hold");
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
            stop(host)
        },
    )
}
/// More lines than three holds look at.
const MORE: usize = 200;
const THIRD: u64 = SECOND + 8;
/// The end of a pipe that goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Writer,
    Reader,
}
impl Last {
    fn goes(self) -> u32 {
        match self {
            Last::Writer => TO,
            Last::Reader => FROM,
        }
    }
    /// A line for the other end that asks for nothing, and what it says.
    fn is_heard(self, found: u64) -> One {
        match self {
            Last::Writer => one(FROM, NOTHING, found),
            Last::Reader => one(TO, NOTHING, found),
        }
    }
    fn is_news(self) -> One {
        self.is_heard(match self {
            Last::Writer => HUP,
            Last::Reader => ERR,
        })
    }
}
/// A child that asks about one end [`MORE`] times, and only that the other one goes is news for it. It hasn't got that one open itself.
fn watches_for_the_end(all: &mut Family, last: Last) -> Begin {
    let begins = all.here();
    all.closes(last.goes());
    all.asks(
        [POLL, with_a_third(half(FAR), FOR_EVER), MORE as u64],
        bytes(MORE),
    );
    all.finds_at(FAR + 8 * (MORE as u64 - 1), word(last.is_news()));
    all.ends();
    begins
}
fn word([fd, asked, found]: One) -> u64 {
    fd | asked << 32 | found << 48
}
/// Its first process goes on past one place after the other, each time once everybody else sleeps. Says how many places the longest hold
/// looked at after the last one.
fn once_the_others_sleep(all: &Family, last: Last, begins: Begin, places: &[u64]) -> u64 {
    let (mut host, mut slow) = (linux(), Slow::new(PAGE));
    places.iter().for_each(|place| host.hold(*place));
    let list = [word(last.is_heard(UNKNOWN)); MORE];
    let program = program_with(bytes_of(&list), &all.0, begins.0);
    launch_linux(&mut host, 1, [0; 3], &program);
    slow.serve(&mut host, |_, _| ());
    for place in places {
        only_one_is_at(&host, *place);
        _ = host.take_most_looks();
        host.let_go(*place);
        slow.serve(&mut host, |_, _| ())
    }
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
    let looks = host.take_most_looks();
    stop(host);
    looks
}
/// Somebody reads a pipe, behind more lines than three holds look at. What a parent writes with this reaches it, also if it writes no more and
/// goes on to something else.
fn reaches_a_reader_behind_many(reads: usize, writes: impl FnOnce(&mut Family, u64)) {
    let buffer = FAR + PAGE as u64;
    let mut all = Family::new();
    let watcher = watches_for_the_end(&mut all, Last::Writer);
    let reader = all.here();
    for _ in 0..reads {
        all.moves(READ, [FROM, PAGE as u32], buffer, bytes(PAGE))
    }
    all.ends();
    let begins = all.here();
    has_two_pipes(&mut all);
    all.forks(watcher, 2);
    all.comes_to(FIRST);
    all.forks(reader, 3);
    all.comes_to(SECOND);
    writes(&mut all, buffer);
    all.waits_for_a_good_one(3);
    all.closes(TO);
    all.waits_for_a_good_one(2);
    all.ends();
    let looks = once_the_others_sleep(&all, Last::Writer, begins, &[FIRST, SECOND]);
    assert_eq!(looks, 64, "looks in one hold")
}
/// A write is longer than the pipe, so its writer sleeps for a reader. That one sleeps already, behind many. The writer looks at the rest before
/// it sleeps, or neither would ever go on.
#[test]
fn a_long_write_reaches_a_reader_behind_many() {
    let name = "poll_lists::a_long_write_reaches_a_reader_behind_many";
    alone(name, || {
        reaches_a_reader_behind_many(FULL / PAGE + 1, |all, buffer| {
            all.lists(OWN + 0x400, &[(buffer, FULL as u64), (buffer, PAGE as u64)]);
            all.moves(WRITEV, [TO, 2], OWN + 0x400, bytes(FULL + PAGE))
        })
    })
}
/// A write has a page, and then a place where nothing is. The page is in the pipe, and the reader hears of it.
#[test]
fn a_write_with_a_bad_end_reaches_a_reader_behind_many() {
    const NOWHERE: u64 = 8;
    let name = "poll_lists::a_write_with_a_bad_end_reaches_a_reader_behind_many";
    alone(name, || {
        reaches_a_reader_behind_many(1, |all, buffer| {
            all.lists(
                OWN + 0x400,
                &[(buffer, PAGE as u64), (NOWHERE, PAGE as u64)],
            );
            all.moves(WRITEV, [TO, 2], OWN + 0x400, bytes(PAGE))
        })
    })
}
/// How a program lets the last one of an end go.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Goes {
    Closes,
    Ends,
}
/// The last writer or the last reader of a pipe goes, and three watch the other end. The last one stands behind two with more lines each than
/// three holds look at, and hears of it too. The first one may have gone, with all its lines, before the second hold. That one then looks at the
/// lines of the second, and never at the last.
fn reaches_all_who_watch(last: Last, goes: Goes) {
    let mut all = Family::new();
    let watcher = watches_for_the_end(&mut all, last);
    let third = all.here();
    all.closes(last.goes());
    all.waits_for_these(&[last.is_news()]);
    all.ends();
    let leaver = all.here();
    all.comes_to(THIRD);
    if goes == Goes::Closes {
        all.closes(last.goes());
        // The others have to hear of it now, and not only as it ends.
        all.takes_a_byte()
    }
    all.ends();
    let begins = all.here();
    has_two_pipes(&mut all);
    all.forks(watcher, 2);
    all.forks(watcher, 3);
    all.comes_to(FIRST);
    all.forks(third, 4);
    all.comes_to(SECOND);
    all.forks(leaver, 5);
    all.closes(last.goes());
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.waits_for_a_good_one(4);
    all.gives_a_byte();
    all.waits_for_a_good_one(5);
    all.ends();
    let looks = once_the_others_sleep(&all, last, begins, &[FIRST, SECOND, THIRD]);
    assert_eq!(looks, 64, "looks in one hold")
}
#[test]
fn a_closed_pipe_reaches_all_who_watch() {
    alone("poll_lists::a_closed_pipe_reaches_all_who_watch", || {
        reaches_all_who_watch(Last::Writer, Goes::Closes)
    })
}
/// The program doesn't close it. It ends, and never comes back from a call.
#[test]
fn a_program_ends_and_reaches_all_who_watch() {
    alone(
        "poll_lists::a_program_ends_and_reaches_all_who_watch",
        || reaches_all_who_watch(Last::Writer, Goes::Ends),
    )
}
/// Whoever watches the writers' end hears of an error, and that is said under another gate than what readers hear.
#[test]
fn the_last_reader_goes_and_reaches_all_who_watch() {
    let name = "poll_lists::the_last_reader_goes_and_reaches_all_who_watch";
    alone(name, || reaches_all_who_watch(Last::Reader, Goes::Closes))
}
/// Nothing comes. The call ends with the first tick that isn't too early, and says so: 0, nothing found, and for `ppoll` no time left.
#[test]
fn the_time_of_a_poll_ends_with_its_tick() {
    let list: &[One] = &[one(FROM, IN, NOTHING), one(OUT_OF, IN, NOTHING)];
    let seconds = 5 * HZ;
    let all: [(Waits, &[One], u64); 7] = [
        (Waits::Poll(20), &list[..1], HZ / 50),
        (Waits::Poll(1), list, HZ / 1_000),
        (Waits::Poll(20), &[], HZ / 50),
        (Waits::Ppoll(5, [0, 0]), list, seconds),
        (Waits::Ppoll(5, [0, 0]), &[], seconds),
        (Waits::WithASet(5, [0, 0]), list, seconds),
        (
            Waits::Poll(20),
            &[one(NOBODY, IN, NOTHING), one(0, NOTHING, NOTHING)],
            HZ / 50,
        ),
    ];
    alone("poll_lists::the_time_of_a_poll_ends_with_its_tick", || {
        let mut machine = InTime::new(1);
        for (waits, list, ticks) in all {
            let name = format!("{waits:?}, {} lines", list.len());
            machine.next_second();
            let mut all = Family::new();
            let begins = all.here();
            has_two_pipes(&mut all);
            all.holds_back(&[USR1]);
            all.asks_about(waits, list, bytes(0));
            all.finds_held_back(&[USR1]);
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
/// `ppoll` has no time to wait, and only its set lets a signal through that waits already. The handler runs, and the call is EINTR: `poll-signals`
/// asked real Linux. If something is ready, that is the answer, and the signal waits on. Either way the thread holds back what it did before.
#[test]
fn a_look_with_a_set_lets_a_signal_through() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    has_two_pipes(&mut all);
    all.catches(USR1, handler, 0, 0);
    all.holds_back(&[USR1]);
    all.does([KILL, 1, number(USR1)]);
    let no_time = Waits::WithASet(0, [0, 0]);
    all.moves(WRITE, [TO, 1], FAR, bytes(1));
    all.asks_about(no_time, &[one(FROM, IN, IN)], bytes(1));
    all.finds_at(HANDLED, 0);
    all.finds_held_back(&[USR1]);
    all.asks_about(no_time, &[one(OUT_OF, IN, NOTHING)], Errno::EINTR.into());
    all.finds_at(HANDLED, 1);
    all.finds_held_back(&[USR1]);
    all.asks_about(no_time, &[one(OUT_OF, IN, NOTHING)], bytes(0));
    all.ends();
    alone(
        "poll_lists::a_look_with_a_set_lets_a_signal_through",
        || in_this_order(all, begins, &[]),
    )
}
/// Two seconds after it began, a wake finds nothing, because somebody else has the byte. The sleep goes on, and its time doesn't begin anew. Then a
/// byte comes, or a signal, or neither, and `ppoll` says what is left of five seconds.
#[test]
fn a_wake_leaves_the_time_as_it_was() {
    #[derive(Clone, Copy, Debug)]
    enum Then {
        AByte,
        AHandler,
        Nothing,
    }
    alone("poll_lists::a_wake_leaves_the_time_as_it_was", || {
        let mut machine = InTime::new(1);
        for (then, after) in [(Then::AByte, 1), (Then::AHandler, 1), (Then::Nothing, 3)] {
            machine.next_second();
            let left = [3 - after, 0];
            let (found, answer) = match then {
                Then::AByte => (IN, bytes(1)),
                Then::AHandler => (NOTHING, Errno::EINTR.into()),
                Then::Nothing => (NOTHING, bytes(0)),
            };
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            let list = [one(FROM, IN, NOTHING), one(OUT_OF, IN, found)];
            is_about_to_sleep(&mut all);
            all.asks_about(Waits::Ppoll(5, left), &list, answer);
            all.ends();
            let begins = all.here();
            has_two_pipes(&mut all);
            all.catches(USR1, handler, SA_RESTART, 0);
            forks_a_sleeper(&mut all, sleeper);
            all.comes_to(FIRST);
            all.gives_a_byte();
            all.takes_a_byte();
            all.lets_others_run();
            all.comes_to(SECOND);
            match then {
                Then::AByte => all.gives_a_byte(),
                Then::AHandler => all.does([KILL, 2, number(USR1)]),
                Then::Nothing => {}
            }
            all.waits_for_a_good_one(2);
            all.ends();
            let places = [(FIRST, Ticks(2 * HZ)), (SECOND, Ticks(after * HZ))];
            let (_, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
            let job = machine.one.ran;
            machine.now += (2 + after) * HZ;
            // Without an alarm the CPU doesn't hear that a time has come.
            somebody_comes(&mut machine.one);
            assert!(
                machine.has_ended_well(job),
                "{then:?}: how the parent ended"
            );
            assert_eq!(gaps, Gaps::NONE, "{then:?}")
        }
        stop(machine.one.host)
    })
}
/// A process stops in the middle of its `poll`, and goes on two seconds later. The time of the call ends when it would have ended without that: a
/// probe in Docker had 1,000 ms for a stop of 600 ms in a `poll` of 1,000. If the process still stands then, the call ends as soon as it goes on.
#[test]
fn a_stop_leaves_the_time_of_a_poll_as_it_was() {
    alone(
        "poll_lists::a_stop_leaves_the_time_of_a_poll_as_it_was",
        || {
            let mut machine = InTime::new(1);
            for (seconds, stands) in [(5, 2), (5, 7)] {
                let name = format!("it stands for {stands} of {seconds} seconds");
                machine.next_second();
                let mut all = Family::new();
                let sleeper = all.here();
                is_about_to_sleep(&mut all);
                let time = Waits::Poll(seconds as u32 * 1_000);
                all.asks_about(time, &[one(OUT_OF, IN, NOTHING)], bytes(0));
                all.ends();
                let begins = all.here();
                has_two_pipes(&mut all);
                forks_a_sleeper(&mut all, sleeper);
                all.does([KILL, 2, Signal::SIGSTOP.get().into()]);
                all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
                all.comes_to(FIRST);
                all.does([KILL, 2, Signal::SIGCONT.get().into()]);
                all.waits_for_a_good_one(2);
                all.ends();
                let places = [(FIRST, Ticks(stands * HZ))];
                let (_, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
                let job = machine.one.ran;
                machine.now += stands * HZ;
                assert_eq!(gaps, Gaps::NONE, "{name}");
                if stands < seconds {
                    machine.passes((seconds - stands) * HZ - 1);
                    somebody_comes(&mut machine.one);
                    assert!(!machine.has_ended_well(job), "{name}: a tick too early");
                    machine.passes(1);
                    somebody_comes(&mut machine.one)
                }
                assert!(machine.has_ended_well(job), "{name}: a tick too late")
            }
            stop(machine.one.host)
        },
    )
}
/// A process stops one second after its `ppoll` of five began, and stands for two or for seven. Then it goes on, and the call has four seconds left: the
/// time stands still with the process *(record: `stopmatrix-clocks`)*. If a handler comes meanwhile, the call ends with EINTR as the process goes on, and
/// says that four are left: Linux 6.12 had 1.69 s of 2 for a stop of 0.6 after 0.3 (asked in Docker).
#[test]
fn a_stop_holds_up_the_time_of_a_ppoll() {
    alone("poll_lists::a_stop_holds_up_the_time_of_a_ppoll", || {
        let mut machine = InTime::new(1);
        for (stands, handler_comes) in [(2, false), (7, false), (2, true), (7, true)] {
            let name = format!("it stands for {stands} seconds, with a handler: {handler_comes}");
            let (answer, left) = match handler_comes {
                true => (Errno::EINTR.into(), [4, 0]),
                false => (bytes(0), [0, 0]),
            };
            machine.next_second();
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            is_about_to_sleep(&mut all);
            all.asks_about(Waits::Ppoll(5, left), &[one(OUT_OF, IN, NOTHING)], answer);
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
/// Somebody is killed while it sleeps at several descriptors, one of them listed twice. Nothing of it is left: [`stop`] looks.
#[test]
fn whoever_polls_several_is_killed() {
    let mut all = Family::new();
    let sleeper = all.here();
    all.waits_for_these(&[
        one(FROM, IN, IN),
        one(OUT_OF, IN, IN),
        one(FROM, NOTHING, IN),
    ]);
    all.ends();
    let begins = all.here();
    has_two_pipes(&mut all);
    all.forks(sleeper, 2);
    all.comes_to(FIRST);
    all.does([KILL, 2, SIGKILL]);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    alone("poll_lists::whoever_polls_several_is_killed", || {
        in_this_order(all, begins, &[FIRST])
    })
}
/// The time of a `poll` is over, and before it has looked again a byte is there. That is the answer.
#[test]
fn a_byte_comes_as_the_time_ends() {
    let mut all = Family::new();
    let sleeper = all.here();
    is_about_to_sleep(&mut all);
    all.asks_about(Waits::Poll(1), &[one(OUT_OF, IN, IN)], bytes(1));
    all.ends();
    let writer = all.here();
    all.gives_a_byte();
    all.ends();
    let begins = all.here();
    has_two_pipes(&mut all);
    forks_a_sleeper(&mut all, sleeper);
    // There is one CPU, so the writer is first in line for it, and the sleeper comes behind it once its time is over.
    all.forks(writer, 3);
    all.comes_to(FIRST);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.ends();
    alone("poll_lists::a_byte_comes_as_the_time_ends", || {
        let mut machine = InTime::new(1);
        machine.next_second();
        let places = [(FIRST, Ticks(HZ / 1_000))];
        let (end, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
        assert_eq!((end, gaps), (EXITED, Gaps::NONE), "the byte is there");
        stop(machine.one.host)
    })
}
/// Somebody sleeps with a set of signals and a long list in which nearly every line is the null device, so its lists are short. Then all memory
/// goes, and another thread puts a pipe into the place of that device. A wake that finds nothing makes the sleeper build long lists now, and
/// there is no room: ENOMEM. From then on it holds back what it did before the call.
#[test]
fn no_memory_for_a_long_poll() {
    const MANY: usize = 1_000;
    const NULL: u32 = 2;
    const ELSEWHERE: u64 = FAR + 2 * PAGE as u64;
    let mut list = [u64::from(NULL); MANY];
    list[0] = u64::from(INTO) | OUT << 32;
    let mut all = Family::new();
    let sleeper = all.here();
    all.holds_back(&[USR1]);
    all.0.push(Step::Store(SET_AT, set(&[])));
    let call = [
        with_a_fifth(PPOLL, SET),
        half(FAR).into(),
        with_a_fourth(MANY as u32, half(SET_AT)),
    ];
    all.asks(call, Errno::ENOMEM.into());
    all.finds_held_back(&[USR1]);
    all.leaves();
    let begins = all.here();
    has_two_pipes(&mut all);
    all.fills_the_pipe();
    all.0.push(Step::Store(ELSEWHERE, 0));
    all.adds(sleeper, 2, threads::NUMBER);
    // Meanwhile all memory goes.
    all.moves(READ, [0, 1], ELSEWHERE, bytes(1));
    all.asks([DUP3, INTO.into(), NULL.into()], bytes(NULL as usize));
    // There is one CPU. So whoever waits for room is woken, and finds none.
    all.moves(READ, [OUT_OF, PAGE as u32], ELSEWHERE, bytes(PAGE));
    all.moves(WRITE, [INTO, PAGE as u32], ELSEWHERE, bytes(PAGE));
    all.joins(2, threads::NUMBER);
    all.ends();
    alone("poll_lists::no_memory_for_a_long_poll", || {
        let (mut host, mut slow) = (with_a_thief(1), Slow::new(PAGE));
        host.stop_the_clock();
        let program = program_with(bytes_of(&list), &all.0, begins.0);
        launch_linux(&mut host, 1, [1, 0, 0], &program);
        let recv = slow.keep_the_recv(&mut host);
        launch(
            &mut host,
            2,
            [0; 3],
            &code(&[Step::Call([TAKE_AWAY, 0, 0])]),
        );
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(2, EXITED)), "nothing is left");
        host.brings(recv, b"-");
        slow.serve(&mut host, |_, _| ());
        let end = slow.news.last();
        assert_eq!(end, Some(&(1, EXITED)), "ENOMEM, and the old set");
        launch(&mut host, 3, [0; 3], &code(&[Step::Call([GIVE, 0, 0])]));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(3, EXITED)));
        stop(host)
    })
}
/// Exact counts for `poll` with 1 file and with 1,000 files when one pipe is ready:
/// no switches, no sleeps, no wakes, no faults, and no host requests.
/// No mistake: exact work counts; any extra call, copy, switch, sleep, wake, fault or host trip fails this test directly.
#[test]
fn poll_ready_exact_counts() {
    const READY_OUT: u32 = FROM;
    const READY_IN: u32 = TO;
    const IDLE_OUT: u32 = 5;
    const IDLE_IN: u32 = 6;
    const BYTE_AT: u64 = FAR + 3 * PAGE as u64;

    let build = |files: usize, rounds: usize| {
        let mut list = [u64::from(IDLE_OUT) | IN << 32; 1_000];
        list[0] = u64::from(READY_OUT) | IN << 32;
        let mut all = Family::new();
        let begins = all.here();
        // Touch the byte buffer once before the timed rounds.
        all.0.push(Step::Store(BYTE_AT, 1));
        all.asks([PIPE2, LIST, 0], bytes(0));
        all.finds_at(LIST, u64::from(READY_OUT) | u64::from(READY_IN) << 32);
        all.asks([PIPE2, LIST, 0], bytes(0));
        all.finds_at(LIST, u64::from(IDLE_OUT) | u64::from(IDLE_IN) << 32);
        all.moves(WRITE, [READY_IN, 1], BYTE_AT, bytes(1));
        for _ in 0..rounds {
            all.asks(
                [POLL, with_a_third(half(FAR), FOR_EVER), files as u64],
                bytes(1),
            );
            all.finds_at(FAR, u64::from(READY_OUT) | IN << 32 | IN << 48);
        }
        all.ends();
        program_with(bytes_of(&list), &all.0, begins.0)
    };

    alone("poll_lists::poll_ready_exact_counts", || {
        const EXTRA: i64 = 10;
        let mut host = linux_with(1);
        host.stop_the_clock();
        let mut slow = Slow::new(PAGE);
        let mut job = 0u32;
        let mut measure = |files: usize, rounds: usize| -> Vec<u64> {
            job += 1;
            let elf = build(files, rounds);
            let before = host.counts();
            launch_linux(&mut host, job, [0; 3], &elf);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(job, EXITED)),
                "files={files} rounds={rounds}"
            );
            let after = host.counts();
            after
                .iter()
                .zip(before.iter())
                .map(|(a, b)| a - b)
                .collect()
        };
        let _warm = measure(1, 1);
        for files in [1usize, 1_000usize] {
            let one = measure(files, 1);
            let more = measure(files, 1 + EXTRA as usize);
            let diff = |what: Count| more[what as usize] as i64 - one[what as usize] as i64;
            // Today's count: `poll` copies each `pollfd` in and out one by one, not the least possible.
            let copies_per_round = 2 * files as i64;
            // Two heap pieces per page of `pollfd` entries; a `poll` that queues at gates
            // even when something is ready would allocate more.
            let pages = (files * 8).div_ceil(PAGE) as i64;
            let pieces_per_round = 2 * pages;
            assert_eq!(diff(Count::Call), EXTRA, "{files} files: 1 call per round");
            assert_eq!(
                diff(Count::Copy),
                copies_per_round * EXTRA,
                "{files} files: today's count is {copies_per_round} copies per round"
            );
            assert_eq!(
                diff(Count::PieceOut),
                pieces_per_round * EXTRA,
                "{files} files: {pieces_per_round} heap pieces per round (2 per list page)"
            );
            for zero in [
                Count::Switch,
                Count::Slept,
                Count::Wake,
                Count::Fault,
                Count::Request,
                Count::Reply,
                Count::FrameOut,
            ] {
                assert_eq!(
                    diff(zero),
                    0,
                    "{files} files: {zero:?} must stay 0 per round"
                );
            }
        }
        stop(host)
    })
}
