//! `poll` and `ppoll` for one descriptor and without a time limit: what lets them go on, what they find then, and what ends them. `poll_lists.rs`
//! has longer lists, and times. poll(2);
//! `polls_one`, `polls_input` and `cuts` in `programs` ask real Linux.
//!
//! Each time the sleeper is asleep before anybody does anything about it, because a test lets the others go on only then. How it goes the other
//! way round, with what it waits for there already, is a look and no wait.
use super::cuts::{HUP as SIGHUP, INTO, OUT_OF, SORTS, USR1, number, set};
use super::*;

pub(super) const POLL: u64 = 7;
/// What no call would find. So it shows whether the kernel has written there.
pub(super) const UNKNOWN: u64 = 0xa5a5;
pub(super) const NOTHING: u64 = 0;
/// Where a set for `ppoll` lies.
const MEANWHILE: u32 = (OWN + 0x480) as u32;

/// Who asks, and what a thread holds back meanwhile.
#[derive(Clone, Copy, Debug)]
pub(super) enum Which {
    Poll,
    Ppoll,
    /// `ppoll` with a set, as Busybox's `read` asks.
    WithASet(&'static [Signal]),
}
const BOTH: [Which; 2] = [Which::Poll, Which::Ppoll];
impl Family {
    /// It asks about this descriptor, and gets this answer. The list then says that this was found.
    fn asks_poll(&mut self, which: Which, [fd, asked]: [u64; 2], answer: Answer, found: u64) {
        let half = |at: u64| u32::try_from(at).expect("half a register");
        let one = fd | asked << 32;
        self.0.push(Step::Store(LIST, one | UNKNOWN << 48));
        let mut meanwhile = 0;
        if let Which::WithASet(these) = which {
            self.0.push(Step::Store(MEANWHILE.into(), set(these)));
            meanwhile = MEANWHILE
        }
        let call = match which {
            Which::Poll => [POLL, with_a_third(half(LIST), u32::MAX), 1],
            Which::Ppoll | Which::WithASet(_) => {
                let list = with_a_third(half(LIST), 0);
                [with_a_fifth(PPOLL, SET), list, with_a_fourth(1, meanwhile)]
            }
        };
        self.asks(call, answer);
        self.finds_at(LIST, one | found << 48)
    }
    /// It sleeps until this is there.
    pub(super) fn sleeps_until(&mut self, which: Which, fd: u32, asked: u64, found: u64) {
        self.asks_poll(which, [fd.into(), asked], bytes(1), found)
    }
    /// A handler ends its sleep. The list says that nothing was found.
    fn is_cut_short(&mut self, which: Which, fd: u32, asked: u64) {
        let answer = Errno::EINTR.into();
        self.asks_poll(which, [fd.into(), asked], answer, NOTHING)
    }
    pub(super) fn closes(&mut self, fd: u32) {
        self.does([CLOSE, fd.into(), 0])
    }
    pub(super) fn gives_a_byte(&mut self) {
        self.moves(WRITE, [INTO, 1], FAR, bytes(1))
    }
    pub(super) fn takes_a_byte(&mut self) {
        self.moves(READ, [OUT_OF, 1], FAR, bytes(1))
    }
    pub(super) fn fills_the_pipe(&mut self) {
        self.moves(WRITE, [INTO, FULL as u32], FAR, bytes(FULL))
    }
    pub(super) fn takes_a_page(&mut self) {
        self.moves(READ, [OUT_OF, PAGE as u32], FAR, bytes(PAGE))
    }
}
/// The handlers' pipe, and then the one that somebody polls.
fn has_both_pipes(all: &mut Family) {
    all.has_a_pipe_for_handlers();
    all.pipes(OWN, 0, [OUT_OF, INTO])
}

/// What lets a sleeper go on, and what it finds.
struct Row {
    name: &'static str,
    /// Before the sleeper is there.
    first: fn(&mut Family),
    /// What the sleeper does itself before it sleeps.
    itself: fn(&mut Family),
    polls: [u64; 2],
    /// What its parent does then, one after the other. Only the last one lets it go on.
    comes: &'static [fn(&mut Family)],
    found: u64,
}
const OUT_OF_IT: u64 = OUT_OF as u64;
const INTO_IT: u64 = INTO as u64;
const ROWS: [Row; 8] = [
    Row {
        name: "a byte comes",
        first: |_| (),
        itself: |_| (),
        polls: [OUT_OF_IT, IN],
        comes: &[|all| all.gives_a_byte()],
        found: IN,
    },
    Row {
        name: "a byte comes, and its reads don't wait",
        first: |all| never_waits(all, OUT_OF),
        itself: |_| (),
        polls: [OUT_OF_IT, IN],
        comes: &[|all| all.gives_a_byte()],
        found: IN,
    },
    Row {
        name: "the last writer goes without a word",
        first: |_| (),
        itself: |all| all.closes(INTO),
        polls: [OUT_OF_IT, IN],
        comes: &[|all| all.closes(INTO)],
        found: HUP,
    },
    Row {
        name: "nobody asks for bytes, and the last writer goes",
        first: |_| (),
        itself: |all| all.closes(INTO),
        polls: [OUT_OF_IT, NOTHING],
        comes: &[|all| all.gives_a_byte(), |all| all.closes(INTO)],
        found: HUP,
    },
    Row {
        name: "a page of a full pipe is read",
        first: |all| all.fills_the_pipe(),
        itself: |_| (),
        polls: [INTO_IT, OUT],
        comes: &[|all| all.takes_a_page()],
        found: OUT,
    },
    Row {
        name: "the last reader goes",
        first: |all| all.fills_the_pipe(),
        itself: |all| all.closes(OUT_OF),
        polls: [INTO_IT, OUT],
        comes: &[|all| all.closes(OUT_OF)],
        found: ERR,
    },
    Row {
        name: "nobody asks for room, and the last reader goes",
        first: |all| all.fills_the_pipe(),
        itself: |all| all.closes(OUT_OF),
        polls: [INTO_IT, NOTHING],
        comes: &[|all| all.takes_a_page(), |all| all.closes(OUT_OF)],
        found: ERR,
    },
    Row {
        name: "it asks for room where nobody can write, and the last writer goes",
        first: |_| (),
        itself: |all| all.closes(INTO),
        polls: [OUT_OF_IT, OUT],
        comes: &[|all| all.gives_a_byte(), |all| all.closes(INTO)],
        found: HUP,
    },
];
/// The reader asks before its writer has written, or the writer before anybody has read. `while read x` in Alpine's shell does the first.
#[test]
fn a_poll_sleeps_until_something_comes() {
    alone("polls::a_poll_sleeps_until_something_comes", || {
        each_row(linux())
    })
}
#[test]
fn a_poll_sleeps_on_the_only_cpu() {
    alone("polls::a_poll_sleeps_on_the_only_cpu", || {
        each_row(linux_with(1))
    })
}
fn each_row(host: Host) {
    let mut one = OneByOne::on(host);
    for (which, row) in BOTH
        .into_iter()
        .flat_map(|it| ROWS.iter().map(move |row| (it, row)))
    {
        let mut all = Family::new();
        let sleeper = all.here();
        (row.itself)(&mut all);
        all.asks_poll(which, row.polls, bytes(1), row.found);
        all.ends();
        let begins = all.here();
        has_both_pipes(&mut all);
        (row.first)(&mut all);
        all.forks(sleeper, 2);
        let mut places = Vec::new();
        for (at, comes) in (FIRST..).step_by(8).zip(row.comes) {
            all.comes_to(at);
            places.push(at);
            comes(&mut all)
        }
        all.waits_for_a_good_one(2);
        all.ends();
        let end = one.goes_through(&all, begins, &places);
        assert_eq!(end, (EXITED, Gaps::NONE), "{which:?}: {}", row.name)
    }
    stop(one.host)
}
/// Two children have the same open files. One polls, and the other one closes its own descriptor of that end, and so does their parent. That
/// changes nothing for the first one: it finds the byte that comes then. fork(2) and close(2).
#[test]
fn what_others_close_stays_open() {
    alone("polls::what_others_close_stays_open", || {
        let mut one = OneByOne::new();
        for which in BOTH {
            let mut all = Family::new();
            let polls = all.here();
            all.closes(INTO);
            all.sleeps_until(which, OUT_OF, IN, IN);
            all.takes_a_byte();
            all.sleeps_until(which, OUT_OF, IN, HUP);
            all.ends();
            let sibling = all.here();
            all.comes_to(FIRST);
            all.closes(OUT_OF);
            all.comes_to(SECOND);
            all.gives_a_byte();
            all.comes_to(SECOND + 8);
            all.ends();
            let begins = all.here();
            has_both_pipes(&mut all);
            all.forks(polls, 2);
            all.forks(sibling, 3);
            all.closes(OUT_OF);
            all.closes(INTO);
            all.waits_for_a_good_one(3);
            all.waits_for_a_good_one(2);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST, SECOND, SECOND + 8]);
            assert_eq!(end, (EXITED, Gaps::NONE), "{which:?}")
        }
        stop(one.host)
    })
}
/// Whoever polls stands in nobody's way, and takes nothing. One waits for the end alone, one for bytes, and behind both somebody reads. A byte
/// comes, and the reader has it. Whoever wanted it may see it before it's gone, and otherwise sleeps on until the next one comes. The first
/// one sleeps on until the last writer goes.
#[test]
fn whoever_polls_holds_nobody_up() {
    let mut all = Family::new();
    let for_the_end = all.here();
    all.closes(INTO);
    all.sleeps_until(Which::Ppoll, OUT_OF, NOTHING, HUP);
    all.ends();
    let for_bytes = all.here();
    all.sleeps_until(Which::Ppoll, OUT_OF, IN, IN);
    all.ends();
    let reads = all.here();
    all.takes_a_byte();
    all.ends();
    let begins = all.here();
    has_both_pipes(&mut all);
    all.forks(for_the_end, 2);
    all.comes_to(FIRST);
    all.forks(for_bytes, 3);
    all.forks(for_bytes, 4);
    all.comes_to(SECOND);
    all.forks(reads, 5);
    all.comes_to(SECOND + 8);
    all.gives_a_byte();
    all.waits_for_a_good_one(5);
    all.comes_to(SECOND + 16);
    all.gives_a_byte();
    all.waits_for_a_good_one(3);
    all.waits_for_a_good_one(4);
    all.comes_to(SECOND + 24);
    all.closes(INTO);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("polls::whoever_polls_holds_nobody_up", || {
        let places = [FIRST, SECOND, SECOND + 8, SECOND + 16, SECOND + 24];
        in_this_order(all, begins, &places)
    })
}

/// A program polls its standard input before the host has brought anything, as a shell does that reads a line. The host hears once that somebody
/// wants bytes, and may take its time. Then the program polls once more, and nothing comes but the end.
#[test]
fn a_poll_sleeps_until_the_input_comes() {
    alone("polls::a_poll_sleeps_until_the_input_comes", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        for (job, which) in (1..).zip(BOTH) {
            let mut all = Family::new();
            let begins = all.here();
            all.sleeps_until(which, 0, IN, IN);
            all.moves(READ, [0, 100], FAR, bytes(4));
            all.sleeps_until(which, 0, IN, HUP);
            all.moves(READ, [0, 100], FAR, bytes(0));
            all.ends();
            launch_linux(&mut host, job, [1, 0, 0], &program(&all.0, begins.0));
            for some in [&b"one\n"[..], b""] {
                let recv = slow.keep_the_recv(&mut host);
                let news = slow.news.last();
                assert_eq!(news, Some(&(job, News::Loaded)), "{which:?} is asleep");
                host.brings(recv, some)
            }
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, EXITED)), "{which:?}");
        }
        stop(host)
    })
}
/// One process polls the input, and another one reads it. Both go on when bytes come. Then the host is asked once more for whoever polls again,
/// and the machine may be told to end meanwhile.
#[test]
fn a_poll_beside_a_reader_of_the_input() {
    let mut all = Family::new();
    let reads = all.here();
    all.moves(READ, [0, 100], FAR, bytes(3));
    all.ends();
    let begins = all.here();
    all.comes_to(FIRST);
    all.forks(reads, 2);
    all.comes_to(SECOND);
    all.sleeps_until(Which::Ppoll, 0, IN, IN);
    all.waits_for_a_good_one(2);
    all.sleeps_until(Which::Ppoll, 0, IN, IN);
    all.ends();
    alone("polls::a_poll_beside_a_reader_of_the_input", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [1, 0, 0], &program(&all.0, begins.0));
        let open = slow.keep_the_open(&mut host);
        slow.serve(&mut host, |_, _| ());
        // While a CPU is held, it hears no answer. So this one hears that the input is open before it forks, however late the host is.
        only_one_is_at(&host, FIRST);
        slow.take(&mut host, open);
        host.let_go(FIRST);
        let recv = slow.keep_the_recv(&mut host);
        only_one_is_at(&host, SECOND);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        host.brings(recv, b"one");
        let recv = slow.keep_the_recv(&mut host);
        kill(&mut host, 1);
        let is_close = |_: &Slow, request: &Request| matches!(request, Request::Close { .. });
        let closes = slow.keep(&mut host, is_close);
        host.answer(recv, refused(HostError::Closed));
        for close in closes {
            host.answer(close, DONE)
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        stop(host)
    })
}

/// A handler ends the sleep with EINTR, whatever its flags say, and the list says that nothing was found: signal(7), and `cuts` asked real Linux.
/// The byte that comes later is there for whoever asks again.
#[test]
fn a_handler_ends_a_poll() {
    alone("polls::a_handler_ends_a_poll", || {
        let mut one = OneByOne::new();
        for which in [Which::Poll, Which::Ppoll, Which::WithASet(&[SIGHUP])] {
            for (sort, flags) in SORTS {
                let mut all = Family::new();
                let handler = all.handler(|_| ());
                let sleeper = all.here();
                all.is_cut_short(which, OUT_OF, IN);
                all.heard_of(1);
                all.finds_held_back(&[]);
                all.sleeps_until(which, OUT_OF, IN, IN);
                all.heard_of(0);
                all.ends();
                let begins = all.here();
                has_both_pipes(&mut all);
                all.catches(USR1, handler, flags, 0);
                all.forks(sleeper, 2);
                all.comes_to(FIRST);
                all.does([KILL, 2, number(USR1)]);
                all.comes_to(SECOND);
                all.gives_a_byte();
                all.waits_for_a_good_one(2);
                all.ends();
                let end = one.goes_through(&all, begins, &[FIRST, SECOND]);
                let name = format!("{which:?}, {sort}");
                assert_eq!(end, (EXITED, Gaps::NONE), "{name}")
            }
        }
        stop(one.host)
    })
}
/// Busybox's shell holds back every signal while it reads a line, and lets them through only in `ppoll`. So one that has come before the sleep, or
/// that comes in the middle of it, runs its handler there, and behind that the program holds back what it did before.
#[test]
fn a_poll_lets_a_signal_through() {
    let before = [SIGHUP, USR1];
    alone("polls::a_poll_lets_a_signal_through", || {
        let mut one = OneByOne::new();
        for comes_first in [true, false] {
            let mut all = Family::new();
            let handler = all.handler(|all| all.finds_held_back(&[Signal::SIGINT, USR1]));
            let sleeper = all.here();
            all.holds_back(&before);
            all.comes_to(FIRST);
            all.is_cut_short(Which::WithASet(&[Signal::SIGINT]), OUT_OF, IN);
            all.heard_of(1);
            all.finds_held_back(&before);
            all.ends();
            let begins = all.here();
            has_both_pipes(&mut all);
            all.catches(USR1, handler, SA_RESTART, 0);
            all.forks(sleeper, 2);
            all.comes_to(SECOND);
            all.does([KILL, 2, number(USR1)]);
            all.waits_for_a_good_one(2);
            all.ends();
            let places = if comes_first {
                [SECOND, FIRST]
            } else {
                [FIRST, SECOND]
            };
            let end = one.goes_through(&all, begins, &places);
            let when = if comes_first { "before" } else { "in" };
            let name = format!("a signal comes {when} the sleep");
            assert_eq!(end, (EXITED, Gaps::NONE), "{name}")
        }
        stop(one.host)
    })
}
/// There is one CPU. A child sends its parent a signal that only `ppoll` lets through, and then gives it a byte, before that one runs again. So
/// both are there. The call finds the byte, the program holds the signal back again, and that waits: `poll-signals` asked real Linux.
///
/// The other way round, `ppoll` alone holds the signal back. It sleeps on until the byte comes, and the handler runs behind it.
#[test]
fn a_byte_wins_over_what_a_poll_lets_through() {
    alone("polls::a_byte_wins_over_what_a_poll_lets_through", || {
        let mut one = OneByOne::on(linux_then(1));
        for lets_through in [true, false] {
            let (before, meanwhile): (&[Signal], &'static [Signal]) = if lets_through {
                (&[SIGHUP, USR1], &[SIGHUP])
            } else {
                (&[SIGHUP], &[SIGHUP, USR1])
            };
            let mut all = Family::new();
            let handler = all.handler(|_| ());
            let child = all.here();
            all.does([KILL, 1, number(USR1)]);
            if !lets_through {
                all.comes_to(SECOND)
            }
            all.gives_a_byte();
            all.ends();
            let begins = all.here();
            has_both_pipes(&mut all);
            all.catches(USR1, handler, 0, 0);
            all.holds_back(before);
            alone_with_its_cpu(&mut all);
            all.forks(child, 2);
            all.sleeps_until(Which::WithASet(meanwhile), OUT_OF, IN, IN);
            all.heard_of(usize::from(!lets_through));
            all.finds_held_back(before);
            all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
            all.finds(&[if lets_through { set(&[USR1]) } else { 0 }]);
            all.waits_for_a_good_one(2);
            all.ends();
            let places: &[u64] = if lets_through {
                &[FIRST]
            } else {
                &[FIRST, SECOND]
            };
            let end = one.goes_through(&all, begins, places);
            let name = format!("ppoll lets the signal through: {lets_through}");
            assert_eq!(end, (EXITED, Gaps::NONE), "{name}")
        }
        stop(one.host)
    })
}
/// A signal without a handler ends whoever polls, also if only `ppoll` lets it through. SIGQUIT may leave a core, so the sleeper has to wake and
/// take it. A signal that does nothing doesn't end the sleep.
#[test]
fn a_deadly_signal_ends_a_poll() {
    let with_none = Which::WithASet(&[]);
    let deadly = [Signal::SIGTERM, Signal::SIGQUIT, Signal::SIGKILL];
    alone("polls::a_deadly_signal_ends_a_poll", || {
        let mut one = OneByOne::new();
        for signal in deadly {
            for which in [Which::Poll, Which::Ppoll, with_none] {
                let mut all = Family::new();
                let sleeper = all.here();
                if let Which::WithASet(_) = which {
                    all.holds_back(&deadly)
                }
                all.sleeps_until(which, OUT_OF, IN, IN);
                all.ends();
                let begins = all.here();
                has_both_pipes(&mut all);
                all.forks(sleeper, 2);
                all.comes_to(FIRST);
                all.does([KILL, 2, number(Signal::SIGWINCH)]);
                all.comes_to(SECOND);
                all.does([KILL, 2, number(signal)]);
                all.waits_for_one_that(2, number(signal));
                all.ends();
                let end = one.goes_through(&all, begins, &[FIRST, SECOND]);
                let name = format!("{signal:?}, {which:?}");
                assert_eq!(end, (EXITED, Gaps::NONE), "{name}")
            }
        }
        stop(one.host)
    })
}
/// `ppoll` with a set and no time asks about what nobody can wait for yet. It doesn't wait, so it says that nothing is there.
#[test]
fn a_look_with_a_set_waits_for_nothing() {
    const PRI: u64 = 2;
    let half = |at: u64| u32::try_from(at).expect("half a register");
    let mut all = Family::new();
    let begins = all.here();
    all.0.push(Step::Store(MEANWHILE.into(), set(&[])));
    for [fd, asked] in [[0, NOTHING], [0, OUT], [1, IN], [1, PRI]] {
        let one = fd | asked << 32;
        all.0.push(Step::Store(LIST, one | UNKNOWN << 48));
        let list = with_a_third(half(LIST), half(AT_ONCE));
        let call = [with_a_fifth(PPOLL, SET), list, with_a_fourth(1, MEANWHILE)];
        all.asks(call, bytes(0));
        all.finds_at(LIST, one)
    }
    all.ends();
    alone("polls::a_look_with_a_set_waits_for_nothing", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [1, 2, 0], &program(&all.0, begins.0));
        // The input's end would be something to find.
        let recvs = slow.keep(&mut host, |_, request| {
            matches!(request, Request::Recv { .. } | Request::Close { .. })
        });
        for asked in recvs {
            let is_recv = matches!(asked.request, Request::Recv { .. });
            let answer = if is_recv {
                refused(HostError::Closed)
            } else {
                DONE
            };
            host.answer(asked, answer)
        }
        slow.serve(&mut host, |_, _| ());
        let end = slow.news.last();
        assert_eq!(end, Some(&(1, EXITED)), "a look of ppoll with a set");
        stop(host)
    })
}
/// Nobody has written yet how to wait for an output, or for an input's end alone. Each of these says ENOSYS and is counted, and `docs/linux.md`
/// has them. The set of a `ppoll` changes nothing then, and nor does a time.
#[test]
fn what_no_poll_can_wait_for_yet() {
    const PRI: u64 = 2;
    let half = |at: u64| u32::try_from(at).expect("half a register");
    let mut all = Family::new();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.holds_back(&[SIGHUP]);
    let no = || Answer::from(Errno::ENOSYS);
    let mut unwritten = 0;
    for [fd, asked] in [
        // An input of which nobody wants the bytes, and an output.
        [0, NOTHING],
        [0, OUT],
        [1, IN],
        [1, PRI],
    ] {
        for which in [Which::Poll, Which::Ppoll, Which::WithASet(&[USR1])] {
            all.asks_poll(which, [fd, asked], no(), UNKNOWN);
            unwritten += 1
        }
    }
    all.finds_held_back(&[SIGHUP]);
    // The first one could wait, and has a time.
    all.0.push(Step::Store(LIST, 3 | IN << 32));
    all.0.push(Step::Store(LIST + 8, 1 | IN << 32));
    for time in [5, u32::MAX] {
        all.asks([POLL, with_a_third(half(LIST), time), 2], no());
        unwritten += 1
    }
    all.ends();
    alone("polls::what_no_poll_can_wait_for_yet", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [1, 2, 0], &program(&all.0, begins.0));
        // The input's end would be something to find. So the host has no answer before the program has ended.
        let about_the_input = slow.keep(&mut host, |_, request| {
            matches!(request, Request::Recv { .. } | Request::Close { .. })
        });
        for asked in about_the_input {
            let is_recv = matches!(asked.request, Request::Recv { .. });
            let answer = if is_recv {
                refused(HostError::Closed)
            } else {
                DONE
            };
            host.answer(asked, answer)
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, unwritten, "what isn't written");
        stop(host)
    })
}
