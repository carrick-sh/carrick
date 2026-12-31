//! epoll(7): who sleeps in a wait for a set, what lets them go on, and what takes long. The programs whose names begin with `epoll` have asked real
//! Linux what the calls say.
//!
//! Each time the sleeper is asleep before anybody does anything about it.
use super::cuts::{SORTS, USR1, number};
use super::eventfds::{EVENTFD2, MOST};
use super::sleeping::{HZ, InTime, somebody_comes};
use super::threads::THIRD;
use super::*;

const EPOLL_CREATE1: u64 = 291;
const EPOLL_CTL: u64 = 233;
const EPOLL_WAIT: u64 = 232;
const ADD: u32 = 1;
const DELETE: u32 = 2;
const CHANGE: u32 = 3;
const EPOLLIN: u32 = 1;
const EPOLLOUT: u32 = 4;
const EPOLLHUP: u32 = 0x10;
const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;
const EPOLLEXCLUSIVE: u32 = 1 << 28;
/// The first free descriptor.
const SET: u32 = 3;
const FROM: u32 = 4;
const TO: u32 = 5;
/// Another pipe.
const OTHER: u32 = 6;
const OTHERS: u32 = 7;
/// An eventfd, if there is no other pipe.
const NUMBER: u32 = 6;
const FOR_EVER: u32 = u32::MAX;
const EVENT: u64 = OWN + 0x440;
/// Where the events come to. Many of them would reach [`FIRST`] on the program's own page, and somebody would be held as they are written.
const EVENTS: u64 = FAR + PAGE as u64;
/// So many the program has room for, if nothing else is said.
const ROOM: u32 = 8;

fn half(at: u64) -> u32 {
    u32::try_from(at).expect("half a register")
}
impl Family {
    fn has_a_set(&mut self) {
        self.asks([EPOLL_CREATE1, 0, 0], bytes(SET as usize));
        self.pipes(OWN, 0, [FROM, TO])
    }
    /// The entry's own number is its descriptor's.
    fn asks_the_set(&mut self, change: u32, fd: u32, events: u32, answer: Answer) {
        // x86-64 has the program's own number right behind the events.
        self.0.push(Step::Store(EVENT, with_a_third(events, fd)));
        self.0.push(Step::Store(EVENT + 8, 0));
        let call = [with_a_third(SET, fd), with_a_fourth(change, half(EVENT))];
        self.asks([EPOLL_CTL, call[0], call[1]], answer)
    }
    fn adds_to_the_set(&mut self, fd: u32, events: u32) {
        self.asks_the_set(ADD, fd, events, ().into())
    }
    fn asks_for_events(&mut self, room: u32, time: u32, answer: Answer) {
        let call = [with_a_third(SET, room), with_a_fourth(half(EVENTS), time)];
        self.asks([EPOLL_WAIT, call[0], call[1]], answer)
    }
    /// One event comes, and it's this.
    fn hears_of(&mut self, fd: u32, events: u32) {
        self.0.push(Step::Store(EVENTS, 0));
        self.asks_for_events(ROOM, FOR_EVER, bytes(1));
        self.finds_at(EVENTS, with_a_third(events, fd))
    }
    fn hears_nothing(&mut self) {
        self.asks_for_events(ROOM, 0, bytes(0))
    }
    fn gives(&mut self) {
        self.moves(WRITE, [TO, 1], FAR, bytes(1))
    }
    fn takes(&mut self) {
        self.moves(READ, [FROM, 1], FAR, bytes(1))
    }
    /// It gives one at a time, and has this many.
    fn has_a_number(&mut self, first: u64) {
        const EFD_SEMAPHORE: u64 = 1;
        self.asks([EVENTFD2, first, EFD_SEMAPHORE], bytes(NUMBER as usize))
    }
    fn adds_to_the_number(&mut self, more: u64) {
        self.0.push(Step::Store(FAR, more));
        self.moves(WRITE, [NUMBER, 8], FAR, bytes(8))
    }
    fn takes_one(&mut self) {
        self.moves(READ, [NUMBER, 8], FAR, bytes(8));
        self.finds_at(FAR, 1)
    }
    /// What a look finds of the eventfd now, or nothing.
    fn finds_of_the_number(&mut self, events: u32) {
        if events == 0 {
            return self.hears_nothing();
        }
        self.0.push(Step::Store(EVENTS, 0));
        self.asks_for_events(ROOM, 0, bytes(1));
        self.finds_at(EVENTS, with_a_third(events, NUMBER))
    }
}

struct Row {
    name: &'static str,
    first: fn(&mut Family),
    sleeper: fn(&mut Family),
    comes: fn(&mut Family),
}
fn adds<const EVENTS: u32>(all: &mut Family) {
    all.adds_to_the_set(FROM, EVENTS)
}
fn hears<const EVENTS: u32>(all: &mut Family) {
    all.hears_of(FROM, EVENTS)
}
const EDGE: u32 = EPOLLIN | EPOLLET;
const ONCE: u32 = EPOLLIN | EPOLLONESHOT;
const ROWS: [Row; 10] = [
    Row {
        name: "a byte comes",
        first: adds::<EPOLLIN>,
        sleeper: hears::<EPOLLIN>,
        comes: Family::gives,
    },
    Row {
        name: "the last writer goes, and nobody asked for that",
        first: adds::<0>,
        sleeper: |all| {
            all.closes(TO);
            all.hears_of(FROM, EPOLLHUP)
        },
        comes: |all| all.closes(TO),
    },
    Row {
        name: "an entry comes that has something already",
        first: Family::gives,
        sleeper: hears::<EPOLLIN>,
        comes: adds::<EPOLLIN>,
    },
    Row {
        name: "an entry is asked for something that is there already",
        first: |all| {
            all.adds_to_the_set(FROM, 0);
            all.gives()
        },
        sleeper: hears::<EPOLLIN>,
        comes: |all| all.asks_the_set(CHANGE, FROM, EPOLLIN, ().into()),
    },
    Row {
        name: "a second byte comes, and the first one is there still",
        first: |all| {
            all.adds_to_the_set(FROM, EDGE);
            all.gives();
            all.hears_of(FROM, EPOLLIN)
        },
        sleeper: hears::<EPOLLIN>,
        comes: Family::gives,
    },
    Row {
        name: "whoever is told once is asked again",
        first: |all| {
            all.adds_to_the_set(FROM, ONCE);
            all.gives();
            all.hears_of(FROM, EPOLLIN);
            all.gives()
        },
        sleeper: hears::<EPOLLIN>,
        comes: |all| all.asks_the_set(CHANGE, FROM, ONCE, ().into()),
    },
    Row {
        name: "an entry goes before anything comes, and another one has it",
        first: |all| {
            all.pipes(OWN, 0, [OTHER, OTHERS]);
            all.adds_to_the_set(FROM, EPOLLIN)
        },
        sleeper: hears::<EPOLLIN>,
        comes: |all| {
            all.asks_the_set(DELETE, FROM, 0, ().into());
            all.adds_to_the_set(OTHER, EPOLLIN);
            all.gives();
            all.asks_the_set(DELETE, OTHER, 0, ().into());
            all.adds_to_the_set(FROM, EPOLLIN)
        },
    },
    Row {
        name: "somebody writes to an eventfd",
        first: |all| {
            all.has_a_number(0);
            all.adds_to_the_set(NUMBER, EPOLLIN)
        },
        sleeper: |all| all.hears_of(NUMBER, EPOLLIN),
        comes: |all| all.adds_to_the_number(1),
    },
    Row {
        name: "an eventfd is full, and somebody reads",
        first: |all| {
            all.has_a_number(0);
            all.adds_to_the_number(MOST);
            all.adds_to_the_set(NUMBER, EPOLLOUT)
        },
        sleeper: |all| all.hears_of(NUMBER, EPOLLOUT),
        comes: Family::takes_one,
    },
    Row {
        name: "an eventfd has both, and somebody reads",
        first: |all| {
            all.has_a_number(2);
            all.adds_to_the_set(NUMBER, EPOLLIN | EPOLLOUT | EPOLLET);
            all.hears_of(NUMBER, EPOLLIN | EPOLLOUT)
        },
        sleeper: |all| all.hears_of(NUMBER, EPOLLIN | EPOLLOUT),
        comes: Family::takes_one,
    },
];
#[test]
fn whoever_waits_for_a_set_goes_on() {
    alone("epolls::whoever_waits_for_a_set_goes_on", || {
        let mut one = OneByOne::new();
        for row in &ROWS {
            let mut all = Family::new();
            let sleeper = all.here();
            (row.sleeper)(&mut all);
            all.ends();
            let begins = all.here();
            all.has_a_set();
            (row.first)(&mut all);
            all.forks(sleeper, 2);
            all.comes_to(FIRST);
            (row.comes)(&mut all);
            all.waits_for_a_good_one(2);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, (EXITED, Gaps::NONE), "{}", row.name)
        }
        stop(one.host)
    })
}
/// What a set hears of an eventfd's news, as real Linux has said it: `epoll_edges`. Each write that works is news to whoever reads, also one of 0.
/// Each read that works is news to whoever writes, also if something is left.
#[test]
fn each_call_of_an_eventfd_is_news() {
    type Does = fn(&mut Family);
    let steps: [(Does, [u32; 2]); 6] = [
        (|_| (), [1, 1]),
        (|all| all.adds_to_the_number(0), [1, 0]),
        (Family::takes_one, [0, 1]),
        (Family::takes_one, [0, 1]),
        (|all| all.adds_to_the_number(0), [0, 0]),
        (|all| all.adds_to_the_number(MOST), [1, 0]),
    ];
    alone("epolls::each_call_of_an_eventfd_is_news", || {
        let mut one = OneByOne::new();
        for (nth, sign) in [EPOLLIN, EPOLLOUT].into_iter().enumerate() {
            let mut all = Family::new();
            let begins = all.here();
            all.has_a_set();
            all.has_a_number(2);
            all.adds_to_the_set(NUMBER, sign | EPOLLET);
            for (does, hears) in &steps {
                does(&mut all);
                all.finds_of_the_number(hears[nth] * sign);
                all.hears_nothing()
            }
            all.ends();
            let end = one.goes_through(&all, begins, &[]);
            assert_eq!(end, (EXITED, Gaps::NONE), "what counts: {sign}")
        }
        stop(one.host)
    })
}
/// A handler ends the wait with EINTR, also with `SA_RESTART`: signal(7) names epoll_wait(2) among the calls that are never made again.
#[test]
fn a_handler_ends_a_wait_for_a_set() {
    alone("epolls::a_handler_ends_a_wait_for_a_set", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            all.asks_for_events(ROOM, FOR_EVER, Errno::EINTR.into());
            all.finds_at(HANDLED, 1);
            all.hears_of(FROM, EPOLLIN);
            all.ends();
            let begins = all.here();
            all.has_a_set();
            all.adds_to_the_set(FROM, EPOLLIN);
            all.catches(USR1, handler, flags, 0);
            all.forks(sleeper, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number(USR1)]);
            all.comes_to(SECOND);
            all.gives();
            all.waits_for_a_good_one(2);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST, SECOND]);
            assert_eq!(end, (EXITED, Gaps::NONE), "{sort}")
        }
        stop(one.host)
    })
}
/// A process stops while its thread waits for a set. As it goes on, the call says EINTR *(record: `epollstopcont`)*, also if a byte has come
/// meanwhile, or if its time is over by then: Linux 6.12 says so too, asked in Docker. The byte is there for the next call.
#[test]
fn a_stop_ends_a_wait_for_a_set() {
    /// One second.
    const TIME: u32 = 1_000;
    alone("epolls::a_stop_ends_a_wait_for_a_set", || {
        let mut one = OneByOne::new();
        one.host.stop_the_clock();
        for (time, comes) in [
            (FOR_EVER, false),
            (FOR_EVER, true),
            (TIME, false),
            (TIME, true),
        ] {
            let mut all = Family::new();
            let sleeper = all.here();
            all.asks_for_events(ROOM, time, Errno::EINTR.into());
            all.hears_of(FROM, EPOLLIN);
            all.ends();
            let begins = all.here();
            all.has_a_set();
            all.adds_to_the_set(FROM, EPOLLIN);
            all.forks(sleeper, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number(Signal::SIGSTOP)]);
            all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
            if comes {
                all.gives()
            }
            all.comes_to(SECOND);
            all.does([KILL, 2, number(Signal::SIGCONT)]);
            all.comes_to(THIRD);
            if !comes {
                all.gives()
            }
            all.waits_for_a_good_one(2);
            all.ends();
            // The time of one second is over while it stands.
            let places = [
                (FIRST, Ticks(0)),
                (SECOND, Ticks(2 * HZ)),
                (THIRD, Ticks(0)),
            ];
            let end = one.goes_through_in_time(&all, begins, &places);
            let name = format!("for {time} ms, and a byte comes meanwhile: {comes}");
            assert_eq!(end, (EXITED, Gaps::NONE), "{name}")
        }
        stop(one.host)
    })
}
/// Nothing comes, and the wait ends with the first tick that isn't too early.
#[test]
fn a_wait_for_a_set_ends_with_its_time() {
    let mut all = Family::new();
    let begins = all.here();
    all.has_a_set();
    all.adds_to_the_set(FROM, EPOLLIN);
    all.asks_for_events(ROOM, 2_000, bytes(0));
    all.ends();
    alone("epolls::a_wait_for_a_set_ends_with_its_time", || {
        let mut machine = InTime::new(1);
        let (end, gaps) = machine.one.goes_through(&all, begins, &[]);
        let job = machine.one.ran;
        assert_eq!(end, News::Loaded, "it doesn't wait");
        assert_eq!(gaps, Gaps::NONE);
        machine.passes(2 * HZ - 1);
        somebody_comes(&mut machine.one);
        assert!(!machine.has_ended_well(job), "a tick too early");
        machine.passes(1);
        somebody_comes(&mut machine.one);
        assert!(machine.has_ended_well(job), "a tick too late");
        stop(machine.one.host)
    })
}
/// More than one call has events for in one turn, and more than one part of an end takes out.
const MANY: u32 = 66;
/// Where its descriptors begin.
const MANY_FROM: u32 = 20;
impl Family {
    /// One end of a pipe that has a byte, with many numbers and an entry for each of them.
    fn adds_many(&mut self) {
        let last = MANY_FROM + MANY - 1;
        let next = self.here();
        self.duplicates(FROM, MANY_FROM);
        self.back(next, last);
        self.0.push(Step::Store(EVENT, EPOLLIN.into()));
        // Nobody looks at each answer, or the program wouldn't fit into its page. The count of the events shows if one was missing.
        let change = with_a_fourth(ADD, half(EVENT));
        for fd in MANY_FROM..=last {
            let call = [EPOLL_CTL, with_a_third(SET, fd), change];
            self.0.push(Step::Call(call))
        }
        self.gives()
    }
}
impl Family {
    /// Its only child has ended well.
    fn waits_for_its_child(&mut self) {
        self.0.push(Step::Store(OWN, u64::MAX));
        self.0.push(Step::Call([WAIT4, ANY.into(), OWN]));
        self.finds_at(OWN, u64::MAX << 32)
    }
}
/// So many wait for one set that one hold doesn't look at all of them. A byte comes, and nobody may pause where the set hears of it. So a thread of
/// the kernel's own goes on with the others, and each of them is told.
#[test]
fn a_byte_reaches_all_who_wait_for_a_set() {
    const LAST: u32 = 100;
    let mut all = Family::new();
    let sleeper = all.here();
    all.hears_of(FROM, EPOLLIN);
    all.waits_for_its_child();
    all.ends();
    // Each one begins the next, and then it waits.
    let next = all.here();
    all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
    // Whoever has a child waits, and the child goes on here.
    all.back(sleeper, 0);
    all.0.push(Step::Call([GETPID, 0, 0]));
    all.back(next, LAST);
    all.hears_of(FROM, EPOLLIN);
    all.ends();
    let begins = all.here();
    all.has_a_set();
    all.adds_to_the_set(FROM, EPOLLIN);
    all.forks(next, 2);
    all.comes_to(FIRST);
    all.gives();
    all.waits_for_a_good_one(2);
    all.ends();
    alone("epolls::a_byte_reaches_all_who_wait_for_a_set", || {
        let mut one = OneByOne::new();
        let end = one.goes_through(&all, begins, &[FIRST]);
        assert_eq!(end, (EXITED, Gaps::NONE), "who hears of the byte");
        stop(one.host)
    })
}
/// One call has room for more events than there are, and it takes more than one turn. An entry that is told goes to the line's end, where the call
/// finds it no second time.
#[test]
fn a_long_call_tells_each_entry_once() {
    let mut all = Family::new();
    let begins = all.here();
    all.has_a_set();
    all.adds_many();
    all.asks_for_events(2 * MANY, 0, bytes(MANY as usize));
    all.takes();
    all.hears_nothing();
    all.ends();
    alone("epolls::a_long_call_tells_each_entry_once", || {
        let mut one = OneByOne::new();
        let end = one.goes_through(&all, begins, &[]);
        assert_eq!(end, (EXITED, Gaps::NONE), "one call tells each entry once");
        stop(one.host)
    })
}
/// What real Linux says to both is in `epoll_changes` and `epoll-wait`.
#[test]
fn a_set_refuses_what_linux_refuses() {
    let mut all = Family::new();
    let begins = all.here();
    all.has_a_set();
    all.gives();
    let exclusive = EPOLLIN | EPOLLEXCLUSIVE;
    all.adds_to_the_set(FROM, exclusive);
    for events in [EPOLLIN, exclusive] {
        all.asks_the_set(CHANGE, FROM, events, Errno::EINVAL.into())
    }
    // An event has 12 bytes, and all of them together have to be an `int`.
    let most = i32::MAX as u32 / 12;
    all.asks_for_events(most + 1, 0, Errno::EINVAL.into());
    all.asks_for_events(0, 0, Errno::EINVAL.into());
    all.asks_for_events(most, 0, bytes(1));
    all.ends();
    alone("epolls::a_set_refuses_what_linux_refuses", || {
        let mut one = OneByOne::new();
        let end = one.goes_through(&all, begins, &[]);
        assert_eq!(end, (EXITED, Gaps::NONE), "what a set refuses");
        stop(one.host)
    })
}
/// A child ends, and with it a file that has more entries than one part of an end takes out. Whoever hears of the end finds none of them.
///
/// The child's CPU stops when it's about to wake its parent, which sleeps in a wait for it. A brother has the same set, and looks then.
#[test]
fn whoever_hears_of_an_end_finds_no_entry_of_its_files() {
    let mut all = Family::new();
    let child = all.here();
    all.pipes(OWN, 0, [FROM, TO]);
    all.adds_many();
    all.asks_for_events(2 * MANY, 0, bytes(MANY as usize));
    all.comes_to(FIRST);
    all.ends();
    let brother = all.here();
    all.comes_to(SECOND);
    all.hears_nothing();
    all.ends();
    let begins = all.here();
    all.has_a_set();
    // Each of them is the child's alone.
    all.closes(FROM);
    all.closes(TO);
    all.forks(child, 2);
    all.forks(brother, 3);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.ends();
    alone(
        "epolls::whoever_hears_of_an_end_finds_no_entry_of_its_files",
        || {
            let (mut host, mut slow) = (linux(), Slow::new(PAGE));
            [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let held = host.held();
            let childs = held.iter().find(|(_, at)| *at == FIRST);
            let (childs, _) = *childs.expect("the child is about to end");
            host.hold_waker(childs);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            let held = host.held();
            assert_eq!(held.len(), 2, "the child is about to wake its parent");
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            host.let_go_waker(childs);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "an end has left no entry behind"
            );
            stop(host)
        },
    )
}
