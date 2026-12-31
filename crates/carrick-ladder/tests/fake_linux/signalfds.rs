//! signalfd(2): who sleeps at one, and what lets them go on. `signalfd_wakes` in `programs` has asked real Linux.
//!
//! Each time the sleeper is asleep before anybody does anything about it. It's a child, and has the descriptor from its parent.
use super::cuts::{HUP, SORTS, USR1, number, set};
use super::polls::{NOTHING, Which};
use super::selects::{FOR_EVER, Three};
use super::*;

const SIGNALFD4: u64 = 289;
/// The first free descriptor.
const ONE: u32 = 3;
/// So long is what one signal says.
const LEN: u32 = 128;
/// All that poll(2) says about one: not that normal data is there too, as for a pipe.
const HAS_ONE: u64 = 1;

impl Family {
    /// `of` is a descriptor that is there, or -1.
    pub(super) fn asks_for_signals(&mut self, of: u32, these: &[Signal]) {
        const NO_FLAGS: u32 = 0;
        self.puts(&[set(these)]);
        self.asks(
            [
                SIGNALFD4,
                with_a_third(of, 8),
                with_a_fourth(TAKES, NO_FLAGS),
            ],
            bytes(ONE as usize),
        )
    }
    /// The number is in the first four bytes, and there is no error behind it.
    pub(super) fn reads(&mut self, signal: Signal) {
        self.moves(READ, [ONE, LEN], FAR, bytes(LEN as usize));
        self.finds_at(FAR, signal.get().into())
    }
}
fn has_one(all: &mut Family) {
    all.holds_back(&[USR1, HUP]);
    all.asks_for_signals(u32::MAX, &[USR1])
}
/// The sleeper's parent has a signal too, and the sleeper never sees that one. HUP isn't in the set.
#[test]
fn whoever_sleeps_at_a_signalfd_goes_on() {
    alone("signalfds::whoever_sleeps_at_a_signalfd_goes_on", || {
        let mut one = OneByOne::new();
        type Sleeps = fn(&mut Family);
        let ways: [(&str, Sleeps); 3] = [
            ("a read", |all| all.reads(USR1)),
            ("a poll", |all| {
                all.sleeps_until(Which::Poll, ONE, IN, HAS_ONE);
                all.reads(USR1)
            }),
            // Nobody can ever write there, so it's in the first set alone.
            ("a select", |all| {
                let (asked, found): (Three, Three) = ([&[ONE], &[ONE], &[ONE]], [&[ONE], &[], &[]]);
                all.selects(FOR_EVER, asked, bytes(1), Some(found));
                all.reads(USR1)
            }),
        ];
        for (name, sleeps) in ways {
            let mut all = Family::new();
            let sleeper = all.here();
            sleeps(&mut all);
            all.polls(ONE.into(), IN, NOTHING);
            all.ends();
            let begins = all.here();
            has_one(&mut all);
            all.does([KILL, 1, number(USR1)]);
            all.forks(sleeper, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number(HUP)]);
            all.comes_to(SECOND);
            all.does([KILL, 2, number(USR1)]);
            all.waits_for_a_good_one(2);
            all.reads(USR1);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST, SECOND]);
            assert_eq!(end, (EXITED, Gaps::NONE), "{name}")
        }
        stop(one.host)
    })
}
/// A signal that isn't in the set has a handler, and that ends the sleep with EINTR. With `SA_RESTART` the call is made again.
#[test]
fn a_handler_ends_a_read_of_a_signalfd() {
    alone("signalfds::a_handler_ends_a_read_of_a_signalfd", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            if flags & SA_RESTART == 0 {
                all.moves(READ, [ONE, LEN], FAR, Errno::EINTR.into())
            }
            all.reads(USR1);
            all.finds_at(HANDLED, 1);
            all.ends();
            let begins = all.here();
            all.holds_back(&[USR1]);
            all.asks_for_signals(u32::MAX, &[USR1]);
            all.catches(HUP, handler, flags, 0);
            all.forks(sleeper, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number(HUP)]);
            all.comes_to(SECOND);
            all.does([KILL, 2, number(USR1)]);
            all.waits_for_a_good_one(2);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST, SECOND]);
            assert_eq!(end, (EXITED, Gaps::NONE), "{sort}")
        }
        stop(one.host)
    })
}
/// Somebody is killed while it sleeps there, and nothing of it is left: [`stop`] looks.
/// No mistake: the sleep and the kill are the core's, and its models have theirs.
#[test]
fn whoever_sleeps_at_a_signalfd_is_killed() {
    let mut all = Family::new();
    let sleeper = all.here();
    all.reads(USR1);
    all.ends();
    let begins = all.here();
    has_one(&mut all);
    all.forks(sleeper, 2);
    all.comes_to(FIRST);
    all.does([KILL, 2, SIGKILL]);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    alone("signalfds::whoever_sleeps_at_a_signalfd_is_killed", || {
        in_this_order(all, begins, &[FIRST])
    })
}
