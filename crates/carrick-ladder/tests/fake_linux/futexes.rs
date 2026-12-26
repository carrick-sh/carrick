//! Processes that sleep at a number in memory, and a handler that runs meanwhile: futex(2). What Linux says to that is in the record
//! `futex-signals`.
use super::*;
use carrick_linux_abi::FutexFound;

const FUTEX: u64 = 202;
const WAIT: u32 = 0;
const WAKE: u32 = 1;
/// All processes here share this page. Its first number is 0, and nobody changes it.
const NUMBER: u32 = 0x3000_0000;
const THIRD: u64 = SECOND + 8;
/// `kill` takes the number of a signal.
const SIGUSR1: u64 = 10;
/// A `struct timespec`.
const TIME: u32 = (OWN + 0x600) as u32;

impl Family {
    fn shares_a_number(&mut self) {
        let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
        let there = UserVa::new(NUMBER.into()).expect("a user address").into();
        self.asks([MMAP, with_a_third(NUMBER, 3), len], there)
    }
    fn sleeps(&mut self, time: u32, answer: Answer) {
        let how = with_a_fourth(WAIT, time);
        self.asks([FUTEX, with_a_third(NUMBER, 0), how], answer)
    }
    fn wakes_one(&mut self) {
        let how = with_a_fourth(WAKE, 0);
        self.asks([FUTEX, with_a_third(NUMBER, 1), how], FutexFound(1).into())
    }
}

/// A handler that asks for that lets a sleep go on, but only if it has no time. Linux has forgotten by then when it began, so it says EINTR.
#[test]
fn a_sleep_with_a_time_doesnt_begin_again() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let mut child = |time, answer| {
        let begins = all.here();
        all.0.push(Step::Store(HANDLED, 0));
        all.0.push(Step::Store(TIME.into(), 1_000_000));
        all.0.push(Step::Store(u64::from(TIME) + 8, 0));
        all.catches(Signal::SIGUSR1, handler, SA_RESTART, 0);
        all.sleeps(time, answer);
        all.finds_at(HANDLED, 1);
        all.ends();
        begins
    };
    let with_a_time = child(TIME, Errno::EINTR.into());
    let without = child(0, ().into());
    let begins = all.here();
    all.shares_a_number();
    all.forks(with_a_time, 2);
    all.comes_to(FIRST);
    all.asks([KILL, 2, SIGUSR1], ().into());
    all.waits_for_a_good_one(2);
    all.forks(without, 3);
    all.comes_to(SECOND);
    all.asks([KILL, 3, SIGUSR1], ().into());
    // It has run its handler by now, and sleeps again.
    all.comes_to(THIRD);
    all.wakes_one();
    all.waits_for_a_good_one(3);
    all.ends();

    alone("futexes::a_sleep_with_a_time_doesnt_begin_again", || {
        let mut one = OneByOne::new();
        // Otherwise the one with a time still has something to come, and nobody would let go of the first place before that.
        one.host.stop_the_clock();
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND, THIRD]);
        assert_eq!(end, EXITED, "how the parent ended");
        assert_eq!(gaps, Gaps::NONE);
        stop(one.host)
    })
}
