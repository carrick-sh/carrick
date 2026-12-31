//! pidfd_open(2): who sleeps at one, and what lets them go on. `pidfd_wakes` in `programs` has asked real Linux.
use super::polls::Which;
use super::*;

const PIDFD_OPEN: u64 = 434;
/// The first free descriptor.
const ONE: u32 = 3;
const POLLRDNORM: u64 = 0x40;
const POLLHUP: u64 = 0x10;

/// A child ends while its parent sleeps at the child's descriptor. The parent has asked for `POLLIN`, or for `POLLRDNORM`, or for both, and finds what
/// it has asked for.
#[test]
fn a_poll_hears_of_an_end_by_either_word() {
    alone("pidfds::a_poll_hears_of_an_end_by_either_word", || {
        let mut one = OneByOne::new();
        for asked in [IN, POLLRDNORM, IN | POLLRDNORM] {
            let mut all = Family::new();
            let child = all.here();
            all.comes_to(FIRST);
            all.ends();
            let begins = all.here();
            all.forks(child, 2);
            all.asks([PIDFD_OPEN, 2, 0], bytes(ONE as usize));
            all.sleeps_until(Which::Poll, ONE, asked, asked);
            all.waits_for_a_good_one(2);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, (EXITED, Gaps::NONE), "asked for {asked:#x}")
        }
        stop(one.host)
    })
}
/// Somebody else has a descriptor of a child, and asks for nothing. The child's end doesn't wake them. Then its parent has waited for it, and nothing of
/// it is left: that is a hang-up, which needs no asking.
#[test]
fn a_poll_for_nothing_hears_that_nothing_is_left() {
    alone(
        "pidfds::a_poll_for_nothing_hears_that_nothing_is_left",
        || {
            let mut one = OneByOne::new();
            let mut all = Family::new();
            let child = all.here();
            all.comes_to(FIRST);
            all.ends();
            let sleeper = all.here();
            all.sleeps_until(Which::Poll, ONE, 0, POLLHUP);
            all.ends();
            let begins = all.here();
            all.forks(child, 2);
            all.asks([PIDFD_OPEN, 2, 0], bytes(ONE as usize));
            all.forks(sleeper, 3);
            all.comes_to(SECOND);
            all.waits_for_a_good_one(2);
            all.waits_for_a_good_one(3);
            all.ends();
            let end = one.goes_through(&all, begins, &[FIRST, SECOND]);
            assert_eq!(end, (EXITED, Gaps::NONE), "it hangs up");
            stop(one.host)
        },
    )
}
/// A descriptor with `PIDFD_NONBLOCK`: `F_GETFL` has the flag, and a `waitid` for a child that lives says EAGAIN at once *(record: `pidfd_open`)*.
#[test]
fn a_descriptor_that_never_waits() {
    const FCNTL: u64 = 72;
    const F_GETFL: u32 = 3;
    const WAITID: u64 = 247;
    const P_PIDFD: u64 = 3;
    const WEXITED: u32 = 4;
    const PIDFD_NONBLOCK: u64 = 0x800;
    const O_RDWR: u64 = 2;
    alone("pidfds::a_descriptor_that_never_waits", || {
        let mut one = OneByOne::new();
        let mut all = Family::new();
        let child = all.here();
        all.comes_to(FIRST);
        all.ends();
        let begins = all.here();
        all.forks(child, 2);
        all.asks([PIDFD_OPEN, 2, PIDFD_NONBLOCK], bytes(ONE as usize));
        let flags = bytes((O_RDWR | PIDFD_NONBLOCK) as usize);
        all.asks([FCNTL, ONE.into(), F_GETFL.into()], flags);
        let nowhere = 0;
        let waits = [
            WAITID,
            with_a_third(P_PIDFD as u32, nowhere),
            with_a_fourth(ONE, WEXITED),
        ];
        all.asks(waits, Errno::EAGAIN.into());
        all.comes_to(SECOND);
        all.waits_for_a_good_one(2);
        all.ends();
        let end = one.goes_through(&all, begins, &[SECOND, FIRST]);
        assert_eq!(end, (EXITED, Gaps::NONE), "it says so, and doesn't wait");
        stop(one.host)
    })
}
