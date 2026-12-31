//! pidfd_open(2): who sleeps at one, and what lets them go on. `pidfd_wakes` in `programs` has asked real Linux.
use super::polls::Which;
use super::*;

const PIDFD_OPEN: u64 = 434;
/// The first free descriptor.
const ONE: u32 = 3;
const POLLRDNORM: u64 = 0x40;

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
