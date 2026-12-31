//! timerfd_create(2): a timer that is read from a descriptor. The clock stands still here and only a test moves it, so each answer is exact, and so is how
//! often a CPU was interrupted. `timerfd_create` in `programs` asks real Linux, which can't say that.
use super::polls::{NOTHING, Which};
use super::*;

const TIMERFD_CREATE: u64 = 283;
const TIMERFD_SETTIME: u64 = 286;
const TIMERFD_GETTIME: u64 = 287;
const MONOTONIC: u64 = 1;
const NONBLOCK: u64 = 0x800;
/// The first free descriptor.
const ONE: u32 = 3;
const HZ: u64 = FakeCpu::HZ;
const MILLI: u64 = HZ / 1_000;
const THIRD: u64 = SECOND + 8;
const FOURTH: u64 = THIRD + 8;
const FIFTH: u64 = FOURTH + 8;
/// Which marks a poll finds there. It has none for normal data, as a pipe has.
const HAS_COME: u64 = 1;

impl Family {
    fn has_a_timerfd(&mut self, flags: u64) {
        self.asks([TIMERFD_CREATE, MONOTONIC, flags], bytes(ONE as usize))
    }
    /// How long from one to the next, and how long until the next one, both in seconds and nanoseconds.
    fn sets_it(&mut self, to: [u64; 4]) {
        self.puts(&to);
        self.does([
            TIMERFD_SETTIME,
            with_a_third(ONE, TAKES),
            with_a_fourth(0, 0),
        ])
    }
    fn finds_it(&mut self, now: [u64; 4]) {
        self.does([TIMERFD_GETTIME, ONE.into(), GIVES.into()]);
        self.finds(&now)
    }
    fn reads_it(&mut self, times: u64) {
        self.moves(READ, [ONE, 8], FAR, bytes(8));
        self.finds_at(FAR, times)
    }
}

/// Somebody sleeps in a `read` or a `poll` until it comes, and no other thread is there. It goes on at the very tick, once.
#[test]
fn whoever_waits_for_a_timer_goes_on() {
    alone("timerfds::whoever_waits_for_a_timer_goes_on", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        for (job, polls) in [(1, false), (2, true)] {
            let mut all = Family::new();
            let begins = all.here();
            all.has_a_timerfd(0);
            all.sets_it([0, 0, 1, 0]);
            if polls {
                all.sleeps_until(Which::Poll, ONE, IN, HAS_COME)
            }
            all.reads_it(1);
            all.finds_it([0; 4]);
            all.polls(ONE.into(), IN, NOTHING);
            all.ends();
            launch_linux(&mut host, job, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let rings = [HZ - 1, 1].map(|ticks| {
                host.time_passes(Ticks(ticks));
                let rings = host.ring_due();
                slow.serve(&mut host, |_, _| ());
                rings
            });
            assert_eq!(rings, [0, 1], "when it comes, polls: {polls}");
            let last = slow.news.last();
            assert_eq!(last, Some(&(job, EXITED)), "how it ended, polls: {polls}")
        }
        stop(host)
    })
}
/// It would come a thousand times a second, and nobody reads it for a second. That costs one interrupt, and the read gets all of them. After that it's
/// still in step.
#[test]
fn one_that_nobody_reads_rings_once() {
    let mut all = Family::new();
    let begins = all.here();
    all.has_a_timerfd(NONBLOCK);
    all.moves(READ, [ONE, 8], FAR, Errno::EAGAIN.into());
    all.sets_it([0, 1_000_000, 0, 1_000_000]);
    all.comes_to(FIRST);
    all.reads_it(1_000);
    all.finds_it([0, 1_000_000, 0, 500_000]);
    all.moves(READ, [ONE, 8], FAR, Errno::EAGAIN.into());
    all.comes_to(SECOND);
    all.reads_it(1);
    all.ends();
    alone("timerfds::one_that_nobody_reads_rings_once", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        let mut rings = |ticks| {
            host.time_passes(Ticks(ticks));
            host.ring_due()
        };
        let first = [MILLI - 1, 1, HZ - MILLI + MILLI / 2].map(&mut rings);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let then = [MILLI / 2 - 1, 1].map(|ticks| {
            host.time_passes(Ticks(ticks));
            host.ring_due()
        });
        if !host.held().is_empty() {
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!((first, then), ([0, 1, 0], [0, 1]), "how often it rings");
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// It comes every 5 seconds, and the CPU is so late that it's 12 when its clock says a word. A sleeping reader hears of both times. If nobody reads,
/// what is left goes by the clock too, and not by the time that has rung.
#[test]
fn a_late_clock_loses_no_time() {
    alone("timerfds::a_late_clock_loses_no_time", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        for (job, reads) in [(1, true), (2, false)] {
            let mut all = Family::new();
            let begins = all.here();
            all.has_a_timerfd(0);
            all.sets_it([5, 0, 5, 0]);
            if reads {
                all.reads_it(2)
            } else {
                all.comes_to(FIRST);
            }
            all.finds_it([5, 0, 3, 0]);
            all.ends();
            if !reads {
                host.hold(FIRST)
            }
            launch_linux(&mut host, job, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            host.time_passes(Ticks(12 * HZ));
            assert_eq!(host.ring_due(), 1, "it rings once, reads: {reads}");
            if !reads {
                host.let_go(FIRST)
            }
            slow.serve(&mut host, |_, _| ());
            let last = slow.news.last();
            assert_eq!(last, Some(&(job, EXITED)), "how it ended, reads: {reads}")
        }
        stop(host)
    })
}
/// 1,000 timers go in one program, each long before its time, and then 1,000 more in the next. There is as much in use after both.
#[test]
fn a_timer_goes_with_its_file() {
    let mut all = Family::new();
    let begins = all.here();
    let round = all.here();
    all.has_a_timerfd(0);
    all.sets_it([0, 0, 1_000, 0]);
    all.does([CLOSE, ONE.into(), 0]);
    let back = all.here().0 - round.0;
    all.0.push(Step::Repeat { back, times: 999 });
    all.has_a_timerfd(0);
    all.sets_it([1, 0, 1_000, 0]);
    all.ends();
    alone("timerfds::a_timer_goes_with_its_file", move || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        let has = [1, 2].map(|job| {
            launch_linux(&mut host, job, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, EXITED)));
            host.out()
        });
        assert_eq!(has[1], has[0], "what is left");
        stop(host)
    })
}
/// 600 timers of one program come at one tick, and then every second. That is three portions, and the program goes on between them. While there is a
/// rest it reads the last one, and gets its one time at once: no read says that nothing has come if the time is over. The portion that this timer is in
/// brings no second one. In the end one of each portion has come once.
#[test]
fn a_read_beside_a_rest_gets_each_time_once() {
    const MANY: u32 = 600;
    const PAUSE: u64 = HZ / 10_000;
    const DUP: u64 = 32;
    /// One of each portion, by its number: the first, one in the middle, and one that comes shortly before the last.
    const SOME: [u32; 3] = [ONE + 1, 300, 599];
    let reads = |all: &mut Family, one: u32, has_come: bool| {
        let answer = if has_come {
            bytes(8)
        } else {
            Errno::EAGAIN.into()
        };
        all.moves(READ, [one, 8], FAR, answer);
        if has_come {
            all.finds_at(FAR, 1)
        }
    };
    let mut all = Family::new();
    let begins = all.here();
    all.puts(&[1, 0, 1, 0]);
    let round = all.here();
    all.has_a_timerfd(NONBLOCK);
    let sets = [
        TIMERFD_SETTIME,
        with_a_third(ONE, TAKES),
        with_a_fourth(0, 0),
    ];
    all.does(sets);
    all.0.push(Step::Call([DUP, ONE.into(), 0])); // so that it stays, and the next one gets this number
    all.does([CLOSE, ONE.into(), 0]);
    let (back, times) = (all.here().0 - round.0, u64::from(MANY) - 2);
    all.0.push(Step::Repeat { back, times });
    all.has_a_timerfd(NONBLOCK);
    all.does(sets);
    all.comes_to(FIRST);
    all.is_told(GETPID, 1);
    all.comes_to(SECOND);
    all.polls(SOME[0].into(), IN, HAS_COME);
    reads(&mut all, ONE, true);
    reads(&mut all, ONE, false);
    all.comes_to(THIRD);
    all.is_told(GETPID, 1);
    all.comes_to(FOURTH);
    all.is_told(GETPID, 1);
    all.comes_to(FIFTH);
    for one in SOME {
        all.polls(one.into(), IN, HAS_COME);
        reads(&mut all, one, true);
        reads(&mut all, one, false)
    }
    all.polls(ONE.into(), IN, NOTHING);
    reads(&mut all, ONE, false);
    all.ends();
    alone(
        "timerfds::a_read_beside_a_rest_gets_each_time_once",
        move || {
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            let places = [FIRST, SECOND, THIRD, FOURTH, FIFTH];
            places.iter().for_each(|&at| host.hold(at));
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let after = [HZ, 0, PAUSE, PAUSE, PAUSE];
            let rings = std::array::from_fn(|n| {
                only_one_is_at(&host, places[n]);
                host.time_passes(Ticks(after[n]));
                let rings = host.ring_due();
                host.let_go(places[n]);
                slow.serve(&mut host, |_, _| ());
                rings
            });
            assert_eq!(rings, [1, 0, 1, 1, 0], "how often it rings");
            assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
            stop(host)
        },
    )
}
/// What nobody has asked real Linux about is unwritten and counted, and has no made-up answer.
#[test]
fn what_nobody_asked_is_unwritten() {
    let [fstat, fstatfs] = [5, 138];
    let mut all = Family::new();
    let begins = all.here();
    all.has_a_timerfd(0);
    let calls = [
        [fstat, ONE.into(), GIVES.into()],
        [fstatfs, ONE.into(), GIVES.into()],
    ];
    for call in calls {
        all.asks(call, Errno::ENOSYS.into())
    }
    all.ends();
    alone("timerfds::what_nobody_asked_is_unwritten", move || {
        assert_eq!(gaps_then(&all, begins), Gaps::unwritten(2))
    })
}
/// Nobody can write to it, so `writev` never looks at its list. `readv` does.
#[test]
fn a_writev_is_refused_before_its_list() {
    const READV: u64 = 19;
    const WRITEV: u64 = 20;
    let mut all = Family::new();
    let begins = all.here();
    all.has_a_timerfd(NONBLOCK);
    let nowhere = 8;
    all.asks(
        [WRITEV, with_a_third(ONE, 1), nowhere],
        Errno::EINVAL.into(),
    );
    all.asks([READV, with_a_third(ONE, 1), nowhere], Errno::EFAULT.into());
    all.ends();
    alone("timerfds::a_writev_is_refused_before_its_list", move || {
        assert_eq!(gaps_then(&all, begins), Gaps::unwritten(0))
    })
}
/// A timer, a process and a set have no places, and a call for files says something else for each. `no_places` in `programs` asks real Linux.
#[test]
fn each_without_places_has_its_own_answer() {
    const FIONREAD: u64 = 0x541b;
    let [lseek, ioctl, pread64] = [8, 16, 17];
    let [begin, no_places, no_read, unknown] = [
        bytes(0),
        Errno::ESPIPE.into(),
        Errno::EINVAL.into(),
        Errno::ENOTTY.into(),
    ];
    let mut all = Family::new();
    let begins = all.here();
    all.has_a_timerfd(NONBLOCK);
    let [process, set] = [ONE + 1, ONE + 2];
    all.asks([434, 1, 0], bytes(process as usize));
    all.asks([291, 0, 0], bytes(set as usize));
    for (which, seeks, reads, ready) in [
        (ONE, begin, no_places, unknown),
        (process, no_places, no_read, unknown),
        (set, begin, no_places, no_read),
    ] {
        all.asks([lseek, which.into(), 5], seeks);
        all.asks([pread64, with_a_third(which, 8), GIVES.into()], reads);
        all.asks([ioctl, with_a_third(which, GIVES), FIONREAD], ready);
    }
    all.ends();
    alone(
        "timerfds::each_without_places_has_its_own_answer",
        move || assert_eq!(gaps_then(&all, begins), Gaps::unwritten(0)),
    )
}
