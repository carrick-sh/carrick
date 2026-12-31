//! The alarm of a process, `ITIMER_REAL`: setitimer(2) and alarm(2). The clock stands still here and only a test moves it, so each answer is exact, and
//! so is how often a CPU was interrupted. `getitimer` and `getitimer_again` in `programs` ask real Linux, which can't say that.
use super::*;

const ALARM: u64 = 37;
const SETITIMER: u64 = 38;
const GETITIMER: u64 = 36;
const TKILL: u64 = 200;
const SIGALRM: u64 = 14;
/// Which of the three timers it is.
const REAL: u64 = 0;
const HZ: u64 = FakeCpu::HZ;
/// Where a handler is that ignores its signal, for `sigaction`.
const IGNORE: u64 = 1;

/// Which signals rt_sigtimedwait waits for, apart from what other calls read.
const FOR: u32 = TAKES + 0x40;
const ONLY_AN_ALARM: u64 = 1 << (SIGALRM - 1);
/// rt_sigtimedwait(2) without a time.
fn waits_for(these: u32) -> [u64; 3] {
    const RT_SIGTIMEDWAIT: u64 = 128;
    [RT_SIGTIMEDWAIT, these.into(), with_a_fourth(0, SET)]
}

/// A `struct itimerval`, in seconds and microseconds: how long from one to the next, and what is left until the next one.
type Interval = [u64; 4];
impl Family {
    fn sets_an_alarm(&mut self, to: Interval) {
        self.puts(&to);
        self.does([SETITIMER, REAL, TAKES.into()])
    }
    fn finds_an_alarm(&mut self, now: Interval) {
        self.does([GETITIMER, REAL, GIVES.into()]);
        self.finds(&now)
    }
    /// It hears of whatever has come by now, and its handler has run, or hasn't.
    fn has_heard(&mut self, handled: u64) {
        self.is_told(GETPID, 1);
        self.finds_at(HANDLED, handled);
        self.0.push(Step::Store(HANDLED, 0))
    }
}

/// Runs it on so many CPUs. Behind each place comes how much time passes while it's held there, and how many CPUs are interrupted then.
fn interrupts(
    cpus: u32,
    all: &Family,
    begins: Begin,
    places: &[(u64, &[(u64, usize)])],
    what: &str,
) {
    let mut host = linux_then(cpus);
    let mut slow = Slow::new(PAGE);
    places.iter().for_each(|&(at, _)| host.hold(at));
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    for &(at, times) in places {
        assert!(
            !host.held().is_empty(),
            "{what}: it has ended before its time"
        );
        only_one_is_at(&host, at);
        for &(passes, rings) in times {
            host.time_passes(Ticks(passes));
            assert_eq!(host.ring_due(), rings, "{what}: {passes} ticks later");
        }
        host.let_go(at);
        slow.serve(&mut host, |_, _| ())
    }
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{what}");
    stop(host)
}

/// A timer of a second, whose first handler runs two and a half seconds late. The next one comes in half a second, and those between are gone.
#[test]
fn a_late_handler_keeps_the_beat() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGALRM, handler, 0, 0);
    all.sets_an_alarm([1, 0, 1, 0]);
    all.finds_an_alarm([1, 0, 1, 0]);
    all.comes_to(FIRST);
    all.has_heard(1);
    all.finds_an_alarm([1, 0, 0, 500_000]);
    all.comes_to(SECOND);
    all.has_heard(1);
    all.finds_an_alarm([1, 0, 1, 0]);
    all.ends();
    alone("alarms::a_late_handler_keeps_the_beat", move || {
        let first = [(HZ - 1, 0), (1, 1), (5 * HZ / 2, 0)];
        let places: [(u64, &[_]); 2] = [(FIRST, &first), (SECOND, &[(HZ / 2 - 1, 0), (1, 1)])];
        interrupts(1, &all, begins, &places, "after a late handler")
    })
}

/// It rings once, and then nobody is interrupted any more, although it would come a thousand times. Another signal changes
/// nothing, and nor does a SIGALRM for this thread alone. One for the process sets it going again, and it's still in step.
#[test]
fn an_ignored_alarm_doesnt_ring() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.puts(&[IGNORE, 0, 0, 0]);
    all.does(action(Signal::SIGALRM, TAKES, 0));
    all.sets_an_alarm([0, 1_000, 0, 1_000]);
    all.comes_to(FIRST);
    all.has_heard(0);
    // The CPU has taken its interrupt by now. Whatever it waits for next, its alarm says.
    all.comes_to(SECOND);
    all.finds_an_alarm([0, 1_000, 0, 0]);
    all.catches(Signal::SIGALRM, handler, 0, 0);
    all.has_heard(0);
    all.catches(Signal::SIGUSR1, handler, 0, 0);
    all.does([KILL, 1, Signal::SIGUSR1.get().into()]);
    all.has_heard(1);
    all.finds_an_alarm([0, 1_000, 0, 0]);
    all.does([TKILL, 1, SIGALRM]);
    all.has_heard(1);
    all.finds_an_alarm([0, 1_000, 0, 0]);
    all.does([KILL, 1, SIGALRM]);
    all.has_heard(1);
    all.finds_an_alarm([0, 1_000, 0, 250]);
    all.ends();
    alone("alarms::an_ignored_alarm_doesnt_ring", move || {
        let milli = HZ / 1_000;
        let then = [(milli, 0), (998 * milli + 3 * milli / 4, 0)];
        let places: [(u64, &[_]); 2] = [(FIRST, &[(milli, 1)]), (SECOND, &then)];
        interrupts(1, &all, begins, &places, "it rings on")
    })
}

/// SIGALRM is ignored and held back, and rt_sigtimedwait takes it, late as well as in time. Each time that sets the next one, in the old beat *(record:
/// `getitimer_again`)*. An interval is never longer than Linux can count.
#[test]
fn a_call_that_takes_an_alarm_sets_the_next() {
    let takes = |all: &mut Family| {
        all.0.push(Step::Store(FOR.into(), ONLY_AN_ALARM));
        all.asks(waits_for(FOR), Signal::SIGALRM.into())
    };
    let name = "alarms::a_call_that_takes_an_alarm_sets_the_next";
    takes_two(name, "a call takes it", |_| (), takes)
}
/// The same if a read of a signalfd takes it *(record: `signalfd_alarm`)*.
#[test]
fn a_read_that_takes_an_alarm_sets_the_next() {
    let name = "alarms::a_read_that_takes_an_alarm_sets_the_next";
    let opens = |all: &mut Family| all.asks_for_signals(u32::MAX, &[Signal::SIGALRM]);
    takes_two(name, "a read takes it", opens, |all| {
        all.reads(Signal::SIGALRM)
    })
}
/// `takes` takes an alarm twice: half a second late, and then in time.
fn takes_two(
    name: &'static str,
    what: &'static str,
    first: impl Fn(&mut Family),
    takes: impl Fn(&mut Family),
) {
    let mut all = Family::new();
    let begins = all.here();
    first(&mut all);
    all.puts(&[IGNORE, 0, 0, 0]);
    all.does(action(Signal::SIGALRM, TAKES, 0));
    all.holds_back(&[Signal::SIGALRM]);
    all.sets_an_alarm([1 << 40, 0, 1, 0]);
    all.finds_an_alarm([9_223_372_036, 854_775, 1, 0]);
    all.sets_an_alarm([1, 0, 1, 0]);
    all.comes_to(FIRST);
    takes(&mut all);
    all.finds_an_alarm([1, 0, 0, 500_000]);
    all.comes_to(SECOND);
    takes(&mut all);
    all.finds_an_alarm([1, 0, 1, 0]);
    all.ends();
    alone(name, move || {
        let first = [(HZ, 1), (3 * HZ / 2, 0)];
        let places: [(u64, &[_]); 2] = [(FIRST, &first), (SECOND, &[(HZ / 2 - 1, 0), (1, 1)])];
        interrupts(1, &all, begins, &places, what)
    })
}
/// SIGALRM is ignored, and waits because it's held back. Then it's let through. No handler runs, and still that sets the next one *(record:
/// `getitimer_again`)*.
#[test]
fn an_ignored_alarm_that_waited_sets_the_next() {
    let mut all = Family::new();
    let begins = all.here();
    all.puts(&[IGNORE, 0, 0, 0]);
    all.does(action(Signal::SIGALRM, TAKES, 0));
    all.holds_back(&[Signal::SIGALRM]);
    all.sets_an_alarm([1, 0, 1, 0]);
    all.comes_to(FIRST);
    all.finds_an_alarm([1, 0, 0, 0]);
    all.puts(&[ONLY_AN_ALARM]);
    all.does(let_through(TAKES));
    all.finds_an_alarm([1, 0, 0, 750_000]);
    all.ends();
    alone(
        "alarms::an_ignored_alarm_that_waited_sets_the_next",
        move || {
            let places: [(u64, &[_]); 1] = [(FIRST, &[(HZ, 1), (HZ / 4, 0)])];
            interrupts(1, &all, begins, &places, "it's let through")
        },
    )
}

/// Every thread sleeps, and only an alarm is there to end that. The check of an idle machine asks each process for its own, and finds that all is well.
#[test]
fn a_machine_with_only_an_alarm_isnt_stuck() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGALRM, handler, 0, 0);
    all.asks([ALARM, 1, 0], threads::so_many(0));
    all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
    all.has_heard(1);
    all.ends();
    alone(
        "alarms::a_machine_with_only_an_alarm_isnt_stuck",
        move || {
            let mut host = linux_then(2);
            let mut slow = Slow::new(PAGE);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            host.time_passes(Ticks(HZ - 1));
            assert_eq!(host.ring_due(), 0, "a tick too early");
            host.time_passes(Ticks(1));
            assert_eq!(host.ring_due(), 1, "its time has come");
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "an alarm ends its sleep"
            );
            stop(host)
        },
    )
}

/// This is how a program does something every second: it sleeps in `pause`, and a handler ends that. The one that takes the signal is the sleep here, and
/// not the way out of a call. That sets the next one all the same.
#[test]
fn an_alarm_wakes_a_sleeper_again_and_again() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGALRM, handler, 0, 0);
    all.sets_an_alarm([1, 0, 1, 0]);
    for _ in 0..3 {
        all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
        all.has_heard(1);
        all.finds_an_alarm([1, 0, 1, 0])
    }
    all.ends();
    alone(
        "alarms::an_alarm_wakes_a_sleeper_again_and_again",
        move || {
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let rings = [HZ - 1, 1, HZ - 1, 1, HZ - 1, 1].map(|ticks| {
                host.time_passes(Ticks(ticks));
                let rings = host.ring_due();
                slow.serve(&mut host, |_, _| ());
                rings
            });
            assert_eq!(rings, [0, 1, 0, 1, 0, 1], "each second it wakes");
            assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
            stop(host)
        },
    )
}

/// A process sets a timer of a second and becomes another program after a quarter of it. That one finds the timer as it is, and hears it in time
/// *(record: `getitimer-exec`)*.
#[test]
fn an_alarm_goes_on_through_an_exec() {
    let mut all = Family::new();
    let begins = all.here();
    all.sets_an_alarm([1, 0, 1, 0]);
    all.comes_to(FIRST);
    all.becomes_another();
    let mut other = Family::new();
    let handler = other.handler_marks(HANDLED, 1);
    let other_begins = other.here();
    other.0.push(Step::Store(HANDLED, 0));
    other.catches(Signal::SIGALRM, handler, 0, 0);
    other.finds_an_alarm([1, 0, 0, 750_000]);
    other.comes_to(SECOND);
    other.has_heard(1);
    other.finds_an_alarm([1, 0, 1, 0]);
    other.ends();
    alone("alarms::an_alarm_goes_on_through_an_exec", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        let both = execs::with_another(&all, begins, &other, other_begins);
        launch_linux(&mut host, 1, [0; 3], &both);
        slow.serve(&mut host, |_, _| ());
        for (at, ticks) in [(FIRST, HZ / 4), (SECOND, 3 * HZ / 4)] {
            if !host.held().is_empty() {
                only_one_is_at(&host, at);
                host.time_passes(Ticks(ticks));
                let _the_last_one_only = host.ring_due();
                host.let_go(at);
                slow.serve(&mut host, |_, _| ())
            }
        }
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the new program ended");
        stop(host)
    })
}

/// A program sets its alarm on one CPU, and takes it back on another. Its handler never runs.
#[test]
fn an_alarm_is_taken_back_on_another_cpu() {
    const LEN: u64 = 8;
    let mut all = Family::new();
    let runs_on = |all: &mut Family, cpu: u64| {
        all.puts(&[1 << cpu]);
        all.does([SCHED_SETAFFINITY, with_a_third(0, TAKES), LEN])
    };
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGALRM, handler, 0, 0);
    runs_on(&mut all, 0);
    all.asks([ALARM, 5, 0], threads::so_many(0));
    // Not a whole second is left any more, and `alarm` says so many as there are begun.
    all.comes_to(FIRST);
    runs_on(&mut all, 1);
    all.asks([ALARM, 7, 0], threads::so_many(4));
    runs_on(&mut all, 0);
    all.asks([ALARM, 0, 0], threads::so_many(7));
    all.asks([ALARM, 0, 0], threads::so_many(0));
    all.comes_to(SECOND);
    all.has_heard(0);
    all.ends();
    alone("alarms::an_alarm_is_taken_back_on_another_cpu", move || {
        let mut host = linux_then(2);
        let mut slow = Slow::new(PAGE);
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.time_passes(Ticks(HZ + 1));
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        host.time_passes(Ticks(60 * HZ));
        // A CPU leaves its own alarm as it is, so one may ring for nothing.
        let _for_nothing = host.ring_due();
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "nobody rings");
        stop(host)
    })
}

/// 2,000 processes end, each with an alarm that would come in 1,000 seconds. No time passes, and then there is as much in use as after half of them.
#[test]
fn an_alarm_goes_with_its_process() {
    let mut all = Family::new();
    let begins = all.here();
    all.puts(&[0, 0, 1_000, 0]);
    let round = all.here();
    all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
    let is_it_the_child = all.here();
    all.0.push(Step::Until { back: 0, n: 0 });
    all.does([SETITIMER, REAL, TAKES.into()]);
    all.ends();
    // The parent goes past the child's steps.
    let back = (all.here().0 - is_it_the_child.0).wrapping_neg();
    all.0[is_it_the_child.0 as usize] = Step::Until { back, n: 0 };
    all.0.push(Step::Store(OWN, u64::MAX));
    all.0.push(Step::Call([WAIT4, ANY.into(), OWN]));
    all.finds_at(OWN, u64::MAX << 32);
    let back = all.here().0 - round.0;
    let times = 999;
    all.0.push(Step::Repeat { back, times });
    all.ends();
    alone("alarms::an_alarm_goes_with_its_process", move || {
        let mut host = linux_then(2);
        let mut slow = Slow::new(PAGE);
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

/// Many timers of others are due at the same tick, and this program's own behind them. Up to 256 of them come at once, and nobody is interrupted again. With
/// more there is a rest: the program has 100 us for itself between two portions. In a rest it never sees that nothing is left of its timer, and no signal
/// either. If it sets it anew then, it comes in its turn.
fn at_one_time(others: u64, portions: usize) {
    const THIRD: u64 = SECOND + 8;
    const FOURTH: u64 = THIRD + 8;
    const FIFTH: u64 = FOURTH + 8;
    const READY: u64 = FIFTH + 8;
    const PENDING: u64 = 127;
    /// `CLONE_VM`: another process all the same, with a timer of its own.
    const IN_ONE_MEMORY: u64 = 0x100;
    const SCHED_YIELD: u64 = 24;
    /// 100 us. A portion takes no time here.
    const PAUSE: u64 = HZ / 10_000;
    const PLACES: [u64; 5] = [FIRST, SECOND, THIRD, FOURTH, FIFTH];
    let mut all = Family::new();
    let its_own = |all: &mut Family, is_over: bool| {
        all.finds_an_alarm([0, 0, 0, u64::from(!is_over)]);
        all.does([PENDING, GIVES.into(), SET.into()]);
        all.finds(&[if is_over { ONLY_AN_ALARM } else { 0 }]);
    };
    let begins = all.here();
    all.holds_back(&[Signal::SIGALRM]);
    all.pipes(OWN, 0, [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    all.puts(&[0, 0, 1, 0]);
    let round = all.here();
    all.0.push(Step::Call([CLONE, IN_ONE_MEMORY | SIGCHLD, 0]));
    let is_it_the_child = all.here();
    all.0.push(Step::Until { back: 0, n: 0 });
    all.does([SETITIMER, REAL, TAKES.into()]);
    all.moves(WRITE, [4, 1], OWN, bytes(1));
    all.moves(READ, [5, 1], OWN, bytes(1)); // for ever
    let back = (all.here().0 - is_it_the_child.0).wrapping_neg();
    all.0[is_it_the_child.0 as usize] = Step::Until { back, n: 0 };
    all.moves(READ, [3, 1], OWN, bytes(1));
    let (back, times) = (all.here().0 - round.0, others - 1);
    all.0.push(Step::Repeat { back, times });
    all.does([SETITIMER, REAL, TAKES.into()]);
    all.does([SCHED_YIELD, 0, 0]); // the last child reads too, and nobody has a slice
    all.comes_to(READY);
    all.is_told(GETPID, 1);
    for (n, place) in PLACES.into_iter().enumerate() {
        all.comes_to(place);
        its_own(&mut all, n + 1 >= portions);
        if n == 0 && portions > 1 {
            all.sets_an_alarm([0, 0, 0, 1]);
            its_own(&mut all, false)
        }
    }
    all.sets_an_alarm([0, 0, 0, 50]);
    all.finds_an_alarm([0, 0, 0, 50]);
    all.ends();
    let mut host = linux_then(1);
    let mut slow = Slow::new(PAGE);
    host.hold(READY);
    PLACES.iter().for_each(|&at| host.hold(at));
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, READY);
    host.time_passes(Ticks(HZ / 2));
    // While it made the others it had a slice. A CPU leaves its alarm as it is, so that one may ring for nothing.
    let _for_nothing = host.ring_due();
    host.let_go(READY);
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, FIRST);
    host.time_passes(Ticks(HZ / 2 - 1));
    assert_eq!(host.ring_due(), 0, "with {others} others, a tick too early");
    host.time_passes(Ticks(1));
    for (n, &at) in PLACES.iter().enumerate() {
        only_one_is_at(&host, at);
        let rings = usize::from(n < portions);
        let what = format!("with {others} others, portion {n}");
        assert_eq!(host.ring_due(), rings, "{what}: how many are interrupted");
        host.let_go(at);
        slow.serve(&mut host, |_, _| ());
        if n + 1 < PLACES.len() {
            host.time_passes(Ticks(PAUSE - 1));
            assert_eq!(host.ring_due(), 0, "{what}: the program has its time");
            host.time_passes(Ticks(1))
        }
    }
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "with {others} others");
    stop(host)
}
#[test]
fn an_alarm_beside_another_comes_at_once() {
    alone("alarms::an_alarm_beside_another_comes_at_once", || {
        at_one_time(1, 1)
    })
}
#[test]
fn as_many_alarms_as_a_portion_has_come_at_once() {
    alone(
        "alarms::as_many_alarms_as_a_portion_has_come_at_once",
        || at_one_time(255, 1),
    )
}
#[test]
fn more_alarms_come_in_portions() {
    alone("alarms::more_alarms_come_in_portions", || {
        at_one_time(600, 3)
    })
}
