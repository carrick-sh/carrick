//! The timers of a process that go by its CPU time: `ITIMER_PROF` and `ITIMER_VIRTUAL` of setitimer(2). The clock stands still here and only a test moves
//! it, so each time is exact, and so is how often a CPU looks. `itimer_prof_threads` and `getitimer` in `programs` ask real Linux.
use super::{sleeping::NANOSLEEP, *};

const SETITIMER: u64 = 38;
const GETITIMER: u64 = 36;
const PROF: u64 = 2;
const VIRTUAL: u64 = 1;
const HZ: u64 = FakeCpu::HZ;
const MILLI: u64 = HZ / 1_000;
const MICRO: u64 = HZ / 1_000_000;

impl Family {
    /// A timer of so many seconds, and then every so many.
    fn sets(&mut self, which: u64, left: u64, every: u64) {
        self.puts(&[every, 0, left, 0]);
        self.does([SETITIMER, which, TAKES.into()])
    }
    /// It computes until its handler has run, and comes to [`FIRST`] again and again meanwhile.
    fn computes_until_it_hears(&mut self) {
        let round = self.here();
        self.comes_to(FIRST);
        self.0.push(Step::Load(HANDLED));
        self.back(round, 1);
        self.0.push(Step::Store(HANDLED, 0))
    }
}
/// It computes on for so long. How many CPUs are interrupted at the end of that?
fn computes(host: &mut Host, slow: &mut Slow, ticks: u64) -> usize {
    only_one_is_at(host, FIRST);
    host.time_passes(Ticks(ticks));
    let rings = host.ring_due();
    host.let_one_pass(FIRST);
    slow.serve(host, |_, _| ());
    rings
}

/// It comes every second. Then the process works for two and a half seconds, and nobody has looked: one signal comes. The next one is still in step.
#[test]
fn it_keeps_its_beat() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGPROF, handler, 0, 0);
    all.sets(PROF, 1, 1);
    (0..3).for_each(|_| all.computes_until_it_hears());
    // Three seconds and a half are used.
    all.does([GETITIMER, PROF, GIVES.into()]);
    all.finds(&[1, 0, 0, 500_000]);
    all.computes_until_it_hears();
    all.ends();
    alone("work::it_keeps_its_beat", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let steps = [HZ - 1, 1, HZ - 1, 1, 3 * HZ / 2, HZ / 2 - 1, 1];
        let rings = steps.map(|ticks| computes(&mut host, &mut slow, ticks));
        assert_eq!(rings, [0, 1, 0, 1, 1, 0, 1], "how often it rings");
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// It wants a signal every 10 microseconds. After one has come, 100 are used, and the CPU looks: a second timer makes it. That is no time for the next
/// signal yet, because each of them uses CPU time too. It comes when a millisecond is over.
#[test]
fn a_short_interval_leaves_time_to_work() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGPROF, handler, 0, 0);
    all.puts(&[0, 10, 1, 0]);
    all.does([SETITIMER, PROF, TAKES.into()]);
    all.computes_until_it_hears();
    all.comes_to(SECOND);
    all.sets(VIRTUAL, 100, 0);
    // The handler would have run by now, and the program hears of its interval as it is.
    all.is_told(GETPID, 1);
    all.does([GETITIMER, PROF, GIVES.into()]);
    all.finds(&[0, 10, 0, 1]);
    all.finds_at(HANDLED, 0);
    all.computes_until_it_hears();
    all.ends();
    alone("work::a_short_interval_leaves_time_to_work", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(computes(&mut host, &mut slow, HZ), 1, "the first one");
        only_one_is_at(&host, SECOND);
        host.time_passes(Ticks(100 * MICRO));
        assert_eq!(host.ring_due(), 0, "it rings without a break");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert!(!host.held().is_empty(), "it rings at each look");
        let rest = MILLI - 100 * MICRO;
        assert_eq!(computes(&mut host, &mut slow, rest - 1), 0, "too early");
        assert_eq!(computes(&mut host, &mut slow, 1), 1, "it never rings");
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// Another CPU could join at any time, so with two of them a CPU looks when half of what is left is over. A process that has asked for nothing makes
/// nobody look.
#[test]
fn a_second_takes_few_looks() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGPROF, handler, 0, 0);
    all.comes_to(SECOND);
    all.sets(PROF, 1, 0);
    all.computes_until_it_hears();
    all.does([GETITIMER, PROF, GIVES.into()]);
    all.finds(&[0; 4]);
    all.ends();
    alone("work::a_second_takes_few_looks", move || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        host.time_passes(Ticks(HZ));
        assert_eq!(host.ring_due(), 0, "nobody waits for its work");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let (mut left, mut looks) = (HZ, 0);
        while left > 0 {
            let next = (left / 2).max(MILLI.min(left));
            assert_eq!(computes(&mut host, &mut slow, next - 1), 0, "too early");
            assert_eq!(computes(&mut host, &mut slow, 1), 1, "{left} are left");
            left = left.saturating_sub(next);
            looks += 1
        }
        assert_eq!(
            looks, 11,
            "that's how often it looks on the way to a second"
        );
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// It sets its timer and sleeps for five seconds. By then the CPU's alarm has rung for nothing. As it gets a CPU again, that one finds the goal, and
/// looks a second later. Sleep doesn't count.
#[test]
fn one_that_begins_a_turn_finds_the_goal() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGVTALRM, handler, 0, 0);
    all.sets(VIRTUAL, 1, 0);
    all.puts(&[5, 0]);
    all.does([NANOSLEEP, TAKES.into(), 0]);
    all.computes_until_it_hears();
    all.ends();
    alone("work::one_that_begins_a_turn_finds_the_goal", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        for _ in 0..5 {
            host.time_passes(Ticks(HZ));
            let _for_nothing_but_the_last = host.ring_due();
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!(computes(&mut host, &mut slow, HZ - 1), 0, "too early");
        assert_eq!(computes(&mut host, &mut slow, 1), 1, "it never rings");
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// It sleeps for a second. The host takes its CPU for 400 ms on the way there, when the sleep's end is fixed already. For the kernel it had the CPU
/// for so long, and the sleep is no longer for that. So work and sleep may be more together than the time that has passed: no program may hold one
/// against the other (`itimerprofidle`).
///
/// No mistake: this shows what follows from two rules, and each of them has its own.
#[test]
fn time_on_the_way_into_a_sleep_counts_for_both() {
    let mut all = Family::new();
    let begins = all.here();
    all.sets(PROF, 100, 0);
    all.puts(&[1, 0]);
    all.comes_to(FIRST);
    all.does([NANOSLEEP, TAKES.into(), 0]);
    all.does([GETITIMER, PROF, GIVES.into()]);
    all.finds(&[0, 0, 99, 600_000]);
    all.ends();
    alone(
        "work::time_on_the_way_into_a_sleep_counts_for_both",
        move || {
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            host.hold(FIRST);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            host.hold(Host::LEAVES);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, Host::LEAVES);
            host.time_passes(Ticks(400 * MILLI));
            host.let_go(Host::LEAVES);
            slow.serve(&mut host, |_, _| ());
            host.time_passes(Ticks(600 * MILLI - 1));
            assert_eq!(host.ring_due(), 0, "it still sleeps");
            host.time_passes(Ticks(1));
            assert_eq!(host.ring_due(), 1, "its sleep is over");
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
            stop(host)
        },
    )
}
/// With no time until the first signal it's off, and the time between two is still told. `ITIMER_REAL` forgets it.
#[test]
fn one_that_is_off_keeps_the_time_between() {
    let mut all = Family::new();
    let begins = all.here();
    for (which, every) in [(PROF, 500), (VIRTUAL, 500), (0, 0)] {
        all.sets(which, 0, 500);
        all.does([GETITIMER, which, GIVES.into()]);
        all.finds(&[every, 0, 0, 0]);
        all.sets(which, 0, 0);
        all.does([GETITIMER, which, GIVES.into()]);
        all.finds(&[0; 4]);
    }
    all.ends();
    alone("work::one_that_is_off_keeps_the_time_between", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// Everybody sleeps, one of them with such a timer. The check of an idle machine finds that all is well, and no CPU has an alarm for it.
#[test]
fn a_timer_by_work_is_no_hope() {
    let mut all = Family::new();
    let begins = all.here();
    all.sets(PROF, 1, 0);
    all.sets(VIRTUAL, 1, 0);
    all.puts(&[5, 0]);
    all.does([NANOSLEEP, TAKES.into(), 0]);
    all.ends();
    alone("work::a_timer_by_work_is_no_hope", move || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        host.time_passes(Ticks(4 * HZ));
        let _the_one_that_was_set_before_it_slept = host.ring_due();
        slow.serve(&mut host, |_, _| ());
        assert_ne!(slow.news.last(), Some(&(1, EXITED)), "it sleeps");
        host.time_passes(Ticks(HZ - 1));
        assert_eq!(host.ring_due(), 0, "nobody works");
        host.time_passes(Ticks(1));
        assert_eq!(host.ring_due(), 1, "its sleep is over");
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// 2,000 processes end, each with two such timers. There is as much in use as after half of them.
#[test]
fn a_timer_by_work_goes_with_its_process() {
    let mut all = Family::new();
    let begins = all.here();
    let round = all.here();
    all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
    let is_it_the_child = all.here();
    all.0.push(Step::Until { back: 0, n: 0 });
    all.sets(PROF, 1_000, 0);
    all.sets(VIRTUAL, 1_000, 1);
    all.ends();
    // The parent goes past the child's steps.
    let back = (all.here().0 - is_it_the_child.0).wrapping_neg();
    all.0[is_it_the_child.0 as usize] = Step::Until { back, n: 0 };
    all.0.push(Step::Store(OWN, u64::MAX));
    all.0.push(Step::Call([WAIT4, ANY.into(), OWN]));
    all.finds_at(OWN, u64::MAX << 32);
    let back = all.here().0 - round.0;
    all.0.push(Step::Repeat { back, times: 999 });
    all.ends();
    alone("work::a_timer_by_work_goes_with_its_process", move || {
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
