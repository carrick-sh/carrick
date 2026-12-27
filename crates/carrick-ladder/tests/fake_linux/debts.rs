//! When a CPU puts off a wake, and for how long: `Desk::own_wake` in `sched.rs`. The clock stands still unless the test moves it, and each
//! program is held before and after its wakes, so nothing here hangs on who is faster. The orders between the CPUs are in `model/turns.rs`.
use super::{threads::*, *};
use carrick_kernel::CpuSet;

/// How long a CPU may owe a wake: a tenth of a slice of 3 ms.
const BRAKE: Ticks = Ticks(3 * FakeCpu::HZ / 1000 / 10);
/// How long it takes to save up one of them, and nobody ever has more than two.
const ONE: Ticks = Ticks(20 * BRAKE.0);
const ALL: Ticks = Ticks(2 * ONE.0);
/// Where the first one is held before it wakes the second one, and where after that. Later it sleeps until it's woken itself.
const BEFORE: u64 = FIRST;
const AFTER: u64 = FIRST + 8;
const LATER: u64 = FIRST + 16;
/// Where the second one is held once it has been woken, and after it has woken the first one.
const ITS_BEFORE: u64 = FIRST + 24;
const ITS_AFTER: u64 = FIRST + 32;
/// Where the first one is held before a long call.
const MIDDLE: u64 = FIRST + 48;
/// Where the first one is held before it does anything. The host's answer to the news that it has begun comes meanwhile.
const START: u64 = FIRST + 40;
/// Those before a sleep come first.
/// Where the third thread is held on the second CPU.
const BUSY: u64 = FIRST + 56;
const PLACES: [u64; 8] = [
    AFTER, LATER, ITS_AFTER, BUSY, ITS_BEFORE, BEFORE, MIDDLE, START,
];
const HALF_IN_NANOS: u64 = 150_000;
const SLICE: Ticks = Ticks(10 * BRAKE.0);

/// Two threads on two CPUs. In each round the first one wakes the second, and that one wakes the first: futex(2). With pipes one byte
/// sometimes takes two wakes, because the reader comes while the writer still has the pipe.
struct Two {
    host: Host,
    slow: Slow,
}
/// Where other threads and processes can begin.
struct Others {
    /// It is held, and then ends.
    child: Begin,
    /// It may only run on the second CPU. It sleeps for half a brake, and is held there then.
    sleeper: Begin,
    /// It sleeps for two brakes on the first CPU's clock. Then it lets others run, may go on anywhere, and is held there too.
    wanderer: Begin,
}
impl Two {
    /// So many rounds. Then the first one wakes the second once more, makes this call, and ends the program.
    fn begin(rounds: u64, last: [u64; 3]) -> Two {
        Two::with_wakers(
            1,
            rounds,
            |all, _| all.0.push(Step::Call(last)),
            Family::leaves,
        )
    }
    /// So many threads take turns at being the first one, and each has as many rounds. The second one wakes the next of them each time.
    /// After them the first thread wakes the second once more and does this. It hears where a child can begin, which is held and then ends.
    /// The second one does that, once it is woken.
    fn with_wakers(
        wakers: u32,
        rounds: u64,
        first: impl FnOnce(&mut Family, Others),
        second: impl FnOnce(&mut Family),
    ) -> Two {
        let mut two = Two::before_the_start(wakers, rounds, first, second);
        let _begins = two.goes_on_from(START);
        two.is_at(BEFORE);
        two
    }
    /// The same, and only the first thread is there yet.
    fn before_the_start(
        wakers: u32,
        rounds: u64,
        first: impl FnOnce(&mut Family, Others),
        second: impl FnOnce(&mut Family),
    ) -> Two {
        let mut all = Family::new();
        let turn = |waker: u32| TURNS + 8 * waker;
        let child = all.here();
        all.comes_to(ITS_BEFORE);
        all.ends();
        let sleeper = all.here();
        all.runs_only_on(CpuSet::only(CpuId(1)));
        all.sleeps_for(HALF_IN_NANOS);
        all.comes_to(BUSY);
        all.leaves();
        let wanderer = all.here();
        all.runs_only_on(CpuSet::only(CpuId(0)));
        all.runs_only_on([0, 1].map(CpuId).into_iter().collect());
        all.sleeps_for(4 * HALF_IN_NANOS);
        all.does([SCHED_YIELD, 0, 0]);
        all.comes_to(BUSY);
        all.leaves();
        let begins = all.here();
        for waker in (1..wakers).chain([0]) {
            all.is_woken_and_wakes(turn(waker))
        }
        all.again(begins, rounds);
        all.waits_for_its_turn(ITS_TURN);
        second(&mut all);
        let second = begins;
        let others = (1..wakers).map(|waker| {
            let begins = all.here();
            all.waits_for_its_turn(turn(waker));
            all.wakes_the_second();
            all.comes_to(LATER);
            all.again(begins, rounds);
            all.leaves();
            begins
        });
        let others: Vec<_> = others.collect();
        let begins = all.here();
        all.0.push(Step::Store(OWN, 0)); // or it would be held twice, before the page is there and after
        all.comes_to(START);
        all.maps([MANY_PAGES, 4 * PAGE as u32], READS_AND_WRITES, 0, true);
        all.0.push(Step::Store(MANY_PAGES.into(), 0));
        all.adds(second, 2, NUMBER);
        for (n, other) in (0..).zip(others) {
            all.adds(other, 3 + n, NUMBER + 8 * (n + 1))
        }
        all.is_told(GETPID, 1); // a call that doesn't sleep, so the start of the others says nothing about the rounds
        let round = all.here();
        all.wakes_the_second();
        all.comes_to(LATER);
        all.waits_for_its_turn(turn(0));
        all.again(round, rounds);
        all.wakes_the_second();
        first(
            &mut all,
            Others {
                child,
                sleeper,
                wanderer,
            },
        );
        all.comes_to(LATER);
        all.ends();
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        PLACES.iter().for_each(|at| host.hold(*at));
        launch_linux(&mut host, 1, [1, 0, 0], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let two = Two { host, slow };
        two.is_at(START);
        two
    }
    fn is_at(&self, place: u64) {
        let _cpu = only_one_is_at(&self.host, place);
    }
    /// Whoever is held there goes on, until all others are held or sleep. Says how many CPUs were woken for it.
    fn goes_on_from(&mut self, place: u64) -> u64 {
        let wakes = |host: &Host| host.counts()[Count::Wake as usize];
        let before = wakes(&self.host);
        self.host.let_one_pass(place);
        self.slow.serve(&mut self.host, |_, _| ());
        wakes(&self.host) - before
    }
    /// The first one wakes the other, and computes for so long before it sleeps. Says how many CPUs that woke.
    fn there(&mut self, computes: Ticks) -> u64 {
        let wakes = self.goes_on_from(BEFORE);
        self.host.time_passes(computes);
        let _rang = self.host.ring_due();
        wakes + self.goes_on_from(AFTER) + self.goes_on_from(LATER)
    }
    /// And the second one, which sleeps at once.
    fn back(&mut self) -> u64 {
        let wakes = self.goes_on_from(ITS_BEFORE) + self.goes_on_from(ITS_AFTER);
        self.is_at(BEFORE);
        wakes
    }
    fn round(&mut self, computes: Ticks) -> [u64; 2] {
        [self.there(computes), self.back()]
    }
    /// Both have shown that they sleep soon, and then have saved up all that they can. That takes three rounds.
    fn is_ready(&mut self) {
        for _ in 0..3 {
            assert_eq!(self.round(NOW), [1, 1], "wakes before anybody is kept")
        }
        self.host.time_passes(ALL)
    }
    /// Time goes by, and each alarm rings that is due. Nobody who is held goes on.
    fn passes(&mut self, time: Ticks) {
        self.host.time_passes(time);
        let _rang = self.host.ring_due();
        self.slow.serve(&mut self.host, |_, _| ())
    }
    fn stands_at(&self, place: u64) -> bool {
        self.host.held().iter().any(|(_, held)| *held == place)
    }
    /// The second thread had saved up all that it can, and has waited for so long. It pays for all of that, and is kept again only once it
    /// has one whole brake. Not a tick earlier.
    fn has_paid_for(&mut self, waited: Ticks) {
        for _ in 0..2 {
            let _wakes = self.round(NOW);
        }
        let until = Ticks(20 * waited.0 - ALL.0 + ONE.0 - waited.0);
        self.passes(Ticks(until.0 - 1));
        // If that was long, a wake has to cross now anyway, to see how long it takes.
        let _wakes = self.round(NOW);
        assert_eq!(self.round(NOW)[0], 1, "wakes before the wait is paid for");
        self.passes(Ticks(1));
        assert_eq!(self.round(NOW)[0], 0, "wakes once it is")
    }
    fn end(mut self) {
        // Whoever is about to sleep goes first, or the other one would find nobody to wake.
        let is_held = |host: &Host, at| host.held().iter().any(|(_, held)| *held == at);
        let next = |host: &Host| PLACES.into_iter().find(|at| is_held(host, *at));
        while let Some(at) = next(&self.host) {
            let _wakes = self.goes_on_from(at);
        }
        assert_eq!(self.slow.news.last(), Some(&(1, EXITED)));
        stop(self.host)
    }
}
const NOW: Ticks = Ticks(0);
const HALF: Ticks = Ticks(BRAKE.0 / 2);
/// A call that does nothing much, and is over at once.
const NOTHING: [u64; 3] = [GETPID, 0, 0];
/// Where four pages are that only a long call writes.
const MANY_PAGES: u32 = 0x4000_0000;
/// Whose turn it is: a 1 there says so, and whoever comes takes it back. The second one's, and then those of all that wake it.
const ITS_TURN: u32 = WORD;
const TURNS: u32 = WORD + 0x40;
/// `PROT_READ | PROT_WRITE`
const READS_AND_WRITES: u32 = 3;
impl Family {
    fn wakes(&mut self, whom: u32) {
        self.0.push(Step::Store(whom.into(), 1));
        self.asks(futex(whom, WAKE | PRIVATELY, 1), so_many(1))
    }
    fn waits_for_its_turn(&mut self, at: u32) {
        self.does(futex(at, WAIT | PRIVATELY, 0));
        self.0.push(Step::Store(at.into(), 0))
    }
    fn sleeps_for(&mut self, nanos: u64) {
        self.puts(&[0, nanos]);
        self.does([super::sleeping::NANOSLEEP, TAKES.into(), 0])
    }
    fn runs_only_on(&mut self, cpus: CpuSet) {
        const SET_AFFINITY: u64 = 203;
        let mask = cpus.each().fold(0, |mask, cpu| mask | 1 << cpu.0);
        self.0.push(Step::Store(OWN + 64, mask));
        self.does([SET_AFFINITY, with_a_third(0, (OWN + 64) as u32), 8])
    }
    /// So many more rounds, in which the second one lets others run before it wakes the first.
    fn more_rounds(&mut self, rounds: u64) {
        let round = self.here();
        self.wakes_the_second();
        self.comes_to(LATER);
        self.waits_for_its_turn(TURNS);
        self.again(round, rounds)
    }
    /// The second one's part of them.
    fn is_woken_more(&mut self, rounds: u64) {
        let round = self.here();
        self.comes_to(ITS_BEFORE);
        self.does([SCHED_YIELD, 0, 0]);
        self.wakes(TURNS);
        self.comes_to(ITS_AFTER);
        self.waits_for_its_turn(ITS_TURN);
        self.again(round, rounds);
        self.leaves()
    }
    fn wakes_the_second(&mut self) {
        self.comes_to(BEFORE);
        self.wakes(ITS_TURN);
        self.comes_to(AFTER)
    }
    /// The second one's part of a round.
    fn is_woken_and_wakes(&mut self, whom: u32) {
        self.waits_for_its_turn(ITS_TURN);
        self.comes_to(ITS_BEFORE);
        self.wakes(whom);
        self.comes_to(ITS_AFTER)
    }
    /// All since then, until it was done so often.
    fn again(&mut self, first: Begin, rounds: u64) {
        self.0.push(Step::Repeat {
            back: self.here().0 - first.0,
            times: rounds - 1,
        })
    }
}

/// Each wakes the other one and sleeps at once. After two rounds both have shown it, and from the third on they save up. Much time goes by
/// in each round, so they would have saved up enough before, if anybody had begun earlier.
#[test]
fn the_first_wakes_cross() {
    alone("debts::the_first_wakes_cross", || {
        let mut two = Two::begin(20, NOTHING);
        let first = [(); 3].map(|()| {
            let wakes = two.round(NOW);
            two.host.time_passes(ALL);
            wakes
        });
        assert_eq!(first, [[1, 1]; 3], "wakes in the first three rounds");
        for _ in 0..16 {
            assert_eq!(two.round(NOW), [0, 0], "wakes in a later round")
        }
        two.end()
    })
}
/// The same, and no time goes by. So nobody has saved anything, and each wake crosses until that has changed.
#[test]
fn a_new_thread_has_saved_nothing() {
    alone("debts::a_new_thread_has_saved_nothing", || {
        let mut two = Two::begin(12, NOTHING);
        for _ in 0..10 {
            assert_eq!(two.round(NOW), [1, 1], "wakes for new threads")
        }
        two.host.time_passes(Ticks(ONE.0 - 1));
        assert_eq!(
            two.round(NOW),
            [1, 1],
            "wakes before a whole brake is saved"
        );
        two.host.time_passes(Ticks(1));
        assert_eq!(two.round(NOW), [0, 0], "wakes after that");
        two.end()
    })
}
/// The first one makes another call after its wake, and that one doesn't sleep. Then its CPU wakes the other CPU.
#[test]
fn a_waker_that_goes_on_pays() {
    alone("debts::a_waker_that_goes_on_pays", || {
        let mut two = Two::begin(3, NOTHING);
        two.is_ready();
        assert_eq!(
            two.goes_on_from(BEFORE),
            0,
            "wakes while it may still sleep"
        );
        assert_eq!(two.goes_on_from(AFTER), 1, "wakes for one that was owed");
        two.end()
    })
}
/// The next call isn't over for long. It looks after others in between, and its CPU pays then.
#[test]
fn a_long_call_pays_at_its_first_pause() {
    const LONG: u64 = 4 * PAGE as u64;
    /// The call has paused several times when it comes there.
    const LAST: u64 = MANY_PAGES as u64 + LONG - PAGE as u64;
    alone("debts::a_long_call_pays_at_its_first_pause", || {
        let mut two = Two::begin(3, [GETRANDOM, MANY_PAGES.into(), LONG]);
        two.is_ready();
        assert_eq!(
            two.goes_on_from(BEFORE),
            0,
            "wakes while it may still sleep"
        );
        two.host.hold(LAST);
        // The second thread may sleep once more while the call changes their memory, so there may be two.
        assert_ne!(
            two.goes_on_from(AFTER),
            0,
            "wakes before a long call is over"
        );
        assert!(two.host.held().iter().any(|(_, at)| *at == LAST));
        two.host.let_go(LAST);
        two.slow.serve(&mut two.host, |_, _| ());
        two.end()
    })
}
/// The first one computes after its wake. The alarm rings a tenth of a slice later, and not before.
#[test]
fn the_brake_rings() {
    alone("debts::the_brake_rings", || {
        let mut two = Two::begin(4, NOTHING);
        two.is_ready();
        // No older alarm is left, which would ring instead.
        let _old = two.host.ring_due();
        two.slow.serve(&mut two.host, |_, _| ());
        assert_eq!(
            two.goes_on_from(BEFORE),
            0,
            "wakes while it may still sleep"
        );
        two.host.time_passes(Ticks(BRAKE.0 - 1));
        assert_eq!(two.host.ring_due(), 0, "alarms before the limit");
        two.host.time_passes(Ticks(1));
        assert_eq!(two.host.ring_due(), 1, "alarms for a CPU that owes a wake");
        assert_eq!(two.goes_on_from(AFTER), 1, "wakes at the limit");
        two.end()
    })
}
/// The first one sleeps a little later than another CPU would have needed, which is no time at all here. So its CPU puts nothing off. The
/// second one always sleeps soon, and its CPU puts nothing off either, because whom it wakes works for long and has a CPU to itself.
#[test]
fn who_sleeps_late_owes_nothing() {
    alone("debts::who_sleeps_late_owes_nothing", || {
        let mut two = Two::begin(8, NOTHING);
        for _ in 0..8 {
            let [there, back] = two.round(Ticks(5));
            two.host.time_passes(ALL); // so nobody is spared because it has saved nothing
            assert_eq!(there, 1, "wakes by one that sleeps late");
            assert_eq!(back, 1, "wakes for one that works for long")
        }
        two.end()
    })
}
/// The first one has shown it, and computes once. That costs one brake. It has to show it twice again, and nobody carries it until then.
#[test]
fn one_wrong_guess_takes_it_away() {
    alone("debts::one_wrong_guess_takes_it_away", || {
        let mut two = Two::begin(8, NOTHING);
        two.is_ready();
        assert_eq!(two.round(BRAKE), [1, 1], "wakes with a wrong guess");
        assert_eq!(two.round(NOW), [1, 1], "wakes after a wrong guess");
        assert_eq!(two.round(NOW), [1, 0], "wakes until it has shown it again");
        assert_eq!(two.round(NOW), [0, 0], "wakes once it has");
        two.end()
    })
}
/// The second thread wakes the first one by its own end: the first one waits for that, as pthread_join(3) does. Whoever leaves may still have
/// much to do, so this wake isn't put off, although both have shown that they sleep soon.
#[test]
fn who_leaves_owes_nothing() {
    alone("debts::who_leaves_owes_nothing", || {
        let mut two = Two::with_wakers(
            1,
            3,
            |all, _| all.joins(2, NUMBER),
            |all| {
                all.comes_to(ITS_BEFORE);
                all.leaves()
            },
        );
        two.is_ready();
        let there = two.goes_on_from(BEFORE) + two.goes_on_from(AFTER);
        assert_eq!(there, 0, "wakes for the one that leaves");
        assert_eq!(
            two.goes_on_from(ITS_BEFORE),
            1,
            "wakes by the one that leaves"
        );
        two.end()
    })
}
/// The first thread lends its memory to a child, and sleeps until that one has ended. It has shown that it sleeps soon and may be kept, but
/// its child is new and leaves for good. So neither the child's first run nor the end of the loan is put off. Two rules forbid each: whoever
/// is new hasn't shown anything and has saved nothing, and whoever leaves is in no call and hasn't shown anything.
#[test]
fn a_loan_begins_and_ends_at_once() {
    alone("debts::a_loan_begins_and_ends_at_once", || {
        let lends = |all: &mut Family, others: Others| {
            all.comes_to(LATER);
            all.waits_for_its_turn(TURNS);
            all.comes_to(MIDDLE);
            all.lends(VFORK, others.child, 3)
        };
        let wakes_and_leaves = |all: &mut Family| {
            all.comes_to(ITS_BEFORE);
            all.wakes(TURNS);
            all.leaves()
        };
        let mut two = Two::with_wakers(1, 3, lends, wakes_and_leaves);
        two.is_ready();
        assert_eq!(two.there(NOW), 0, "wakes while it may still sleep");
        // The second thread is gone after this. So its CPU has nobody, and nobody owes a wake.
        let _wakes = two.goes_on_from(ITS_BEFORE);
        two.is_at(MIDDLE);
        assert_eq!(two.goes_on_from(MIDDLE), 1, "wakes for a child's first run");
        assert_eq!(
            two.goes_on_from(ITS_BEFORE),
            1,
            "wakes at the end of a loan"
        );
        two.end()
    })
}
/// The second thread reads its input, and the host's answer comes while the first one is in the middle of a long call on the same CPU. That
/// CPU wakes the second one, but the first one hasn't. So it needn't sleep now, and is trusted at its next own wake.
#[test]
fn the_hosts_wake_isnt_the_programs() {
    alone("debts::the_hosts_wake_isnt_the_programs", || {
        let mut two = two_and_a_wake_from_outside(|all| {
            all.0.push(Step::Call([READ, with_a_third(0, 1), OWN]))
        });
        two.host.let_one_pass(ITS_AFTER);
        let asked = two.slow.keep_the_recv(&mut two.host);
        assert_eq!(asked.cpu, only_one_is_at(&two.host, MIDDLE), "on one CPU");
        let late = two.host.answer_ahead(asked, refused(HostError::Closed)); // the end of its input
        is_still_trusted(&mut two);
        if let Some(late) = late {
            two.host.interrupts(late)
        }
        two.end()
    })
}
/// The same with a time: the second one sleeps for a millisecond, and nobody interrupts the CPU when that is over.
#[test]
fn the_clocks_wake_isnt_the_programs() {
    const A_MILLISECOND: Ticks = Ticks(FakeCpu::HZ / 1000);
    alone("debts::the_clocks_wake_isnt_the_programs", || {
        let mut two = two_and_a_wake_from_outside(|all| {
            all.puts(&[0, 1_000_000]);
            all.does([super::sleeping::NANOSLEEP, TAKES.into(), 0])
        });
        assert_eq!(two.goes_on_from(ITS_AFTER), 0, "wakes while it sleeps");
        two.host.time_passes(A_MILLISECOND);
        is_still_trusted(&mut two);
        two.end()
    })
}
/// Both are on one CPU. The second one has woken the first, and is about to sleep in this way. The first one is before a long call then.
fn two_and_a_wake_from_outside(sleeps: impl FnOnce(&mut Family)) -> Two {
    let first = |all: &mut Family, _| {
        all.waits_for_its_turn(TURNS);
        all.comes_to(MIDDLE);
        let long = [GETRANDOM, MANY_PAGES.into(), 4 * PAGE as u64];
        all.0.push(Step::Call(long));
        all.wakes_the_second()
    };
    let second = |all: &mut Family| {
        all.comes_to(ITS_BEFORE);
        all.wakes(TURNS);
        all.comes_to(ITS_AFTER);
        sleeps(all);
        all.waits_for_its_turn(ITS_TURN);
        all.leaves()
    };
    let mut two = Two::with_wakers(1, 3, first, second);
    two.is_ready();
    for at in [BEFORE, AFTER, ITS_BEFORE] {
        assert_eq!(two.goes_on_from(at), 0, "wakes while both sleep soon")
    }
    two
}
fn is_still_trusted(two: &mut Two) {
    // The CPU that is woken takes it, or this one does and gives the program away. Either way the program has done nothing.
    assert_ne!(two.goes_on_from(MIDDLE), 0, "wakes from outside");
    assert_eq!(
        two.goes_on_from(BEFORE),
        0,
        "wakes by one that has shown it"
    );
}
/// Two rounds in which nobody computes, and one in which the first one does, over and over: each time it looks as if it slept soon. The
/// second one waits for it twice, which takes all that it has saved. Then 20 brakes have to go by, and there are only ten.
#[test]
fn who_is_wrong_each_time_seldom_owes() {
    alone("debts::who_is_wrong_each_time_seldom_owes", || {
        is_wrong_each_time(1, |_, _| ())
    })
}
/// Three threads do so in turns, and all wake the same one. It loses no more than with one of them.
#[test]
fn many_who_are_wrong_cost_no_more() {
    alone("debts::many_who_are_wrong_cost_no_more", || {
        is_wrong_each_time(3, |_, _| ())
    })
}
/// Another program starts each time just before the brake would ring, and takes the CPU of whoever computes. That makes no difference to
/// the one that waits.
#[test]
fn who_loses_its_cpu_isnt_forgiven() {
    let mut nothing = Family::new();
    let begins = nothing.here();
    nothing.ends();
    alone("debts::who_loses_its_cpu_isnt_forgiven", || {
        is_wrong_each_time(1, |host, n| {
            launch_linux(host, 2 + n, [0; 3], &program(&nothing.0, begins.0))
        })
    })
}
fn is_wrong_each_time(wakers: u32, mut meanwhile: impl FnMut(&mut Host, u32)) {
    let times = 10 / wakers;
    let mut two = Two::with_wakers(wakers, 3 + 3 * u64::from(times), |_, _| (), Family::leaves);
    let all_of_them = |two: &mut Two, computes| {
        for _ in 0..wakers {
            let _wakes = two.round(computes);
        }
    };
    (0..3).for_each(|_| all_of_them(&mut two, NOW));
    two.host.time_passes(ALL);
    let mut put_off = 0;
    for n in 0..times {
        (0..2).for_each(|_| all_of_them(&mut two, NOW));
        for waker in 0..wakers {
            put_off += 1 - two.goes_on_from(BEFORE);
            two.host.time_passes(Ticks(BRAKE.0 - 1));
            let _rang = two.host.ring_due();
            meanwhile(&mut two.host, n * wakers + waker);
            let _later = two.goes_on_from(AFTER) + two.goes_on_from(LATER);
            let _back = two.back();
        }
    }
    assert_eq!(
        put_off, 2,
        "wakes put off by a program that is wrong each time"
    );
    two.end()
}

/// Three threads wake one, and each of the four works for some time after that, or not. Often the guess is right, and sometimes the waker
/// goes on for a whole slice, because the host holds its CPU up. The test adds up by itself what each has lost, and doesn't ask the kernel.
/// Before each wait that is no more than a twentieth of the time that has gone by.
#[test]
fn nobody_loses_more_than_a_twentieth() {
    const WAKERS: usize = 3;
    const TIMES: usize = 400;
    alone("debts::nobody_loses_more_than_a_twentieth", || {
        let rounds = 3 + TIMES as u64;
        let mut two = Two::with_wakers(WAKERS as u32, rounds, |_, _| (), Family::leaves);
        for _ in 0..3 * WAKERS {
            let _wakes = two.round(NOW);
        }
        // The one that is woken by all is the last.
        let (mut dice, mut lost, mut time) = (Dice(1), [0u64; WAKERS + 1], 0u64);
        let (mut right, mut wrong) = (0, 0);
        let works = [0, 0, 0, 0, 0, 0, 0, BRAKE.0 / 2, SLICE.0];
        for n in 0..TIMES * WAKERS {
            let sides = [
                ([BEFORE, AFTER, LATER].as_slice(), ITS_BEFORE, WAKERS),
                (&[ITS_BEFORE, ITS_AFTER], BEFORE, (n + 1) % WAKERS),
            ];
            for (places, woken, who) in sides {
                let _wakes = two.goes_on_from(places[0]);
                let was_kept = !two.stands_at(woken);
                let work = works[dice.below(works.len())];
                if was_kept {
                    assert!(
                        20 * lost[who] <= time,
                        "thread {who} has lost {} of {time} ticks, and waits again",
                        lost[who]
                    );
                    lost[who] += work;
                    *(if work == 0 { &mut right } else { &mut wrong }) += 1
                }
                two.passes(Ticks(work));
                time += work;
                for at in &places[1..] {
                    let _wakes = two.goes_on_from(*at);
                }
                assert!(two.stands_at(woken), "it has come by now");
            }
            let rest = [0, 0, BRAKE.0][dice.below(3)];
            two.passes(Ticks(rest));
            time += rest
        }
        assert!(right >= 100 && wrong >= 20, "{right} and {wrong}");
        two.end()
    })
}
/// The host holds up the CPU of the waker for 10 ms, and the brake rings on that one. So nobody ends the debt before.
#[test]
fn who_waits_for_long_pays_for_all_of_it() {
    const LONG: Ticks = Ticks(FakeCpu::HZ / 100);
    alone("debts::who_waits_for_long_pays_for_all_of_it", || {
        let mut two = Two::begin(10, NOTHING);
        two.is_ready();
        assert_eq!(two.round(LONG), [1, 1], "wakes with a wrong guess");
        two.has_paid_for(LONG);
        two.end()
    })
}
/// The next call takes three brakes and doesn't pause meanwhile. The alarm rings in the middle, and only the call's end looks at it. That
/// is a limit which we don't have, and whoever has waited pays for all of it too.
#[test]
fn a_call_without_a_pause_is_paid_for() {
    const LONG: Ticks = Ticks(3 * BRAKE.0);
    const THERE: u64 = MANY_PAGES as u64;
    alone("debts::a_call_without_a_pause_is_paid_for", || {
        let first = |all: &mut Family, _| {
            all.0.push(Step::Call([GETRANDOM, THERE, 8]));
            all.comes_to(LATER);
            all.waits_for_its_turn(TURNS);
            all.more_rounds(6)
        };
        let mut two = Two::with_wakers(1, 3, first, |all| all.is_woken_more(7));
        two.is_ready();
        assert_eq!(
            two.goes_on_from(BEFORE),
            0,
            "wakes while it may still sleep"
        );
        two.host.hold(THERE);
        assert_eq!(two.goes_on_from(AFTER), 0, "wakes while it's in the call");
        two.is_at(THERE);
        two.passes(LONG);
        two.host.let_go(THERE);
        two.slow.serve(&mut two.host, |_, _| ());
        assert!(two.stands_at(ITS_BEFORE), "the end of the call has paid");
        let _wakes = two.goes_on_from(LATER) + two.back();
        two.has_paid_for(LONG);
        two.end()
    })
}
/// The brake rings, and by then no CPU sleeps any more: a third thread computes on the other one. So the wait goes on until the first
/// one sleeps, which is a whole slice later. Without the guess there would have been none. It is all paid for.
#[test]
fn a_debt_that_nobody_can_pay_costs_a_slice() {
    alone("debts::a_debt_that_nobody_can_pay_costs_a_slice", || {
        let first = |all: &mut Family, others: Others| {
            all.runs_only_on(CpuSet::only(CpuId(0)));
            all.comes_to(LATER);
            all.waits_for_its_turn(TURNS);
            all.adds(others.sleeper, 3, NUMBER + 8);
            all.more_rounds(9)
        };
        let mut two = Two::with_wakers(1, 3, first, |all| all.is_woken_more(10));
        two.is_ready();
        // The third thread begins to sleep after the first of these, and both show again that they sleep soon.
        for _ in 0..3 {
            let _wakes = two.round(NOW);
        }
        assert_eq!(
            two.goes_on_from(BEFORE),
            0,
            "wakes while it may still sleep"
        );
        two.passes(HALF);
        assert!(two.stands_at(BUSY), "the other CPU has work now");
        two.passes(HALF);
        let _nobody = two.goes_on_from(AFTER);
        assert!(!two.stands_at(ITS_BEFORE), "no CPU sleeps");
        // No alarm: the first one has to sleep before the second goes on, or that one wakes nobody.
        two.host.time_passes(SLICE);
        let _sleeps = two.goes_on_from(LATER);
        assert!(two.stands_at(ITS_BEFORE), "it has the first one's CPU");
        let _other = two.goes_on_from(BUSY);
        let _back = two.back();
        two.has_paid_for(Ticks(BRAKE.0 + SLICE.0));
        two.end()
    })
}
/// A slice ends in the middle of a debt. It began when another thread wanted a CPU, and that one has had the other CPU since. So the
/// debt is paid then, long before the brake, and the program keeps its CPU, because nobody else wants that.
#[test]
fn a_slice_ends_in_the_middle_of_a_debt() {
    const SOON: Ticks = Ticks(100);
    alone("debts::a_slice_ends_in_the_middle_of_a_debt", || {
        let first = |all: &mut Family, others: Others| {
            all.runs_only_on(CpuSet::only(CpuId(0)));
            all.comes_to(LATER);
            all.waits_for_its_turn(TURNS);
            all.adds(others.sleeper, 3, NUMBER + 8);
            all.adds(others.wanderer, 4, NUMBER + 16);
            all.more_rounds(2);
            all.comes_to(MIDDLE);
            all.more_rounds(2)
        };
        let mut two = Two::with_wakers(1, 3, first, |all| all.is_woken_more(5));
        two.is_ready();
        // After these both have shown again that they sleep soon. The first one may only run on its own CPU, so each wake crosses.
        for _ in 0..2 {
            let _wakes = two.round(NOW);
        }
        let _wakes = two.there(NOW);
        let _wakes = two.goes_on_from(ITS_BEFORE) + two.goes_on_from(ITS_AFTER);
        two.passes(HALF);
        assert!(
            two.stands_at(MIDDLE) && two.stands_at(BUSY),
            "the second one sleeps, and another has its CPU"
        );
        // Now the fourth one's time comes. It takes the first one's CPU and gives it back at once, while it still wants one. So the first
        // one's slice begins. Then the other CPU is free, and takes the fourth.
        two.passes(ALL);
        for at in [MIDDLE, BUSY, BUSY] {
            let _wakes = two.goes_on_from(at);
        }
        two.passes(Ticks(SLICE.0 - SOON.0));
        assert_eq!(
            two.goes_on_from(BEFORE),
            0,
            "wakes while it may still sleep"
        );
        let turns = |two: &Two| two.host.counts()[Count::Switch as usize];
        let before = turns(&two);
        two.host.time_passes(SOON);
        assert_eq!(two.host.ring_due(), 1, "alarms at the end of a slice");
        assert_eq!(two.goes_on_from(AFTER), 1, "wakes at the end of a slice");
        assert!(
            two.stands_at(LATER) && two.stands_at(ITS_BEFORE),
            "both go on"
        );
        assert_eq!(
            turns(&two) - before,
            1,
            "a CPU has another thread: only the woken one's"
        );
        two.end()
    })
}
/// The first crossing took long, because the host was busy. After that all guesses are right, and the first thread always sleeps a quarter as
/// late as that. A wake crosses every 96 ms all the same, and each takes no time. So after some of them, this isn't soon any more.
#[test]
fn a_crossing_is_measured_again() {
    const LONG: Ticks = Ticks(1_000);
    const FRESH_FOR: Ticks = Ticks(320 * BRAKE.0);
    alone("debts::a_crossing_is_measured_again", || {
        let mut two = Two::before_the_start(1, 30, |_, _| (), Family::leaves);
        let other = CpuId(1 - only_one_is_at(&two.host, START).0);
        two.host.hold_woken(other);
        let _begins = two.goes_on_from(START);
        two.passes(LONG);
        two.host.let_go_woken(other);
        two.slow.serve(&mut two.host, |_, _| ());
        two.is_at(BEFORE);
        let late = Ticks(LONG.0 / 4);
        for _ in 0..3 {
            let _wakes = two.round(late);
        }
        two.passes(ALL);
        assert_eq!(two.round(late), [0, 0], "wakes while that late is soon");
        let mut kept = 0;
        for _ in 0..12 {
            two.passes(Ticks(FRESH_FOR.0 + 1));
            let _crosses = two.round(late);
            kept = 1 - two.round(late)[0]
        }
        assert_eq!(kept, 0, "wakes put off by what was measured long ago");
        two.end()
    })
}
