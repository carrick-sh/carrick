//! When a CPU puts off a wake, and for how long: `Desk::own_wake` in `sched.rs`. The clock stands still unless the test moves it, and each
//! program is held before and after its wakes, so nothing here hangs on who is faster. The orders between the CPUs are in `model/turns.rs`.
use super::{threads::*, *};

/// How long a CPU may owe a wake: a tenth of a slice of 3 ms.
const BRAKE: Ticks = Ticks(3 * FakeCpu::HZ / 1000 / 10);
/// How long a wrong guess counts, if it has cost a whole brake.
const COUNTS: u64 = 20;
/// Where the first one is held before it wakes the second one, and where after that. Later it sleeps until it's woken itself.
const BEFORE: u64 = FIRST;
const AFTER: u64 = FIRST + 8;
const LATER: u64 = FIRST + 16;
/// Where the second one is held once it has been woken, and after it has woken the first one.
const ITS_BEFORE: u64 = FIRST + 24;
const ITS_AFTER: u64 = FIRST + 32;
/// Where the first one is held before it does anything. The host's answer to the news that it has begun comes meanwhile.
const START: u64 = FIRST + 40;
/// Those before a sleep come first.
const PLACES: [u64; 6] = [AFTER, LATER, ITS_AFTER, ITS_BEFORE, BEFORE, START];

/// Two threads on two CPUs. In each round the first one wakes the second, and that one wakes the first: futex(2). With pipes one byte
/// sometimes takes two wakes, because the reader comes while the writer still has the pipe.
struct Two {
    host: Host,
    slow: Slow,
}
impl Two {
    /// So many rounds. Then comes one more, in which the first one makes this call too, after its wake and before it sleeps.
    fn begin(rounds: u64, last: [u64; 3]) -> Two {
        let mut all = Family::new();
        let second = all.here();
        let round = all.here();
        all.waits_for_its_turn(ITS_TURN);
        all.comes_to(ITS_BEFORE);
        all.wakes(TURN);
        all.comes_to(ITS_AFTER);
        all.again(round, rounds + 1);
        all.leaves();
        let begins = all.here();
        all.0.push(Step::Store(OWN, 0)); // or it would be held twice, before the page is there and after
        all.comes_to(START);
        all.maps([MANY_PAGES, 4 * PAGE as u32], READS_AND_WRITES, 0, true);
        all.adds(second, 2, NUMBER);
        all.is_told(GETPID, 1); // a call that doesn't sleep, so the start of the second one says nothing about the rounds
        let round = all.here();
        all.wakes_the_second();
        all.sleeps_now();
        all.again(round, rounds);
        all.wakes_the_second();
        all.0.push(Step::Call(last));
        all.sleeps_now();
        all.ends();
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        PLACES.iter().for_each(|at| host.hold(*at));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let mut two = Two { host, slow };
        two.is_at(START);
        let _begins = two.goes_on_from(START);
        two.is_at(BEFORE);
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
    /// So both have shown that they sleep soon.
    fn shows_it_twice(&mut self) {
        for _ in 0..2 {
            assert_eq!(self.round(NOW), [1, 1], "wakes before both have shown it")
        }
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
/// A call that does nothing much, and is over at once.
const NOTHING: [u64; 3] = [GETPID, 0, 0];
/// Where four pages are that only a long call writes.
const MANY_PAGES: u32 = 0x4000_0000;
/// Whose turn it is: a 1 there says so, and whoever comes takes it back.
const TURN: u32 = WORD;
const ITS_TURN: u32 = BESIDE;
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
    fn wakes_the_second(&mut self) {
        self.comes_to(BEFORE);
        self.wakes(ITS_TURN);
        self.comes_to(AFTER)
    }
    fn sleeps_now(&mut self) {
        self.comes_to(LATER);
        self.waits_for_its_turn(TURN)
    }
    /// All since then, until it was done so often.
    fn again(&mut self, first: Begin, rounds: u64) {
        self.0.push(Step::Repeat {
            back: self.here().0 - first.0,
            times: rounds - 1,
        })
    }
}

/// Each wakes the other one and sleeps at once. After two such rounds no CPU is woken any more.
#[test]
fn the_first_two_wakes_cross() {
    alone("debts::the_first_two_wakes_cross", || {
        let mut two = Two::begin(20, NOTHING);
        let first = [(); 2].map(|()| two.round(NOW));
        assert_eq!(first, [[1, 1]; 2], "wakes in the first two rounds");
        for _ in 0..18 {
            assert_eq!(two.round(NOW), [0, 0], "wakes in a later round")
        }
        two.end()
    })
}
/// The first one makes another call after its wake, and that one doesn't sleep. Then its CPU wakes the other CPU.
#[test]
fn a_waker_that_goes_on_pays() {
    alone("debts::a_waker_that_goes_on_pays", || {
        let mut two = Two::begin(2, NOTHING);
        two.shows_it_twice();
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
        let mut two = Two::begin(2, [GETRANDOM, MANY_PAGES.into(), LONG]);
        two.shows_it_twice();
        assert_eq!(
            two.goes_on_from(BEFORE),
            0,
            "wakes while it may still sleep"
        );
        two.host.hold(LAST);
        assert_eq!(
            two.goes_on_from(AFTER),
            1,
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
        let mut two = Two::begin(3, NOTHING);
        two.shows_it_twice();
        // No older alarm is left, which would ring instead.
        two.host.time_passes(Ticks(100 * BRAKE.0));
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
        two.shows_it_twice();
        two.host.time_passes(Ticks(COUNTS * BRAKE.0)); // so much may one guess cost
        assert_eq!(two.round(BRAKE), [1, 1], "wakes with a wrong guess");
        assert_eq!(two.round(NOW), [1, 1], "wakes after a wrong guess");
        assert_eq!(two.round(NOW), [1, 0], "wakes until it has shown it again");
        assert_eq!(two.round(NOW), [0, 0], "wakes once it has");
        two.end()
    })
}
/// Two rounds in which nobody computes, and one in which the first one does, over and over: each time it looks as if it slept soon. It may
/// guess wrong once from what it has saved, and once more. Then 20 brakes have to go by.
#[test]
fn who_is_wrong_each_time_seldom_owes() {
    const TIMES: u64 = 10;
    alone("debts::who_is_wrong_each_time_seldom_owes", || {
        let mut two = Two::begin(3 * TIMES, NOTHING);
        two.host.time_passes(Ticks(COUNTS * BRAKE.0));
        let mut put_off = 0;
        for _ in 0..TIMES {
            let _short = [(); 2].map(|()| two.round(NOW));
            let at_once = two.goes_on_from(BEFORE);
            put_off += 1 - at_once;
            two.host.time_passes(BRAKE);
            let _rang = two.host.ring_due();
            let later = two.goes_on_from(AFTER) + two.goes_on_from(LATER);
            assert_eq!(at_once + later, 1, "wakes in a long round");
            let _back = two.back();
        }
        assert_eq!(
            put_off, 2,
            "wakes put off by a program that is wrong each time"
        );
        two.end()
    })
}
