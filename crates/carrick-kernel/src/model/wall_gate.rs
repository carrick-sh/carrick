//! Who sleeps until a time on the wall clock, beside whoever comes, leaves or sets that clock (`SLICE5.md`, 5.W, layer 2). The gate, its alarm, the
//! CPUs' clocks and the setting that the host shares are the real ones. The counter is a number that the scenario moves, a tick for each
//! nanosecond, and both CPUs read the same.
//!
//! A sleeper whose alarm nobody sets sleeps for ever, and loom says so.
use super::{
    clock_page::{Long, Number, a_wall},
    platform::{Loom, Ref, World, cpu, drain, go, has_the_second_clock, join, top, whole},
};
use crate::{time::Times, wall::Sleepers};
use carrick_arch::Ticks;
use carrick_sync::{At, Drain, Ended, Node, Observer, Until, WallL};
use carrick_wire::{Setting, WallClock, WallTime};
use loom::sync::atomic::AtomicU64;
use std::{
    convert::Infallible,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::SeqCst},
    },
    vec::Vec,
};

scenarios! {
    an_earlier_one_comes = earlier::<SHIPS>, Some(2);
    the_clock_goes_ahead = ahead::<SHIPS>, Some(3);
    the_clock_goes_ahead_as_the_first_comes = ahead_as_one_comes::<SHIPS>, Some(3);
    the_clock_goes_back = back::<SHIPS>, Some(3);
    one_comes_after_the_clock_went_back = comes_after_back::<SHIPS>, Some(3);
    an_earlier_one_comes_beside_a_ring = earlier_beside_a_ring::<SHIPS>, Some(3);
    the_first_is_killed_beside_a_ring = killed_beside_a_ring::<SHIPS>, Some(2);
    more_are_due_than_a_hold_looks_at = many_are_due::<SHIPS>, Some(2);
    the_last_one_leaves = last_leaves::<SHIPS>, Some(3);
    another_one_leaves_as_one_is_due = leaves_as_one_is_due::<SHIPS>, None;
    the_last_goes_with_a_late_ring = last_goes_with_a_late_ring::<SHIPS>, Some(3);
    one_who_has_gone_costs_a_look = gone_costs_a_look::<SHIPS>, Some(3);
}

type Wall<const SHIPS: bool> = &'static Sleepers<Loom<SHIPS>, Number, Long>;
type Its<const SHIPS: bool> = crate::wall::Wall<Loom<SHIPS>, Number, Long>;
const HZ: NonZeroU64 = NonZeroU64::new(1_000_000_000).expect("a second has some");

loom::lazy_static! {
    /// One of loom's, so that it tries both orders of a step of the time and of whoever reads it.
    static ref NOW: AtomicU64 = AtomicU64::new(0);
}
/// Always the newest, also on another CPU.
fn counter() -> Ticks {
    Ticks(NOW.fetch_add(0, SeqCst))
}
struct Machine<const SHIPS: bool> {
    world: Arc<World<SHIPS>>,
    host: &'static WallClock<Number, Long>,
    wall: Wall<SHIPS>,
}
impl<const SHIPS: bool> Clone for Machine<SHIPS> {
    fn clone(&self) -> Self {
        Machine {
            world: self.world.clone(),
            ..*self
        }
    }
}
impl<const SHIPS: bool> Machine<SHIPS> {
    /// The counter and the wall clock show 0.
    fn new() -> Self {
        let host = a_wall();
        let wall: Wall<SHIPS> = std::boxed::Box::leak(std::boxed::Box::new(Sleepers::new(
            Times { hz: HZ, wall: host },
            counter,
        )));
        wall.begins(&mut top().lend());
        Machine {
            world: World::new(),
            host,
            wall,
        }
    }
    /// The host's clock shows so much more than the counter from now on. If somebody waits, the host says so, and the kernel hears it.
    fn is_set(&self, ahead: i64) {
        self.host.set(Setting::always(WallTime(ahead)));
        if self.host.has_waiters() {
            self.wall.the_clock_was_set(&mut top().lend())
        }
    }
    fn shows(&self) -> WallTime {
        self.host.get().shows(counter(), HZ)
    }
    /// So late is it now, and whatever alarm is due rings. One ring may set another alarm, which may be due as well.
    fn it_is(&self, now: u64) {
        NOW.swap(now, SeqCst);
        for _ in 0..2 {
            for cpu in [0, 1] {
                self.world.clock(cpu).tick(&mut top(), Ticks(now));
                drain()
            }
        }
    }
    /// The `nth` thread sleeps until the wall clock shows this.
    fn sleeps(&self, nth: usize, until: i64) {
        let me = self.world.me(nth);
        let ended = (self.wall.gate()).wait(&mut top(), &me, WallTime(until), Until::default());
        assert!(ended.is_ok(), "{ended:?}");
        assert!(self.shows() >= WallTime(until), "{EARLY}")
    }
    /// An object that sleeps until then, and how often it was told.
    fn has_a_bell(&self, until: i64) -> (Ref<Bell<SHIPS>>, Arc<AtomicU32>) {
        let rung = Arc::new(AtomicU32::new(0));
        let bell = Ref::new(Bell {
            node: Node::new(),
            rung: rung.clone(),
        });
        self.enrols(&bell, until);
        (bell, rung)
    }
    fn enrols(&self, bell: &Ref<Bell<SHIPS>>, until: i64) {
        let gate = self.wall.gate();
        gate.enrol(
            &mut top(),
            bell,
            |it: &Bell<SHIPS>| &it.node,
            WallTime(until),
        )
    }
    /// Nobody sleeps any more, so nothing may be left of the alarm.
    fn is_over(self) {
        drain();
        assert!(
            !self.host.has_waiters(),
            "the host still has to say that its clock was set"
        );
        for cpu in [0, 1] {
            let next = self.world.clock(cpu).tick(&mut top(), counter());
            assert_eq!(next, None, "an alarm is set, and nobody sleeps")
        }
    }
}
const EARLY: &str = "it wakes before the clock shows its time";

/// One sleeps until 9 on the other CPU, and this one until 5. It's 5 for as long as this one sleeps.
fn earlier<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let later = go!([it] {
        has_the_second_clock();
        it.sleeps(0, 9)
    });
    let time = go!([it] it.it_is(5));
    it.sleeps(1, 5);
    join(time);
    it.it_is(9);
    join(later);
    it.is_over()
}
/// One sleeps until 100, and nobody comes or leaves. At 5 the clock is set to show 100.
fn ahead<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let one = go!([it] it.sleeps(0, 100));
    it.is_set(95);
    it.it_is(5);
    join(one);
    it.is_over()
}
/// The same, and the clock is set on another CPU as the sleeper comes.
fn ahead_as_one_comes<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let host = go!([it] {
        has_the_second_clock();
        it.is_set(100)
    });
    it.sleeps(0, 100);
    join(host);
    it.is_over()
}
/// One sleeps until 10. The clock is set back by 5, and nobody says so. At 10 it shows 5, and the alarm rings, as another CPU looks at the gate.
fn back<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let (bell, rung) = it.has_a_bell(10);
    it.host.set(Setting::always(WallTime(-5)));
    let other = go!([it] {
        has_the_second_clock();
        it.wall.the_clock_was_set(&mut top().lend())
    });
    it.it_is(10);
    join(other);
    assert_eq!(rung.load(SeqCst), 0, "{EARLY}");
    it.it_is(15);
    assert_eq!(
        rung.load(SeqCst),
        1,
        "it sleeps on although its time has come"
    );
    drop(bell);
    it.is_over()
}
/// The clock has shown 5 as the alarm rang. It's set back by 4, and then one comes for 3.
fn comes_after_back<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let first = go!([it] it.sleeps(0, 5));
    it.it_is(5);
    join(first);
    it.host.set(Setting::always(WallTime(-4)));
    let one = go!([it] it.sleeps(1, 3));
    it.it_is(7);
    join(one);
    it.is_over()
}
/// The alarm rings at the first CPU for 5, and one comes at the second CPU for 6.
fn earlier_beside_a_ring<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let one = go!([it] it.sleeps(0, 9));
    let other = go!([it] {
        has_the_second_clock();
        it.sleeps(1, 6)
    });
    it.it_is(6);
    join(other);
    it.it_is(9);
    join(one);
    it.is_over()
}
/// One sleeps until 5 and is killed as the alarm rings. Another one sleeps until 9.
fn killed_beside_a_ring<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let one = go!([it] {
        let me = it.world.me(0);
        let ended = it.wall.gate().wait(&mut top(), &me, WallTime(5), Until::default());
        assert!(matches!(ended, Ok(()) | Err(Ended::Killed(_))), "{ended:?}")
    });
    let kill = go!([it] {
        has_the_second_clock();
        it.world.word[0].kill(&mut top())
    });
    let other = go!([it] it.sleeps(1, 9));
    it.it_is(5);
    join(kill);
    join(one);
    it.it_is(9);
    join(other);
    it.is_over()
}
/// An object that sleeps, such as a `timerfd`.
struct Bell<const SHIPS: bool> {
    node: Node<Its<SHIPS>, WallL, Loom<SHIPS>>,
    rung: Arc<AtomicU32>,
}
impl<const SHIPS: bool> Observer<Its<SHIPS>> for Bell<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, (): ()) {
        this.rung.fetch_add(1, SeqCst);
    }
}
/// Five are due at 5, and one hold looks at two of them. Between two holds there is a pause, although no hold takes any time here.
fn many_are_due<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let bells = Vec::from_iter((0..5).map(|_| it.has_a_bell(5)));
    let have_rung = || bells.iter().map(|(_, rung)| rung.load(SeqCst)).sum::<u32>();
    let mut before = 0;
    for ring in 0..3 {
        it.it_is(5 + ring * 50_000);
        let now = have_rung();
        assert!(
            (1..=2).contains(&(now - before)),
            "one ring lets {} go",
            now - before
        );
        before = now
    }
    assert_eq!(before, 5, "some sleep on");
    drop(bells);
    it.is_over()
}
/// One sleeps until 1,000 and is taken back.
fn last_leaves<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let (bell, _) = it.has_a_bell(1_000);
    assert_eq!(it.wall.gate().withdraw(&mut top(), &bell.node), None);
    drop(bell);
    it.is_over()
}
/// One sleeps until 5 and another one until 9. At 5, and before the alarm rings, the second one is taken back. That hold changes nothing for the
/// first one, but it has read the clock anew. So the first one goes with it.
fn leaves_as_one_is_due<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let [(first, rung), (second, _)] = [it.has_a_bell(5), it.has_a_bell(9)];
    NOW.swap(5, SeqCst);
    assert_eq!(it.wall.gate().withdraw(&mut top(), &second.node), None);
    drain();
    assert_eq!(rung.load(SeqCst), 1, "it's due, and sleeps on");
    drop((first, second));
    it.is_over()
}
/// The alarm rings at the first CPU for 5. The second CPU has taken that sleeper back meanwhile, and lets it sleep until 100. That sets the alarm
/// at its own clock. Then the clock is set to show 100, and the late ring lets the sleeper go.
fn last_goes_with_a_late_ring<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let (bell, rung) = it.has_a_bell(5);
    let other = go!([it, bell] {
        has_the_second_clock();
        // The ring may have been faster.
        let _it_was = it.wall.gate().withdraw(&mut top(), &bell.node);
        drain();
        it.enrols(&bell, 100);
        it.is_set(95);
        drain();
        drop(bell)
    });
    it.it_is(5);
    join(other);
    drain();
    assert!(
        rung.load(SeqCst) > 0,
        "it sleeps on although its time has come"
    );
    drop(bell);
    it.is_over()
}
/// One sleeps until 4 and two until 5. At 5 a hold begins, and in its middle the first one is killed. It still stands in the queue, and to find
/// that out is a look too. So only one of the others goes with this hold.
fn gone_costs_a_look<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let bells = [it.has_a_bell(5), it.has_a_bell(5)];
    let have_rung = || bells.iter().map(|(_, rung)| rung.load(SeqCst)).sum::<u32>();
    let has_come = Arc::new(AtomicU32::new(0));
    let one = go!([it, has_come] {
        let me = it.world.me(0);
        // This runs in the hold that queues it.
        let comes = |_: &mut Its<SHIPS>, _: &mut At<'_, _>| {
            // If its time has come by then, it goes at once.
            has_come.store(u32::from(counter() < Ticks(4)), SeqCst);
            Ok::<_, Infallible>(())
        };
        let Ok(ended) = it.wall.gate().wait_unless(&mut top(), &me, WallTime(4), Until::default(), comes);
        assert!(matches!(ended, Ok(()) | Err(Ended::Killed(_))), "{ended:?}")
    });
    NOW.swap(5, SeqCst);
    let was_there = it.wall.gate().with(&mut top(), |_, at| {
        it.world.word[0].kill(at);
        has_come.load(SeqCst) == 1
    });
    drain();
    if was_there {
        assert_eq!(have_rung(), 1, "one hold looks at two")
    }
    for later in [50_005, 100_005] {
        it.it_is(later)
    }
    assert_eq!(have_rung(), 2, "some sleep on");
    join(one);
    drop(bells);
    it.is_over()
}
