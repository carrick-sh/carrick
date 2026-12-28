//! Loom scenarios for [`WallTimes`]: somebody goes to sleep until a time on the wall clock, as the clock is set, as the alarm rings, or
//! as somebody wakes it at the gate where it sleeps too.
use super::platform::{Loom, World, cpu, drain, go, join, top, whole};
use crate::time::{Reads, WallTimes};
use carrick_sync::{Alerts, Ended, Others, Ticks, Until, Watch, wait_any_of};
use carrick_wire::{WallDeadline, WallTime};
use core::pin::pin;
use loom::sync::{
    Arc,
    atomic::{AtomicU32, Ordering::SeqCst},
};

scenarios! {
    a_setting_beside_going_to_sleep = setting_beside_sleep::<ONE>, Some(3), Some(3);
    an_earlier_one_comes_as_the_alarm_rings = earlier_beside_ring::<ONE>, Some(2), Some(2);
    a_time_comes_and_nobody_sets_the_clock = time_comes::<ONE>, Some(3), Some(3);
    a_kill_beside_a_setting = kill_beside_setting::<ONE>, Some(3), Some(3);
}
const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};

/// A wall clock that shows what it was set to. Until 10 it's 3 ticks, and until 20 it's 5.
struct Shows(Arc<AtomicU32>);
impl Reads for Shows {
    fn shows(&self) -> WallTime {
        WallTime(self.0.load(SeqCst).into())
    }
    fn when(&self, wall: WallTime) -> WallDeadline {
        if self.shows() >= wall {
            return WallDeadline::Reached;
        }
        match wall.0 {
            10 => WallDeadline::At(Ticks(3)),
            20 => WallDeadline::At(Ticks(5)),
            _ => WallDeadline::Never,
        }
    }
}
struct Machine<const ONE: bool> {
    all: &'static WallTimes<Shows, Loom<ONE>>,
    shows: Arc<AtomicU32>,
    world: std::sync::Arc<World<ONE>>,
}
impl<const ONE: bool> Clone for Machine<ONE> {
    fn clone(&self) -> Self {
        Machine {
            all: self.all,
            shows: self.shows.clone(),
            world: self.world.clone(),
        }
    }
}
impl<const ONE: bool> Machine<ONE> {
    fn new() -> Self {
        let world = World::new();
        let shows = Arc::new(AtomicU32::new(0));
        let all = Box::leak(Box::new(WallTimes::new(Shows(shows.clone()))));
        Machine { all, shows, world }
    }
    fn sleeps(&self, who: usize, wall: i64) -> Result<usize, Ended> {
        let me = self.world.me(who);
        let watch = pin!(Watch::new(&self.all.gate, &me, WallTime(wall)));
        let others = Others {
            set: &[watch.as_ref()],
            joined: &|at| self.all.reckons(at, false),
        };
        let done = wait_any_of(&mut top(), &me, others, FOREVER);
        self.all.reckons(&mut top(), false);
        done
    }
    fn is_set(&self, to: u32) {
        self.shows.store(to, SeqCst);
        self.all.reckons(&mut top(), false);
        drain();
    }
    /// All other threads have ended.
    fn ends(self) {
        drain();
        assert!(
            self.all.rings_at(&mut top()).is_none(),
            "an alarm for nobody"
        );
        // SAFETY: it came from a `Box`, and nobody else has it any more.
        drop(unsafe { Box::from_raw(core::ptr::from_ref(self.all).cast_mut()) });
    }
}

/// In every order it wakes.
fn setting_beside_sleep<const ONE: bool>() {
    let it = Machine::<ONE>::new();
    let sleeper = go!([it] it.sleeps(0, 99));
    it.is_set(99);
    assert!(join(sleeper).is_ok());
    it.ends();
}
/// The alarm is set for one, and rings as another comes that wants an earlier time.
fn earlier_beside_ring<const ONE: bool>() {
    let it = Machine::<ONE>::new();
    let late = go!([it] it.sleeps(0, 20));
    let early = go!([it] it.sleeps(1, 10));
    it.is_set(20);
    assert!(join(late).is_ok());
    assert!(join(early).is_ok());
    it.ends();
}
/// Only the alarm says so. It's set for the later one as the earlier one comes.
fn time_comes<const ONE: bool>() {
    let it = Machine::<ONE>::new();
    let late = go!([it] it.sleeps(0, 20));
    let early = go!([it] it.sleeps(1, 10));
    it.shows.store(20, SeqCst);
    it.world.tick();
    drain();
    assert!(join(late).is_ok());
    assert!(join(early).is_ok());
    it.ends();
}
fn kill_beside_setting<const ONE: bool>() {
    let it = Machine::<ONE>::new();
    let sleeper = go!([it] it.sleeps(0, 99));
    let killer = go!([it] it.world.word[0].kill(&mut top()));
    it.is_set(99);
    assert!(matches!(join(sleeper), Ok(_) | Err(Ended::Killed(_))));
    join(killer);
    it.ends();
}
