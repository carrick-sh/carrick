//! A page that shows the time, beside whoever hears from the kernel what time it is (#5402). The clocks, the sleep, the page and the wall's
//! setting are the real ones. Each CPU's counter is a number that the scenario gives it, so one can be behind.
//!
//! **What it can't see:** a store that some CPU makes in two steps, because loom has none. If such a CPU shows
//! the high half first, a reader can be wrong ([`Halves`](crate::Halves)). Here the first two of the three halves of a number
//! come in one step, as all CPUs promise it at a multiple of 8.
use super::platform::{Atom, Loom, Seat, World, cpu, go, join, top, whole};
use crate::{
    ClockPage,
    clock_page::in_order,
    time::{Now, Times, WallWaiters},
};
use carrick_sync::{Clock, Ended, Gate, ObjectL, Owed, Ticks, Until};
use carrick_wire::{Setting, Shared, WallClock, WallTime, WallVersion, low_half};
use loom::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering, fence},
};
use std::{num::NonZeroU64, time::Duration};

scenarios! {
    a_sleep_ends_at_a_cpu_that_is_behind = sleep_ends_elsewhere::<SHIPS>, None, None;
    a_sleep_is_over_before_it_begins = sleep_is_over::<SHIPS>, None, None;
    a_sleep_ends_beside_a_door = sleep_ends_beside_a_door::<SHIPS>, Some(2), Some(2);
    a_sleep_ends_and_its_cpu_writes_first = its_cpu_writes_first::<SHIPS>, Some(3), Some(3);
    two_doors_beside_a_reader = two_doors::<SHIPS>, Some(3), Some(3);
    a_call_beside_a_door = call_beside_a_door::<SHIPS>, None, None;
    the_wall_is_set_between_two_doors = wall_between_doors::<SHIPS>, None, None;
    three_halves_beside_a_reader = three_halves::<SHIPS>, None, None;
}

/// A counter with a tick for each nanosecond.
const HZ: NonZeroU64 = NonZeroU64::new(1_000_000_000).expect("a second has some");
/// When the page was written first, long after the counter was 0.
const FIRST: u64 = 5_000_000;
/// So long after that it's a step old.
const OLD: u64 = FIRST + 1_000_000;

struct Number(AtomicU32);
impl Shared<u32> for Number {
    fn load(&self, o: Ordering) -> u32 {
        self.0.load(o)
    }
    fn store(&self, v: u32, o: Ordering) {
        self.0.store(v, o)
    }
    fn fetch_add(&self, v: u32, o: Ordering) -> u32 {
        self.0.fetch_add(v, o)
    }
    fn fetch_sub(&self, v: u32, o: Ordering) -> u32 {
        self.0.fetch_sub(v, o)
    }
    fn fence() {
        fence(Ordering::SeqCst)
    }
}
struct Long(AtomicU64);
impl Shared<u64> for Long {
    fn load(&self, o: Ordering) -> u64 {
        self.0.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.0.store(v, o)
    }
    fn fetch_add(&self, v: u64, o: Ordering) -> u64 {
        self.0.fetch_add(v, o)
    }
    fn fetch_sub(&self, v: u64, o: Ordering) -> u64 {
        self.0.fetch_sub(v, o)
    }
    fn fence() {
        fence(Ordering::SeqCst)
    }
}
/// The page. Its times have no order of their own, as the weakest personality may write them, and a program reads them.
struct Face {
    since_zero: AtomicU64,
    wall: AtomicU64,
}
impl Face {
    fn show(&self, now: Now) {
        let nanos = u64::try_from(now.since_zero.as_nanos()).expect("the counter is small");
        self.since_zero.store(nanos, Ordering::Relaxed);
        self.wall
            .store(now.wall.0.cast_unsigned(), Ordering::Relaxed)
    }
}
struct Machine<const SHIPS: bool> {
    face: &'static Face,
    owed: &'static Owed<Loom<SHIPS>>,
    page: ClockPage<Loom<SHIPS>, Box<dyn Fn(Now) + Send + Sync>>,
    times: Times<Number, Long>,
}
impl<const SHIPS: bool> Machine<SHIPS> {
    /// A program has read the page already.
    fn new() -> Arc<Self> {
        let face: &Face = Box::leak(Box::new(Face {
            since_zero: AtomicU64::new(0),
            wall: AtomicU64::new(0),
        }));
        let owed: &Owed<_> = Box::leak(Box::new(Owed::new()));
        owed.is_wanted();
        let new = Arc::new(Machine {
            face,
            owed,
            page: ClockPage::new(Box::new(|now| face.show(now)), HZ),
            times: Times {
                hz: HZ,
                wall: Box::leak(Box::new(WallClock::new(
                    |v| Number(AtomicU32::new(v)),
                    |v| Long(AtomicU64::new(v)),
                ))),
            },
        });
        new.door(FIRST);
        assert_eq!(new.shows(), FIRST, "the first program finds the time");
        new
    }
    /// A program goes on at a CPU whose counter is there.
    fn door(&self, now: u64) {
        let _ = (self.page).door(&mut top().lend(), Ticks(now), self.owed, &self.times);
    }
    fn shows(&self) -> u64 {
        self.face.since_zero.load(Ordering::Relaxed)
    }
    fn shows_on_the_wall(&self) -> WallTime {
        WallTime(self.face.wall.load(Ordering::Relaxed).cast_signed())
    }
    /// What the kernel answers at a CPU whose counter is there.
    fn answers(&self, now: u64) -> u64 {
        self.page.now(Ticks(now)).0
    }
}
/// The first thread of `world` sleeps until then, by the clock of the first CPU, and goes on at that one.
fn sleeps<const SHIPS: bool>(world: &World<SHIPS>, until: u64, goes_on_at: usize) {
    let never = Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(WallWaiters::new());
    seat(world).moves_to.set(goes_on_at);
    let until = Until {
        deadline: Some(Ticks(until)),
        ..Until::default()
    };
    let ended = never.wait(&mut top(), &world.me(0), WallVersion(0), until);
    assert!(matches!(ended, Err(Ended::TimedOut)), "{ended:?}")
}
fn seat<const SHIPS: bool>(world: &World<SHIPS>) -> &Seat {
    world.word[0].seat()
}
const EARLY: &str = "the page is older than the end of a sleep";

/// A thread sleeps, and goes on at a CPU whose counter isn't there yet.
fn sleep_ends_elsewhere<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::with(|| Clock::owing(Ticks(0), machine.owed));
    let end = FIRST + 100;
    let first = go!([world] {
        let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    });
    sleeps(&world, end, 1);
    machine.door(end - 30);
    assert!(machine.shows() >= end, "{EARLY}");
    join(first)
}
/// The CPU's clock is past its end already when it joins that. So no timer ever fires.
fn sleep_is_over<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::with(|| Clock::owing(Ticks(0), machine.owed));
    let end = FIRST + 100;
    let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    sleeps(&world, end, 0);
    // It's at the same CPU, so no counter is behind. But the page isn't a step old.
    machine.door(end + 7);
    assert!(machine.shows() >= end, "{EARLY}")
}
/// The same as the first, and the page is a step old by then. So another CPU writes it for a program of its own, at a time before the
/// sleep's end.
fn sleep_ends_beside_a_door<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::with(|| Clock::owing(Ticks(0), machine.owed));
    let end = OLD + 100;
    let other = go!([machine] machine.door(end - 50));
    let first = go!([world] {
        let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    });
    sleeps(&world, end, 1);
    machine.door(end - 30);
    assert!(machine.shows() >= end, "{EARLY}");
    join(first);
    join(other)
}
/// The CPU whose timer fires goes on with a program too, and writes the page. The one that has slept may find it written.
fn its_cpu_writes_first<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::with(|| Clock::owing(Ticks(0), machine.owed));
    let end = FIRST + 100;
    let first = go!([world, machine] {
        let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
        machine.door(end + 6)
    });
    sleeps(&world, end, 1);
    machine.door(end - 30);
    assert!(machine.shows() >= end, "{EARLY}");
    join(first)
}
fn two_doors<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let first = go!([machine] machine.door(OLD + 20));
    let second = go!([machine] machine.door(OLD + 10));
    let [before, after] = [(); 2].map(|()| machine.shows());
    assert!(before <= after, "the page goes back");
    join(first);
    join(second);
    assert!(machine.shows() >= OLD, "nobody has written an old page")
}
/// A program reads the page and calls the kernel, on a CPU whose counter is behind. What it sleeps for begins then.
fn call_beside_a_door<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let other = go!([machine] machine.door(OLD + 50));
    let read = machine.shows();
    let answer = machine.answers(FIRST + 1);
    assert!(
        answer >= read,
        "a call answers less than the page has shown"
    );
    let time = Duration::from_nanos(100);
    let until = (machine.times).moment_after(Some(&machine.page), Ticks(FIRST + 1), time);
    let read = Duration::from_nanos(read);
    assert!(
        until.0 >= read + time,
        "a sleep begins before what the page has shown"
    );
    join(other)
}
/// The host sets its clock while a CPU writes the page. The next one that comes past the door sees to it.
fn wall_between_doors<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let zero = WallTime(1_000_000_000);
    let other = go!([machine] machine.door(OLD));
    machine.times.wall.set(Setting::always(zero));
    join(other);
    machine.door(OLD + 1);
    let shown = machine.shows_on_the_wall();
    assert!(
        shown >= zero,
        "the page shows the wall's time by an old setting"
    )
}
/// A program that can only read 32 bits at a time: the high half, the low one, and the high one again. If both high ones are the same, it
/// takes the number for one that somebody has written.
fn three_halves<const SHIPS: bool>() {
    /// Each half is another one in both.
    const NEW: u64 = 1 << 32 | 1;
    let (both, again) = (
        Arc::new(AtomicU64::new(0)),
        Arc::new(Number(AtomicU32::new(0))),
    );
    let writer = go!([both, again] {
        in_order::<Atom, _>(&*again, NEW, || both.store(NEW, Ordering::Relaxed))
    });
    let high = both.load(Ordering::Relaxed) >> 32;
    fence(Ordering::Acquire);
    let low = low_half(both.load(Ordering::Relaxed));
    fence(Ordering::Acquire);
    let is_whole = u64::from(again.load(Ordering::Relaxed)) == high;
    let number = high << 32 | u64::from(low);
    assert!(
        !is_whole || [0, NEW].contains(&number),
        "halves of two numbers: {number:#x}"
    );
    join(writer)
}
