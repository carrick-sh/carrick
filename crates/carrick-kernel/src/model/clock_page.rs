//! A page that shows the time, beside whoever hears from the kernel what time it is (#5402). The clocks, the sleep, the page and the wall's
//! setting are the real ones. Each CPU's counter is a number that the scenario gives it, so one can be behind.
//!
//! **What it can't see:** a store that some CPU makes in two steps, because loom has none. If such a CPU shows
//! the high half first, a reader can be wrong ([`Halves`](crate::Halves)). Here the first two of the three halves of a number
//! come in one step, as all CPUs promise it at a multiple of 8.
use super::platform::{Atom, Loom, Seat, World, cpu, go, join, top, whole};
use crate::{
    ClockPage,
    clock_page::{Shows, in_order},
    time::{Now, Times, WallWaiters},
};
use carrick_sync::{At, Ended, Gate, ObjectL, Owed, Ticks, Top, Until};
use carrick_wire::{Setting, Shared, WallClock, WallTime, WallVersion, low_half};
use loom::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering, fence},
};
use std::{num::NonZeroU64, ops::ControlFlow, time::Duration};

scenarios! {
    a_sleep_ends_at_a_cpu_that_is_behind = sleep_ends_elsewhere::<SHIPS>, None, None;
    a_sleep_is_over_before_it_begins = sleep_is_over::<SHIPS>, None, None;
    a_sleep_ends_beside_a_door = sleep_ends_beside_a_door::<SHIPS>, Some(2), Some(2);
    a_sleep_ends_and_its_cpu_writes_first = its_cpu_writes_first::<SHIPS>, Some(3), Some(3);
    who_has_slept_tells_another = who_has_slept_tells::<SHIPS>, None, None;
    two_hear_of_moments_in_any_order = two_hear_of_moments::<SHIPS>, None, None;
    another_process_begins_beside_a_sleep = another_process_begins::<SHIPS>, None, None;
    a_wake_beside_the_end_of_its_time = wake_beside_the_end::<SHIPS>, Some(3), Some(3);
    a_sleep_that_was_prolonged_ends = prolonged::<SHIPS>, None, None;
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

pub(super) struct Number(AtomicU32);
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
pub(super) struct Long(AtomicU64);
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
/// The clock on the wall, with atomics of the model's. It's there until the run is over.
pub(super) fn a_wall() -> &'static WallClock<Number, Long> {
    Box::leak(Box::new(WallClock::new(
        |v| Number(AtomicU32::new(v)),
        |v| Long(AtomicU64::new(v)),
    )))
}
/// The page. Its times have no order of their own, as the weakest personality may write them, and a program reads them.
struct Face {
    since_zero: AtomicU64,
    wall: AtomicU64,
}
impl Shows for &'static Face {
    fn shows(&self, now: Now) {
        let nanos = u64::try_from(now.since_zero.as_nanos()).expect("the counter is small");
        self.since_zero.store(nanos, Ordering::Relaxed);
        self.wall
            .store(now.wall.0.cast_unsigned(), Ordering::Relaxed)
    }
}
struct Machine<const SHIPS: bool> {
    face: &'static Face,
    owed: &'static Owed<Loom<SHIPS>>,
    page: ClockPage<Loom<SHIPS>, &'static Face>,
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
            page: ClockPage::new(face, HZ),
            times: Times {
                hz: HZ,
                wall: a_wall(),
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
fn sleeps<const SHIPS: bool>(
    world: &World<SHIPS>,
    machine: &Machine<SHIPS>,
    until: u64,
    goes_on_at: usize,
) {
    let never = Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(WallWaiters::new());
    seat(world).moves_to.set(goes_on_at);
    let until = Until {
        deadline: Some(Ticks(until)),
        ..Until::default()
    };
    let ended = never.wait(
        &mut top(),
        &world.me(0).owing(machine.owed),
        WallVersion(0),
        until,
    );
    assert!(matches!(ended, Err(Ended::TimedOut)), "{ended:?}")
}
fn seat<const SHIPS: bool>(world: &World<SHIPS>) -> &Seat {
    world.word[0].seat()
}
const EARLY: &str = "the page is older than the end of a sleep";

/// A thread sleeps, and goes on at a CPU whose counter isn't there yet.
fn sleep_ends_elsewhere<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let end = FIRST + 100;
    let first = go!([world] {
        let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    });
    sleeps(&world, &machine, end, 1);
    machine.door(end - 30);
    assert!(machine.shows() >= end, "{EARLY}");
    join(first)
}
/// The CPU's clock is past its end already when it joins that. So no timer ever fires.
fn sleep_is_over<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let end = FIRST + 100;
    let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    sleeps(&world, &machine, end, 0);
    // It's at the same CPU, so no counter is behind. But the page isn't a step old.
    machine.door(end + 7);
    assert!(machine.shows() >= end, "{EARLY}")
}
/// The same as the first, and the page is a step old by then. So another CPU writes it for a program of its own, at a time before the
/// sleep's end.
fn sleep_ends_beside_a_door<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let end = OLD + 100;
    let other = go!([machine] machine.door(end - 50));
    let first = go!([world] {
        let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    });
    sleeps(&world, &machine, end, 1);
    machine.door(end - 30);
    assert!(machine.shows() >= end, "{EARLY}");
    join(first);
    join(other)
}
/// The CPU whose timer fires goes on with a program too, and writes the page. The one that has slept may find it written.
fn its_cpu_writes_first<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let end = FIRST + 100;
    let first = go!([world, machine] {
        let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
        machine.door(end + 6)
    });
    sleeps(&world, &machine, end, 1);
    machine.door(end - 30);
    assert!(machine.shows() >= end, "{EARLY}");
    join(first)
}
/// Whoever has slept writes a word, and another thread that finds it goes past the door at a CPU that is behind. So whoever hears that a moment
/// has come notes it before it tells anybody.
fn who_has_slept_tells<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let told = Arc::new(AtomicU64::new(0));
    let end = FIRST + 100;
    let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    let other = go!([machine, told] {
        let told = told.load(Ordering::Acquire);
        machine.door(end - 30);
        assert!(machine.shows() >= told, "the page is older than what another thread has told")
    });
    sleeps(&world, &machine, end, 0);
    told.store(end, Ordering::Release);
    join(other)
}
/// Another thread asks whether an earlier moment has come, and notes that before, after or between.
fn two_hear_of_moments<const SHIPS: bool>() {
    beside_a_sleep::<SHIPS>(|owed, end| owed.has_come(Ticks(end - 40)))
}
/// Another process of the container gets the page, such as a child.
fn another_process_begins<const SHIPS: bool>() {
    beside_a_sleep::<SHIPS>(|owed, _| owed.is_wanted())
}
/// A thread sleeps, and goes on at a CPU whose counter isn't there yet. Another one of its container does this meanwhile, whose second
/// argument is the sleep's end.
fn beside_a_sleep<const SHIPS: bool>(does: fn(&Owed<Loom<SHIPS>>, u64)) {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let end = FIRST + 100;
    let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    let other = go!([machine] does(machine.owed, end));
    sleeps(&world, &machine, end, 1);
    machine.door(end - 30);
    assert!(machine.shows() >= end, "{EARLY}");
    join(other)
}
/// Somebody wakes it just as its time is over. If it says that the time was over, its page is as late. If it says that it was woken, it has
/// told nobody of a time.
fn wake_beside_the_end<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let gate = Arc::new(Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(
        WallWaiters::new(),
    ));
    let end = FIRST + 100;
    let clock = go!([world] {
        let _ = world.clock(0).tick(&mut top(), Ticks(end + 5));
    });
    let other = go!([gate] WallWaiters::wake_older(&gate, &mut top(), || WallVersion(2), |_| ()));
    let until = Until {
        deadline: Some(Ticks(end)),
        ..Until::default()
    };
    let me = world.me(0).owing(machine.owed);
    let ended = gate.wait(&mut top(), &me, WallVersion(0), until);
    machine.door(end - 30);
    match ended {
        Ok(_) => (),
        Err(Ended::TimedOut) => assert!(machine.shows() >= end, "{EARLY}"),
        Err(other) => panic!("nobody ends it: {other:?}"),
    }
    join(clock);
    join(other)
}
/// Its time is over, and it sleeps on until a later one, without leaving its line.
fn prolonged<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let world = World::new();
    let never = Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(WallWaiters::new());
    let [first, end] = [FIRST + 50, FIRST + 100].map(Ticks);
    let _ = world.clock(0).tick(&mut top(), Ticks(end.0 + 5));
    let until = Until {
        deadline: Some(first),
        ..Until::default()
    };
    let mut later = Some(end);
    let me = world.me(0).owing(machine.owed);
    let goes_on = |_: &mut At<'_, Top>, why| match later.take() {
        Some(later) => ControlFlow::Continue(Some(later)),
        None => ControlFlow::Break(why),
    };
    let want = |_: &mut _, _: &mut At<'_, _>| Ok::<_, ()>(WallVersion(0));
    let ended = never.wait_with_rearm(&mut top(), &me, until, want, goes_on);
    assert!(ended.is_ok_and(|ended| ended.is_err()), "nobody wakes it");
    machine.door(end.0 - 30);
    assert!(machine.shows() >= end.0, "{EARLY}")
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
