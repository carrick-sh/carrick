//! The timer behind a timerfd rings at one CPU's clock, and meanwhile somebody else reads it, sets it, or closes it (`SLICE5.md`, 5.8).
//!
//! **It runs the library's own `bell.rs`,** compiled in here by its path. A second is one tick here, and each CPU has a clock of its own. So each knows
//! only how late it is there, and a ring may come long after somebody else has seen that time.
use super::{
    machine::{beside, it_is, join_all, kernel, nothing_is_left, start},
    platform::{Loom, SLEEPS, World, drain, has_the_second_clock, top, whole},
    wrong,
};
use bell::{Bell, SetTo};
use carrick_kernel::Moment;
use carrick_linux_abi::TimerCount;
use carrick_mem::{Pool, Ref};
use carrick_sync::{NextTime, Platform, Ticks, Until, Watched, wait_any};
use core::time::Duration;
use std::{
    boxed::Box,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
};

#[path = "../../src/bell.rs"]
pub(super) mod bell;

carrick_kernel::scenarios! {
    a_ring_beside_a_reader = a_ring_beside_a_reader::<SHIPS>, None;
    a_ring_beside_a_poll = a_ring_beside_a_poll::<SHIPS>, None;
    a_poll_before_the_ring = a_poll_before_the_ring::<SHIPS>, None;
    a_ring_beside_a_later_time = a_ring_beside_a_later_time::<SHIPS>, None;
    a_late_ring_beside_a_read = a_late_ring_beside_a_read::<SHIPS>, None;
    a_read_beside_the_next_setting = a_read_beside_the_next_setting::<SHIPS>, None;
    a_ring_beside_the_last_close = a_ring_beside_the_last_close::<SHIPS>, None;
}

/// **Not a rule of the timer, but a question to this model:** does it try an order in which somebody sleeps until the clock rings? Only if loom knows that
/// a look at the time meets the moment in which it gets later: `machine::Time`.
mod somebody_sleeps {
    use super::*;
    /// It says that nobody does, and stops.
    fn nobody_sleeps(scenario: fn()) {
        whole(scenario);
        let sleeps = carrick_model::story().iter().any(|(_, did)| *did == SLEEPS);
        assert!(!sleeps, "somebody sleeps until it rings")
    }
    carrick_model::stops! {
        a_reader_many = || nobody_sleeps(a_ring_beside_a_reader::<false>), "somebody sleeps until it rings";
        a_reader_ships = || nobody_sleeps(a_ring_beside_a_reader::<true>), "somebody sleeps until it rings";
        a_poll_many = || nobody_sleeps(a_ring_beside_a_poll::<false>), "somebody sleeps until it rings";
        a_poll_ships = || nobody_sleeps(a_ring_beside_a_poll::<true>), "somebody sleeps until it rings";
    }
}

/// The timer, and two threads.
struct Timerfd<const SHIPS: bool> {
    bell: Ref<Bell<Loom<SHIPS>>>,
    world: Arc<World<SHIPS>>,
}
impl<const SHIPS: bool> Clone for Timerfd<SHIPS> {
    fn clone(&self) -> Self {
        Timerfd {
            bell: self.bell.clone(),
            world: self.world.clone(),
        }
    }
}
const fn seconds(so_many: u64) -> Duration {
    Duration::from_secs(so_many)
}
impl<const SHIPS: bool> Timerfd<SHIPS> {
    /// It lets go of all before the end, and nothing is left of it.
    fn with(does: impl FnOnce(&Self)) {
        let world = World::new();
        start::<SHIPS>(|_, _| Ok(()));
        let pool: &'static Pool<_> = Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
        let bell = Ref::new(&mut top(), pool, Bell::new()).expect("there is memory");
        let it = Timerfd { bell, world };
        does(&it);
        join_all::<SHIPS>();
        drop(it);
        nothing_is_left::<SHIPS>()
    }
    /// It comes then, and every five seconds after that.
    fn sets(&self, then: u64) {
        let new = SetTo::Comes {
            then: Moment::since_zero(seconds(then)),
            every: seconds(5),
        };
        Bell::sets(&self.bell, &mut top(), kernel::<SHIPS>(), new);
    }
    fn reads(&self, who: usize, until: Option<Until>) -> TimerCount {
        let me = self.world.me(who);
        let got = Bell::read(&self.bell, &mut top(), &me, kernel::<SHIPS>(), until);
        got.expect("nobody kills it").unwrap_or(TimerCount::NONE)
    }
    /// What a poll asks.
    fn has_come(&self) -> bool {
        self.bell.has_come(&mut top(), kernel::<SHIPS>())
    }
    /// How long it is until the next one.
    fn is_left(&self) -> Duration {
        self.bell.asks(&mut top(), kernel::<SHIPS>()).left
    }
}
/// It's so late, and this CPU's clock hears of it.
fn rings_at<const SHIPS: bool>(now: u64) {
    it_is(Ticks(now));
    while Loom::<SHIPS>::clock().tick(&mut top(), Ticks(now)) == NextTime::ARest {}
    drain()
}

/// Somebody reads on another CPU, and sleeps if nothing has come yet. It hears of the first time, in any order.
fn a_ring_beside_a_reader<const SHIPS: bool>() {
    Timerfd::<SHIPS>::with(|it| {
        it.sets(5);
        let reader = it.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            let got = reader.reads(0, Some(Until::default()));
            assert_eq!(got, TimerCount::ONCE, "how often it has come");
            drop(reader)
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        it.bell.close(&mut top().lend())
    })
}
/// Somebody polls it on another CPU, sleeps if nothing has come yet, and hears of it. That takes nothing: a read still gets it.
fn a_ring_beside_a_poll<const SHIPS: bool>() {
    Timerfd::<SHIPS>::with(|it| {
        it.sets(5);
        let poller = it.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            let me = poller.world.me(0);
            if !poller.has_come() {
                let watch = pin!(poller.bell.watch(&me));
                let only = [watch.as_ref() as Pin<&dyn Watched<_>>];
                let came = wait_any(&mut top(), &me, &only, Until::default());
                assert!(matches!(came, Ok(0)), "nobody ends its wait: {came:?}")
            }
            assert!(poller.has_come(), "what a poll has found");
            drop(poller)
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        assert_eq!(it.reads(1, None), TimerCount::ONCE, "a poll has taken it");
        it.bell.close(&mut top().lend())
    })
}
/// Its time has come, and its CPU's clock hasn't rung yet. A poll on another CPU finds it all the same, as a read would. The ring comes at any moment, and
/// changes nothing.
fn a_poll_before_the_ring<const SHIPS: bool>() {
    Timerfd::<SHIPS>::with(|it| {
        it.sets(5);
        assert!(!it.has_come(), "it comes too early");
        it_is(Ticks(5));
        let poller = it.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            assert!(poller.has_come(), "a poll waits for the ring");
            drop(poller)
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        assert_eq!(it.reads(1, None), TimerCount::ONCE, "how often it has come");
        it.bell.close(&mut top().lend())
    })
}
/// The second CPU sets it to a time that is far away. A ring that comes late doesn't count for that one.
fn a_ring_beside_a_later_time<const SHIPS: bool>() {
    Timerfd::<SHIPS>::with(|it| {
        it.sets(5);
        let other = it.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            other.sets(50);
            drop(other)
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        assert_eq!(
            it.reads(1, None),
            TimerCount::NONE,
            "it rang for a time that was gone"
        );
        assert_eq!(it.is_left(), seconds(45), "what is left");
        it.bell.close(&mut top().lend())
    })
}
/// The first CPU's clock calls at 5. On the second one it's 12 already, and somebody reads there. That sets it again, for 15. At 22 somebody reads
/// once more. Each of the four times is in one of the two reads.
fn a_late_ring_beside_a_read<const SHIPS: bool>() {
    Timerfd::<SHIPS>::with(|it| {
        it.sets(5);
        let reader = it.clone();
        let has_read = Arc::new(Mutex::new(TimerCount::NONE));
        let says = has_read.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            it_is(Ticks(12));
            *says.lock().unwrap() = reader.reads(0, None);
            drop(reader)
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        assert_eq!(*has_read.lock().unwrap(), TimerCount::once_and(1), "by 12");
        it_is(Ticks(22));
        assert_eq!(it.reads(1, None), TimerCount::once_and(1), "since then");
        assert_eq!(it.is_left(), seconds(3), "it has lost its beat");
        it.bell.close(&mut top().lend())
    })
}
/// Somebody reads on another CPU. It comes at 5, and then somebody sets it again, to that same time. Each setting has come once, and what nobody
/// has read of the first one is gone. So no read says two.
fn a_read_beside_the_next_setting<const SHIPS: bool>() {
    Timerfd::<SHIPS>::with(|it| {
        it.sets(5);
        let reader = it.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            let got = reader.reads(0, Some(Until::default()));
            assert_eq!(got, TimerCount::ONCE, "one read has two settings");
            drop(reader)
        });
        rings_at::<SHIPS>(5);
        it.sets(5);
        join_all::<SHIPS>();
        it.bell.close(&mut top().lend())
    })
}
/// Its last descriptor goes on one CPU as the other one's clock calls. Neither clock has it after that.
fn a_ring_beside_the_last_close<const SHIPS: bool>() {
    Timerfd::<SHIPS>::with(|it| {
        it.sets(5);
        let last = it.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            last.bell.close(&mut top().lend());
            drop(last)
        });
        rings_at::<SHIPS>(5)
    })
}
