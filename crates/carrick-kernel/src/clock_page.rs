//! A page that shows programs the time. Some programs read it from their memory, and never ask the kernel. The kernel writes the page, and
//! they can only read it.
//!
//! **Who writes.** Only [the door](ClockPage::door): a CPU that is about to go on with a program that has the page. No timer and no interrupt
//! does. An alarm only brings a program out that computes for long, and it goes back in through the door.
//!
//! **What holds:**
//! - Whoever hears from the kernel that a moment has come finds that moment in the page, or a later one: [`Owed`]. That goes for a thread
//!   that goes on at another CPU too, whose counter is a little behind.
//! - The page never goes back. Only the wall's time does, if somebody sets the host's clock back.
//! - Whoever reads the page and then asks the kernel hears no earlier time: [`ClockPage::now`].
//!
//! What stands where in the page is the personality's to say: [`ClockFace`].
use crate::time::{Now, Times};
use carrick_arch::Ticks;
use carrick_sync::{At, AtomU64, Drain, Owed, Platform, SpinLock};
use carrick_wire::{Shared, order, wrong};
use core::{
    num::NonZeroU64,
    sync::atomic::Ordering::{Acquire, Relaxed, Release},
    time::Duration,
};

/// The door writes the page if it's so old. That costs a short lock and some stores, and only a program that comes past the door pays.
const STEP_AT_THE_DOOR: Duration = Duration::from_millis(1);

/// Where the times stand in a page, and how they are written there.
pub trait ClockFace: Send + Sync {
    /// Writes both times. Nobody else writes meanwhile, but programs read all the while. It only stores: it takes no lock, and never waits.
    fn show(&self, now: Now);
}

/// The page of one personality. It lives as long as the machine.
pub struct ClockPage<P: Platform, F: ClockFace + ?Sized + 'static = dyn ClockFace> {
    /// Its own, so that the hold is short whatever else goes on. Nothing is taken inside it, and no interrupt takes it.
    lock: SpinLock<P>,
    /// The tick whose times are being written, or were last. It is there before any of them. So whoever has seen one of them finds
    /// this tick here, or a later one.
    begun: P::U64,
    /// The tick whose times are there for certain, or [`NEVER`].
    done: P::U64,
    /// By which setting of the wall clock they are.
    version: P::U64,
    step: Ticks,
    face: &'static F,
}
/// Nobody has written the page. The counter doesn't get there.
const NEVER: u64 = u64::MAX;

/// Whether the page has to be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Due {
    No,
    /// It's only old. So if somebody is writing it just now, that will do.
    Soon,
    /// The program may know already that it is wrong.
    Now,
}

impl<P: Platform, F: ClockFace + ?Sized> ClockPage<P, F> {
    pub(crate) fn new(face: &'static F, hz: NonZeroU64) -> Self {
        let never = if wrong!(ANewPageIsWritten) { 0 } else { NEVER };
        ClockPage {
            lock: SpinLock::new(),
            begun: P::U64::new(0),
            done: P::U64::new(never),
            version: P::U64::new(0),
            step: Ticks::after(STEP_AT_THE_DOOR, hz).unwrap_or(Ticks(1)),
            face,
        }
    }
    /// A program that has the page goes on after this. `now` is this CPU's counter, read just before. Says whether it has written the page.
    ///
    /// Nobody has a spinlock here, as the token says.
    pub(crate) fn door<N: Shared<u32>, W: Shared<u64>>(
        &self,
        _: &mut At<'_, Drain>,
        now: Ticks,
        owed: &Owed<P>,
        times: &Times<N, W>,
    ) -> bool {
        let writes = || {
            // Somebody else may have done it while we waited.
            let is_due = self.due(now, owed, times) != Due::No;
            if is_due {
                self.write(now, owed, times)
            }
            is_due
        };
        match self.due(now, owed, times) {
            Due::No => false,
            Due::Now | Due::Soon if wrong!(TwoWriteThePageAtOnce) => writes(),
            Due::Now if !wrong!(WhoIsOwedDoesntWait) => {
                // SAFETY: the token's holder has no spinlock, and `writes` neither sleeps nor takes one.
                unsafe { self.lock.hold_with(|tries| _ = P::try_again(tries), writes) }
            }
            // SAFETY: as above.
            Due::Now | Due::Soon => unsafe { self.lock.try_hold(writes) }.unwrap_or(false),
        }
    }
    fn due<N: Shared<u32>, W: Shared<u64>>(
        &self,
        now: Ticks,
        owed: &Owed<P>,
        times: &Times<N, W>,
    ) -> Due {
        // Whoever finds these two sees the times that belong to them.
        let done = self.done.load(order!(Acquire, DoneIsReadRelaxed));
        let version = self.version.load(Acquire);
        let owes = owed.latest().is_some_and(|owed| done < owed.0);
        if done == NEVER
            || owes && !wrong!(ThePageForgetsWhatItOwes)
            || version != u64::from(times.wall.version().0) && !wrong!(ANewSettingWaits)
        {
            Due::Now
        } else if now.0.saturating_sub(done) >= self.step.0 {
            Due::Soon
        } else {
            Due::No
        }
    }
    /// Only for whoever has the lock.
    fn write<N: Shared<u32>, W: Shared<u64>>(
        &self,
        now: Ticks,
        owed: &Owed<P>,
        times: &Times<N, W>,
    ) {
        // Another CPU's counter may be ahead of ours, and somebody may have heard of a moment by that one.
        let owed = owed
            .latest()
            .filter(|_| !wrong!(TheDoorWritesItsOwnCounter));
        let to = now
            .0
            .max(self.begun.load(Relaxed))
            .max(owed.map_or(0, |owed| owed.0));
        let (shows, version) = times.at_with_version(Ticks(to));
        self.begun.store(to, Relaxed);
        // Whoever has seen one of the times, and then looks at `begun` behind a fence of its own, finds it. The setting too.
        if !wrong!(TheTimesComeBeforeBegun) {
            P::U64::fence(Release)
        }
        let done = || {
            self.version.store(version.0.into(), Release);
            self.done.store(to, order!(Release, DoneIsSaidRelaxed))
        };
        if wrong!(DoneBeforeTheTimes) {
            done();
            return self.face.show(shows);
        }
        self.face.show(shows);
        done()
    }
    /// What time it is for a program that has the page: never less than it has read there. `now` is this CPU's counter.
    pub(crate) fn now(&self, now: Ticks) -> Ticks {
        if wrong!(TheCallForgetsThePage) {
            return now;
        }
        // The program has read the page before this, and a CPU may do that later than it says.
        if !wrong!(TheCallLooksTooEarly) {
            P::U64::fence(Acquire)
        }
        Ticks(now.0.max(self.begun.load(Relaxed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::platform::{Loom, top};
    use carrick_wire::{WallClock, WallTime};
    use core::sync::atomic::AtomicU64;

    struct Face(AtomicU64);
    impl ClockFace for Face {
        fn show(&self, now: Now) {
            self.0.store(now.wall.0.cast_unsigned(), Relaxed)
        }
    }
    /// The counter has only just begun, as it has when a machine starts. So nothing is a step old yet.
    #[test]
    fn the_first_program_finds_the_time() {
        loom::model(|| {
            static WALL: std::sync::LazyLock<WallClock> =
                std::sync::LazyLock::new(|| WallClock::new(|_| 0.into(), |_| 0.into()));
            let hz = NonZeroU64::new(1_000_000_000).expect("a second has some");
            let times = Times { hz, wall: &WALL };
            let face: &Face = std::boxed::Box::leak(std::boxed::Box::new(Face(AtomicU64::new(0))));
            let page = ClockPage::<Loom<true>, _>::new(face, hz);
            let writes = page.door(&mut top().lend(), Ticks(3), &Owed::new(), &times);
            assert!(writes, "a program finds a page that nobody has written");
            assert_eq!(face.0.load(Relaxed), 3);
            assert_eq!(times.at(Ticks(3)).wall, WallTime(3));
        })
    }
}
