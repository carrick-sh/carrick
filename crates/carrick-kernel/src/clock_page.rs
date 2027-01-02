//! A page that shows programs the time. Some programs read it from their memory, and never ask the kernel. The kernel writes the page, and
//! they can only read it. Each container has a page of its own, and nothing is promised between two of them: if a program in one tells one in
//! another that a moment has come, the second one's page may still be up to a step older.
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
#![expect(
    clippy::disallowed_types,
    reason = "the page's partner is a program, which reads it at any time"
)]
use crate::time::{Now, Times};
use carrick_arch::{Arch, Pages, Rights, Ticks};
use carrick_mem::{
    LivePage, Mapped, Mark, NewMapping, PageNr, Pool, Pooled, Ref, Source, Sys, TakeError, as_dyn,
};
use carrick_sync::{At, AtomU64, Drain, MayAllocate, Owed, Platform, SpinLock};
use carrick_wire::{Atomics, Shared, atomics, low_half, order, wrong};
use core::{
    num::NonZeroU64,
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
    time::Duration,
};

/// The door writes the page if it's so old. That costs a short lock and some stores, and only a program that comes past the door pays.
const STEP_AT_THE_DOOR: Duration = Duration::from_millis(1);
/// While a program computes, the times stand still for so long, and then an alarm brings it to the door. Each one costs it a trip or three out
/// of the machine.
const STEP_OF_A_PROGRAM: Duration = Duration::from_millis(4);

/// Where the times stand in a page, and how they are written there.
pub trait ClockFace: Send + Sync {
    /// Writes both times. Nobody else writes meanwhile, but programs read all the while. It only stores: it takes no lock, and never waits.
    /// `A` is the CPU that it runs on, for [`Halves::show`].
    fn show<A: Arch>(&self, now: Now);
}

atomics! {
    /// A number of 64 bits, for two kinds of readers. One reads the first 8 bytes at once. The other can only read halves: it reads the high one,
    /// the low one and then the high one again behind them, and begins anew if the two high ones differ.
    ///
    /// It takes 12 bytes, and may begin at any multiple of 4. What that means for the first kind of reader is in [`Arch::store_halves`].
    ///
    /// The second kind never takes halves of two numbers for one if the CPU stores the first 8 bytes in one step, or shows the low half first. A
    /// CPU that makes two steps of it and shows the high half first isn't covered: the reader can find the new high half twice, and the old low
    /// one between them. That number is up to 2³² too large. `core.md`, 10.3, says which CPUs promise one step.
    pub struct Halves {
        both: [AtomicU32; 2],
        high_again: AtomicU32,
    }
}
impl Halves {
    /// Only one at a time may do this.
    ///
    /// Bare: whatever number the page's readers want.
    pub fn show<A: Arch>(&self, value: u64) {
        in_order::<AtomicU64, _>(&self.high_again, value, || {
            A::store_halves(&self.both, value)
        })
    }
}
/// Whoever has read a new half in `both` finds the new high one behind them. So nobody takes halves of two numbers for one, but for the case
/// in [`Halves`].
///
/// Bare: whatever number the page's readers want, and its high half.
pub(crate) fn in_order<W: AtomU64, N: Shared<u32>>(
    high_again: &N,
    value: u64,
    both: impl FnOnce(),
) {
    if wrong!(TheThirdHalfComesLast) {
        both();
        return high_again.store(low_half(value >> 32), Relaxed);
    }
    high_again.store(low_half(value >> 32), Relaxed);
    if !wrong!(TheThirdHalfComesWhenItLikes) {
        W::fence(Release)
    }
    both()
}

/// Where the pages of a personality come from, one for each container. The personality says where the times stand in them: `F`.
pub struct ClockPages<S: Sys, F: ClockFace + Atomics + 'static> {
    pool: Pool<ClockPage<S, LivePage<S, F>>>,
    /// Bare: so many ticks has a second.
    hz: NonZeroU64,
}
impl<S: Sys, F: ClockFace + Atomics> ClockPages<S, F> {
    /// Bare: so many ticks has a second.
    pub(crate) fn new(hz: NonZeroU64) -> Self {
        ClockPages {
            pool: Pool::new::<S>(),
            hz,
        }
    }
    /// For a new container, in [`Personality::admit`](crate::Personality::admit).
    pub fn new_page<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
    ) -> Result<ClockMemory<S, F>, TakeError> {
        let page = ClockPage::new(LivePage::new(at)?, self.hz);
        Ok(ClockMemory(Ref::new(at, &self.pool, page)?))
    }
}
/// What a personality has of a container's page: where the times go, and how a program gets to see it. Each process that has the page keeps one
/// of these in its role, and a copy of the process gets a clone. The page goes with the last of them and the last mapping.
pub struct ClockMemory<S: Sys, F: ClockFace + Atomics + 'static>(Ref<ClockPage<S, LivePage<S, F>>>);
impl<S: Sys, F: ClockFace + Atomics> Clone for ClockMemory<S, F> {
    fn clone(&self) -> Self {
        ClockMemory(self.0.clone())
    }
}
impl<S: Sys, F: ClockFace + Atomics> ClockMemory<S, F> {
    /// So many pages does its mapping have.
    pub const PAGES: Pages = Pages(1);
    /// For [`ProcessRole::clock_page`](crate::ProcessRole::clock_page).
    pub fn page(&self) -> Ref<ClockPage<S>> {
        as_dyn!(self.0.clone(), ClockPage<S>)
    }
    /// For whatever else stands in the page. The personality writes that before the container's first program runs.
    pub fn values(&self) -> &F {
        self.0.face.values()
    }
    /// The page as a program gets it, wherever its personality puts it. Nobody can ever write there, not even a call for the program, and a
    /// copy of the process has the same page.
    pub fn mapping(&self, mark: Mark) -> NewMapping<S> {
        let reads = Rights {
            write: wrong!(ProgramsWriteTheClock),
            execute: false,
        };
        NewMapping {
            rights: Some(reads),
            mark,
            what: Mapped::Shared(Source {
                object: self.0.face.object().clone(),
                first: PageNr(0),
                most: Rights {
                    write: reads.write || wrong!(ProgramsMayAskToWriteTheClock),
                    execute: false,
                },
                keeps: None,
            }),
        }
    }
}
/// What a [`ClockPage`] calls to write its times: [`ClockFace::show`], for the CPU of this machine.
pub trait Shows: Send + Sync {
    fn shows(&self, now: Now);
}
impl<S: Sys, F: ClockFace + Atomics + 'static> Shows for LivePage<S, F> {
    fn shows(&self, now: Now) {
        self.values().show::<S::A>(now)
    }
}

/// The page of one container.
pub struct ClockPage<P: Platform, F: ?Sized = dyn Shows> {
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
    longest: Ticks,
    /// The last one, so that a page of any personality is a page.
    face: F,
}
impl<S: Sys, F: ClockFace + Atomics + 'static> Pooled for ClockPage<S, LivePage<S, F>> {
    /// No program has it any more. The page itself may still be mapped, and that has a count of its own.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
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

impl<P: Platform, F: Shows> ClockPage<P, F> {
    /// Bare: so many ticks has a second.
    pub(crate) fn new(face: F, hz: NonZeroU64) -> Self {
        let never = if wrong!(ANewPageIsWritten) { 0 } else { NEVER };
        let ticks = |step| Ticks::after(step, hz).unwrap_or(Ticks(1));
        ClockPage {
            lock: SpinLock::new(),
            begun: P::U64::new(0),
            done: P::U64::new(never),
            version: P::U64::new(0),
            step: ticks(STEP_AT_THE_DOOR),
            longest: ticks(STEP_OF_A_PROGRAM),
            face,
        }
    }
}
impl<P: Platform, F: Shows + ?Sized> ClockPage<P, F> {
    /// A program that has the page goes on after this. `now` is this CPU's counter, read just before. Says whether it has written the page.
    ///
    /// Nobody has a spinlock here, as the token says.
    ///
    /// Bare: which atomics the wall's clock has. The model has others.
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
    /// Bare: as in [`door`](Self::door).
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
    ///
    /// Bare: as in [`door`](Self::door).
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
            return self.face.shows(shows);
        }
        self.face.shows(shows);
        done()
    }
    /// When a program that goes on now has to come past the door again.
    pub(crate) fn is_old_at(&self, now: Ticks) -> Ticks {
        let after = |tick: u64| tick.saturating_add(self.longest.0);
        let by_the_page = after(self.done.load(Relaxed));
        // Somebody may be writing it just now, and has been overtaken by us.
        Ticks(if by_the_page > now.0 && by_the_page != NEVER {
            by_the_page
        } else {
            after(now.0)
        })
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

    struct Wall(AtomicU64);
    impl Shows for Wall {
        fn shows(&self, now: Now) {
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
            let page = ClockPage::<Loom<true>, _>::new(Wall(AtomicU64::new(0)), hz);
            let writes = page.door(&mut top().lend(), Ticks(3), &Owed::new(), &times);
            assert!(writes, "a program finds a page that nobody has written");
            assert_eq!(page.face.0.load(Relaxed), 3);
            assert_eq!(times.at(Ticks(3)).wall, WallTime(3));
        })
    }
}
