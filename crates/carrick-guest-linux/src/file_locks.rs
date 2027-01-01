//! The locks that flock(2) puts on a file, and who waits for them.
//!
//! **A lock belongs to an open file,** and not to a descriptor or a thread. So each open file has one row here, a [`Lock`], made at its first
//! `flock`. It goes with its open file, and with that whatever it still had.
//!
//! **Only whoever asks for a lock takes it,** under the one short lock of [`Locks`]. Nobody is handed one while they sleep. Whoever waits hears
//! that something was let go, and asks again. So a signal or a kill that ends a wait takes nothing from anybody, and nothing has to be passed on.
//! Each hold does the same few steps, however many open files have a lock or wait for one.
//!
//! **Nobody has a place in line.** Linux lets a shared lock go past somebody who waits to be alone: `file_locks` in `programs` has asked it.
//!
//! **From one kind to the other,** an open file first lets go of what it has, and then asks. With `LOCK_NB` it may end up with neither. So two that
//! both have a shared lock and both want to be alone never wait for each other for ever.
//!
//! A loom model compiles this file too, by its path (`tests/model/file_locks.rs`).
use super::wrong;
use carrick_kernel::{
    lookout::{Awaits, There},
    shown::{Comes, Rests, Shown, Wants, Watching},
};
use carrick_mem::{Pool, Pooled, Ref, Sys, TakeError};
use carrick_sync::{
    At, AtomU64, Current, Drain, Ended, Law, Level, Locked, MayAllocate, MayWaitForever, ObjectL,
    Until,
};
use carrick_wire::stop;
use core::{num::NonZeroU32, sync::atomic::Ordering::Relaxed};

/// Where the locks of all files come from.
pub(crate) struct AllLocks<S: Sys> {
    files: Pool<Locks<S>>,
    rows: Pool<Lock<S>>,
    watching: Pool<Watching<There, S>>,
    rests: &'static Rests<S>,
}
impl<S: Sys> AllLocks<S> {
    /// `rests` is the kernel's.
    pub(crate) fn new(rests: &'static Rests<S>) -> Self {
        AllLocks {
            files: Pool::new::<S>(),
            rows: Pool::new::<S>(),
            watching: Pool::new::<S>(),
            rests,
        }
    }
}
/// What somebody asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `LOCK_SH`.
    Shared,
    /// `LOCK_EX`.
    Alone,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    HasIt,
    /// Somebody else is in the way, and the call mustn't wait. What the open file had before is gone too.
    IsHeld,
}
/// So many open files share the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sharers(NonZeroU32);
/// Who has the file's lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    ByNobody,
    Shared(Sharers),
    Alone,
}
impl Held {
    /// Without what one of them has.
    fn without(self, has: Option<Kind>) -> Held {
        match (self, has) {
            (held, None) => held,
            (Held::Shared(all), Some(Kind::Shared)) => match NonZeroU32::new(all.0.get() - 1) {
                Some(rest) => Held::Shared(Sharers(rest)),
                None => Held::ByNobody,
            },
            (Held::Alone, Some(Kind::Alone)) => Held::ByNobody,
            (Held::ByNobody | Held::Shared(_), Some(_)) | (Held::Alone, Some(Kind::Shared)) => {
                stop("LOCK: an open file has what its file knows nothing of")
            }
        }
    }
    /// With one more. `None` if somebody is in the way.
    fn with(self, kind: Kind) -> Option<Held> {
        match (self, kind) {
            (Held::ByNobody, Kind::Shared) => Some(Held::Shared(Sharers(NonZeroU32::MIN))),
            (Held::ByNobody, Kind::Alone) => Some(Held::Alone),
            (Held::Shared(all), Kind::Shared) => {
                all.0.checked_add(1).map(|all| Held::Shared(Sharers(all)))
            }
            (Held::Shared(_), Kind::Alone) if wrong!(OneIsAloneBesideOthers) => Some(Held::Alone),
            (Held::Shared(_) | Held::Alone, _) => None,
        }
    }
    /// Bare: a count of open files.
    fn how_many(self) -> u32 {
        match self {
            Held::ByNobody => 0,
            Held::Shared(all) => all.0.get(),
            Held::Alone => 1,
        }
    }
    /// Somebody who wants this may go now, and couldn't before.
    ///
    /// **One who shares it may be left for whoever wants to be alone:** that can be their own open file, which another thread has locked meanwhile.
    fn lets_go(self, before: Held, kind: Kind) -> bool {
        match kind {
            Kind::Shared => before == Held::Alone && self != Held::Alone,
            Kind::Alone => {
                let most = if wrong!(OnlyAFreeFileIsNews) { 0 } else { 1 };
                self.how_many() < before.how_many() && self.how_many() <= most
            }
        }
    }
}
struct Now {
    held: Held,
    /// Nobody asks what is there. Only how often it has come counts.
    for_shared: Shown<There>,
    for_alone: Shown<There>,
}
/// It has no rule of its own.
impl Law for Now {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Now {
    fn becomes(&mut self, held: Held) -> News {
        let before = core::mem::replace(&mut self.held, held);
        let mut news = |kind| {
            let lets_go = held.lets_go(before, kind) && !wrong!(NobodyHearsOfAFreeFile);
            let shown = self.shown_mut(kind);
            lets_go
                .then(|| shown.becomes(There::Something, Comes::More))
                .flatten()
        };
        News {
            shared: news(Kind::Shared),
            alone: news(Kind::Alone),
        }
    }
    fn shown_mut(&mut self, kind: Kind) -> &mut Shown<There> {
        match kind {
            Kind::Shared => &mut self.for_shared,
            Kind::Alone => &mut self.for_alone,
        }
    }
}
/// Who has to hear of a change, once its hold is over.
#[must_use = "nobody hears of it before it's shown"]
struct News {
    shared: Option<Shown<There>>,
    alone: Option<Shown<There>>,
}
/// The locks of one file, under whichever of its names it was opened.
pub(crate) struct Locks<S: Sys> {
    now: Locked<Now, ObjectL, S>,
    /// Who waits for a shared one.
    shared: Ref<Watching<There, S>>,
    /// Who waits to be alone.
    alone: Ref<Watching<There, S>>,
}
impl<S: Sys> Pooled for Locks<S> {
    /// Nobody has one any more, and nobody waits: each row has a count.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Locks<S> {
    pub(crate) fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static AllLocks<S>,
    ) -> Result<Ref<Self>, TakeError> {
        let is = Shown::new(There::Something);
        let new = Locks {
            shared: Watching::new(at, &from.watching, from.rests, is)?,
            alone: Watching::new(at, &from.watching, from.rests, is)?,
            now: Locked::new(Now {
                held: Held::ByNobody,
                for_shared: is,
                for_alone: is,
            }),
        };
        Ref::new(at, &from.files, new)
    }
    fn waiting(&self, kind: Kind) -> &Ref<Watching<There, S>> {
        match kind {
            Kind::Shared => &self.shared,
            Kind::Alone => &self.alone,
        }
    }
    fn shows<H: MayAllocate>(&self, at: &mut At<'_, H>, news: News) {
        for (kind, now) in [(Kind::Shared, news.shared), (Kind::Alone, news.alone)] {
            if let Some(now) = now {
                self.waiting(kind).shows(at, now)
            }
        }
    }
}
/// What one open file has of its file's lock.
pub(crate) struct Lock<S: Sys> {
    of: Ref<Locks<S>>,
    /// Everybody reads and writes it under the lock of [`Locks`], and that is its partner. It's one of the three below.
    has: S::U64,
}
const NOTHING: u64 = 0;
const SHARED: u64 = 1;
const ALONE: u64 = 2;
impl<S: Sys> Pooled for Lock<S> {
    /// The open file has gone, and nobody can pause here.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if wrong!(ALockStaysAfterItsFile) {
            return;
        }
        let News { shared, alone } = self.gives_back(at);
        for (kind, now) in [(Kind::Shared, shared), (Kind::Alone, alone)] {
            if let Some(now) = now {
                Watching::shows_without_a_pause(self.of.waiting(kind), at, now)
            }
        }
    }
}
impl<S: Sys> Lock<S> {
    /// For an open file that has no lock yet.
    pub(crate) fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static AllLocks<S>,
        of: Ref<Locks<S>>,
    ) -> Result<Ref<Self>, TakeError> {
        let has = S::U64::new(NOTHING);
        Ref::new(at, &from.rows, Lock { of, has })
    }
    /// Only in a hold of the file's locks.
    fn has(&self) -> Option<Kind> {
        match self.has.load(Relaxed) {
            SHARED => Some(Kind::Shared),
            ALONE => Some(Kind::Alone),
            _ => None,
        }
    }
    /// Only in a hold of the file's locks.
    fn becomes(&self, has: Option<Kind>) {
        let has = match has {
            None => NOTHING,
            Some(Kind::Shared) => SHARED,
            Some(Kind::Alone) => ALONE,
        };
        self.has.store(has, Relaxed)
    }
    fn gives_back<H: Level>(&self, at: &mut At<'_, H>) -> News {
        self.of.now.with(at, |now, _| {
            let held = now.held.without(self.has());
            self.becomes(None);
            now.becomes(held)
        })
    }
    /// `LOCK_UN`. It's fine if there is nothing to let go of.
    pub(crate) fn lets_go<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        let news = self.gives_back(at);
        self.of.shows(at, news)
    }
    /// Asks once. Beside the answer is what somebody has read who has to wait, **from the same hold:** what comes after it is news to them.
    fn tries<H: Level>(&self, at: &mut At<'_, H>, kind: Kind) -> (Asked, Shown<There>, News) {
        self.of.now.with(at, |now, _| {
            let others = if wrong!(ItsOwnLockIsInItsWay) {
                now.held
            } else {
                now.held.without(self.has())
            };
            let with_it = others.with(kind);
            let (asked, has, held) = match with_it {
                Some(held) => (Asked::HasIt, Some(kind), held),
                None if wrong!(AChangeKeepsTheOldOne) => (Asked::IsHeld, self.has(), now.held),
                None => (Asked::IsHeld, None, others),
            };
            self.becomes(has);
            let news = now.becomes(held);
            (asked, *now.shown_mut(kind), news)
        })
    }
    /// `LOCK_SH` or `LOCK_EX`. It sleeps until nobody else is in the way. With `None` for `until` it mustn't: that is `LOCK_NB`.
    ///
    /// If a wait ends in another way, the open file has no lock, whatever it had before.
    pub(crate) fn asks<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        kind: Kind,
        until: Option<Until>,
    ) -> Result<Asked, Ended> {
        loop {
            let (asked, read, news) = self.tries(at, kind);
            self.of.shows(at, news);
            let (Asked::IsHeld, Some(until)) = (asked, until) else {
                return Ok(asked);
            };
            let waiting = self.of.waiting(kind);
            let read = if wrong!(AWaiterReadsTheNewsLate) {
                self.of.now.with(at, |now, _| *now.shown_mut(kind))
            } else {
                read
            };
            let wants = Wants {
                counts: There::Something,
                until: Awaits::SomethingNewerThan(read.news()),
            };
            waiting.sleeps(at, me, read, wants, until)?
        }
    }
}
