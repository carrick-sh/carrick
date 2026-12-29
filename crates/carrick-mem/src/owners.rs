//! Whose a memory is: the programs that have it, and how many of them still have to close before all that they had is back.
use crate::{
    Note, Pooled, Ref, Sys, TakeError,
    frames::{Last, Line, StillHas},
};
use carrick_sync::{At, AtomU64, Drain, Level, MayAllocate};
use carrick_wire::{check, must, wrong};
use core::sync::atomic::Ordering::Relaxed;

/// The programs that have one [`Space`](crate::Space). It outlives the space, because a program closes only after it has let go of that.
///
/// If memory runs out, one memory [ends](Owners::ends_as_a_whole) with every program that has it. If only one of two programs ended, its
/// memory would stay, and the other one may be what keeps the first from ending (#4980).
///
/// Each of these is one hold of the line's lock. So nobody finds the counts half done, and whoever stands in line sees a memory end as it's
/// marked.
///
/// | | has it | has to go | hasn't closed |
/// |---|---|---|---|
/// | [`joins`](Owners::joins) | +1 | | +1 |
/// | [`has_to_go`](Owners::has_to_go) | | +1 | |
/// | [`lets_go`](Owners::lets_go), at its end | -1 | -1 | |
/// | [`becomes_another`](Owners::becomes_another): `execve` | -1 | -1 if it had to go | -1 |
/// | [`closes`](Owners::closes) | | | -1 |
///
/// **It ends as a whole** once somebody has said so, and nobody takes that back. It has ended once all of them have closed, and until then it is
/// one of the [memories that are ending](crate::Frames::memories_that_end). If each program that has it has to go anyway, it doesn't end as a
/// whole yet: a thread of theirs may stand in line for its last word. [`all_have_to_go`](Owners::all_have_to_go) says so.
pub struct Owners<S: Sys> {
    /// So many programs. The next two count programs too.
    have_it: S::U64,
    have_to_go: S::U64,
    open: S::U64,
    /// 1 if it ends as a whole.
    ends: S::U64,
}
impl<S: Sys> Owners<S> {
    pub(crate) fn new<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Ref<Owners<S>>, TakeError> {
        let none = Owners {
            have_it: S::U64::new(0),
            have_to_go: S::U64::new(0),
            open: S::U64::new(0),
            ends: S::U64::new(0),
        };
        Ref::new(at, &S::memory().owners, none)
    }
    /// One more program has it from now on.
    pub(crate) fn joins<H: Level>(&self, at: &mut At<'_, H>) {
        Self::line(at, |_| {
            one_more(&self.have_it);
            one_more(&self.open)
        })
    }
    pub(crate) fn has_several<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        Self::line(at, |_| self.have_it.load(Relaxed) > 1)
    }
    /// One of its programs has to go, whoever has ended it. Each says so once.
    pub fn has_to_go<H: Level>(&self, at: &mut At<'_, H>) {
        Self::line(at, |_| one_more(&self.have_to_go))
    }
    /// Whether no program that has it goes on. False if none has it any more.
    pub fn all_have_to_go<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        Self::line(at, |_| {
            let have_it = self.have_it.load(Relaxed);
            have_it > 0 && self.have_to_go.load(Relaxed) == have_it
        })
    }
    /// A program has ended, and uses the memory no longer. It hasn't closed yet: its last thread still has a stack, and more.
    ///
    /// If it was refused a page, `note` is its thread's, and [`Last`] says what becomes of that. Says who has the memory now, and only one
    /// program ever hears that it was the last.
    pub(crate) fn lets_go<H: Level>(
        &self,
        at: &mut At<'_, H>,
        last: &Last<S>,
        note: Option<&Note<S>>,
    ) -> StillHas {
        #[cfg(carrick_planted)]
        if wrong!(TwoHoldsForOneCount) {
            let all = Self::line(at, |_| self.have_it.load(Relaxed));
            Self::line(at, |_| self.have_it.store(all - 1, Relaxed));
            return StillHas::of(all - 1);
        }
        Self::line(at, |line| {
            one_less(&self.have_it, TWICE);
            one_less(
                &self.have_to_go,
                "a program that never had to go lets go of its space",
            );
            let still = StillHas::of(self.have_it.load(Relaxed));
            let is_the_last = still == StillHas::Nobody && !wrong!(TheLastKeepsTheNote);
            if is_the_last || wrong!(TheNoteWaitsForASharedSpace) {
                last.gets_a_note(line, note)
            }
            still
        })
    }
    /// A program lives on with another memory. This one has nothing to wait for from it any more, however long it lives.
    ///
    /// `then` is how it stood with the program as it took the other memory. Says who has this one now.
    pub fn becomes_another<H: Level>(&self, at: &mut At<'_, H>, then: Owner) -> StillHas {
        Self::line(at, |line| {
            one_less(&self.have_it, TWICE);
            if then == Owner::HadToGo {
                one_less(&self.have_to_go, TWICE)
            }
            if !wrong!(AnExecStaysOpenBehindIt) {
                self.closed(line)
            }
            StillHas::of(self.have_it.load(Relaxed))
        })
    }
    /// The very last act of a program that has [let go](Owners::lets_go). All that it had is on its way back.
    pub fn closes<H: Level>(&self, at: &mut At<'_, H>) {
        Self::line(at, |line| self.closed(line))
    }
    /// All of its programs have to go from now on, and so does whoever would join them. False if none has it any more, or if it ends
    /// already. Then somebody else sees to it, or nobody has to.
    ///
    /// This only says so. The kernel's `ends_memory` then ends the programs, one after the other.
    pub fn ends_as_a_whole<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        Self::line(at, |line| {
            let has_one = self.have_it.load(Relaxed) > 0 || wrong!(AMemoryOfNobodyEnds);
            let is_news = has_one && !self.is_marked();
            if is_news {
                self.ends.store(1, Relaxed);
                line.ending += 1
            }
            is_news
        })
    }
    /// Whether somebody has said so. A program that has it may not have heard yet.
    pub fn ends<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        Self::line(at, |_| self.is_marked())
    }
    /// For the end of its space. No program can come any more by then.
    pub(crate) fn somebody_has_it(&self) -> bool {
        self.have_it.load(Relaxed) != 0
    }
    fn is_marked(&self) -> bool {
        self.ends.load(Relaxed) != 0
    }
    fn closed(&self, line: &mut Line) {
        one_less(&self.open, "a program closes twice");
        if self.open.load(Relaxed) == 0 && self.is_marked() {
            line.ending = must(line.ending.checked_sub(1), "a memory ends twice")
        }
    }
    /// In the hold of the line.
    fn line<H: Level, R>(at: &mut At<'_, H>, f: impl FnOnce(&mut Line) -> R) -> R {
        S::memory().frames.in_line(at, f)
    }
}
/// How it stands with a program that takes another memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    GoesOn,
    /// Somebody had ended it before. So the memory that it had counts it among those that have to go.
    HadToGo,
}
const TWICE: &str = "a program lets go of a space twice";
fn one_more(count: &impl AtomU64) {
    count.store(count.load(Relaxed) + 1, Relaxed)
}
fn one_less(count: &impl AtomU64, twice: &'static str) {
    let rest = count.load(Relaxed).checked_sub(1);
    count.store(must(rest, twice), Relaxed)
}
impl<S: Sys> Pooled for Owners<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let all = [&self.have_it, &self.have_to_go, &self.open];
        let is_over = Self::line(at, |_| all.iter().all(|count| count.load(Relaxed) == 0));
        check(
            is_over || wrong!(AnExecStaysOpenBehindIt),
            "a memory goes, and a program of it hasn't closed",
        )
    }
}
