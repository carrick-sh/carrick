//! Whose a memory is: the programs that have it, and how many of them still have to close before all that they had is back.
use crate::{Pooled, Ref, Sys, TakeError, frames::Line};
use carrick_sync::{At, AtomU64, Drain, Level, MayAllocate};
use carrick_wire::{check, must, wrong};
use core::sync::atomic::Ordering::Relaxed;

/// The programs that have one [`Space`](crate::Space). It outlives both.
///
/// The space counts as one that has to close, beside its programs. The last of those may have closed, and another CPU still has the space. Its pages
/// have gone with that program ([`Space::empties`](crate::Space::empties)), and its page tables come when the CPU lets go. So whoever stands in
/// line for memory may still wait for them. That is soon: the CPU leaves the space the next time that it looks for a thread.
///
/// If memory runs out, one memory [ends](Owners::ends_as_a_whole) with every program that has it. If only one of two programs ended, its
/// memory would stay, and the other one may be what keeps the first from ending (#4980).
///
/// Each of these is one hold of the line's lock. So nobody finds the counts half done, and whoever stands in line sees a memory end as it's
/// marked.
///
/// | | has it | has to go | hasn't closed |
/// |---|---|---|---|
/// | `has_a_space`, once | | | +1 |
/// | `joins` | +1 | | +1 |
/// | [`has_to_go`](Owners::has_to_go) | | +1 | |
/// | `lets_go`, at its end | -1 | -1 | |
/// | [`becomes_another`](Owners::becomes_another): `execve` | -1 | -1 if it had to go | -1 |
/// | [`closes`](Owners::closes): a program, or the space | | | -1 |
///
/// **It ends as a whole** once somebody has said so, and nobody takes that back. It has ended once all of them have closed, and until then it is
/// one of the [memories that are ending](crate::Frames::memories_that_end). If each program that has it has to go anyway, it doesn't end as a
/// whole yet: a thread of theirs may stand in line for its last word. [`all_have_to_go`](Owners::all_have_to_go) says so.
pub struct Owners<S: Sys> {
    /// So many programs. The next one counts programs too.
    have_it: S::U64,
    have_to_go: S::U64,
    /// So many programs, and one more as long as the space is there.
    open: S::U64,
    /// A [`Stage`].
    stage: S::U64,
}
impl<S: Sys> Owners<S> {
    pub(crate) fn new<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Ref<Owners<S>>, TakeError> {
        let none = Owners {
            have_it: S::U64::new(0),
            have_to_go: S::U64::new(0),
            open: S::U64::new(0),
            stage: S::U64::new(Stage::IsMade as u64),
        };
        Ref::new(at, &S::memory().owners, none)
    }
    /// One more program has it from now on.
    pub(crate) fn joins<H: Level>(&self, at: &mut At<'_, H>) {
        Self::line(at, |_| {
            if !self.is_marked() {
                self.is_at(Stage::IsAPrograms)
            }
            one_more(&self.have_it);
            one_more(&self.open)
        })
    }
    /// Bare: a count of programs.
    pub(crate) fn programs<H: Level>(&self, at: &mut At<'_, H>) -> u64 {
        Self::line(at, |_| self.have_it.load(Relaxed))
    }
    /// The space is there from now on. It's one of those that have to close too, because another CPU may still have it when the last of its
    /// programs has gone.
    pub(crate) fn has_a_space<H: Level>(&self, at: &mut At<'_, H>) {
        Self::line(at, |_| one_more(&self.open))
    }
    pub(crate) fn has_several<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.programs(at) > 1
    }
    /// One of its programs has to go, whoever has ended it. Each says so once.
    pub fn has_to_go<H: Level>(&self, at: &mut At<'_, H>) {
        Self::line(at, |_| one_more(&self.have_to_go))
    }
    /// Whether no program that has it goes on, and something of it is still there. Nobody has marked it yet.
    pub fn all_have_to_go<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        Self::line(at, |_| {
            let have_it = self.have_it.load(Relaxed);
            self.may_end() && self.have_to_go.load(Relaxed) == have_it
        })
    }
    /// Whether it's a program's, or was and something of it is still there. Nobody has marked it yet.
    pub(crate) fn is_a_programs<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        Self::line(at, |_| self.may_end())
    }
    fn may_end(&self) -> bool {
        let is_made = self.stage.load(Relaxed) == Stage::IsMade as u64;
        let may_end = !is_made || wrong!(AHalfMadeMemoryEnds);
        may_end && self.open.load(Relaxed) > 0 && !self.is_marked()
    }
    fn is_at(&self, stage: Stage) {
        self.stage.store(stage as u64, Relaxed)
    }
    /// A program has ended, and uses the memory no longer. It hasn't closed yet: its last thread still has a stack, and more.
    ///
    /// Says who has the memory now, and only one program ever hears that it was the last.
    pub(crate) fn lets_go<H: Level>(&self, at: &mut At<'_, H>) -> StillHas {
        #[cfg(carrick_planted)]
        if wrong!(TwoHoldsForOneCount) {
            let all = Self::line(at, |_| self.have_it.load(Relaxed));
            Self::line(at, |_| self.have_it.store(all - 1, Relaxed));
            return StillHas::of(all - 1);
        }
        Self::line(at, |line| {
            one_less(
                &self.have_to_go,
                "a program that never had to go lets go of its space",
            );
            self.one_has_it_no_longer(line)
        })
    }
    /// A program lives on with another memory. This one has nothing to wait for from it any more, however long it lives.
    ///
    /// `then` is how it stood with the program as it took the other memory. Says who has this one now.
    pub fn becomes_another<H: Level>(&self, at: &mut At<'_, H>, then: Owner) -> StillHas {
        Self::line(at, |line| {
            if then == Owner::HadToGo {
                one_less(&self.have_to_go, TWICE)
            }
            if !wrong!(AnExecStaysOpenBehindIt) {
                self.closed(line)
            }
            self.one_has_it_no_longer(line)
        })
    }
    /// Says who has it now. If that is nobody, the picker looks once more: see [`Line`]'s fifth rule.
    fn one_has_it_no_longer(&self, line: &mut Line) -> StillHas {
        one_less(&self.have_it, TWICE);
        let still = StillHas::of(self.have_it.load(Relaxed));
        if matches!(still, StillHas::Nobody(_)) && !wrong!(TheMarkForgetsWhoWent) {
            line.a_memory_goes()
        }
        still
    }
    /// The very last act of a program that has let go (`lets_go`). All that it had is on its way back.
    pub fn closes<H: Level>(&self, at: &mut At<'_, H>) {
        Self::line(at, |line| self.closed(line))
    }
    /// All of its programs have to go from now on, and so does whoever would join them. False if all of it has gone, or if it ends already.
    /// Then somebody else sees to it, or nobody has to. If its programs have let go of it and haven't closed, it's true: what they had is
    /// about to come.
    ///
    /// This only says so. The kernel's `ends_memory` then ends the programs, one after the other.
    pub fn ends_as_a_whole<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        Self::line(at, |line| self.ends_from_now_on(line))
    }
    /// The same, in a hold of the line that has begun already.
    pub(crate) fn ends_from_now_on(&self, line: &mut Line) -> bool {
        let has_one = self.open.load(Relaxed) > 0 || wrong!(AMemoryOfNobodyEnds);
        let is_news = has_one && !self.is_marked();
        if is_news {
            self.is_at(Stage::Ends);
            line.ending += 1
        }
        is_news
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
        self.stage.load(Relaxed) == Stage::Ends as u64
    }
    fn closed(&self, line: &mut Line) {
        one_less(&self.open, "a program closes twice");
        if self.open.load(Relaxed) == 0 && self.is_marked() {
            line.ending = must(line.ending.checked_sub(1), "a memory ends twice");
            // The first in line stood there before this, and what is on its way now may be all that comes.
            if !wrong!(ACloseForgetsWhatComes) {
                line.waits_for_these_too(S::memory().frames.gives())
            }
        }
    }
    /// In the hold of the line.
    fn line<H: Level, R>(at: &mut At<'_, H>, f: impl FnOnce(&mut Line) -> R) -> R {
        S::memory().frames.in_line(at, f)
    }
}
/// How far a memory has come. It never goes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum Stage {
    /// A fork, an `execve` or a launch still makes it, and no program has had it yet.
    IsMade,
    IsAPrograms,
    /// It ends as a whole.
    Ends,
}
/// How it stands with a program that takes another memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    GoesOn,
    /// Somebody had ended it before. So the memory that it had counts it among those that have to go.
    HadToGo,
}
/// Which programs have a memory after one has let go of it. A CPU may have its space all the same.
#[derive(Debug)]
pub enum StillHas {
    AProgram,
    Nobody(NobodyHasIt),
}
/// Proof that no program has the memory any more, for the one that let go of it last. There is one for each memory, and with it that program takes out
/// what is mapped there: [`Space::empties`](crate::Space::empties).
#[derive(Debug)]
pub struct NobodyHasIt {
    _only_from_here: (),
}
impl StillHas {
    /// Bare: how many programs have it.
    fn of(programs: u64) -> StillHas {
        match programs {
            0 => StillHas::Nobody(NobodyHasIt {
                _only_from_here: (),
            }),
            _ => StillHas::AProgram,
        }
    }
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
