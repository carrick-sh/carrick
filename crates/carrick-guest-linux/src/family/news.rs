//! What a parent hears of a child that stops or goes on. `SLICE5.md`, 5.5.
//!
//! **A process that ends tells its parent nothing about that.** Whoever gets to know of a halt asks nothing. Only [`HaltNews::of`] does, and nobody else
//! can make a [`HaltNews`]. A child's entry takes nothing else. So a new way to stop or to go on can't forget the question.
//!
//! **Nobody can keep the answer for a later hold.** The news borrows from the hold of the family's lock in which it was made, and doesn't compile
//! outside of it. By then somebody may have ended the process.
use super::*;
use core::marker::PhantomData;

/// `'hold` is the hold of the family's lock in which it was made. The parent sees it in that hold.
pub(super) struct HaltNews<'hold> {
    life: Life,
    did: ChildDid,
    made_in: PhantomData<&'hold ()>,
}
impl<'hold> HaltNews<'hold> {
    /// `None` if somebody has ended `process`: its parent hears of the end alone. The process itself says so. Its threads don't, because only a few of
    /// them have heard yet. On real Linux a parent hears of neither by then *(asked by hand: Linux 6.12; the record is to come)*.
    pub(super) fn of<S: Sys>(
        at: &mut At<'hold, FamilyL>,
        process: Option<&Process<S>>,
        news: OfAHalt,
    ) -> Option<Self> {
        let (life, did) = match news {
            OfAHalt::AllStand(all, by) => {
                all.told();
                (Life::Stands(by), ChildDid::Stopped(by))
            }
            OfAHalt::GoesOn => (Life::WentOn, ChildDid::WentOn),
            OfAHalt::CutShort(by) if wrong!(AStopCutShortStands) => {
                (Life::Stands(by), ChildDid::Stopped(by))
            }
            OfAHalt::CutShort(_) if wrong!(AStopCutShortSaysItGoesOn) => {
                (Life::WentOn, ChildDid::WentOn)
            }
            OfAHalt::CutShort(by) => (Life::WentOn, ChildDid::Stopped(by)),
        };
        let ends = process.is_some_and(|process| process.is_ending(at));
        (!ends || wrong!(ADeadProcessHasStopped)).then_some(HaltNews {
            life,
            did,
            made_in: PhantomData,
        })
    }
    /// For its entry with its parent.
    pub(super) fn life(&self) -> Life {
        self.life
    }
    /// For SIGCHLD.
    pub(super) fn did(&self) -> ChildDid {
        self.did
    }
}
