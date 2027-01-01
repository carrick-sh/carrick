//! What is left to do once something has changed or ended, if nobody may pause there.
//!
//! The running thread does a portion at once, and the others before its call goes back, as with all that it has let go. **Only one thread has the rest.**
//! It says that it has it no more *before* it looks, so it sees all that another one changed before it asked. `model/boards.rs` tries that.
use crate::lookout::{InParts, goes_on, goes_on_later};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{At, Drain, Law, Level, Locked, NextPart, WatchL};
use carrick_wire::{check, wrong};
use core::{
    mem::{offset_of, replace},
    ops::Deref,
};

/// Who goes on with the rest.
pub(crate) struct Rest<S: Sys> {
    pub(crate) next: NextPart,
    whose: Locked<Whose, WatchL, S>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whose {
    Nobodys,
    /// Some thread's, and it hasn't begun with its next part.
    Somebodys,
}
impl Law for Whose {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Rest<S> {
    /// For something that has this in it.
    pub(crate) fn of<T: InParts<S>>() -> Self {
        Rest {
            next: NextPart::new(goes_on::<T, S>),
            whose: Locked::new(Whose::Nobodys),
        }
    }
    /// A part is done, and there is more. True if no other thread has it: then it's the caller's.
    pub(crate) fn is_mine(&self, at: &mut At<'_, Drain>) -> bool {
        if wrong!(ABoardForgetsTheRest) {
            return false;
        }
        let whose = self
            .whose
            .with(at, |whose, _| replace(whose, Whose::Somebodys));
        whose == Whose::Nobodys || wrong!(TwoHaveOneRest)
    }
    /// One more part, by the thread that has the rest. True if it has to go on once more.
    ///
    /// It looks whether somebody has it. If two threads had it, both would have put it on a list, and a list with one thing twice never ends. Whoever
    /// comes second here finds that it's nobody's.
    pub(crate) fn does_a_part(
        &self,
        at: &mut At<'_, Drain>,
        part: impl FnOnce(&mut At<'_, Drain>) -> bool,
    ) -> bool {
        let says_so_late = wrong!(ABoardSaysLateThatItLooks);
        if !says_so_late {
            self.is_nobodys_now(at)
        }
        let has_more = part(at);
        if says_so_late {
            self.is_nobodys_now(at)
        }
        has_more && self.is_mine(at)
    }
    fn is_nobodys_now(&self, at: &mut At<'_, Drain>) {
        let whose = self
            .whose
            .with(at, |whose, _| replace(whose, Whose::Nobodys));
        check(whose == Whose::Somebodys, "two threads have one rest")
    }
}

/// Something that has many others, and lets go of them in portions.
pub trait LosesMany: Pooled + Sync {
    /// A few of them go. True if there may be more. Two threads may be here at once.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool;
}
/// It, and who goes on with that.
pub struct Parted<T, S: Sys> {
    it: T,
    rest: Rest<S>,
}
impl<T, S: Sys> Deref for Parted<T, S> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.it
    }
}
impl<T: LosesMany, S: Sys> Pooled for Parted<T, S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.it.last(at)
    }
}
impl<T: LosesMany, S: Sys> Parted<T, S> {
    pub fn new(it: T) -> Self {
        let rest = Rest::of::<Self>();
        Parted { it, rest }
    }
    /// All that it has now goes: a few at once, and the others as the running thread [finishes](crate::finishes) that.
    pub fn loses_all(this: &Ref<Self>, at: &mut At<'_, Drain>) {
        if this.it.loses_a_few(at) && this.rest.is_mine(at) {
            // SAFETY: it has just been nobody's.
            unsafe { goes_on_later(this.clone(), at) }
        }
    }
}
impl<T: LosesMany, S: Sys> InParts<S> for Parted<T, S> {
    const REST: usize = offset_of!(Self, rest).wrapping_add(offset_of!(Rest<S>, next));
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        self.rest.does_a_part(at, |at| self.it.loses_a_few(at))
    }
}
