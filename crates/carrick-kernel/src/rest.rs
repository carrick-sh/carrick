//! Who goes on once something has changed where nobody may pause, and there is more to do than one hold should.
//!
//! The running thread does a few at once, and the others before its call goes back, as with all that it has let go. Meanwhile another thread may change the
//! same thing, and find more to do as well. **Only one of them has the rest.** It says that it has it no more *before* it looks, so it sees all that the
//! other one changed before it asked. `model/boards.rs` tries that.
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{At, Drain, Errand, Keep, Law, Level, Locked, NextPart, WatchL};
use carrick_wire::{check, wrong};
use core::{
    mem::{offset_of, replace},
    ptr::NonNull,
};

/// Something with a [`Rest`] in it. One with two of them has this for two `Which`, and they may be on two threads' lists.
pub(crate) trait HasARest<Which, S: Sys>: Pooled {
    /// Where that one is. Bare: a count of bytes, as `offset_of` says it.
    const PLACE: usize;
    fn rest(&self) -> &Rest<S>;
    /// Looks at the next few. True if there may be more.
    fn looks_on(&self, at: &mut At<'_, Drain>) -> bool;
}
/// The place on a thread's list, and whose it is.
pub(crate) struct Rest<S: Sys> {
    next: NextPart,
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
    /// For something that has this as its `Which`.
    pub(crate) fn of<Which, T: HasARest<Which, S>>() -> Self {
        Rest {
            next: NextPart::new(goes_on::<Which, T, S>),
            whose: Locked::new(Whose::Nobodys),
        }
    }
    /// There is more to do. If no other thread has that already, the running one [finishes](crate::finishes) it.
    pub(crate) fn is_left<Which, T: HasARest<Which, S>>(this: &Ref<T>, at: &mut At<'_, Drain>) {
        if wrong!(ABoardForgetsTheRest) {
            return;
        }
        let whose = this.rest().says(at, Whose::Somebodys);
        if whose == Whose::Somebodys && !wrong!(TwoHaveOneRest) {
            return;
        }
        let raw = Keep::into_raw(this.clone());
        // SAFETY: `into_raw` has kept the count, so the object is there until `goes_on` takes that. The whole object's pointer, moved to the
        // field.
        let errand = unsafe { raw.byte_add(place::<Which, T, S>()).cast() };
        let its = NonNull::from(&this.rest().next).cast();
        check(errand == its, "a rest is somewhere else than it says");
        // SAFETY: it was nobody's, so it's on no list. It's valid until it runs, as above.
        unsafe { S::drain_list(|list| list.push_rest(errand)) }
    }
    /// What it said before.
    fn says(&self, at: &mut At<'_, Drain>, now: Whose) -> Whose {
        self.whose.with(at, |whose, _| replace(whose, now))
    }
    /// If two threads had it, it would be on two lists, or twice on one, and a list like that never ends. Whoever comes second finds it here.
    fn is_nobodys_now(&self, at: &mut At<'_, Drain>) {
        let whose = self.says(at, Whose::Nobodys);
        check(whose == Whose::Somebodys, "two threads have one rest")
    }
}
/// Bare: a count of bytes, as `offset_of` says it.
const fn place<Which, T: HasARest<Which, S>, S: Sys>() -> usize {
    T::PLACE.wrapping_add(offset_of!(Rest<S>, next))
}
/// The next few.
///
/// # Safety
/// `errand` is from `is_left` for the same `Which` and `T`, and this is called once for each push.
unsafe fn goes_on<Which, T: HasARest<Which, S>, S: Sys>(
    errand: NonNull<Errand>,
    at: &mut At<'_, Drain>,
) {
    // SAFETY: the caller's. The pointer goes back by as much as `is_left` has moved it.
    let this: Ref<T> = unsafe { Keep::from_raw(errand.byte_sub(place::<Which, T, S>()).cast()) };
    let says_so_late = wrong!(ABoardSaysLateThatItLooks);
    if !says_so_late {
        this.rest().is_nobodys_now(at)
    }
    let has_more = this.looks_on(at);
    if says_so_late {
        this.rest().is_nobodys_now(at)
    }
    if has_more {
        Rest::is_left(&this, at)
    }
}
