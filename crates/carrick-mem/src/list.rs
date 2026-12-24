//! The pages of 2 MiB, which a parent and its children may have together.
use crate::{Counted, Sys, frames::PageSlot};
use carrick_arch::{Arch, Frame, PAGE, Rights, VaRange};
use carrick_wire::{Count, check, wrong};
use core::{hint, marker::PhantomData};

/// How many places a list has.
pub(crate) const SLOTS: usize = PAGE / size_of::<u64>();

/// A place for each page of 2 MiB, in a frame of their own. They are as many as one page table has entries, and for the same
/// pages. No CPU ever reads it: that's what page tables are for, and each space has its own.
///
/// After a fork both spaces have the same list, and each holds a count on it. **While more than one has it, nobody changes it.**
/// Whoever wants to gets a list of its own first ([`filled_like`](List::filled_like)). A page belongs to the lists that name it,
/// and not to the spaces. So others have a page too if they have its list, or if more than one list names it (PAGE).
pub(crate) struct List<S: Sys> {
    frame: Frame,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> List<S> {
    /// Without pages. The frame is new, so it's all zeros, and those are empty places.
    pub(crate) fn new(frame: Counted<S>) -> List<S> {
        List {
            frame: frame.into_frame(),
            from: PhantomData,
        }
    }
    /// Does another space have it, too? If not, whatever the others did with it is over, and this sees it.
    pub(crate) fn is_shared(&self) -> bool {
        S::memory().frames.is_shared(self.frame)
    }
    pub(crate) fn slots(&self) -> &[PageSlot<S>; SLOTS] {
        // SAFETY: the frame has been a list since `new`. Whoever writes there has it alone, and holds it by `&mut`.
        unsafe { S::A::window(self.frame).cast().as_ref() }
    }
    /// Only for whoever has it alone.
    pub(crate) fn slots_mut(&mut self) -> &mut [PageSlot<S>; SLOTS] {
        check(
            !self.is_shared() || wrong!(ASharedListIsChanged),
            "PAGE: a list changes that another space has too",
        );
        // SAFETY: as above, and nobody else has a count on it. So nobody gets one either, but from this one.
        unsafe { S::A::window(self.frame).cast().as_mut() }
    }
    /// The same list for one more space. From now on nobody may write to any of its pages, so every CPU has to forget that it
    /// could before the other space is used (PAGE).
    pub(crate) fn share(&self) -> List<S> {
        S::memory().frames.share(self.frame);
        List {
            frame: self.frame,
            from: PhantomData,
        }
    }
    /// Names all the pages that `old` does, and counts each once more. This one has none yet.
    ///
    /// `old` keeps its counts until its last space lets go of it. So no page is ever without one, and whoever is alone with `old`
    /// afterwards finds that its pages are still shared.
    pub(crate) fn filled_like(mut self, old: &List<S>) -> List<S> {
        for (ours, theirs) in self.slots_mut().iter_mut().zip(old.slots()) {
            *ours = theirs.share()
        }
        S::count(Count::ListCopied);
        self
    }
}
impl<S: Sys> Drop for List<S> {
    /// One space less has it. The last one lets go of the pages.
    ///
    /// The count itself says who that is. Whoever looked first and let go after that could meet another one who does the same, and
    /// each would leave the pages to the other.
    fn drop(&mut self) {
        // SAFETY: `new` or `share` got it from a count, and the list goes with it.
        let count = unsafe { Counted::<S>::from_frame(self.frame) };
        let empty = |frame| {
            // SAFETY: that was the last count, so nobody else has the list, and nobody will.
            let slots: &mut [PageSlot<S>; SLOTS] = unsafe { S::A::window(frame).cast().as_mut() };
            slots.fill_with(PageSlot::empty)
        };
        if wrong!(TheFirstEmptiesTheList) || (wrong!(LooksIfItsTheLast) && !count.is_shared()) {
            empty(count.frame())
        }
        if wrong!(LooksIfItsTheLast) {
            // The other one has to come in between, and that would be a matter of luck.
            (0..2_000).for_each(|_| hint::spin_loop())
        }
        count.let_go(|frame| {
            if !wrong!(LooksIfItsTheLast) {
                empty(frame)
            }
        })
    }
}

/// The pages of a turn, which lie side by side in one list, as whoever writes their entries gets them. It comes with the note
/// that a space keeps with each block, so nobody can write an entry and forget that.
pub(crate) struct Turn<'a, S: Sys> {
    pub(crate) range: VaRange,
    pub(crate) slots: &'a [PageSlot<S>],
    /// Others have the whole list.
    pub(crate) is_shared: bool,
    /// Some entry of this space may allow a write in this block.
    pub(crate) is_open: &'a mut bool,
}
impl<S: Sys> Turn<'_, S> {
    /// What a program may do with this page of it now. Only `Tables` writes entries, and it always asks here, whatever rights a
    /// mapping has. So nobody may write where another space would see it (PAGE).
    pub(crate) fn rights_now(&self, mapping: Rights, page: &PageSlot<S>) -> Rights {
        let list = self.is_shared && !wrong!(OnlyThePageIsAsked);
        Rights {
            write: mapping.write && !list && !page.is_shared(),
            ..mapping
        }
    }
    /// An entry with these rights is written.
    pub(crate) fn notes(&mut self, rights: Rights) {
        *self.is_open |= rights.write && !wrong!(AnOpenEntryIsForgotten)
    }
}
