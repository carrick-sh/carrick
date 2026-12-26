//! The pages of 2 MiB, which a parent and its children may have together.
use crate::{
    Counted, PageRef, Sys,
    frames::{Known, bury_list, one_less},
    space::AT_ONCE,
};
use carrick_arch::{Arch, Frame, PAGE, Rights, VaRange};
use carrick_wire::{check, laid_out, low_byte, must, wrong};
use core::{hint, marker::PhantomData, mem::ManuallyDrop, ops::Range};

/// How many places a list has.
pub(crate) const SLOTS: usize = PAGE / size_of::<u64>();

/// A place for each page of 2 MiB, in a frame of their own. They are as many as one page table has entries, and for the same
/// pages. No CPU ever reads it: that's what page tables are for, and each space has its own.
///
/// After a fork both spaces have the same list, and each holds a count on it. **While more than one has it, nobody changes it.**
/// Whoever wants to gets a list of its own first ([`names`](List::names)). A page belongs to the lists that name it, and not to
/// the spaces. So others have a page too if they have its list, or if more than one list names it (PAGE).
///
/// The pages of shared memory are in there like all others, and are counted like them. An object has lists of the same kind for
/// its own, and never shares them.
pub(crate) struct List<S: Sys> {
    /// The number of its frame, and in the lowest byte what this space knows of it: a bit for each turn in which a page may be
    /// [unused](PageSlot::unused). Others that have the list may know of more, or of fewer. In one word, because a program has many.
    ///
    /// 0 is a list that hasn't come yet: [`promised`](List::promised).
    word: u64,
    from: PhantomData<fn() -> S>,
}
/// The byte has a bit for each turn of a list.
const NOTES: u32 = 8;
impl<S: Sys> List<S> {
    /// Without pages. The frame is new, so it's all zeros, and those are empty places.
    pub(crate) fn new(frame: Counted<S>) -> List<S> {
        const { laid_out(SLOTS / AT_ONCE == NOTES as usize) };
        List {
            word: frame.into_frame().0 << NOTES,
            from: PhantomData,
        }
    }
    /// For a child whose fork takes all its memory first. It gets the list in this place before anybody can use it.
    pub(crate) fn promised() -> List<S> {
        List {
            word: 0,
            from: PhantomData,
        }
    }
    pub(crate) fn is_promised(&self) -> bool {
        self.word == 0
    }
    fn frame(&self) -> Frame {
        check(!self.is_promised(), "PAGE: this list hasn't come yet");
        Frame(self.word >> NOTES)
    }
    /// Bare: one bit for each turn.
    pub(crate) fn unused(&self) -> u8 {
        low_byte(self.word)
    }
    /// Bare: which of the turns of a list.
    pub(crate) fn has_unused(&mut self, turn: usize) {
        self.word |= 1 << turn & Self::ALL_NOTES
    }
    /// Nobody has to look at this turn again.
    ///
    /// Bare: which of the turns of a list.
    pub(crate) fn settled(&mut self, turn: usize) {
        self.word &= !(1 << turn & Self::ALL_NOTES)
    }
    const ALL_NOTES: u64 = (1 << NOTES) - 1;
    /// What whoever lets go of it says about it.
    fn known(&self) -> Known {
        if self.unused() == 0 {
            Known::Nothing
        } else {
            Known::MayBeUnused
        }
    }
    /// Does another space have it, too? If not, whatever the others did with it is over, and this sees it.
    pub(crate) fn is_shared(&self) -> bool {
        S::memory().frames.is_shared(self.frame()) && !wrong!(NobodyCounts)
    }
    pub(crate) fn others(&self) -> Others<'_, S> {
        Others {
            list: self,
            have_all: self.is_shared(),
        }
    }
    pub(crate) fn slots(&self) -> &[PageSlot<S>; SLOTS] {
        // SAFETY: the frame has been a list since `new`. Whoever writes there has it alone, and holds it by `&mut`.
        unsafe { S::A::window(self.frame()).cast().as_ref() }
    }
    /// Is no page in it?
    pub(crate) fn is_empty(&self) -> bool {
        self.slots().iter().all(|page| page.frame().is_none())
    }
    /// `None` while another space has it too.
    pub(crate) fn slots_mut(&mut self) -> Option<&mut [PageSlot<S>; SLOTS]> {
        if self.is_shared() && !wrong!(ASharedListIsChanged) {
            return None;
        }
        // SAFETY: as above, and nobody else has a count on it. So nobody gets one either, but from this one.
        Some(unsafe { S::A::window(self.frame()).cast().as_mut() })
    }
    /// The same list for one more space. From now on nobody may write to any of its pages but those that are everybody's, so
    /// every CPU has to forget that it could before the other space is used (PAGE).
    ///
    /// Whichever of the two is left in the end can give back what nobody has used.
    pub(crate) fn share(&self) -> List<S> {
        S::memory().frames.share(self.frame());
        let forgets = if wrong!(AChildForgetsWhatCameAlong) {
            Self::ALL_NOTES
        } else {
            0
        };
        List {
            word: self.word & !forgets,
            from: PhantomData,
        }
    }
    /// For a mistake: one space less has it, though that goes on reading.
    #[cfg(carrick_planted)]
    pub(crate) fn goes_too_early(&self) {
        drop(List::<S> {
            word: self.word,
            from: PhantomData,
        });
        dawdle(self)
    }
    /// Names the pages that `old` has in these places, and counts each once more. Nothing was there in this one, and no other
    /// space has it.
    ///
    /// Bare: places in a list, as a range for a slice.
    pub(crate) fn names(&mut self, old: &List<S>, places: Range<usize>) {
        let theirs = old.slots().get(places.clone());
        let ours = self.slots_mut().and_then(|ours| ours.get_mut(places));
        let both = must(ours.zip(theirs), "PAGE: a new list is its space's own");
        for (ours, theirs) in both.0.iter_mut().zip(both.1) {
            *ours = theirs.share()
        }
        self.word |= u64::from(old.unused())
    }
}
impl<S: Sys> Drop for List<S> {
    /// One space less has it. The last one lets go of the pages.
    ///
    /// The count itself says who that is. Whoever looked first and let go after that could meet another one who does the same, and
    /// each would leave the pages to the other.
    fn drop(&mut self) {
        if self.is_promised() {
            return;
        }
        #[cfg(carrick_planted)]
        self.goes_wrong();
        if !S::memory().frames.let_go(self.frame(), self.known()) {
            return;
        }
        let slots = S::A::window(self.frame()).cast::<PageSlot<S>>();
        let pages = (0..SLOTS).filter_map(|place| {
            #[expect(
                clippy::disallowed_methods,
                reason = "a list's place, as `slots` has it"
            )]
            // SAFETY: that was the last count, so nobody else has the list, and nobody will. What was counted for the slot goes
            // with what comes out here, and not with the slot.
            let page = unsafe { ManuallyDrop::new(slots.add(place).read()) };
            let frame = page.counted().filter(|_| !wrong!(LooksIfItsTheLast));
            frame.map(|frame| (frame, page.known()))
        });
        // SAFETY: as above, and each place is read just before its page comes out.
        unsafe { bury_list::<S>(self.frame(), pages) }
    }
}
#[cfg(carrick_planted)]
impl<S: Sys> List<S> {
    /// Two mistakes: the pages go before the count says whose they are.
    fn goes_wrong(&self) {
        let is_last = wrong!(LooksIfItsTheLast) && !self.is_shared();
        if wrong!(TheFirstEmptiesTheList) || is_last {
            // SAFETY: none. That's the mistake.
            let slots: &mut [PageSlot<S>; SLOTS] =
                unsafe { S::A::window(self.frame()).cast().as_mut() };
            slots.fill_with(PageSlot::empty)
        }
        if wrong!(LooksIfItsTheLast) {
            dawdle(self)
        }
    }
}
/// For the mistakes: another CPU has to come in between. So this one takes its time, and looks at the list once more. A test on
/// the fake CPU can stop it at any look.
fn dawdle<S: Sys>(list: &List<S>) {
    list.slots();
    (0..2_000).for_each(|_| hint::spin_loop())
}

/// Whether a write to a page would reach another space that mustn't see it. For shared memory that's never so, whoever has it.
///
/// Nobody can ask for a page alone, because **the list comes first**.
///
/// A parent and its child have one list, and each page in it has one count. If the child asked for the page first, that count
/// would say 1. Then the parent could make a list of its own, and let go of the old one. The child would find that it has the
/// list alone, and write to a page that the parent has too. But whoever sees that the others have let go of the list also sees
/// what they had counted before (PAGE).
pub(crate) struct Others<'a, S: Sys> {
    list: &'a List<S>,
    have_all: bool,
}
impl<S: Sys> Others<'_, S> {
    /// `page` is in that list.
    pub(crate) fn have(&self, page: &PageSlot<S>) -> bool {
        // Before the list: parent and child have one list also for their shared memory.
        if page.is_everybodys() && !wrong!(AForkTakesSharedMemoryApart) {
            return false;
        }
        if wrong!(ThePageIsAskedFirst) {
            let page = page.is_shared();
            dawdle(self.list);
            return page || self.list.is_shared();
        }
        let have_all = self.have_all && !wrong!(OnlyThePageIsAsked);
        have_all || page.is_shared() && !wrong!(OnlyTheListIsAsked)
    }
}

/// Which [`PageRef`] a [`PageSlot`] has, in its lowest two bits.
const RAM: u64 = 0;
const IMAGE: u64 = 1;
const EVERYBODYS: u64 = 2;
/// RAM too. It came with another page, and maybe nobody has used it. If there is no memory, somebody looks: [`unused`](crate::unused).
const UNUSED: u64 = 3;
/// An `Option<PageRef>` in 8 bytes, because a list of one's own copies them all.
#[repr(transparent)]
pub(crate) struct PageSlot<S: Sys> {
    /// 0, or four times the frame's number, and which [`PageRef`] it is. Frame 0 is never free memory.
    word: u64,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> PageSlot<S> {
    pub(crate) const fn empty() -> PageSlot<S> {
        PageSlot {
            word: 0,
            from: PhantomData,
        }
    }
    pub(crate) fn new(page: PageRef<S>) -> PageSlot<S> {
        const { laid_out(size_of::<PageSlot<S>>() == 8) };
        let (frame, kind) = match page {
            PageRef::Ram(page) => (page.into_frame(), RAM),
            PageRef::Everybodys(page) if wrong!(ASharedPageIsCopied) => (page.into_frame(), RAM),
            PageRef::Everybodys(page) => (page.into_frame(), EVERYBODYS),
            PageRef::Image(frame) => (frame, IMAGE),
        };
        let word = frame.0 << 2 | kind;
        check(word != 0, "frame 0 isn't free memory");
        PageSlot {
            word,
            from: PhantomData,
        }
    }
    /// It's zeros, and it came with another page that somebody needed.
    pub(crate) fn unused(page: Counted<S>) -> PageSlot<S> {
        let mut slot = PageSlot::new(PageRef::Ram(page));
        if !wrong!(NobodyMarksWhatCameAlong) {
            slot.word |= UNUSED
        }
        slot
    }
    /// Has nobody looked yet whether it's used?
    pub(crate) fn may_be_unused(&self) -> bool {
        self.word & 3 == UNUSED
    }
    /// What whoever lets go of it says about it.
    fn known(&self) -> Known {
        if self.may_be_unused() {
            Known::MayBeUnused
        } else {
            Known::Nothing
        }
    }
    /// It is used, and nobody has to look again.
    pub(crate) fn is_used(&mut self) {
        check(self.may_be_unused(), "nobody knows it yet");
        self.word &= !UNUSED
    }
    pub(crate) fn frame(&self) -> Option<Frame> {
        (self.word != 0).then_some(Frame(self.word >> 2))
    }
    /// Its frame of RAM, which is counted.
    pub(crate) fn counted(&self) -> Option<Frame> {
        self.frame()
            .filter(|_| self.word & 3 != IMAGE || wrong!(AnImagePageIsCounted))
    }
    /// It's shared memory: whoever has it may write there, and nobody ever copies it. So it doesn't matter who else has it, and
    /// a fork takes no right to it away.
    pub(crate) fn is_everybodys(&self) -> bool {
        self.word & 3 == EVERYBODYS
    }
    /// Does more than one list name it? An image's page counts as such, because nobody may ever write to it. Only
    /// [`Others`] asks, after the list, and not for a page that is everybody's.
    fn is_shared(&self) -> bool {
        let shared = |frame| S::memory().frames.is_shared(frame);
        let is_images = self.counted().is_none() && !wrong!(AnImagePageIsWritable);
        self.word != 0 && (is_images || self.counted().is_some_and(shared)) && !wrong!(NobodyCounts)
    }
    /// A page that is everybody's, for one more. `None` if there is none yet.
    pub(crate) fn for_one_more(&self) -> Option<Counted<S>> {
        let frame = self.frame()?;
        if !wrong!(ASecondHolderIsntCounted) {
            S::memory().frames.share(frame)
        }
        // SAFETY: it was counted for this one just now.
        Some(unsafe { Counted::from_frame(frame) })
    }
    /// This place of an object has the page from now on, and so has whoever gets the answer.
    pub(crate) fn begins_with(&mut self, page: Counted<S>) -> PageRef<S> {
        let is_new = self.word == 0 || wrong!(TheSecondBringsItsOwn);
        check(is_new, "PAGE: an object has two pages for one place");
        if wrong!(AnObjectKeepsItsPages) {
            S::memory().frames.share(page.frame())
        }
        *self = PageSlot::new(PageRef::Everybodys(page));
        PageRef::Everybodys(must(self.for_one_more(), "it's there now"))
    }
    /// The same page for one more list. If it isn't everybody's, nobody may write there from now on. So every CPU has already
    /// forgotten that it could (PAGE): it did when this list was shared.
    pub(crate) fn share(&self) -> PageSlot<S> {
        if let Some(frame) = self.counted()
            && !wrong!(ACopiedListCountsNothing)
        {
            S::memory().frames.share(frame)
        }
        PageSlot {
            word: self.word,
            from: PhantomData,
        }
    }
}
impl<S: Sys> Drop for PageSlot<S> {
    fn drop(&mut self) {
        if let Some(frame) = self.counted() {
            // SAFETY: `new` got it from `into_frame`, and the slot goes with it.
            unsafe { one_less::<S>(frame, self.known()) }
        }
    }
}

/// The pages of a turn, which lie side by side in one list, as whoever writes their entries gets them. It comes with the note
/// that a space keeps with each block, so nobody can write an entry and forget that.
pub(crate) struct Turn<'a, S: Sys> {
    pub(crate) range: VaRange,
    pub(crate) slots: &'a [PageSlot<S>],
    pub(crate) others: Others<'a, S>,
    /// Some entry of this space may allow a write in this block, to a page that isn't everybody's.
    pub(crate) is_open: &'a mut bool,
}
impl<S: Sys> Turn<'_, S> {
    /// What a program may do with this page of it now. Only `Tables` writes entries, and it always asks here, whatever rights a
    /// mapping has. So nobody may write where another space would see it (PAGE).
    pub(crate) fn rights_now(&self, mapping: Rights, page: &PageSlot<S>) -> Rights {
        Rights {
            write: mapping.write && !self.others.have(page),
            ..mapping
        }
    }
    /// An entry with these rights is written for this page of it.
    pub(crate) fn notes(&mut self, page: &PageSlot<S>, rights: Rights) {
        let is_a_forks = !page.is_everybodys() || wrong!(SharedMemoryOpensItsBlock);
        *self.is_open |= rights.write && is_a_forks && !wrong!(AnOpenEntryIsForgotten)
    }
}
