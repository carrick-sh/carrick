//! The pages of 2 MiB, which a parent and its children may have together.
#![expect(
    clippy::disallowed_types,
    reason = "a slot's partner is another thread touching the same space under LayoutLock::read"
)]
use crate::{
    Counted, NoMemory, PageRef, Sys,
    counts::{InAList, Names},
    frames::{ListCount, Marked, bury_list},
    space::Settled,
};
use carrick_arch::{Arch, Frame, PAGE, Pages, Rights, VaRange};
use carrick_wire::{Racy, check, laid_out, must, wrong};
use core::{
    hint,
    marker::PhantomData,
    mem::ManuallyDrop,
    ops::Range,
    sync::atomic::{
        AtomicU64,
        Ordering::{AcqRel, Acquire},
    },
};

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
    count: ListCount<S>,
}
impl<S: Sys> List<S> {
    fn from_count(count: ListCount<S>) -> List<S> {
        List { count }
    }
    /// Without pages. The frame is new, so it's all zeros, and those are empty places.
    pub(crate) fn new(frame: Counted<S>) -> List<S> {
        List::from_count(frame.into_list())
    }
    /// Does another space have it, too? If not, whatever the others did with it is over, and this sees it.
    pub(crate) fn is_shared(&self) -> bool {
        S::memory().frames.is_shared(self.count.frame()) && !wrong!(NobodyCounts)
    }
    pub(crate) fn others(&self) -> Others<'_, S> {
        Others {
            list: self,
            have_all: self.is_shared(),
        }
    }
    pub(crate) fn slots(&self) -> &[PageSlot<S>; SLOTS] {
        // SAFETY: the frame has been a list since `new`. Each slot is an `AtomicU64`; under `LayoutLock::read`
        // an empty slot in an unshared list may be claimed via `PageSlot::claim`, and all other writes hold `LayoutLock::write`.
        unsafe { S::A::window(self.count.frame()).cast().as_ref() }
    }
    /// Is no page in it?
    pub(crate) fn is_empty(&self) -> bool {
        self.slots().iter().all(|page| page.frame().is_none())
    }
    /// It looks at each place.
    pub(crate) fn names_now(&self) -> Names {
        let all = self.slots().iter().inspect(|_| S::step());
        all.fold(Names::NOTHING, |names, page| names.and(page.names()))
    }
    /// `None` while another space has it too.
    pub(crate) fn slots_mut(&mut self) -> Option<&mut [PageSlot<S>; SLOTS]> {
        if self.is_shared() && !wrong!(ASharedListIsChanged) {
            return None;
        }
        // SAFETY: as above, and nobody else has a count on it. So nobody gets one either, but from this one.
        Some(unsafe { S::A::window(self.count.frame()).cast().as_mut() })
    }
    /// The same list for one more space, which is why nobody may still have to look at any of its pages. From now on nobody may write to any of its pages but those that are everybody's, so
    /// every CPU has to forget that it could before the other space is used (PAGE).
    pub(crate) fn share(list: &Settled<'_, S>) -> Result<List<S>, NoMemory> {
        let count = S::memory().frames.share_list(&list.list().count);
        count.map(List::from_count)
    }
    /// The same list for one more space, only if another space still has it too (preserving any mark).
    /// Returns `None` if this space is now the sole owner, so the caller can settle left-behind pages first.
    pub(crate) fn share_if_shared(list: &Settled<'_, S>) -> Result<Option<List<S>>, NoMemory> {
        let count = S::memory()
            .frames
            .share_list_if_shared(&list.list().count)?;
        #[cfg(carrick_planted)]
        if count.is_none() && wrong!(AShareDropsOnMiss) {
            drop(List::<S>::from_count(ListCount::uncounted(
                list.list().count.frame(),
            )));
        }
        Ok(count.map(List::from_count))
    }
    /// Notes on this list's frame word that a space left unmapped pages behind in it (#5045).
    /// Returns [`Marked::Alone`] if no other space has it any more, or [`Marked::Shared`] once marked while shared.
    pub(crate) fn mark(&self) -> Marked {
        S::memory().frames.mark_list(&self.count)
    }
    /// For a mistake: one space less has it, though that goes on reading.
    #[cfg(carrick_planted)]
    pub(crate) fn goes_too_early(&self) {
        drop(List::<S>::from_count(ListCount::uncounted(
            self.count.frame(),
        )));
        dawdle(self)
    }
    /// Names the pages that `old` has in these places, and counts each once more. Nothing was there in this one, and no other
    /// space has it.
    ///
    /// Says what it names there now. If one of them has as many owners as it may, those before it stay counted until this list goes.
    ///
    /// Bare: places in a list, as a range for a slice.
    pub(crate) fn names(
        &mut self,
        old: &Settled<'_, S>,
        places: Range<usize>,
    ) -> Result<Names, NoMemory> {
        let theirs = old.list().slots().get(places.clone());
        let ours = self.slots_mut().and_then(|ours| ours.get_mut(places));
        let both = must(ours.zip(theirs), "PAGE: a new list is its space's own");
        let mut all = Names::NOTHING;
        for (ours, theirs) in both.0.iter_mut().zip(both.1) {
            *ours = theirs.share()?;
            all = all.and(ours.names())
        }
        Ok(all)
    }
}
impl<S: Sys> Drop for List<S> {
    /// One space less has it. The last one lets go of the pages.
    ///
    /// The count itself says who that is. Whoever looked first and let go after that could meet another one who does the same, and
    /// each would leave the pages to the other.
    fn drop(&mut self) {
        #[cfg(carrick_planted)]
        self.goes_wrong();
        if !S::memory().frames.let_go_list(&self.count) {
            return;
        }
        let frame = self.count.frame();
        let slots = S::A::window(frame).cast::<PageSlot<S>>();
        let pages = (0..SLOTS).filter_map(|place| {
            #[expect(
                clippy::disallowed_methods,
                reason = "a list's place, as `slots` has it"
            )]
            // SAFETY: that was the last count, so nobody else has the list, and nobody will. What was counted for the slot goes
            // with what comes out here, and not with the slot.
            let page = unsafe { ManuallyDrop::new(slots.add(place).read()) };
            page.counted().filter(|_| !wrong!(LooksIfItsTheLast))
        });
        // SAFETY: as above, and each place is read just before its page comes out.
        unsafe { bury_list::<S>(frame, pages) }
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
                unsafe { S::A::window(self.count.frame()).cast().as_mut() };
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
/// Which kind of page a [`SlotWord`] names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotKind {
    Ram,
    Image,
    Everybodys,
    Unused,
}
/// A packed [`PageSlot`] word: 0 when empty, or `frame << 2 | kind`.
#[derive(Clone, Copy)]
struct SlotWord(u64);
impl SlotWord {
    fn is_empty(self) -> bool {
        self.0 == 0
    }
    fn kind(self) -> SlotKind {
        match self.0 & 3 {
            IMAGE => SlotKind::Image,
            EVERYBODYS => SlotKind::Everybodys,
            UNUSED => SlotKind::Unused,
            _ => SlotKind::Ram,
        }
    }
    fn frame(self) -> Option<Frame> {
        (!self.is_empty()).then_some(Frame(self.0 >> 2))
    }
}
/// An `Option<PageRef>` in 8 bytes, because a list of one's own copies them all.
#[repr(transparent)]
pub(crate) struct PageSlot<S: Sys> {
    /// 0, or four times the frame's number, and which [`PageRef`] it is. Frame 0 is never free memory.
    word: AtomicU64,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> PageSlot<S> {
    pub(crate) const fn empty() -> PageSlot<S> {
        PageSlot {
            word: AtomicU64::new(0),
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
            word: AtomicU64::new(word),
            from: PhantomData,
        }
    }
    /// Claims an empty slot for `page` under `LayoutLock::read`, in one atomic step.
    /// Returns `Ok(frame)` if this thread won, or `Err(page)` if another thread claimed it first.
    pub(crate) fn claim(&self, page: Counted<S>) -> Result<Frame, Counted<S>> {
        let frame = page.frame();
        let word = frame.0 << 2 | RAM;
        check(word != 0, "frame 0 isn't free memory");
        match self.word.compare_exchange(0, word, AcqRel, Acquire) {
            Ok(_) => {
                let _ = page.into_frame();
                Ok(frame)
            }
            Err(_) => Err(page),
        }
    }
    fn word(&self) -> SlotWord {
        SlotWord(self.word.load(Acquire))
    }
    /// It's zeros, and it came with another page that somebody needed.
    pub(crate) fn unused(page: Counted<S>) -> PageSlot<S> {
        let mut slot = PageSlot::new(PageRef::Ram(page));
        if !wrong!(NobodyMarksWhatCameAlong) {
            *slot.word.get_mut() |= UNUSED
        }
        slot
    }
    /// A file's page of zeros that only keeps room: nobody has written there yet. A file's lists have no other page of this kind.
    pub(crate) fn kept(page: Counted<S>) -> PageSlot<S> {
        let mut slot = PageSlot::new(PageRef::Everybodys(page));
        *slot.word.get_mut() |= UNUSED;
        slot
    }
    /// Whether a file has bytes here. Otherwise it's a hole, maybe with room.
    pub(crate) fn has_bytes(&self) -> bool {
        let is_kept = self.word().kind() == SlotKind::Unused && !wrong!(KeptRoomIsBytes);
        self.frame().is_some() && !is_kept
    }
    /// Somebody writes to this page of a file, or a program that has it mapped may do so from now on.
    pub(crate) fn has_bytes_now(&mut self) {
        if self.may_be_unused() && !wrong!(WrittenRoomStaysAHole) {
            let word = self.word.get_mut();
            *word = *word & !UNUSED | EVERYBODYS
        }
    }
    /// Has nobody looked yet whether it's used?
    pub(crate) fn may_be_unused(&self) -> bool {
        self.word().kind() == SlotKind::Unused
    }
    /// It is used, and nobody has to look again.
    pub(crate) fn is_used(&mut self) {
        check(self.may_be_unused(), "nobody knows it yet");
        *self.word.get_mut() &= !UNUSED
    }
    pub(crate) fn frame(&self) -> Option<Frame> {
        self.word().frame()
    }
    /// All that is in its page. Whoever else has the page may write there at the same moment.
    pub(crate) fn bytes(&self) -> Option<Racy<'_>> {
        // SAFETY: the slot keeps the frame, and nobody makes a reference to what is in it.
        (self.counted()).map(|frame| unsafe { Racy::new(S::A::window(frame), PAGE) })
    }
    /// Its frame of RAM, which is counted.
    pub(crate) fn counted(&self) -> Option<Frame> {
        let word = self.word();
        word.frame()
            .filter(|_| word.kind() != SlotKind::Image || wrong!(AnImagePageIsCounted))
    }
    /// The frame that comes back once nobody has it any more. An image's never does.
    pub(crate) fn names(&self) -> Names {
        let word = self.word();
        let one = Pages(1);
        match word.kind() {
            _ if word.is_empty() => Names::NOTHING,
            SlotKind::Image if !wrong!(AnImagesPageIsHeld) => Names::NOTHING,
            SlotKind::Everybodys if !wrong!(SharedMemoryCountsForEach) => Names {
                shared: one,
                ..Names::NOTHING
            },
            SlotKind::Image | SlotKind::Everybodys | SlotKind::Ram | SlotKind::Unused => {
                Names::own(one)
            }
        }
    }
    /// It's shared memory: whoever has it may write there, and nobody ever copies it. So it doesn't matter who else has it, and
    /// a fork takes no right to it away.
    pub(crate) fn is_everybodys(&self) -> bool {
        self.word().kind() == SlotKind::Everybodys
    }
    /// Does more than one list name it? An image's page counts as such, because nobody may ever write to it. Only
    /// [`Others`] asks, after the list, and not for a page that is everybody's.
    fn is_shared(&self) -> bool {
        let shared = |frame| S::memory().frames.is_shared(frame);
        let is_images = self.counted().is_none() && !wrong!(AnImagePageIsWritable);
        !self.word().is_empty()
            && (is_images || self.counted().is_some_and(shared))
            && !wrong!(NobodyCounts)
    }
    /// A page that is everybody's, for one more. `None` if there is none yet.
    pub(crate) fn for_one_more(&self) -> Option<Result<Counted<S>, NoMemory>> {
        let frame = self.frame()?;
        if !wrong!(ASecondHolderIsntCounted)
            && let Err(why) = S::memory().frames.share(frame)
        {
            return Some(Err(why));
        }
        // SAFETY: it was counted for this one just now.
        Some(Ok(unsafe { Counted::from_frame(frame) }))
    }
    /// This place of an object has the page from now on, and so has whoever gets the answer. It stays there also if nobody else may
    /// have it.
    pub(crate) fn begins_with(&mut self, page: Counted<S>) -> Result<PageRef<S>, NoMemory> {
        let is_new = self.word().is_empty() || wrong!(TheSecondBringsItsOwn);
        check(is_new, "PAGE: an object has two pages for one place");
        if wrong!(AnObjectKeepsItsPages) {
            S::memory().frames.share(page.frame())?
        }
        *self = PageSlot::new(PageRef::Everybodys(page));
        must(self.for_one_more(), "it's there now").map(PageRef::Everybodys)
    }
    /// The same page for one more list. If it isn't everybody's, nobody may write there from now on. So every CPU has already
    /// forgotten that it could (PAGE): it did when this list was shared.
    fn share(&self) -> Result<PageSlot<S>, NoMemory> {
        let word = self.word();
        if let Some(frame) = self.counted()
            && !wrong!(ACopiedListCountsNothing)
        {
            S::memory().frames.share(frame)?
        }
        Ok(PageSlot {
            word: AtomicU64::new(word.0),
            from: PhantomData,
        })
    }
}
impl<S: Sys> Drop for PageSlot<S> {
    fn drop(&mut self) {
        if let Some(frame) = self.counted() {
            // SAFETY: `new` got it from `into_frame`, and the slot goes with it.
            drop(unsafe { Counted::<S>::from_frame(frame) })
        }
    }
}

/// The pages of a turn, which lie side by side in one list, as whoever writes their entries under `LayoutLock::write`
/// gets them. It comes with the note that a space keeps with each block, so no exclusive writer can write an entry and
/// forget that. (The shared-list fast path in `Tables::fill_one_shared` bypasses `Turn` because `repair_shared` has
/// already checked `!b.list.is_shared()` and `(!rights.write || b.is_open)` in the same hold.)
pub(crate) struct Turn<'a, S: Sys> {
    pub(crate) range: VaRange,
    pub(crate) slots: &'a [PageSlot<S>],
    pub(crate) others: Others<'a, S>,
    /// Some entry of this space may allow a write in this block, to a page that isn't everybody's.
    pub(crate) is_open: &'a mut bool,
    /// What the block's list names, and how many entries of files there are beside it.
    pub(crate) names: &'a mut InAList,
}
impl<S: Sys> Turn<'_, S> {
    /// What a program may do with this page of it now. On the exclusive path `Tables` always asks here, whatever rights
    /// a mapping has, so nobody may write where another space would see it (PAGE). `Tables::fill_one_shared` only runs
    /// on a private, unshared block whose `is_open` is already set for writes, checked by `repair_shared` in the same hold.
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
