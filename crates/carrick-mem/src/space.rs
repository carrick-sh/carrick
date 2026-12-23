//! Address spaces, and the objects they map.
use crate::{
    About, Array, Counted, Map, NoMemory, PageRef, Pooled, Ref, Sys, Vacant,
    frames::PageSlot,
    tables::{Shootdown, Spare, Tables},
};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_sync::{
    At, Current, Drain, FrontL, Gate, Killed, Law, LayoutL, Level, Locked, MaySleep,
    MayWaitForever, PagesL, RwMutex, State, TablesL, Top,
};
use carrick_wire::{check, index, must, wrong};
use core::{marker::PhantomData, mem, ptr::null};

pub struct Space<S: Sys> {
    layout: RwMutex<Layout<S>, LayoutL, S>,
    /// The root of `tables`, which never changes. A CPU that switches to it needs no lock. It goes before them,
    /// because they have to live as long as it does.
    root: <S::A as Arch>::Root,
    tables: Locked<Tables<S>, TablesL, S>,
}
/// What is mapped where. No two overlap.
struct Layout<S: Sys> {
    mappings: Map<UserVa, Mapping<S>, S, Gaps>,
}
type Room<S> = Vacant<UserVa, Mapping<S>, S, Gaps>;
struct Mapping<S: Sys> {
    pages: Pages,
    /// `None` if nothing may be done there. So it is if there are no pages.
    rights: Option<Rights>,
    holds: Holds<S>,
}
enum Holds<S: Sys> {
    /// Addresses only.
    Nothing,
    /// All but the `first` so many of these. Those are another mapping's, or gone, and so are any that are left
    /// at the end.
    Private { front: Ref<Front<S>>, first: Pages },
}
impl<S: Sys> Mapping<S> {
    /// A part of it, behind so many `others`. The pages stay in the one set that both share.
    fn part(&self, others: Pages, pages: Pages) -> Mapping<S> {
        let holds = match &self.holds {
            Holds::Nothing => Holds::Nothing,
            Holds::Private { front, first } => Holds::Private {
                front: front.clone(),
                first: if wrong!(BothPartsBeginAtTheFirst) {
                    *first
                } else {
                    Pages(first.0 + others.0)
                },
            },
        };
        Mapping {
            pages,
            rights: self.rights,
            holds,
        }
    }
    fn may(&self, access: Access) -> bool {
        self.rights.is_some_and(|rights| match access {
            Access::Read => true,
            Access::Write => rights.write,
            Access::Execute => rights.execute,
        })
    }
}

/// Where a part of the list begins and ends, and the most bytes in it that nobody has side by side. What is
/// below [`UserVa::LOWEST`] counts as taken.
///
/// They are numbers, because a mapping may end where the user half does, and no [`UserVa`] is there.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Gaps {
    /// Bare: an address that may be just behind the user half.
    start: u64,
    /// Bare: an address that may be just behind the user half.
    end: u64,
    /// Bare: a count of bytes.
    widest: u64,
}
impl<S: Sys> About<UserVa, Mapping<S>> for Gaps {
    fn new(at: &UserVa, mapping: &Mapping<S>, left: Option<&Gaps>, right: Option<&Gaps>) -> Gaps {
        let start = at.get().max(UserVa::LOWEST.get());
        let end = end_of(*at, mapping.pages).max(start);
        let before = left.map_or(0, |left| left.widest.max(start - left.end));
        let after = right.map_or(0, |right| right.widest.max(right.start - end));
        Gaps {
            start: left.map_or(start, |left| left.start),
            end: right.map_or(end, |right| right.end),
            widest: before.max(after),
        }
    }
}
/// The first address behind them, which may be the end of the user half.
///
/// Bare: an address that may be just behind the user half.
fn end_of(at: UserVa, pages: Pages) -> u64 {
    at.get() + (pages.0 * PAGE) as u64
}

/// So many entries change in one hold of the lock on the page tables.
pub(crate) const AT_ONCE: usize = 64;

/// `None` if they aren't whole pages in the user half, or none at all.
fn whole(start: UserVa, pages: Pages) -> Option<VaRange> {
    let len = pages.0.checked_mul(PAGE)? as u64;
    let end = start.get().checked_add(len)?;
    let fits = start.get().is_multiple_of(PAGE as u64) && len > 0 && end <= UserVa::END;
    fits.then_some(VaRange { start, pages })
}
/// Page number `n` of a range that has it.
///
/// Bare: how many pages of the range come before it.
pub(crate) fn page_of(range: VaRange, n: usize) -> UserVa {
    let va = UserVa::new(range.start.get() + (n * PAGE) as u64);
    must(va, "a range is in the user half")
}
/// Pieces of a range, each short enough for one hold of the lock. With the number of the first page.
///
/// Bare: how many pages of the range come before the piece.
fn in_turns(range: VaRange) -> impl Iterator<Item = (usize, VaRange)> {
    (0..range.pages.0).step_by(AT_ONCE).map(move |first| {
        let pages = Pages((range.pages.0 - first).min(AT_ONCE));
        let start = page_of(range, first);
        (first, VaRange { start, pages })
    })
}

impl<S: Sys> Layout<S> {
    /// The mapping that has this page, and where it starts.
    fn at(&self, va: UserVa) -> Option<(UserVa, &Mapping<S>)> {
        let (at, mapping) = self.mappings.up_to(&va)?;
        (va.get() < end_of(*at, mapping.pages)).then_some((*at, mapping))
    }
    /// The lowest mapping that has a page in `range`.
    fn first_in(&self, range: VaRange) -> Option<(UserVa, &Mapping<S>)> {
        self.at(range.start).or_else(|| {
            let (at, mapping) = self.mappings.starting_at(&range.start)?;
            (at.get() < end_of(range.start, range.pages)).then_some((*at, mapping))
        })
    }
    /// Is every page of `range` mapped, by a mapping that is `like` this?
    fn all(&self, range: VaRange, like: impl Fn(&Mapping<S>) -> bool) -> bool {
        let end = end_of(range.start, range.pages);
        let mut next = Some(range.start);
        while let Some(va) = next.filter(|va| va.get() < end) {
            let Some((at, mapping)) = self.at(va).filter(|(_, mapping)| like(mapping)) else {
                return false;
            };
            next = UserVa::new(end_of(at, mapping.pages))
        }
        true
    }
    /// The lowest place with nothing in it. Each step goes one entry down.
    fn gap(&self, pages: Pages) -> Option<VaRange> {
        let len = pages.0.checked_mul(PAGE)? as u64;
        // Nobody has anything from `start` on, as far as the first of what is below `place`.
        let (mut start, mut place) = (UserVa::LOWEST.get(), self.mappings.top());
        while let Some(entry) = place {
            let fits = |end: u64| end.saturating_sub(start) >= len;
            place = match &entry.left {
                Some(left) if fits(left.about.start) || left.about.widest >= len => &entry.left,
                left => {
                    start = left.as_ref().map_or(start, |left| left.about.end);
                    if entry.key.get().saturating_sub(start) >= len {
                        break;
                    }
                    let end = end_of(entry.key, entry.value.pages);
                    start = start.max(end);
                    &entry.right
                }
            }
        }
        whole(UserVa::new(start)?, pages)
    }
    /// Is it all in one mapping?
    fn all_one(&self, range: VaRange) -> bool {
        self.at(range.start)
            .is_some_and(|(at, m)| end_of(at, m.pages) >= end_of(range.start, range.pages))
    }
    /// Which ends of `range` are inside a mapping. That one is cut there.
    fn cuts(&self, range: VaRange) -> [bool; 2] {
        let inside =
            |va: Option<UserVa>| va.is_some_and(|va| self.at(va).is_some_and(|(at, _)| at != va));
        [
            inside(Some(range.start)),
            inside(UserVa::new(end_of(range.start, range.pages))),
        ]
    }
    /// Takes the lowest mapping out of `range`, or the part of it that lies in there. The rest stays. `rooms`
    /// has what [`cuts`](Layout::cuts) says, and gets the room of what is gone.
    fn take_from(&mut self, range: VaRange, rooms: &mut Rooms<S>) -> Option<(UserVa, Mapping<S>)> {
        let (at, _) = self.first_in(range)?;
        let (room, all) = must(self.mappings.take(&at), "it was there just now");
        rooms.put(room);
        let pages = |from: u64, to: u64| Pages(index(to.saturating_sub(from) / PAGE as u64));
        let end = end_of(at, all.pages);
        let start = at.max(range.start);
        let before = pages(at.get(), start.get());
        let inside = pages(start.get(), end.min(end_of(range.start, range.pages)));
        let after = Pages(all.pages.0 - before.0 - inside.0);
        if before.0 > 0 {
            self.mappings
                .insert(rooms.get(), at, all.part(Pages(0), before));
        }
        if after.0 > 0 && !wrong!(ACutLosesWhatIsBehind) {
            let others = Pages(before.0 + inside.0);
            let part = all.part(others, after);
            let at = page_of(
                VaRange {
                    start: at,
                    pages: all.pages,
                },
                others.0,
            );
            self.mappings.insert(rooms.get(), at, part);
        }
        Some((start, all.part(before, inside)))
    }
}
/// Places in the list, taken before anything in it changes.
struct Rooms<S: Sys>([Option<Room<S>>; 3]);
impl<S: Sys> Rooms<S> {
    /// Bare: a count of pages.
    fn new<H: MaySleep>(at: &mut At<'_, H>, n: usize) -> Result<Rooms<S>, NoMemory> {
        let mut rooms = Rooms([const { None }; 3]);
        for place in rooms.0.iter_mut().take(n) {
            *place = Some(Vacant::new(at)?)
        }
        Ok(rooms)
    }
    fn get(&mut self) -> Room<S> {
        must(
            self.0.iter_mut().find_map(Option::take),
            "a place for each end was taken",
        )
    }
    /// More than three are never needed at once.
    fn put(&mut self, room: Room<S>) {
        if let Some(place) = self.0.iter_mut().find(|place| place.is_none()) {
            *place = Some(room)
        }
    }
}

/// The private pages that one `map` made. If their mapping is cut, all its parts have this one, so that a
/// fork copies each page once.
pub(crate) struct Front<S: Sys> {
    slots: Locked<Slots<S>, FrontL, S>,
}
impl<S: Sys> Pooled for Front<S> {
    /// Its pages go with its fields.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// In two levels, because one long array would need frames that lie side by side.
struct Slots<S: Sys> {
    blocks: Array<Block<S>, S>,
}
impl<S: Sys> Law for Slots<S> {
    /// Nothing waits for a page here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// The slots of 2 MiB, in a frame of their own.
struct Block<S: Sys>(Counted<S>);
const SLOTS: usize = PAGE / size_of::<u64>();
impl<S: Sys> Block<S> {
    fn slots(&mut self) -> &mut [PageSlot<S>; SLOTS] {
        // SAFETY: the frame is this block's alone. It began as zeros, which are empty slots, and
        // nobody writes there in another way.
        unsafe { S::A::window(self.0.frame()).cast().as_mut() }
    }
}
impl<S: Sys> Drop for Block<S> {
    fn drop(&mut self) {
        self.slots().fill_with(PageSlot::empty)
    }
}
impl<S: Sys> Front<S> {
    /// So many new pages, all zeros.
    fn new(at: &mut At<'_, Top>, pages: Pages) -> Result<Ref<Front<S>>, NoMemory> {
        let frames = &S::memory().frames;
        let mut blocks = Array::new();
        blocks.reserve(at, pages.0.div_ceil(SLOTS))?;
        for first in (0..pages.0).step_by(SLOTS) {
            let mut block = Block(frames.take(at)?);
            for slot in block.slots().iter_mut().take(pages.0 - first) {
                *slot = PageSlot::new(PageRef::Ram(frames.take(at)?));
            }
            check(blocks.push(block).is_ok(), "there is room for every block");
        }
        let slots = Locked::new(Slots { blocks });
        Ref::new(at, &S::memory().fronts, Front { slots })
    }
    /// Before any of `pages` may be run, which are behind the `first` so many.
    fn publish_code<H: Level>(&self, at: &mut At<'_, H>, first: Pages, pages: Pages) {
        if wrong!(CodeNotPublished) {
            return;
        }
        let first = if wrong!(ACutPublishesOtherPages) {
            0
        } else {
            first.0
        };
        for n in first..first + pages.0 {
            let frame = self.slots.with(at, |slots, _| slots.slot(n).frame());
            frame.map_or((), S::A::publish_code)
        }
    }
}
impl<S: Sys> Slots<S> {
    /// Page number `n`, counted from the first that `map` made.
    ///
    /// Bare: how many pages come before it.
    fn slot(&mut self, n: usize) -> &mut PageSlot<S> {
        let block = self.blocks.get_mut(n / SLOTS);
        let slot = block.and_then(|block| block.slots().get_mut(n % SLOTS));
        must(slot, "a mapping has a slot for each page")
    }
}

impl<S: Sys> Pooled for Space<S> {
    /// Its tables go with its fields.
    fn last(&mut self, _: &mut At<'_, Drain>) {
        check(
            !self.is_active(),
            "PAGE: a space ended on a CPU that uses it",
        );
    }
}
impl<S: Sys> Space<S> {
    /// An empty one.
    pub fn new(at: &mut At<'_, Top>) -> Result<Ref<Space<S>>, NoMemory> {
        let memory = S::memory();
        let table = memory.frames.take(at)?;
        // SAFETY: it's zeroed and new, and the space keeps it for as long as the root.
        let root = unsafe { S::A::new_root(table.frame()) };
        // The kernel's half is new.
        S::A::publish_entries();
        let layout = Layout {
            mappings: Map::new(),
        };
        let space = Space {
            layout: RwMutex::new(layout),
            tables: Locked::new(Tables::new(table)),
            root,
        };
        Ref::new(at, &memory.spaces, space)
    }
    /// From now on this CPU's user addresses mean this space. It notes that in
    /// [`CpuHead::space`](carrick_arch::CpuHead::space), where a [`Transfer`](crate::Transfer) looks
    /// to see whether the CPU's own copy would reach the right one.
    ///
    /// # Safety
    /// This CPU keeps a `Ref` to the space until it activates another, or calls `deactivate`.
    pub unsafe fn activate(&self) {
        // SAFETY: the caller keeps the space, and with it every table.
        unsafe {
            S::A::activate(&self.root);
            S::A::cpu().set_space((&raw const *self).cast());
        }
    }
    /// This CPU has no user addresses now, so nobody needs to interrupt it for a flush.
    pub fn deactivate() {
        S::A::activate_kernel();
        // SAFETY: that was just now, on this CPU.
        unsafe { S::A::cpu().set_space(null()) }
    }
    /// Is it the one that this CPU's user addresses mean?
    pub fn is_active(&self) -> bool {
        S::A::cpu().space() == (&raw const *self).cast()
    }
    pub(crate) fn root(&self) -> &<S::A as Arch>::Root {
        &self.root
    }
    /// Its pages are there at once, and all zeros. Whatever was at a given place is gone. If it fails,
    /// nothing has changed.
    pub fn map(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        m: NewMapping<S>,
    ) -> Result<UserVa, MapError> {
        // Before any memory is taken, because a program chooses the length.
        let first = whole(m.at.unwrap_or(UserVa::LOWEST), m.pages);
        let too_long = m.at.is_none() && m.pages.0 > 0;
        let first = first.ok_or(if too_long {
            MapError::NoRoom
        } else {
            MapError::Refused
        })?;
        let holds = match m.what {
            Mapped::Reserved => Holds::Nothing,
            Mapped::Private(None) => Holds::Private {
                front: Front::new(at, m.pages)?,
                first: Pages(0),
            },
            #[expect(clippy::todo, reason = "slice 3: objects")]
            Mapped::Private(Some(_)) | Mapped::Shared(..) => todo!("slice 3: objects"),
        };
        let mapping = Mapping {
            pages: m.pages,
            rights: matches!(holds, Holds::Private { .. }).then_some(m.rights),
            holds,
        };
        let room = Vacant::new(at)?;
        self.layout.write(at, me, |layout, at| {
            let range = match m.at {
                None => layout.gap(m.pages).ok_or(MapError::NoRoom)?,
                Some(_) => first,
            };
            if wrong!(MapTakesOutFirst) {
                self.take_out(at, layout, range)?
            }
            // All that can fail comes before anything changes.
            let mut spare = match &mapping.holds {
                Holds::Nothing => None,
                Holds::Private { .. } => Some(Spare::for_all(at, range)?),
            };
            self.take_out(at, layout, range)?;
            self.show(at, range.start, &mapping, m.rights, spare.as_mut());
            layout.mappings.insert(room, range.start, mapping);
            Ok(range.start)
        })
    }
    /// Makes entries for a mapping that has none. `spare` is for the page tables that it needs. If it had
    /// entries before, all its tables are still there.
    fn show(
        &self,
        at: &mut At<'_, LayoutL>,
        start: UserVa,
        mapping: &Mapping<S>,
        rights: Rights,
        mut spare: Option<&mut Spare<S>>,
    ) {
        let Holds::Private { front, first } = &mapping.holds else {
            return;
        };
        if rights.execute && !wrong!(ShownCodeNotPublished) {
            front.publish_code(at, *first, mapping.pages)
        }
        let pages = mapping.pages;
        for (n, part) in in_turns(VaRange { start, pages }) {
            front.slots.with(at, |slots, at| {
                self.tables.with(at, |tables, _| {
                    for i in 0..part.pages.0 {
                        let page = slots.slot(first.0 + n + i);
                        tables.fill(page_of(part, i), page, rights, spare.as_deref_mut())
                    }
                    tables.publish()
                })
            })
        }
    }
    /// Whatever is mapped in `range` is gone when it returns, on every CPU too. Nothing need be there. It only
    /// fails if `range` begins and ends inside one mapping, because then the list gets longer.
    pub fn unmap(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        let range = whole(range.start, range.pages).ok_or(MapError::Refused)?;
        self.layout
            .write(at, me, |layout, at| self.take_out(at, layout, range))?;
        Ok(())
    }
    /// If it fails, nothing has changed.
    fn take_out(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        range: VaRange,
    ) -> Result<(), NoMemory> {
        // The room of what is gone does for one end.
        let more = layout.cuts(range) == [true, true] && layout.all_one(range);
        let mut rooms = Rooms::new(at, more.into())?;
        let mut old = Shootdown::new(self);
        while let Some((start, mapping)) = layout.take_from(range, &mut rooms) {
            let Holds::Private { front, first } = &mapping.holds else {
                continue;
            };
            let pages = mapping.pages;
            for (n, part) in in_turns(VaRange { start, pages }) {
                if old.room() < part.pages.0 {
                    old.release(at)
                }
                front.slots.with(at, |slots, at| {
                    self.tables
                        .with(at, |tables, _| tables.change(part, None, &mut old));
                    for i in 0..part.pages.0 {
                        let page = mem::replace(slots.slot(first.0 + n + i), PageSlot::empty());
                        check(old.add(page).is_ok(), "there is room for this part")
                    }
                })
            }
        }
        if !wrong!(ShootdownIsDropped) {
            old.release(at)
        }
        Ok(())
    }
    /// `None` takes away every right. What a page holds stays. When it returns, every CPU does as the
    /// new rights say. All of `range` has to be mapped, or nothing changes.
    pub fn protect(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
        to: Option<Rights>,
    ) -> Result<(), MapError> {
        let range = whole(range.start, range.pages).ok_or(MapError::Refused)?;
        self.layout.write(at, me, |layout, at| {
            // One without pages has none that anybody could have a right to.
            let may = |m: &Mapping<S>| to.is_none() || matches!(m.holds, Holds::Private { .. });
            if !layout.all(range, may) {
                return Err(MapError::Refused);
            }
            let ends = layout.cuts(range).into_iter().filter(|cut| *cut).count();
            let mut rooms = Rooms::new(at, ends)?;
            let mut old = Shootdown::new(self);
            let mut next = Some(range);
            while let Some(range) = next {
                let taken = layout.take_from(range, &mut rooms);
                let (start, mut mapping) = must(taken, "all of it is mapped");
                self.change(at, start, &mapping, to, &mut old);
                mapping.rights = to;
                let pages = Pages(range.pages.0 - mapping.pages.0);
                next = (pages.0 > 0).then(|| VaRange {
                    start: page_of(range, mapping.pages.0),
                    pages,
                });
                layout.mappings.insert(rooms.get(), start, mapping);
            }
            old.release(at);
            Ok(())
        })
    }
    /// From the rights that a mapping has to others.
    fn change(
        &self,
        at: &mut At<'_, LayoutL>,
        start: UserVa,
        mapping: &Mapping<S>,
        to: Option<Rights>,
        out: &mut Shootdown<'_, S>,
    ) {
        let Holds::Private { front, first } = &mapping.holds else {
            return;
        };
        let pages = mapping.pages;
        match (mapping.rights, to) {
            (None, Some(rights)) => self.show(at, start, mapping, rights, None),
            (old, _) => {
                let runs = |rights: Option<Rights>| rights.is_some_and(|r| r.execute);
                if runs(to) && !runs(old) {
                    front.publish_code(at, *first, pages)
                }
                for (_, part) in in_turns(VaRange { start, pages }) {
                    self.tables
                        .with(at, |tables, _| tables.change(part, to, out))
                }
            }
        }
    }
    /// A copy for a new process. Its page tables are empty.
    ///
    /// Both share each page from now on, so no CPU may still write to one through an old entry. The types can't
    /// say that. So whoever writes this looks that the [`Shootdown`](crate::Shootdown) of each part is released
    /// before the child gets a reference to a page of it.
    #[expect(clippy::todo, unused_variables, reason = "slice 2: fork")]
    pub fn duplicate(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<Ref<Space<S>>, NoFork> {
        todo!("slice 2: fork")
    }
    /// Makes a page present, waiting for it if need be. `Fault` is the program's own mistake.
    ///
    /// For now every page is there from the start. But whoever maps over another mapping takes its pages out
    /// first, and holds the list until the new ones are there. So the list says what is true.
    ///
    /// Whoever repairs a shared page holds the list alone, from the last look at the page until its new entry is
    /// there. In between every CPU has to flush, and nobody waits for that under a spinlock. So the list is all
    /// that keeps a second thread from repairing the same page.
    pub fn resolve<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
    ) -> Result<(), AccessError> {
        let may = self.layout.read(at, me, |layout, _| {
            layout
                .at(va)
                .is_some_and(|(_, mapping)| mapping.may(access))
        });
        may.then_some(()).ok_or(AccessError::Fault { done: 0 })
    }
    /// Does `f` while no mapping changes.
    pub(crate) fn unchanged<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        f: impl FnOnce() -> R,
    ) -> R {
        self.layout.read(at, me, |_, _| f())
    }
}

/// Why a user address couldn't be used.
#[derive(Debug)]
pub enum AccessError {
    Killed(Killed),
    /// There is no memory for a page of *this* space. If a program needed the page, it ends. If the space is a
    /// new one that nobody runs in yet, only its making fails. The type can't tell the two apart, so whoever
    /// began the access does.
    NoMemory,
    /// `done` bytes were copied before it.
    Fault {
        /// Bare: a count of bytes.
        done: usize,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    NoMemory,
    /// Nothing that large is free.
    NoRoom,
    /// The object can't give these rights, or part of the range isn't mapped. Or it isn't whole pages
    /// in the user half.
    Refused,
}
impl From<NoMemory> for MapError {
    fn from(_: NoMemory) -> Self {
        MapError::NoMemory
    }
}
#[derive(Debug)]
pub enum NoFork {
    NoMemory,
    Killed(Killed),
}

pub struct NewMapping<S: Sys> {
    /// `None` lets the space choose. A given place replaces what was there.
    pub at: Option<UserVa>,
    pub pages: Pages,
    pub rights: Rights,
    pub what: Mapped<S>,
}
/// Offsets are in pages.
pub enum Mapped<S: Sys> {
    /// Takes up addresses, and nothing else.
    Reserved,
    /// Private pages over an object, or over zeros.
    Private(
        /// Bare until #4616: an offset in the object, in pages.
        Option<(Ref<MemObject<S>>, u64)>,
    ),
    Shared(
        Ref<MemObject<S>>,
        /// Bare until #4616: an offset in the object, in pages.
        u64,
    ),
}

/// Pages that spaces can map: a file's, or shared memory.
#[expect(dead_code, reason = "slice 3: objects")]
pub struct MemObject<S: Sys> {
    pages: Gate<PageMap<S>, PagesL, S>,
    back: Back,
}
impl<S: Sys> Pooled for MemObject<S> {
    #[expect(clippy::todo, reason = "slice 3: objects")]
    fn last(&mut self, _: &mut At<'_, Drain>) {
        todo!("slice 3: objects")
    }
}
/// What an absent page of the object holds.
#[derive(Clone, Copy, Debug)]
pub enum Back {
    Zero,
    Image { first: Frame },
}
/// The size, and who maps it, are in here too.
struct PageMap<S: Sys> {
    pages: PhantomData<PageRef<S>>,
}
#[expect(clippy::todo, reason = "slice 3: objects")]
impl<S: Sys> State for PageMap<S> {
    /// This page has settled: it is present, or it is certain that it can't be.
    ///
    /// Bare until #4616: which page of the object.
    type Want = u64;
    type Got = Option<PageRef<S>>;
    const NAME: &'static str = "a page";
    fn ready(&self, _: &u64) -> bool {
        todo!("slice 3: objects")
    }
    fn take(&mut self, _: &u64) -> Option<PageRef<S>> {
        todo!("slice 3: objects")
    }
}
