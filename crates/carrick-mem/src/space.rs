//! Address spaces, and the objects they map.
use crate::{
    Array, Counted, Map, NoMemory, PageRef, Pooled, Ref, Sys, Vacant,
    frames::PageSlot,
    tables::{Shootdown, Spare, Tables},
};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_sync::{
    At, Current, Drain, Gate, Killed, LayoutL, Locked, MayWaitForever, PagesL, RwMutex, State,
    TablesL, Top,
};
use carrick_wire::{check, must, stop, wrong};
use core::{marker::PhantomData, ptr::null};

pub struct Space<S: Sys> {
    layout: RwMutex<Layout<S>, LayoutL, S>,
    /// The root of `tables`, which never changes. A CPU that switches to it needs no lock. It goes before them,
    /// because they have to live as long as it does.
    root: <S::A as Arch>::Root,
    tables: Locked<Tables<S>, TablesL, S>,
}
/// What is mapped where. No two overlap.
struct Layout<S: Sys> {
    mappings: Map<UserVa, Mapping<S>, S>,
}
struct Mapping<S: Sys> {
    pages: Pages,
    /// `None` if nothing may be done there.
    rights: Option<Rights>,
    holds: Holds<S>,
}
enum Holds<S: Sys> {
    /// Addresses only.
    Nothing,
    Private(Private<S>),
}

/// Below it, nothing is put unless a program asks for it, so that a null pointer finds nothing.
const LOWEST: UserVa = match UserVa::new(1 << 16) {
    Some(va) => va,
    None => stop("an address in the user half"),
};
/// So many entries change in one hold of the lock on the page tables.
const AT_ONCE: usize = 64;

/// `None` if they aren't whole pages in the user half, or none at all.
fn whole(start: UserVa, pages: Pages) -> Option<VaRange> {
    let len = pages.0.checked_mul(PAGE)? as u64;
    let end = start.get().checked_add(len)?;
    let fits = start.get().is_multiple_of(PAGE as u64) && len > 0 && end <= UserVa::END;
    fits.then_some(VaRange { start, pages })
}
/// Page number `n` of a range that has it.
pub(crate) fn page_of(range: VaRange, n: usize) -> UserVa {
    let va = UserVa::new(range.start.get() + (n * PAGE) as u64);
    must(va, "a range is in the user half")
}
/// Pieces of a range, each short enough for one hold of the lock. With the number of the first page.
fn in_turns(range: VaRange) -> impl Iterator<Item = (usize, VaRange)> {
    (0..range.pages.0).step_by(AT_ONCE).map(move |first| {
        let pages = Pages((range.pages.0 - first).min(AT_ONCE));
        let start = page_of(range, first);
        (first, VaRange { start, pages })
    })
}

impl<S: Sys> Layout<S> {
    /// The lowest mapping that has a page in `range`.
    fn first_in(&self, range: VaRange) -> Option<(UserVa, Pages)> {
        let before = self.mappings.up_to(&range.start);
        let after = self.mappings.starting_at(&range.start);
        let overlaps = |at: UserVa, pages: Pages| {
            let (from, to) = (range.start.get(), page_of(range, range.pages.0 - 1).get());
            at.get() <= to && at.get() + (pages.0 * PAGE) as u64 > from
        };
        [before, after]
            .into_iter()
            .flatten()
            .map(|(at, mapping)| (*at, mapping.pages))
            .find(|(at, pages)| overlaps(*at, *pages))
    }
    /// The lowest place with nothing in it.
    fn gap(&self, pages: Pages) -> Option<VaRange> {
        let mut start = LOWEST;
        loop {
            let range = whole(start, pages)?;
            let Some((at, pages)) = self.first_in(range) else {
                return Some(range);
            };
            start = UserVa::new(at.get() + (pages.0 * PAGE) as u64)?;
        }
    }
}

/// A mapping's own pages, in two levels, because one long array would need frames that lie side by
/// side.
struct Private<S: Sys> {
    blocks: Array<Block<S>, S>,
}
/// The slots of 2 MiB, in a frame of their own.
struct Block<S: Sys>(Counted<S>);
const SLOTS: usize = PAGE / size_of::<u64>();
impl<S: Sys> Block<S> {
    fn slots(&self) -> &[PageSlot<S>; SLOTS] {
        // SAFETY: the frame is this block's alone. It began as zeros, which are empty slots, and
        // only `slots_mut` writes there.
        unsafe { S::A::window(self.0.frame()).cast().as_ref() }
    }
    fn slots_mut(&mut self) -> &mut [PageSlot<S>; SLOTS] {
        // SAFETY: as above.
        unsafe { S::A::window(self.0.frame()).cast().as_mut() }
    }
}
impl<S: Sys> Drop for Block<S> {
    fn drop(&mut self) {
        self.slots_mut().fill_with(PageSlot::empty)
    }
}
impl<S: Sys> Private<S> {
    /// So many new pages, all zeros.
    fn new(at: &mut At<'_, Top>, pages: Pages) -> Result<Private<S>, NoMemory> {
        let frames = &S::memory().frames;
        let mut blocks = Array::new();
        blocks.reserve(at, pages.0.div_ceil(SLOTS))?;
        for first in (0..pages.0).step_by(SLOTS) {
            let mut block = Block(frames.take(at)?);
            for slot in block.slots_mut().iter_mut().take(pages.0 - first) {
                *slot = PageSlot::new(PageRef::Ram(frames.take(at)?));
            }
            check(blocks.push(block).is_ok(), "there is room for every block");
        }
        Ok(Private { blocks })
    }
    /// Before any of them may be run.
    fn publish_code(&self, pages: Pages) {
        if wrong!(CodeNotPublished) {
            return;
        }
        (0..pages.0)
            .filter_map(|n| self.slot(n).frame())
            .for_each(S::A::publish_code)
    }
    /// Page number `n`, counted from the start of the mapping.
    fn slot(&self, n: usize) -> &PageSlot<S> {
        let block = self.blocks.get(n / SLOTS);
        let slot = block.and_then(|block| block.slots().get(n % SLOTS));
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
    /// Its pages are there at once, and all zeros. If it fails, nothing has changed.
    pub fn map(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        m: NewMapping<S>,
    ) -> Result<UserVa, MapError> {
        // Before any memory is taken, because a program chooses the length.
        let first = whole(m.at.unwrap_or(LOWEST), m.pages);
        let too_long = m.at.is_none() && m.pages.0 > 0;
        let first = first.ok_or(if too_long {
            MapError::NoRoom
        } else {
            MapError::Refused
        })?;
        let holds = match m.what {
            Mapped::Reserved => Holds::Nothing,
            Mapped::Private(None) => Holds::Private(Private::new(at, m.pages)?),
            #[expect(clippy::todo, reason = "slice 3: objects")]
            Mapped::Private(Some(_)) | Mapped::Shared(..) => todo!("slice 3: objects"),
        };
        let room = Vacant::new(at)?;
        self.layout.write(at, me, |layout, at| {
            let range = match m.at {
                None => layout.gap(m.pages).ok_or(MapError::NoRoom)?,
                Some(_) if layout.first_in(first).is_none() => first,
                #[expect(clippy::todo, reason = "1.1e: over another mapping")]
                Some(_) => todo!("1.1e: over another mapping"),
            };
            let mapping = Mapping {
                pages: m.pages,
                rights: Some(m.rights),
                holds,
            };
            self.show(at, range, &mapping, m.rights)?;
            layout.mappings.insert(room, range.start, mapping);
            Ok(range.start)
        })
    }
    /// Makes entries for a mapping that has none.
    fn show(
        &self,
        at: &mut At<'_, LayoutL>,
        range: VaRange,
        mapping: &Mapping<S>,
        rights: Rights,
    ) -> Result<(), NoMemory> {
        let Holds::Private(pages) = &mapping.holds else {
            return Ok(());
        };
        let mut spare = Spare::for_all(at, range)?;
        if rights.execute && !wrong!(ShownCodeNotPublished) {
            pages.publish_code(range.pages)
        }
        for (first, part) in in_turns(range) {
            self.tables.with(at, |tables, _| {
                for n in 0..part.pages.0 {
                    let (va, page) = (page_of(part, n), pages.slot(first + n));
                    tables.fill(va, page, rights, &mut spare)
                }
                tables.publish()
            })
        }
        Ok(())
    }
    #[expect(clippy::todo, unused_variables, reason = "1.1e: unmapping")]
    pub fn unmap(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        todo!("1.1e: unmapping")
    }
    /// `None` takes away every right. What a page holds stays. When it returns, every CPU does as the
    /// new rights say.
    pub fn protect(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
        to: Option<Rights>,
    ) -> Result<(), MapError> {
        let range = whole(range.start, range.pages).ok_or(MapError::Refused)?;
        self.layout.write(at, me, |layout, at| {
            if layout.first_in(range).is_none() {
                return Err(MapError::Refused);
            }
            let mapping = layout.mappings.get_mut(&range.start);
            #[expect(clippy::todo, reason = "1.1e: part of a mapping")]
            let Some(mapping) = mapping.filter(|mapping| mapping.pages == range.pages) else {
                todo!("1.1e: part of a mapping")
            };
            let Holds::Private(pages) = &mapping.holds else {
                // It has no pages that anybody could have a right to.
                return to.map_or(Ok(()), |_| Err(MapError::Refused));
            };
            match (mapping.rights, to) {
                (None, Some(rights)) => self.show(at, range, mapping, rights)?,
                (old, _) => {
                    let runs = |rights: Option<Rights>| rights.is_some_and(|r| r.execute);
                    if runs(to) && !runs(old) {
                        pages.publish_code(range.pages)
                    }
                    let mut old = Shootdown::new(self);
                    for (_, part) in in_turns(range) {
                        self.tables
                            .with(at, |tables, _| tables.change(part, to, &mut old))
                    }
                    old.release(at)
                }
            }
            mapping.rights = to;
            Ok(())
        })
    }
    /// A copy for a new process. Its page tables are empty.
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
    /// For now every page is there from the start, so the answer is always `Fault`.
    pub fn resolve<H: MayWaitForever>(
        &self,
        _: &mut At<'_, H>,
        _: &Current<'_, S>,
        _: UserVa,
        _: Access,
    ) -> Result<(), AccessError> {
        Err(AccessError::Fault { done: 0 })
    }
}

/// Why a user address couldn't be used.
#[derive(Debug)]
pub enum AccessError {
    Killed(Killed),
    /// `done` bytes were copied before it.
    Fault {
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
    Private(Option<(Ref<MemObject<S>>, u64)>),
    Shared(Ref<MemObject<S>>, u64),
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
