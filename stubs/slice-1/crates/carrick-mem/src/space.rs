//! Address spaces, and the objects they map.
use crate::{Array, NoMemory, PageRef, PageSlot, Pooled, Ref, Sys, tables::Tables};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_sync::{
    At, Current, Drain, Gate, Killed, LayoutL, Locked, MayWaitForever, PagesL, RwMutex, State,
    TablesL, Top,
};
use core::{marker::PhantomData, ptr::null};

pub struct Space<S: Sys> {
    layout: RwMutex<Layout<S>, LayoutL, S>,
    tables: Locked<Tables<S>, TablesL, S>,
    /// The root of `tables`, which never changes. A CPU that switches to it needs no lock.
    root: <S::A as Arch>::Root,
}
struct Layout<S: Sys> {
    mappings: PhantomData<(NewMapping<S>, Private<S>)>,
}
/// The private pages of one mapping, in two levels of [`PageSlot`]s. Each slot up here names a frame of 512
/// slots, for 2 MiB of the mapping, or is empty while none of those pages is there. So the longest run of
/// neighbours that a mapping needs is one frame for each 1 GiB of it, and 512 GiB is the most.
struct Private<S: Sys> {
    blocks: Array<PageSlot<S>, S>,
}
impl<S: Sys> Private<S> {
    /// How many pages one slot up here stands for.
    const BLOCK: usize = {
        assert!(512 * size_of::<PageSlot<S>>() == PAGE);
        512
    };
}

impl<S: Sys> Pooled for Space<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        todo!()
    }
}
impl<S: Sys> Space<S> {
    pub fn new(at: &mut At<'_, Top>) -> Result<Ref<Space<S>>, NoMemory> {
        todo!()
    }
    pub(crate) fn root(&self) -> &<S::A as Arch>::Root {
        &self.root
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
    pub(crate) fn is_active(&self) -> bool {
        S::A::cpu().space() == (&raw const *self).cast()
    }
    pub fn map(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        m: NewMapping<S>,
    ) -> Result<UserVa, MapError> {
        todo!()
    }
    pub fn unmap(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        todo!()
    }
    /// `None` takes away every right.
    pub fn protect(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
        to: Option<Rights>,
    ) -> Result<(), MapError> {
        todo!()
    }
    /// A copy for a new process. Its page tables are empty.
    pub fn duplicate(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<Ref<Space<S>>, NoFork> {
        todo!()
    }
    /// Makes a page present, waiting for it if need be. `Fault` is the program's own mistake.
    pub fn resolve<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        k: Access,
    ) -> Result<(), AccessError> {
        todo!()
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
    /// The object can't give these rights, or part of the range isn't mapped.
    Refused,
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
pub struct MemObject<S: Sys> {
    pages: Gate<PageMap<S>, PagesL, S>,
    back: Back,
}
impl<S: Sys> Pooled for MemObject<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        todo!()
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
impl<S: Sys> State for PageMap<S> {
    /// This page has settled: it is present, or it is certain that it can't be.
    type Want = u64;
    type Got = Option<PageRef<S>>;
    const NAME: &'static str = "a page";
    fn ready(&self, page: &u64) -> bool {
        todo!()
    }
    fn take(&mut self, page: &u64) -> Option<PageRef<S>> {
        todo!()
    }
}
