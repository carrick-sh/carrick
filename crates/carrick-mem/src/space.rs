//! Address spaces, and the objects they map.
use crate::{Memory, NoMemory, PageRef, Ref, Sys, tables::Tables};
use carrick_arch::{Access, Frame, Rights, UserVa, VaRange};
use carrick_sync::{
    At, Current, Gate, Killed, LayoutL, Locked, MayWaitForever, PagesL, RwMutex, State, TablesL,
    Top,
};
use core::marker::PhantomData;

pub struct Space<S: Sys> {
    layout: RwMutex<Layout<S>, LayoutL, S>,
    tables: Locked<Tables<S>, TablesL, S>,
    memory: &'static Memory<S>,
}
struct Layout<S: Sys> {
    mappings: PhantomData<NewMapping<S>>,
}

impl<S: Sys> Space<S> {
    /// # Safety
    /// This CPU keeps a `Ref` to the space until it activates another.
    pub unsafe fn activate(&self) {
        todo!()
    }
    pub fn new(
        at: &mut At<'_, Top>,
        memory: &'static Memory<S>,
    ) -> Result<Ref<Space<S>>, NoMemory> {
        todo!()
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
    pub pages: usize,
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
