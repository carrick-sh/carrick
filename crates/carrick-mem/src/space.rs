//! Address spaces, and the objects they map.
use crate::{NoMemory, PageRef, Pooled, Ref, Sys, tables::Tables};
use carrick_arch::{Access, Arch, Frame, Pages, Rights, UserVa, VaRange};
use carrick_sync::{
    At, Current, Drain, Gate, Killed, LayoutL, Locked, MayWaitForever, PagesL, RwMutex, State,
    TablesL, Top,
};
use carrick_wire::check;
use core::{marker::PhantomData, ptr::null};

pub struct Space<S: Sys> {
    layout: RwMutex<Layout<S>, LayoutL, S>,
    tables: Locked<Tables<S>, TablesL, S>,
    /// The root of `tables`, which never changes. A CPU that switches to it needs no lock.
    root: <S::A as Arch>::Root,
}
struct Layout<S: Sys> {
    mappings: PhantomData<NewMapping<S>>,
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
        let layout = Layout {
            mappings: PhantomData,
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
    pub(crate) fn is_active(&self) -> bool {
        S::A::cpu().space() == (&raw const *self).cast()
    }
    pub fn map(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        m: NewMapping<S>,
    ) -> Result<UserVa, MapError> {
        todo!("T3b: mappings")
    }
    pub fn unmap(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        todo!("1.1e: unmapping")
    }
    /// `None` takes away every right.
    pub fn protect(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
        to: Option<Rights>,
    ) -> Result<(), MapError> {
        todo!("T3b: mappings")
    }
    /// A copy for a new process. Its page tables are empty.
    pub fn duplicate(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<Ref<Space<S>>, NoFork> {
        todo!("slice 2: fork")
    }
    /// Makes a page present, waiting for it if need be. `Fault` is the program's own mistake.
    pub fn resolve<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        k: Access,
    ) -> Result<(), AccessError> {
        todo!("T3b: mappings")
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
impl<S: Sys> State for PageMap<S> {
    /// This page has settled: it is present, or it is certain that it can't be.
    type Want = u64;
    type Got = Option<PageRef<S>>;
    const NAME: &'static str = "a page";
    fn ready(&self, page: &u64) -> bool {
        todo!("slice 3: objects")
    }
    fn take(&mut self, page: &u64) -> Option<PageRef<S>> {
        todo!("slice 3: objects")
    }
}
