//! Whose a place in a program's memory is.
//!
//! Two programs can have the same memory, each at an address of its own. Whoever waits for a number there is found by the memory, and not by
//! the address: futex(2).
use super::*;
use crate::object::PlaceInIt;

/// Which space it is. Nobody else is called so as long as somebody keeps the space, and whoever waits for something in it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceNr(usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// Nobody else finds it, but for whoever has this whole space: its address says enough.
    Own,
    Shared(SharedPlace),
}
/// A place in memory that others may have too. Nobody else's place is ever equal to it, also not after that memory has gone. So whoever
/// has one needs to keep nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedPlace {
    page: PlaceInIt,
    /// Bare: a count of bytes, less than a page.
    in_it: u64,
}
impl<S: Sys> Space<S> {
    pub fn number(&self) -> SpaceNr {
        SpaceNr((&raw const *self).addr())
    }
    /// Whose this place is, if the program may do this there. It looks at the list of mappings and at no page. So it may be `Some` where a
    /// touch finds no memory.
    pub fn whose<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
    ) -> Option<Whose> {
        self.layout.read(at, me, |layout, _| {
            let (start, mapping, _) = layout.allows(va, access)?;
            let Mapped::Shared(source) = &mapping.what else {
                return Some(Whose::Own);
            };
            if wrong!(SharedMemoryIsItsOwn) {
                return Some(Whose::Own);
            }
            let (page, in_it) = (PAGE as u64, va.get() % PAGE as u64);
            let before = Pages(index((va.get() - start.get()) / page));
            let page = source.place(before)?;
            Some(Whose::Shared(SharedPlace { page, in_it }))
        })
    }
}
