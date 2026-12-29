//! The live objects of a pool, in a list, for whoever has to look at each of them.
use crate::Sys;
use carrick_sync::{At, Drain, HeapL, Law, Level, Locked};
use carrick_wire::check;
use core::{
    cell::Cell,
    mem::offset_of,
    ptr::{self, NonNull},
};

/// Lies right in front of an object, and leads to the one made before it and the one made after it. The list
/// itself has one too: its `after` is the first object, and its `before` the last. Only the list's lock lets
/// anybody look at either.
#[repr(C, align(16))]
pub(crate) struct Links {
    before: Cell<Option<NonNull<Links>>>,
    after: Cell<Option<NonNull<Links>>>,
}
// SAFETY: they are used under the lock of their list.
unsafe impl Send for Links {}
impl Links {
    /// Bare: counts of bytes, both of them.
    pub(crate) const BEFORE: usize = offset_of!(Links, before);
    pub(crate) const AFTER: usize = offset_of!(Links, after);
    /// Of a list with nobody in it.
    pub(crate) fn new() -> Links {
        Links {
            before: Cell::new(None),
            after: Cell::new(None),
        }
    }
}
impl Law for Links {
    /// Nobody waits for an object to come or go.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Which way somebody goes through a list.
#[derive(Clone, Copy)]
pub(crate) enum Way {
    /// From the oldest on. It meets those too that come meanwhile.
    ToTheNewest,
    /// From the newest on. So whatever comes meanwhile is behind it, and it comes to an end however many do.
    ToTheOldest,
}
/// It takes a lock of its own for each step, and calls nothing meanwhile but `live`.
pub(crate) trait List: Sync {
    /// # Safety
    /// `new` is room for its links, and stays there until it has left. It's in no list.
    unsafe fn join(&self, at: &mut At<'_, Drain>, new: NonNull<Links>);
    /// # Safety
    /// `old` is in this list.
    unsafe fn leave(&self, at: &mut At<'_, Drain>, old: NonNull<Links>);
    /// The first one that is `live` on the way from `last`, or from where the way begins. `last` is in this list.
    fn next(
        &self,
        at: &mut At<'_, Drain>,
        way: Way,
        last: Option<NonNull<Links>>,
        live: &dyn Fn(NonNull<Links>) -> bool,
    ) -> Option<NonNull<Links>>;
}
/// The ends of a list, on machine `S`.
pub(crate) struct Live<S: Sys>(pub(crate) Locked<Links, HeapL, S>);
impl<S: Sys> Live<S> {
    /// For whoever only wants to know where they are.
    pub(crate) fn ends(&self) -> *mut Links {
        let list = ptr::from_ref(self).cast_mut();
        list.wrapping_byte_add(Locked::<Links, HeapL, S>::VALUE)
            .cast()
    }
}
impl<S: Sys> List for Live<S> {
    unsafe fn join(&self, at: &mut At<'_, Drain>, new: NonNull<Links>) {
        self.0.with(at, |ends, _| {
            let last = ends.before.replace(Some(new));
            // SAFETY: the caller's. Whoever is in the list is there until it has left, which needs this lock.
            unsafe {
                new.write(Links {
                    before: Cell::new(last),
                    after: Cell::new(None),
                });
                last.map_or(&*ends, |last| last.as_ref())
                    .after
                    .set(Some(new))
            }
        })
    }
    unsafe fn leave(&self, at: &mut At<'_, Drain>, old: NonNull<Links>) {
        self.0.with(at, |ends, _| {
            // SAFETY: as above.
            unsafe {
                let (before, after) = (old.as_ref().before.take(), old.as_ref().after.take());
                let its = &before.map_or(&*ends, |before| before.as_ref()).after;
                check(its.replace(after) == Some(old), GONE);
                let its = &after.map_or(&*ends, |after| after.as_ref()).before;
                check(its.replace(before) == Some(old), GONE);
            }
        })
    }
    fn next(
        &self,
        at: &mut At<'_, Drain>,
        way: Way,
        last: Option<NonNull<Links>>,
        live: &dyn Fn(NonNull<Links>) -> bool,
    ) -> Option<NonNull<Links>> {
        self.0.with(at, |ends, _| {
            let from = |links: &Links| match way {
                Way::ToTheNewest => links.after.get(),
                Way::ToTheOldest => links.before.get(),
            };
            // SAFETY: as above.
            let behind = |links: NonNull<Links>| from(unsafe { links.as_ref() });
            let mut next = last.map_or_else(|| from(ends), behind);
            while let Some(links) = next
                && !live(links)
            {
                S::step();
                next = behind(links)
            }
            next
        })
    }
}
const GONE: &str = "an object leaves a list that it isn't in";
