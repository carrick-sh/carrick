//! The live objects of a pool, in a list, for whoever has to look at each of them.
//!
//! A tool on the host may go along the list too, while the kernel runs, and takes no lock. So the list counts its changes, and the tool sees
//! whether there was one: `ThreadMap::along` in `carrick-wire`. The model below runs both sides.
#![expect(
    clippy::disallowed_types,
    reason = "the partner of the links and of the count is a tool on the host that takes no lock: `model` has it"
)]
use crate::Sys;
use carrick_sync::{At, AtomPtr, AtomU64, Drain, HeapL, Law, Level, Locked};
use carrick_wire::{check, order, wrong};
use core::{
    mem::offset_of,
    ptr::{self, NonNull},
    sync::atomic::{
        AtomicPtr, AtomicU64,
        Ordering::{self, Relaxed, Release, SeqCst},
        fence,
    },
};

/// What a list is made of, on a machine and in a model.
pub(crate) trait Atoms: Sized {
    type Link: AtomPtr<Links<Self>>;
    type Count: AtomU64;
    fn fence(order: Ordering);
}
/// On every platform, also in the models of others: only a tool on the host reads without the lock, and a model without one needn't try the
/// orders of that.
pub(crate) enum Real {}
impl Atoms for Real {
    type Link = AtomicPtr<Links<Real>>;
    type Count = AtomicU64;
    #[inline]
    fn fence(order: Ordering) {
        fence(order)
    }
}

/// Lies right in front of an object, and leads to the one made before it and the one made after it. In a list with nobody
/// else in it, both are empty. Only the list's lock lets anybody in the kernel look at either.
#[repr(C, align(16))]
pub(crate) struct Links<A: Atoms = Real> {
    before: A::Link,
    after: A::Link,
}
impl<A: Atoms> Links<A> {
    /// In bytes.
    pub(crate) const AFTER: usize = offset_of!(Links<A>, after);
    /// Of an object that is in no list.
    pub(crate) fn new() -> Links<A> {
        Links {
            before: AtomPtr::new(ptr::null_mut()),
            after: AtomPtr::new(ptr::null_mut()),
        }
    }
}
/// The list itself: its `after` is the first object, and its `before` the last.
#[repr(C)]
pub(crate) struct Ends<A: Atoms = Real> {
    links: Links<A>,
    /// How often the list has changed, twice for each time: it is odd while somebody changes it. Only whoever has the lock writes it, and
    /// nobody in the kernel reads it but to write the next one.
    changes: A::Count,
}
impl<A: Atoms> Ends<A> {
    /// How far the count lies behind the links, in bytes.
    pub(crate) const CHANGES: usize = offset_of!(Ends<A>, changes);
    /// Of a list with nobody in it.
    pub(crate) fn new() -> Ends<A> {
        Ends {
            links: Links::new(),
            changes: AtomU64::new(0),
        }
    }
    /// `f` changes links. `first` keeps the odd count in front of what comes after it.
    ///
    /// Release at the end: whoever sees the even count sees the links as they are now.
    fn change(&self, first: Ordering, f: impl FnOnce()) {
        let changes = self.changes.load(Relaxed);
        self.changes.store(changes + 1, Relaxed);
        if wrong!(AChangeEndsAsItBegins) {
            self.changes.store(changes + 2, Release)
        }
        if !wrong!(AComingIsSeenBeforeItsCount) || matches!(first, SeqCst) {
            A::fence(first)
        }
        f();
        if !wrong!(AChangeIsCountedOnce) {
            self.changes
                .store(changes + 2, order!(Release, TheEvenCountIsRelaxed))
        }
    }
    /// # Safety
    /// `new` is in no list, its links are empty, and it stays there until it has left. The caller has the list's lock.
    unsafe fn join(&self, new: NonNull<Links<A>>) {
        // Release: whoever sees one of the links also sees the odd count.
        self.change(Release, || {
            let last = self.links.before.load(Relaxed);
            // SAFETY: the caller's. Whoever is in the list is there until it has left, which needs this lock.
            unsafe {
                new.as_ref().before.store(last, Relaxed);
                last.as_ref()
                    .unwrap_or(&self.links)
                    .after
                    .store(new.as_ptr(), Relaxed)
            }
            self.links.before.store(new.as_ptr(), Relaxed)
        })
    }
    /// # Safety
    /// `old` is in this list, and the caller has its lock.
    unsafe fn leave(&self, old: NonNull<Links<A>>) {
        // The place of `old` goes back to the heap, and then anybody may write there, on any CPU, and without a fence: a new object its links
        // and its number, or a program its data. Whoever sees one of these words has to see the odd count too. A release fence helps only
        // with what this CPU writes. This one is in one order with that of whoever goes along the list. So it's for all who come after it.
        let first = if wrong!(LeavingOrdersOnlyItself) {
            Release
        } else {
            SeqCst
        };
        self.change(first, || {
            // SAFETY: as above.
            unsafe {
                let links = old.as_ref();
                let (before, after) = (links.before.load(Relaxed), links.after.load(Relaxed));
                links.before.store(ptr::null_mut(), Relaxed);
                links.after.store(ptr::null_mut(), Relaxed);
                let its = &before.as_ref().unwrap_or(&self.links).after;
                check(its.load(Relaxed) == old.as_ptr(), GONE);
                its.store(after, Relaxed);
                let its = &after.as_ref().unwrap_or(&self.links).before;
                check(its.load(Relaxed) == old.as_ptr(), GONE);
                its.store(before, Relaxed)
            }
        })
    }
}
impl Law for Ends {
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
/// A list on machine `S`.
pub(crate) struct Live<S: Sys>(pub(crate) Locked<Ends, HeapL, S>);
impl<S: Sys> Live<S> {
    /// For whoever only wants to know where they are.
    pub(crate) fn ends(&self) -> *mut Links {
        const { check(offset_of!(Ends, links) == 0, "the list's links come first") };
        let list = ptr::from_ref(self).cast_mut();
        list.wrapping_byte_add(Locked::<Ends, HeapL, S>::VALUE)
            .cast()
    }
}
impl<S: Sys> List for Live<S> {
    unsafe fn join(&self, at: &mut At<'_, Drain>, new: NonNull<Links>) {
        self.0.with(at, |ends, _| {
            // SAFETY: the caller's.
            unsafe {
                new.write(Links::new());
                ends.join(new)
            }
        })
    }
    unsafe fn leave(&self, at: &mut At<'_, Drain>, old: NonNull<Links>) {
        // SAFETY: the caller's.
        self.0.with(at, |ends, _| unsafe { ends.leave(old) })
    }
    fn next(
        &self,
        at: &mut At<'_, Drain>,
        way: Way,
        last: Option<NonNull<Links>>,
        live: &dyn Fn(NonNull<Links>) -> bool,
    ) -> Option<NonNull<Links>> {
        self.0.with(at, |ends, _| {
            let from = |links: &Links| {
                NonNull::new(match way {
                    Way::ToTheNewest => links.after.load(Relaxed),
                    Way::ToTheOldest => links.before.load(Relaxed),
                })
            };
            // SAFETY: whoever is in the list is there until it has left, which needs this lock.
            let behind = |links: NonNull<Links>| from(unsafe { links.as_ref() });
            let mut next = last.map_or_else(|| from(&ends.links), behind);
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

/// The kernel's changes and a tool's way along the list, in every order in which the two may run, and with every value that a CPU may still see.
/// `join`, `leave` and `along` are those that ship.
///
/// Those with a limit have been through every order once, up to four million of them (`MODEL_LIMIT=all`, 2.5 minutes).
///
/// It leaves out the list's lock: whoever changes the list here comes after the one before.
#[cfg(test)]
mod model {
    extern crate std;
    use super::*;
    use carrick_wire::{Along, Met, ThreadMap, Words};
    use core::num::NonZeroU64;
    use loom::{
        sync::{Arc, Mutex, atomic},
        thread::spawn,
    };
    use std::{vec, vec::Vec};

    enum Loom {}
    impl Atoms for Loom {
        type Link = Link;
        type Count = Atom;
        fn fence(order: Ordering) {
            atomic::fence(order)
        }
    }
    struct Link(atomic::AtomicPtr<Links<Loom>>);
    // SAFETY: a pointer that nobody follows but under the lock.
    unsafe impl Send for Link {}
    // SAFETY: as above.
    unsafe impl Sync for Link {}
    impl AtomPtr<Links<Loom>> for Link {
        fn new(v: *mut Links<Loom>) -> Self {
            Link(atomic::AtomicPtr::new(v))
        }
        fn load(&self, o: Ordering) -> *mut Links<Loom> {
            self.0.load(o)
        }
        fn store(&self, v: *mut Links<Loom>, o: Ordering) {
            self.0.store(v, o)
        }
    }
    struct Atom(atomic::AtomicU64);
    impl AtomU64 for Atom {
        fn new(v: u64) -> Self {
            Atom(atomic::AtomicU64::new(v))
        }
        fn load(&self, o: Ordering) -> u64 {
            self.0.load(o)
        }
        fn store(&self, v: u64, o: Ordering) {
            self.0.store(v, o)
        }
        fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
            self.0.compare_exchange(old, new, ok, err)
        }
        fn set_bits(&self, bits: u64, o: Ordering) {
            self.0.fetch_or(bits, o);
        }
        fn clear_bits(&self, bits: u64, o: Ordering) {
            self.0.fetch_and(!bits, o);
        }
        fn add(&self, v: u64, o: Ordering) -> u64 {
            self.0.fetch_add(v, o)
        }
        fn sub(&self, v: u64, o: Ordering) -> u64 {
            self.0.fetch_sub(v, o)
        }
        fn fence(o: Ordering) {
            atomic::fence(o)
        }
    }

    /// Room for a thread. Later it may be another one's, or anything else.
    #[repr(C)]
    struct Place {
        links: Links<Loom>,
        id: Atom,
    }
    struct Kernel {
        list: Ends<Loom>,
        places: [Place; 3],
        /// The heap: a place that somebody has given back.
        spare: Mutex<Option<usize>>,
    }
    const MAP: ThreadMap = ThreadMap {
        kernel: 0,
        threads: 0,
        list: 0,
        after: Links::<Loom>::AFTER as u64,
        changes: Ends::<Loom>::CHANGES as u64,
        id: offset_of!(Place, id) as u64,
        saved: 0,
        turns: 0,
        state: 0,
        away: 0,
        asleep: 0,
    };
    /// Nothing can be read there.
    const NOWHERE: usize = 0x10;
    #[derive(Debug, PartialEq, Eq)]
    struct Unreadable;
    impl Kernel {
        /// With one thread for each of these numbers.
        fn with(ids: &[u64]) -> Arc<Kernel> {
            let place = || Place {
                links: Links::new(),
                id: AtomU64::new(0),
            };
            let kernel = Arc::new(Kernel {
                list: Ends::new(),
                places: [place(), place(), place()],
                spare: Mutex::new(None),
            });
            for (nr, id) in ids.iter().enumerate() {
                kernel.comes(nr, *id)
            }
            kernel
        }
        fn place(&self, nr: usize) -> &Place {
            self.places.get(nr).expect("a place")
        }
        /// As in `Ref::made` and `Live::join`: its number and its empty links are there before the count is odd, and nothing keeps them in order.
        fn comes(&self, nr: usize, id: u64) {
            self.holds(nr, ptr::null_mut(), id);
            // SAFETY: one after the other, and it stays as long as the kernel.
            unsafe { self.list.join(NonNull::from(&self.place(nr).links)) }
        }
        /// Somebody writes there who may know nothing of lists.
        fn holds(&self, nr: usize, after: *mut Links<Loom>, id: u64) {
            let Place { links, id: number } = self.place(nr);
            number.store(id, Relaxed);
            links.before.store(ptr::null_mut(), Relaxed);
            links.after.store(after, Relaxed)
        }
        fn goes(&self, nr: usize) {
            // SAFETY: as above, and it is in the list.
            unsafe { self.list.leave(NonNull::from(&self.place(nr).links)) }
            *self.spare.lock().unwrap() = Some(nr)
        }
        fn look(&self) -> (Vec<(u64, Met)>, Result<Along, Unreadable>) {
            let mut met = vec![];
            let list = ptr::from_ref(&self.list).addr();
            let end = MAP.along(self, list, |_, id, how| met.push((id, how)));
            (met, end)
        }
    }
    impl Words for Kernel {
        type Place = usize;
        type NoWay = Unreadable;
        const MOST: usize = 4;
        fn word(&self, from: usize, skip: u64) -> Result<u64, Unreadable> {
            let link = |links: &Links<Loom>| Ok(links.after.load(Relaxed).addr() as u64);
            if from == ptr::from_ref(&self.list).addr() {
                return if skip == MAP.changes {
                    Ok(self.list.changes.load(Relaxed))
                } else {
                    link(&self.list.links)
                };
            }
            let mut places = self.places.iter();
            let there = places.find(|place| ptr::from_ref(*place).addr() == from);
            let there = there.ok_or(Unreadable)?;
            if skip == MAP.id {
                Ok(there.id.load(Relaxed))
            } else {
                link(&there.links)
            }
        }
        fn place(pointer: NonZeroU64) -> usize {
            pointer.get() as usize
        }
        fn in_order(&self) {
            atomic::fence(SeqCst)
        }
    }

    carrick_model::scenarios! {
        the_first_leaves_and_its_place_is_taken = the_first_leaves, Some(4);
        one_in_the_middle_leaves_and_its_place_is_taken = one_in_the_middle_leaves, Some(4);
        one_comes = a_thread_comes, None;
        the_place_is_empty_now = it_is_empty, Some(4);
        the_place_leads_nowhere = it_leads_nowhere, Some(4);
        the_place_leads_to_itself = it_leads_to_itself, Some(4);
    }
    /// Somebody looks while one CPU does `first`, and another one does `then` with the place that has come back, if there is one by then. The
    /// list was each of `was` at some moment, and is the last of them in the end.
    fn looks(kernel: &Arc<Kernel>, first: fn(&Kernel), then: fn(&Kernel, usize), was: &[&[u64]]) {
        let takes = move |kernel: &Kernel| {
            let place = kernel.spare.lock().unwrap().take();
            if let Some(nr) = place {
                then(kernel, nr)
            }
        };
        let (one, two) = (kernel.clone(), kernel.clone());
        let others = [spawn(move || first(&one)), spawn(move || takes(&two))];
        let (met, end) = kernel.look();
        // Those that are certain come first, and nobody else is among them. The list began so at some moment, whatever became of it.
        let certain = met.iter().take_while(|(_, how)| *how == Met::AThread);
        let certain: Vec<_> = certain.map(|(id, _)| *id).collect();
        let rest = met.iter().skip(certain.len());
        assert!(rest.map(|(_, how)| *how).all(|how| how == Met::Perhaps));
        let met: Vec<_> = met.into_iter().map(|(id, _)| id).collect();
        if end == Ok(Along::Whole) {
            assert!(was.contains(&&*met), "it never was like that: {met:?}");
            assert_eq!(met, certain, "all of a whole list are threads");
        } else {
            assert_eq!(end, Ok(Along::Changed), "it didn't stand still")
        }
        assert!(
            was.iter().any(|was| was.starts_with(&certain)),
            "it never was a thread: {met:?}"
        );
        for other in others {
            other.join().unwrap()
        }
        takes(kernel);
        let now = was.last().expect("at least one");
        let now = now.iter().map(|id| (*id, Met::AThread)).collect();
        assert_eq!(kernel.look(), (now, Ok(Along::Whole)), "all is quiet")
    }
    /// A new thread gets the place.
    fn a_new_one(kernel: &Kernel, nr: usize) {
        kernel.comes(nr, 9)
    }
    fn the_first_leaves() {
        let kernel = Kernel::with(&[7, 8]);
        let was: [&[u64]; 3] = [&[7, 8], &[8], &[8, 9]];
        looks(&kernel, |kernel| kernel.goes(0), a_new_one, &was)
    }
    fn one_in_the_middle_leaves() {
        let kernel = Kernel::with(&[7, 8, 5]);
        let was: [&[u64]; 3] = [&[7, 8, 5], &[7, 5], &[7, 5, 9]];
        looks(&kernel, |kernel| kernel.goes(1), a_new_one, &was)
    }
    fn a_thread_comes() {
        let kernel = Kernel::with(&[7]);
        looks(
            &kernel,
            |kernel| kernel.comes(1, 9),
            a_new_one,
            &[&[7], &[7, 9]],
        )
    }
    /// The place becomes something that is no thread, and holds what it likes.
    fn no_thread(then: fn(&Kernel, usize)) {
        let kernel = Kernel::with(&[7, 8]);
        looks(&kernel, |kernel| kernel.goes(0), then, &[&[7, 8], &[8]])
    }
    fn it_is_empty() {
        no_thread(|kernel, nr| kernel.holds(nr, ptr::null_mut(), 77))
    }
    fn it_leads_nowhere() {
        no_thread(|kernel, nr| kernel.holds(nr, ptr::without_provenance_mut(NOWHERE), 77))
    }
    fn it_leads_to_itself() {
        no_thread(|kernel, nr| {
            let itself = ptr::from_ref(&kernel.place(nr).links).cast_mut();
            kernel.holds(nr, itself, 77)
        })
    }
}
