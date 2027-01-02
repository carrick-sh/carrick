//! The counted pointer. Holding one means the memory is valid, so nothing can be stale.
#![expect(
    clippy::disallowed_types,
    reason = "whoever drops a count releases, and the last one acquires"
)]
use crate::{
    Sys, TakeError,
    frames::{Need, on_its_way},
    heap::Size,
    live::{Ends, Links, List, Live, Real, Way},
};
use carrick_arch::PAGE;
use carrick_sync::{At, ChangeL, Drain, Errand, Keep, Locked, MayAllocate, Platform};
use carrick_wire::{check, must, order, stop, wrong};
use core::{
    alloc::Layout,
    any::{Any, TypeId},
    cell::Cell,
    marker::PhantomData,
    mem::{self, ManuallyDrop, offset_of},
    ops::Deref,
    ptr::{self, NonNull},
    sync::atomic::{
        AtomicPtr, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
        fence,
    },
};

/// When the last one goes, the object ends at this CPU's next drain point: first
/// [`Pooled::last`], then its fields are dropped, and then its pool has the memory back.
pub struct Ref<T: ?Sized>(NonNull<Inner<T>>);

/// What a [`Pool`] holds.
pub trait Pooled: Send + Sync + 'static {
    /// The last [`Ref`] has gone. What needs the token happens here, because `Drop` gets none. It
    /// may take any spinlock, but it can't sleep, wait or allocate.
    fn last(&mut self, at: &mut At<'_, Drain>);
}

/// What a [`Ref`] points at. Public only for [`as_dyn!`].
#[doc(hidden)]
#[repr(C)]
pub struct Inner<T: ?Sized> {
    errand: Errand,
    count: AtomicUsize,
    pool: &'static Common,
    value: T,
}

// SAFETY: it lends `&T` to every thread that has one, and any of them may drop the `T`.
unsafe impl<T: ?Sized + Send + Sync> Send for Ref<T> {}
// SAFETY: as above.
unsafe impl<T: ?Sized + Send + Sync> Sync for Ref<T> {}

impl<T: Pooled> Ref<T> {
    /// Without memory, `v` is dropped here and now. Nobody calls its [`last`](Pooled::last), because it
    /// never was an object. So whatever only `last` can undo is done after this.
    pub fn new<H: carrick_sync::MayAllocate>(
        at: &mut At<'_, H>,
        pool: &'static Pool<T>,
        v: T,
    ) -> Result<Ref<T>, TakeError> {
        Self::made(at, pool, move || v, |_| ())
    }
    /// As [`new`](Ref::new), for a large object (STACK). `make` runs only once there is room. `fill` then has the object where it
    /// stays, and nobody else knows of it yet. So what it brings goes there at once, and never over this thread's stack.
    pub fn made<H: carrick_sync::MayAllocate>(
        at: &mut At<'_, H>,
        pool: &'static Pool<T>,
        make: impl FnOnce() -> T,
        fill: impl FnOnce(&mut T),
    ) -> Result<Ref<T>, TakeError> {
        let pool = &pool.common;
        let piece = match pool.piece(&mut at.lend()) {
            Ok(piece) => piece,
            Err(why) => {
                if wrong!(WhatHasNoRoomIsForgotten) {
                    #[expect(clippy::mem_forget, reason = "that's the mistake")]
                    mem::forget(make);
                }
                return Err(why);
            }
        };
        // SAFETY: `size` has room for that and the object.
        let place = unsafe { piece.byte_add(pool.front()) }.cast::<Inner<T>>();
        // Field by field. A whole `Inner` would lie on this stack first, beside the object that goes into it.
        // SAFETY: new memory of the right size, which is ours alone. This writes every field.
        unsafe {
            let inner = place.as_ptr();
            (&raw mut (*inner).errand).write(Errand {
                next: Cell::new(None),
                run: end::<T>,
            });
            (&raw mut (*inner).count).write(AtomicUsize::new(1));
            (&raw mut (*inner).pool).write(pool);
            (&raw mut (*inner).value).write(make());
            fill(&mut (*inner).value)
        }
        if let Some(live) = pool.list.get() {
            // SAFETY: the front of the same piece, which is ours. It leaves the list before it goes.
            unsafe { live.join(&mut at.lend(), piece.cast()) }
        }
        pool.live.fetch_add(1, Relaxed);
        Ok(Ref(place))
    }
}
/// The object's errand: `last`, then its fields, then its memory.
///
/// # Safety
/// `errand` is the first field of an `Inner<T>` whose last `Ref` has gone.
unsafe fn end<T: Pooled>(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
    let mut inner = errand.cast::<Inner<T>>();
    // SAFETY: the caller's. Nobody else can reach it, and it isn't used after `give`.
    unsafe {
        let pool = inner.as_ref().pool;
        let piece = inner.cast::<u8>().byte_sub(pool.front());
        // First of all, because from here on nobody may look at it.
        if let Some(live) = pool.list.get() {
            live.leave(at, piece.cast())
        }
        inner.as_mut().value.last(at);
        inner.drop_in_place();
        pool.live.fetch_sub(1, Relaxed);
        (pool.give)(at, piece, pool.size)
    }
}
impl<T: ?Sized> Ref<T> {
    fn inner(&self) -> &Inner<T> {
        // SAFETY: this count keeps it.
        unsafe { self.0.as_ref() }
    }
    /// Keeps the count. Only for [`as_dyn!`].
    #[doc(hidden)]
    pub fn into_inner(self) -> *mut Inner<T> {
        ManuallyDrop::new(self).0.as_ptr()
    }
    /// # Safety
    /// `raw` came from `into_inner`, perhaps with a wider type, and this is its only use.
    #[doc(hidden)]
    pub unsafe fn from_inner(raw: *mut Inner<T>) -> Ref<T> {
        Ref(must(NonNull::new(raw), "a `Ref` is never null"))
    }
}
/// What an object is, also for whoever sees only its trait. Each type has it, and none can say something else.
pub trait Itself: Any {
    fn its_type(&self) -> TypeId;
}
impl<T: Any> Itself for T {
    fn its_type(&self) -> TypeId {
        TypeId::of::<T>()
    }
}
impl<T: Pooled> Ref<T> {
    /// The way back from `as_dyn!`: a new `Ref` to the same object, if it's a `T`. No method, so that it hides none of `T`'s.
    pub fn back<U: Itself + ?Sized>(this: &Ref<U>) -> Option<Ref<T>> {
        let is = U::its_type(this) == TypeId::of::<T>() || wrong!(AnyWayBackIsRight);
        is.then(|| {
            let same = ManuallyDrop::new(this.clone());
            // The same count, and the object is a `T`, as it was before `as_dyn!`.
            Ref(same.0.cast())
        })
    }
}
/// An object whose type nobody here knows any more. Whoever has a `Ref` to it only keeps it there, and can ask whether it's the same as another
/// one. That takes one word, and a `Ref<dyn Trait>` takes two.
pub struct Kept(());
impl<T: Pooled> Ref<T> {
    /// Keeps the count, and forgets the type. No method, so that it hides none of `T`'s.
    pub fn kept(this: Self) -> Ref<Kept> {
        // An `Inner` begins with the same fields whatever is in it, and all that a `Kept` needs is there: the count, and how the object ends. That
        // knows the type.
        Ref(ManuallyDrop::new(this).0.cast())
    }
}
impl Ref<Kept> {
    pub(crate) fn is_the_same(&self, other: &Ref<Kept>) -> bool {
        self.0 == other.0
    }
}
impl<T: ?Sized> Clone for Ref<T> {
    fn clone(&self) -> Self {
        let old = self.inner().count.fetch_add(1, Relaxed);
        check(old < usize::MAX / 2, "an object has too many `Ref`s");
        Ref(self.0)
    }
}
impl<T: ?Sized> Deref for Ref<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner().value
    }
}
impl<T: ?Sized> Ref<T> {
    /// Drops it, and says whether that was the last one. No method, so that it hides none of `T`'s.
    pub fn was_last(this: Self) -> bool {
        let mut this = ManuallyDrop::new(this);
        // SAFETY: nobody uses `this` any more, or drops it.
        unsafe { Self::one_less(&mut this) }
    }
    /// Drops it. If that was the last one, the object doesn't end at the next drain point, but once the running thread
    /// [finishes](carrick_sync::finishes) what it has let go: before its call goes back, or before it sleeps for long. For whoever has something
    /// that others wait for, and no idea how long this end takes.
    pub(crate) fn ends_later<P: Platform>(this: Self) {
        let mut this = ManuallyDrop::new(this);
        if Self::counts_one_less(&mut this) {
            // SAFETY: the errand is the first field, and that was the last count. It's on no list, and the object is there until it has run.
            unsafe { P::drain_list(|list| list.push_rest(this.0.cast())) }
        }
    }
    /// # Safety
    /// Nobody uses this `Ref` afterwards, or drops it.
    unsafe fn one_less(this: &mut Self) -> bool {
        let was_last = Self::counts_one_less(this);
        if was_last {
            // SAFETY: the errand is the first field, and that was the last count.
            unsafe { (this.inner().pool.bury)(this.0.cast()) }
        }
        was_last
    }
    /// Says whether that was the last one. Then this has the object alone, and sees to its end.
    fn counts_one_less(this: &mut Self) -> bool {
        let inner = this.inner();
        // Whoever ends it sees all that the others did with it before they let go.
        let order = order!(Release, ARefGoesInSilence);
        let was_last = inner.count.fetch_sub(1, order) == 1;
        if was_last && !wrong!(TheLastRefLooksAtNothing) {
            fence(Acquire);
        }
        was_last
    }
}
impl<T: Pooled> Ref<T> {
    /// One more count, for somebody who knows where the object is and has none. `None` if the last one has gone: then it ends, or is about to.
    ///
    /// # Safety
    /// `at` is the value of an object of a [`Pool`], and that object's [`last`](Pooled::last) isn't over before this is.
    pub unsafe fn if_it_lives(at: NonNull<T>) -> Option<Ref<T>> {
        // SAFETY: the caller's: it is the value of an `Inner`.
        let inner = unsafe { at.byte_sub(offset_of!(Inner<T>, value)) }.cast::<Inner<T>>();
        // SAFETY: the caller's. Its memory is there until `last` is over.
        let count = unsafe { &(*inner.as_ptr()).count };
        one_more_if_any(count).then_some(Ref(inner))
    }
}
/// Whoever had the last one has let go for good, so nobody may count it again.
fn one_more_if_any(count: &AtomicUsize) -> bool {
    let more = |n| (n != 0 || wrong!(WalkFindsTheDead)).then_some(n + 1);
    count.fetch_update(Relaxed, Relaxed, more).is_ok()
}
impl<T: ?Sized> Drop for Ref<T> {
    fn drop(&mut self) {
        // SAFETY: it's being dropped.
        let _was_last = unsafe { Self::one_less(self) };
    }
}
// SAFETY: the object lives at one address until the last clone has gone.
unsafe impl<T: Send + Sync + 'static> Keep<T> for Ref<T> {
    fn into_raw(self) -> NonNull<T> {
        let inner = ManuallyDrop::new(self).0;
        // SAFETY: inside the object.
        unsafe { inner.byte_add(offset_of!(Inner<T>, value)).cast() }
    }
    unsafe fn from_raw(raw: NonNull<T>) -> Self {
        // SAFETY: the caller's: it is the value of an `Inner`.
        Ref(unsafe { raw.byte_sub(offset_of!(Inner<T>, value)).cast() })
    }
}

/// `as_dyn!(r, dyn Trait)` turns a `Ref<T>` into a `Ref<dyn Trait>`, which stable Rust won't do for
/// a pointer of ours. The compiler still checks that `T` implements the trait.
#[macro_export]
macro_rules! as_dyn {
    ($r:expr, $t:ty) => {{
        let raw = $crate::Ref::into_inner($r);
        let raw: *mut $crate::Inner<$t> = raw;
        // SAFETY: the same object, seen through its trait.
        unsafe { $crate::Ref::from_inner(raw) }
    }};
}

/// Where the objects of one type come from. It counts the live ones, so that a leak has a name. It
/// lives as long as the machine, because every object goes back to it.
pub struct Pool<T> {
    common: Common,
    holds: PhantomData<fn() -> T>,
}
/// Whether a pool can say who is live.
enum Lists {
    No,
    Kept(&'static dyn List),
    /// It's a part of [`Sys::memory`], as the pool is. So nobody can name it before that is there.
    OfMemory(fn() -> &'static dyn List),
}
impl Lists {
    fn get(&self) -> Option<&'static dyn List> {
        match self {
            Lists::No => None,
            Lists::Kept(list) => Some(*list),
            Lists::OfMemory(list) => Some(list()),
        }
    }
}
/// What doesn't depend on the type, so that a `Ref<dyn Trait>` can reach it.
struct Common {
    size: Size,
    list: Lists,
    /// From the heap of [`Sys::memory`], at the latest level at which whoever finds none may look for pages that nobody has used.
    take: fn(&mut At<'_, ChangeL>, Size) -> Result<NonNull<u8>, TakeError>,
    /// Back to it, at a drain point.
    give: unsafe fn(&mut At<'_, Drain>, NonNull<u8>, Size),
    /// Puts an object whose last `Ref` has gone on this CPU's drain list.
    bury: unsafe fn(NonNull<Errand>),
    live: AtomicUsize,
    /// The ends of the list, if it's [kept](Lists::Kept). Nobody in the kernel reads it: a tool on the host begins there.
    ends: AtomicPtr<Links>,
}
/// [`Common::bury`]. It has a name, because the lint that adds up frames looks for it: nothing else ends a last `Ref`.
///
/// # Safety
/// `errand` is the first field of an object whose last `Ref` has gone, and it's on no list.
unsafe fn bury<S: Sys>(errand: NonNull<Errand>) {
    #[expect(clippy::disallowed_methods, reason = "the mistake is just that")]
    if wrong!(ADropEndsItAtOnce) {
        // SAFETY: none. That's the mistake.
        unsafe {
            let run = errand.as_ref().run;
            return run(errand, &mut At::enter().lend());
        }
    }
    // SAFETY: `push` doesn't sleep. The object is on no list of errands, because it was still in
    // use, and it stays until its errand has run.
    unsafe {
        if wrong!(OnlyFramesAreOnTheirWay) {
            return S::drain_list(|list| list.push(errand));
        }
        on_its_way::<S>(errand)
    }
}
/// [`Common::take`], the same for every pool.
fn takes<S: Sys>(at: &mut At<'_, ChangeL>, size: Size) -> Result<NonNull<u8>, TakeError> {
    let memory = S::memory();
    let piece = (memory.heap).take(at, &memory.frames, size, Need::CanDoWithout)?;
    Ok(piece.into_raw())
}
impl Common {
    const fn new<S: Sys>(size: Size, list: Lists) -> Common {
        Common {
            size,
            list,
            take: takes::<S>,
            give: |at, piece, size| {
                // SAFETY: the caller's.
                unsafe { S::memory().heap.give(at, piece, size) }
            },
            bury: bury::<S>,
            live: AtomicUsize::new(0),
            ends: AtomicPtr::new(ptr::null_mut()),
        }
    }
    /// Memory for an object. It's a function of its own, and so is the one that it calls through its pointer: the lint that adds up frames knows both by
    /// their names. In its caller nobody could tell the pool's pointer from any other.
    #[inline(never)]
    fn piece(&self, at: &mut At<'_, ChangeL>) -> Result<NonNull<u8>, TakeError> {
        (self.take)(at, self.size)
    }
    /// How much of an object's memory lies in front of it.
    ///
    /// Bare: a count of bytes.
    fn front(&self) -> usize {
        if !matches!(self.list, Lists::No) {
            size_of::<Links>()
        } else {
            0
        }
    }
}
const TOO_BIG: &str = "an object is at most a page";
/// What a pool with a list has for each object.
#[repr(C)]
struct Listed<T> {
    links: Links,
    inner: Inner<T>,
}
impl<T: Pooled> Pool<T> {
    /// How large a piece of the heap one of them has, in a pool [with a list](Pool::listed). That is a count of bytes, and all that it has in front of
    /// it is in there.
    pub const EACH_LISTED: usize = Self::size_with_links().bytes();
    /// It allocates nothing yet. Only [`live`](Pool::live) knows anything of its objects.
    pub const fn new<S: Sys>() -> Pool<T> {
        let size = const { Self::size::<Inner<T>>() };
        Self::of(Common::new::<S>(size, Lists::No))
    }
    /// This one can also say which ones are live: see [`after`](Pool::after). That costs each of them two
    /// pointers, and a lock as it comes and as it goes.
    pub fn listed<S: Sys, H: MayAllocate>(at: &mut At<'_, H>) -> Result<Pool<T>, TakeError> {
        let live = S::memory().keep(at, Live::<S>(Locked::new(Ends::new())))?;
        let size = const { Self::size_with_links() };
        let pool = Common::new::<S>(size, Lists::Kept(live));
        pool.ends.store(live.ends(), Relaxed);
        Ok(Self::of(pool))
    }
    /// The same for a pool of [`Sys::memory`], whose list is there too.
    pub(crate) const fn of_memory<S: Sys>(list: fn() -> &'static dyn List) -> Pool<T> {
        let size = const { Self::size_with_links() };
        Self::of(Common::new::<S>(size, Lists::OfMemory(list)))
    }
    const fn size_with_links() -> Size {
        check(
            offset_of!(Listed<T>, inner) == size_of::<Links>(),
            "an object lies right behind its links",
        );
        Self::size::<Listed<T>>()
    }
    const fn size<What>() -> Size {
        match Size::of(Layout::new::<What>()) {
            Some(size) => {
                check(size.bytes() <= PAGE, TOO_BIG);
                size
            }
            None => stop(TOO_BIG),
        }
    }
    const fn of(common: Common) -> Pool<T> {
        Pool {
            common,
            holds: PhantomData,
        }
    }
    /// The next live one after `last`, or the first. They come in the order in which they were made. Only a
    /// pool that is [`listed`](Pool::listed) knows.
    ///
    /// Others may come and go meanwhile. One whose last [`Ref`] has gone isn't live, though it may not have
    /// ended yet.
    pub fn after(&self, at: &mut At<'_, Drain>, last: Option<&Ref<T>>) -> Option<Ref<T>> {
        self.next(at, Way::ToTheNewest, last)
    }
    /// The next live one before `last`, or the newest. So nobody meets one that was made after he began.
    pub(crate) fn before(&self, at: &mut At<'_, Drain>, last: Option<&Ref<T>>) -> Option<Ref<T>> {
        self.next(at, Way::ToTheOldest, last)
    }
    fn next(&self, at: &mut At<'_, Drain>, way: Way, last: Option<&Ref<T>>) -> Option<Ref<T>> {
        let list = must(self.common.list.get(), "this pool doesn't know who is live");
        let last = last.map(|last| {
            let ours = ptr::eq(last.inner().pool, &raw const self.common);
            check(
                ours || wrong!(WalkFollowsAStranger),
                "a walk goes on after an object of another pool",
            );
            // SAFETY: each object of this pool has its links in front, and `last` keeps its own.
            unsafe { last.0.cast::<Links>().sub(1) }
        });
        let live = |links: NonNull<Links>| {
            // SAFETY: the object behind these links. It can't end while it is in the list, whose lock is held.
            one_more_if_any(unsafe { &(*links.add(1).cast::<Inner<T>>().as_ptr()).count })
        };
        let next = list.next(at, way, last, &live)?;
        // SAFETY: as above, and `live` has just counted this `Ref`.
        Some(Ref(unsafe { next.add(1) }.cast()))
    }
}
impl<T> Pool<T> {
    /// What a [`ThreadMap`](carrick_wire::ThreadMap) says of a pool that is [`listed`](Pool::listed): where in the pool the list
    /// is, where the way to the next one is in any links, where the count of changes is, and how far an object lies behind its own. All of them in bytes.
    pub const LIST: usize = offset_of!(Pool<T>, common) + offset_of!(Common, ends);
    /// As above.
    pub const AFTER: usize = Links::<Real>::AFTER;
    /// As above.
    pub const CHANGES: usize = Ends::<Real>::CHANGES;
    /// As above.
    pub const BEHIND_ITS_LINKS: usize = offset_of!(Listed<T>, inner) + offset_of!(Inner<T>, value);
    /// How many haven't ended. Exact only when every CPU is idle.
    ///
    /// Bare: a count of objects.
    pub fn live(&self) -> usize {
        self.common.live.load(Relaxed)
    }
}
