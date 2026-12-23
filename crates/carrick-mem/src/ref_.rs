//! The counted pointer. Holding one means the memory is valid, so nothing can be stale.
#![expect(
    clippy::disallowed_types,
    reason = "whoever drops a count releases, and the last one acquires"
)]
use crate::{NoMemory, Sys, heap::Size};
use carrick_arch::PAGE;
use carrick_sync::{At, Drain, Errand, Keep, LayoutL, MaySleep};
use carrick_wire::{Count, check, must, order, stop, wrong};
use core::{
    alloc::Layout,
    cell::Cell,
    marker::PhantomData,
    mem::{self, ManuallyDrop, offset_of},
    ops::Deref,
    ptr::NonNull,
    sync::atomic::{
        AtomicUsize,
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
    pub fn new<H: MaySleep>(
        at: &mut At<'_, H>,
        pool: &'static Pool<T>,
        v: T,
    ) -> Result<Ref<T>, NoMemory> {
        let pool = &pool.common;
        let place = match (pool.take)(&mut at.lend()) {
            Ok(place) => place.cast::<Inner<T>>(),
            Err(why) => {
                if wrong!(WhatHasNoRoomIsForgotten) {
                    #[expect(clippy::mem_forget, reason = "that's the mistake")]
                    mem::forget(v);
                }
                return Err(why);
            }
        };
        let inner = Inner {
            errand: Errand {
                next: Cell::new(None),
                run: end::<T>,
            },
            count: AtomicUsize::new(1),
            pool,
            value: v,
        };
        // SAFETY: new memory of the right size, which is ours alone.
        unsafe { place.write(inner) };
        pool.live.fetch_add(1, Relaxed);
        (pool.count)(Count::ObjectMade);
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
        inner.as_mut().value.last(at);
        inner.drop_in_place();
        pool.live.fetch_sub(1, Relaxed);
        (pool.count)(Count::ObjectEnded);
        (pool.give)(at, inner.cast())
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
impl<T: ?Sized> Drop for Ref<T> {
    fn drop(&mut self) {
        let inner = self.inner();
        // Whoever ends it sees all that the others did with it before they let go.
        let order = order!(Release, ARefGoesInSilence);
        if inner.count.fetch_sub(1, order) == 1 {
            if !wrong!(TheLastRefLooksAtNothing) {
                fence(Acquire);
            }
            // SAFETY: the errand is the first field, and that was the last count.
            unsafe { (inner.pool.bury)(self.0.cast()) }
        }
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
/// What doesn't depend on the type, so that a `Ref<dyn Trait>` can reach it.
struct Common {
    /// From the heap of [`Sys::memory`], at the latest level that may sleep.
    take: fn(&mut At<'_, LayoutL>) -> Result<NonNull<u8>, NoMemory>,
    /// Back to it, at a drain point.
    give: unsafe fn(&mut At<'_, Drain>, NonNull<u8>),
    /// Puts an object whose last `Ref` has gone on this CPU's drain list.
    bury: unsafe fn(NonNull<Errand>),
    count: fn(Count),
    live: AtomicUsize,
}
const TOO_BIG: &str = "an object is at most a page";
impl<T: Pooled> Pool<T> {
    const SIZE: Size = match Size::of(Layout::new::<Inner<T>>()) {
        Some(size) => size,
        None => stop(TOO_BIG),
    };
    /// It allocates nothing yet.
    pub const fn new<S: Sys>() -> Pool<T> {
        const { check(Self::SIZE.bytes() <= PAGE, TOO_BIG) };
        Pool {
            common: Common {
                take: |at| {
                    let memory = S::memory();
                    let piece = memory.heap.take(at, &memory.frames, Self::SIZE)?;
                    Ok(piece.into_raw())
                },
                give: |at, piece| {
                    // SAFETY: the caller's.
                    unsafe { S::memory().heap.give(at, piece, Self::SIZE) }
                },
                bury: |errand| {
                    if wrong!(ADropEndsItAtOnce) {
                        // SAFETY: none. That's the mistake.
                        unsafe {
                            let run = errand.as_ref().run;
                            return run(errand, &mut At::enter().lend());
                        }
                    }
                    // SAFETY: `push` doesn't sleep. The object is on no list, because it was still
                    // in use, and it stays until its errand has run.
                    unsafe { S::drain_list(|list| list.push(errand)) }
                },
                count: S::count,
                live: AtomicUsize::new(0),
            },
            holds: PhantomData,
        }
    }
}
impl<T> Pool<T> {
    /// How many haven't ended. Exact only when every CPU is idle.
    pub fn live(&self) -> usize {
        self.common.live.load(Relaxed)
    }
}
