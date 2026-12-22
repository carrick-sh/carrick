//! The counted pointer. Holding one means the memory is valid, so nothing can be stale.
use crate::{NoMemory, Sys};
use carrick_sync::{At, Drain, Errand, Keep, LayoutL, MaySleep};
use core::{
    marker::PhantomData,
    ops::Deref,
    ptr::{NonNull, null_mut},
    sync::atomic::{AtomicPtr, AtomicUsize},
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
    pub fn new<H: MaySleep>(
        at: &mut At<'_, H>,
        pool: &'static Pool<T>,
        v: T,
    ) -> Result<Ref<T>, NoMemory> {
        todo!()
    }
}
impl<T: ?Sized> Ref<T> {
    /// Keeps the count. Only for [`as_dyn!`].
    #[doc(hidden)]
    pub fn into_inner(self) -> *mut Inner<T> {
        todo!()
    }
    /// # Safety
    /// `raw` came from `into_inner`, perhaps with a wider type, and this is its only use.
    #[doc(hidden)]
    pub unsafe fn from_inner(raw: *mut Inner<T>) -> Ref<T> {
        todo!()
    }
}
impl<T: ?Sized> Clone for Ref<T> {
    fn clone(&self) -> Self {
        todo!()
    }
}
impl<T: ?Sized> Deref for Ref<T> {
    type Target = T;
    fn deref(&self) -> &T {
        todo!()
    }
}
impl<T: ?Sized> Drop for Ref<T> {
    fn drop(&mut self) {
        todo!()
    }
}
// SAFETY: the object lives at one address until the last clone has gone.
unsafe impl<T: Send + Sync + 'static> Keep<T> for Ref<T> {
    fn into_raw(self) -> NonNull<T> {
        todo!()
    }
    unsafe fn from_raw(raw: NonNull<T>) -> Self {
        todo!()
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
    /// Asks [`Sys::memory`] for more, at the latest level that may sleep.
    grow: fn(&mut At<'_, LayoutL>) -> Result<NonNull<()>, NoMemory>,
    /// Puts an object whose last `Ref` has gone on this CPU's drain list.
    bury: unsafe fn(NonNull<Errand>),
    free: AtomicPtr<()>,
    live: AtomicUsize,
}
impl<T: Pooled> Pool<T> {
    /// It allocates nothing yet.
    pub const fn new<S: Sys>() -> Pool<T> {
        Pool {
            common: Common {
                grow: |at| todo!(),
                bury: |errand| {
                    // SAFETY: `push` doesn't sleep. The object is on no list, because it was still
                    // in use, and it stays until its errand has run.
                    unsafe { S::drain_list(|list| list.push(errand)) }
                },
                free: AtomicPtr::new(null_mut()),
                live: AtomicUsize::new(0),
            },
            holds: PhantomData,
        }
    }
}
