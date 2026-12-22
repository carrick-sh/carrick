//! The counted pointer. Holding one means the memory is valid, so nothing can be stale.
use crate::NoMemory;
use carrick_sync::{At, Errand, Keep, MaySleep, Platform};
use core::{
    ops::Deref,
    ptr::NonNull,
    sync::atomic::{AtomicPtr, AtomicUsize},
};

/// When the last one goes, the object is dropped at this CPU's next drain point, holding no lock.
/// So a destructor can take any spinlock, but it can't sleep.
pub struct Ref<T: ?Sized>(NonNull<Inner<T>>);

/// What a [`Ref`] points at. Public only for [`as_dyn!`].
#[doc(hidden)]
#[repr(C)]
pub struct Inner<T: ?Sized> {
    errand: Errand,
    count: AtomicUsize,
    value: T,
}

// SAFETY: it lends `&T` to every thread that has one, and any of them may drop the `T`.
unsafe impl<T: ?Sized + Send + Sync> Send for Ref<T> {}
// SAFETY: as above.
unsafe impl<T: ?Sized + Send + Sync> Sync for Ref<T> {}

impl<T: Send + Sync + 'static> Ref<T> {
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

/// Where the objects of one type come from. It counts the live ones, so that a leak has a name.
pub struct Pool<T> {
    /// Puts an object whose last `Ref` has gone on this CPU's drain list.
    bury: unsafe fn(NonNull<Errand>),
    free: AtomicPtr<Inner<T>>,
    live: AtomicUsize,
}
impl<T> Pool<T> {
    pub fn new<P: Platform>() -> Pool<T> {
        todo!()
    }
}
