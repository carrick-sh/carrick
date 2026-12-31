//! Memory that a program, another CPU or the host may be writing right now.
#![expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "this is where bytes are copied by hand, so that nobody else has to"
)]
use crate::{
    Record,
    bytes::filled,
    bytes_of,
    reason::{Reason, because, check, law, must},
};
use core::{
    cell::Cell,
    marker::PhantomData,
    ptr::NonNull,
    sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed},
};

/// Bytes that somebody else may be changing. No method returns a reference to plain bytes, so
/// nothing can be checked in place and then used. Copy it out once, and look at the copy.
///
/// Copies use relaxed atomics, avoiding plain non-atomic data races. Eight bytes that are aligned
/// here arrive together. There is no order between any two of them: whoever needs one takes a
/// [`view`](Racy::view) of a number, and reads it first or writes it last.
///
/// # Known limit (#4421)
/// By Rust's rules, two unsynchronized atomic accesses of different sizes to the same bytes (such
/// as an `AtomicU32` write overlapping an `AtomicU64` copy, or two unaligned overlapping copies)
/// are undefined behaviour unless all are reads. Miri rejects that pair (`must use the same access
/// size`), though single-size tests pass under Miri. On current compilers and hardware these
/// accesses compile to plain moves with no known harmful case; replacing them with assembly copies
/// is tracked in #4421.
#[derive(Clone, Copy)]
pub struct Racy<'a> {
    at: NonNull<u8>,
    len: usize,
    life: PhantomData<&'a Cell<u8>>,
}

const LENGTHS: Reason = law(
    "a copy from one length to another",
    "whoever copies cuts both sides to one length first, or makes the one as long as the other",
    "carrick_mem::ACopyTakesLessOfThePage",
);

impl<'a> Racy<'a> {
    /// # Safety
    /// The bytes stay mapped, readable and writable for `'a`. No reference to them exists, except to
    /// [`Atomics`].
    pub const unsafe fn new(at: NonNull<u8>, len: usize) -> Racy<'a> {
        Racy {
            at,
            len,
            life: PhantomData,
        }
    }
    /// Private bytes, to copy into or out of.
    pub fn of(bytes: &'a mut [u8]) -> Racy<'a> {
        let len = bytes.len();
        // SAFETY: borrowed for `'a`, and by nobody else.
        unsafe { Racy::new(NonNull::from(bytes).cast(), len) }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// For the CPU's own copy to and from a program. Whoever uses it says why nobody has a reference
    /// to what is there.
    pub const fn as_ptr(&self) -> NonNull<u8> {
        self.at
    }
    /// The lengths must match, here and below.
    pub fn copy_to(&self, out: &mut [u8]) {
        check(self.len == out.len(), LENGTHS);
        let mut i = 0;
        while i < self.len {
            if let Some(word) = self.view::<AtomicU64>(i)
                && !crate::wrong!(WordsInPieces)
            {
                out[i..i + 8].copy_from_slice(bytes_of(&word.load(Relaxed)));
                i += 8;
            } else {
                out[i] = self.byte(i).load(Relaxed);
                i += 1;
            }
        }
    }
    pub fn copy_from(&self, src: &[u8]) {
        check(self.len == src.len(), LENGTHS);
        let mut i = 0;
        while i < self.len {
            if let (Some(word), Some(new)) =
                (self.view::<AtomicU64>(i), src[i..].first_chunk::<8>())
            {
                word.store(filled(|to| to.copy_from_slice(new)), Relaxed);
                i += 8;
            } else {
                self.byte(i).store(src[i], Relaxed);
                i += 1;
            }
        }
    }
    /// Words arrive together only if both sides line up. If the two overlap, what arrives is some
    /// mix of old and new bytes.
    pub fn move_to(&self, to: &Racy<'_>) {
        check(self.len == to.len, LENGTHS);
        let mut i = 0;
        while i < self.len {
            if let (Some(from), Some(to)) = (self.view::<AtomicU64>(i), to.view::<AtomicU64>(i)) {
                to.store(from.load(Relaxed), Relaxed);
                i += 8;
            } else {
                to.byte(i).store(self.byte(i).load(Relaxed), Relaxed);
                i += 1;
            }
        }
    }
    /// A copy of the record that lies `at` bytes in, however it's aligned. `None` if it doesn't fit.
    ///
    /// The bytes may change while it copies, so the record can be part old and part new. But what
    /// you check is what you use. If nothing orders you and whoever writes, both must use the same
    /// place and the same length (#4421).
    pub fn read<T: Record>(&self, at: usize) -> Option<T> {
        let there = self.part(at, size_of::<T>())?;
        Some(filled(|to| there.copy_to(to)))
    }
    /// `None` if it doesn't fit, and then it hasn't written anything.
    ///
    /// If nothing orders you and whoever else reads or writes there, all must use the same place and
    /// the same length (#4421).
    #[must_use]
    pub fn write<T: Record>(&self, at: usize, record: &T) -> Option<()> {
        self.part(at, size_of::<T>())?.copy_from(bytes_of(record));
        Some(())
    }
    /// The `len` bytes that lie `at` bytes in. `None` if they aren't all inside.
    pub fn part(&self, at: usize, len: usize) -> Option<Racy<'a>> {
        if at.checked_add(len)? > self.len {
            return None;
        }
        // SAFETY: inside, so whatever holds for all of it holds for the part.
        Some(unsafe { Racy::new(self.at.add(at), len) })
    }
    /// What lies `at` bytes in. `None` if it isn't aligned, or doesn't fit.
    pub fn view<T: Atomics>(&self, at: usize) -> Option<&'a T> {
        let there = self.part(at, size_of::<T>())?.at.cast::<T>();
        if !there.is_aligned() {
            return None;
        }
        // SAFETY: mapped for `'a`, aligned, and all of it may change while it is borrowed.
        Some(unsafe { there.as_ref() })
    }
    fn byte(&self, at: usize) -> &'a AtomicU8 {
        must(
            self.view(at),
            because(
                "a byte lies outside the memory it is in",
                "each loop that asks for one ends at the length, or at another that is checked to be the same, and a byte is always aligned",
            ),
        )
    }
}

/// Memory that both sides may use at once, because every byte of it belongs to an atomic.
///
/// # Safety
/// So it is, padding included, and `repr(C)` or `repr(transparent)` fixes the layout. Whatever the
/// other side writes is a value.
pub unsafe trait Atomics: Sync {}
// SAFETY: it is one.
unsafe impl Atomics for AtomicU8 {}
// SAFETY: as above.
unsafe impl Atomics for AtomicU16 {}
// SAFETY: as above.
unsafe impl Atomics for AtomicU32 {}
// SAFETY: as above.
unsafe impl Atomics for AtomicU64 {}
// SAFETY: neighbours in an array have no gap between them, and each fixes its own layout.
unsafe impl<T: Atomics, const N: usize> Atomics for [T; N] {}

/// Defines what lies in memory that somebody else reads or writes too, such as a page that programs see. As [`record!`](crate::record!) does
/// for values, it builds only if every field is an atomic, an array of them or another one of these, and each begins where the one before it
/// ends. So nobody else has to promise anything.
///
/// ```
/// #![forbid(unsafe_code)]
/// use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
/// carrick_wire::atomics! {
///     /// What a program finds in its page.
///     pub struct Page { pub version: AtomicU32, zeros: [AtomicU32; 3], pub time: AtomicU64 }
/// }
/// fn sets(page: &Page) {
///     page.time.store(7, Relaxed)
/// }
/// ```
#[macro_export]
macro_rules! atomics {
    ($($(#[$about:meta])* $see:vis struct $name:ident {
        $($(#[$what:meta])* $sees:vis $field:ident: $type:ty),* $(,)?
    })+) => {$(
        $(#[$about])*
        #[repr(C)]
        $see struct $name { $($(#[$what])* $sees $field: $type,)* }
        // Asks the struct that has the name now, for the reasons that `record!` gives.
        const _: () = {
            let mut end = 0;
            let all: $name = $name {
                $($field: $crate::for_atomics::field(
                    $crate::for_atomics::offset_of!($name, $field),
                    &mut end,
                ),)*
            };
            let _whole = $crate::for_atomics::ManuallyDrop::new(all);
            $crate::builds_if(
                $crate::for_atomics::size_of::<$name>() == end,
                "a gap after the last field"
            );
        };
        // SAFETY: the fields are atomics, and lie end to end from the first byte to the last.
        unsafe impl $crate::Atomics for $name {}
    )+};
}
/// Whatever [`atomics!`](crate::atomics!) names, as [`for_record`](crate::for_record) does.
#[doc(hidden)]
pub mod for_atomics {
    pub use core::mem::{ManuallyDrop, offset_of, size_of};

    /// A field that begins at `at`, which must be where the one before it ended.
    pub const fn field<T: super::Atomics>(at: usize, end: &mut usize) -> T {
        crate::builds_if(at == *end, "a gap before this field");
        // Both lie in one struct, so it can't wrap.
        *end = end.wrapping_add(size_of::<T>());
        // SAFETY: whatever bytes the other side writes are a value, and so are zeros.
        unsafe { core::mem::zeroed() }
    }
}

/// What [`atomics!`](crate::atomics!) refuses. Each has the smallest change that makes it build beside it, as in `bytes.rs`.
#[cfg(doctest)]
mod must_not_compile {
    /// ```compile_fail,E0080
    /// use core::sync::atomic::{AtomicU32, AtomicU64};
    /// carrick_wire::atomics! { pub struct Page { version: AtomicU32, time: AtomicU64 } }
    /// ```
    /// The same bytes, with the gap as a field:
    /// ```
    /// use core::sync::atomic::{AtomicU32, AtomicU64};
    /// carrick_wire::atomics! { pub struct Page { version: AtomicU32, _gap: AtomicU32, time: AtomicU64 } }
    /// ```
    mod atomics_with_a_gap_dont_build {}

    /// ```compile_fail,E0080
    /// use core::sync::atomic::{AtomicU32, AtomicU64};
    /// carrick_wire::atomics! { pub struct Page { time: AtomicU64, version: AtomicU32 } }
    /// ```
    /// ```
    /// use core::sync::atomic::{AtomicU32, AtomicU64};
    /// carrick_wire::atomics! { pub struct Page { time: AtomicU64, version: [AtomicU32; 2] } }
    /// ```
    mod nor_with_a_gap_at_the_end {}

    /// The struct has 16 bytes, and nobody would hear of the four in the middle.
    /// ```compile_fail,E0560
    /// use core::sync::atomic::{AtomicU32, AtomicU64};
    /// carrick_wire::atomics! { pub struct Page { version: AtomicU32, #[cfg(any())] more: AtomicU32, time: AtomicU64 } }
    /// ```
    /// ```
    /// use core::sync::atomic::{AtomicU32, AtomicU64};
    /// carrick_wire::atomics! { pub struct Page { version: AtomicU32, #[cfg(all())] more: AtomicU32, time: AtomicU64 } }
    /// ```
    mod nor_with_a_field_that_isnt_there {}

    /// Neither has a gap, and the sizes add up. But whoever reads the definition looks for `version` first.
    /// ```compile_fail,E0080
    /// use core::sync::atomic::AtomicU32;
    /// #[repr(C)]
    /// struct Page { time: AtomicU32, version: AtomicU32 }
    /// carrick_wire::atomics! { #[cfg(any())] struct Page { version: AtomicU32, time: AtomicU32 } }
    /// ```
    /// ```
    /// use core::sync::atomic::AtomicU32;
    /// #[repr(C)]
    /// struct Page { version: AtomicU32, time: AtomicU32 }
    /// carrick_wire::atomics! { #[cfg(any())] struct Page { version: AtomicU32, time: AtomicU32 } }
    /// ```
    mod nor_in_another_order {}

    /// ```compile_fail,E0277
    /// carrick_wire::atomics! { pub struct Page { version: u32 } }
    /// ```
    /// ```
    /// use core::sync::atomic::AtomicU32;
    /// carrick_wire::atomics! { pub struct Page { version: AtomicU32 } }
    /// ```
    mod a_plain_number_is_no_atomic {}

    /// Not every bit pattern is one, and somebody else writes.
    /// ```compile_fail,E0277
    /// use core::sync::atomic::AtomicBool;
    /// carrick_wire::atomics! { pub struct Page { is_there: [AtomicBool; 4] } }
    /// ```
    /// ```
    /// use core::sync::atomic::AtomicU8;
    /// carrick_wire::atomics! { pub struct Page { is_there: [AtomicU8; 4] } }
    /// ```
    mod nor_is_an_atomic_bool {}

    /// An attribute can take the struct out, and leave its name to another. This one has bytes that nobody named. A union's
    /// field is `Copy` or a `ManuallyDrop`, and no atomic is either.
    /// ```compile_fail,E0277
    /// use core::{mem::ManuallyDrop, sync::atomic::AtomicU32};
    /// union Page { version: ManuallyDrop<AtomicU32>, plain: u8 }
    /// carrick_wire::atomics! { #[cfg(any())] struct Page { version: AtomicU32 } }
    /// ```
    /// ```
    /// use core::sync::atomic::AtomicU32;
    /// struct Page { version: AtomicU32 }
    /// carrick_wire::atomics! { #[cfg(any())] struct Page { version: AtomicU32 } }
    /// ```
    mod nor_is_a_union_of_that_name {}
}
