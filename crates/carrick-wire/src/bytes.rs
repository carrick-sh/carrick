//! Bytes that mean something (BYTES). Only this file turns bytes into numbers, or numbers into bytes.
//!
//! A [`Record`] is a plain value, and reading one always copies it. So whoever checks it checks what
//! nobody can change any more. [`Racy::read`](crate::Racy::read) does the same for memory that
//! somebody else may be writing. What both sides use *in place* is [`Atomics`](crate::Atomics).
use crate::{Racy, builds_if};
use core::{ffi::CStr, mem, slice};

/// Numbers in a fixed order. [`record!`](crate::record!) makes them, and checks what is promised
/// here.
///
/// # Safety
/// They lie end to end from the first byte to the last, and any bytes are a value. That leaves out a
/// gap, a `bool`, an enum, a reference and a pointer.
pub unsafe trait Record: Copy + 'static {}
macro_rules! numbers { ($($number:ty)*) => {$(
    // SAFETY: a number has no gaps, and any bytes are one.
    unsafe impl Record for $number {}
)*} }
numbers!(u8 u16 u32 u64 i64);
// SAFETY: neighbours in an array have no gap between them.
unsafe impl<T: Record, const N: usize> Record for [T; N] {}

const _: () = builds_if(
    cfg!(target_endian = "little"),
    "every record is little-endian, and so are we",
);

/// Defines records, either with names for the fields or around a single one. It builds only if every
/// field is a record, and each begins where the one before it ends.
///
/// ```
/// carrick_wire::record! {
///     /// How far into the file.
///     pub struct Offset(pub u64);
///     pub struct Kind(pub u32);
/// }
/// carrick_wire::record! {
///     pub struct Header { pub kind: Kind, pub count: u32, pub first: Offset }
/// }
/// ```
#[macro_export]
macro_rules! record {
    // Asks the struct that has the name now. It needn't be the one below: an attribute can change
    // that one or take it out, and leave the name to another.
    (@check $name:ident { $($field:tt)* }) => {
        const _: () = {
            let mut end = 0;
            // Making one out of records takes each of its fields once, and leaves none out that we
            // aren't told of or can't see.
            let all: $name = $name {
                $($field: $crate::for_record::field(
                    $crate::for_record::offset_of!($name, $field),
                    &mut end,
                ),)*
            };
            // Only a union can be made of one field and have others. Safe code can't read it.
            let _ = ($(all.$field,)*);
            $crate::builds_if(
                $crate::for_record::size_of::<$name>() == end,
                "a gap after the last field"
            );
        };
        // SAFETY: the fields are records, and lie end to end from the first byte to the last.
        unsafe impl $crate::Record for $name {}
    };
    ($($(#[$about:meta])* $see:vis struct $name:ident {
        $($(#[$what:meta])* $sees:vis $field:ident: $type:ty),* $(,)?
    })+) => {$(
        $(#[$about])*
        #[repr(C)]
        #[$crate::for_record::derive(
            $crate::for_record::Clone,
            $crate::for_record::Copy,
            $crate::for_record::Debug,
            $crate::for_record::PartialEq,
            $crate::for_record::Eq
        )]
        $see struct $name { $($(#[$what])* $sees $field: $type,)* }
        $crate::record!(@check $name { $($field)* });
    )+};
    ($($(#[$about:meta])* $see:vis struct $name:ident($sees:vis $type:ty);)+) => {$(
        $(#[$about])*
        #[repr(transparent)]
        #[$crate::for_record::derive(
            $crate::for_record::Clone,
            $crate::for_record::Copy,
            $crate::for_record::Debug,
            $crate::for_record::PartialEq,
            $crate::for_record::Eq,
            $crate::for_record::PartialOrd,
            $crate::for_record::Ord,
            $crate::for_record::Hash
        )]
        $see struct $name($sees $type);
        $crate::record!(@check $name { 0 });
    )+};
}
/// Whatever [`record!`](crate::record!) names. Where it's used, the same names may mean something
/// else.
#[doc(hidden)]
pub mod for_record {
    pub use core::{
        clone::Clone,
        cmp::{Eq, Ord, PartialEq, PartialOrd},
        fmt::Debug,
        hash::Hash,
        marker::Copy,
        mem::{offset_of, size_of},
        prelude::v1::derive,
    };

    /// A field that begins at `at`, which must be where the one before it ended.
    pub const fn field<T: super::Record>(at: usize, end: &mut usize) -> T {
        crate::builds_if(at == *end, "a gap before this field");
        // Both lie in one struct, so it can't wrap.
        *end = end.wrapping_add(size_of::<T>());
        // SAFETY: any bytes are a value, and so are zeros.
        unsafe { super::mem::zeroed() }
    }
}

/// A record as it lies in memory, to be sent or stored.
#[expect(
    clippy::disallowed_methods,
    reason = "this is where a record becomes bytes, so that nobody else has to"
)]
pub fn bytes_of<T: Record>(record: &T) -> &[u8] {
    // SAFETY: all of it. There are no gaps, so every byte has been written, and nobody can change it
    // while it is borrowed, because nothing that is `Copy` has a cell in it.
    unsafe { slice::from_raw_parts((&raw const *record).cast(), size_of::<T>()) }
}
/// A record whose bytes come from elsewhere, maybe in pieces, such as from memory that another CPU
/// is writing.
// It starts as zeros. For the few bytes of today's records that hardly matters: look again before a large one is fetched.
pub(crate) fn filled<T: Record>(fill: impl FnOnce(&mut [u8])) -> T {
    // SAFETY: any bytes are a value, and so are zeros.
    let mut record: T = unsafe { mem::zeroed() };
    fill(bytes_of_mut(&mut record));
    record
}
#[expect(
    clippy::disallowed_methods,
    reason = "this is where bytes become a record, so that nobody else has to"
)]
fn bytes_of_mut<T: Record>(record: &mut T) -> &mut [u8] {
    // SAFETY: all of it, and nobody else has it while it is borrowed. There are no gaps, so every byte
    // has been written, and it stays a value whatever is written now.
    unsafe { slice::from_raw_parts_mut((&raw mut *record).cast(), size_of::<T>()) }
}
/// A record that `copy` brings here from somewhere else, such as a program's memory. It goes straight into its place,
/// so it is copied once. If that fails, nobody sees what has come.
pub fn received<T: Record, E>(copy: impl FnOnce(&Racy<'_>) -> Result<(), E>) -> Result<T, E> {
    let mut done = Ok(());
    let record = filled(|to| done = copy(&Racy::of(to)));
    done.map(|()| record)
}
/// The other way: `copy` takes the record from here to somewhere else.
pub fn sent<T: Record, R>(mut record: T, copy: impl FnOnce(&Racy<'_>) -> R) -> R {
    sent_from(&mut record, copy)
}
/// The same from where the record is. So a large one needs no second place on a small stack.
pub fn sent_from<T: Record, R>(record: &mut T, copy: impl FnOnce(&Racy<'_>) -> R) -> R {
    copy(&Racy::of(bytes_of_mut(record)))
}

/// Takes typed pieces from the front of some bytes. It can't go back, nor past the end. What doesn't
/// fit is `None`, and then it hasn't moved.
///
/// A copy of it is a second look from the same place.
#[derive(Clone, Copy, Debug)]
pub struct Cursor<'a> {
    rest: &'a [u8],
    /// How many bytes came before `rest`.
    at: usize,
}
impl<'a> Cursor<'a> {
    pub const fn new(all: &'a [u8]) -> Cursor<'a> {
        Cursor { rest: all, at: 0 }
    }
    /// Starts further in. `None` past the end.
    pub fn starting(all: &'a [u8], at: usize) -> Option<Cursor<'a>> {
        let rest = all.get(at..)?;
        Some(Cursor { rest, at })
    }
    /// However it's aligned.
    #[must_use]
    pub fn take<T: Record>(&mut self) -> Option<T> {
        let from = self.bytes(size_of::<T>())?;
        Some(filled(|to| to.copy_from_slice(from)))
    }
    /// Plain data, which means nothing to whoever reads it here.
    #[must_use]
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (piece, rest) = self.rest.split_at_checked(n)?;
        // It can't wrap: together they are the length of a slice.
        (self.rest, self.at) = (rest, self.at.wrapping_add(n));
        Some(piece)
    }
    /// Up to the next zero, and past it. `None` if there's no zero.
    #[must_use]
    pub fn text(&mut self) -> Option<&'a CStr> {
        let text = CStr::from_bytes_until_nul(self.rest).ok()?;
        self.bytes(text.to_bytes_with_nul().len())?;
        Some(text)
    }
    /// Skips to the next multiple of `n`, counted from the start of all the bytes, also after
    /// [`starting`](Cursor::starting). `None` if that's past the end, or `n` is 0.
    #[must_use]
    pub fn align(&mut self, n: usize) -> Option<()> {
        let skip = (self.at.checked_next_multiple_of(n)?).checked_sub(self.at)?;
        self.bytes(skip).map(drop)
    }
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }
    pub fn rest(self) -> &'a [u8] {
        self.rest
    }
}

/// The other way: puts typed pieces one behind the other. `None` if there's no room, and then it
/// hasn't written anything.
#[derive(Debug)]
pub struct Writer<'a> {
    into: &'a mut [u8],
    at: usize,
}
impl<'a> Writer<'a> {
    pub fn new(into: &'a mut [u8]) -> Writer<'a> {
        Writer { into, at: 0 }
    }
    #[must_use]
    pub fn put<T: Record>(&mut self, record: &T) -> Option<()> {
        self.bytes(bytes_of(record))
    }
    #[must_use]
    pub fn bytes(&mut self, piece: &[u8]) -> Option<()> {
        let end = self.at.checked_add(piece.len())?;
        self.into.get_mut(self.at..end)?.copy_from_slice(piece);
        self.at = end;
        Some(())
    }
    /// With its zero.
    #[must_use]
    pub fn text(&mut self, text: &CStr) -> Option<()> {
        self.bytes(text.to_bytes_with_nul())
    }
    /// How much it has written.
    pub fn len(&self) -> usize {
        self.at
    }
    pub fn is_empty(&self) -> bool {
        self.at == 0
    }
}

/// What is no record. Each has the smallest change that makes it build beside it.
///
/// `cargo test` on stable accepts any error, so CI also sets `RUSTC_BOOTSTRAP=1`, which makes it
/// check the error's code.
#[cfg(doctest)]
mod must_not_compile {
    /// ```compile_fail,E0080
    /// carrick_wire::record! { pub struct Header { kind: u32, first: u64 } }
    /// ```
    /// The same bytes, with the gap as a field:
    /// ```
    /// carrick_wire::record! { pub struct Header { kind: u32, _gap: u32, first: u64 } }
    /// ```
    mod a_record_with_a_gap_doesnt_build {}

    /// ```compile_fail,E0080
    /// carrick_wire::record! { pub struct Header { first: u64, kind: u32 } }
    /// ```
    /// ```
    /// carrick_wire::record! { pub struct Header { first: u64, kind: u32, _gap: u32 } }
    /// ```
    /// An alignment of its own can make one too:
    /// ```compile_fail,E0080
    /// carrick_wire::record! { #[repr(align(16))] pub struct Header { first: u64 } }
    /// ```
    /// ```
    /// carrick_wire::record! { #[repr(align(16))] pub struct Header { first: u64, second: u64 } }
    /// ```
    mod nor_with_a_gap_at_the_end {}

    /// The sizes add up to 16, and so does the struct, which has four bytes of nothing in it.
    /// ```compile_fail,E0609
    /// carrick_wire::record! { pub struct Header { kind: u32, #[cfg(any())] len: u32, first: u64 } }
    /// ```
    /// ```
    /// carrick_wire::record! { pub struct Header { kind: u32, #[cfg(all())] len: u32, first: u64 } }
    /// ```
    mod nor_with_a_field_that_isnt_there {}

    /// ```compile_fail,E0277
    /// carrick_wire::record! { pub struct Header { last: bool } }
    /// ```
    /// ```compile_fail,E0277
    /// carrick_wire::record! { pub struct Last(bool); }
    /// ```
    /// ```
    /// carrick_wire::record! { pub struct Header { last: u8 } }
    /// carrick_wire::record! { pub struct Last(u8); }
    /// ```
    mod a_bool_is_no_record {}

    /// ```compile_fail,E0277
    /// carrick_wire::record! { pub struct Header { name: &'static u64 } }
    /// ```
    /// ```compile_fail,E0277
    /// carrick_wire::record! { pub struct Name(&'static u64); }
    /// ```
    /// ```
    /// carrick_wire::record! { pub struct Header { name: u64 } }
    /// carrick_wire::record! { pub struct Name(u64); }
    /// ```
    mod nor_is_a_reference {}

    /// ```compile_fail,E0277
    /// carrick_wire::record! { pub struct Header { at: *const u64 } }
    /// ```
    /// ```compile_fail,E0277
    /// carrick_wire::record! { pub struct At(*const u64); }
    /// ```
    /// ```
    /// carrick_wire::record! { pub struct Header { at: u64 } }
    /// carrick_wire::record! { pub struct At(u64); }
    /// ```
    mod nor_is_a_pointer {}

    /// Not even with a name for every number that we write, because somebody else may write another.
    /// ```compile_fail,E0277
    /// #[repr(u32)]
    /// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    /// pub enum Kind { Load = 1, Note = 4 }
    /// carrick_wire::record! { pub struct Header { kind: Kind } }
    /// ```
    /// ```compile_fail,E0277
    /// #[repr(u32)]
    /// #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    /// pub enum Kind { Load = 1, Note = 4 }
    /// carrick_wire::record! { pub struct Header(Kind); }
    /// ```
    /// ```
    /// carrick_wire::record! { pub struct Kind(u32); }
    /// impl Kind { pub const LOAD: Kind = Kind(1); pub const NOTE: Kind = Kind(4); }
    /// carrick_wire::record! { pub struct Header { kind: Kind } }
    /// ```
    mod nor_is_an_enum {}

    /// `#[cfg]` takes the struct out, and what is left has only its name.
    /// ```compile_fail,E0277
    /// #[derive(Clone, Copy)]
    /// struct Last(bool);
    /// carrick_wire::record! { #[cfg(any())] struct Last(u8); }
    /// ```
    /// ```compile_fail,E0277
    /// #[derive(Clone, Copy)]
    /// struct Header { last: bool }
    /// carrick_wire::record! { #[cfg(any())] struct Header { last: u8 } }
    /// ```
    /// ```
    /// carrick_wire::record! { #[cfg(all())] struct Last(u8); }
    /// carrick_wire::record! { #[cfg(all())] struct Header { last: u8 } }
    /// ```
    mod nor_is_another_struct_of_that_name {}

    /// It may have more than we were told, with a gap before it:
    /// ```compile_fail,E0063
    /// #[derive(Clone, Copy)]
    /// #[repr(C)]
    /// struct Header(u8, u32);
    /// carrick_wire::record! { #[cfg(any())] struct Header(u8); }
    /// ```
    /// Or something of no size, which the sizes don't show. This one has no value at all:
    /// ```compile_fail,E0063
    /// #[derive(Clone, Copy)]
    /// struct Header { kind: u32, never: core::convert::Infallible }
    /// carrick_wire::record! { #[cfg(any())] struct Header { kind: u32 } }
    /// ```
    /// Nor has this one, and there is no field to say so:
    /// ```compile_fail,E0574
    /// #[derive(Clone, Copy)]
    /// enum Never {}
    /// carrick_wire::record! { #[cfg(any())] struct Never {} }
    /// ```
    /// ```
    /// #[derive(Clone, Copy)]
    /// #[repr(C)]
    /// struct Header(u8);
    /// carrick_wire::record! { #[cfg(any())] struct Header(u8); }
    /// #[derive(Clone, Copy)]
    /// struct Never {}
    /// carrick_wire::record! { #[cfg(any())] struct Never {} }
    /// ```
    mod nor_with_a_field_that_isnt_named {}

    /// Then somebody else decides what its values are.
    /// ```compile_fail,E0616
    /// mod even { #[derive(Clone, Copy)] pub struct Even(u32); }
    /// use even::Even;
    /// carrick_wire::record! { #[cfg(any())] struct Even(u32); }
    /// ```
    /// ```
    /// mod even { #[derive(Clone, Copy)] pub struct Even(pub u32); }
    /// use even::Even;
    /// carrick_wire::record! { #[cfg(any())] struct Even(u32); }
    /// ```
    mod nor_with_a_field_we_cant_see {}

    /// If its `last` was written, three bytes weren't.
    /// ```compile_fail,E0133
    /// #[derive(Clone, Copy)]
    /// union Header { kind: u32, last: u8 }
    /// carrick_wire::record! { #[cfg(any())] struct Header { kind: u32 } }
    /// ```
    /// ```
    /// #[derive(Clone, Copy)]
    /// struct Header { kind: u32 }
    /// carrick_wire::record! { #[cfg(any())] struct Header { kind: u32 } }
    /// ```
    mod nor_is_a_union {}

    /// Counted four times, and there once: the sizes add up.
    /// ```compile_fail,E0062
    /// carrick_wire::record! { pub struct Header {
    ///     #[cfg(any())] kind: u8, #[cfg(any())] kind: u8, #[cfg(any())] kind: u8, kind: u8, first: u32
    /// } }
    /// ```
    /// ```
    /// carrick_wire::record! { pub struct Header { kind: u8, _gap: [u8; 3], first: u32 } }
    /// ```
    mod nor_with_a_field_that_counts_twice {}

    /// The sizes add up here too. But whoever reads the record's definition looks for `kind` first.
    /// ```compile_fail,E0080
    /// #[derive(Clone, Copy)]
    /// #[repr(C)]
    /// struct Header { len: u32, kind: u32 }
    /// carrick_wire::record! { #[cfg(any())] struct Header { kind: u32, len: u32 } }
    /// ```
    /// ```
    /// #[derive(Clone, Copy)]
    /// #[repr(C)]
    /// struct Header { kind: u32, len: u32 }
    /// carrick_wire::record! { #[cfg(any())] struct Header { kind: u32, len: u32 } }
    /// ```
    mod nor_in_another_order {}

    /// Where the macro is used, a name may mean something else than here. A helper of ours once:
    /// ```compile_fail,E0080
    /// const fn len_of<T>() -> usize { 1 }
    /// carrick_wire::record! { struct Header { kind: [u8; len_of::<u32>()], first: u32 } }
    /// ```
    /// ```
    /// const fn len_of<T>() -> usize { 4 }
    /// carrick_wire::record! { struct Header { kind: [u8; len_of::<u32>()], first: u32 } }
    /// ```
    /// What everybody has:
    /// ```compile_fail,E0080
    /// macro_rules! assert { ($($t:tt)*) => {} }
    /// carrick_wire::record! { struct Header { kind: u8, first: u32 } }
    /// ```
    /// Even `core`, which here says that whatever has 8 bytes has 5:
    /// ```compile_fail,E0080
    /// extern crate self as core;
    /// pub mod mem {
    ///     pub use std::mem::offset_of;
    ///     pub const fn size_of<T>() -> usize {
    ///         let len = std::mem::size_of::<T>();
    ///         if len == 8 { 5 } else { len }
    ///     }
    /// }
    /// carrick_wire::record! { struct Header { first: u32, kind: u8 } }
    /// fn main() {}
    /// ```
    /// And what it derives:
    /// ```
    /// use std::default::Default as Debug;
    /// macro_rules! assert { ($($t:tt)*) => { compile_error!("not ours") } }
    /// carrick_wire::record! { struct Header { kind: u32 } }
    /// carrick_wire::record! { struct Kind(u32); }
    /// println!("{:?} {:?}", Header { kind: 1 }, Kind(1));
    /// ```
    mod nor_does_it_depend_on_names_from_outside {}
}
