//! Bytes that mean something (BYTES). Only this file turns bytes into numbers, or numbers into bytes.
//!
//! A [`Record`] is a plain value, and reading one always copies it. So whoever checks it checks what
//! nobody can change any more. [`Racy::read`](crate::Racy::read) does the same for memory that
//! somebody else may be writing. What both sides use *in place* is [`Atomics`](crate::Atomics).
use core::{ffi::CStr, mem, slice};

/// Numbers in a fixed order. [`record!`](crate::record!) makes them, and checks what is promised
/// here.
///
/// # Safety
/// `repr(C)` or `repr(transparent)`, with no gap between the fields or after them, and any bytes are
/// a value. That leaves out a `bool`, an enum, a reference and a pointer.
pub unsafe trait Record: Copy + 'static {}
macro_rules! numbers { ($($number:ty)*) => {$(
    // SAFETY: a number has no gaps, and any bytes are one.
    unsafe impl Record for $number {}
)*} }
numbers!(u8 u16 u32 u64);
// SAFETY: neighbours in an array have no gap between them.
unsafe impl<T: Record, const N: usize> Record for [T; N] {}

const _: () = assert!(
    cfg!(target_endian = "little"),
    "every record is little-endian, and so are we"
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
    ($($(#[$about:meta])* $see:vis struct $name:ident {
        $($(#[$what:meta])* $sees:vis $field:ident: $type:ty),* $(,)?
    })+) => {$(
        $(#[$about])*
        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        $see struct $name { $($(#[$what])* $sees $field: $type,)* }
        const _: () = {
            const fn len_of<T: $crate::Record>() -> usize {
                ::core::mem::size_of::<T>()
            }
            // Asking where a field is also shows that it's there: `#[cfg]` could have taken it out.
            let end = 0;
            $(
                assert!(::core::mem::offset_of!($name, $field) == end, "a gap before this field");
                let end = end + len_of::<$type>();
            )*
            assert!(::core::mem::size_of::<$name>() == end, "a gap after the last field");
        };
        // SAFETY: the fields are records, and lie end to end from the first byte to the last.
        unsafe impl $crate::Record for $name {}
    )+};
    ($($(#[$about:meta])* $see:vis struct $name:ident($sees:vis $type:ty);)+) => {$(
        $(#[$about])*
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        $see struct $name($sees $type);
        const _: () = {
            const fn is_a_record<T: $crate::Record>() {}
            is_a_record::<$type>()
        };
        // SAFETY: it is its only field, which is a record.
        unsafe impl $crate::Record for $name {}
    )+};
}

/// A record as it lies in memory, to be sent or stored.
pub fn bytes_of<T: Record>(record: &T) -> &[u8] {
    // SAFETY: all of it. There are no gaps, so every byte has been written, and nobody can change it
    // while it is borrowed, because nothing that is `Copy` has a cell in it.
    unsafe { slice::from_raw_parts((&raw const *record).cast(), size_of::<T>()) }
}
/// A record whose bytes come from elsewhere, maybe in pieces, such as from memory that another CPU
/// is writing.
pub(crate) fn filled<T: Record>(fill: impl FnOnce(&mut [u8])) -> T {
    // SAFETY: any bytes are a value, and so are zeros.
    let mut record: T = unsafe { mem::zeroed() };
    // SAFETY: all of it, and nobody else has it. There are no gaps, so every byte has been written,
    // and it stays a value whatever is written now.
    fill(unsafe { slice::from_raw_parts_mut((&raw mut record).cast(), size_of::<T>()) });
    record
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
        (self.rest, self.at) = (rest, self.at + n);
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
        let skip = self.at.checked_next_multiple_of(n)? - self.at;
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
}
