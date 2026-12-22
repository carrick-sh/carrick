//! Bytes that mean something (BYTES). Only this file turns bytes into numbers, or numbers into bytes.
//!
//! A [`Record`] is a plain value, and reading one always copies it. So whoever checks it checks what
//! nobody can change any more. [`Racy::read`](crate::Racy::read) does the same for memory that somebody
//! else may be writing. What both sides use *in place* is [`Atomics`](crate::Atomics).
use core::{ffi::CStr, mem::MaybeUninit};

/// Numbers in a fixed order. [`record!`](crate::record) makes them, and checks what is promised here.
///
/// # Safety
/// `repr(C)` or `repr(transparent)`, with no gap between fields or after them, no interior
/// mutability, and any bytes are a valid value.
pub unsafe trait Record: Copy + 'static {}
macro_rules! numbers { ($($number:ty)*) => {$(
    // SAFETY: a number has no gaps, no interior mutability, and any bytes are one.
    unsafe impl Record for $number {}
)*} }
numbers!(u8 u16 u32 u64);
// SAFETY: neighbours in an array have no gap between them.
unsafe impl<T: Record, const N: usize> Record for [T; N] {}

const _: () = assert!(
    cfg!(target_endian = "little"),
    "every record is little-endian, and so are we"
);

/// Defines records. It doesn't build if a field isn't one, or if there's a gap.
///
/// A record with a gap between fields does not build:
/// ```compile_fail,E0080
/// carrick_wire::record! {
///     pub struct Gap {
///         pub a: u8,
///         pub b: u16,
///     }
/// }
/// ```
///
/// A record with trailing padding does not build:
/// ```compile_fail,E0080
/// carrick_wire::record! {
///     pub struct TailGap {
///         pub a: u16,
///         pub b: u8,
///     }
/// }
/// ```
///
/// A `bool` is not a record (not every byte is a valid value):
/// ```compile_fail,E0277
/// carrick_wire::record! {
///     pub struct WithBool {
///         pub flag: bool,
///     }
/// }
/// ```
#[macro_export]
macro_rules! record {
    ($($(#[$about:meta])* $see:vis struct $name:ident { $($(#[$what:meta])* $sees:vis $field:ident: $type:ty),* $(,)? })+) => {$(
        $(#[$about])*
        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        $see struct $name { $($(#[$what])* $sees $field: $type,)* }
        const _: () = {
            const fn bytes<T: $crate::Record>() -> usize { size_of::<T>() }
            assert!(size_of::<$name>() == 0 $(+ bytes::<$type>())*, "there is a gap in this record");
        };
        // SAFETY: the fields are records, and their sizes add up to the whole.
        unsafe impl $crate::Record for $name {}
    )+};
    ($($(#[$about:meta])* $see:vis struct $name:ident($sees:vis $type:ty);)+) => {$(
        $(#[$about])*
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        $see struct $name($sees $type);
        const _: () = {
            const fn is_a_record<T: $crate::Record>() {}
            is_a_record::<$type>();
        };
        // SAFETY: it is its only field, which is a record.
        unsafe impl $crate::Record for $name {}
    )+};
}

/// A record as it lies in memory, to be sent or stored.
pub fn bytes_of<T: Record>(record: &T) -> &[u8] {
    // SAFETY: there are no gaps, no interior mutability, and every byte is initialized.
    unsafe { core::slice::from_raw_parts(core::ptr::from_ref(record).cast(), size_of::<T>()) }
}

/// Room for a record that comes in pieces, such as from another CPU's memory.
pub(crate) fn filled<T: Record>(fill: impl FnOnce(&mut [u8])) -> T {
    let mut record = MaybeUninit::<T>::zeroed();
    // SAFETY: zeroed so every byte is initialized, and any bit pattern is a valid `T`.
    unsafe {
        fill(core::slice::from_raw_parts_mut(
            record.as_mut_ptr().cast(),
            size_of::<T>(),
        ));
        record.assume_init()
    }
}

/// Takes typed pieces from the front of some bytes. It can't go back, nor past the end. What
/// doesn't fit is `None`, and then it hasn't moved.
#[derive(Clone, Copy, Debug)]
pub struct Cursor<'a> {
    all: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    pub const fn new(all: &'a [u8]) -> Cursor<'a> {
        Cursor { all, at: 0 }
    }
    /// Starts further in. `None` past the end.
    pub fn starting(all: &'a [u8], at: usize) -> Option<Cursor<'a>> {
        (at <= all.len()).then_some(Cursor { all, at })
    }
    /// Plain data, which means nothing to whoever reads it here.
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let piece = self.all.get(self.at..end)?;
        self.at = end;
        Some(piece)
    }
    pub fn take<T: Record>(&mut self) -> Option<T> {
        let from = self.bytes(size_of::<T>())?;
        Some(filled(|to| to.copy_from_slice(from)))
    }
    pub fn text(&mut self) -> Option<&'a CStr> {
        let rest = self.all.get(self.at..)?;
        let text = CStr::from_bytes_until_nul(rest).ok()?;
        let next = self.at.checked_add(text.to_bytes_with_nul().len())?;
        self.at = next;
        Some(text)
    }
    /// Skips to the next multiple of `n`, counted from the start of all the bytes.
    pub fn align(&mut self, n: usize) -> Option<()> {
        let target = self.at.checked_next_multiple_of(n)?;
        let skip = target.checked_sub(self.at)?;
        self.bytes(skip).map(drop)
    }
    pub fn is_empty(&self) -> bool {
        self.at == self.all.len()
    }
    pub fn rest(self) -> &'a [u8] {
        self.all.get(self.at..).unwrap_or(&[])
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
    pub fn bytes(&mut self, piece: &[u8]) -> Option<()> {
        let end = self.at.checked_add(piece.len())?;
        let dst = self.into.get_mut(self.at..end)?;
        dst.copy_from_slice(piece);
        self.at = end;
        Some(())
    }
    pub fn put<T: Record>(&mut self, record: &T) -> Option<()> {
        self.bytes(bytes_of(record))
    }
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
