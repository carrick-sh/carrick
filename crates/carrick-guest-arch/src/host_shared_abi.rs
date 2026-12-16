//! Compile-time-derived host-shared atomic ABI field layout descriptors.
//!
//! Host-shared ABI regions (such as `ZoneTables`, `Counters`, `IpcDirectory`,
//! `SharedReservations`, `ThreadLifecyclePage`, and `ThreadControlSlot`) mix
//! `AtomicU8`/`AtomicBool`, `AtomicU16`, `AtomicU32`, and `AtomicU64` words
//! alongside lock-protected `UnsafeCell` payloads and padding. A soft CPU
//! backend MUST access every host-shared atomic word at its exact declared
//! width and refuse mixed-width or raw byte copies overlapping those words.
//!
//! Defining [`HostSharedAbiLayout`] in this leaf `#![no_std]` crate lets every
//! owning ABI crate emit exact offsets via `core::mem::offset_of!` with
//! exhaustive struct destructuring, without duplicating constants or adding
//! crate edges.

use core::sync::atomic::{
    AtomicBool, AtomicI8, AtomicI16, AtomicI32, AtomicI64, AtomicU8, AtomicU16, AtomicU32,
    AtomicU64,
};
#[cfg(target_pointer_width = "64")]
use core::sync::atomic::{AtomicIsize, AtomicUsize};

/// Width in bytes of one host-shared atomic ABI field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum HostSharedAtomicWidth {
    U8 = 1,
    U16 = 2,
    U32 = 4,
    U64 = 8,
}

impl HostSharedAtomicWidth {
    /// Width of the atomic word in bytes (1, 2, 4, or 8).
    #[inline]
    pub const fn bytes(self) -> usize {
        self as usize
    }
}

/// Sink that records every host-shared atomic field in an ABI layout.
pub trait HostSharedAbiSink {
    /// Record `count` tightly-packed contiguous atomic words of `width` bytes
    /// starting at `offset`.
    fn push_words(&mut self, offset: u64, width: HostSharedAtomicWidth, count: u64);

    /// Record a single atomic word of `width` bytes at `offset`.
    #[inline]
    fn push_word(&mut self, offset: u64, width: HostSharedAtomicWidth) {
        self.push_words(offset, width, 1);
    }

    /// Record `count` elements of `T` starting at `offset`, spaced by
    /// `size_of::<T>()`. Table builders override this to store large arrays
    /// compactly as a single strided descriptor.
    fn push_array<T: HostSharedAbiLayout>(&mut self, offset: u64, count: u64) {
        let stride = core::mem::size_of::<T>() as u64;
        for idx in 0..count {
            T::describe_host_shared_abi(offset + idx * stride, self);
        }
    }
}

/// Exact compile-time-derived host-shared atomic field layout of an ABI type.
pub trait HostSharedAbiLayout: Sized {
    /// Emit every host-shared atomic field in `Self`, shifted by `base_offset`.
    /// Non-atomic fields, `UnsafeCell` payloads, and struct padding MUST NOT
    /// be emitted.
    fn describe_host_shared_abi<S: HostSharedAbiSink + ?Sized>(base_offset: u64, sink: &mut S);
}

/// Type-inferring field projection helper: calls `Field::describe_host_shared_abi`
/// using the field type inferred from `project`, without constructing a `Struct`.
#[inline]
pub fn describe_field_via<Struct, Field, S>(
    _project: fn(&Struct) -> &Field,
    offset: u64,
    sink: &mut S,
) where
    Field: HostSharedAbiLayout,
    S: HostSharedAbiSink + ?Sized,
{
    Field::describe_host_shared_abi(offset, sink);
}

macro_rules! impl_scalar_atomic_layout {
    ($($ty:ty => $width:ident),+ $(,)?) => {
        $(
            impl HostSharedAbiLayout for $ty {
                #[inline]
                fn describe_host_shared_abi<S: HostSharedAbiSink + ?Sized>(
                    base_offset: u64,
                    sink: &mut S,
                ) {
                    const {
                        assert!(core::mem::size_of::<$ty>() == HostSharedAtomicWidth::$width.bytes());
                        assert!(core::mem::align_of::<$ty>() == HostSharedAtomicWidth::$width.bytes());
                    }
                    sink.push_word(base_offset, HostSharedAtomicWidth::$width);
                }
            }
        )+
    };
}

impl_scalar_atomic_layout!(
    AtomicBool => U8,
    AtomicU8 => U8,
    AtomicI8 => U8,
    AtomicU16 => U16,
    AtomicI16 => U16,
    AtomicU32 => U32,
    AtomicI32 => U32,
    AtomicU64 => U64,
    AtomicI64 => U64,
);

#[cfg(target_pointer_width = "64")]
impl_scalar_atomic_layout!(
    AtomicUsize => U64,
    AtomicIsize => U64,
);

impl<T: HostSharedAbiLayout, const N: usize> HostSharedAbiLayout for [T; N] {
    #[inline]
    fn describe_host_shared_abi<S: HostSharedAbiSink + ?Sized>(base_offset: u64, sink: &mut S) {
        if N != 0 {
            sink.push_array::<T>(base_offset, N as u64);
        }
    }
}

/// Emit every host-shared atomic field of `$ty` using `core::mem::offset_of!`
/// while enforcing at compile time that every field of `$ty` is explicitly
/// classified as either `atomic` or `non_atomic`.
#[macro_export]
macro_rules! describe_host_shared_fields {
    (
        $base:expr, $sink:expr, $ty:path {
            $(atomic: [ $($atomic_field:ident),* $(,)? ] $(,)?)?
            $(non_atomic: [ $($non_atomic_field:ident),* $(,)? ] $(,)?)?
        }
    ) => {{
        let _exhaustive = |value: &$ty| {
            let $ty {
                $($($atomic_field: _,)*)?
                $($($non_atomic_field: _,)*)?
            } = value;
        };
        $(
            $(
                $crate::host_shared_abi::describe_field_via(
                    |value: &$ty| &value.$atomic_field,
                    $base + ::core::mem::offset_of!($ty, $atomic_field) as u64,
                    $sink,
                );
            )*
        )?
    }};
}
