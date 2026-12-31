//! From a 64-bit number to a shorter one, where the rest is meant to go or can't be there. And from a
//! number to what it stands for.
use crate::builds_if;

const _: () = builds_if(usize::BITS == 64, "both sides are 64-bit");

/// A length or a place, to use as an index. Nothing is lost.
#[expect(clippy::cast_possible_truncation, reason = "the check above")]
pub const fn index(n: u64) -> usize {
    n as usize
}
/// Bits 0 to 31. A call that wants 32 bits looks at no others.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the other half is meant to go"
)]
pub const fn low_half(n: u64) -> u32 {
    n as u32
}
/// Bits 0 to 7.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the other bytes are meant to go"
)]
pub const fn low_byte(n: u64) -> u8 {
    n as u8
}

/// A number of a row in which they are given out: always the lowest one that is free, from some number on. For a descriptor that's where the
/// program wants it, and for a process it's right after the last one.
pub trait InARow: Copy + Ord {
    /// The one right after it. `None` after the last that there can be.
    fn after(self) -> Option<Self>;
}

/// Cases that cross the wire as numbers. None is 0, which is what a place holds that nobody has written.
///
/// There is one list, so a case that can be sent can also be read.
macro_rules! numbered {
    ($(#[$about:meta])* $see:vis enum $name:ident { $($(#[$what:meta])* $case:ident = $number:literal,)+ }) => {
        $(#[$about])*
        #[repr(u32)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        $see enum $name { $($(#[$what])* $case = $number,)+ }
        impl $name {
            /// The case with this number. `None` if there is none.
            pub const fn numbered(number: u32) -> Option<$name> {
                match number {
                    $($number => Some($name::$case),)+
                    _ => None,
                }
            }
        }
        const _: () = $crate::builds_if($name::numbered(0).is_none(), "0 is no case");
    };
}
pub(crate) use numbered;
