//! What a program asks for with copy_file_range(2), sendfile(2) and splice(2), which move bytes from one open file to another.
//!
//! What Linux takes here is from `moving_arguments`, where the man pages say nothing. Its record also has which of two mistakes each call names. That
//! is for the calls to follow, and no type can say it: `splice` with no bytes looks at nothing else, not even at its flags, and the other two do.
use crate::{ByteCount, Errno, FromAnyArg, FromArg, Offset, Position, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// What splice(2) takes: `SPLICE_F_MOVE`, `SPLICE_F_NONBLOCK`, `SPLICE_F_MORE` and `SPLICE_F_GIFT`. Anything else is EINVAL.
///
/// Only one of them changes what a program sees. The others are about how the bytes go, and only ask: splice(2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpliceFlags(u32);
impl SpliceFlags {
    const NONBLOCK: u32 = 2;
    const ALL: u32 = 0xf;
    /// `SPLICE_F_NONBLOCK`: it doesn't wait for a pipe. `O_NONBLOCK` at one of the pipes says the same *(record of `filetopipe`)*.
    pub fn never_waits(self) -> bool {
        self.0 & Self::NONBLOCK != 0
    }
}
impl OnlyHere for SpliceFlags {}
impl FromArg for SpliceFlags {
    fn from_arg(raw: u64) -> Option<SpliceFlags> {
        let flags = low_half(raw);
        (flags & !Self::ALL == 0 || wrong!(SpliceTakesAnyFlag)).then_some(SpliceFlags(flags))
    }
}
/// What copy_file_range(2) takes, and that is nothing. Any flag is EINVAL. An `unsigned int`, so what is above says nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyFlags;
impl OnlyHere for CopyFlags {}
impl FromArg for CopyFlags {
    fn from_arg(raw: u64) -> Option<CopyFlags> {
        (low_half(raw) == 0 || wrong!(ACopyTakesAnyFlag)).then_some(CopyFlags)
    }
}

/// How many bytes a program wants to have moved. It's a whole register, and each call has its own way to say that it's too many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToMove(u64);
impl ToMove {
    pub fn is_nothing(self) -> bool {
        self.0 == 0
    }
    /// So many at most go with one call, and that is no mistake: it says how many have gone.
    pub fn in_one_call(self) -> ByteCount {
        ByteCount::capped(usize::try_from(self.0).unwrap_or(usize::MAX))
    }
    /// Where sendfile(2) and splice(2) begin in a file. EINVAL below 0, and if no file can have so many bytes from there on. What the file really has
    /// doesn't count.
    pub fn begins_at(self, place: Offset) -> Result<Position, Errno> {
        let from = place.as_a_place().ok_or(Errno::EINVAL)?;
        if from.behind(self.0).is_none() && !wrong!(AnyLengthIsSent) {
            return Err(Errno::EINVAL);
        }
        Ok(from)
    }
    /// Where copy_file_range(2) begins, in each of its two files. EOVERFLOW if the place behind the last byte is no number of 64 bits any more, also
    /// from below 0. Any other place below 0 is EINVAL. That no file is so long is no mistake there.
    pub fn copies_from(self, place: Offset) -> Result<Position, Errno> {
        if place.raw().checked_add(self.0).is_none() && !wrong!(ACopyIsNeverTooLong) {
            return Err(Errno::EOVERFLOW);
        }
        place.as_a_place().ok_or(Errno::EINVAL)
    }
}
impl OnlyHere for ToMove {}
impl FromAnyArg for ToMove {
    fn from_any_arg(raw: u64) -> ToMove {
        ToMove(raw)
    }
}
