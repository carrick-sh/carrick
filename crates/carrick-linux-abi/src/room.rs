//! What fallocate(2) does.
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// Of all that it can do, a tree in memory knows these three *(asked on 6.12)*. Anything else is EOPNOTSUPP there, also a flag that nobody knows *(record:
/// `keeps_room`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allocates {
    /// Room, and the file ends behind it, if it isn't longer already.
    Room,
    /// `FALLOC_FL_KEEP_SIZE`: the file stays as long as it is.
    RoomBehindTheEnd,
    /// `FALLOC_FL_PUNCH_HOLE`, which has to come with `FALLOC_FL_KEEP_SIZE`.
    AHole,
}
impl OnlyHere for Allocates {}
impl FromArg for Allocates {
    fn from_arg(raw: u64) -> Option<Allocates> {
        match low_half(raw) {
            0 => Some(Allocates::Room),
            1 => Some(Allocates::RoomBehindTheEnd),
            3 => Some(Allocates::AHole),
            _ => wrong!(AnyModeGivesRoom).then_some(Allocates::Room),
        }
    }
}
