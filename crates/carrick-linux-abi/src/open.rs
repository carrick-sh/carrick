//! What open(2) is asked for, and where a path, a read and a seek begin.
use crate::{Access, Cpu, Fd, FromAnyArg, FromArg, OpenFlag, OpenFlags, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// `open`'s flags, once they make sense together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// `O_PATH`: only a place in the tree. Of the other flags, only these two mean anything then, and `O_CLOEXEC`.
    Place { folder: bool, follow: bool },
    File {
        access: Access,
        make: Option<Make>,
        /// `O_TRUNC`
        truncate: bool,
        /// `O_DIRECTORY`: it has to be a folder.
        folder: bool,
        /// Not with `O_NOFOLLOW`, and not with `O_CREAT` and `O_EXCL`.
        follow: bool,
    },
    /// `O_TMPFILE`: a new file without a name, in that folder.
    Nameless { follow: bool },
}
/// `O_CREAT`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Make {
    IfMissing,
    /// `O_EXCL`: nothing may be there.
    New,
}
impl How {
    /// `None` is EINVAL. Bits that nobody knows mean nothing.
    ///
    /// `O_CREAT` with `O_DIRECTORY` is one that open(2) doesn't name. `O_TMPFILE` has the bit of `O_DIRECTORY` in it, so that an
    /// old Linux, which doesn't know the other one, finds a folder and refuses to write to it.
    pub fn of<C: Cpu>(flags: OpenFlags<C>) -> Option<How> {
        let has = |flag| flags.has(flag);
        let folder = has(OpenFlag::DIRECTORY);
        let follow = !has(OpenFlag::NOFOLLOW) || wrong!(NoFollowFollows);
        if has(OpenFlag::PATH) {
            return Some(How::Place { folder, follow });
        }
        let make = match (has(OpenFlag::CREAT), has(OpenFlag::EXCL)) {
            (false, _) => None,
            (true, false) => Some(Make::IfMissing),
            (true, true) => Some(Make::New),
        };
        if make.is_some() && folder {
            return None;
        }
        let access = flags.access();
        if has(OpenFlag::NAMELESS) {
            let writes = access != Access::Read;
            return (folder && writes).then_some(How::Nameless { follow });
        }
        Some(How::File {
            access,
            make,
            truncate: has(OpenFlag::TRUNC),
            folder,
            follow: follow && (make != Some(Make::New) || wrong!(ALinkToNothingIsNew)),
        })
    }
}

/// Where a path begins that has no `/` in front: the first argument of openat(2), and of all other calls that end with `at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelativeTo {
    /// `AT_FDCWD`, and every call that takes no folder
    WorkingFolder,
    Descriptor(Fd),
    /// A number that is no descriptor. That is a mistake only for a path that asks for it.
    Nothing,
}
impl OnlyHere for RelativeTo {}
impl FromAnyArg for RelativeTo {
    fn from_any_arg(raw: u64) -> RelativeTo {
        const AT_FDCWD: i32 = -100;
        if low_half(raw) == AT_FDCWD.cast_unsigned() {
            return RelativeTo::WorkingFolder;
        }
        Fd::new(raw).map_or(RelativeTo::Nothing, RelativeTo::Descriptor)
    }
}

/// A place in a file, in bytes from its beginning: 0 to 2^63 - 1. It may be behind the end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position(u64);
impl Position {
    pub const START: Position = Position(0);
    /// No file is longer.
    pub const LAST: u64 = i64::MAX as u64;
    /// `None` if no file reaches that far.
    ///
    /// Bare: a count of bytes, and this makes the type of it.
    pub fn new(at: u64) -> Option<Position> {
        (at <= Position::LAST).then_some(Position(at))
    }
    /// Bare: a count of bytes.
    pub fn get(self) -> u64 {
        self.0
    }
    /// So many bytes further on, or back. `None` below 0, and behind the last place that there is.
    pub fn moved(self, by: Offset) -> Option<Position> {
        self.0.checked_add_signed(by.0).and_then(Position::new)
    }
    /// The place behind so many bytes. `None` as with [`moved`](Position::moved).
    ///
    /// Bare: a count of bytes.
    pub fn behind(self, bytes: u64) -> Option<Position> {
        self.0.checked_add(bytes).and_then(Position::new)
    }
}
carrick_wire::record! {
    /// A place, or a way from one, as lseek(2) and pread(2) take it. It may be below 0. sendfile(2) and its like have it in the program's memory.
    pub struct Offset(i64);
}
impl From<Position> for Offset {
    fn from(at: Position) -> Offset {
        // No position has the upper bit.
        Offset(at.0.cast_signed())
    }
}
impl Offset {
    /// Counted from the beginning. `None` below 0.
    pub fn as_a_place(self) -> Option<Position> {
        Position::START.moved(self)
    }
    /// As it stands in a register, where a place below 0 is a large number.
    ///
    /// Bare: a register.
    pub(crate) fn raw(self) -> u64 {
        self.0.cast_unsigned()
    }
}
impl OnlyHere for Offset {}
impl FromAnyArg for Offset {
    fn from_any_arg(raw: u64) -> Offset {
        Offset(raw.cast_signed())
    }
}
/// What lseek(2) counts from. Any other number is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whence {
    /// `SEEK_SET`
    Start,
    /// `SEEK_CUR`
    Here,
    /// `SEEK_END`
    End,
    /// `SEEK_DATA`: the next byte that is no hole, from there on.
    Data,
    /// `SEEK_HOLE`: the next one that is. A file's end counts as one.
    Hole,
}
impl OnlyHere for Whence {}
impl FromArg for Whence {
    fn from_arg(raw: u64) -> Option<Whence> {
        Some(match low_half(raw) {
            0 => Whence::Start,
            1 => Whence::Here,
            2 => Whence::End,
            3 => Whence::Data,
            4 => Whence::Hole,
            _ => return None,
        })
    }
}
