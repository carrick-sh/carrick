//! What an image says about a file that only Linux understands.
use crate::{Device, Gid, Mode, Uid};
use carrick_wire::{image::OwnerBytes, laid_out, record, wrong};
use core::mem::offset_of;

record! {
    /// The owner's bytes of a node in a packed image. The host writes them, and the kernel shows them to `stat`.
    pub struct Owner {
        /// If the file is a device itself, which one. Its mode says which of the two kinds.
        pub is: Device,
        pub user: Uid,
        pub group: Gid,
        /// With the kind of the file, as `stat` shows it.
        pub mode: Mode,
        /// Always 0.
        _spare: u32,
    }
}
impl Owner {
    pub const fn new(is: Device, user: Uid, group: Gid, mode: Mode) -> Owner {
        Owner {
            is,
            user,
            group,
            mode,
            _spare: 0,
        }
    }
}
const _: () = {
    laid_out(size_of::<Owner>() == size_of::<OwnerBytes>());
    laid_out(offset_of!(Owner, is) == 0 && offset_of!(Owner, user) == 8);
    laid_out(offset_of!(Owner, group) == 12 && offset_of!(Owner, mode) == 16);
};

/// What a file is, as the numbers that inode(7) has for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// A named pipe.
    Pipe = 0o010_000,
    /// Such as a terminal.
    Characters = 0o020_000,
    Folder = 0o040_000,
    /// Such as a disk.
    Blocks = 0o060_000,
    File = 0o100_000,
    Link = 0o120_000,
    /// The name of a socket in a folder.
    Socket = 0o140_000,
}
impl FileKind {
    const ALL: [FileKind; 7] = [
        FileKind::Pipe,
        FileKind::Characters,
        FileKind::Folder,
        FileKind::Blocks,
        FileKind::File,
        FileKind::Link,
        FileKind::Socket,
    ];
    /// `d_type` in getdents64(2): the four bits of a mode that say its kind, by themselves.
    ///
    /// Bare: a number in a record.
    pub(crate) const fn in_a_list(self) -> u8 {
        match self {
            FileKind::Pipe => 1,
            FileKind::Characters => 2,
            FileKind::Folder => 4,
            FileKind::Blocks => 6,
            FileKind::File => 8,
            FileKind::Link => 10,
            FileKind::Socket => 12,
        }
    }
}
impl Mode {
    /// `None` if there is no such kind, or if it has more than the 16 bits of a mode.
    pub fn kind(self) -> Option<FileKind> {
        let mode = if wrong!(AModeHasMoreBits) {
            Mode(self.0 & 0o177_777)
        } else {
            self
        };
        FileKind::ALL.into_iter().find(|kind| mode.is_a(*kind))
    }
    /// Who may do what is as it was: twelve bits. Whatever kind the mode had before, it has this one now.
    #[must_use]
    pub const fn of_a(self, kind: FileKind) -> Mode {
        Mode(self.0 & 0o7777 | kind as u32)
    }
    /// May anybody run the file?
    pub fn lets_somebody_run(self) -> bool {
        let rights = if wrong!(OnlyItsOwnerRunsIt) {
            0o100
        } else {
            0o111
        };
        self.0 & rights != 0
    }
}
