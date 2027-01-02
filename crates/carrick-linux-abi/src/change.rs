//! What a program wants to change about a file: who may do what, whose it is, and its times.
use crate::{
    Device, Errno, FileKind, FromAnyArg, FromArg, Gid, Mode, PathFlags, TimeSpec, TimeVal, Uid,
    Umask, call::only_here::OnlyHere,
};
use carrick_wire::{WallTime, low_half, record, wrong};

/// Who may do what with a file, as chmod(2), open(2) and mkdir(2) get it: twelve bits. Linux looks at no other *(asked: all ones)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(u32);
impl OnlyHere for Rights {}
impl FromAnyArg for Rights {
    fn from_any_arg(raw: u64) -> Rights {
        Rights(low_half(raw) & 0o7777)
    }
}
impl Rights {
    /// All of them, for chmod(2).
    pub fn of(self, kind: FileKind) -> Mode {
        Mode(self.0).of_a(kind)
    }
    /// For a new file: those that the umask leaves.
    pub fn of_a_file(self, mask: Umask) -> Mode {
        self.of_a_new(FileKind::File, mask)
    }
    /// The same for whatever mknod(2) makes.
    pub fn of_a_new(self, kind: FileKind, mask: Umask) -> Mode {
        mask.leaves(Mode(self.0)).of_a(kind)
    }
    /// For a new folder. Its "set group ID" comes only from the folder that it's in, and "set user ID" means nothing there: mkdir(2).
    pub fn of_a_folder(self, mask: Umask) -> Mode {
        let all = if wrong!(AFolderKeepsAllBits) {
            0o7777
        } else {
            0o1777
        };
        mask.leaves(Mode(self.0 & all)).of_a(FileKind::Folder)
    }
}
impl Mode {
    /// "Set group ID". What is made in such a folder belongs to the folder's group, and a folder there has this bit too: inode(7).
    const GROUP_OF_ITS_FOLDER: u32 = 0o2000;
    pub fn gives_its_group(self) -> bool {
        self.0 & Self::GROUP_OF_ITS_FOLDER != 0
    }
    #[must_use]
    pub fn and_gives_its_group(self) -> Mode {
        Mode(self.0 | Self::GROUP_OF_ITS_FOLDER)
    }
    /// What is left after a chown(2), whoever asks for it: the file runs as its starter again. Without the right to run it for its group, the group's
    /// bit means something else, and it stays. Nothing changes for a folder.
    #[must_use]
    pub fn for_another_owner(self) -> Mode {
        if self.is_a(FileKind::Folder) || wrong!(AChownLeavesTheModeAlone) {
            return self;
        }
        let of_its_group = if self.0 & 0o010 != 0 { 0o2000 } else { 0 };
        Mode(self.0 & !(0o4000 | of_its_group))
    }
}

/// Whose a file shall be: chown(2). `None` is -1, and then it stays as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewUser(pub Option<Uid>);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewGroup(pub Option<Gid>);
impl OnlyHere for NewUser {}
impl FromAnyArg for NewUser {
    fn from_any_arg(raw: u64) -> NewUser {
        NewUser(Uid::from_arg(raw))
    }
}
impl OnlyHere for NewGroup {}
impl FromAnyArg for NewGroup {
    fn from_any_arg(raw: u64) -> NewGroup {
        NewGroup(Gid::from_arg(raw))
    }
}

/// What `fchownat`, `fchmodat2` and `utimensat` take. `fchmodat` has no flags: chmod(2), "C library/kernel differences".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeFlags(pub PathFlags);
impl OnlyHere for ChangeFlags {}
impl FromArg for ChangeFlags {
    fn from_arg(raw: u64) -> Option<ChangeFlags> {
        PathFlags::only(raw).map(ChangeFlags)
    }
}
/// What `linkat` takes. Without a flag a link at the end of the old path is meant itself, and `AT_SYMLINK_FOLLOW` asks for what it leads to. So it's the
/// other way round than in the other calls, and their flag for it is none here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkFlags(pub PathFlags);
impl LinkFlags {
    pub const NONE: LinkFlags = LinkFlags(PathFlags {
        follow: false,
        may_be_empty: false,
    });
}
impl OnlyHere for LinkFlags {}
impl FromArg for LinkFlags {
    fn from_arg(raw: u64) -> Option<LinkFlags> {
        const FOLLOW: u32 = 0x400;
        const EMPTY_PATH: u32 = 0x1000;
        let flags = low_half(raw);
        (flags & !(FOLLOW | EMPTY_PATH) == 0).then_some(LinkFlags(PathFlags {
            follow: flags & FOLLOW != 0 || wrong!(ASecondNameFollowsALink),
            may_be_empty: flags & EMPTY_PATH != 0,
        }))
    }
}
/// What `renameat2` is asked for: whether the new name may be one that is taken.
///
/// `RENAME_EXCHANGE` and `RENAME_WHITEOUT` are EINVAL, and that is what rename(2) says for a file system that can't.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MayReplace {
    Yes,
    /// `RENAME_NOREPLACE`
    No,
}
impl OnlyHere for MayReplace {}
impl FromArg for MayReplace {
    fn from_arg(raw: u64) -> Option<MayReplace> {
        match low_half(raw) {
            0 => Some(MayReplace::Yes),
            1 => Some(MayReplace::No),
            _ => None,
        }
    }
}
/// Which kind of file mknod(2) makes, and who may do what with it. Linux looks at 16 bits *(record: `makes_special`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindAndRights(u32);
impl OnlyHere for KindAndRights {}
impl FromAnyArg for KindAndRights {
    fn from_any_arg(raw: u64) -> KindAndRights {
        KindAndRights(low_half(raw) & 0o177_777)
    }
}
impl KindAndRights {
    /// Without a kind it's a file. A folder has a call of its own, and so has a link.
    pub fn kind(self) -> Result<FileKind, Errno> {
        match Mode(self.0).kind() {
            Some(FileKind::Folder) => Err(Errno::EPERM),
            Some(FileKind::Link) => Err(Errno::EINVAL),
            Some(kind) => Ok(kind),
            None if self.0 & !0o7777 == 0 => Ok(FileKind::File),
            None => Err(Errno::EINVAL),
        }
    }
    /// Those that the umask leaves.
    pub fn rights(self) -> Rights {
        Rights(self.0 & 0o7777)
    }
}
/// Which device mknod(2) makes. It's a number of 32 bits there, with room for all that makedev(3) puts together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewDevice(pub Device);
impl OnlyHere for NewDevice {}
impl FromAnyArg for NewDevice {
    fn from_any_arg(raw: u64) -> NewDevice {
        NewDevice(Device(low_half(raw).into()))
    }
}
/// What `unlinkat` takes away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removes {
    /// Anything but a folder.
    AFile,
    /// `AT_REMOVEDIR`: an empty folder, and nothing else.
    AFolder,
}
impl OnlyHere for Removes {}
impl FromArg for Removes {
    fn from_arg(raw: u64) -> Option<Removes> {
        match low_half(raw) {
            0 => Some(Removes::AFile),
            0x200 => Some(Removes::AFolder),
            _ => None,
        }
    }
}

/// What one of a file's times shall be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewTime {
    /// `UTIME_OMIT`
    Same,
    /// `UTIME_NOW`, and no times at all.
    Now,
    To(WallTime),
}
impl NewTime {
    pub fn at(self, now: WallTime) -> Option<WallTime> {
        match self {
            NewTime::Same => None,
            NewTime::Now => Some(now),
            NewTime::To(at) => Some(at),
        }
    }
}
/// When a file was last read, and last written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewTimesOf {
    pub read: NewTime,
    pub written: NewTime,
}
impl NewTimesOf {
    pub const NOW: NewTimesOf = NewTimesOf {
        read: NewTime::Now,
        written: NewTime::Now,
    };
    /// Then Linux looks at nothing else, not even at the path.
    pub fn changes_nothing(self) -> bool {
        self.read == NewTime::Same && self.written == NewTime::Same
    }
}
record! {
    /// What `utimensat` gets.
    pub struct TwoTimes {
        read: TimeSpec,
        written: TimeSpec,
    }
    /// What `utimes` and `futimesat` get.
    pub struct TwoTimeVals {
        read: TimeVal,
        written: TimeVal,
    }
    /// What `utime` gets: whole seconds.
    ///
    /// Bare: `read` and `written` are signed in C, and only a program reads them.
    pub struct TwoSeconds {
        read: u64,
        written: u64,
    }
}
impl TwoTimes {
    /// `None` if there's a whole second in the nanoseconds, and they aren't one of the two words either.
    pub fn new_times(self) -> Option<NewTimesOf> {
        Some(NewTimesOf {
            read: self.read.new_time()?,
            written: self.written.new_time()?,
        })
    }
}
impl TwoTimeVals {
    /// `None` if there's a whole second in the microseconds. There are no words here.
    pub fn new_times(self) -> Option<NewTimesOf> {
        let time = |TimeVal { secs, micros }| {
            let nanos = u32::try_from(micros)
                .ok()
                .filter(|micros| *micros < 1_000_000)?;
            Some(NewTime::To(since_1970(secs, nanos.saturating_mul(1_000))))
        };
        Some(NewTimesOf {
            read: time(self.read)?,
            written: time(self.written)?,
        })
    }
}
impl TwoSeconds {
    pub fn new_times(self) -> NewTimesOf {
        let [read, written] =
            [self.read, self.written].map(|secs| NewTime::To(since_1970(secs, 0)));
        NewTimesOf { read, written }
    }
}
impl TimeSpec {
    fn new_time(self) -> Option<NewTime> {
        const UTIME_NOW: u64 = 0x3fff_ffff;
        const UTIME_OMIT: u64 = 0x3fff_fffe;
        Some(match self.nanos {
            UTIME_NOW => NewTime::Now,
            UTIME_OMIT => NewTime::Same,
            nanos => {
                let nanos = u32::try_from(nanos).ok()?;
                let good = nanos < 1_000_000_000 || wrong!(AFilesTimeHasASecondOfNanoseconds);
                good.then(|| NewTime::To(since_1970(self.secs, nanos)))?
            }
        })
    }
}
/// A [`WallTime`] reaches 292 years in both directions, and what is further away becomes the last one there.
///
/// Bare: seconds as a program writes them, which are signed, and nanoseconds.
fn since_1970(secs: u64, nanos: u32) -> WallTime {
    let all = secs.cast_signed().saturating_mul(1_000_000_000);
    WallTime(all.saturating_add(nanos.into()))
}
