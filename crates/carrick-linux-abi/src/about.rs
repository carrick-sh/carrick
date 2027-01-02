//! What a program can ask of a file beside its bytes: flags of the calls that end with `at`, access(2), ioctl(2) and
//! posix_fadvise(2).
use crate::{CloseOnExec, FileKind, FromArg, Mode, call::only_here::OnlyHere};
use carrick_wire::{low_half, record, wrong};

/// What the flags of such a call say about its path. Each call knows others, and a flag that it doesn't know is EINVAL.
///
/// Linux 6.12 always says so. 7.0 doesn't look at such a flag if `newfstatat` or `statx` is asked about a descriptor, with an empty path
/// or none and `AT_EMPTY_PATH`. We do as 6.12 until #4936 decides for all calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathFlags {
    /// Not with `AT_SYMLINK_NOFOLLOW`: a link at the end is meant itself.
    pub follow: bool,
    /// `AT_EMPTY_PATH`: an empty path is the descriptor itself.
    pub may_be_empty: bool,
}
impl PathFlags {
    /// Without any flag.
    pub const NONE: PathFlags = PathFlags {
        follow: true,
        may_be_empty: false,
    };
    const NOFOLLOW: u32 = 0x100;
    const EMPTY_PATH: u32 = 0x1000;
    /// Both together, because that is how statx(2) reads them: `AT_STATX_FORCE_SYNC` and `AT_STATX_DONT_SYNC`.
    const SYNC: u32 = 0x6000;
    /// For a call that knows no other flags.
    ///
    /// Bare: a register, and this makes the type of it.
    pub(crate) fn only(raw: u64) -> Option<PathFlags> {
        PathFlags::of(raw, 0)
    }
    /// Bare: a register, and this makes the type of it. And the flags that this call knows beside the two.
    fn of(raw: u64, more: u32) -> Option<PathFlags> {
        let flags = low_half(raw);
        let known = Self::NOFOLLOW | Self::EMPTY_PATH | more;
        let may_be_empty = flags & Self::EMPTY_PATH != 0;
        let nobody_looks = may_be_empty && wrong!(AnEmptyPathTakesAnyFlag);
        (flags & !known == 0 || nobody_looks).then_some(PathFlags {
            follow: flags & Self::NOFOLLOW == 0 || wrong!(ALinkIsItsTarget),
            may_be_empty,
        })
    }
}
/// There is nothing to mount by itself, so it changes nothing.
const NO_AUTOMOUNT: u32 = 0x800;

/// What `newfstatat` takes: fstatat(2). Linux knows the two that are about a server there too, and takes both together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatFlags(pub PathFlags);
impl OnlyHere for StatFlags {}
impl FromArg for StatFlags {
    fn from_arg(raw: u64) -> Option<StatFlags> {
        PathFlags::of(raw, NO_AUTOMOUNT | PathFlags::SYNC).map(StatFlags)
    }
}
/// What statx(2) takes. To ask a server in any case and never to ask it, at the same time, is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatxFlags(pub PathFlags);
impl OnlyHere for StatxFlags {}
impl FromArg for StatxFlags {
    fn from_arg(raw: u64) -> Option<StatxFlags> {
        if low_half(raw) & PathFlags::SYNC == PathFlags::SYNC {
            return None;
        }
        PathFlags::of(raw, NO_AUTOMOUNT | PathFlags::SYNC).map(StatxFlags)
    }
}
/// What `faccessat2` takes. `AT_EACCESS` asks for the user as whom the program acts, and here that is always the one who has
/// started it. `faccessat` has no flags: access(2), "C library/kernel differences".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessFlags(pub PathFlags);
impl OnlyHere for AccessFlags {}
impl FromArg for AccessFlags {
    fn from_arg(raw: u64) -> Option<AccessFlags> {
        const EACCESS: u32 = 0x200;
        PathFlags::of(raw, EACCESS).map(AccessFlags)
    }
}

/// What somebody may do with a file, or wants to. To go through a folder is `run`. For access(2) it's `R_OK`, `W_OK` and
/// `X_OK`, and nothing at all is `F_OK`: whether something is there. Any other bit is EINVAL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    pub read: bool,
    pub write: bool,
    pub run: bool,
}
impl Wanted {
    pub const RUN: Wanted = Wanted {
        read: false,
        write: false,
        run: true,
    };
}
impl OnlyHere for Wanted {}
impl FromArg for Wanted {
    fn from_arg(raw: u64) -> Option<Wanted> {
        let mode = low_half(raw);
        (mode < 8).then_some(Wanted {
            read: mode & 4 != 0,
            write: mode & 2 != 0,
            run: mode & 1 != 0,
        })
    }
}

impl Mode {
    /// Is it of this kind?
    pub const fn is_a(self, kind: FileKind) -> bool {
        self.of_a(kind).0 == self.0
    }
}

/// What ioctl(2) is asked of a file, a folder, a pipe or the null device. Whatever Linux doesn't know there is ENOTTY, "not a
/// terminal", and so is everything that only a terminal understands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// `FIOCLEX` and `FIONCLEX`: the same as `F_SETFD` in fcntl(2).
    CloseOnExec(CloseOnExec),
    /// `FIONBIO`: `O_NONBLOCK` is set or not. A [`ControlNumber`] says which.
    Nonblocking,
    /// `FIOASYNC`: `O_ASYNC` is set or not, as for [`Control::Nonblocking`].
    Signals,
    /// `FIONREAD`: how many bytes there are to read.
    Ready,
    /// `FICLONE`: ioctl_ficlone(2). The file shall have another one's blocks, and not a copy of them.
    SharesBlocks,
    /// Linux knows it for some of these, and we don't yet: what blocks a file is made of, its attributes, whether two share them already,
    /// which file system it is on.
    Another,
}
impl OnlyHere for Control {}
impl FromArg for Control {
    fn from_arg(raw: u64) -> Option<Control> {
        Some(match low_half(raw) {
            0x5451 => Control::CloseOnExec(CloseOnExec(true)),
            0x5450 => Control::CloseOnExec(CloseOnExec(false)),
            0x5421 => Control::Nonblocking,
            0x5452 => Control::Signals,
            0x541b => Control::Ready,
            0x4004_9409 => Control::SharesBlocks,
            // FIBMAP, FIGETBSZ, FIOQSIZE
            1 | 2 | 0x5460
            // FS_IOC_GETFLAGS, FS_IOC_SETFLAGS: ioctl_iflags(2)
            | 0x8008_6601 | 0x4008_6602
            // FS_IOC_FSGETXATTR, FS_IOC_FSSETXATTR
            | 0x801c_581f | 0x401c_5820
            // FS_IOC_FIEMAP: ioctl_fiemap(2)
            | 0xc020_660b
            // FICLONERANGE: ioctl_ficlone(2), and FIDEDUPERANGE: ioctl_fideduperange(2)
            | 0x4020_940d | 0xc018_9436
            // FIFREEZE, FITHAW, FITRIM
            | 0xc004_5877 | 0xc004_5878 | 0xc018_5879
            // FS_IOC_GETFSUUID
            | 0x8011_1500
            // FS_IOC_RESVSP, FS_IOC_UNRESVSP, the two again with 64, and FS_IOC_ZERO_RANGE: fallocate(2) by older names
            | 0x4030_5828 | 0x4030_5829 | 0x4030_582a | 0x4030_582b | 0x4030_5839 => Control::Another,
            _ => return None,
        })
    }
}
record! {
    /// The C `int` that ioctl(2) reads or writes for some of its questions.
    pub struct ControlNumber(u32);
}
impl ControlNumber {
    /// Only the low half fits. Behind a file's end it's negative, and so says Linux.
    ///
    /// Bare: a count of bytes, as a program sees it.
    pub fn new(count: i64) -> ControlNumber {
        ControlNumber(low_half(count.cast_unsigned()))
    }
    /// Whether it says yes. Any number but 0 does.
    pub fn is_on(self) -> bool {
        self.0 != 0
    }
}

/// How a program is going to read a file: posix_fadvise(2). We take it, and it changes nothing, so nobody can ask what it was.
/// Any other number is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileAdvice(());
impl OnlyHere for FileAdvice {}
impl FromArg for FileAdvice {
    fn from_arg(raw: u64) -> Option<FileAdvice> {
        (low_half(raw) < 6 || wrong!(AnyAdviceIsGood)).then_some(FileAdvice(()))
    }
}
