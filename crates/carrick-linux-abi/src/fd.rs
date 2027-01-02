//! Linux file descriptors, checked once at the syscall door, and how a file is open.
use crate::{Answer, Cpu, FromAnyArg, FromArg, X86_64, call::only_here::OnlyHere};
use carrick_arch::{PAGE, Pages};
use carrick_wire::{InARow, check, low_half, record, wrong};
use core::marker::PhantomData;

/// A non-negative Linux file descriptor.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fd(u32);

impl Fd {
    pub const STDIN: Fd = Fd(0);
    pub const STDOUT: Fd = Fd(1);
    pub const STDERR: Fd = Fd(2);
    /// No limit lets a process have one as high.
    pub const LAST: Fd = Fd(i32::MAX as u32);

    /// Converts a raw syscall argument into an [`Fd`].
    ///
    /// Linux reads the low 32 bits as a signed C `int`; negative values return `None`.
    ///
    /// Bare: a register, and this makes the type of it.
    pub const fn new(raw: u64) -> Option<Fd> {
        let low = (raw & 0xffff_ffff) as u32;
        if low > i32::MAX as u32 {
            return None;
        }
        Some(Fd(low))
    }

    /// Bare: the descriptor's number.
    pub const fn get(self) -> u32 {
        self.0
    }
}
impl InARow for Fd {
    fn after(self) -> Option<Fd> {
        Fd::new(u64::from(self.0).saturating_add(1))
    }
}
impl OnlyHere for Fd {}
impl FromArg for Fd {
    fn from_arg(raw: u64) -> Option<Fd> {
        Fd::new(raw)
    }
}

/// Two descriptors and all between them, open or not: close_range(2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdRange {
    pub first: Fd,
    pub last: Fd,
}
impl FdRange {
    /// Linux reads both as an `unsigned int`, so a program can say "and all above" with `~0U`. `None` if the first one is
    /// behind the last. That is EINVAL.
    ///
    /// Bare: two registers, and this makes the type of them.
    pub fn new(first: u64, last: u64) -> Option<FdRange> {
        let (first, last) = (low_half(first), low_half(last));
        let fd = |n: u32| Fd(n.min(Fd::LAST.0));
        let (some, first, last) = (first <= last, fd(first), fd(last));
        (some || wrong!(NothingIsARange)).then_some(FdRange { first, last })
    }
}

record! {
    /// A descriptor in a program's memory. A program may have written any number there.
    pub struct FdWord(u32);
}
impl FdWord {
    /// `None` if it's negative. poll(2) leaves such an entry out.
    pub fn fd(self) -> Option<Fd> {
        Fd::new(self.0.into())
    }
}
impl From<Fd> for FdWord {
    fn from(fd: Fd) -> FdWord {
        FdWord(fd.0)
    }
}

/// Whether a descriptor is closed when its process starts another program: `F_GETFD` and `F_SETFD` in fcntl(2). It's the
/// one flag of a descriptor, and `FD_CLOEXEC` is 1. Linux forgets the other bits.
///
/// It isn't among the [`OpenFlags`] that `F_GETFL` shows, because those belong to the open file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseOnExec(pub bool);
impl OnlyHere for CloseOnExec {}
impl FromAnyArg for CloseOnExec {
    fn from_any_arg(raw: u64) -> CloseOnExec {
        CloseOnExec(raw & 1 != 0)
    }
}
impl From<CloseOnExec> for Answer {
    fn from(CloseOnExec(closes): CloseOnExec) -> Answer {
        Answer::number(closes.into())
    }
}

/// Whether a file is open for reading, for writing, or for both: open(2), "File access mode". Linux keeps it in the
/// lowest two bits of [`OpenFlags`], as a number and not as two flags: `O_RDONLY` is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// `O_RDONLY`, 0
    Read,
    /// `O_WRONLY`, 1
    Write,
    /// `O_RDWR`, 2
    Both,
    /// 3 has no name. Linux wants the right to do both before it opens the file, and then allows neither: open(2),
    /// "Notes".
    Neither,
}
impl Access {
    /// If not, read(2) answers EBADF.
    pub const fn reads(self) -> bool {
        matches!(self, Access::Read | Access::Both)
    }
    /// If not, write(2) answers EBADF.
    pub const fn writes(self) -> bool {
        matches!(self, Access::Write | Access::Both)
    }
}

/// One of the flags in [`OpenFlags`], which is one bit. It has the number of the program's own CPU, because two of them
/// aren't the same on both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFlag<C: Cpu>(u32, PhantomData<C>);
impl<C: Cpu> OpenFlag<C> {
    pub const APPEND: Self = Self::bit(0o2000);
    pub const NONBLOCK: Self = Self::bit(0o4000);
    /// For a pipe: each write is a packet.
    pub const DIRECT: Self = Self::bit(C::O_DIRECT);
    /// Linux sets it whenever a 64-bit program opens a file, and `F_GETFL` shows it. A pipe hasn't got it.
    pub const LARGEFILE: Self = Self::bit(C::O_LARGEFILE);
    /// Signals when the file is ready.
    pub const ASYNC: Self = Self::bit(0o20000);
    pub const NOATIME: Self = Self::bit(0o1000000);
    pub const CLOEXEC: Self = Self::bit(0o2000000);
    /// It has to be a folder.
    pub const DIRECTORY: Self = Self::bit(C::O_DIRECTORY);
    /// A link at the end is a mistake.
    pub const NOFOLLOW: Self = Self::bit(C::O_NOFOLLOW);
    pub const CREAT: Self = Self::bit(0o100);
    pub const EXCL: Self = Self::bit(0o200);
    pub const TRUNC: Self = Self::bit(0o1000);
    /// Only a place in the tree.
    pub const PATH: Self = Self::bit(0o10000000);
    /// `O_TMPFILE` is this one and [`DIRECTORY`](Self::DIRECTORY).
    pub const NAMELESS: Self = Self::bit(0o20000000);
    /// `O_DSYNC`. `O_SYNC` is this one and [`FILE_SYNC`](Self::FILE_SYNC).
    pub const DATA_SYNC: Self = Self::bit(0o10000);
    pub const FILE_SYNC: Self = Self::bit(0o4000000);

    /// Builds with exactly one bit, and outside the [`Access`]. Whether a flag of no bits is set, or one of several, has
    /// no single answer.
    ///
    /// Bare: the flag's one bit, and this makes the type of it.
    const fn bit(bit: u32) -> Self {
        check(bit.is_power_of_two() && bit > 3, "a flag is one bit");
        OpenFlag(bit, PhantomData)
    }
}

/// How a file is open: open(2), pipe2(2), dup3(2), and `F_GETFL` and `F_SETFL` in fcntl(2). It's an [`Access`] and any
/// number of [`OpenFlag`]s.
///
/// The access is none of the flags, so nobody can ask for it as if it were:
/// ```compile_fail,E0308
/// use carrick_linux_abi::*;
/// fn can_read(how: OpenFlags<X86_64>) -> bool { how.has(OpenFlags::new(Access::Read)) }
/// ```
/// ```compile_fail,E0599
/// use carrick_linux_abi::*;
/// fn can_read(how: OpenFlags<X86_64>) -> bool { how.has(OpenFlag::RDONLY) }
/// ```
/// ```
/// use carrick_linux_abi::*;
/// fn can_read(how: OpenFlags<X86_64>) -> bool { how.access().reads() }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFlags<C: Cpu>(u32, PhantomData<C>);
impl<C: Cpu> OpenFlags<C> {
    /// Without any flag.
    pub const fn new(access: Access) -> Self {
        let access = match access {
            Access::Read => 0,
            Access::Write => 1,
            Access::Both => 2,
            Access::Neither => 3,
        };
        OpenFlags(access, PhantomData)
    }
    pub fn access(self) -> Access {
        match self.0 & 3 {
            0 => Access::Read,
            1 => Access::Write,
            3 if !wrong!(ThreeIsReadAndWrite) => Access::Neither,
            _ => Access::Both,
        }
    }
    pub const fn has(self, flag: OpenFlag<C>) -> bool {
        self.0 & flag.0 != 0
    }
    #[must_use]
    pub const fn with(self, flag: OpenFlag<C>) -> Self {
        OpenFlags(self.0 | flag.0, PhantomData)
    }
    #[must_use]
    pub fn without(self, flag: OpenFlag<C>) -> Self {
        if wrong!(AFlagStaysSet) {
            return self;
        }
        OpenFlags(self.0 & !flag.0, PhantomData)
    }
    /// Whether nothing else is there: no other bit, and no access. pipe2(2) and dup3(2) answer EINVAL if there is.
    pub fn is_only(self, known: &[OpenFlag<C>]) -> bool {
        let known = known.iter().fold(0, |all, flag| all | flag.0);
        self.0 & !known == 0
    }
}
impl<C: Cpu> OnlyHere for OpenFlags<C> {}
impl<C: Cpu> FromAnyArg for OpenFlags<C> {
    /// Any bits of the low half. Which ones it takes is for each call to say.
    fn from_any_arg(raw: u64) -> Self {
        let bits = low_half(raw);
        let kept = if wrong!(HalfOfTheOpenFlags) {
            0xffff
        } else {
            u32::MAX
        };
        OpenFlags(bits & kept, PhantomData)
    }
}

/// What pipe2(2) takes: `O_NONBLOCK`, `O_DIRECT` and `O_CLOEXEC`. Anything else is EINVAL, so this has to be read with an
/// error, and nobody can forget that.
///
/// Linux knows `O_EXCL` there too, for `watch_queue(7)`. We don't.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipeFlags<C: Cpu>(OpenFlags<C>);
impl<C: Cpu> PipeFlags<C> {
    /// Without an access, because each end has its own.
    pub const fn flags(self) -> OpenFlags<C> {
        self.0
    }
}
impl<C: Cpu> OnlyHere for PipeFlags<C> {}
impl<C: Cpu> FromArg for PipeFlags<C> {
    fn from_arg(raw: u64) -> Option<Self> {
        let flags = OpenFlags::from_any_arg(raw);
        let known = [OpenFlag::NONBLOCK, OpenFlag::DIRECT, OpenFlag::CLOEXEC];
        (flags.is_only(&known) || wrong!(PipeTakesAnyFlag)).then_some(PipeFlags(flags))
    }
}
/// What dup3(2) takes: `O_CLOEXEC`, which has the same number on both CPUs. Anything else is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dup3Flags(CloseOnExec);
impl Dup3Flags {
    pub const fn closes(self) -> CloseOnExec {
        self.0
    }
}
impl OnlyHere for Dup3Flags {}
impl FromArg for Dup3Flags {
    fn from_arg(raw: u64) -> Option<Self> {
        let flags = OpenFlags::<X86_64>::from_any_arg(raw);
        let known = flags.is_only(&[OpenFlag::CLOEXEC]) || wrong!(Dup3TakesAnyFlag);
        known.then_some(Dup3Flags(CloseOnExec(flags.has(OpenFlag::CLOEXEC))))
    }
}
/// What close_range(2) takes. Any other flag is EINVAL.
///
/// `CLOSE_RANGE_UNSHARE` isn't in here, because it changes nothing: no thread shares its table with another process yet.
/// Whoever brings `CLONE_FILES` has to ask for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseRangeFlags {
    /// `CLOSE_RANGE_CLOEXEC`: they stay open until the process starts another program.
    pub only_on_exec: bool,
}
impl OnlyHere for CloseRangeFlags {}
impl FromArg for CloseRangeFlags {
    fn from_arg(raw: u64) -> Option<Self> {
        const UNSHARE: u32 = 2;
        const CLOEXEC: u32 = 4;
        let flags = low_half(raw);
        (flags & !(UNSHARE | CLOEXEC) == 0).then_some(CloseRangeFlags {
            only_on_exec: flags & CLOEXEC != 0,
        })
    }
}

/// What sync_file_range(2) takes: `SYNC_FILE_RANGE_WAIT_BEFORE` (1), `SYNC_FILE_RANGE_WRITE` (2),
/// and `SYNC_FILE_RANGE_WAIT_AFTER` (4). Anything else in the low 32 bits is EINVAL; the upper
/// 32 bits are ignored *(record: `pieces_at`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncFileRangeFlags(u32);
impl SyncFileRangeFlags {
    const ALL: u32 = 1 | 2 | 4;
}
impl OnlyHere for SyncFileRangeFlags {}
impl FromArg for SyncFileRangeFlags {
    fn from_arg(raw: u64) -> Option<Self> {
        let flags = low_half(raw);
        (flags & !Self::ALL == 0).then_some(SyncFileRangeFlags(flags))
    }
}

/// What fcntl(2) can be asked. Any other number is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileCommand {
    /// `F_DUPFD`, and `F_DUPFD_CLOEXEC`
    Dup(CloseOnExec),
    /// `F_GETFD`
    CloseOnExec,
    /// `F_SETFD`
    SetCloseOnExec,
    /// `F_GETFL`
    Flags,
    /// `F_SETFL`
    SetFlags,
    /// `F_GETPIPE_SZ`
    PipeSize,
    /// `F_SETPIPE_SZ`
    SetPipeSize,
    /// `F_GETLK`, `F_SETLK`, `F_SETLKW`, and the same three with `F_OFD_`. They belong to
    /// [`FileLocks`](crate::Feature::FileLocks). We don't have them yet.
    Lock,
    /// Linux knows it, and we don't yet: leases, whom to signal, and more.
    Another,
}
impl OnlyHere for FileCommand {}
impl FromArg for FileCommand {
    fn from_arg(raw: u64) -> Option<Self> {
        Some(match low_half(raw) {
            0 => FileCommand::Dup(CloseOnExec(false)),
            1030 => FileCommand::Dup(CloseOnExec(true)),
            1 => FileCommand::CloseOnExec,
            2 => FileCommand::SetCloseOnExec,
            3 => FileCommand::Flags,
            4 => FileCommand::SetFlags,
            5..=7 | 36..=38 => FileCommand::Lock,
            1031 => FileCommand::SetPipeSize,
            1032 => FileCommand::PipeSize,
            8..=11 | 15..=17 | 1024..=1030 | 1033..=1040 => FileCommand::Another,
            _ => return None,
        })
    }
}
/// How many bytes a pipe holds: a page, or two, or four, and so on. fcntl(2) and pipe(7) have the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PipeSize(u32);
impl PipeSize {
    const LEAST: PipeSize = PipeSize(1 << 12);
    /// Every new pipe's.
    pub const FIRST: PipeSize = PipeSize(1 << 16);
    /// `/proc/sys/fs/pipe-max-size`: more is for the privileged only.
    pub const MOST: PipeSize = PipeSize(1 << 20);
    /// Bare: a count of pages.
    pub const fn pages(self) -> usize {
        self.0 as usize / PAGE
    }
    /// The size of a pipe with room for so many pages. `None` if no program could ask for that.
    pub fn of(room: Pages) -> Option<PipeSize> {
        let size = u32::try_from(room.bytes()).ok()?;
        (size.is_power_of_two() && size <= Self::MOST.0).then_some(PipeSize(size))
    }
}
const _: () = check(PipeSize::LEAST.pages() == 1, "the least is a page");
impl OnlyHere for PipeSize {}
/// Rounded up, and at least a page. Linux 7.0 (x86-64) says EINVAL from 2^31 + 1 on, and doesn't look at the upper half.
impl FromArg for PipeSize {
    fn from_arg(raw: u64) -> Option<Self> {
        let asked = low_half(raw).max(Self::LEAST.0);
        Some(PipeSize(asked.checked_next_power_of_two()?))
    }
}
impl From<PipeSize> for Answer {
    fn from(size: PipeSize) -> Answer {
        Answer::number(size.0)
    }
}
/// `F_GETFL`.
impl<C: Cpu> From<OpenFlags<C>> for Answer {
    fn from(flags: OpenFlags<C>) -> Answer {
        Answer::number(flags.0)
    }
}
