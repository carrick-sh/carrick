//! What a program and the kernel hand each other in the program's memory.
//!
//! A program may have written anything into a record that it passes. So its fields are types that any bits are a
//! value of, and a call makes something else of them.
use crate::{
    Answer, Cpu, FdWord, FromAnyArg, FromArg, Pid, Signal, SignalSet, Status,
    call::only_here::OnlyHere,
};
use carrick_arch::UserVa;
use carrick_wire::{Record, Writer, check, low_half, record, wrong};
use core::{ffi::CStr, mem::offset_of, time::Duration};

/// Records in which each bit says something, and a type of its own for one bit. Whoever asks for a flag asks for one, so
/// there are no two ways to read the answer. And [`NONE`](PollEvents::NONE) is no flag: whether it's set has no answer.
macro_rules! flags {
    ($($(#[$about:meta])* pub struct $set:ident($bits:ty) of $one:ident {
        $($(#[$what:meta])* $flag:ident = $value:literal,)+
    })+) => {$(
        record! { $(#[$about])* pub struct $set($bits); }
        #[doc = concat!("One bit of a [`", stringify!($set), "`].")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $one($bits);
        impl $one {
            $($(#[$what])* pub const $flag: $one = $one::bit($value);)+
            /// Bare: the flag's one bit, and this makes the type of it.
            const fn bit(bit: $bits) -> $one {
                check(bit.is_power_of_two(), "a flag is one bit");
                $one(bit)
            }
            pub const fn with(self, another: $one) -> $set {
                $set(self.0 | another.0)
            }
        }
        impl From<$one> for $set {
            fn from(one: $one) -> $set {
                $set(one.0)
            }
        }
        impl $set {
            pub const NONE: $set = $set(0);
            /// Every one that has a name here.
            pub const ALL: $set = $set(0 $(| $one::$flag.0)+);
            pub const fn has(self, flag: $one) -> bool {
                self.0 & flag.0 != 0
            }
            #[must_use]
            pub const fn with(self, flag: $one) -> $set {
                $set(self.0 | flag.0)
            }
            /// Those that are in both.
            #[must_use]
            pub fn only(self, these: $set) -> $set {
                if wrong!(OnlyAddsThemAll) {
                    return $set(self.0 | these.0);
                }
                $set(self.0 & these.0)
            }
        }
    )+};
}

record! {
    /// An address or a length as the program wrote it, so any number at all. The door makes an argument of it, as if it
    /// had come in a register. What a length may be is for the call: a piece of `writev`'s isn't read like `write`'s.
    ///
    /// There is no way to ask for the number. A word can be kept, compared with another, and given back to the program in
    /// a record. Like any record it has bytes, and those are only for the program's memory.
    pub struct Word(pub(crate) u64);
}
impl Word {
    pub const ZERO: Word = Word(0);
}
/// Any number is one.
///
/// Bare: a register or a program's word, and this makes the type of it.
impl From<u64> for Word {
    fn from(raw: u64) -> Word {
        Word(raw)
    }
}
impl OnlyHere for Word {}
impl FromAnyArg for Word {
    fn from_any_arg(raw: u64) -> Word {
        Word(raw)
    }
}
impl From<UserVa> for Word {
    fn from(at: UserVa) -> Word {
        Word(at.get())
    }
}

/// How many records lie one behind the other. writev(2) and poll(2) pass one, and Linux reads it as an `unsigned int`:
/// the low half, whatever is above. Each of them has a limit of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Many(u32);
impl Many {
    /// `IOV_MAX`: `writev` answers EINVAL to more, and says so before it looks at any of them.
    pub const MOST_PIECES: Limit = Limit(1024);

    /// `None` if there are more than that.
    pub fn up_to(self, most: Limit) -> Option<Many> {
        let few = u64::from(self.0) <= most.0 || wrong!(NoLimitToACount);
        few.then_some(self)
    }
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
    /// How long they are together. No count of 32 bits can make that wrap around.
    ///
    /// Bare: a count of bytes.
    pub const fn bytes_of<T: Record>(self) -> usize {
        (self.0 as usize).saturating_mul(size_of::<T>())
    }
}
impl OnlyHere for Many {}
impl FromArg for Many {
    fn from_arg(raw: u64) -> Option<Many> {
        let low = low_half(raw);
        let refused = wrong!(UpperHalfOfACount) && u64::from(low) != raw;
        (!refused).then_some(Many(low))
    }
}

/// What arch_prctl(2) is asked for. Any other code is EINVAL, and Linux looks only at the low half. The man page doesn't
/// have the last two, and an older Linux, or one without them, answers EINVAL to those too. Linux 7.0 has answered 0 to
/// four of their codes (the review of #4677). We haven't written them, so they are counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchPrctl {
    Set(SegmentBase),
    Get(SegmentBase),
    /// Whether the program may use the instruction CPUID.
    Cpuid,
    /// Which of the CPU's states a program may use.
    States,
    /// What the shadow stack is switched to.
    ShadowStack,
}
/// What the CPU adds to every address that names this segment. FS's is the thread pointer of a C library.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentBase {
    Fs,
    Gs,
}
impl OnlyHere for ArchPrctl {}
impl FromArg for ArchPrctl {
    fn from_arg(raw: u64) -> Option<Self> {
        use SegmentBase::{Fs, Gs};
        let (fs, gs) = if wrong!(FsIsGs) { (Gs, Gs) } else { (Fs, Gs) };
        Some(match low_half(raw) {
            0x1001 => ArchPrctl::Set(gs),
            0x1002 => ArchPrctl::Set(fs),
            0x1003 => ArchPrctl::Get(fs),
            0x1004 => ArchPrctl::Get(gs),
            0x1011 | 0x1012 => ArchPrctl::Cpuid,
            0x1021 | 0x1022 | 0x1024 => ArchPrctl::States,
            0x5005 => ArchPrctl::ShadowStack,
            _ => return None,
        })
    }
}

/// What getrandom(2) may be asked for: `GRND_NONBLOCK` (1), `GRND_RANDOM` (2), and `GRND_INSECURE` (4), which the man page
/// doesn't have yet. Anything else is EINVAL, and so are the last two together.
///
/// They say what to do while the kernel has no random bytes, and how good those have to be. Ours has good ones from the
/// start, so which flags they were makes no difference, and nobody can ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetrandomFlags(());
impl OnlyHere for GetrandomFlags {}
impl FromArg for GetrandomFlags {
    fn from_arg(raw: u64) -> Option<Self> {
        let good = low_half(raw) < 6 || wrong!(GetrandomTakesAnyFlag);
        good.then_some(GetrandomFlags(()))
    }
}

// Files.
record! {
    /// One piece of what readv(2) reads or writev(2) writes. There are 16 bytes to each. `pieces_of`, beside the door, reads them.
    pub struct Iovec {
        pub base: Word,
        pub len: Word,
    }
    /// What poll(2) is asked about a descriptor, and what it answers.
    pub struct PollFd {
        pub fd: FdWord,
        pub events: PollEvents,
        pub revents: PollEvents,
    }
    /// A time, or how long something takes: timespec(3type). Both numbers are signed in C.
    ///
    /// Bare: `secs` and `nanos` are as the program wrote them, until somebody asks for the duration.
    pub struct TimeSpec {
        secs: u64,
        nanos: u64,
    }
}
flags! {
    /// poll(2) has them.
    pub struct PollEvents(u16) of PollEvent {
        IN = 1,
        PRI = 2,
        OUT = 4,
        /// These three come whether or not anybody asked.
        ERR = 8,
        HUP = 0x10,
        NVAL = 0x20,
        RDNORM = 0x40,
        RDBAND = 0x80,
        WRNORM = 0x100,
        WRBAND = 0x200,
        RDHUP = 0x2000,
    }
}
/// How long poll(2) and ppoll(2) wait if nothing is ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Patience {
    None,
    For(Duration),
    Forever,
}
impl From<Duration> for Patience {
    fn from(time: Duration) -> Patience {
        if time.is_zero() {
            Patience::None
        } else {
            Patience::For(time)
        }
    }
}
impl OnlyHere for Patience {}
/// `poll`'s milliseconds, a C `int`. Any negative number is for ever.
impl FromAnyArg for Patience {
    fn from_any_arg(raw: u64) -> Patience {
        match u64::try_from(low_half(raw).cast_signed()) {
            Ok(time) => Duration::from_millis(time).into(),
            Err(_) => Patience::Forever,
        }
    }
}
/// How many of the descriptors have an answer: poll(2). 0 if the time was up first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadyCount(pub u32);
impl From<ReadyCount> for Answer {
    fn from(ready: ReadyCount) -> Answer {
        Answer::number(ready.0)
    }
}
impl TimeSpec {
    /// `None` if a number is negative, or if there's a whole second in the nanoseconds. ppoll(2) answers EINVAL then.
    pub fn duration(self) -> Option<Duration> {
        let secs = i64::try_from(self.secs).ok()?.unsigned_abs();
        let nanos = u32::try_from(self.nanos).ok()?;
        let good = nanos < 1_000_000_000 || wrong!(ASecondOfNanoseconds);
        good.then(|| Duration::new(secs, nanos))
    }
}
/// For a time: since 1970. One before that has no [`Duration`], and nothing needs it yet.
impl From<Duration> for TimeSpec {
    fn from(since: Duration) -> TimeSpec {
        TimeSpec {
            secs: since.as_secs(),
            nanos: since.subsec_nanos().into(),
        }
    }
}

record! {
    /// Which device: makedev(3).
    pub struct Device(pub u64);
}
record! {
    /// Which file on its device.
    pub struct Inode(pub u64);
    /// What kind of file it is, and who may do what: inode(7). The kind is a number in four of the bits, and no flags.
    pub struct Mode(pub u32);
    /// How many names a file has.
    pub struct Links(pub u32);
    pub struct Uid(pub u32);
    pub struct Gid(pub u32);
    /// Of 512 bytes, whatever the file system's own are.
    pub struct Blocks(pub u64);
}
/// Which rights a new file doesn't get, whatever its [`Mode`] says: umask(2). That takes only these nine bits, and answers
/// the ones from before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Umask(u32);
impl OnlyHere for Umask {}
impl FromAnyArg for Umask {
    fn from_any_arg(raw: u64) -> Umask {
        Umask(low_half(raw) & 0o777)
    }
}
impl From<Umask> for Answer {
    fn from(mask: Umask) -> Answer {
        Answer::number(mask.0)
    }
}
/// What fstat(2) says about a file: stat(3type). Each CPU has a record of its own for that, which is made of this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub device: Device,
    pub inode: Inode,
    pub mode: Mode,
    pub links: Links,
    pub user: Uid,
    pub group: Gid,
    /// If the file is a device itself, which one.
    pub is: Device,
    /// In bytes.
    ///
    /// Bare: a count of bytes.
    pub size: u64,
    /// How many bytes to read or write at once.
    ///
    /// Bare: a count of bytes.
    pub at_once: u32,
    pub blocks: Blocks,
    pub accessed: TimeSpec,
    pub modified: TimeSpec,
    pub changed: TimeSpec,
}
record! {
    /// `struct stat` on x86-64.
    ///
    /// Bare: `links`, `size` and `at_once` are counts from the file's own record, as wide as this CPU has them.
    pub struct StatX86 {
        device: Device,
        inode: Inode,
        links: u64,
        mode: Mode,
        user: Uid,
        group: Gid,
        _gap: u32,
        is: Device,
        size: u64,
        at_once: u64,
        blocks: Blocks,
        accessed: TimeSpec,
        modified: TimeSpec,
        changed: TimeSpec,
        _rest: [u64; 3],
    }
    /// `struct stat` on arm64. It isn't as long, and has the mode before the links.
    ///
    /// Bare: `size` and `at_once` are counts from the file's own record, as wide as this CPU has them.
    pub struct StatArm {
        device: Device,
        inode: Inode,
        mode: Mode,
        links: Links,
        user: Uid,
        group: Gid,
        is: Device,
        _gap: u64,
        size: u64,
        at_once: u32,
        _gap2: u32,
        blocks: Blocks,
        accessed: TimeSpec,
        modified: TimeSpec,
        changed: TimeSpec,
        _rest: u64,
    }
}
impl From<FileInfo> for StatX86 {
    fn from(file: FileInfo) -> StatX86 {
        StatX86 {
            device: file.device,
            inode: file.inode,
            links: file.links.0.into(),
            mode: file.mode,
            user: file.user,
            group: file.group,
            _gap: 0,
            is: file.is,
            size: file.size,
            at_once: file.at_once.into(),
            blocks: file.blocks,
            accessed: file.accessed,
            modified: file.modified,
            changed: file.changed,
            _rest: [0; 3],
        }
    }
}
impl From<FileInfo> for StatArm {
    fn from(file: FileInfo) -> StatArm {
        StatArm {
            device: file.device,
            inode: file.inode,
            mode: file.mode,
            links: file.links,
            user: file.user,
            group: file.group,
            is: file.is,
            _gap: 0,
            size: file.size,
            at_once: file.at_once,
            _gap2: 0,
            blocks: file.blocks,
            accessed: file.accessed,
            modified: file.modified,
            changed: file.changed,
            _rest: 0,
        }
    }
}

// The system.
record! {
    /// What uname(2) writes.
    pub struct Utsname {
        pub system: UtsText,
        /// The host's name.
        pub node: UtsText,
        pub release: UtsText,
        pub version: UtsText,
        pub machine: UtsText,
        pub domain: UtsText,
    }
    /// How much a process may have of something: prlimit(2).
    pub struct Rlimit {
        /// The one that holds.
        pub soft: Limit,
        /// Up to here, a process may raise the other one itself.
        pub hard: Limit,
    }
}
record! {
    /// Up to 64 bytes and a zero.
    pub struct UtsText([u8; 65]);
    /// What it counts depends on what is limited.
    pub struct Limit(pub u64);
}
impl UtsText {
    /// `None` if it's too long.
    pub fn new(text: &CStr) -> Option<UtsText> {
        let mut all = [0; 65];
        Writer::new(&mut all).text(text)?;
        Some(UtsText(all))
    }
}
impl Limit {
    pub const INFINITY: Limit = Limit(u64::MAX);
}

// Signals.
record! {
    /// What a program wants done with a signal, as `rt_sigaction` has it. A C library's own is in another order, and
    /// its set of signals is longer.
    pub struct SigAction {
        /// [`DEFAULT`](SigAction::DEFAULT), [`IGNORE`](SigAction::IGNORE), or where the handler is.
        pub handler: Word,
        pub flags: SigActionFlags,
        /// What a handler returns to.
        pub restorer: Word,
        /// Held back while the handler runs.
        pub mask: SignalSet,
    }
    /// Another stack, for a thread's handlers: sigaltstack(2).
    pub struct SigStack {
        /// Its lowest address.
        pub base: Word,
        pub flags: SigStackFlags,
        _gap: u32,
        pub len: Word,
    }
}
flags! {
    /// sigaction(2) has them. `rt_sigaction` keeps [`ALL`](SigActionFlags::ALL) of these, on both CPUs, and forgets any
    /// other bit. sigaction(2), "Dynamically probing for flag bit support", tells programs to rely on that.
    pub struct SigActionFlags(u64) of SigActionFlag {
        NOCLDSTOP = 1,
        NOCLDWAIT = 2,
        SIGINFO = 4,
        /// A program asks for this one and reads it back, to hear whether the kernel has it. Linux 5.11 and later do.
        EXPOSE_TAGBITS = 0x800,
        RESTORER = 0x0400_0000,
        ONSTACK = 0x0800_0000,
        RESTART = 0x1000_0000,
        NODEFER = 0x4000_0000,
        RESETHAND = 0x8000_0000,
    }
    /// sigaltstack(2) has them.
    pub struct SigStackFlags(u32) of SigStackFlag {
        ONSTACK = 1,
        DISABLE = 2,
        AUTODISARM = 0x8000_0000,
    }
}
impl SigAction {
    pub const DEFAULT: Word = Word(0);
    pub const IGNORE: Word = Word(1);
}
impl SigStackFlags {
    /// Whether a program wants to have no other stack from now on. `None` is EINVAL.
    ///
    /// But for `AUTODISARM` this is a number and not a set: 0 and `ONSTACK` both mean that it wants one, `DISABLE` that it
    /// doesn't, and nothing else means anything, both of them together included.
    pub fn disables(self) -> Option<bool> {
        match self.0 & !SigStackFlag::AUTODISARM.0 {
            0 | 1 => Some(false),
            2 => Some(true),
            3 if wrong!(DisabledAndOnIt) => Some(true),
            _ => None,
        }
    }
}
impl SigStack {
    pub const fn new(base: Word, flags: SigStackFlags, len: Word) -> SigStack {
        SigStack {
            base,
            flags,
            _gap: 0,
            len,
        }
    }
    /// If not, sigaltstack(2) answers ENOMEM. For a stack that is [`disabled`](SigStackFlags::disables) any length will do.
    pub fn is_long_enough<C: Cpu>(self) -> bool {
        self.len.0 >= C::SHORTEST_SIGNAL_STACK
    }
}

record! {
    /// Room for the `siginfo_t` of sigaction(2), which is 128 bytes long. Most of them mean something else for each signal,
    /// and that comes with the signals. So nobody can fill one in yet: `waitid` writes a [`ChildNews`].
    pub struct SigInfo {
        what: SigWhat,
        _gap: u32,
        child: SigChild,
        _rest: [u8; 100],
    }
    /// Which signal it's about, and why it came.
    ///
    /// Bare: `signal`, `errno` and `code` are as C has them. Only one place fills them in, each by its name.
    pub struct SigWhat {
        signal: u32,
        errno: u32,
        code: u32,
    }
    /// Which child, whose it was, and its code or the signal that ended it.
    ///
    /// Bare: `pid` and `status` are as C has them. Only one place fills them in, each by its name.
    pub struct SigChild {
        pid: u32,
        user: Uid,
        status: u32,
    }
}
/// What `waitid` says of a child: two parts of a [`SigInfo`], and **no other byte of it**. No page says so.
/// `tests/records.rs` asks real Linux, on both CPUs.
///
/// Whoever wrote a whole `SigInfo` would overwrite 104 bytes of the program's. So this isn't a record, and can't be
/// copied out in one piece:
/// ```compile_fail,E0277
/// fn f(news: &carrick_linux_abi::ChildNews) -> usize { carrick_wire::bytes_of(news).len() }
/// ```
/// ```
/// fn f(news: &carrick_linux_abi::ChildNews) -> usize { carrick_wire::bytes_of(&news.parts().0.1).len() }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildNews {
    what: SigWhat,
    child: SigChild,
}
impl ChildNews {
    /// `CLD_EXITED` and `CLD_KILLED`.
    const EXITED: u32 = 1;
    const KILLED: u32 = 2;
    /// What `waitid` says with `WNOHANG` if no child has ended yet.
    pub const NOBODY: ChildNews = ChildNews {
        what: SigWhat {
            signal: 0,
            errno: 0,
            code: 0,
        },
        child: SigChild {
            pid: 0,
            user: Uid(0),
            status: 0,
        },
    };

    pub fn new(pid: Pid, user: Uid, how: Status) -> ChildNews {
        let (code, status) = match how {
            Status::Exited(code) => (Self::EXITED, code.get()),
            Status::Signalled(signal) => (Self::KILLED, signal.get()),
        };
        ChildNews {
            what: SigWhat {
                signal: Signal::SIGCHLD.get().into(),
                errno: 0,
                code,
            },
            child: SigChild {
                pid: pid.get(),
                user,
                status: status.into(),
            },
        }
    }
    /// Each part, and how many bytes into the program's [`SigInfo`] it goes.
    ///
    /// Bare: two offsets in bytes, each beside its part.
    pub const fn parts(&self) -> ((usize, SigWhat), (usize, SigChild)) {
        (
            (offset_of!(SigInfo, what), self.what),
            (offset_of!(SigInfo, child), self.child),
        )
    }
}
