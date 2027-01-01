//! What a program and the kernel hand each other in the program's memory.
//!
//! A program may have written anything into a record that it passes. So its fields are types that any bits are a
//! value of, and a call makes something else of them.
use crate::{
    Answer, ChildDid, Cpu, Errno, FdWord, FileKind, FromAnyArg, FromArg, Pid, Position, Signal,
    SignalSet, Status, call::only_here::OnlyHere,
};
use carrick_arch::{CpuId, UserVa};
use carrick_wire::{
    MAX_CPUS, Record, WallTime, Writer, check, laid_out, low_half, must, record, wrong,
};
use core::{array::from_fn, ffi::CStr, mem::offset_of, ops::BitOr, time::Duration};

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
            /// All that is in one of the two.
            pub const fn or(self, others: $set) -> $set {
                $set(self.0 | others.0)
            }
            pub fn only(self, these: $set) -> $set {
                if wrong!(OnlyAddsThemAll) {
                    return $set(self.0 | these.0);
                }
                $set(self.0 & these.0)
            }
        }
    )+};
}
pub(crate) use flags;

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
    /// `Some` if this word is a canonical user-half address.
    pub const fn user_va(self) -> Option<UserVa> {
        UserVa::new(self.0)
    }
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

/// What prctl(2) is asked for, as far as somebody has written it. Linux looks only at the low half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prctl {
    /// `PR_SET_PDEATHSIG`
    SetAtItsParentsEnd,
    /// `PR_GET_PDEATHSIG`
    AtItsParentsEnd,
    /// `PR_GET_DUMPABLE`
    Dumpable,
    /// `PR_SET_DUMPABLE`
    SetDumpable,
    /// `PR_SET_NAME`
    SetName,
    /// `PR_GET_NAME`
    Name,
    /// `PR_SET_NO_NEW_PRIVS`
    SetNoNewPrivs,
    /// `PR_GET_NO_NEW_PRIVS`
    NoNewPrivs,
    /// `PR_GET_KEEPCAPS`
    KeepsRights,
    /// `PR_SET_KEEPCAPS`
    SetKeepsRights,
    /// `PR_GET_TIMING`
    Timing,
    /// `PR_SET_TIMING`
    SetTiming,
    /// `PR_CAPBSET_READ`
    MayEverHave,
    /// `PR_GET_SECUREBITS`
    SecureBits,
    /// `PR_SET_TIMERSLACK`
    SetTimerSlack,
    /// `PR_GET_TIMERSLACK`
    TimerSlack,
    /// `PR_MCE_KILL`
    SetBrokenMemory,
    /// `PR_MCE_KILL_GET`
    BrokenMemory,
    /// `PR_SET_CHILD_SUBREAPER`
    SetOrphans,
    /// `PR_GET_CHILD_SUBREAPER`
    Orphans,
    /// `PR_SET_THP_DISABLE`
    SetHugePages,
    /// `PR_GET_THP_DISABLE`
    HugePages,
    /// `PR_CAP_AMBIENT`
    Ambient,
    /// `PR_SET_MDWE`
    SetNewCode,
    /// `PR_GET_MDWE`
    NewCode,
    /// `PR_SET_PTRACER`
    SetPtracer,
    /// Linux knows it, and nobody has written it. Or a later Linux will: its numbers go up one by one.
    Unwritten,
    /// Linux doesn't know it.
    Unknown,
}
impl Prctl {
    /// Behind all of Linux's numbers, for a long time. Two are far above it, and those spell names: `PR_SET_VMA` and `PR_SET_PTRACER`.
    const NO_MORE: u32 = 1000;
    const SET_VMA: u32 = 0x5356_4d41;
    const SET_PTRACER: u32 = 0x5961_6d61;
}
impl OnlyHere for Prctl {}
impl FromAnyArg for Prctl {
    fn from_any_arg(raw: u64) -> Prctl {
        match low_half(raw) {
            1 => Prctl::SetAtItsParentsEnd,
            2 => Prctl::AtItsParentsEnd,
            3 => Prctl::Dumpable,
            4 => Prctl::SetDumpable,
            7 => Prctl::KeepsRights,
            8 => Prctl::SetKeepsRights,
            13 => Prctl::Timing,
            14 => Prctl::SetTiming,
            15 => Prctl::SetName,
            16 => Prctl::Name,
            23 => Prctl::MayEverHave,
            27 => Prctl::SecureBits,
            29 => Prctl::SetTimerSlack,
            30 => Prctl::TimerSlack,
            33 => Prctl::SetBrokenMemory,
            34 => Prctl::BrokenMemory,
            36 => Prctl::SetOrphans,
            37 => Prctl::Orphans,
            38 => Prctl::SetNoNewPrivs,
            39 => Prctl::NoNewPrivs,
            41 => Prctl::SetHugePages,
            42 => Prctl::HugePages,
            47 => Prctl::Ambient,
            65 => Prctl::SetNewCode,
            66 => Prctl::NewCode,
            0 => Prctl::Unknown,
            Prctl::SET_VMA => Prctl::Unwritten,
            Prctl::SET_PTRACER => Prctl::SetPtracer,
            Prctl::NO_MORE.. if !wrong!(EveryNumberIsLinuxs) => Prctl::Unknown,
            _ => Prctl::Unwritten,
        }
    }
}
/// Whether a process may leave a core file: PR_SET_DUMPABLE(2const). Anything but 0 and 1 is EINVAL, and here the upper half counts.
/// 2 is for Linux itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dumpable {
    No,
    Yes,
}
impl OnlyHere for Dumpable {}
impl FromArg for Dumpable {
    fn from_arg(raw: u64) -> Option<Dumpable> {
        match raw {
            0 => Some(Dumpable::No),
            1 => Some(Dumpable::Yes),
            2 if wrong!(TwoIsAYes) => Some(Dumpable::Yes),
            _ => None,
        }
    }
}
impl From<Dumpable> for Answer {
    fn from(may: Dumpable) -> Answer {
        Answer::number(match may {
            Dumpable::No => 0,
            Dumpable::Yes => 1,
        })
    }
}
record! {
    /// What a thread is called: PR_SET_NAME(2const). Behind its last byte there are zeros, and one at least.
    pub struct ThreadName([u8; ThreadName::LONGEST + 1]);
}
impl ThreadName {
    /// So many bytes it has at most, without its zero.
    pub const LONGEST: usize = 15;
    /// Up to the first zero, and no more than so many bytes. The rest is cut off.
    ///
    /// Bare: a string as a program, or a path, has it.
    pub fn new(text: &[u8]) -> ThreadName {
        let mut all = [0; Self::LONGEST + 1];
        let most = Self::LONGEST.saturating_add(usize::from(wrong!(ANameWithoutItsZero)));
        let its = text.iter().take_while(|byte| **byte != 0).take(most);
        all.iter_mut().zip(its).for_each(|(to, byte)| *to = *byte);
        ThreadName(all)
    }
    /// The first thread of a program has the last part of the path that somebody has run, wherever that leads: a link's own name, and a
    /// script's. No man page says so (asked on 6.12).
    pub fn of_program(path: &CStr) -> ThreadName {
        let mut parts = path.to_bytes().rsplit(|byte| *byte == b'/');
        ThreadName::new(parts.next().unwrap_or_default())
    }
    /// The bytes before the first zero.
    ///
    /// Bare: the thread's name as raw bytes, which may contain spaces or parentheses.
    pub fn bytes(&self) -> &[u8] {
        let end = self
            .0
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.0.len());
        self.0.get(..end).unwrap_or(&[])
    }
}
/// Whether an `execve` may give a process more rights than it has: PR_SET_NO_NEW_PRIVS(2const).
///
/// A program can only say `Never`, with a 1 in all 64 bits. Anything else is EINVAL, 0 too, because there is no way back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoreRights {
    Allowed,
    Never,
}
impl OnlyHere for MoreRights {}
impl FromArg for MoreRights {
    fn from_arg(raw: u64) -> Option<MoreRights> {
        match raw {
            0 if wrong!(ThereIsAWayBack) => Some(MoreRights::Allowed),
            1 => Some(MoreRights::Never),
            _ => None,
        }
    }
}
impl From<MoreRights> for Answer {
    fn from(more: MoreRights) -> Answer {
        Answer::number(match more {
            MoreRights::Allowed => 0,
            MoreRights::Never => 1,
        })
    }
}
/// An argument that means nothing yet. prctl(2) wants a 0 in some of them, in all 64 bits, and anything else is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zero(());
impl OnlyHere for Zero {}
impl FromArg for Zero {
    fn from_arg(raw: u64) -> Option<Zero> {
        (raw == 0 || wrong!(NobodyWantsAZero)).then_some(Zero(()))
    }
}

record! {
    /// Some of a machine's CPUs, a bit for each, and the first one's is the lowest: sched_getaffinity(2).
    pub struct CpuMask(u64);
}
const _: () = check(
    MAX_CPUS <= u64::BITS as usize,
    "a machine has more CPUs than a mask has bits",
);
impl CpuMask {
    /// Every CPU whose bit is set, lowest first.
    pub fn each(self) -> impl Iterator<Item = CpuId> {
        let bits = self.0;
        (0..u64::BITS)
            .filter(move |&n| bits & (1u64 << n) != 0)
            .map(CpuId)
    }
    /// Reads up to one word of a user-supplied affinity mask (shorter masks are zero-extended).
    ///
    /// Bare: raw mask bytes copied from user space by `sched_setaffinity`.
    pub fn from_bytes(bytes: &[u8]) -> CpuMask {
        let bits = bytes
            .iter()
            .take(size_of::<u64>())
            .rev()
            .fold(0u64, |bits, &byte| bits.wrapping_shl(8) | u64::from(byte));
        CpuMask(bits)
    }
}
impl FromIterator<CpuId> for CpuMask {
    fn from_iter<T: IntoIterator<Item = CpuId>>(cpus: T) -> CpuMask {
        let bits = cpus.into_iter().map(|cpu| 1u64.wrapping_shl(cpu.0));
        CpuMask(bits.fold(0, |all, one| all | one))
    }
}
record! {
    /// A CPU number written by getcpu(2).
    pub struct CpuNumber(pub u32);
}
record! {
    /// A NUMA node number written by getcpu(2). Always 0 on our machines.
    pub struct NodeNumber(pub u32);
}
/// How much room a program has for a [`CpuMask`]. It's EINVAL if that isn't in whole words of 8 bytes, or has fewer bits than the
/// machine has CPUs. None of ours has more CPUs than one word has bits.
///
/// Linux looks at the low half, and counts the bits in 32 bits too. So 2^29 bytes are as good as none (Linux 6.12, x86-64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomForCpus(());
impl OnlyHere for RoomForCpus {}
impl FromArg for RoomForCpus {
    fn from_arg(raw: u64) -> Option<RoomForCpus> {
        let bytes = low_half(raw);
        let words =
            u64::from(bytes).is_multiple_of(size_of::<CpuMask>() as u64) || wrong!(HalfAWordWillDo);
        let mut bits = bytes.wrapping_mul(u8::BITS);
        if wrong!(NoBitIsTooMany) {
            bits = bytes
        }
        (words && bits != 0).then_some(RoomForCpus(()))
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
        pub(crate) secs: u64,
        pub(crate) nanos: u64,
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
/// All that is in either of them.
impl BitOr for PollEvents {
    type Output = PollEvents;
    fn bitor(self, other: PollEvents) -> PollEvents {
        PollEvents(self.0 | other.0)
    }
}
impl PollEvents {
    /// Bare: a wait in the core keeps them as a number, and gives that back to [`kept`](Self::kept).
    pub fn to_keep(self) -> u32 {
        self.0.into()
    }
    /// Bare: see [`to_keep`](Self::to_keep).
    pub fn kept(number: u32) -> PollEvents {
        let bits = u16::try_from(number).ok();
        PollEvents(must(bits, "`to_keep` made it from as many"))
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
record! {
    /// A part of a set of descriptors: a bit for each of 64 of them, the lowest one first. select(2) has `fd_set`, which is so many of these.
    pub struct FdBits(u64);
}
record! {
    /// Where `pselect6` finds its set of signals, and how long the program says that is. It has no register left for two more arguments:
    /// select(2), "C library/kernel differences".
    pub struct SetForPselect {
        pub at: Word,
        pub len: Word,
    }
}
impl FdBits {
    pub const NONE: FdBits = FdBits(0);
    /// How many descriptors one of these is about.
    pub const DESCRIPTORS: u32 = u64::BITS;

    /// Only the first `n` of them.
    ///
    /// Bare: a count of descriptors.
    pub fn first(self, n: u32) -> FdBits {
        let behind = u64::MAX.checked_shl(n).unwrap_or(0);
        FdBits(self.0 & !behind)
    }
    pub const fn or(self, others: FdBits) -> FdBits {
        FdBits(self.0 | others.0)
    }
    /// Bare: the place of a descriptor among the 64.
    pub fn has(self, nth: u32) -> bool {
        1u64.checked_shl(nth).is_some_and(|bit| self.0 & bit != 0)
    }
    /// Bare: as [`has`](FdBits::has).
    pub fn with(self, nth: u32) -> FdBits {
        FdBits(self.0 | 1u64.checked_shl(nth).unwrap_or(0))
    }
    /// Bare: the places of all that are in it.
    pub fn each(self) -> impl Iterator<Item = u32> {
        (0..FdBits::DESCRIPTORS).filter(move |nth| self.has(*nth))
    }
}
/// The first argument of select(2): one more than the largest descriptor that it means. It's an `int`, and a negative one is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectBelow(u32);
impl SelectBelow {
    /// So many descriptors, or `most` if that's less.
    ///
    /// Bare: two counts of descriptors.
    pub fn at_most(self, most: u32) -> u32 {
        self.0.min(most)
    }
}
impl OnlyHere for SelectBelow {}
impl FromArg for SelectBelow {
    fn from_arg(raw: u64) -> Option<SelectBelow> {
        let below = low_half(raw);
        (below.cast_signed() >= 0).then_some(SelectBelow(below))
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

/// Nanoseconds never count backwards, so one before 1970 is that many whole seconds and a little more.
impl From<WallTime> for TimeSpec {
    fn from(at: WallTime) -> TimeSpec {
        const SECOND: i64 = 1_000_000_000;
        let (secs, nanos) = if wrong!(TimesBefore1970AreMirrored) {
            (at.0 / SECOND, (at.0 % SECOND).abs())
        } else {
            (at.0.div_euclid(SECOND), at.0.rem_euclid(SECOND))
        };
        TimeSpec {
            secs: secs.cast_unsigned(),
            nanos: nanos.cast_unsigned(),
        }
    }
}

record! {
    /// Which device: makedev(3).
    pub struct Device(pub u64);
}
impl Device {
    /// One that no hardware is behind, such as a pipe's or a container's root. They all have 0 as the first of their two numbers.
    ///
    /// Bare: the second one, of which a program sees 20 bits.
    pub const fn unnamed(nr: u64) -> Device {
        Device(nr & 0xff | (nr & 0xf_ff00) << 12)
    }
    /// The first number says what kind of device it is, and has 12 bits. The second one says which of them, and has 20.
    /// `None` if one of them has more.
    ///
    /// Bare: the two numbers of a device, as an image names them.
    pub const fn new(major: u32, minor: u32) -> Option<Device> {
        if major >= 1 << 12 || minor >= 1 << 20 {
            return None;
        }
        let (major, minor) = (major as u64, minor as u64);
        Some(Device(major << 8 | minor & 0xff | (minor & 0xf_ff00) << 12))
    }
    /// Both of its numbers, as `ls` shows them.
    ///
    /// Bare: the two numbers of a device, for a list.
    pub fn numbers(self) -> [u32; 2] {
        let Device(all) = self;
        [
            low_half(all >> 8 & 0xfff),
            low_half(all & 0xff | all >> 12 & 0xf_ff00),
        ]
    }
    /// What a file has that is no device.
    pub const NONE: Device = Device(0);
    /// 1:3 in null(4).
    pub const NULL: Device = Device(0x103);
    /// 1:5 in the same page.
    pub const ZERO: Device = Device(0x105);
    /// 1:7 in full(4).
    pub const FULL: Device = Device(0x107);
    /// 1:8 and 1:9 in random(4).
    pub const RANDOM: Device = Device(0x108);
    pub const URANDOM: Device = Device(0x109);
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
/// Only the low half counts, and -1 there is nobody: setuid(2), setgid(2).
///
/// Bare: a register's low half, and this makes the type of it.
fn somebody(raw: u64) -> Option<u32> {
    let low = low_half(raw);
    (low != u32::MAX || wrong!(MinusOneIsSomebody)).then_some(low)
}
impl OnlyHere for Uid {}
impl FromArg for Uid {
    fn from_arg(raw: u64) -> Option<Uid> {
        somebody(raw).map(Uid)
    }
}
impl From<Uid> for Answer {
    fn from(user: Uid) -> Answer {
        Answer::number(user.0)
    }
}
impl OnlyHere for Gid {}
impl FromArg for Gid {
    fn from_arg(raw: u64) -> Option<Gid> {
        somebody(raw).map(Gid)
    }
}
/// How many groups a program has room for: getgroups(2). Only the low half counts, and less than none is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomForGroups(u32);
impl OnlyHere for RoomForGroups {}
impl FromArg for RoomForGroups {
    fn from_arg(raw: u64) -> Option<RoomForGroups> {
        let room = low_half(raw);
        (room.cast_signed() >= 0 || wrong!(LessThanNoRoomIsRoom)).then_some(RoomForGroups(room))
    }
}
impl RoomForGroups {
    /// Without any room, a program only asks how many there are.
    pub fn only_asks(self) -> bool {
        self.0 == 0
    }
    pub fn is_enough_for(self, all: GroupCount) -> bool {
        self.0 >= all.0
    }
}
/// How many groups a process is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupCount(u32);
impl GroupCount {
    /// `None` if they are more than anybody can count here. Linux has no process in more than 65,536: getgroups(2).
    pub fn of(all: &[Gid]) -> Option<GroupCount> {
        u32::try_from(all.len()).ok().map(GroupCount)
    }
}
impl From<GroupCount> for Answer {
    fn from(GroupCount(all): GroupCount) -> Answer {
        Answer::number(all)
    }
}
impl From<Gid> for Answer {
    fn from(group: Gid) -> Answer {
        Answer::number(group.0)
    }
}
/// Which rights a new file doesn't get, whatever its [`Mode`] says: umask(2). That takes only these nine bits, and answers
/// the ones from before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Umask(u32);
impl Umask {
    /// A program's first, unless whoever starts it says otherwise: only the owner may write.
    pub const USUAL: Umask = Umask(0o022);
    pub(crate) fn leaves(self, Mode(mode): Mode) -> Mode {
        if wrong!(NobodyAsksTheMask) {
            return Mode(mode);
        }
        Mode(mode & !self.0)
    }
}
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

record! {
    /// What statx(2) writes, on both CPUs.
    ///
    /// Bare: `at_once` and `size` are counts of bytes, as wide as C has them. `attributes` and `attributes_known` are always 0,
    /// because no file here has any.
    pub struct Statx {
        /// Which of the others mean something.
        filled: StatxFields,
        at_once: u32,
        attributes: u64,
        links: Links,
        user: Uid,
        group: Gid,
        /// C has 16 bits for it, and 16 that are always 0.
        mode: Mode,
        inode: Inode,
        size: u64,
        blocks: Blocks,
        /// Which attributes could be there at all.
        attributes_known: u64,
        accessed: StatxTime,
        born: StatxTime,
        changed: StatxTime,
        modified: StatxTime,
        is: DeviceParts,
        device: DeviceParts,
        /// Always 0: what we leave out, such as the number of the mount.
        _rest: [u64; 14],
    }
    /// The same as a [`TimeSpec`], in another shape.
    ///
    /// Bare: `secs` and `nanos` are one's two numbers.
    pub struct StatxTime {
        secs: u64,
        nanos: u32,
        _gap: u32,
    }
}
record! {
    struct StatxFields(u32);
}
record! {
    /// Both numbers of a [`Device`], one behind the other. The first one is its kind: makedev(3).
    pub struct DeviceParts([u32; 2]);
}
const _: () = {
    laid_out(size_of::<Statx>() == 256);
    laid_out(offset_of!(Statx, mode) == 28 && offset_of!(Statx, accessed) == 64);
    laid_out(offset_of!(Statx, is) == 128);
};
impl StatxFields {
    /// `STATX_BASIC_STATS`: all that `stat` has too.
    const BASIC: StatxFields = StatxFields(0x7ff);
    /// `STATX_BTIME`: when the file was made. Nobody knows it here.
    const BORN: StatxFields = StatxFields(0x800);
}
impl From<TimeSpec> for StatxTime {
    fn from(at: TimeSpec) -> StatxTime {
        StatxTime {
            secs: at.secs,
            // Less than a second.
            nanos: low_half(at.nanos),
            _gap: 0,
        }
    }
}
/// It fills what [`stat`](StatX86) has too, whatever the program wants, and says so. statx(2) allows both.
impl From<FileInfo> for Statx {
    fn from(file: FileInfo) -> Statx {
        let mut filled = StatxFields::BASIC;
        if wrong!(AMaskPromisesMore) {
            filled.0 |= StatxFields::BORN.0
        }
        Statx {
            filled,
            at_once: file.at_once,
            attributes: 0,
            links: file.links,
            user: file.user,
            group: file.group,
            mode: file.mode,
            inode: file.inode,
            size: file.size,
            blocks: file.blocks,
            attributes_known: 0,
            accessed: file.accessed.into(),
            born: TimeSpec { secs: 0, nanos: 0 }.into(),
            changed: file.changed.into(),
            modified: file.modified.into(),
            is: DeviceParts(file.is.numbers()),
            device: DeviceParts(file.device.numbers()),
            _rest: [0; 14],
        }
    }
}
/// What a program wants to hear from statx(2). It hears the same whatever this says, so nobody can ask what it was. But the
/// highest bit is `STATX__RESERVED`, and that is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatxMask(());
impl OnlyHere for StatxMask {}
impl FromArg for StatxMask {
    fn from_arg(raw: u64) -> Option<StatxMask> {
        (low_half(raw).cast_signed() >= 0).then_some(StatxMask(()))
    }
}

record! {
    /// How a name in a folder begins: getdents64(2). Behind it are the name, a zero, and as many bytes as it takes to a multiple
    /// of 8. Those keep what was in them.
    pub struct EntryHead([u8; EntryHead::LEN]);
}
impl EntryHead {
    const LEN: usize = 8 + 8 + 2 + 1;
    /// How long the whole entry is, for a name of so many bytes. The greatest number stands for all that is longer.
    ///
    /// Bare: two counts of bytes.
    pub const fn whole(name: usize) -> usize {
        let least = Self::LEN.saturating_add(name).saturating_add(1);
        match least.checked_next_multiple_of(8) {
            Some(whole) => whole,
            None => usize::MAX,
        }
    }
    /// `None` if the name is longer than any. `next` is where a list goes on behind this name.
    ///
    /// Bare: a count of bytes.
    pub fn new(inode: Inode, next: Position, name: usize, kind: FileKind) -> Option<EntryHead> {
        let len = u16::try_from(Self::whole(name)).ok()?;
        let mut all = [0; Self::LEN];
        let mut to = Writer::new(&mut all);
        to.put(&inode)?;
        to.put(&next.get())?;
        to.put(&len)?;
        to.put(&kind.in_a_list())?;
        Some(EntryHead(all))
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
impl Rlimit {
    /// Whether a process that has this one may have `new` instead, if it isn't allowed more than others:
    /// `CAP_SYS_RESOURCE` in capabilities(7). No program has that here.
    pub fn may_become(self, new: Rlimit) -> Result<(), Errno> {
        if new.soft.0 > new.hard.0 && !wrong!(SoftAboveHard) {
            return Err(Errno::EINVAL);
        }
        if new.hard.0 > self.hard.0 && !wrong!(AnybodyRaisesALimit) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
}
/// What a process may only have so much of. getrlimit(2) has the names, and says what each counts.
macro_rules! resources {
    ($($name:ident = $number:literal,)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Resource { $($name,)+ }
        impl Resource {
            /// In the order of their numbers.
            pub const ALL: &[Resource] = &[$(Resource::$name,)+];
            /// Bare: the number that a program has for it.
            pub const fn number(self) -> u32 {
                match self { $(Resource::$name => $number,)+ }
            }
        }
        /// Only the low half counts. Anything else is EINVAL.
        impl FromArg for Resource {
            fn from_arg(raw: u64) -> Option<Resource> {
                match low_half(raw) {
                    $($number => Some(Resource::$name),)+
                    _ => None,
                }
            }
        }
    };
}
resources! {
    Cpu = 0,
    FileSize = 1,
    Data = 2,
    Stack = 3,
    Core = 4,
    Rss = 5,
    Processes = 6,
    OpenFiles = 7,
    LockedMemory = 8,
    AddressSpace = 9,
    FileLocks = 10,
    PendingSignals = 11,
    MessageQueues = 12,
    Nice = 13,
    RealtimePriority = 14,
    RealtimeTime = 15,
}
impl OnlyHere for Resource {}
/// How much a process may have of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits([Rlimit; Resource::ALL.len()]);
impl Limits {
    pub fn new(mut of: impl FnMut(Resource) -> Rlimit) -> Limits {
        let mut all = Resource::ALL.iter();
        Limits(from_fn(|_| of(*must(all.next(), HAS_ONE))))
    }
    pub fn of(&self, what: Resource) -> Rlimit {
        *must(self.0.get(what.number() as usize), HAS_ONE)
    }
    pub fn set(&mut self, what: Resource, to: Rlimit) {
        *must(self.0.get_mut(what.number() as usize), HAS_ONE) = to
    }
}
const HAS_ONE: &str = "every resource has a limit";
record! {
    /// What set_robust_list(2) points to: `struct robust_list_head`, in get_robust_list(2).
    pub struct RobustList {
        first: Word,
        futex_offset: Word,
        pending: Word,
    }
    /// One entry pointer in a robust futex list (`struct robust_list *`), whose lowest bit marks a
    /// priority-inheritance lock (`FUTEX_ROBUST_LIST_ENTRY_PI`).
    pub struct RobustEntry {
        next: Word,
    }
}
/// Signed byte offset from a [`RobustEntry`] to its 32-bit futex word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RobustOffset(Word);
impl RobustEntry {
    /// Whether `FUTEX_ROBUST_LIST_ENTRY_PI` (bit 0) is set.
    pub const fn is_pi(self) -> bool {
        (self.next.0 & 1) != 0
    }
    /// The entry's address with the PI flag cleared, if it is a non-null user-half address.
    pub const fn address(self) -> Option<UserVa> {
        let addr = self.next.0 & !1;
        if addr == 0 { None } else { UserVa::new(addr) }
    }
    /// The 4-byte-aligned user address of this entry's futex word, or `None` if unaligned or out of range.
    pub const fn futex_at(self, offset: RobustOffset) -> Option<UserVa> {
        let Some(entry) = self.address() else {
            return None;
        };
        let addr = entry.get().wrapping_add(offset.0.0);
        if !addr.is_multiple_of(4) {
            return None;
        }
        UserVa::new(addr)
    }
}
impl RobustList {
    /// Linux's `ROBUST_LIST_LIMIT`: at most so many entries are walked when a thread leaves.
    pub const LIMIT: usize = 2048;
    /// `FUTEX_WAITERS`: bit 31 of the futex word says another thread may be sleeping on it.
    pub const FUTEX_WAITERS: u32 = 1 << 31;
    /// `FUTEX_OWNER_DIED`: bit 30 of the futex word says the previous owner died while holding it.
    pub const FUTEX_OWNER_DIED: u32 = 1 << 30;
    /// `FUTEX_TID_MASK`: the low 30 bits hold the owning thread's TID.
    pub const FUTEX_TID_MASK: u32 = (1 << 30) - 1;
    pub const fn first(&self) -> RobustEntry {
        RobustEntry { next: self.first }
    }
    pub const fn offset(&self) -> RobustOffset {
        RobustOffset(self.futex_offset)
    }
    pub const fn pending(&self) -> Option<RobustEntry> {
        let entry = RobustEntry { next: self.pending };
        if entry.address().is_some() {
            Some(entry)
        } else {
            None
        }
    }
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
    /// What a new program wants done with each of them.
    pub const NONE: SigAction = SigAction {
        handler: SigAction::DEFAULT,
        flags: SigActionFlags::NONE,
        restorer: Word::ZERO,
        mask: SignalSet::EMPTY,
    };
    /// What Linux makes of one that a program passes, and says when it's asked: only flags that it knows, and no signal in
    /// the mask that is [`unstoppable`](SignalSet::unstoppable).
    #[must_use]
    pub fn kept(self) -> SigAction {
        let mut flags = self.flags.only(SigActionFlags::ALL);
        if wrong!(EveryActionFlagIsKept) {
            flags = self.flags
        }
        SigAction {
            flags,
            mask: self.mask.without(SignalSet::unstoppable()),
            ..self
        }
    }
    /// Restorer address as a register value (for arm64 `x30`). Any 64-bit value is safe in `x30`.
    pub const fn restorer_reg(&self) -> crate::RegVal {
        crate::RegVal::new(self.restorer.0)
    }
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
    /// What a program has that the host starts.
    pub const NONE: SigStack = SigStack::new(
        Word::ZERO,
        SigStackFlags(SigStackFlag::DISABLE.0),
        Word::ZERO,
    );
    /// Nothing is left of the place then, but whether it had `AUTODISARM` can still be seen. sigaltstack(2) doesn't say so, and
    /// Linux does it, for a program that wants no other stack any more and for the next one after an `execve`.
    #[must_use]
    pub fn disabled(self) -> SigStack {
        let disarms = self.flags.only(SigStackFlag::AUTODISARM.into());
        SigStack {
            flags: disarms.with(SigStackFlag::DISABLE),
            ..SigStack::NONE
        }
    }
    /// What Linux makes of one that a program passes. Of the flags only `AUTODISARM` stays, and `DISABLE`.
    pub fn kept<C: Cpu>(self) -> Result<SigStack, Errno> {
        let disarms = self.flags.only(SigStackFlag::AUTODISARM.into());
        match self.flags.disables() {
            None => Err(Errno::EINVAL),
            Some(true) => Ok(self.disabled()),
            Some(false) if self.is_long_enough::<C>() || wrong!(AnyStackIsLongEnough) => {
                Ok(SigStack::new(self.base, disarms, self.len))
            }
            Some(false) => Err(Errno::ENOMEM),
        }
    }
    /// Whether a thread with this `sp` is on it. `sp` can be where the stack ends, because it's empty then, but not where it
    /// begins. With `AUTODISARM` a thread is never on it, because a handler begins without one.
    pub fn is_under(self, sp: Word) -> bool {
        let used = sp.0.checked_sub(self.base.0);
        let inside =
            used.is_some_and(|used| (used > 0 || wrong!(AFullStackIsInUse)) && used <= self.len.0);
        inside && !self.flags.has(SigStackFlag::AUTODISARM)
    }
    /// What `sigaltstack` says about it to a thread with this `sp`.
    #[must_use]
    pub fn seen_from(self, sp: Word) -> SigStack {
        if self.is_under(sp) {
            let flags = self.flags.with(SigStackFlag::ONSTACK);
            return SigStack { flags, ..self };
        }
        self
    }
    /// If not, sigaltstack(2) answers ENOMEM. For a stack that is [`disabled`](SigStackFlags::disables) any length will do.
    pub fn is_long_enough<C: Cpu>(self) -> bool {
        self.len.0 >= C::SHORTEST_SIGNAL_STACK
    }
    /// Whether this alternate stack is currently disabled (`SS_DISABLE`).
    pub fn is_disabled(self) -> bool {
        self.flags.has(SigStackFlag::DISABLE)
    }
    /// Whether this alternate stack disarms itself on signal handler entry (`SS_AUTODISARM`).
    pub fn is_autodisarm(self) -> bool {
        self.flags.has(SigStackFlag::AUTODISARM)
    }
}

/// `si_code` inside `siginfo_t`: why a signal was sent or raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigCode(i32);
impl SigCode {
    /// Sent by `kill(2)` (`SI_USER`).
    pub const USER: SigCode = SigCode(0);
    /// Sent by `tkill(2)` or `tgkill(2)` (`SI_TKILL`).
    pub const TKILL: SigCode = SigCode(-6);
    /// Sent by the kernel (e.g. signal frame failure on both CPUs, or bad `rt_sigreturn` on x86-64: `SI_KERNEL`).
    pub const KERNEL: SigCode = SigCode(128);
    /// Access error (`SEGV_ACCERR`, reported by arm64 Linux on bad `rt_sigreturn`).
    pub const SEGV_ACCERR: SigCode = SigCode(2);
    /// Nothing is mapped there (`SEGV_MAPERR`). This one and those that follow have their names from sigaction(2), and which mistake gets which
    /// of them is in the records of `faults`.
    pub const SEGV_MAPERR: SigCode = SigCode(1);
    /// The mapping has no such page, because its file ends before it.
    pub const BUS_ADRERR: SigCode = SigCode(2);
    pub const BUS_ADRALN: SigCode = SigCode(1);
    /// Any instruction that arm64 doesn't know or doesn't let a program use.
    pub const ILL_ILLOPC: SigCode = SigCode(1);
    /// The same on x86-64.
    pub const ILL_ILLOPN: SigCode = SigCode(2);
    pub const TRAP_BRKPT: SigCode = SigCode(1);
    pub const TRAP_TRACE: SigCode = SigCode(2);
    pub const FPE_INTDIV: SigCode = SigCode(1);
    pub const FPE_FLTDIV: SigCode = SigCode(3);
    pub const FPE_FLTOVF: SigCode = SigCode(4);
    pub const FPE_FLTUND: SigCode = SigCode(5);
    pub const FPE_FLTRES: SigCode = SigCode(6);
    pub const FPE_FLTINV: SigCode = SigCode(7);
    /// Bare: the signed C `si_code` integer.
    pub const fn get(self) -> i32 {
        self.0
    }
    /// Only the kernel says so, or `tkill`. A program may tell it to nobody but itself: rt_sigqueueinfo(2).
    pub fn is_the_kernels(self) -> bool {
        self.0 >= 0 || self == SigCode::TKILL
    }
    /// Whether Linux knows what the code says of this signal *(record: `told_with_signals-codes`)*.
    fn is_known_for(self, signal: Option<Signal>) -> bool {
        let highest = match signal {
            Some(Signal::SIGILL) => 11,
            Some(Signal::SIGBUS) => 5,
            Some(Signal::SIGFPE) => 15,
            Some(Signal::SIGSEGV) => 10,
            Some(Signal::SIGSYS) => 2,
            _ => 6,
        };
        self.0 == -60 || (-7..=highest).contains(&self.0) || self == SigCode::KERNEL
    }
}

record! {
    /// Room for the `siginfo_t` of sigaction(2), which is 128 bytes long.
    ///
    /// Bare: `gap` and `rest` are 0, and nobody reads them as anything.
    pub struct SigInfo {
        pub(crate) what: SigWhat,
        gap: u32,
        pub(crate) child: SigChild,
        pub(crate) value: SigValue,
        rest: [u64; 10],
    }
    /// Which signal it's about, and why it came.
    ///
    /// Bare: `signal`, `errno` and `code` are as C has them. Only one place fills them in, each by its name.
    pub struct SigWhat {
        pub(crate) signal: u32,
        pub(crate) errno: u32,
        pub(crate) code: u32,
    }
    /// Which child, whose it was, and its code or the signal that ended it.
    ///
    /// Bare: `pid` and `status` are as C has them. Only one place fills them in, each by its name.
    pub struct SigChild {
        pub(crate) pid: u32,
        pub(crate) user: Uid,
        pub(crate) status: u32,
    }
}
record! {
    /// What `sigqueue` brings along, and all else that Linux takes from a program. What it means goes by the code, and only the receiver knows.
    pub struct SigValue(pub(crate) [u32; 5]);
}
const _: () = {
    laid_out(size_of::<SigInfo>() == 128);
    laid_out(offset_of!(SigInfo, rest) == 48);
    laid_out(offset_of!(SigInfo, what) == 0);
    laid_out(offset_of!(SigInfo, child) == 16);
};
impl SigInfo {
    /// All-zero `siginfo_t`.
    pub const EMPTY: SigInfo = SigInfo {
        what: SigWhat {
            signal: 0,
            errno: 0,
            code: 0,
        },
        gap: 0,
        child: SigChild {
            pid: 0,
            user: Uid(0),
            status: 0,
        },
        value: SigValue([0; 5]),
        rest: [0; 10],
    };
    /// It came, and nobody can say from whom: too many wait already *(record: `told_with_signals-full`)*.
    pub const fn of_nobody(signal: Signal) -> SigInfo {
        SigInfo {
            what: SigWhat {
                signal: signal.get() as u32,
                ..SigInfo::EMPTY.what
            },
            ..SigInfo::EMPTY
        }
    }
    /// What a program has said with a signal: rt_sigqueueinfo(2). The number is the kernel's, and what is behind the first 48 bytes is 0 *(record:
    /// `told_with_signals`)*.
    pub const fn of_said(signal: Signal, said: SaidInfo) -> SigInfo {
        let SaidInfo {
            what,
            gap,
            child,
            value,
        } = said;
        SigInfo {
            what: SigWhat {
                signal: signal.get() as u32,
                ..what
            },
            gap,
            child,
            value,
            rest: [0; 10],
        }
    }
    /// `None` is E2BIG: something is behind the first 48 bytes, and Linux doesn't know the code *(record: `told_with_signals-codes`)*.
    pub fn said_with(self, signal: Option<Signal>) -> Option<SaidInfo> {
        let is_known = SigCode(self.what.code.cast_signed()).is_known_for(signal);
        if self.rest != [0; 10] && !is_known {
            return None;
        }
        Some(SaidInfo {
            what: self.what,
            gap: self.gap,
            child: self.child,
            value: self.value,
        })
    }
    /// `siginfo_t` for a signal sent by a process (`kill`, `tkill`, `tgkill`, `SIGPIPE`). Without a number the sender is outside of
    /// the container, and that is process 0.
    pub const fn sent(signal: Signal, code: SigCode, pid: Option<Pid>, user: Uid) -> SigInfo {
        let pid = match pid {
            Some(pid) => pid.get(),
            None => 0,
        };
        SigInfo {
            what: SigWhat {
                signal: signal.get() as u32,
                errno: 0,
                code: code.0.cast_unsigned(),
            },
            child: SigChild {
                pid,
                user,
                status: 0,
            },
            ..SigInfo::EMPTY
        }
    }
    /// `siginfo_t` for a fault or kernel-generated signal with an associated address (`si_addr`).
    pub const fn fault(signal: Signal, code: SigCode, addr: Word) -> SigInfo {
        SigInfo {
            what: SigWhat {
                signal: signal.get() as u32,
                errno: 0,
                code: code.0.cast_unsigned(),
            },
            child: SigChild {
                pid: low_half(addr.0),
                user: Uid(low_half(addr.0 >> 32)),
                status: 0,
            },
            ..SigInfo::EMPTY
        }
    }
}
impl SigInfo {
    /// What a handler for SIGCHLD hears, or for the signal that `clone` has asked for instead: the same as `waitid` says of that child, with this
    /// signal's number. sigaction(2) has two more numbers behind it, for how long the child has run. Nobody has written that yet, so they are 0.
    pub const fn of_a_child(signal: Signal, news: ChildNews) -> SigInfo {
        let ChildNews { what, child } = news;
        SigInfo {
            what: SigWhat {
                signal: signal.get() as u32,
                ..what
            },
            child,
            ..SigInfo::EMPTY
        }
    }
}
/// What a program says with a signal: the first 48 bytes of a [`SigInfo`]. Its number is what the call says, and not what stands there.
///
/// Bare: nobody reads `gap` as anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaidInfo {
    what: SigWhat,
    gap: u32,
    child: SigChild,
    value: SigValue,
}
impl SaidInfo {
    pub const fn code(&self) -> SigCode {
        SigCode(self.what.code.cast_signed())
    }
    /// Whether it says that it is of this signal, or of 0 for none.
    pub fn names(&self, signal: Option<Signal>) -> bool {
        self.what.signal == signal.map_or(0, |signal| signal.get() as u32)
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
    /// `CLD_EXITED`, `CLD_KILLED`, `CLD_STOPPED` and `CLD_CONTINUED`.
    const EXITED: u32 = 1;
    const KILLED: u32 = 2;
    const STOPPED: u32 = 5;
    const CONTINUED: u32 = 6;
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

    /// The status is a code or a signal. For one that goes on it's SIGCONT: sigaction(2).
    pub fn new(pid: Pid, user: Uid, did: impl Into<ChildDid>) -> ChildNews {
        let (code, status) = match did.into() {
            ChildDid::Ended(Status::Exited(code)) => (Self::EXITED, code.get()),
            ChildDid::Ended(Status::Signalled(signal)) => (Self::KILLED, signal.get()),
            ChildDid::Stopped(signal) => (Self::STOPPED, signal.get()),
            ChildDid::WentOn => (Self::CONTINUED, Signal::SIGCONT.get()),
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
