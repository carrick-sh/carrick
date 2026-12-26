//! What a thread says about itself with prctl(2), and which of it a child has too, or the next program. `records` has what only one
//! operation takes, and whether there may be a core file or new rights.
//!
//! The man pages don't say what a child has of all this. Where this file does, Linux 6.12 was asked, on x86-64.
use crate::{Answer, Dumpable, FromAnyArg, FromArg, Signal, call::only_here::OnlyHere};
use carrick_wire::{record, wrong};
use core::fmt;

/// All that a thread has said. Before slice 4 a process has one thread, so nobody has to know yet what is the whole process's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Itself {
    pub at_its_parents_end: AtItsParentsEnd,
    pub orphans: Orphans,
    pub keeps_rights: KeepsRights,
    late: TimerSlack,
    /// What the thread began with. An `execve` doesn't change it.
    late_at_first: TimerSlack,
    pub broken_memory: BrokenMemory,
}
impl Itself {
    /// For the first process of a container.
    pub const FIRST: Itself = Itself {
        at_its_parents_end: AtItsParentsEnd(None),
        orphans: Orphans::GoOn,
        keeps_rights: KeepsRights::No,
        late: TimerSlack::FIRST,
        late_at_first: TimerSlack::FIRST,
        broken_memory: BrokenMemory::AsTheMachine,
    };
    /// It gets no signal, and no orphans. All else is as its parent has it, and that is also what its timers were at first.
    pub fn for_a_child(self) -> Itself {
        let mut child = Itself {
            at_its_parents_end: AtItsParentsEnd(None),
            orphans: Orphans::GoOn,
            late_at_first: self.late,
            ..self
        };
        if wrong!(AChildGetsItsParentsSignal) {
            child.at_its_parents_end = self.at_its_parents_end
        }
        if wrong!(AChildGetsOrphansToo) {
            child.orphans = self.orphans
        }
        if wrong!(AChildsTimersBeginAnew) {
            (child.late, child.late_at_first) = (TimerSlack::FIRST, TimerSlack::FIRST)
        }
        child
    }
    /// After an `execve` a thread has said nothing about its rights. All else stays.
    pub fn for_another_program(self) -> Itself {
        if wrong!(ANewProgramSaysNothing) {
            return Itself::FIRST;
        }
        Itself {
            keeps_rights: if wrong!(ANewProgramKeepsItsRights) {
                self.keeps_rights
            } else {
                KeepsRights::No
            },
            ..self
        }
    }
    pub fn late(self) -> TimerSlack {
        self.late
    }
    /// 0 is the way back to what the thread began with: PR_SET_TIMERSLACK(2const).
    pub fn may_be_late(&mut self, to: TimerSlack) {
        self.late = match to {
            TimerSlack(0) if !wrong!(NoTimeIsATime) => self.late_at_first,
            to => to,
        }
    }
    pub fn secure_bits(self) -> SecureBits {
        SecureBits(self.keeps_rights)
    }
}

/// All that a process has said about its memory. Linux keeps it there. So whoever is in the same memory has said it too, such as a child
/// of `vfork` and its parent (6.12, x86-64: `vforks`, `new_code`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItsMemory {
    pub dumpable: Dumpable,
    pub huge_pages: HugePages,
    new_code: NewCode,
}
impl ItsMemory {
    /// For the first process of a container.
    pub const FIRST: ItsMemory = ItsMemory {
        dumpable: Dumpable::Yes,
        huge_pages: HugePages::MayBe,
        new_code: NewCode::May,
    };
    /// For a child with a copy of the memory.
    #[must_use]
    pub fn copied(self) -> ItsMemory {
        let new_code = if wrong!(ItsChildrenMayNotEither) {
            self.new_code
        } else {
            self.new_code.in_new_memory()
        };
        ItsMemory { new_code, ..self }
    }
    /// For the memory of the next program. That may leave a core file again: execve(2). Not so on Linux if it has rights that the old one
    /// hadn't, and here no program has any of its own.
    #[must_use]
    pub fn for_another_program(self) -> ItsMemory {
        ItsMemory {
            dumpable: Dumpable::Yes,
            huge_pages: self.huge_pages,
            new_code: if wrong!(TheNextProgramMayNotEither) {
                self.new_code
            } else {
                self.new_code.in_new_memory()
            },
        }
    }
    pub fn new_code(self) -> NewCode {
        self.new_code
    }
    /// Once there is no new code, nothing else can be said, not even the same with one bit more: PR_SET_MDWE(2const).
    pub fn may_get_code(&mut self, to: NewCode) -> Result<(), NoWayBack> {
        if self.new_code != NewCode::May && self.new_code != to && !wrong!(NewCodeComesBack) {
            return Err(NoWayBack);
        }
        self.new_code = to;
        Ok(())
    }
}

/// The signal that a process gets when its parent ends: PR_SET_PDEATHSIG(2const). 0 is none. All 64 bits count, unlike those of a
/// signal that `kill` sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtItsParentsEnd(pub Option<Signal>);
impl OnlyHere for AtItsParentsEnd {}
impl FromArg for AtItsParentsEnd {
    fn from_arg(raw: u64) -> Option<AtItsParentsEnd> {
        match raw {
            0 => Some(AtItsParentsEnd(None)),
            _ if wrong!(HalfASignalWillDo) => {
                Signal::from_arg(raw).map(|signal| AtItsParentsEnd(Some(signal)))
            }
            _ => {
                let signal = Signal::new(u32::try_from(raw).ok()?)?;
                Some(AtItsParentsEnd(Some(signal)))
            }
        }
    }
}
/// Who gets the children that a process below this one leaves behind: PR_SET_CHILD_SUBREAPER(2const). Any number but 0 is a yes, and all
/// 64 bits count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orphans {
    ComeHere,
    /// To another process above this one that wants them, or to the first one.
    GoOn,
}
impl OnlyHere for Orphans {}
impl FromAnyArg for Orphans {
    fn from_any_arg(raw: u64) -> Orphans {
        match raw {
            0 => Orphans::GoOn,
            _ => Orphans::ComeHere,
        }
    }
}
record! {
    /// What PR_GET_PDEATHSIG(2const) and PR_GET_CHILD_SUBREAPER(2const) write for the program: an `int`, unlike every other operation
    /// that asks for a number.
    pub struct InAnInt(u32);
}
impl From<AtItsParentsEnd> for InAnInt {
    fn from(AtItsParentsEnd(signal): AtItsParentsEnd) -> InAnInt {
        InAnInt(signal.map_or(0, |signal| signal.get().into()))
    }
}
impl From<Orphans> for InAnInt {
    fn from(orphans: Orphans) -> InAnInt {
        InAnInt(match orphans {
            Orphans::GoOn => 0,
            Orphans::ComeHere => 1,
        })
    }
}

/// Whether a thread keeps its capabilities when it becomes another user: PR_SET_KEEPCAPS(2const). Anything but 0 and 1 is EINVAL. Nobody
/// can become another user yet, so nothing goes by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepsRights {
    No,
    Yes,
}
impl OnlyHere for KeepsRights {}
impl FromArg for KeepsRights {
    fn from_arg(raw: u64) -> Option<KeepsRights> {
        match raw {
            0 => Some(KeepsRights::No),
            1 => Some(KeepsRights::Yes),
            _ if wrong!(AnyNumberKeepsThem) => Some(KeepsRights::Yes),
            _ => None,
        }
    }
}
impl From<KeepsRights> for Answer {
    fn from(keeps: KeepsRights) -> Self {
        Answer::number(match keeps {
            KeepsRights::No => 0,
            KeepsRights::Yes => 1,
        })
    }
}
/// What capabilities(7) calls the securebits. Only one of the bits can be set so far: `SECBIT_KEEP_CAPS`, which is the same as
/// [`KeepsRights`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureBits(pub(crate) KeepsRights);
impl From<SecureBits> for Answer {
    fn from(SecureBits(keeps): SecureBits) -> Self {
        const KEEP_CAPS: u32 = 1 << 4;
        Answer::number(match keeps {
            KeepsRights::No => 0,
            KeepsRights::Yes => KEEP_CAPS,
        })
    }
}

/// One of the 41 capabilities: capabilities(7). Any other number is EINVAL, and all 64 bits count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability(u8);
impl Capability {
    /// `CAP_CHECKPOINT_RESTORE`
    const LAST: u8 = 40;
}
impl OnlyHere for Capability {}
impl FromArg for Capability {
    fn from_arg(raw: u64) -> Option<Capability> {
        let number = u8::try_from(raw).ok()?;
        (number <= Capability::LAST || wrong!(ThereAreMoreCapabilities))
            .then_some(Capability(number))
    }
}
/// Whether a set has a capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsIn {
    No,
    Yes,
}
impl From<IsIn> for Answer {
    fn from(it: IsIn) -> Self {
        Answer::number(match it {
            IsIn::No => 0,
            IsIn::Yes => 1,
        })
    }
}
/// Some capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities(&'static [Capability]);
impl Capabilities {
    /// What root has in a container, and more than that no program there can get. It's what Docker gives it, unless it's told otherwise,
    /// and images are made for that. The ladder compares it with what a program finds under Docker.
    pub const OF_A_CONTAINER: Capabilities = Capabilities(&[
        Capability(0),  // CAP_CHOWN
        Capability(1),  // CAP_DAC_OVERRIDE
        Capability(3),  // CAP_FOWNER
        Capability(4),  // CAP_FSETID
        Capability(5),  // CAP_KILL
        Capability(6),  // CAP_SETGID
        Capability(7),  // CAP_SETUID
        Capability(8),  // CAP_SETPCAP
        Capability(10), // CAP_NET_BIND_SERVICE
        Capability(13), // CAP_NET_RAW
        Capability(18), // CAP_SYS_CHROOT
        Capability(27), // CAP_MKNOD
        Capability(29), // CAP_AUDIT_WRITE
        Capability(31), // CAP_SETFCAP
    ]);
    pub fn has(self, one: Capability) -> IsIn {
        if self.0.contains(&one) || wrong!(RootMayDoAnything) {
            IsIn::Yes
        } else {
            IsIn::No
        }
    }
}
/// As `/proc/PID/status` shows it: 16 hexadecimal digits, with a bit for each capability. proc_pid_status(5), `CapBnd`.
impl fmt::Display for Capabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let all = (0..=Capability::LAST).map(Capability);
        let its = all.filter(|one| self.has(*one) == IsIn::Yes);
        let bits = its.fold(0u64, |bits, Capability(number)| bits | 1 << number);
        write!(f, "{bits:016x}")
    }
}
/// What PR_CAP_AMBIENT(2const) does with the ambient set. Any other number is EINVAL, and all 64 bits count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ambient {
    Has,
    Raise,
    Lower,
    Clear,
}
impl OnlyHere for Ambient {}
impl FromArg for Ambient {
    fn from_arg(raw: u64) -> Option<Ambient> {
        match raw {
            1 => Some(Ambient::Has),
            2 => Some(Ambient::Raise),
            3 => Some(Ambient::Lower),
            4 => Some(Ambient::Clear),
            _ => None,
        }
    }
}

/// How much later than it was asked for a timer of a thread may come: PR_SET_TIMERSLACK(2const). In nanoseconds, and it can be any number.
/// Linux gives 2^64 - 1 back too, although that looks like an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerSlack(pub(crate) u64);
impl TimerSlack {
    /// What the first process of a system has, unless somebody has changed it.
    const FIRST: TimerSlack = TimerSlack(50_000);
}
impl OnlyHere for TimerSlack {}
impl FromAnyArg for TimerSlack {
    fn from_any_arg(raw: u64) -> TimerSlack {
        TimerSlack(raw)
    }
}

/// When a thread hears that some of its memory is broken: PR_MCE_KILL_SET(2const).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenMemory {
    /// Once it uses it.
    Late,
    /// At once.
    Early,
    /// As whoever runs the machine has said.
    AsTheMachine,
}
impl OnlyHere for BrokenMemory {}
impl FromArg for BrokenMemory {
    fn from_arg(raw: u64) -> Option<BrokenMemory> {
        match raw {
            0 => Some(BrokenMemory::Late),
            1 => Some(BrokenMemory::Early),
            2 => Some(BrokenMemory::AsTheMachine),
            _ => None,
        }
    }
}
impl From<BrokenMemory> for Answer {
    fn from(hears: BrokenMemory) -> Self {
        Answer::number(match hears {
            BrokenMemory::Late => 0,
            BrokenMemory::Early => 1,
            BrokenMemory::AsTheMachine => 2,
        })
    }
}
/// What PR_MCE_KILL(2const) does. Any other number is EINVAL, and all 64 bits count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MceKill {
    /// Back to [`BrokenMemory::AsTheMachine`].
    Clear,
    Set,
}
impl OnlyHere for MceKill {}
impl FromArg for MceKill {
    fn from_arg(raw: u64) -> Option<MceKill> {
        match raw {
            0 => Some(MceKill::Clear),
            1 => Some(MceKill::Set),
            _ => None,
        }
    }
}

/// Whether the memory of a process may be in huge pages where it hasn't asked for them: PR_SET_THP_DISABLE(2const). Any number but 0 is
/// a no, and all 64 bits count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HugePages {
    MayBe,
    Never,
}
impl OnlyHere for HugePages {}
impl FromAnyArg for HugePages {
    fn from_any_arg(raw: u64) -> HugePages {
        match raw {
            0 => HugePages::MayBe,
            _ => HugePages::Never,
        }
    }
}
impl From<HugePages> for Answer {
    fn from(huge: HugePages) -> Self {
        Answer::number(match huge {
            HugePages::MayBe => 0,
            HugePages::Never => 1,
        })
    }
}

/// Whether a process may get new code: memory that it can write to and run, or that it can run from now on. PR_SET_MDWE(2const). Any
/// other number is EINVAL, and all 64 bits count.
///
/// It's in [`ItsMemory`], and only [`ItsMemory::may_get_code`] changes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewCode {
    May,
    /// `PR_MDWE_REFUSE_EXEC_GAIN`
    Never,
    /// The same with `PR_MDWE_NO_INHERIT`, and that is only for the memory that it has now.
    NeverHere,
}
impl NewCode {
    /// What is so in the memory of a child, or of the next program: PR_SET_MDWE(2const) has `PR_MDWE_NO_INHERIT` for a child. No page says
    /// that an `execve` ends it too, but Linux does that (6.12, x86-64: `new_code`).
    #[must_use]
    pub fn in_new_memory(self) -> NewCode {
        match self {
            NewCode::NeverHere => NewCode::May,
            its @ (NewCode::May | NewCode::Never) => its,
        }
    }
}
/// It has said something else before: EPERM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoWayBack;
impl OnlyHere for NewCode {}
impl FromArg for NewCode {
    fn from_arg(raw: u64) -> Option<NewCode> {
        match raw {
            0 => Some(NewCode::May),
            1 => Some(NewCode::Never),
            2 if wrong!(OnlyChildrenMay) => Some(NewCode::May),
            3 => Some(NewCode::NeverHere),
            _ => None,
        }
    }
}
impl From<NewCode> for Answer {
    fn from(code: NewCode) -> Self {
        Answer::number(match code {
            NewCode::May => 0,
            NewCode::Never => 1,
            NewCode::NeverHere => 3,
        })
    }
}
