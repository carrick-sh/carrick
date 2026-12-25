//! What a program can ask about any process in its container: its limits, and where its robust list is. It can change the limits too.
//! Beside them is what a process says only about itself: whether it may leave a core file, what it's called, and that no program gives
//! it new rights.
//!
//! The family finds it by the process's number, also once that has ended, until somebody has waited for it. So it's an object of its
//! own, which outlives the process's other parts. And the loom model `families` in `carrick-kernel` compiles this very file with the
//! family's, by its path: whatever it takes from its own crate comes through the first `use`.
use super::{STACK, wrong};
use carrick_linux_abi::{
    Dumpable, Errno, Gid, Limit, Limits, MoreRights, Resource, Rlimit, ThreadName, Uid, Word,
};
use carrick_mem::{Pooled, Sys};
use carrick_sync::{At, Drain, Law, Level, Locked, ObjectL, Top};

pub(crate) struct About<S: Sys> {
    all: Locked<All, ObjectL, S>,
}
struct All {
    limits: Limits,
    dumpable: Dumpable,
    /// Where the list of the locks begins that its thread still has when it ends, as that says itself. Nobody looks there yet: that
    /// comes with the futexes in slice 4. Until then a process has one thread, so what is a thread's is in here once.
    robust_list: Word,
    /// What its thread is called. So far only that itself can ask: `/proc` comes later.
    name: ThreadName,
    /// Its thread's too. Nothing goes by it yet: there is no file here that gives rights to whoever runs it, and no other user.
    more_rights: MoreRights,
}
impl Law for All {
    /// Each limit has a law of its own, and [`Rlimit::may_become`] is that. For the list Linux takes any number, and [`ThreadName`] is
    /// always a good name.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for About<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Why a limit stays as it is.
pub(crate) enum Stays {
    Refused(Errno),
    /// Nobody would hold the new one.
    Unwritten,
}
impl<S: Sys> About<S> {
    fn new(limits: Limits, dumpable: Dumpable, name: ThreadName, more_rights: MoreRights) -> Self {
        let all = All {
            limits,
            dumpable,
            robust_list: Word::ZERO,
            name,
            more_rights,
        };
        About {
            all: Locked::new(all),
        }
    }
    /// For the first process of a container. It gets its name with its program.
    pub(crate) fn first() -> Self {
        let name = ThreadName::new(&[]);
        let limits = Limits::new(first_limit);
        let more_rights = if wrong!(NobodyEverGetsNewRights) {
            MoreRights::Never
        } else {
            MoreRights::Allowed
        };
        About::new(limits, Dumpable::Yes, name, more_rights)
    }
    /// For a child: getrlimit(2), PR_SET_NO_NEW_PRIVS(2const). PR_SET_DUMPABLE(2const) says nothing of a child, and on real Linux that
    /// has its parent's too. So it has the name of whoever has forked. But it has no robust list, whatever its parent has. No man page
    /// says so either.
    pub(crate) fn for_a_child(&self, at: &mut At<'_, Top>) -> Self {
        let (mut limits, mut dumpable, list) = self
            .all
            .with(at, |all, _| (all.limits, all.dumpable, all.robust_list));
        let mut name = self.name(at);
        if wrong!(AChildHasNoName) {
            name = ThreadName::new(&[])
        }
        let mut more_rights = self.more_rights(at);
        if wrong!(AChildMayGetNewRights) {
            more_rights = MoreRights::Allowed
        }
        if wrong!(AChildHasTheFirstLimits) {
            limits = Limits::new(first_limit)
        }
        if wrong!(EveryChildMayLeaveACore) {
            dumpable = Dumpable::Yes
        }
        if wrong!(AChildHasOneFirstLimit) {
            limits.set(Resource::LockedMemory, first_limit(Resource::LockedMemory))
        }
        let child = About::new(limits, dumpable, name, more_rights);
        if wrong!(AChildHasItsParentsRobustList) {
            child.sets_robust_list(at, list)
        }
        child
    }
    pub(crate) fn limit(&self, at: &mut At<'_, Top>, of: Resource) -> Rlimit {
        self.all.with(at, |all, _| all.limits.of(of))
    }
    /// How many descriptors the process may have. One that it has already stays, whatever its number is.
    pub(crate) fn open_files(&self, at: &mut At<'_, Top>) -> Rlimit {
        if wrong!(DescriptorsKeepTheFirstLimit) {
            return first_limit(Resource::OpenFiles);
        }
        let mut limit = self.limit(at, Resource::OpenFiles);
        if wrong!(NobodyOpensMoreThanAtFirst) {
            limit.soft = limit.soft.min(first_limit(Resource::OpenFiles).soft)
        }
        limit
    }
    /// How much of its memory the program may lock.
    pub(crate) fn locked_memory(&self, at: &mut At<'_, Top>) -> Limit {
        self.limit(at, Resource::LockedMemory).soft
    }
    pub(crate) fn dumpable(&self, at: &mut At<'_, Top>) -> Dumpable {
        self.all.with(at, |all, _| all.dumpable)
    }
    pub(crate) fn sets_dumpable(&self, at: &mut At<'_, Top>, to: Dumpable) {
        self.all.with(at, |all, _| all.dumpable = to)
    }
    /// Whether another program may give the process more rights than it has.
    pub(crate) fn more_rights(&self, at: &mut At<'_, Top>) -> MoreRights {
        self.all.with(at, |all, _| all.more_rights)
    }
    pub(crate) fn sets_more_rights(&self, at: &mut At<'_, Top>, to: MoreRights) {
        self.all.with(at, |all, _| all.more_rights = to)
    }
    /// Whether a signal that ends the process may leave a core file: `RLIMIT_CORE` and `PR_SET_DUMPABLE`, core(5).
    pub(crate) fn may_leave_a_core(&self, at: &mut At<'_, Top>) -> bool {
        self.all.with(at, |all, _| {
            let wants = all.dumpable == Dumpable::Yes || wrong!(ACoreThatNobodyWants);
            wants && all.limits.of(Resource::Core).soft != Limit(0)
        })
    }
    /// The limit is this from now on. Gives back what it was before.
    ///
    /// Whatever a program sets has to hold. So as long as [`nobody_holds_it`], a change isn't written.
    pub(crate) fn limits(
        &self,
        at: &mut At<'_, Top>,
        what: Resource,
        new: Rlimit,
    ) -> Result<Rlimit, Stays> {
        self.all.with(at, |all, _| {
            let old = all.limits.of(what);
            old.may_become(new).map_err(Stays::Refused)?;
            if new != old && nobody_holds_it(what, new) {
                return Err(Stays::Unwritten);
            }
            all.limits.set(what, new);
            Ok(old)
        })
    }
    pub(crate) fn robust_list(&self, at: &mut At<'_, Top>) -> Word {
        self.all.with(at, |all, _| all.robust_list)
    }
    /// The same for another process. There is none for it if this one leaves no core file: ptrace(2), "Ptrace access mode checking". Who
    /// has CAP_SYS_PTRACE may look on Linux, and here nobody has that.
    pub(crate) fn robust_list_for_another(&self, at: &mut At<'_, Top>) -> Option<Word> {
        self.all.with(at, |all, _| {
            let may_look = all.dumpable == Dumpable::Yes || wrong!(EverybodyMayLook);
            may_look.then_some(all.robust_list)
        })
    }
    pub(crate) fn sets_robust_list(&self, at: &mut At<'_, Top>, to: Word) {
        self.all.with(at, |all, _| all.robust_list = to)
    }
    pub(crate) fn is_called(&self, at: &mut At<'_, Top>, name: ThreadName) {
        self.all.with(at, |all, _| all.name = name)
    }
    pub(crate) fn name(&self, at: &mut At<'_, Top>) -> ThreadName {
        self.all.with(at, |all, _| all.name)
    }
    /// For the next program, which has this name. The limits stay, getrlimit(2), and so does what the process says
    /// about new rights. But it may leave a core file again: execve(2). Not so
    /// on Linux if it has rights that the old one hadn't, and here no program has any of its own.
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>, name: ThreadName) {
        // Both at once: nobody else may see the old list because the new program lets everybody look.
        self.all.with(at, |all, _| {
            if !wrong!(ANewProgramLeavesNoCore) {
                all.dumpable = Dumpable::Yes
            }
            if !wrong!(ARobustListStays) {
                all.robust_list = Word::ZERO
            }
            if !wrong!(ANewProgramKeepsTheOldName) {
                all.name = name
            }
            if wrong!(ANewProgramMayGetNewRights) {
                all.more_rights = MoreRights::Allowed
            }
        })
    }
    /// The memory goes that the list was in: the process gets another program, get_robust_list(2), or has ended. Whoever asks after that
    /// hears of none (Linux 6.12, x86-64).
    pub(crate) fn has_no_list<H: Level>(&self, at: &mut At<'_, H>) {
        self.all.with(at, |all, _| all.robust_list = Word::ZERO)
    }
}

/// The limits that a program begins with: what the programs had that made the records in `carrick-ladder/native`: `surroundings` in `tests/native.rs`.
pub fn first_limit(of: Resource) -> Rlimit {
    let both = |of| Rlimit {
        soft: Limit(of),
        hard: Limit(of),
    };
    let without = Rlimit {
        soft: Limit::INFINITY,
        hard: Limit::INFINITY,
    };
    match of {
        Resource::Stack => Rlimit {
            soft: Limit(STACK as u64),
            ..without
        },
        Resource::Core => Rlimit {
            soft: Limit(0),
            ..without
        },
        Resource::OpenFiles => Rlimit {
            soft: Limit(1024),
            hard: Limit(1 << 19),
        },
        Resource::LockedMemory => both(8 << 20),
        Resource::PendingSignals => both(1 << 16),
        Resource::MessageQueues => both(819_200),
        Resource::Nice | Resource::RealtimePriority => both(0),
        Resource::Cpu
        | Resource::FileSize
        | Resource::Data
        | Resource::Rss
        | Resource::Processes
        | Resource::AddressSpace
        | Resource::FileLocks
        | Resource::RealtimeTime => without,
    }
}
/// So many seconds, 136 years, that a process with one thread can't use up. It's [`Resource::Cpu`]'s unit.
const NEVER_USED: Limit = Limit(1 << 32);
/// Whose every process is: root. There are no users yet, and no call to become one. Whoever writes that gives each process its own,
/// and then this goes. So nothing builds that relied on it.
pub(crate) const EVERYBODY: Uid = Uid(0);
/// The same for its group.
pub(crate) const EVERYBODYS_GROUP: Gid = Gid(0);
/// Whether a program could go over such a limit and nobody would notice. Whoever makes something that a limit counts looks
/// here.
fn nobody_holds_it(what: Resource, new: Rlimit) -> bool {
    match what {
        // Nobody counts how much CPU time a process has had, before slice 4.
        Resource::Cpu => new.soft.0 < NEVER_USED.0 && !wrong!(ALimitOnTimeIsForgotten),
        // `memory` goes by them.
        Resource::Data | Resource::AddressSpace => false,
        // It isn't for root: getrlimit(2).
        Resource::Processes => EVERYBODY != Uid(0),
        // For the next program, as on Linux. This one has its stack already, and that stays as long as it is.
        Resource::Stack => false,
        // `descriptors` goes by it.
        Resource::OpenFiles => false,
        // Linux goes by it no more: getrlimit(2).
        Resource::Rss => false,
        // There is nothing yet that a program could have too much of.
        Resource::FileSize
        | Resource::Core
        | Resource::LockedMemory
        | Resource::FileLocks
        | Resource::PendingSignals
        | Resource::MessageQueues
        | Resource::Nice
        | Resource::RealtimePriority
        | Resource::RealtimeTime => false,
    }
}
