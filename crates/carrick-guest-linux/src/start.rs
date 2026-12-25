//! What a C library asks for before `main`, and what a program can ask about the system.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, GetrandomBuffer, LengthOf, LinuxRegs, NotCopied, Place, PlaceOrNull, STACK, Text,
    Undecided,
    args::not_copied,
    arguments,
    linux::{Early, LinuxThread},
    process, signal,
    write::split,
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Answer, ArchPrctl, ByteCount, Dumpable, Errno, GetrandomFlags, HOST_NAME, Limit, Limits, Prctl,
    Resource, Rlimit, RobustList, ThreadName, Tid, UtsText, Utsname, Word,
};
use carrick_mem::{AccessError, Sys, Transfer, UserRange};
use carrick_sync::{At, Law, Level, Locked, ObjectL, Top};
use carrick_wire::{Count, Racy, must, wrong};
use core::ffi::CStr;

pub(crate) struct OfProcess<S: Sys> {
    allowed: Locked<Allowed, ObjectL, S>,
}
/// What a process may.
struct Allowed {
    limits: Limits,
    dumpable: Dumpable,
}
impl Law for Allowed {
    /// Each limit has a law of its own, and [`Rlimit::may_become`] is that.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfProcess<S> {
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
    pub(crate) fn limit(&self, at: &mut At<'_, Top>, of: Resource) -> Rlimit {
        self.allowed.with(at, |may, _| may.limits.of(of))
    }
    /// How much of its memory the program may lock.
    pub(crate) fn locked_memory(&self, at: &mut At<'_, Top>) -> Limit {
        self.limit(at, Resource::LockedMemory).soft
    }
    /// Whether a signal that ends the process may leave a core file: `RLIMIT_CORE` and `PR_SET_DUMPABLE`, core(5).
    pub(crate) fn may_leave_a_core(&self, at: &mut At<'_, Top>) -> bool {
        self.allowed.with(at, |may, _| {
            let wants = may.dumpable == Dumpable::Yes || wrong!(ACoreThatNobodyWants);
            wants && may.limits.of(Resource::Core).soft != Limit(0)
        })
    }
    /// For the next program. The limits stay: getrlimit(2). But it may leave a core file again: execve(2). Not so on Linux if it has
    /// rights that the old one hadn't, and here no program has any of its own.
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        if !wrong!(ANewProgramLeavesNoCore) {
            self.allowed.with(at, |may, _| may.dumpable = Dumpable::Yes)
        }
    }
    /// For a child: getrlimit(2). PR_SET_DUMPABLE(2const) says nothing of a child, and on real Linux that has its parent's too.
    pub(crate) fn copy(&self, at: &mut At<'_, Top>) -> Self {
        let (mut limits, mut dumpable) = self.allowed.with(at, |may, _| (may.limits, may.dumpable));
        if wrong!(AChildHasTheFirstLimits) {
            limits = Limits::new(first_limit)
        }
        if wrong!(EveryChildMayLeaveACore) {
            dumpable = Dumpable::Yes
        }
        if wrong!(AChildHasOneFirstLimit) {
            limits.set(Resource::LockedMemory, first_limit(Resource::LockedMemory))
        }
        let allowed = Locked::new(Allowed { limits, dumpable });
        OfProcess { allowed }
    }
}
impl<S: Sys> Default for OfProcess<S> {
    fn default() -> Self {
        let allowed = Locked::new(Allowed {
            limits: Limits::new(first_limit),
            dumpable: Dumpable::Yes,
        });
        OfProcess { allowed }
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

pub(crate) struct OfThread<S: Sys> {
    robust: Locked<Robust, ObjectL, S>,
    name: Locked<Called, ObjectL, S>,
}
/// Where the list of the locks begins that a thread still has when it ends, as it says itself. Nobody looks there yet: that
/// comes with the futexes in slice 4.
struct Robust(Word);
impl Law for Robust {
    /// Linux takes any number.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What it is called. So far only the thread itself can ask: `/proc` comes later.
struct Called(ThreadName);
impl Law for Called {
    /// [`ThreadName`] has all that there is to say.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfThread<S> {
    fn new(robust: Word, name: ThreadName) -> Self {
        OfThread {
            robust: Locked::new(Robust(robust)),
            name: Locked::new(Called(name)),
        }
    }
    pub(crate) fn is_called(&self, at: &mut At<'_, Top>, name: ThreadName) {
        self.name.with(at, |now, _| now.0 = name)
    }
    fn name(&self, at: &mut At<'_, Top>) -> ThreadName {
        self.name.with(at, |now, _| now.0)
    }
    /// For the next program, which has this name. The list was in the memory of the old one, so it goes: get_robust_list(2).
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>, name: ThreadName) {
        if !wrong!(ARobustListStays) {
            self.robust.with(at, |now, _| now.0 = Word::ZERO)
        }
        if !wrong!(ANewProgramKeepsTheOldName) {
            self.is_called(at, name)
        }
    }
    /// For the first thread of a child. It is called as whoever has forked, and it has no robust list, whatever its parent has. No man
    /// page says so, but real Linux does.
    pub(crate) fn for_a_child(&self, at: &mut At<'_, Top>) -> Self {
        let mut robust = Word::ZERO;
        if wrong!(AChildHasItsParentsRobustList) {
            robust = self.robust.with(at, |now, _| now.0)
        }
        let mut name = self.name(at);
        if wrong!(AChildHasNoName) {
            name = ThreadName::new(&[])
        }
        OfThread::new(robust, name)
    }
}
impl<S: Sys> Default for OfThread<S> {
    /// For a container's first thread. It gets its name with its program.
    fn default() -> Self {
        OfThread::new(Word::ZERO, ThreadName::new(&[]))
    }
}

arguments! {
    pub(crate) struct ArchPrctlArgs {
        code: ArchPrctl | EINVAL,
        address: Arg,
    }
}
/// arch_prctl(2). The code (EINVAL) comes before the address. That is where a segment begins from now on, and EPERM if it's
/// outside the user half, or it's the place for the answer, and EFAULT if there is none.
pub(crate) fn arch_prctl<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: ArchPrctlArgs,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let ArchPrctlArgs { code, address } = args;
    let (code, address) = (code.read()?, address.read());
    // Only x86-64 has this call, and there each of them is something.
    let base = <S::A as Arch>::Regs::base;
    match code {
        ArchPrctl::Set(which) => {
            let to = match address.address() {
                Some(to) => to,
                None if wrong!(ABadPointerIsForgotten) => return Ok(()),
                None => return Err(Errno::EPERM.into()),
            };
            let mut done = None;
            cx.extra(|extra| done = base(extra, which).map(|base| base.set(to)));
            Ok(done.ok_or(Errno::EINVAL)?)
        }
        ArchPrctl::Get(which) => {
            let mut now = None;
            cx.extra(|extra| now = base(extra, which).map(|base| base.get()));
            Ok(address.place().put(cx, now.ok_or(Errno::EINVAL)?)?)
        }
        ArchPrctl::Cpuid | ArchPrctl::States | ArchPrctl::ShadowStack => Err(Early::Unwritten),
    }
}
arguments! {
    pub(crate) struct PrctlArgs {
        operation: Prctl,
        value: Arg,
    }
}
/// prctl(2), so far only for what the thread is called, and for whether the process may leave a core file.
///
/// Every other operation is EINVAL, as Linux says it of one that it doesn't know. So a program goes on as on an older Linux. But some
/// of them Linux does know, and nobody can tell which the program meant. So each of them is counted.
pub(crate) fn prctl<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PrctlArgs,
) -> Result<Answer, Early> {
    let allowed = &me.process.start.allowed;
    match args.operation.read() {
        Prctl::Dumpable => Ok(allowed.with(&mut cx.at, |may, _| may.dumpable).into()),
        Prctl::SetDumpable => {
            let to = args.value.read().read(Errno::EINVAL)?;
            allowed.with(&mut cx.at, |may, _| may.dumpable = to);
            Ok(().into())
        }
        Prctl::SetName => {
            let name = name_at(cx, args.value.read().text())?;
            me.start.is_called(&mut cx.at, name);
            Ok(().into())
        }
        Prctl::Name => {
            let name = me.start.name(&mut cx.at);
            args.value.read().place().put(cx, name)?;
            Ok(().into())
        }
        Prctl::Another => {
            if !wrong!(AnotherOperationIsNoGap) {
                S::count(Count::UnknownCall)
            }
            Err(Errno::EINVAL.into())
        }
    }
}
/// Linux looks at no more bytes than a name can have. So what is behind them may be a hole.
fn name_at<S: Sys>(cx: &mut Cx<'_, S>, mut from: Text) -> Result<ThreadName, NotCopied> {
    let (mut all, mut len) = ([0; ThreadName::LONGEST], 0usize);
    while let Some(into) = all.get_mut(len..).filter(|left| !left.is_empty()) {
        let come = from.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(|why| not_copied(cx, why))?;
        if come.contains(&0) && !wrong!(ANameGoesOnBehindItsZero) {
            break;
        }
        len = len.saturating_add(come.len())
    }
    Ok(ThreadName::new(&all))
}
arguments! {
    pub(crate) struct SetTidAddressArgs { at: Word }
}
/// set_tid_address(2). It answers who the caller is, and it never fails.
///
/// The word there becomes 0 when the thread ends, but only if somebody else has the same memory. Nobody has that before
/// slice 4, so nobody keeps the place yet. A child has none, whatever its parent has said (asked on 7.0).
pub(crate) fn set_tid_address<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SetTidAddressArgs,
) -> Result<Tid, Early> {
    let Word { .. } = args.at.read();
    process::gettid(cx, me)
}
arguments! {
    pub(crate) struct SetRobustListArgs {
        head: Word,
        len: LengthOf<RobustList>,
    }
}
/// set_robust_list(2). Only the length can be wrong (EINVAL). Linux doesn't look where the list is.
pub(crate) fn set_robust_list<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SetRobustListArgs,
) -> Result<(), Early> {
    args.len.read()?;
    let head = args.head.read();
    (me.start.robust).with(&mut cx.at, |now, _| now.0 = head);
    Ok(())
}
arguments! {
    pub(crate) struct GetRobustListArgs {
        who: Option<Tid> | ESRCH,
        head: Place<Word>,
        len: Place<Word>,
    }
}
/// get_robust_list(2). An `Option<Tid>` says whose, and `None` is the caller. Nobody there (ESRCH) comes before the places
/// (EFAULT). The length goes first: if that place is bad, there is no `head` either, and if only `head` is, the length is
/// there.
///
/// Whoever names somebody else hears that this isn't written: see [`is_the_caller`].
pub(crate) fn get_robust_list<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetRobustListArgs,
) -> Result<(), Early> {
    is_the_caller(me, args.who.read()?)?;
    let head = me.start.robust.with(&mut cx.at, |now, _| now.0);
    let len = Word::from(size_of::<RobustList>() as u64);
    args.len.read().put(cx, len)?;
    args.head.read().put(cx, head)?;
    Ok(())
}
arguments! {
    pub(crate) unwritten struct RseqArgs {
        area: Undecided,
        len: Undecided,
        flags: Undecided,
        signature: Undecided,
    }
}
/// It comes in slice 4. Whoever only remembered the area would promise a program what it doesn't do: Linux writes the CPU's
/// number there each time that the thread moves. ENOSYS is what a program hears from an old Linux, so each knows what to do.
///
/// `rseq` has no man page, and nobody has asked Linux yet which of its mistakes comes first.
pub(crate) fn rseq<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: RseqArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) struct Prlimit64Args {
        who: Option<Tid> | ESRCH,
        what: Resource | EINVAL,
        new: PlaceOrNull<Rlimit>,
        old: PlaceOrNull<Rlimit>,
    }
}
/// prlimit(2). An `Option<Tid>` says whose, and `None` is the caller.
///
/// Linux's order: the new limit (EFAULT), who (ESRCH), what (EINVAL), then what is in the new limit (EINVAL, EPERM). If the
/// place for the old one is bad, it's EFAULT, and the new one holds all the same.
///
/// A limit that a program sets has to hold. So as long as [`nobody_holds_it`], setting it isn't written. Nor is another
/// process's: see [`is_the_caller`].
pub(crate) fn prlimit64<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Prlimit64Args,
) -> Result<(), Early> {
    let new = args.new.read().map(|from| from.get(cx)).transpose()?;
    is_the_caller(me, args.who.read()?)?;
    let what = args.what.read()?;
    let old = me.process.start.allowed.with(&mut cx.at, |may, _| {
        let old = may.limits.of(what);
        if let Some(new) = new {
            old.may_become(new)?;
            if new != old && nobody_holds_it(what) {
                return Err(Early::Unwritten);
            }
            may.limits.set(what, new)
        }
        Ok(old)
    })?;
    if let Some(to) = args.old.read() {
        to.put(cx, old)?
    }
    Ok(())
}
/// It may name itself. A call about anybody else isn't written, whether that is its child, its parent or nobody at all. On Linux
/// it's ESRCH only for nobody, and a child that has ended is somebody until its parent has waited for it.
fn is_the_caller<S: Sys>(me: &LinuxThread<S>, who: Option<Tid>) -> Result<(), Early> {
    let own = Tid::first_of(me.process.family.member.pid());
    match who {
        Some(other) if other != own && !wrong!(EverybodyIsTheCaller) => Err(Early::Unwritten),
        _ => Ok(()),
    }
}
/// Whether a program could go over such a limit and nobody would notice. Whoever makes something that a limit counts looks
/// here.
fn nobody_holds_it(what: Resource) -> bool {
    match what {
        // Nobody counts a process's memory, its time or its children yet.
        Resource::Cpu | Resource::Data | Resource::Processes | Resource::AddressSpace => {
            !wrong!(ALimitThatNobodyHolds)
        }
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
arguments! {
    pub(crate) struct GetrandomArgs {
        to(at, len): GetrandomBuffer,
        flags: GetrandomFlags | EINVAL,
    }
}
/// So many random bytes cross the kernel's own stack at once. That is small.
const PIECE: usize = 512;
/// getrandom(2). The flags (EINVAL) come before the buffer (EFAULT), which is a `buffer_of_getrandom`.
///
/// If there is a hole in the buffer, the program gets every byte before it, and hears how many. It's EFAULT only if that
/// is none. So it is on Linux, but on arm64 that may stop a few bytes earlier. `write` is another matter: it takes a page
/// whole or not at all.
pub(crate) fn getrandom<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetrandomArgs,
) -> Result<ByteCount, Early> {
    let GetrandomArgs { to, flags } = args;
    flags.read()?;
    let to = to.read()?;
    let mut bytes = [0; PIECE];
    let done = random_bytes(cx, me, to, &mut bytes);
    // The program's keys may be among the last ones. These writes are volatile, or the compiler would leave them out.
    Racy::of(&mut bytes).copy_from(&[0; PIECE]);
    done
}
/// Through `bytes`, which still has some of them afterwards.
///
/// Bare: random bytes, which mean nothing to us.
fn random_bytes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    mut rest: UserRange,
    bytes: &mut [u8; PIECE],
) -> Result<ByteCount, Early> {
    let mut done = 0usize;
    while !rest.is_empty() {
        let (piece, later) = split(rest, PIECE);
        rest = later;
        let ours = must(bytes.get_mut(..piece.len()), "a piece is no longer");
        if done == 0 || !wrong!(EveryPieceIsTheSame) {
            cx.kernel().random(&mut cx.at, ours)
        }
        let mut to = Transfer::new(&cx.space, piece);
        match to.put(&mut cx.at, &cx.me, &Racy::of(ours)) {
            Ok(()) => done = done.saturating_add(piece.len()),
            Err(AccessError::Fault { done: some }) if done > 0 || some > 0 => {
                if wrong!(AHoleLosesTheCount) {
                    return Err(Errno::EFAULT.into());
                }
                done = done.saturating_add(some);
                break;
            }
            Err(why) => return Err(not_copied(cx, why).into()),
        }
        // It can go on for 2 GiB, and nothing in it waits.
        if !rest.is_empty() && !wrong!(RandomNeverBreathes) {
            signal::breathe(cx, me)?
        }
    }
    Ok(ByteCount::capped(done))
}
arguments! {
    pub(crate) struct UnameArgs { to: Place<Utsname> }
}
/// Which Linux a program thinks this is. The only place that has it.
///
/// Programs compare the numbers with what they need, so they are those of a real one. And it says that it's carrick.
const RELEASE: &CStr = c"6.12.0-carrick";
/// uname(2). The host's name is ours until there are UTS namespaces, and "(none)" is what Linux says without a domain.
pub(crate) fn uname<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: UnameArgs,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let text = |text: &CStr| must(UtsText::new(text), "all of ours are short");
    let names = Utsname {
        system: text(c"Linux"),
        node: text(HOST_NAME),
        release: text(RELEASE),
        version: text(c"#1 SMP"),
        machine: text(<S::A as Arch>::Regs::PLATFORM),
        domain: text(c"(none)"),
    };
    args.to.read().put(cx, names)?;
    Ok(())
}
