//! What a C library asks for before `main`, and what a program can ask about the system.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, GetrandomBuffer, LengthOf, LinuxRegs, NotCopied, Place, PlaceOrNull, Text, Undecided,
    about::{About, Stays},
    args::not_copied,
    arguments,
    linux::{Early, LinuxThread},
    process, signal,
    write::split,
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Answer, ArchPrctl, ByteCount, Errno, GetrandomFlags, HOST_NAME, MoreRights, Prctl, Resource,
    Rlimit, RobustList, ThreadName, Tid, UtsText, Utsname, Word, Zero,
};
use carrick_mem::{AccessError, Ref, Sys, Transfer, UserRange};
use carrick_wire::{Count, Racy, must, wrong};
use core::ffi::CStr;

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
        third: Arg,
        fourth: Arg,
        fifth: Arg,
    }
}
/// prctl(2), so far only for what the thread is called, for whether the process may leave a core file, and whether another program may
/// give it more rights. What the last one doesn't need has to be 0. The others take anything there.
///
/// Every other operation is EINVAL, as Linux says it of one that it doesn't know. So a program goes on as on an older Linux. But some
/// of them Linux does know, and nobody can tell which the program meant. So each of them is counted.
pub(crate) fn prctl<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PrctlArgs,
) -> Result<Answer, Early> {
    match args.operation.read() {
        Prctl::Dumpable => Ok(me.about().dumpable(&mut cx.at).into()),
        Prctl::SetDumpable => {
            let to = args.value.read().read(Errno::EINVAL)?;
            me.about().sets_dumpable(&mut cx.at, to);
            Ok(().into())
        }
        Prctl::SetName => {
            let name = name_at(cx, args.value.read().text())?;
            me.about().is_called(&mut cx.at, name);
            Ok(().into())
        }
        Prctl::Name => {
            let name = me.about().name(&mut cx.at);
            args.value.read().place().put(cx, name)?;
            Ok(().into())
        }
        Prctl::SetNoNewPrivs => {
            let to: MoreRights = args.value.read().read(Errno::EINVAL)?;
            let others = [args.third, args.fourth, args.fifth];
            others.into_iter().try_for_each(|one| zero(one.read()))?;
            me.about().sets_more_rights(&mut cx.at, to);
            Ok(().into())
        }
        Prctl::NoNewPrivs => {
            let others = [args.value, args.third, args.fourth, args.fifth];
            others.into_iter().try_for_each(|one| zero(one.read()))?;
            Ok(me.about().more_rights(&mut cx.at).into())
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
fn zero(what: Arg) -> Result<(), Errno> {
    what.read::<Zero>(Errno::EINVAL).map(|_| ())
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
    me.about().sets_robust_list(&mut cx.at, head);
    Ok(())
}
arguments! {
    pub(crate) struct GetRobustListArgs {
        who: Option<Tid> | ESRCH,
        head: Place<Word>,
        len: Place<Word>,
    }
}
/// get_robust_list(2). An `Option<Tid>` says whose, and `None` is the caller. Nobody there (ESRCH) and somebody who isn't to be looked
/// at (EPERM) come before the places (EFAULT). The length goes first: if that place is bad, there is no `head` either, and if only
/// `head` is, the length is there.
///
/// Every program in the container may ask about every other one, because they have the same user, unless that one leaves no core file.
/// This holds also when it has ended. Otherwise it has no list any more then.
pub(crate) fn get_robust_list<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetRobustListArgs,
) -> Result<(), Early> {
    let who = args.who.read()?;
    let its = about(cx, me, who)?;
    let head = if me.process.family.member.is(who) {
        its.robust_list(&mut cx.at)
    } else {
        let head = its.robust_list_for_another(&mut cx.at);
        head.ok_or(Errno::EPERM)?
    };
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
/// number there each time that the thread moves. ENOSYS is what a program hears from an old Linux, so each knows what to do. Until then
/// nobody comes here unless somebody switches the feature on: [`Features::default`](carrick_linux_abi::Features).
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
/// Every program in the container may ask about every other one, and set its limits: they have the same user. That goes for one that
/// has ended too, until its parent has waited for it. [`About::limits`] has which limits aren't written.
pub(crate) fn prlimit64<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Prlimit64Args,
) -> Result<(), Early> {
    let new = args.new.read().map(|from| from.get(cx)).transpose()?;
    let its = about(cx, me, args.who.read()?)?;
    let what = args.what.read()?;
    let old = match new {
        Some(new) => its.limits(&mut cx.at, what, new)?,
        None => its.limit(&mut cx.at, what),
    };
    if let Some(to) = args.old.read() {
        to.put(cx, old)?
    }
    Ok(())
}
/// Of whoever has this number, dead or alive, or of the caller. ESRCH if nobody is called so.
pub(crate) fn about<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    who: Option<Tid>,
) -> Result<Ref<About<S>>, Errno> {
    let its = me.process.family.member.finds(&mut cx.at, who);
    its.ok_or(Errno::ESRCH)
}
impl From<Stays> for Early {
    fn from(why: Stays) -> Self {
        match why {
            Stays::Refused(why) => why.into(),
            Stays::Unwritten => Early::Unwritten,
        }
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
