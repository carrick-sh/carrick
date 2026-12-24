//! What a C library asks for before `main`, and what a program can ask about the system.
//!
//! Only `arch_prctl` and `getrandom` are written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, GetrandomBuffer, LinuxRegs, Place, PlaceOrNull, Undecided,
    args::not_copied,
    arguments,
    linux::{Early, LinuxThread},
    process,
    write::split,
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{ArchPrctl, ByteCount, Errno, GetrandomFlags, Rlimit, Tid, Utsname, Word};
use carrick_mem::{AccessError, Sys, Transfer, UserRange};
use carrick_wire::{Racy, must, wrong};

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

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
    pub(crate) struct SetTidAddressArgs { at: Word }
}
/// set_tid_address(2). It answers who the caller is, and it never fails.
///
/// The word there becomes 0 when the thread ends, but only if somebody else has the same memory. Nobody has that before
/// slice 4, so nobody keeps the place yet.
pub(crate) fn set_tid_address<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SetTidAddressArgs,
) -> Result<Tid, Early> {
    let Word { .. } = args.at.read();
    process::gettid(cx, me)
}
arguments! {
    pub(crate) unwritten struct SetRobustListArgs {
        head: Word,
        len: Undecided,
    }
}
/// set_robust_list(2)
pub(crate) fn set_robust_list<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: SetRobustListArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct GetRobustListArgs {
        who: Option<Tid> | ESRCH,
        head: Place<Word>,
        len: Place<Word>,
    }
}
/// get_robust_list(2). An `Option<Tid>` says whose, and `None` is the caller. Nobody there (ESRCH) comes before the places
/// (EFAULT). The length goes first: if that place is bad, there is no `head` either, and if only `head` is, the length is
/// there.
pub(crate) fn get_robust_list<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: GetRobustListArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct RseqArgs {
        area: Undecided,
        len: Undecided,
        flags: Undecided,
        signature: Undecided,
    }
}
/// `rseq` has no man page, and nobody has asked Linux yet which of its mistakes comes first.
pub(crate) fn rseq<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: RseqArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct Prlimit64Args {
        who: Option<Tid> | ESRCH,
        what: Undecided,
        new: PlaceOrNull<Rlimit>,
        old: PlaceOrNull<Rlimit>,
    }
}
/// prlimit(2). An `Option<Tid>` says whose, and `None` is the caller.
///
/// Linux's order: the new limit (EFAULT), who (ESRCH), what (EINVAL), then what is in the new limit (EINVAL). If the place
/// for the old one is bad, it's EFAULT, and the new one holds all the same.
pub(crate) fn prlimit64<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Prlimit64Args,
) -> Result<(), Early> {
    Err(Early::Unwritten)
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
    _: &LinuxThread<S>,
    args: GetrandomArgs,
) -> Result<ByteCount, Early> {
    let GetrandomArgs { to, flags } = args;
    flags.read()?;
    let to = to.read()?;
    let mut bytes = [0; PIECE];
    let done = random_bytes(cx, to, &mut bytes);
    // The program's keys may be among the last ones. These writes are volatile, or the compiler would leave them out.
    Racy::of(&mut bytes).copy_from(&[0; PIECE]);
    done
}
/// Through `bytes`, which still has some of them afterwards.
///
/// Bare: random bytes, which mean nothing to us.
fn random_bytes<S: Sys>(
    cx: &mut Cx<'_, S>,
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
            cx.breathe().map_err(|_| Early::Dying)?
        }
    }
    Ok(ByteCount::capped(done))
}
arguments! {
    pub(crate) unwritten struct UnameArgs {
        to: Place<Utsname>,
    }
}
/// uname(2)
pub(crate) fn uname<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: UnameArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
