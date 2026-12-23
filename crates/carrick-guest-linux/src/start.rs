//! What a C library asks for before `main`, and what a program can ask about the system.
//!
//! None of it is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, GetrandomBuffer, Place, PlaceOrNull, Undecided, arguments,
    linux::{Early, LinuxThread},
    process,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{ByteCount, Rlimit, Tid, Utsname, Word};
use carrick_mem::Sys;

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) unwritten struct ArchPrctlArgs {
        code: Undecided,
        address: Arg,
    }
}
/// arch_prctl(2). The code (EINVAL) comes before the address, which is EPERM or EFAULT: that depends on the code.
pub(crate) fn arch_prctl<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: ArchPrctlArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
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
    pub(crate) unwritten struct GetrandomArgs {
        to(at, len): GetrandomBuffer,
        flags: Undecided,
    }
}
/// getrandom(2). The flags (EINVAL) come before the buffer (EFAULT), which is a `buffer_of_getrandom`.
pub(crate) fn getrandom<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: GetrandomArgs,
) -> Result<ByteCount, Early> {
    Err(Early::Unwritten)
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
