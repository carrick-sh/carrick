//! What a C library asks for before `main`, and what a program can ask about the system.
//!
//! None of it is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, GetrandomBuffer, Place, PlaceOrNull, Undecided, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{ByteCount, Rlimit, Tid, Utsname, Word};
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct ArchPrctlArgs {
        code: Undecided,
        address: Arg,
    }
}
/// arch_prctl(2)
pub(crate) fn arch_prctl<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: ArchPrctlArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct SetTidAddressArgs {
        at: Word,
    }
}
/// set_tid_address(2). It answers who the caller is, and it never fails.
pub(crate) fn set_tid_address<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: SetTidAddressArgs,
) -> Result<Tid, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct SetRobustListArgs {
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
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct GetRobustListArgs {
        who: Option<Tid> | ESRCH,
        head: Place<Word>,
        len: Place<Word>,
    }
}
/// get_robust_list(2). An `Option<Tid>` says whose, and `None` is the caller.
pub(crate) fn get_robust_list<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: GetRobustListArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct RseqArgs {
        area: Undecided,
        len: Undecided,
        flags: Undecided,
        signature: Undecided,
    }
}
/// `rseq` has no man page.
pub(crate) fn rseq<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: RseqArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct Prlimit64Args {
        who: Option<Tid> | ESRCH,
        what: Undecided,
        new: PlaceOrNull<Rlimit>,
        old: PlaceOrNull<Rlimit>,
    }
}
/// prlimit(2). An `Option<Tid>` says whose, and `None` is the caller.
pub(crate) fn prlimit64<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Prlimit64Args,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct GetrandomArgs {
        to(at, len): GetrandomBuffer,
        flags: Undecided,
    }
}
/// getrandom(2). Its buffer is a `buffer_of_getrandom`.
pub(crate) fn getrandom<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: GetrandomArgs,
) -> Result<ByteCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct UnameArgs {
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
