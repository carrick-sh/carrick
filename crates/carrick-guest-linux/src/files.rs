//! Descriptors, and what a program does with an open file. `write` has a file of its own.
//!
//! None of it is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, CpuOf, LengthOf, LinuxRegs, Place, PlaceOrNull, PollList, ReadOrWriteBuffer, Undecided,
    WritevPieces, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Answer, ByteCount, Cpu, Fd, OpenFlags, ReadyCount, SignalSet, TimeSpec, Umask,
};
use carrick_mem::Sys;

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct ReadArgs {
        fd: Fd | EBADF,
        to(at, len): ReadOrWriteBuffer,
    }
}
/// read(2). Its buffer is a `buffer_of_read_or_write`.
pub(crate) fn read<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: ReadArgs,
) -> Result<ByteCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct WritevArgs {
        fd: Fd | EBADF,
        list(at, count): WritevPieces,
    }
}
/// writev(2). `Arg::pieces` is where the list is, and `pieces_of_writev` reads it. The list can be 16 KiB, so it never
/// goes on the stack.
pub(crate) fn writev<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: WritevArgs,
) -> Result<ByteCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct CloseArgs {
        fd: Fd | EBADF,
    }
}
/// close(2)
pub(crate) fn close<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: CloseArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct FstatArgs<C: Cpu> {
        fd: Fd | EBADF,
        to: Place<C::Stat>,
    }
}
/// fstat(2). A bad descriptor comes before a bad address.
pub(crate) fn fstat<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: FstatArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct DupArgs {
        old: Fd | EBADF,
    }
}
/// dup(2)
pub(crate) fn dup<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>, _: DupArgs) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct Dup2Args {
        old: Fd | EBADF,
        new: Fd | EBADF,
    }
}
/// dup2(2)
pub(crate) fn dup2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Dup2Args,
) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct Dup3Args<C: Cpu> {
        old: Fd | EBADF,
        new: Fd | EBADF,
        flags: OpenFlags<C>,
    }
}
/// dup3(2)
pub(crate) fn dup3<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Dup3Args<CpuOf<S>>,
) -> Result<Fd, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct FcntlArgs {
        fd: Fd | EBADF,
        command: Undecided,
        with: Arg,
    }
}
/// fcntl(2). What it answers depends on the command: an `Fd`, a `CloseOnExec`, some `OpenFlags`, or nothing.
pub(crate) fn fcntl<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: FcntlArgs,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct PollArgs {
        list(at, count): PollList,
        milliseconds: Undecided,
    }
}
/// poll(2). `Arg::polled` is where the list is. It goes by the process's `RLIMIT_NOFILE`.
pub(crate) fn poll<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: PollArgs,
) -> Result<ReadyCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct PpollArgs {
        list(at, count): PollList,
        time: PlaceOrNull<TimeSpec>,
        mask: PlaceOrNull<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// ppoll(2), like `poll`. Its fifth argument is one that only the kernel knows: poll(2), "C library/kernel differences".
pub(crate) fn ppoll<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: PpollArgs,
) -> Result<ReadyCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    #[expect(dead_code, reason = "nobody has written it yet")]
    pub(crate) struct UmaskArgs {
        mask: Umask,
    }
}
/// umask(2). It answers the mask from before.
pub(crate) fn umask<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: UmaskArgs,
) -> Result<Umask, Early> {
    Err(Early::Unwritten)
}
