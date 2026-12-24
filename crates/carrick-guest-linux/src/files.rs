//! Descriptors, and what a program does with an open file. `write` has a file of its own.
//!
//! Only `umask` is written yet. Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, CpuOf, Dup3Fds, LengthOf, LinuxRegs, Place, PlaceOrNull, PollList, ReadOrWriteBuffer,
    Undecided, WritevPieces, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Answer, ByteCount, Cpu, Dup3Flags, Fd, ReadyCount, SignalSet, TimeSpec, Umask,
};
use carrick_mem::Sys;
use carrick_sync::{At, Law, Level, Locked, ObjectL};
use core::mem::replace;

pub(crate) struct OfProcess<S: Sys> {
    /// A child begins with a copy: umask(2).
    mask: Locked<Mask, ObjectL, S>,
}
struct Mask(Umask);
impl Law for Mask {
    /// Any will do.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Default for OfProcess<S> {
    fn default() -> Self {
        let mask = Locked::new(Mask(Umask::USUAL));
        OfProcess { mask }
    }
}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) unwritten struct ReadArgs {
        fd: Fd | EBADF,
        to(at, len): ReadOrWriteBuffer,
    }
}
/// read(2). The descriptor (EBADF) comes before the buffer (EFAULT).
pub(crate) fn read<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: ReadArgs,
) -> Result<ByteCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct WritevArgs {
        fd: Fd | EBADF,
        list(at, count): WritevPieces,
    }
}
/// writev(2). `Arg::pieces` is where the list is, and `pieces_of_writev` reads it. The list can be 16 KiB, so it never
/// goes on the stack.
///
/// Linux's order: the descriptor (EBADF), how many pieces (EINVAL), then where the list is (EFAULT).
pub(crate) fn writev<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: WritevArgs,
) -> Result<ByteCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct CloseArgs {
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
    pub(crate) unwritten struct FstatArgs<C: Cpu> {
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
    pub(crate) unwritten struct DupArgs {
        old: Fd | EBADF,
    }
}
/// dup(2)
pub(crate) fn dup<S: Sys>(_: &mut Cx<'_, S>, _: &LinuxThread<S>, _: DupArgs) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct Dup2Args {
        old: Fd | EBADF,
        new: Fd | EBADF,
    }
}
/// dup2(2). Unlike in `dup3`, the same descriptor twice is no error if it's open, and EBADF if it isn't.
pub(crate) fn dup2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Dup2Args,
) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct Dup3Args {
        fds(old, new): Dup3Fds,
        flags: Dup3Flags | EINVAL,
    }
}
/// dup3(2). Linux's order: the flags (EINVAL), the same descriptor twice (EINVAL), then a bad one (EBADF).
pub(crate) fn dup3<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Dup3Args,
) -> Result<Fd, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct FcntlArgs {
        fd: Fd | EBADF,
        command: Undecided,
        with: Arg,
    }
}
/// fcntl(2). The descriptor (EBADF) comes before the command (EINVAL). What it answers depends on the command: an `Fd`, a `CloseOnExec`, some `OpenFlags`, or nothing.
pub(crate) fn fcntl<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: FcntlArgs,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct PollArgs {
        list(at, count): PollList,
        milliseconds: Undecided,
    }
}
/// poll(2). `Arg::polled` is where the list is. It goes by the process's `RLIMIT_NOFILE`, and too many (EINVAL) come before
/// a bad address (EFAULT).
pub(crate) fn poll<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: PollArgs,
) -> Result<ReadyCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct PpollArgs {
        list(at, count): PollList,
        time: PlaceOrNull<TimeSpec>,
        mask: PlaceOrNull<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// ppoll(2), like `poll`. Its fifth argument is one that only the kernel knows: poll(2), "C library/kernel differences".
///
/// Linux's order: the time (EFAULT, then EINVAL), how long the mask is (EINVAL), the mask (EFAULT), and then the list as in
/// `poll`. Without a mask nobody looks at its length, so leave that unread.
///
/// In the end the rest of the time goes back to where it came from, and it's no error if it can't.
pub(crate) fn ppoll<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: PpollArgs,
) -> Result<ReadyCount, Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) struct UmaskArgs { mask: Umask }
}
/// umask(2). It answers the mask from before.
pub(crate) fn umask<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UmaskArgs,
) -> Result<Umask, Early> {
    let new = args.mask.read();
    let mask = &me.process.files.mask;
    Ok(mask.with(&mut cx.at, |now, _| replace(&mut now.0, new)))
}

/// `ppoll`'s own declaration has room for what it does with the time. This only has to build. Its name begins with `_`
/// because then the compiler still counts the arguments as unread, which they are.
#[cfg(test)]
mod the_time_goes_back {
    use super::{Cx, Early, PpollArgs, Sys};

    fn _ppoll<S: Sys>(cx: &mut Cx<'_, S>, args: PpollArgs) -> Result<(), Early> {
        if let Some(time) = args.time.read() {
            let (left, back) = time.get_to_change(cx)?;
            let _ = back.put(cx, left);
        }
        Ok(())
    }
}
