//! msync(2). The program `shared_writes` asks real Linux.
use super::is_its_own;
use crate::{
    CpuOf, LinuxRegs, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::{Arch, Pages};
use carrick_kernel::Cx;
use carrick_linux_abi::{Cpu, Errno, Length, MarkedVa, Stretch, SyncFlags};
use carrick_mem::{MapError, Part, Sys};
use carrick_wire::wrong;
use core::ops::ControlFlow;

arguments! {
    pub(crate) struct MsyncArgs<C: Cpu> {
        at: MarkedVa<C>,
        len: Length,
        flags: SyncFlags | EINVAL,
    }
}
/// msync(2). What a program writes to a shared mapping is in the file's own page at once, and a file in memory is nowhere else. So nothing is left
/// to write, and all that it says is whether there is a hole.
///
/// Linux's order *(asked on 6.12)*: flags that don't go together or that nobody knows and an address inside a page (EINVAL), a length that wraps
/// around (ENOMEM), nothing to do (0), and then a hole or the end of the user half (ENOMEM). It doesn't matter what is mapped there, or whether the
/// program may read it.
pub(crate) fn msync<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: MsyncArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    args.flags.read()?;
    let (at, len) = (args.at.read(), args.len.read());
    if !at.is_whole_page() {
        return Err(Errno::EINVAL.into());
    }
    if len.is_none() {
        return Ok(());
    }
    let Stretch::Whole(range) = at.stretch(len) else {
        return Err(Errno::ENOMEM.into());
    };
    let me = &cx.me;
    let mut there = Pages(0);
    let all = cx.space.change(&mut cx.at, me, |all, at| {
        all.each_in(at, me, range, |_, _, part: &Part| {
            if is_its_own(part) {
                there.0 = there.0.saturating_add(part.range.pages.0)
            }
            Ok(ControlFlow::Continue(()))
        })
    });
    match all {
        Err(MapError::Killed(why)) => return Err(why.into()),
        Err(MapError::NoMemory | MapError::Refused) => return Err(Errno::ENOMEM.into()),
        Ok(()) => {}
    }
    if there < range.pages && !wrong!(ASyncPassesOverAHole) {
        return Err(Errno::ENOMEM.into());
    }
    Ok(())
}
