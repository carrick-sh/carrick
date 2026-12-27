//! What a program can ask about the machine that it runs on.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Sysinfo, WholeMachine};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct SysinfoArgs {
        to: Place<Sysinfo>,
    }
}
/// sysinfo(2). It's about the whole machine, whichever container asks, as it is on Linux: `docs/linux.md`, "Different for now".
pub(crate) fn sysinfo<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: SysinfoArgs,
) -> Result<(), Early> {
    let frames = &S::memory().frames;
    let memory = frames.all();
    let free = if wrong!(AllMemoryIsFree) {
        memory
    } else {
        frames.free(&mut cx.at.lend())
    };
    let kernel = cx.kernel();
    let machine = WholeMachine {
        up: kernel.now().since_zero,
        memory,
        free,
        processes: if wrong!(OnlyWhoeverAsksCounts) {
            1
        } else {
            kernel.processes_now()
        },
    };
    Ok(args.to.read().put(cx, machine.into())?)
}
