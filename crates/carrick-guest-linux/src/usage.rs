//! What a program hears of what it has used.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::{Cx, HowOften, Switches, Usage};
use carrick_linux_abi::{Errno, InUse, Rusage, WhoseUsage};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct GetrusageArgs {
        whose: WhoseUsage | EINVAL,
        to: Place<Rusage>,
    }
}
/// getrusage(2). Whose (EINVAL) comes before the place (EFAULT). The memory is the process's, also if a thread asks for itself.
pub(crate) fn getrusage<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: GetrusageArgs,
) -> Result<(), Early> {
    let GetrusageArgs { whose, to } = args;
    let (whose, to) = (whose.read(), to.read());
    if wrong!(ABadPlaceComesBeforeWhose) && whose.is_err() {
        return Err(Errno::EFAULT.into());
    }
    let usage = match whose? {
        WhoseUsage::TheThread if !wrong!(AThreadHearsOfAll) => cx.used_by_the_thread(),
        WhoseUsage::TheProcess | WhoseUsage::TheThread => cx.used_by_the_process(),
        // That comes with the usage that `wait4` tells of.
        WhoseUsage::ItsChildren => return Err(Early::Unwritten),
    };
    let memory = cx.process().most_pages(&mut cx.at);
    let Usage {
        time,
        faults: HowOften(faults),
        switches:
            Switches {
                slept: HowOften(slept),
                gave_way: HowOften(gave_way),
            },
    } = usage;
    let kernel = cx.kernel();
    let used = InUse {
        program: kernel.time_of(time.program),
        kernel: kernel.time_of(time.kernel),
        memory,
        faults,
        slept,
        gave_way,
    };
    Ok(to.put(cx, used.into())?)
}
