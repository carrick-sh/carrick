//! What a program hears of what it has used.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place,
    args::NotYet,
    arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::{Cx, HowOften, Kernel, Spent, Switches, Usage};
use carrick_linux_abi::{Answer, Errno, InUse, Rusage, WhoseUsage};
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
    me: &LinuxThread<S>,
    args: GetrusageArgs,
) -> Result<(), Early> {
    let GetrusageArgs { whose, to } = args;
    let (whose, to) = (whose.read(), to.read());
    if wrong!(ABadPlaceComesBeforeWhose) && whose.is_err() {
        return Err(Errno::EFAULT.into());
    }
    let spent = match whose? {
        WhoseUsage::ItsChildren => me.process.family.member.waited_for(&mut cx.at),
        WhoseUsage::TheThread if !wrong!(AThreadHearsOfAll) => Spent {
            usage: cx.used_by_the_thread(),
            most: cx.process().most_pages(&mut cx.at),
        },
        WhoseUsage::TheProcess | WhoseUsage::TheThread => {
            let process = cx.process();
            cx.kernel().spent(process, &mut cx.at.lend())
        }
    };
    Ok(to.put(cx, as_rusage(cx.kernel(), spent))?)
}
/// times(2): the same in ticks of 10 ms. SLICE5.md, 5.8, writes it.
pub(crate) fn times<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// As a program reads it.
pub(crate) fn as_rusage<S: Sys>(kernel: &Kernel<S>, spent: Spent) -> Rusage {
    let Spent {
        usage:
            Usage {
                time,
                faults: HowOften(faults),
                switches:
                    Switches {
                        slept: HowOften(slept),
                        gave_way: HowOften(gave_way),
                    },
            },
        most: memory,
    } = spent;
    InUse {
        program: kernel.time_of(time.program),
        kernel: kernel.time_of(time.kernel),
        memory,
        faults,
        slept,
        gave_way,
    }
    .into()
}
