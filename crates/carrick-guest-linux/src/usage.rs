//! What a program hears of what it has used.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, PlaceOrNull, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::{Cx, HowOften, Kernel, Spent, Switches, Usage};
use carrick_linux_abi::{ClockTicks, Errno, InUse, Rusage, Tms, TmsValues, WhoseUsage};
use carrick_mem::Sys;
use carrick_wire::wrong;
use core::time::Duration;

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
arguments! {
    pub(crate) struct TimesArgs {
        to: PlaceOrNull<Tms>,
    }
}
/// times(2): process and reaped-children CPU times in ticks of 10 ms, plus elapsed monotonic ticks.
pub(crate) fn times<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TimesArgs,
) -> Result<ClockTicks, Early> {
    if let Some(to) = args.to.read() {
        let process = cx.process();
        let own = cx.kernel().spent(process, &mut cx.at.lend());
        let children = me.process.family.member.waited_for(&mut cx.at);
        let (program, kernel) = if wrong!(TimesOmitsOwn) {
            (Duration::ZERO, Duration::ZERO)
        } else {
            (
                cx.kernel().time_of(own.usage.time.program),
                cx.kernel().time_of(own.usage.time.kernel),
            )
        };
        let (child_program, child_kernel) = if wrong!(TimesOmitsChildren) {
            (Duration::ZERO, Duration::ZERO)
        } else {
            (
                cx.kernel().time_of(children.usage.time.program),
                cx.kernel().time_of(children.usage.time.kernel),
            )
        };
        let tms = Tms::from(TmsValues {
            program,
            kernel,
            child_program,
            child_kernel,
        });
        to.put(cx, tms)?;
    }
    Ok(ClockTicks::of(cx.kernel().now().since_zero))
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
