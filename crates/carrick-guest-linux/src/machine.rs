//! What a program can ask about the machine that it runs on.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Place, arguments,
    linux::{Early, LinuxThread},
    start::about,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{ByteCount, CpuMask, RoomForCpus, Tid};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct SchedGetaffinityArgs {
        who: Option<Tid> | ESRCH,
        room: RoomForCpus | EINVAL,
        to: Place<CpuMask>,
    }
}
/// sched_getaffinity(2): on which CPUs a thread may run. An `Option<Tid>` says which one, and `None` is the caller.
///
/// That's all of them, for every thread, because nobody has written yet how to say otherwise. Linux's order: the room (EINVAL), who
/// (ESRCH), the place (EFAULT). Whoever has ended still counts, until its parent has waited for it.
///
/// The answer is how many bytes it has written. More room doesn't change that, and nothing is written behind them.
pub(crate) fn sched_getaffinity<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SchedGetaffinityArgs,
) -> Result<ByteCount, Early> {
    let SchedGetaffinityArgs { who, room, to } = args;
    if wrong!(NobodyComesBeforeTheRoom) {
        let who = who.read()?;
        about(cx, me, who)?;
        room.read()?;
    } else {
        let _: RoomForCpus = room.read()?;
        about(cx, me, who.read()?)?;
    }
    let mut cpus = cx.kernel().cpus(&mut cx.at).each();
    if wrong!(TheFirstCpuIsForgotten) {
        cpus.next();
    }
    to.read().put(cx, cpus.collect::<CpuMask>())?;
    Ok(ByteCount::capped(size_of::<CpuMask>()))
}
