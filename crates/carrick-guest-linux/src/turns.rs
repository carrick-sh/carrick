//! Who gets a CPU, and which one: sched_setaffinity(2), sched_getaffinity(2), and getcpu(2).
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    MaskBytes, Place, PlaceOrNull, arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::{CpuSet, Cx};
use carrick_linux_abi::{ByteCount, CpuMask, CpuNumber, Errno, NodeNumber, RoomForCpus, Tid};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct SchedSetaffinityArgs {
        who: Option<Tid> | ESRCH,
        mask(len, from): MaskBytes,
    }
    pub(crate) struct SchedGetaffinityArgs {
        who: Option<Tid> | ESRCH,
        room: RoomForCpus | EINVAL,
        to: Place<CpuMask>,
    }
    pub(crate) struct GetcpuArgs {
        cpu: PlaceOrNull<CpuNumber>,
        node: PlaceOrNull<NodeNumber>,
    }
}

enum FoundThread<S: Sys> {
    Self_,
    Other(Option<carrick_mem::Ref<carrick_kernel::Thread<S>>>),
}
fn find_thread<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    who: Option<Tid>,
) -> Result<FoundThread<S>, Errno> {
    match who {
        None => Ok(FoundThread::Self_),
        Some(who) if who == me.family.called.tid() => Ok(FoundThread::Self_),
        Some(who) => me
            .process
            .family
            .member
            .thread(&mut cx.at, who)
            .map(FoundThread::Other)
            .ok_or(Errno::ESRCH),
    }
}
fn exists<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, who: Option<Tid>) -> Result<(), Errno> {
    match who {
        None => Ok(()),
        Some(who) => me
            .process
            .family
            .member
            .find(&mut cx.at, who)
            .map(|_| ())
            .ok_or(Errno::ESRCH),
    }
}

/// sched_setaffinity(2): limits which CPUs a thread may run on.
///
/// Linux's order: read the mask bytes first (EFAULT if len > 0 and bad pointer; len == 0 reads nothing),
/// then who (ESRCH), then empty intersection with existing CPUs (EINVAL).
/// When it returns for the caller itself, the thread is already running on an allowed CPU.
pub(crate) fn sched_setaffinity<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SchedSetaffinityArgs,
) -> Result<(), Early> {
    let SchedSetaffinityArgs { who, mask } = args;
    let mask = mask.read().get(cx)?;
    let who = who.read()?;
    let is_self = who.is_none() || who == Some(me.family.called.tid());
    if !is_self {
        exists(cx, me, who)?;
        return Err(Early::Unwritten);
    }
    let set: CpuSet = mask.each().collect();
    if !cx.thread().restrict(&mut cx.at, set) {
        return Err(Errno::EINVAL.into());
    }
    Ok(())
}

/// sched_getaffinity(2): on which CPUs a thread may run. An `Option<Tid>` says which one, and `None` is the caller.
///
/// Linux's order: the room (EINVAL), who (ESRCH), the place (EFAULT). Whoever has ended still counts, until its parent
/// has waited for it. The answer is how many bytes it has written. More room doesn't change that, and nothing is written
/// behind them.
pub(crate) fn sched_getaffinity<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SchedGetaffinityArgs,
) -> Result<ByteCount, Early> {
    let SchedGetaffinityArgs { who, room, to } = args;
    let found = if wrong!(NobodyComesBeforeTheRoom) {
        let who = who.read()?;
        let found = find_thread(cx, me, who)?;
        room.read()?;
        found
    } else {
        let _: RoomForCpus = room.read()?;
        let who = who.read()?;
        find_thread(cx, me, who)?
    };
    let set = match found {
        FoundThread::Self_ => cx.thread().allowed(&mut cx.at),
        FoundThread::Other(Some(thread)) if !wrong!(GetAffinityIgnoresTarget) => {
            thread.allowed(&mut cx.at)
        }
        FoundThread::Other(_) => cx.kernel().cpus(&mut cx.at),
    };
    let mut cpus = set.each();
    if wrong!(TheFirstCpuIsForgotten) {
        cpus.next();
    }
    to.read().put(cx, cpus.collect::<CpuMask>())?;
    Ok(ByteCount::capped(size_of::<CpuMask>()))
}

/// getcpu(2): the CPU that runs this thread, and node 0. Either pointer may be null.
pub(crate) fn getcpu<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: GetcpuArgs,
) -> Result<(), Early> {
    let GetcpuArgs { cpu, node } = args;
    if let Some(to) = cpu.read() {
        to.put(cx, CpuNumber(cx.cpu().0))?;
    }
    if let Some(to) = node.read() {
        to.put(cx, NodeNumber(0))?;
    }
    Ok(())
}
