//! Who gets a CPU, and which one: sched_setaffinity(2), sched_getaffinity(2), and getcpu(2).
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    MaskBytes, Place, PlaceOrNull, arguments,
    linux::{Early, LinuxThread},
    signal::Sent,
};
use carrick_kernel::Cx;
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

/// sched_setaffinity(2): limits which CPUs a thread may run on. An `Option<Tid>` says which one, and `None` is the caller.
///
/// Linux's order: the mask (EFAULT if it's longer than nothing and nowhere), who (ESRCH), and then whether a CPU of the machine is left
/// (EINVAL). In between comes whether the caller may do that (EPERM). Here it always may: everybody is root in its container, and finds
/// nobody else.
///
/// When this returns, the thread has left each CPU that it may no longer be on, whoever it is. It doesn't wait until a call of that
/// thread is over, and never for one that sleeps.
pub(crate) fn sched_setaffinity<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SchedSetaffinityArgs,
) -> Result<(), Early> {
    let SchedSetaffinityArgs { who, mask } = args;
    let mask = mask.read().get(cx)?;
    let who = who.read()?;
    let set = mask.each();
    let Some(who) = who.filter(|who| *who != me.family.called.tid()) else {
        let is_done = cx.may_run_on(set.collect());
        return is_done.then_some(()).ok_or(Errno::EINVAL.into());
    };
    let there = cx.kernel().cpus(&mut cx.at);
    let set = set.filter(|cpu| there.has(*cpu)).collect();
    let sent = me.process.family.member.sends(&mut cx.at, who, set)?;
    if let Sent::Moved(thread, moved) = sent {
        thread.leaves(&mut cx.at, moved)
    }
    if wrong!(WhoeverMovesOneGoesToo) {
        cx.may_run_on(set);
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
    let its = |cx: &mut Cx<'_, S>| {
        let (own, member) = (me.family.called.tid(), &me.process.family.member);
        let who = who.read()?.unwrap_or(own);
        let set = member.runs_where(&mut cx.at, who).ok_or(Errno::ESRCH)?;
        let set = set.filter(|_| who == own || !wrong!(GetAffinityIgnoresTarget));
        Ok::<_, Errno>(match set {
            Some(set) => set,
            None => cx.kernel().cpus(&mut cx.at),
        })
    };
    let set = if wrong!(NobodyComesBeforeTheRoom) {
        let set = its(cx)?;
        let _: RoomForCpus = room.read()?;
        set
    } else {
        let _: RoomForCpus = room.read()?;
        its(cx)?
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
