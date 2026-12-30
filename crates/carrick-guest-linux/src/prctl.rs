//! prctl(2): what a program says about itself, and what it asks. Each operation has a man page of its own.
use crate::{
    Arg, Text,
    args::{NotCopied, not_copied},
    arguments,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Ambient, Answer, BrokenMemory, Capabilities, Capability, Errno, FromArg, InAnInt, IsIn,
    ItsMemory, KeepsRights, MceKill, MoreRights, NoWayBack, Prctl, ThreadName, Zero,
};
use carrick_mem::Sys;
use carrick_sync::Killed;
use carrick_wire::{Count, wrong};

arguments! {
    pub(crate) struct PrctlArgs {
        operation: Prctl,
        value: Arg,
        third: Arg,
        fourth: Arg,
        fifth: Arg,
    }
}
/// prctl(2). A few operations want a 0 in each argument that they don't need. All others take anything there, and no man page says which
/// (Linux 6.12, x86-64).
///
/// EINVAL is what Linux says of an operation that it doesn't know, and so do we. A program goes on then as on an older Linux. But if
/// Linux does know it, that is a gap in carrick, and it's counted.
pub(crate) fn prctl<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PrctlArgs,
) -> Result<Answer, Early> {
    let PrctlArgs {
        operation,
        value,
        third,
        fourth,
        fifth,
    } = args;
    // What each of these is depends on the operation, so none of them can be wrong before that.
    let [value, third, fourth, fifth] = [value, third, fourth, fifth].map(|arg| arg.read());
    let own = me.about_thread();
    let about = me.about();
    let nth = me.family.called.nth();
    let at = &mut cx.at;
    let answer = match operation.read() {
        Prctl::SetAtItsParentsEnd => {
            let member = &me.process.family.member;
            member.hears_of_its_parent(at, nth, one_of(value)?);
            done()
        }
        Prctl::AtItsParentsEnd => {
            let signal = me.process.family.member.signals.at_its_parents_end(at, nth);
            value.place::<InAnInt>().put(cx, signal.into())?;
            done()
        }
        Prctl::SetOrphans => {
            let member = &me.process.family.member;
            member.gets_orphans(at, value.any());
            done()
        }
        Prctl::Orphans => {
            let orphans = about.orphans(at);
            value.place::<InAnInt>().put(cx, orphans.into())?;
            done()
        }
        Prctl::SetDumpable => {
            let may = one_of(value)?;
            let turn = if wrong!(SetMemoryFlagOutsideChange) {
                Turn::Outside
            } else {
                Turn::Change
            };
            in_its_memory(cx, me, turn, |its| its.dumpable = may)?;
            done()
        }
        Prctl::Dumpable => about.its_memory(at, |its| its.dumpable).into(),
        Prctl::SetName => return sets_name(cx, me, value),
        Prctl::Name => return name(cx, me, value),
        Prctl::SetKeepsRights => {
            let keeps: KeepsRights = one_of(value)?;
            own.itself(at, |itself| itself.keeps_rights = keeps);
            done()
        }
        Prctl::KeepsRights => own.itself(at, |itself| itself.keeps_rights).into(),
        Prctl::SecureBits => own.itself(at, |itself| itself.secure_bits()).into(),
        Prctl::SetNoNewPrivs => {
            let more: MoreRights = one_of(value)?;
            zeros([third, fourth, fifth])?;
            own.sets_more_rights(at, more);
            done()
        }
        Prctl::NoNewPrivs => {
            zeros([value, third, fourth, fifth])?;
            own.more_rights(at).into()
        }
        Prctl::MayEverHave => Capabilities::OF_A_CONTAINER.has(one_of(value)?).into(),
        Prctl::Ambient => ambient(value, third, [fourth, fifth])?,
        // 0 is the only way that Linux has, although the page has another one: PR_SET_TIMING(2const).
        Prctl::SetTiming => {
            zeros([value])?;
            done()
        }
        Prctl::Timing => done(),
        Prctl::SetTimerSlack => {
            let late = value.any();
            own.itself(at, |itself| itself.may_be_late(late));
            done()
        }
        Prctl::TimerSlack => own.itself(at, |itself| itself.late()).into(),
        Prctl::SetBrokenMemory => {
            let hears = broken_memory(value, third, [fourth, fifth])?;
            own.itself(at, |itself| itself.broken_memory = hears);
            done()
        }
        Prctl::BrokenMemory => {
            zeros([value, third, fourth, fifth])?;
            own.itself(at, |itself| itself.broken_memory).into()
        }
        Prctl::SetHugePages => {
            zeros([fourth, fifth])?;
            // Since Linux 6.18 it can have a flag.
            if zeros([third]).is_err() {
                return Err(unwritten::<S>());
            }
            let huge = value.any();
            let turn = if wrong!(SetMemoryFlagOutsideChange) {
                Turn::Outside
            } else {
                Turn::Change
            };
            in_its_memory(cx, me, turn, |its| its.huge_pages = huge)?;
            done()
        }
        Prctl::HugePages => {
            zeros([value, third, fourth, fifth])?;
            about.its_memory(at, |its| its.huge_pages).into()
        }
        Prctl::SetNewCode => return set_new_code(cx, me, value, [third, fourth, fifth]),
        Prctl::NewCode => {
            zeros([value, third, fourth, fifth])?;
            about.its_memory(at, |its| its.new_code()).into()
        }
        Prctl::SetPtracer => return Err(Errno::EINVAL.into()),
        Prctl::Unknown => return Err(Errno::EINVAL.into()),
        Prctl::Unwritten => return Err(unwritten::<S>()),
    };
    Ok(answer)
}
/// All is well, and there is nothing more to say.
fn done() -> Answer {
    ().into()
}
fn unwritten<S: Sys>() -> Early {
    if !wrong!(AnotherOperationIsNoGap) {
        S::count(Count::UnknownCall)
    }
    Errno::EINVAL.into()
}
fn one_of<T: FromArg>(value: Arg) -> Result<T, Errno> {
    value.read(Errno::EINVAL)
}
/// PR_SET_NAME(2const). Neither this nor [`name`] is an arm above: they would be too much for its stack.
fn sets_name<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, at: Arg) -> Result<Answer, Early> {
    let name = name_at(cx, at.text())?;
    me.signals().set_name(&mut cx.at, name);
    Ok(done())
}
/// PR_GET_NAME(2const).
fn name<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, to: Arg) -> Result<Answer, Early> {
    let name = me.signals().name(&mut cx.at);
    to.place().put(cx, name)?;
    Ok(done())
}
/// Linux looks at no more bytes than a name can have. So what is behind them may be a hole.
fn name_at<S: Sys>(cx: &mut Cx<'_, S>, mut from: Text) -> Result<ThreadName, NotCopied> {
    let (mut all, mut len) = ([0; ThreadName::LONGEST], 0usize);
    while let Some(into) = all.get_mut(len..).filter(|left| !left.is_empty()) {
        let come = from.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(|why| not_copied(cx, why))?;
        if come.contains(&0) && !wrong!(ANameGoesOnBehindItsZero) {
            break;
        }
        len = len.saturating_add(come.len())
    }
    Ok(ThreadName::new(&all))
}
/// They mean nothing yet.
///
/// Bare: how many there are.
fn zeros<const N: usize>(args: [Arg; N]) -> Result<(), Errno> {
    args.into_iter()
        .try_for_each(|arg| one_of::<Zero>(arg).map(|_| ()))
}
/// PR_CAP_AMBIENT(2const). The ambient set is empty, and stays so. Whoever raises one needs it in its inheritable set, capabilities(7),
/// and that is empty too: nobody has written `capset`.
fn ambient(does: Arg, one: Arg, others: [Arg; 2]) -> Result<Answer, Errno> {
    zeros(others)?;
    let does: Ambient = one_of(does)?;
    if does == Ambient::Clear {
        zeros([one])?;
        return Ok(done());
    }
    let _: Capability = one_of(one)?;
    match does {
        Ambient::Has => Ok(IsIn::No.into()),
        Ambient::Raise if !wrong!(ARightThatNobodyHas) => Err(Errno::EPERM),
        Ambient::Raise | Ambient::Lower | Ambient::Clear => Ok(().into()),
    }
}
/// PR_MCE_KILL(2const). A bad request changes nothing here. On Linux 6.12 one does, with any time that isn't one of the three: it's
/// EINVAL, and if the thread has said neither early nor late, it hears late from then on.
fn broken_memory(does: Arg, when: Arg, others: [Arg; 2]) -> Result<BrokenMemory, Errno> {
    zeros(others)?;
    match one_of(does)? {
        MceKill::Clear => zeros([when]).map(|_| BrokenMemory::AsTheMachine),
        MceKill::Set => one_of(when),
    }
}
/// Whether [`in_its_memory`] takes `Space::change` (always, unless a planted mistake skips it).
enum Turn {
    Change,
    Outside,
}
/// Changes `OfTheMemory` under `Space::change` so a concurrent `fork` cannot copy the new value
/// without writes that came before it.
#[inline(never)]
fn in_its_memory<S: Sys, R>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    turn: Turn,
    change: impl FnOnce(&mut ItsMemory) -> R,
) -> Result<R, Early> {
    let about = me.about();
    match turn {
        Turn::Outside => Ok(about.its_memory(&mut cx.at, change)),
        Turn::Change => Ok(cx.space.change(&mut cx.at, &cx.me, |_, at| {
            Ok::<_, Killed>(about.its_memory(at, change))
        })?),
    }
}
/// PR_SET_MDWE(2const). Takes `Space::change` so a concurrent `fork` cannot copy the new policy without writes that came before it.
#[inline(never)]
fn set_new_code<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    value: Arg,
    others: [Arg; 3],
) -> Result<Answer, Early> {
    let code = one_of(value)?;
    zeros(others)?;
    let turn = if wrong!(SetNewCodeOutsideChange) {
        Turn::Outside
    } else {
        Turn::Change
    };
    let went = in_its_memory(cx, me, turn, |its| its.may_get_code(code))?;
    went.map_err(|NoWayBack| Errno::EPERM)?;
    Ok(done())
}
