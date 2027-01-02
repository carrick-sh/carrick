//! mlock(2) and munlock(2): memory that stays. The programs `locks_memory` and `filetofile` ask real Linux.
//!
//! No page is ever taken away here, locked or not. So what is left of a lock is that the pages come at once, that they count for
//! `RLIMIT_MEMLOCK`, and that madvise(2) can't let them go. It's a bit of each mapping, [`Kept::is_locked`], and nobody keeps a sum
//! beside that.
use super::{
    Kept, comes_as, is_its_own,
    populate::{self, Ends},
    refused,
};
use crate::{
    CpuOf, LinuxRegs, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::{Arch, Pages, UserVa, VaRange};
use carrick_kernel::Cx;
use carrick_linux_abi::{Cpu, Errno, Length, LengthInBytes, Limit, MarkedVa, Stretch};
use carrick_mem::{Allowed, MapError, Mappings, Part, Sys, TouchError};
use carrick_sync::{At, ChangeL, Current, Killed};
use carrick_wire::wrong;

arguments! {
    pub(crate) struct LockArgs<C: Cpu> {
        at: MarkedVa<C>,
        len: LengthInBytes,
    }
}
/// What a program does with one of these calls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Becomes {
    Locked,
    Unlocked,
}
/// Whether the process may lock so many pages more: getrlimit(2), `RLIMIT_MEMLOCK`. All its locked mappings count, but not what is in
/// `again`, because that is in `more` too.
///
/// It goes over every mapping.
pub(super) fn has_room<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    (more, again): (Pages, Option<VaRange>),
    most: Limit,
) -> Result<bool, Killed> {
    if most == Limit::INFINITY {
        return Ok(true);
    }
    let mut sum = more;
    if sum.bytes() <= most.0 && !wrong!(EachLockCountsByItself) {
        all.find(at, me, |part| {
            if Kept::of(part).is_locked {
                let twice = again.map_or(0, |again| in_both(part.range, again).0);
                let its = part.range.pages.0.saturating_sub(twice);
                sum.0 = sum.0.saturating_add(its)
            }
            false
        })?;
    }
    Ok(sum.bytes() <= most.0)
}
fn in_both(one: VaRange, other: VaRange) -> Pages {
    if !one.meets(other) {
        return Pages(0);
    }
    let start = one.start.max(other.start);
    VaRange::up_to(start, one.end().min(other.end())).pages
}
/// mlock(2).
///
/// Linux's order *(records of `locks_memory` and `filetofile`)*: nobody may lock anything (EPERM), more than it may (ENOMEM), a range that
/// goes round (EINVAL). Nothing at all is right, wherever that is. Then it goes from mapping to mapping, and a hole is ENOMEM: what is before
/// it is locked, but its pages haven't come. They come last, each as from a touch. One that can't is ENOMEM too, and all stay locked.
pub(crate) fn mlock<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: LockArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (at, len) = args.at.read().around(args.len.read());
    let about = me.about();
    let who = &cx.me;
    let done = cx.space.change(&mut cx.at, who, |all, t| {
        let most = about.locked_memory(t);
        if most == Limit(0) {
            return Err(Errno::EPERM.into());
        }
        let stretch = at.stretch(len);
        let again = match stretch {
            Stretch::Whole(range) | Stretch::CutOff(range) => Some(range),
            Stretch::Outside | Stretch::Wraps => None,
        };
        let again = again.filter(|_| !wrong!(WhatIsLockedAgainIsMore));
        let pages = len.pages().ok_or(Errno::ENOMEM)?;
        if !has_room(all, t, who, (pages, again), most)? {
            return Err(Errno::ENOMEM.into());
        }
        become_all(all, t, who, (stretch, len), Becomes::Locked)
    })?;
    match done.filter(|_| !wrong!(LockedPagesAreAwaited)) {
        Some(range) => bring_all(cx, range),
        None => Ok(()),
    }
}
/// munlock(2). Nobody needs a right for it. Its pages stay until they go for another reason.
pub(crate) fn munlock<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: LockArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (at, len) = args.at.read().around(args.len.read());
    let who = &cx.me;
    cx.space.change(&mut cx.at, who, |all, t| {
        become_all(all, t, who, (at.stretch(len), len), Becomes::Unlocked)?;
        Ok(())
    })
}
/// All of it, or `None` if that is nothing.
fn become_all<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    (stretch, len): (Stretch, Length),
    to: Becomes,
) -> Result<Option<VaRange>, Early> {
    if stretch == Stretch::Wraps {
        return Err(Errno::EINVAL.into());
    }
    if len.is_none() {
        return Ok(None);
    }
    let (Stretch::Whole(range) | Stretch::CutOff(range)) = stretch else {
        return Err(Errno::ENOMEM.into());
    };
    if to == Becomes::Locked || !wrong!(ALockStays) {
        set(all, at, me, range, to)?
    }
    match stretch {
        Stretch::Whole(range) => Ok(Some(range)),
        Stretch::CutOff(_) | Stretch::Outside | Stretch::Wraps => Err(Errno::ENOMEM.into()),
    }
}
/// Each mapping gets the bit, up to a hole: that is ENOMEM.
fn set<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
    to: Becomes,
) -> Result<(), Early> {
    let says = |part: &Part| {
        is_its_own(part).then_some(())?;
        let mut kept = Kept::of(part);
        kept.is_locked = to == Becomes::Locked;
        Some(Allowed {
            rights: part.rights,
            mark: kept.mark(),
        })
    };
    all.protect(at, me, range, says).map_err(|why| match why {
        MapError::Refused => Errno::ENOMEM.into(),
        MapError::NoMemory | MapError::Killed(_) => refused(why),
    })
}
/// The pages of all these mappings, each as from a touch. Somebody else may unmap one meanwhile, and that is a hole too.
fn bring_all<S: Sys>(cx: &mut Cx<'_, S>, range: VaRange) -> Result<(), Early> {
    let mut rest = Some(range);
    while let Some(range) = rest {
        let me = &cx.me;
        let first = cx.space.change(&mut cx.at, me, |all, at| {
            Ok::<_, Killed>(all.first_in(at, me, range))
        })?;
        let part = first.filter(|part| is_its_own(part) && part.range.start == range.start);
        let part = part.ok_or(Errno::ENOMEM)?;
        let access = comes_as(&part).ok_or(Errno::ENOMEM)?;
        match populate::bring(cx, part.range, access) {
            Ok(()) => {}
            Err(Ends::Killed(why) | Ends::At(_, TouchError::Killed(why))) => return Err(why.into()),
            Err(Ends::At(_, TouchError::NoMemory)) => return Err(Early::NoMemory(Errno::EAGAIN)),
            Err(Ends::At(
                _,
                TouchError::Fault(_) | TouchError::PastTheEnd | TouchError::NoRoom,
            )) => return Err(Errno::ENOMEM.into()),
        }
        let next = UserVa::new(part.range.end()).filter(|next| next.get() < range.end());
        rest = next.map(|next| VaRange::up_to(next, range.end()))
    }
    Ok(())
}
/// What is left at the old place of a mapping that has moved isn't locked any more *(record of `locks_memory`)*.
///
/// That may have to cut a mapping. If there is no memory for it, the old place stays locked. It has no page that could go, and only
/// counts for the limit.
pub(super) fn has_moved<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    old: VaRange,
) -> Result<(), Killed> {
    match set(all, at, me, old, Becomes::Unlocked) {
        Err(Early::Dying) => me.word().alive(),
        Ok(()) | Err(_) => Ok(()),
    }
}
