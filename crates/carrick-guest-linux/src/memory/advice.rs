//! madvise(2): a program says what it does with its memory, or what a child is to have of it. The program `advice` asks real Linux.
use super::{Kept, populate};
use crate::{
    CpuOf, LinuxRegs, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::{Access, Arch, VaRange};
use carrick_kernel::Cx;
use carrick_linux_abi::{Advice, Cpu, Errno, Length, MarkedVa, Stretch};
use carrick_mem::{Allowed, MapError, Mappings, Part, Shows, Sys};
use carrick_sync::{At, ChangeL, Current};
use carrick_wire::wrong;
use core::ops::ControlFlow;

arguments! {
    pub(crate) struct MadviseArgs<C: Cpu> {
        at: MarkedVa<C>,
        len: Length,
        advice: Advice | EINVAL,
    }
}
/// madvise(2). It goes from mapping to mapping.
///
/// Linux's order *(record of `advice`)*: advice that it doesn't know, an address inside a page, and a length that goes round
/// (EINVAL). A length of 0 is right, wherever that is. A mapping that can't take the advice is EINVAL: what is before it has got the
/// advice, and nothing behind it. A hole is ENOMEM, and both its sides have got the advice. Without memory it's EAGAIN.
///
/// Advice that a program can't see the effect of does nothing here. It doesn't cut a mapping either (docs/linux.md).
pub(crate) fn madvise<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: MadviseArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let advice = args.advice.read()?;
    let (at, len) = (args.at.read(), args.len.read());
    if !at.is_whole_page() || at.stretch(len) == Stretch::Wraps {
        return Err(Errno::EINVAL.into());
    }
    if len.is_none() {
        return Ok(());
    }
    if advice == Advice::Unwritten {
        return Err(Early::Unwritten);
    }
    let stretch = at.stretch(len);
    let (Stretch::Whole(range) | Stretch::CutOff(range)) = stretch else {
        return Err(Errno::ENOMEM.into());
    };
    // Nothing can be behind the end of a program's addresses.
    let goes_past_the_end = matches!(stretch, Stretch::CutOff(_)) && !wrong!(NobodyHearsOfTheEnd);
    if matches!(advice, Advice::PopulateRead | Advice::PopulateWrite) {
        let access = match advice == Advice::PopulateWrite {
            true => Access::Write,
            false => Access::Read,
        };
        let done = populate::bring(cx, range, access);
        populate::as_advised(cx, done)?;
        return match goes_past_the_end {
            true => Err(Errno::ENOMEM.into()),
            false => Ok(()),
        };
    }
    let me = &cx.me;
    cx.space.change(&mut cx.at, me, |all, at| {
        let came = goes_over(all, at, me, range, advice)?;
        let goes = match advice {
            // Up to the first that can't go.
            Advice::DontNeed | Advice::DontNeedLocked | Advice::Free => came.upto,
            Advice::Hint
            | Advice::DontFork
            | Advice::DoFork
            | Advice::WipeOnFork
            | Advice::KeepOnFork
            | Advice::PopulateRead
            | Advice::PopulateWrite
            | Advice::Unwritten => None,
        };
        if let Some(goes) = goes {
            all.forget(at, me, goes).map_err(refused)?
        }
        if came.is_refused && !wrong!(ARefusalIsAHole) {
            return Err(Errno::EINVAL.into());
        }
        let has_a_hole = came.has_a_hole || goes_past_the_end;
        if has_a_hole && !wrong!(AHoleTakesAdvice) {
            return Err(Errno::ENOMEM.into());
        }
        Ok(())
    })
}
fn refused(why: MapError) -> Early {
    match why {
        MapError::NoMemory => Early::NoMemory(Errno::EAGAIN),
        MapError::Refused | MapError::Killed(_) => super::refused(why),
    }
}
/// What the advice has met in its range.
struct Came {
    /// The part before a mapping that has refused it, or all of it.
    upto: Option<VaRange>,
    is_refused: bool,
    has_a_hole: bool,
}
/// Asks each mapping whether it takes the advice, up to the first that doesn't. What is only a bit is done then too.
fn goes_over<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
    advice: Advice,
) -> Result<Came, Early> {
    let mut came = Came {
        upto: Some(range),
        is_refused: false,
        has_a_hole: false,
    };
    // All before that has been asked.
    let mut next = range.start.get();
    let asks = |all: &mut Mappings<'_, S>, at: &mut At<'_, ChangeL>, part: &Part| {
        // What is kept free below a stack is nothing to a program.
        let is_there = part.shows != Shows::Nothing || wrong!(WhatIsKeptFreeTakesAdvice);
        came.has_a_hole |= part.range.start.get() > next || !is_there;
        came.is_refused = is_there && !takes(part, advice);
        if came.is_refused || came.has_a_hole && wrong!(AHoleStopsTheAdvice) {
            came.upto = before(range, part);
            return Ok(ControlFlow::Break(()));
        }
        if is_there {
            says_for_a_child(all, at, me, part, advice)?
        }
        next = part.range.end();
        Ok(ControlFlow::Continue(()))
    };
    all.each_in(at, me, range, asks).map_err(refused)?;
    came.has_a_hole |= !came.is_refused && next < range.end();
    Ok(came)
}
/// What is in `range` before this mapping.
fn before(range: VaRange, part: &Part) -> Option<VaRange> {
    let end = part.range.start.get();
    (end > range.start.get()).then(|| VaRange::up_to(range.start, end))
}
/// What [is locked](super::locks) doesn't go *(record of `locks_memory`)*. Private pages of a file can't be let go for later, not even those that the program has written to *(asked on Linux 6.12)*. And only
/// where there are zeros below can a child begin with them: madvise(2).
fn takes(part: &Part, advice: Advice) -> bool {
    let lets_go = matches!(advice, Advice::DontNeed | Advice::Free);
    if lets_go && Kept::of(part).is_locked && !wrong!(LockedPagesMayGo) {
        return false;
    }
    let takes_all = match advice {
        Advice::Free => wrong!(AnythingMayBeFreed),
        Advice::WipeOnFork => wrong!(AnythingMayBeWiped),
        Advice::Hint
        | Advice::DontNeed
        | Advice::DontNeedLocked
        | Advice::DontFork
        | Advice::DoFork
        | Advice::KeepOnFork
        | Advice::PopulateRead
        | Advice::PopulateWrite
        | Advice::Unwritten => true,
    };
    takes_all || part.shows == Shows::Zeros
}
/// What a child is to have of one mapping: the four pieces of advice about `fork`. The rights stay as they are, so no page table changes.
fn says_for_a_child<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    part: &Part,
    advice: Advice,
) -> Result<(), MapError> {
    let kept = Kept::of(part);
    let mut new = kept;
    match advice {
        Advice::DontFork => new.stays_here = true,
        Advice::DoFork => new.stays_here = false,
        Advice::WipeOnFork => new.is_wiped = true,
        Advice::KeepOnFork => new.is_wiped = wrong!(AWipeIsForEver) && kept.is_wiped,
        Advice::Hint
        | Advice::DontNeed
        | Advice::DontNeedLocked
        | Advice::Free
        | Advice::PopulateRead
        | Advice::PopulateWrite
        | Advice::Unwritten => {}
    }
    if new == kept {
        return Ok(());
    }
    let says = |part: &Part| {
        Some(Allowed {
            rights: part.rights,
            mark: new.mark(),
        })
    };
    all.protect(at, me, part.range, says)
}
