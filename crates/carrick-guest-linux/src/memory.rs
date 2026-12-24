//! A program's memory.
//!
//! The space has all of it, the heap too, so nothing about it is kept here. What real Linux answers is in the records of
//! `maps`, which makes every mistake it can, and of `mappings`. Each declaration has its call's arguments in the order of
//! its man page.
use crate::{
    CpuOf, LinuxRegs, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::{Arch, PAGE, Pages, UserVa, VaRange};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Cpu, Errno, Fd, Length, MapFlags, MapKind, MapOffset, MapPlace, MapRights, MarkedVa, NewRights,
    Stretch,
};
use carrick_mem::{MapError, Mapped, NewMapping, Promise, Sys, Where};
use carrick_wire::{must, stop, wrong};

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) struct BrkArgs {
        end: Option<UserVa>,
    }
}
/// brk(2), "C library/kernel differences": it answers where the heap ends now, whether or not that has changed.
pub(crate) fn brk<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: BrkArgs,
) -> Result<UserVa, Early> {
    let end = cx.space.move_heap(&mut cx.at, &cx.me, args.end.read());
    Ok(must(
        end,
        "a program's heap begins when the program is loaded",
    ))
}
arguments! {
    pub(crate) struct MmapArgs<C: Cpu> {
        at: Option<UserVa>,
        len: Length,
        rights: MapRights,
        flags: MapFlags<C>,
        fd: Fd | EBADF,
        offset: MapOffset | EINVAL,
    }
}
/// mmap(2), for memory of the program's own. Files and shared memory come in slice 3.
///
/// Linux's order: an offset inside a page (EINVAL), the descriptor (EBADF) unless the flags say that there is none, then the
/// length (EINVAL if it's 0, ENOMEM if it's too long). A fixed place is ENOMEM if it reaches outside, EINVAL inside a page,
/// and EPERM if it's too low. Then come neither private nor shared (EINVAL), and last whether there is room.
pub(crate) fn mmap<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MmapArgs<CpuOf<S>>,
) -> Result<UserVa, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    args.offset.read()?;
    let flags = args.flags.read();
    if !flags.is_anonymous() {
        me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    }
    let len = args.len.read();
    if len.is_none() {
        return Err(Errno::EINVAL.into());
    }
    let pages = len.pages().ok_or(Errno::ENOMEM)?;
    let at = args.at.read();
    let at = match flags.place() {
        MapPlace::Hint => near::<CpuOf<S>>(at, pages),
        MapPlace::Fixed => Where::Over(fixed::<CpuOf<S>>(at, pages)?),
        MapPlace::FixedIfFree => Where::IfFree(fixed::<CpuOf<S>>(at, pages)?),
    };
    match flags.kind().ok_or(Errno::EINVAL)? {
        MapKind::Private if flags.is_anonymous() && !flags.is_special() => {}
        MapKind::Private | MapKind::Shared | MapKind::Droppable => return Err(Early::Unwritten),
    }
    if flags.is_from_the_pool() {
        // Nobody has put any large page there. On Linux that is so too, until an administrator does it.
        return Err(Errno::ENOMEM.into());
    }
    let MapRights(rights) = args.rights.read();
    let new = NewMapping {
        at,
        pages,
        rights,
        promise: if flags.is_unreserved() {
            Promise::Waived
        } else {
            Promise::Wanted
        },
        what: Mapped::Private(None),
    };
    let got = cx.space.map(&mut cx.at, &cx.me, new);
    got.map_err(|why| match why {
        MapError::NoMemory | MapError::NoRoom => Errno::ENOMEM.into(),
        MapError::Taken => Errno::EEXIST.into(),
        MapError::Refused => stop("mmap has looked at the place"),
    })
}
/// The page that it's in, and not below the lowest that a program may have. If that is outside or doesn't fit, it's as if
/// there were no hint. Zero is none at all.
fn near<C: Cpu>(hint: Option<UserVa>, pages: Pages) -> Where {
    const ITS_PAGE: u64 = !(PAGE as u64 - 1);
    let page = |at: UserVa| UserVa::new(at.get() & ITS_PAGE);
    let hint = hint.and_then(page).filter(|at| at.get() > 0);
    let start = hint.map(|at| at.max(C::LOWEST));
    let fits = |start: &UserVa| ends_inside(*start, pages);
    start.filter(fits).map_or(Where::Anywhere, Where::Near)
}
fn fixed<C: Cpu>(at: Option<UserVa>, pages: Pages) -> Result<UserVa, Errno> {
    let start = at.filter(|start| ends_inside(*start, pages));
    let start = start.ok_or(Errno::ENOMEM)?;
    if !is_whole(start) {
        return Err(Errno::EINVAL);
    }
    if start < C::LOWEST && !wrong!(ANullPointerIsAPlace) {
        return Err(Errno::EPERM);
    }
    Ok(start)
}
fn ends_inside(start: UserVa, pages: Pages) -> bool {
    VaRange { start, pages }.end() <= UserVa::END
}
fn is_whole(at: UserVa) -> bool {
    at.get().is_multiple_of(PAGE as u64)
}
arguments! {
    pub(crate) struct MunmapArgs<C: Cpu> {
        at: MarkedVa<C>,
        len: Length,
    }
}
/// munmap(2). All its mistakes are EINVAL, and it's none if nothing is there.
pub(crate) fn munmap<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: MunmapArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (at, len) = (args.at.read(), args.len.read());
    let Stretch::Whole(range) = at.stretch(len) else {
        return Err(Errno::EINVAL.into());
    };
    if len.is_none() || !at.is_whole_page() {
        return Err(Errno::EINVAL.into());
    }
    let gone = cx.space.unmap(&mut cx.at, &cx.me, range);
    gone.map_err(|why| match why {
        MapError::NoMemory => Errno::ENOMEM.into(),
        MapError::Refused | MapError::NoRoom | MapError::Taken => Errno::EINVAL.into(),
    })
}
arguments! {
    pub(crate) struct MprotectArgs<C: Cpu> {
        at: MarkedVa<C>,
        len: Length,
        rights: NewRights,
    }
}
/// mprotect(2). Linux's order: an address inside a page and rights that contradict each other (EINVAL), nothing to do (0), a
/// length that wraps around (ENOMEM), rights that nobody knows (EINVAL). Then it goes from page to page, and all that can
/// stop it is ENOMEM: a hole, the end of the user half, or more to write to than there is memory. What came before that has
/// its new rights.
pub(crate) fn mprotect<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: MprotectArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (at, len, rights) = (args.at.read(), args.len.read(), args.rights.read());
    if !at.is_whole_page() || rights == NewRights::BothWays {
        return Err(Errno::EINVAL.into());
    }
    if len.is_none() {
        return Ok(());
    }
    let stretch = at.stretch(len);
    let rights = match (stretch, rights) {
        (Stretch::Wraps, _) => return Err(Errno::ENOMEM.into()),
        (_, NewRights::These(rights)) => rights,
        (_, NewRights::Unknown | NewRights::AsItGrows | NewRights::BothWays) => {
            return Err(Errno::EINVAL.into());
        }
    };
    let (Stretch::Whole(range) | Stretch::CutOff(range)) = stretch else {
        return Err(Errno::ENOMEM.into());
    };
    let done = cx.space.protect(&mut cx.at, &cx.me, range, rights);
    if done.is_err() || matches!(stretch, Stretch::CutOff(_)) && !wrong!(TheEndIsNoHole) {
        return Err(Errno::ENOMEM.into());
    }
    Ok(())
}
