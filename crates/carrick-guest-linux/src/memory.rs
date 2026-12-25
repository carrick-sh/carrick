//! A program's memory.
//!
//! The space has all of it, the heap too, so nothing about it is kept here. What real Linux answers is in the records of
//! `maps`, which makes every mistake it can, and of `mappings`. Each declaration has its call's arguments in the order of
//! its man page.
use crate::{
    CpuOf, LinuxRegs, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::{Arch, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Cpu, Errno, Fd, Length, Limit, MapFlags, MapKind, MapOffset, MapPlace, MapRights, MarkedVa,
    NewCode, NewRights, PageSize, Resource, Rlimit, Stretch,
};
use carrick_mem::{Allowed, MapError, Mapped, Mappings, Mark, NewMapping, Part, Space, Sys};
use carrick_sync::{At, ChangeL, Current, Killed, MayWaitForever};
use carrick_wire::{must, wrong};

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

/// What we keep with each mapping, as its [`Mark`]. So neighbours become one only if all of it is the same, as on Linux.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Kept {
    pub promise: Promise,
    /// The first stack. mprotect(2) takes `PROT_GROWSDOWN` for nothing else.
    pub grows_down: bool,
    /// `MAP_SHARED`. No mapping is that before 3.4 of slice 3: until then `mmap` leaves it unwritten.
    pub is_shared: bool,
}
/// Whether there has to be memory for all of a mapping at once: `overcommit_memory` 0 in proc_sys_vm(5). Linux looks at each
/// mapping by itself, so together they may want more than there is, and then a program can find none at a touch.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Promise {
    /// Nobody could write there yet.
    NotYet,
    /// Somebody could, and there was enough for all of it. Whoever may write there again needn't ask.
    Given,
    /// `MAP_NORESERVE`: the program knows that it may find none.
    Waived,
}
impl Kept {
    const GROWS_DOWN: u8 = 4;
    const IS_SHARED: u8 = 8;
    pub(crate) const fn mark(self) -> Mark {
        let promise = match self.promise {
            Promise::NotYet => 0,
            Promise::Given => 1,
            Promise::Waived => 2,
        };
        let grows = if self.grows_down { Kept::GROWS_DOWN } else { 0 };
        let shared = if self.is_shared { Kept::IS_SHARED } else { 0 };
        Mark(promise | grows | shared)
    }
    fn of(part: &Part) -> Kept {
        part.mark.into()
    }
}
impl From<Mark> for Kept {
    fn from(Mark(bits): Mark) -> Kept {
        let promise = match bits & !(Kept::GROWS_DOWN | Kept::IS_SHARED) {
            1 => Promise::Given,
            2 => Promise::Waived,
            _ => Promise::NotYet,
        };
        Kept {
            promise,
            grows_down: bits & Kept::GROWS_DOWN != 0,
            is_shared: bits & Kept::IS_SHARED != 0,
        }
    }
}
impl From<Promise> for Kept {
    fn from(promise: Promise) -> Kept {
        Kept {
            promise,
            grows_down: false,
            is_shared: false,
        }
    }
}
impl Promise {
    /// For so many pages that somebody may write to from now on. `None` is ENOMEM.
    pub(crate) fn opens<S: Sys>(self, pages: Pages) -> Option<Promise> {
        match self {
            Promise::NotYet if is_too_much::<S>(pages) => None,
            Promise::NotYet => Some(Promise::Given),
            Promise::Given | Promise::Waived => Some(self),
        }
    }
    /// Nobody may write there from now on. If nobody has ever touched it, Linux forgets that it was promised *(record)*.
    fn closes(self, part: &Part) -> Promise {
        match self {
            Promise::Given if !part.is_touched && !wrong!(APromiseStays) => Promise::NotYet,
            Promise::NotYet | Promise::Given | Promise::Waived => self,
        }
    }
}
/// More than all of the machine's memory.
fn is_too_much<S: Sys>(pages: Pages) -> bool {
    pages.0 > S::memory().frames.all().0 && !wrong!(PromisesWhatNeverFits)
}
/// A fork promises all of it once more, for each mapping by itself. Two of them may have become one since, and then that one can
/// be too long. Linux says ENOMEM.
///
/// Another thread may change something between this and the fork. That does no harm: a child then has what this program had.
pub(crate) fn can_be_promised_twice<S: Sys>(cx: &mut Cx<'_, S>) -> Result<(), Early> {
    let me = &cx.me;
    let too_long = |part: &Part| {
        Kept::of(part).promise == Promise::Given && is_too_much::<S>(part.range.pages)
    };
    let refused = cx.space.change(&mut cx.at, me, |all, at| {
        Ok::<_, Early>(all.find(at, me, too_long))
    })?;
    if refused.is_some() && !wrong!(AForkPromisesNothing) {
        return Err(Errno::ENOMEM.into());
    }
    Ok(())
}
fn refused(why: MapError) -> Early {
    match why {
        MapError::NoMemory => Errno::ENOMEM.into(),
        MapError::Refused => Errno::EINVAL.into(),
        MapError::Killed(why) => why.into(),
    }
}

/// How much a process may have mapped, and how much of that may be data: `RLIMIT_AS` and `RLIMIT_DATA` in getrlimit(2). What counts
/// is in the record of `prlimit64-memory`.
#[derive(Clone, Copy, Debug)]
pub struct Most {
    addresses: Limit,
    data: Limit,
    /// Only for how long the heap is.
    heap: Limit,
}
impl Most {
    pub const ANYTHING: Most = Most {
        addresses: Limit::INFINITY,
        data: Limit::INFINITY,
        heap: Limit::INFINITY,
    };
    /// Whether there is no limit but for the heap. Then nobody has to count.
    fn is_anything(self) -> bool {
        (self.addresses, self.data) == (Limit::INFINITY, Limit::INFINITY)
    }
    pub(crate) fn for_the_caller<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Most {
        if wrong!(MemoryHasNoLimit) {
            return Most::ANYTHING;
        }
        let addresses = me.about().limit(&mut cx.at, Resource::AddressSpace);
        Most::of(addresses, me.about().limit(&mut cx.at, Resource::Data))
    }
    pub fn of(addresses: Rlimit, data: Rlimit) -> Most {
        // The page doesn't say that 0 is no limit of its own, and that then the hard one holds *(record)*.
        let none = data.soft == Limit(0) && !wrong!(NoDataIsNone);
        Most {
            addresses: addresses.soft,
            data: if none { data.hard } else { data.soft },
            heap: data.soft,
        }
    }
}
/// Whether so many pages are within a limit.
fn is_within(has: Pages, more: Pages, most: Limit) -> bool {
    Pages(has.0.saturating_add(more.0)).bytes() <= most.0
}
/// Whether pages may have these rights, although the process gets no new code: PR_SET_MDWE(2const). `had` is what they have now, or
/// `None` for a new mapping. That one may be code, as long as nobody can write there.
fn is_old_code(rights: Option<Rights>, had: Option<Option<Rights>>) -> bool {
    let runs = |rights: Option<Rights>| rights.is_some_and(|rights| rights.execute);
    let both = rights.is_some_and(|rights| rights.write && rights.execute);
    let gains = had.is_some_and(|had| !runs(had) && !wrong!(DataBecomesCode));
    let is_new = runs(rights) && gains;
    !both && !is_new
}
fn new_code<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> NewCode {
    if wrong!(NewCodeIsAlwaysWelcome) {
        return NewCode::May;
    }
    me.about().itself(&mut cx.at, |itself| itself.new_code())
}
fn gets_no_new_code<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> bool {
    new_code(cx, me) != NewCode::May
}
/// Whether a new program is one that this process may become, if its new memory gets no new code: no part of it can be written and run.
/// Its stack may, as on Linux.
pub(crate) fn has_only_old_code<S: Sys>(
    space: &Space<S>,
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
) -> Result<bool, Killed> {
    let mut code = new_code(cx, me);
    if !wrong!(TheOldMemoryCounts) {
        code = code.in_new_memory()
    }
    if code == NewCode::May || wrong!(ANewProgramBringsNewCode) {
        return Ok(true);
    }
    let who = &cx.me;
    space.change(&mut cx.at, who, |all, at| {
        let new = |part: &Part| !Kept::of(part).grows_down && !is_old_code(part.rights, None);
        Ok(all.find(at, who, new).is_none())
    })
}
/// Whether these count as data: private pages that can be written, but not a stack.
fn is_data(rights: Option<Rights>, kept: Kept) -> bool {
    rights.is_some_and(|rights| rights.write)
        && (!kept.grows_down || wrong!(AStackIsData))
        && (!kept.is_shared || wrong!(SharedMemoryIsData))
}
/// What `RLIMIT_AS` and `RLIMIT_DATA` count.
pub(crate) struct Counted {
    addresses: Pages,
    data: Pages,
}
impl Counted {
    pub(crate) const NOTHING: Counted = Counted {
        addresses: Pages(0),
        data: Pages(0),
    };
    /// So many pages of a mapping with these rights. Of a stack only those that it would have on Linux.
    pub(crate) fn adds(&mut self, pages: Pages, rights: Option<Rights>, kept: Kept) {
        let add = |to: &mut Pages| to.0 = to.0.saturating_add(pages.0);
        add(&mut self.addresses);
        if is_data(rights, kept) {
            add(&mut self.data)
        }
    }
    /// Whether a new program may begin with all of this. Nobody has to bring it to say so.
    ///
    /// Linux looks at each part as it maps it. By then the old program has gone, so the process ends with SIGSEGV. Here `execve` answers
    /// ENOMEM, and the old one goes on: docs/linux.md.
    pub(crate) fn may_begin(&self, most: Most) -> bool {
        let none = Pages(0);
        most.is_anything()
            || is_within(self.addresses, none, most.addresses)
                && is_within(self.data, none, most.data)
            || wrong!(ANewProgramMayHaveAnything)
    }
}
/// What a process has, as its limits count it.
struct Has {
    counted: Counted,
    /// So many of its pages lie in the range that somebody has asked about.
    there: Pages,
}
impl Has {
    /// It goes over every mapping. So whoever asks for a process without limits doesn't do it.
    fn of<S: Sys>(
        all: &Mappings<'_, S>,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Has {
        let stack = begin_of_the_stack(all, at, me);
        let mut has = Has {
            counted: Counted::NOTHING,
            there: Pages(0),
        };
        all.find(at, me, |part| {
            // Only what we keep free below the stack is like that. On Linux no mapping is there.
            if part.is_reserved && !wrong!(WhatIsKeptFreeCounts) {
                return false;
            }
            let (kept, mut its) = (Kept::of(part), part.range);
            if kept.grows_down {
                its = VaRange::up_to(its.start.max(stack), its.end())
            }
            has.counted.adds(its.pages, part.rights, kept);
            let start = its.start.max(range.start);
            let there = VaRange::up_to(start, its.end().min(range.end()));
            has.there.0 = has.there.0.saturating_add(there.pages.0);
            false
        });
        has
    }
    /// So many of them, which it has already, can be written from now on. Says whether they may.
    ///
    /// If the process also has so many addresses that it couldn't map them once more, Linux doesn't refuse it *(record)*.
    fn may_be_data(&mut self, pages: Pages, most: Most) -> bool {
        let Counted { addresses, data } = &mut self.counted;
        let may =
            is_within(*data, pages, most.data) || !is_within(*addresses, pages, most.addresses);
        data.0 = data.0.saturating_add(pages.0);
        may || wrong!(OnlyNewDataCounts)
    }
}
/// On Linux a stack begins short, and grows down to each page that somebody touches. Ours has all its addresses from the start. So
/// this says where Linux's would begin by now. If there is no stack, it's anywhere.
fn begin_of_the_stack<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
) -> UserVa {
    let mut whole: Option<VaRange> = None;
    all.find(at, me, |part| {
        if Kept::of(part).grows_down {
            let start = whole.map_or(part.range.start, |whole| whole.start);
            whole = Some(VaRange::up_to(start, part.range.end()))
        }
        false
    });
    let Some(whole) = whole.filter(|_| !wrong!(AStackCountsWhole)) else {
        return UserVa::LOWEST;
    };
    let touched = all.lowest_page(at, me, whole);
    let at_first = all.notes.map_or(whole.start, |[_, _, stack]| stack);
    touched.map_or(at_first, |touched| touched.min(at_first))
}
/// Whether the process may have a new mapping there, or it's ENOMEM.
///
/// What gives way to it doesn't count any more. On Linux that is so for the data even if nobody could write there: a program can
/// get more of that than it may have, if it maps it in the place of something else *(record)*.
fn may_map<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    most: Most,
    range: VaRange,
    rights: Option<Rights>,
    kept: Kept,
) -> bool {
    if most.is_anything() {
        return true;
    }
    let has = Has::of(all, at, me, range);
    let mut more = range.pages;
    if !wrong!(WhatGivesWayStillCounts) {
        more.0 = more.0.saturating_sub(has.there.0)
    }
    let is_data = is_data(rights, kept);
    let Counted { addresses, data } = has.counted;
    is_within(addresses, more, most.addresses) && (!is_data || is_within(data, more, most.data))
}

/// What a program may do with its heap.
const HEAP: Rights = Rights {
    write: true,
    execute: false,
};
/// The program's heap is here from now on, with nothing in it.
///
/// It's two numbers that the space keeps for us, where it begins and where it ends, and no mapping: a program may take a page
/// out of its heap, or map something else there, and the end stays where it is. A third number is `stack`: where its first stack
/// would begin on Linux.
pub fn begin_heap<S: Sys, H: MayWaitForever>(
    space: &Space<S>,
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
    start: UserVa,
    stack: UserVa,
) -> Result<(), Killed> {
    space.change(at, me, |all, _| {
        *all.notes = Some([start, start, stack]);
        Ok(())
    })
}
/// Moves the end of the heap, if that can be, and says where it is then. `None` only asks for that.
///
/// New pages are zeros and may be written. They need as many free places and one more, so that nobody runs from the heap into
/// another mapping. Whatever is mapped behind a new end is gone, whoever mapped it. But if nothing is there, the end stays. So it
/// is on Linux.
///
/// It also stays if the heap is longer than `most` allows, even if it wouldn't grow. Linux adds what the program's file has for
/// its data to that: docs/linux.md.
pub fn move_heap<S: Sys, H: MayWaitForever>(
    space: &Space<S>,
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
    to: Option<UserVa>,
    most: Most,
) -> Result<UserVa, Killed> {
    space.change(at, me, |all, at| {
        let [start, end, stack] = must(
            *all.notes,
            "a program's heap begins when the program is loaded",
        );
        let Some(to) = to.filter(|to| *to >= start) else {
            return Ok(end);
        };
        if to.get().saturating_sub(start.get()) > most.heap.0 && !wrong!(AHeapOnlyGrowsIntoItsLimit)
        {
            return Ok(end);
        }
        match fit_heap(all, at, me, end, to, most) {
            Ok(()) => {
                *all.notes = Some([start, to, stack]);
                Ok(to)
            }
            Err(MapError::Killed(why)) => Err(why),
            Err(MapError::NoMemory | MapError::Refused) => Ok(end),
        }
    })
}
fn fit_heap<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    end: UserVa,
    to: UserVa,
    most: Most,
) -> Result<(), MapError> {
    // The bytes that the heap still has in its last page stay.
    let up = |va: UserVa| {
        let page = PAGE as u64;
        let up = va.get().next_multiple_of(page);
        let loses = va < end && up > va.get() && wrong!(TheHeapsLastPageGoesToo);
        UserVa::new(if loses { up.saturating_sub(page) } else { up }).ok_or(MapError::Refused)
    };
    let (old, new) = (up(end)?, up(to)?);
    let range = VaRange::up_to(old.min(new), old.max(new).get());
    if new > old {
        let mut free = range;
        if !wrong!(TheHeapTouchesOthers) {
            free.pages.0 = free.pages.0.saturating_add(1)
        }
        if free.end() > UserVa::END || all.first_in(at, me, free).is_some() {
            return Err(MapError::Refused);
        }
        if !may_map(all, at, me, most, range, Some(HEAP), Promise::NotYet.into()) {
            return Err(MapError::NoMemory);
        }
        let promise = Promise::NotYet.opens::<S>(range.pages);
        let new = NewMapping {
            rights: Some(HEAP),
            mark: Kept::from(promise.ok_or(MapError::NoMemory)?).mark(),
            what: Mapped::Private(None),
        };
        all.map(at, me, range, new)
    } else if new < old {
        if wrong!(ASmallerHeapIsNewData)
            && !may_map(all, at, me, most, range, Some(HEAP), Promise::NotYet.into())
        {
            return Err(MapError::NoMemory);
        }
        if all.first_in(at, me, range).is_none() && !wrong!(TheHeapGivesBackNothing) {
            return Err(MapError::Refused);
        }
        all.unmap(at, me, range)
    } else {
        Ok(())
    }
}
arguments! {
    pub(crate) struct BrkArgs {
        end: Option<UserVa>,
    }
}
/// brk(2), "C library/kernel differences": it answers where the heap ends now, whether or not that has changed.
pub(crate) fn brk<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: BrkArgs,
) -> Result<UserVa, Early> {
    let most = Most::for_the_caller(cx, me);
    let to = args.end.read();
    Ok(move_heap(&cx.space, &mut cx.at, &cx.me, to, most)?)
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
/// Linux's order *(records of `maps` and `orders`)*: an offset inside a page (EINVAL), the descriptor (EBADF) unless the flags
/// say that there is none, a large page of an unknown size (EINVAL), then the length (EINVAL if it's 0, ENOMEM if it's too long).
/// A fixed place is ENOMEM if it reaches outside, EINVAL inside a page, and EPERM if it's too low. Then come whether the place is
/// taken (EEXIST) or nothing is free (ENOMEM), too much that is locked (EPERM or EAGAIN), neither private nor shared (EINVAL),
/// code that can be written in a process that gets no new code (EACCES), and last whether the process may have so much, and whether there is memory. For large pages it makes room between these two, and
/// looks only then whether the offset is one of theirs (EINVAL). So what was at a fixed place is gone, although the call fails, unless a
/// limit has stopped it.
pub(crate) fn mmap<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MmapArgs<CpuOf<S>>,
) -> Result<UserVa, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let MapOffset(offset) = args.offset.read()?;
    let flags = args.flags.read();
    if !flags.is_anonymous() {
        me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    }
    let (its_pages, len) = match flags.page_size() {
        PageSize::Ordinary => (Pages(1), args.len.read()),
        PageSize::Large(pages) => (pages, args.len.read().in_large(pages)),
        PageSize::Unknown => return Err(Errno::EINVAL.into()),
    };
    if len.is_none() {
        return Err(Errno::EINVAL.into());
    }
    let pages = len.pages().ok_or(Errno::ENOMEM)?;
    let place = flags.place();
    let wanted = match place {
        MapPlace::Hint => {
            near::<CpuOf<S>>(args.at.read(), pages).filter(|_| !wrong!(AHintIsNoMatter))
        }
        MapPlace::Fixed | MapPlace::FixedIfFree => {
            Some(fixed::<CpuOf<S>>(args.at.read(), pages, its_pages)?)
        }
    };
    let MapRights(rights) = args.rights.read();
    let locked = me.about().locked_memory(&mut cx.at);
    let no_new_code = gets_no_new_code(cx, me);
    let most = Most::for_the_caller(cx, me);
    let who = &cx.me;
    cx.space.change(&mut cx.at, who, |all, at| {
        let range = match wanted {
            Some(range) if place == MapPlace::Fixed => range,
            Some(range) if all.first_in(at, who, range).is_none() => range,
            Some(range) if place == MapPlace::FixedIfFree => {
                if !wrong!(IfFreeGoesOver) {
                    return Err(Errno::EEXIST.into());
                }
                range
            }
            Some(_) | None => all.gap(at, who, pages).ok_or(Errno::ENOMEM)?,
        };
        if flags.is_locked() {
            may_lock(pages, locked)?
        }
        let kind = flags.kind().ok_or(Errno::EINVAL)?;
        if no_new_code && !is_old_code(rights, None) {
            return Err(Errno::EACCES.into());
        }
        match kind {
            MapKind::Private if flags.is_anonymous() && !flags.is_special() => {}
            MapKind::Private | MapKind::Shared | MapKind::Droppable => {
                return Err(Early::Unwritten);
            }
        }
        let kept = |promise: Promise| Kept {
            is_shared: kind == MapKind::Shared,
            ..promise.into()
        };
        let is_too_late = its_pages != Pages(1) && wrong!(LargePagesComeBeforeTheLimits);
        if !is_too_late && !may_map(all, at, who, most, range, rights, kept(Promise::NotYet)) {
            return Err(Errno::ENOMEM.into());
        }
        if its_pages != Pages(1) {
            // The pool is empty. On Linux that is so too, until an administrator fills it. Without a promise it's a mapping
            // all the same, and each touch is a SIGBUS.
            let is_theirs =
                offset.0.is_multiple_of(its_pages.0) || wrong!(ALargePageBeginsAnywhere);
            if is_theirs && flags.is_unreserved() {
                return Err(Early::Unwritten);
            }
            if !wrong!(LargePagesTakeNothingAway) {
                all.unmap(at, who, range).map_err(refused)?
            }
            return Err(if is_theirs {
                Errno::ENOMEM
            } else {
                Errno::EINVAL
            }
            .into());
        }
        let mut promise = if flags.is_unreserved() {
            Promise::Waived
        } else {
            Promise::NotYet
        };
        if rights.is_some_and(|rights| rights.write) {
            let more = not_yet_promised(all, at, who, range);
            promise = promise.opens::<S>(more).ok_or(Errno::ENOMEM)?
        }
        let new = NewMapping {
            rights,
            mark: kept(promise).mark(),
            what: Mapped::Private(None),
        };
        all.map(at, who, range, new).map_err(refused)?;
        Ok(range.start)
    })
}
/// How much more there has to be for a new mapping here. What it takes the place of has been promised already *(asked on Linux
/// 6.12)*. Nobody needs to know unless all of it is too much.
fn not_yet_promised<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
) -> Pages {
    let mut more = range.pages;
    if !is_too_much::<S>(more) || wrong!(WhatGoesIsPromisedToo) {
        return more;
    }
    all.find(at, me, |part| {
        if Kept::of(part).promise == Promise::Given && part.range.meets(range) {
            let start = part.range.start.max(range.start);
            let had = VaRange::up_to(start, part.range.end().min(range.end()));
            more.0 = more.0.saturating_sub(had.pages.0)
        }
        false
    });
    more
}
/// setrlimit(2), `RLIMIT_MEMLOCK`: how much a program without privileges may lock. Here each call is looked at by itself.
fn may_lock(pages: Pages, most: Limit) -> Result<(), Errno> {
    if most == Limit(0) {
        return Err(Errno::EPERM);
    }
    if pages.bytes() > most.0 && !wrong!(LocksWithoutALimit) {
        return Err(Errno::EAGAIN);
    }
    Ok(())
}
/// The page that it's in, and not below the lowest that a program may have. If that is outside or doesn't fit, it's as if
/// there were no hint. Zero is none at all.
fn near<C: Cpu>(hint: Option<UserVa>, pages: Pages) -> Option<VaRange> {
    const ITS_PAGE: u64 = !(PAGE as u64 - 1);
    let page = |at: UserVa| UserVa::new(at.get() & ITS_PAGE);
    let hint = hint.and_then(page).filter(|at| at.get() > 0)?;
    let start = hint.max(C::LOWEST);
    Some(VaRange { start, pages }).filter(is_inside)
}
/// It has to begin where one of `its_pages` can.
fn fixed<C: Cpu>(at: Option<UserVa>, pages: Pages, its_pages: Pages) -> Result<VaRange, Errno> {
    let range = at.map(|start| VaRange { start, pages });
    let range = range.filter(is_inside).ok_or(Errno::ENOMEM)?;
    if !range.start.get().is_multiple_of(its_pages.bytes()) {
        return Err(Errno::EINVAL);
    }
    if range.start < C::LOWEST && !wrong!(ANullPointerIsAPlace) {
        return Err(Errno::EPERM);
    }
    Ok(range)
}
fn is_inside(range: &VaRange) -> bool {
    range.end() <= UserVa::END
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
    let me = &cx.me;
    cx.space.change(&mut cx.at, me, |all, at| {
        all.unmap(at, me, range).map_err(refused)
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
/// length that wraps around (ENOMEM), rights that nobody knows (EINVAL). Then it goes from page to page. What can stop it is
/// ENOMEM: a hole, the end of the user half, or more to write to than there is memory or than the process may have. Or it's EACCES,
/// in a process that gets no new code. What came before that has its new rights.
pub(crate) fn mprotect<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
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
    if stretch == Stretch::Wraps {
        return Err(Errno::ENOMEM.into());
    }
    if rights == NewRights::Unknown {
        return Err(Errno::EINVAL.into());
    }
    let (Stretch::Whole(range) | Stretch::CutOff(range)) = stretch else {
        return Err(Errno::ENOMEM.into());
    };
    let no_new_code = gets_no_new_code(cx, me);
    let most = Most::for_the_caller(cx, me);
    let who = &cx.me;
    cx.space.change(&mut cx.at, who, |all, at| {
        let (range, rights) = match rights {
            NewRights::These(rights) => (range, rights),
            NewRights::GrowsDown(rights) => (and_all_below(all, at, who, range)?, rights),
            NewRights::GrowsUp => {
                let first = all.first_in(at, who, range).filter(is_its_own);
                let there = first.is_some_and(|part| part.range.start == range.start);
                return Err(if there { Errno::EINVAL } else { Errno::ENOMEM }.into());
            }
            NewRights::Unknown | NewRights::BothWays => return Err(Errno::EINVAL.into()),
        };
        let mut is_denied = false;
        let mut has = (most.data != Limit::INFINITY).then(|| Has::of(all, at, who, range));
        let says = |part: &Part| {
            is_its_own(part).then_some(())?;
            is_denied = no_new_code && !is_old_code(rights, Some(part.rights));
            if is_denied {
                return None;
            }
            let mut kept = Kept::of(part);
            if let Some(has) = &mut has
                && is_data(rights, kept)
                && !is_data(part.rights, kept)
            {
                has.may_be_data(part.range.pages, most).then_some(())?
            }
            kept.promise = if rights.is_some_and(|rights| rights.write) {
                kept.promise.opens::<S>(part.range.pages)?
            } else {
                kept.promise.closes(part)
            };
            Some(Allowed {
                rights,
                mark: kept.mark(),
            })
        };
        match all.protect(at, who, range, says) {
            Err(MapError::Killed(why)) => return Err(why.into()),
            Err(MapError::Refused) if is_denied && !wrong!(NewCodeIsAHole) => {
                return Err(Errno::EACCES.into());
            }
            Err(MapError::NoMemory | MapError::Refused) => return Err(Errno::ENOMEM.into()),
            Ok(()) => {}
        }
        if matches!(stretch, Stretch::CutOff(_)) && !wrong!(TheEndIsNoHole) {
            return Err(Errno::ENOMEM.into());
        }
        Ok(())
    })
}
/// Whether the program has mapped this. What we keep free below its stack it hasn't, and on Linux nothing is there *(record:
/// `below_the_stack`)*.
fn is_its_own(part: &Part) -> bool {
    !part.is_reserved || wrong!(WhatIsKeptFreeHasRights)
}
/// `PROT_GROWSDOWN`: to the end of `range`, but from the beginning of the mapping that has its first page. If nothing is at the beginning
/// of `range`, that is the next one above, and what is below that stays as it is *(record: `below_the_stack`)*. Only the first stack takes
/// that.
fn and_all_below<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
) -> Result<VaRange, Errno> {
    let its = |part: &Part| part.range.end() > range.start.get() && is_its_own(part);
    let first = all.find(at, me, its);
    let first = first
        .filter(|first| first.range.start.get() < range.end() || wrong!(AHoleBelongsToTheNextOne));
    let first = first.ok_or(Errno::ENOMEM)?;
    if !Kept::of(&first).grows_down {
        return Err(Errno::EINVAL);
    }
    if wrong!(OnlyTheseGrowDown) {
        return Ok(range);
    }
    Ok(VaRange::up_to(first.range.start, range.end()))
}

#[cfg(test)]
mod what_is_data {
    use super::{Kept, Promise, is_data};
    use carrick_arch::Rights;

    /// `RLIMIT_DATA` counts what a program may write to and nobody else sees: getrlimit(2). A mark tells which that is, whatever else is
    /// kept with the mapping.
    #[test]
    fn only_private_memory_is_data() {
        let may = |write| {
            Some(Rights {
                write,
                execute: false,
            })
        };
        for promise in [Promise::NotYet, Promise::Given, Promise::Waived] {
            for (grows_down, is_shared) in [(false, false), (true, false), (false, true)] {
                let kept = Kept {
                    promise,
                    grows_down,
                    is_shared,
                };
                assert!(Kept::from(kept.mark()) == kept, "a mark loses something");
                let counts = !grows_down && !is_shared;
                assert_eq!(is_data(may(true), kept), counts, "whether this is data");
                assert!(
                    !is_data(may(false), kept) && !is_data(None, kept),
                    "nobody can write there"
                )
            }
        }
    }
}
