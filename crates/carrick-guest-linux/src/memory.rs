//! A program's memory.
//!
//! The space has all of it, the heap too, so nothing about it is kept here. What real Linux answers is in the records of
//! `maps`, which makes every mistake it can, and of `mappings`. Each declaration has its call's arguments in the order of
//! its man page.
use crate::{
    CpuOf, LinuxRegs,
    about::About,
    arguments,
    descriptors::{OpenFile, What},
    linux::{Early, LinuxThread},
    load::STACK,
    node::NodeEnd,
    paths,
};
use carrick_arch::{Access, Arch, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_files::FileEnd;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Cpu, Errno, Fd, Length, Limit, MapFlags, MapKind, MapOffset, MapPlace, MapRights, MarkedVa,
    MoveFlags, NewCode, NewRights, PageSize, Programs, Rlimit, Stretch,
};
use carrick_mem::{
    Allowed, Goes, ItsPages, Leaves, MapError, Mapped, Mappings, Mark, MemObject, NewMapping,
    PageNr, Part, Ref, Shows, Source, Space, Sys,
};
use carrick_sync::{At, ChangeL, Current, Killed, Level, Top};
use carrick_wire::{must, wrong};

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

/// What we keep with each mapping, as its [`Mark`]. So neighbours become one only if all of it is the same, as on Linux.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Kept {
    pub promise: Promise,
    /// Private pages over a file. What was promised for them stays promised *(asked on Linux 6.12)*.
    pub over_a_file: bool,
    /// The first stack. mprotect(2) takes `PROT_GROWSDOWN` for nothing else.
    pub grows_down: bool,
    /// `MAP_SHARED`. Its pages are others' too, so they never count as this program's data.
    pub is_shared: bool,
    /// `MADV_DONTFORK`: a child doesn't get it.
    pub stays_here: bool,
    /// `MADV_WIPEONFORK`: a child gets zeros in its place.
    pub is_wiped: bool,
    /// `MAP_LOCKED` and mlock(2). A child has the mapping without it.
    pub is_locked: bool,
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
    const OVER_A_FILE: u8 = 8;
    const IS_SHARED: u8 = 16;
    const STAYS_HERE: u8 = 32;
    const IS_WIPED: u8 = 64;
    const IS_LOCKED: u8 = 128;
    /// The bits that say what was promised.
    const PROMISES: u8 = 3;
    pub(crate) const fn mark(self) -> Mark {
        let promise = match self.promise {
            Promise::NotYet => 0,
            Promise::Given => 1,
            Promise::Waived => 2,
        };
        let grows = if self.grows_down { Kept::GROWS_DOWN } else { 0 };
        let over = if self.over_a_file {
            Kept::OVER_A_FILE
        } else {
            0
        };
        let shared = if self.is_shared { Kept::IS_SHARED } else { 0 };
        let stays = if self.stays_here { Kept::STAYS_HERE } else { 0 };
        let wiped = if self.is_wiped { Kept::IS_WIPED } else { 0 };
        let locked = if self.is_locked { Kept::IS_LOCKED } else { 0 };
        Mark(promise | grows | over | shared | stays | wiped | locked)
    }
    fn of(part: &Part) -> Kept {
        part.mark.into()
    }
}
impl From<Mark> for Kept {
    fn from(Mark(bits): Mark) -> Kept {
        let promise = match bits & Kept::PROMISES {
            1 => Promise::Given,
            2 => Promise::Waived,
            _ => Promise::NotYet,
        };
        Kept {
            promise,
            over_a_file: bits & Kept::OVER_A_FILE != 0,
            grows_down: bits & Kept::GROWS_DOWN != 0,
            is_shared: bits & Kept::IS_SHARED != 0,
            stays_here: bits & Kept::STAYS_HERE != 0,
            is_wiped: bits & Kept::IS_WIPED != 0,
            is_locked: bits & Kept::IS_LOCKED != 0,
        }
    }
}
impl From<Promise> for Kept {
    fn from(promise: Promise) -> Kept {
        Kept {
            promise,
            over_a_file: false,
            grows_down: false,
            is_shared: false,
            stays_here: false,
            is_wiped: false,
            is_locked: false,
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
    /// A mapping gets so many pages more. They count by themselves *(asked on Linux 6.12)*: 60% of all memory may become 120%.
    /// `None` is ENOMEM.
    fn grows<S: Sys>(self, by: Pages) -> Option<()> {
        let refuses = self == Promise::Given && is_too_much::<S>(by) && !wrong!(AGrownPartIsFree);
        (!refuses).then_some(())
    }
}
impl Kept {
    /// Nobody may write there from now on. If nobody has ever touched it, Linux forgets that it was promised *(record)*.
    fn closes(self, part: &Part) -> Promise {
        let stays = self.over_a_file && !wrong!(AFilesPromiseGoes);
        match self.promise {
            Promise::Given if !part.is_touched && !stays && !wrong!(APromiseStays) => {
                Promise::NotYet
            }
            Promise::NotYet | Promise::Given | Promise::Waived => self.promise,
        }
    }
}
/// More than all of the machine's memory.
fn is_too_much<S: Sys>(pages: Pages) -> bool {
    pages.0 > S::memory().frames.all().0 && !wrong!(PromisesWhatNeverFits)
}
/// A fork promises all of it once more, for each mapping by itself. Two of them may have become one since, and then that one can
/// be too long. Linux says ENOMEM. What [stays here](Kept::stays_here) promises nothing for the child, which doesn't get it.
pub(crate) fn goes_to_a_child<S: Sys>(part: &Part) -> Goes {
    let kept = Kept::of(part);
    let is_promised = kept.promise == Promise::Given;
    let is_asked = !kept.stays_here || wrong!(WhatStaysIsPromisedToo);
    if is_promised
        && is_asked
        && is_too_much::<S>(part.range.pages)
        && !wrong!(AForkPromisesNothing)
    {
        Goes::NoMemory
    } else if kept.stays_here && !wrong!(AChildGetsWhatStays) {
        Goes::StaysHere
    } else if kept.is_wiped && !wrong!(AChildGetsWhatIsWiped) {
        Goes::As(for_a_child(kept), ItsPages::StayHere)
    } else if for_a_child(kept) != part.mark {
        Goes::As(for_a_child(kept), ItsPages::Go)
    } else {
        Goes::Too
    }
}
/// A child has nothing that is locked: mlock(2).
fn for_a_child(mut kept: Kept) -> Mark {
    kept.is_locked &= wrong!(AChildKeepsLocks);
    kept.mark()
}
fn refused(why: MapError) -> Early {
    match why {
        MapError::NoMemory => Errno::ENOMEM.into(),
        MapError::Refused => Errno::EINVAL.into(),
        MapError::Killed(why) => why.into(),
    }
}

/// Everything that a program may do with a page.
const ALL: Rights = Rights {
    write: true,
    execute: true,
};
/// How much a process may have mapped, and how much of that may be data: `RLIMIT_AS` and `RLIMIT_DATA` in getrlimit(2). What counts
/// is in the record of `prlimit64-memory`.
#[derive(Clone, Copy, Debug)]
pub struct Most {
    addresses: Limit,
    data: Limit,
    /// Only for how long the heap is.
    heap: Limit,
    /// `RLIMIT_MEMLOCK`, if anybody is going to ask.
    locked: Limit,
}
impl Most {
    pub const ANYTHING: Most = Most {
        addresses: Limit::INFINITY,
        data: Limit::INFINITY,
        heap: Limit::INFINITY,
        locked: Limit::INFINITY,
    };
    /// Whether there is no limit but for the heap. Then nobody has to count.
    fn is_anything(self) -> bool {
        (self.addresses, self.data) == (Limit::INFINITY, Limit::INFINITY)
    }
    pub(crate) fn for_the_caller<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Most {
        Most::of_about(me.about(), &mut cx.at)
    }
    fn of_about<S: Sys, H: Level>(about: &About<S>, at: &mut At<'_, H>) -> Most {
        if wrong!(MemoryHasNoLimit) {
            return Most::ANYTHING;
        }
        let (addresses, data) = about.memory_limits(at);
        Most::of(addresses, data)
    }
    pub fn of(addresses: Rlimit, data: Rlimit) -> Most {
        // The page doesn't say that 0 is no limit of its own, and that then the hard one holds *(record)*.
        let none = data.soft == Limit(0) && !wrong!(NoDataIsNone);
        Most {
            addresses: addresses.soft,
            data: if none { data.hard } else { data.soft },
            heap: data.soft,
            locked: Limit::INFINITY,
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
fn new_code<S: Sys, H: Level>(about: &About<S>, at: &mut At<'_, H>) -> NewCode {
    if wrong!(NewCodeIsAlwaysWelcome) {
        return NewCode::May;
    }
    about.its_memory(at, |its| its.new_code())
}
fn gets_no_new_code<S: Sys, H: Level>(about: &About<S>, at: &mut At<'_, H>) -> bool {
    new_code(about, at) != NewCode::May
}
/// Carries any policy value read early by a planted mistake into `Space::change` by reference,
/// keeping the `change` closure's stack frame small on bare targets.
struct EarlyPolicy {
    most: Option<Most>,
    locked: Option<Limit>,
    no_new_code: Option<bool>,
}
impl EarlyPolicy {
    fn most<S: Sys>(&self, about: &About<S>, at: &mut At<'_, ChangeL>) -> Most {
        match self.most {
            Some(most) => most,
            None => Most::of_about(about, at),
        }
    }
    fn locked<S: Sys>(&self, about: &About<S>, at: &mut At<'_, ChangeL>) -> Limit {
        match self.locked {
            Some(locked) => locked,
            None => about.locked_memory(at),
        }
    }
    fn no_new_code<S: Sys>(&self, about: &About<S>, at: &mut At<'_, ChangeL>) -> bool {
        match self.no_new_code {
            Some(no) => no,
            None => gets_no_new_code(about, at),
        }
    }
}
/// Whether a new program is one that this process may become, if its new memory gets no new code: no part of it can be written and run.
/// Its stack may, as on Linux.
pub(crate) fn has_only_old_code<S: Sys>(
    space: &Space<S>,
    cx: &mut Cx<'_, S>,
    mut code: NewCode,
) -> Result<bool, Killed> {
    if wrong!(NewCodeIsAlwaysWelcome) {
        code = NewCode::May;
    }
    if !wrong!(TheOldMemoryCounts) {
        code = code.in_new_memory()
    }
    if code == NewCode::May || wrong!(ANewProgramBringsNewCode) {
        return Ok(true);
    }
    let who = &cx.me;
    space.change(&mut cx.at, who, |all, at| {
        let new = |part: &Part| !Kept::of(part).grows_down && !is_old_code(part.rights, None);
        Ok(all.find(at, who, new)?.is_none())
    })
}
/// Whether these count as data: private pages that can be written, but not a stack.
fn is_data(rights: Option<Rights>, kept: Kept) -> bool {
    rights.is_some_and(|rights| rights.write)
        && (!kept.grows_down || wrong!(AStackIsData))
        && (!kept.is_shared || wrong!(SharedMemoryIsData))
}
/// It has no page.
const NOWHERE: VaRange = VaRange {
    start: UserVa::LOWEST,
    pages: Pages(0),
};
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
    /// And so many of these are data.
    data_there: Pages,
}
impl Has {
    /// It goes over every mapping. So whoever asks for a process without limits doesn't do it.
    fn of<S: Sys>(
        all: &Mappings<'_, S>,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<Has, Killed> {
        let stack = FirstStack::of(all, at, me)?;
        let mut has = Has {
            counted: Counted::NOTHING,
            there: Pages(0),
            data_there: Pages(0),
        };
        all.find(at, me, |part| {
            // Only what we keep free below the stack is like that. On Linux no mapping is there.
            if part.most.is_none() && !wrong!(WhatIsKeptFreeCounts) {
                return false;
            }
            let (kept, mut its) = (Kept::of(part), part.range);
            if stack.has(part) {
                its = VaRange::up_to(its.start.max(stack.begins), its.end())
            }
            has.counted.adds(its.pages, part.rights, kept);
            let start = its.start.max(range.start);
            let there = VaRange::up_to(start, its.end().min(range.end())).pages;
            has.there.0 = has.there.0.saturating_add(there.0);
            if is_data(part.rights, kept) {
                has.data_there.0 = has.data_there.0.saturating_add(there.0)
            }
            false
        })?;
        Ok(has)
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
/// On Linux a stack begins short, and grows down to each page that somebody touches. Ours has all its addresses from the start.
struct FirstStack {
    /// None of it is below that.
    lowest: UserVa,
    /// Linux's would begin here by now.
    begins: UserVa,
}
impl FirstStack {
    /// If there is no stack, it's anywhere.
    fn of<S: Sys>(
        all: &Mappings<'_, S>,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
    ) -> Result<FirstStack, Killed> {
        let mut stack = FirstStack {
            lowest: UserVa::LOWEST,
            begins: UserVa::LOWEST,
        };
        let at_first = all.notes.map(|[_, _, stack]| stack);
        if let Some(at_first) = at_first.filter(|_| !wrong!(PagesThatHaveLeftAreTheStack)) {
            // It can't be longer than that, however much the program has found on it.
            let lowest = UserVa::new(at_first.get().saturating_sub(STACK as u64));
            stack.lowest = lowest.unwrap_or(UserVa::LOWEST)
        }
        let mut whole: Option<VaRange> = None;
        all.find(at, me, |part| {
            if stack.has(part) {
                let start = whole.map_or(part.range.start, |whole| whole.start);
                whole = Some(VaRange::up_to(start, part.range.end()))
            }
            false
        })?;
        if let Some(whole) = whole.filter(|_| !wrong!(AStackCountsWhole)) {
            let touched = all.lowest_page(at, me, whole);
            let at_first = at_first.unwrap_or(whole.start);
            stack.begins = touched.map_or(at_first, |touched| touched.min(at_first))
        }
        Ok(stack)
    }
    /// Pages that `mremap` has taken out of it still grow down, but they are a mapping like any other.
    fn has(&self, part: &Part) -> bool {
        Kept::of(part).grows_down && part.range.start >= self.lowest
    }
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
) -> Result<bool, Killed> {
    if most.is_anything() {
        return Ok(true);
    }
    let has = Has::of(all, at, me, range)?;
    let mut more = range.pages;
    if !wrong!(WhatGivesWayStillCounts) {
        more.0 = more.0.saturating_sub(has.there.0)
    }
    let is_data = is_data(rights, kept);
    let Counted { addresses, data } = has.counted;
    Ok(
        is_within(addresses, more, most.addresses)
            && (!is_data || is_within(data, more, most.data)),
    )
}
/// Whether the process may have so many pages more that are like `part`, or it's ENOMEM. If there are none, nobody asks, not even if it
/// has more than it may *(record: `remaps limits`)*.
///
/// `goes` is where `mremap` makes room for them. Linux 6.12 does that first, unlike `mmap`. So of the data only what was some gives way.
fn may_have_more<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    most: Most,
    part: &Part,
    more: Pages,
    goes: VaRange,
) -> Result<bool, Killed> {
    let is_as_long = more == Pages(0) && !wrong!(AMoveOfAsManyIsMore);
    if most.is_anything() || is_as_long || wrong!(AMoveHasNoLimit) {
        return Ok(true);
    }
    let has = Has::of(all, at, me, goes)?;
    let data_there = if wrong!(AMoveMakesRoomAsMmapDoes) {
        has.there
    } else {
        has.data_there
    };
    let left = |has: Pages, goes: Pages| Pages(has.0.saturating_sub(goes.0));
    let Counted { addresses, data } = has.counted;
    let is_data = is_data(part.rights, Kept::of(part));
    Ok(is_within(left(addresses, has.there), more, most.addresses)
        && (!is_data || is_within(left(data, data_there), more, most.data)))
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
pub fn begin_heap<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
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
pub fn move_heap<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    to: Option<UserVa>,
    most: Most,
) -> Result<UserVa, Killed> {
    move_heap_with(space, at, me, to, |_| most)
}
fn move_heap_with<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    to: Option<UserVa>,
    most: impl FnOnce(&mut At<'_, ChangeL>) -> Most,
) -> Result<UserVa, Killed> {
    space.change(at, me, |all, at| {
        let most = most(at);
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
        if !may_map(all, at, me, most, range, Some(HEAP), Promise::NotYet.into())? {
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
            && !may_map(all, at, me, most, range, Some(HEAP), Promise::NotYet.into())?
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
    let about = me.about();
    let early = wrong!(LimitsReadBeforeChange).then(|| Most::of_about(about, &mut cx.at));
    let to = args.end.read();
    Ok(move_heap_with(&cx.space, &mut cx.at, &cx.me, to, |at| {
        early.unwrap_or_else(|| Most::of_about(about, at))
    })?)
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
/// What the program wants to map: the file that it has named, if it has. Its object is made before anything is held, because that
/// takes memory. Whether it can be had comes late, so the mistake waits in here.
struct Wanted<S: Sys> {
    file: Ref<OpenFile<S>>,
    /// `None` for what has no pages that could be mapped.
    object: Option<Result<Ref<MemObject<S>>, FileEnd>>,
    /// Whether anybody may run what is in its mount.
    programs: Programs,
}
impl<S: Sys> Wanted<S> {
    /// EBADF if nothing is open there, or only a place.
    fn at(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, fd: Fd) -> Result<Wanted<S>, Early> {
        let file = me.process.files.open.get(&mut cx.at, fd)?;
        let object = match file.what() {
            What::File(node, crate::descriptors::Reads::InPlace(_)) => match node.object(cx, me) {
                Ok(object) => Some(Ok(object)),
                Err(NodeEnd::File(why)) => Some(Err(why)),
                Err(NodeEnd::Early(why)) => return Err(why),
            },
            What::File(_, crate::descriptors::Reads::Text(_)) => None,
            What::Place(_) if !wrong!(APlaceIsMapped) => return Err(Errno::EBADF.into()),
            What::Device(..)
            | What::Input(_)
            | What::Output(_)
            | What::Reading(_)
            | What::Writing(_)
            | What::Named(_)
            | What::Counter(_)
            | What::Timer(_)
            | What::Set(_)
            | What::Somebody(_)
            | What::Signals(_)
            | What::Socket(_)
            | What::Folder(..)
            | What::Place(_) => None,
        };
        let programs = match file.what() {
            What::File(place, _) | What::Folder(place, ..) => {
                me.process.paths.mounts(&mut cx.at).programs(place)
            }
            What::Named(named) => me.process.paths.mounts(&mut cx.at).programs(named.place()),
            What::Device(..)
            | What::Input(_)
            | What::Output(_)
            | What::Reading(_)
            | What::Writing(_)
            | What::Counter(_)
            | What::Timer(_)
            | What::Set(_)
            | What::Somebody(_)
            | What::Signals(_)
            | What::Socket(_)
            | What::Place(_) => Programs::MayRun,
        };
        Ok(Wanted {
            file,
            object,
            programs,
        })
    }
    /// Whether it can be so long.
    fn reaches(&self, offset: MapOffset, pages: Pages) -> bool {
        match self.object {
            Some(_) => offset.has_room_in_a_file(pages),
            None => offset.has_room(pages),
        }
    }
    /// The object, and what anybody may do with it in a mapping of this kind.
    ///
    /// Linux's order *(asked on 6.12)*, once the kind is right: somebody who wants to write to a file that isn't open for that
    /// (EACCES), one that isn't open for reading (EACCES), code from a mount from which nobody may run any (EPERM), and what has no
    /// pages (ENODEV).
    fn source(
        self,
        kind: MapKind,
        rights: Option<Rights>,
        first: PageNr,
    ) -> Result<Source<S>, Denied> {
        let access = self.file.access();
        let writes = rights.is_some_and(|rights| rights.write);
        let most = match kind {
            // Whoever writes gets a page of its own, and the file stays.
            MapKind::Private => ALL,
            MapKind::Shared if writes && !access.writes() && !wrong!(AReaderMapsToWrite) => {
                return Err(Errno::EACCES.into());
            }
            MapKind::Shared => Rights {
                write: access.writes(),
                execute: true,
            },
            // `MapFlags::kind` has refused it.
            MapKind::Droppable => return Err(Errno::EINVAL.into()),
        };
        if !access.reads() && !wrong!(AWriterMapsAFile) {
            return Err(Errno::EACCES.into());
        }
        let may_run = self.programs == Programs::MayRun || wrong!(AnyMountsFilesAreCode);
        if rights.is_some_and(|rights| rights.execute) && !may_run {
            return Err(Errno::EPERM.into());
        }
        let object = self.object.ok_or(Errno::ENODEV)?.map_err(Denied::File)?;
        // mmap(2): "closing the file descriptor does not unmap the region", and close(2) lets go of a lock only with the last one that has the
        // open file. A mapping is one of them.
        let file = (!wrong!(AMappingKeepsNoFile)).then_some(self.file);
        let keeps = file.map(Ref::kept);
        // `mprotect` goes by this later.
        let execute = may_run || wrong!(CodeComesLater);
        Ok(Source {
            object,
            first,
            most: Rights { execute, ..most },
            keeps,
        })
    }
}
/// What a new mapping shows of its file, if it has one.
///
/// Only a program's own memory can grow downwards, and neither a file nor large pages can. Nor is there memory that is locked and may be
/// dropped. Both are EINVAL, and come after what a file has against it *(records of `mapflags` and `mapflags-file`)*.
fn source_of<S: Sys, C: Cpu>(
    file: Option<Wanted<S>>,
    (flags, kind): (MapFlags<C>, MapKind),
    rights: Option<Rights>,
    first: PageNr,
) -> Result<Option<Source<S>>, Denied> {
    let source = file.map(|file| file.source(kind, rights, first));
    let source = source.transpose()?;
    let is_large = flags.page_size() != PageSize::Ordinary;
    let is_plain = source.is_none() && !is_large;
    let may_grow = is_plain && kind == MapKind::Private || wrong!(AnyMemoryGrows);
    let may_go = kind == MapKind::Droppable;
    if flags.grows_down() && !may_grow || flags.is_locked() && may_go && !wrong!(WhatIsLockedMayGo)
    {
        return Err(Errno::EINVAL.into());
    }
    Ok(source)
}
/// There is nothing wrong with this mapping, and maybe nobody has written it yet.
fn is_written<S: Sys, C: Cpu>(
    source: Option<&Source<S>>,
    (flags, kind): (MapFlags<C>, MapKind),
) -> Result<(), Early> {
    // No file of an image is open for writing. Slice 6 has others.
    let writes_to_a_file =
        source.is_some_and(|source| kind == MapKind::Shared && source.most.write);
    // There are no large pages, low or not.
    let is_large = flags.page_size() != PageSize::Ordinary;
    let has_to_be_low = flags.has_to_be_low() && (!is_large || wrong!(LargePagesMayBeLow));
    if flags.grows_down() || kind == MapKind::Droppable || has_to_be_low || writes_to_a_file {
        return Err(Early::Unwritten);
    }
    Ok(())
}
/// EOVERFLOW if a file can't be so long, or large pages, which are a file to Linux *(asked on 6.12)*.
fn reaches<S: Sys>(
    file: Option<&Wanted<S>>,
    its_pages: Pages,
    offset: MapOffset,
    pages: Pages,
) -> Result<(), Errno> {
    let has_room = match file {
        Some(file) => file.reaches(offset, pages),
        None if its_pages != Pages(1) => {
            offset.has_room_in_a_file(pages) || wrong!(LargePagesGoOnForEver)
        }
        None => true,
    };
    has_room.then_some(()).ok_or(Errno::EOVERFLOW)
}
/// Memory that programs share: whoever is forked after this, and whoever forked them.
///
/// There has to be enough for all of it at once, whatever its rights are, and what it takes the place of doesn't count *(asked
/// on Linux 6.12)*. If there isn't, that is gone all the same. Later nobody asks again, neither a fork nor `mprotect`, because it never
/// becomes more.
fn shared<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
    promise: Promise,
) -> Result<Source<S>, Early> {
    let enough = promise.opens::<S>(range.pages).is_some() || wrong!(SharedMemoryPromisesNothing);
    match enough.then(|| all.zeros(at, range.pages)) {
        Some(Ok(object)) => {
            return Ok(Source {
                object,
                first: PageNr(0),
                most: ALL,
                keeps: None,
            });
        }
        Some(Err(_)) if wrong!(NoObjectTakesNothingAway) => {}
        None if wrong!(SharedMemoryTakesNothingAway) => {}
        Some(Err(_)) | None => all.unmap(at, me, range).map_err(refused)?,
    }
    Err(Errno::ENOMEM.into())
}
/// The pool of large pages is empty. On Linux that is so too, until an administrator fills it. Without a promise it's a mapping all the
/// same, and each touch is a SIGBUS. It never asks for memory, so nobody looks whether there is enough for shared ones.
fn no_large_pages<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
    (offset, its_pages): (MapOffset, Pages),
    (kind, promise): (MapKind, Promise),
) -> Early {
    if kind == MapKind::Shared
        && wrong!(LargePagesArePromised)
        && let Err(why) = shared(all, at, me, range, promise)
    {
        return why;
    }
    let is_theirs = offset.0.0.is_multiple_of(its_pages.0) || wrong!(ALargePageBeginsAnywhere);
    if is_theirs && promise == Promise::Waived {
        return Early::Unwritten;
    }
    let gone = !wrong!(LargePagesTakeNothingAway);
    if gone && let Err(why) = all.unmap(at, me, range) {
        return refused(why);
    }
    match is_theirs {
        true => Errno::ENOMEM.into(),
        false => Errno::EINVAL.into(),
    }
}
/// Why it can't be mapped.
enum Denied {
    Early(Early),
    File(FileEnd),
}
impl<E: Into<Early>> From<E> for Denied {
    fn from(why: E) -> Denied {
        Denied::Early(why.into())
    }
}
/// mmap(2), for memory of the program's own, for memory that it shares with its children, and for the files of an image. A shared
/// mapping of a file that somebody writes comes in slice 6.
///
/// Linux's order *(records of `maps`, `orders` and `mmap`)*: an offset inside a page (EINVAL), the descriptor (EBADF) unless the flags
/// say that there is none, a large page of an unknown size or of a file (EINVAL), then the length (EINVAL if it's 0, ENOMEM if
/// it's too long). A fixed place is ENOMEM if it reaches outside, EINVAL inside a page, and EPERM if it's too low. Then come
/// whether the place is taken (EEXIST) or nothing is free (ENOMEM), too much that is locked (EPERM or EAGAIN), a file or large
/// pages that can't be so long (EOVERFLOW), neither private nor shared (EINVAL), a flag that `MAP_SHARED_VALIDATE` doesn't know
/// (EOPNOTSUPP), what a file has against it ([`Wanted::source`]), something that can't grow downwards (EINVAL), code that can be written
/// in a process that gets no new code (EACCES, *record of `new_code`*), whether the process may have so much (ENOMEM), and last whether
/// there is memory. For large pages and for shared memory it makes room between these two, and looks only then whether the offset of a
/// large page is one of theirs (EINVAL). So what was at a fixed place is gone, although the call fails, unless a limit has stopped it
/// *(record of `mmap-limits`)*. Shared memory takes any offset, and no notice of it.
pub(crate) fn mmap<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MmapArgs<CpuOf<S>>,
) -> Result<UserVa, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let offset = args.offset.read()?;
    let flags = args.flags.read();
    let file = if flags.is_anonymous() {
        None
    } else {
        Some(Wanted::at(cx, me, args.fd.read()?)?)
    };
    if file.is_some() && flags.page_size() != PageSize::Ordinary {
        return Err(Errno::EINVAL.into());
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
    let about = me.about();
    let early = EarlyPolicy {
        most: wrong!(LimitsReadBeforeChange).then(|| Most::of_about(about, &mut cx.at)),
        locked: wrong!(LockedLimitReadBeforeChange).then(|| about.locked_memory(&mut cx.at)),
        no_new_code: wrong!(NewCodeReadBeforeChange).then(|| gets_no_new_code(about, &mut cx.at)),
    };
    let who = &cx.me;
    let done = cx.space.change(&mut cx.at, who, |all, at| {
        let range = goes_to(all, at, who, wanted, (place, pages))?;
        if flags.is_locked() {
            let most = early.locked(about, at);
            may_lock(all, at, who, pages, most)?
        }
        let most = early.most(about, at);
        let is_too_early = match its_pages {
            Pages(1) => wrong!(TheLimitsComeBeforeTheFile),
            _ => wrong!(TheLimitsComeBeforeTheOffset),
        };
        let nothing_is_promised = Promise::NotYet.into();
        if is_too_early && !may_map(all, at, who, most, range, rights, nothing_is_promised)? {
            return Err(Errno::ENOMEM.into());
        }
        reaches(file.as_ref(), its_pages, offset, pages)?;
        let kind = flags.kind()?;
        let is_new_code = early.no_new_code(about, at) && !is_old_code(rights, None);
        if is_new_code && wrong!(NewCodeComesBeforeTheFile) {
            return Err(Errno::EACCES.into());
        }
        let source = source_of(file, (flags, kind), rights, PageNr(offset.0.0 as u64))?;
        if is_new_code {
            return Err(Errno::EACCES.into());
        }
        is_written(source.as_ref(), (flags, kind))?;
        let promise = if flags.is_unreserved() {
            Promise::Waived
        } else {
            Promise::NotYet
        };
        let kept = Kept {
            is_locked: flags.is_locked(),
            ..promise.into()
        };
        mmap_put(
            all,
            at,
            who,
            (most, range, rights),
            (kept, kind, offset, its_pages),
            source,
        )
    });
    #[cfg(carrick_planted)]
    if wrong!(AMappingHearsOfASignal) && cx.me.word().take_attention() != carrick_sync::Alerts::NONE
    {
        // The signal isn't lost. Its handler still runs, right after the wrong answer.
        let thread = cx.thread();
        me.signals().repost_if_any(&mut cx.at, thread);
        return Err(Errno::EINTR.into());
    }
    let start = done.map_err(|why| match why {
        Denied::Early(why) => why,
        // It's a file, so it can't be of another kind.
        Denied::File(why) => paths::early(cx, me, why, Errno::ENODEV),
    })?;
    if flags.brings_pages()
        && let Some(access) = comes_as_in(rights, flags.kind()?)
        && !wrong!(PopulateDoesNothing)
    {
        populate::of_a_mapping(cx, VaRange { start, pages }, access)?
    }
    Ok(start)
}
/// How the program would touch a page of its new mapping to have it. `None` if it can't.
fn comes_as_in(rights: Option<Rights>, kind: MapKind) -> Option<Access> {
    let is_own = kind == MapKind::Private && !wrong!(APopulatedPageIsOnlyRead);
    rights.map(|rights| match rights.write && is_own {
        true => Access::Write,
        false => Access::Read,
    })
}
/// The same for a mapping that is there.
fn comes_as(part: &Part) -> Option<Access> {
    let kind = match Kept::of(part).is_shared {
        true => MapKind::Shared,
        false => MapKind::Private,
    };
    comes_as_in(part.rights, kind)
}
fn mmap_put<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    who: &Current<'_, S>,
    (most, range, rights): (Most, VaRange, Option<Rights>),
    (kept, kind, offset, its_pages): (Kept, MapKind, MapOffset, Pages),
    source: Option<Source<S>>,
) -> Result<UserVa, Denied> {
    let is_private = kind == MapKind::Private;
    let kept = Kept {
        over_a_file: is_private && source.is_some(),
        is_shared: !is_private && !wrong!(NobodyKeepsThatItIsShared),
        ..kept
    };
    let promise = kept.promise;
    let is_too_late = its_pages != Pages(1) && wrong!(LargePagesComeBeforeTheLimits);
    if !is_too_late && !may_map(all, at, who, most, range, rights, kept)? {
        if wrong!(ALimitMakesRoomFirst) {
            all.unmap(at, who, range).map_err(refused)?
        }
        return Err(Errno::ENOMEM.into());
    }
    if its_pages != Pages(1) {
        let why = no_large_pages(all, at, who, range, (offset, its_pages), (kind, promise));
        return Err(why.into());
    }
    let what = match source {
        source if is_private => Mapped::Private(source),
        Some(source) => Mapped::Shared(source),
        None => Mapped::Shared(shared(all, at, who, range, promise)?),
    };
    put(all, at, who, range, (rights, what), kept)?;
    Ok(range.start)
}
/// Maps it there, if there is a promise for all that the program may write to.
fn put<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
    (rights, what): (Option<Rights>, Mapped<S>),
    mut kept: Kept,
) -> Result<(), Early> {
    // Whoever shares a file never needs memory of its own, and shared memory has all that it needs.
    if matches!(what, Mapped::Shared(_)) {
        kept.promise = Promise::Waived
    }
    if rights.is_some_and(|rights| rights.write) {
        let more = not_yet_promised(all, at, me, range)?;
        kept.promise = kept.promise.opens::<S>(more).ok_or(Errno::ENOMEM)?
    }
    let mark = kept.mark();
    all.map(at, me, range, NewMapping { rights, mark, what })
        .map_err(refused)
}
/// Where a new mapping goes. EEXIST if somebody has the place, and the program only wants it if it's free. ENOMEM if there is no gap
/// for it.
fn goes_to<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    wanted: Option<VaRange>,
    (place, pages): (MapPlace, Pages),
) -> Result<VaRange, Errno> {
    match wanted {
        Some(range) if place == MapPlace::Fixed => Ok(range),
        Some(range) if all.first_in(at, me, range).is_none() => Ok(range),
        Some(range) if place == MapPlace::FixedIfFree && wrong!(IfFreeGoesOver) => Ok(range),
        Some(_) if place == MapPlace::FixedIfFree => Err(Errno::EEXIST),
        Some(_) | None => all.gap(at, me, pages).ok_or(Errno::ENOMEM),
    }
}
/// How much more there has to be for a new mapping here. What it takes the place of has been promised already *(asked on Linux
/// 6.12)*. Nobody needs to know unless all of it is too much.
fn not_yet_promised<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
) -> Result<Pages, Killed> {
    let mut more = range.pages;
    if !is_too_much::<S>(more) || wrong!(WhatGoesIsPromisedToo) {
        return Ok(more);
    }
    all.find(at, me, |part| {
        if Kept::of(part).promise == Promise::Given && part.range.meets(range) {
            let start = part.range.start.max(range.start);
            let had = VaRange::up_to(start, part.range.end().min(range.end()));
            more.0 = more.0.saturating_sub(had.pages.0)
        }
        false
    })?;
    Ok(more)
}
/// setrlimit(2), `RLIMIT_MEMLOCK`: how much a program without privileges may lock. What the new pages take the place of counts too
/// *(record of `locks_memory`)*.
fn may_lock<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    pages: Pages,
    most: Limit,
) -> Result<(), Early> {
    if most == Limit(0) {
        return Err(Errno::EPERM.into());
    }
    if !locks::has_room(all, at, me, (pages, None), most)? && !wrong!(LocksWithoutALimit) {
        return Err(Errno::EAGAIN.into());
    }
    Ok(())
}
/// Whether a locked mapping may get so many pages more. It's asked before all other limits *(record of `locks_memory`)*.
fn may_lock_more<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    most: Most,
    part: &Part,
    more: Pages,
) -> Result<(), Early> {
    let counts = Kept::of(part).is_locked && more != Pages(0) && !wrong!(ALongerLockIsFree);
    if counts && !locks::has_room(all, at, me, (more, None), most.locked)? {
        return Err(Errno::EAGAIN.into());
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
/// length that wraps around (ENOMEM), rights that nobody knows (EINVAL). Then it goes from page to page. What can stop it is a
/// hole, the end of the user half, or more to write to than there is memory or than the process may have (ENOMEM). Or it's a shared
/// file that isn't open for writing, or new code in a process that gets none (EACCES). What came before that has its new rights.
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
    let about = me.about();
    let early = EarlyPolicy {
        most: wrong!(LimitsReadBeforeChange).then(|| Most::of_about(about, &mut cx.at)),
        locked: None,
        no_new_code: wrong!(MprotectNewCodeReadBeforeChange)
            .then(|| gets_no_new_code(about, &mut cx.at)),
    };
    let who = &cx.me;
    cx.space.change(&mut cx.at, who, |all, at| {
        let no_new_code = early.no_new_code(about, at);
        let most = early.most(about, at);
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
        let mut has = if most.data == Limit::INFINITY {
            None
        } else {
            Some(Has::of(all, at, who, range)?)
        };
        let says = |part: &Part| {
            is_its_own(part).then_some(())?;
            let is_new_code = no_new_code && !is_old_code(rights, Some(part.rights));
            is_denied = is_new_code || !part.can_have(rights);
            if is_new_code {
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
                kept.closes(part)
            };
            #[cfg(carrick_planted)]
            let rights = if wrong!(ANewPageKeepsItsRights) && !part.is_touched {
                part.rights
            } else {
                rights
            };
            Some(Allowed {
                rights,
                mark: kept.mark(),
            })
        };
        match all.protect(at, who, range, says) {
            Err(MapError::Killed(why)) => return Err(why.into()),
            Err(MapError::Refused) if is_denied && !wrong!(ADeniedRightIsAHole) => {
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
    part.most.is_some() || wrong!(WhatIsKeptFreeHasRights)
}
/// `PROT_GROWSDOWN`: to the end of `range`, but from the beginning of the mapping that has its first page. If nothing is at the beginning
/// of `range`, that is the next one above, and what is below that stays as it is *(record: `below_the_stack`)*. Only the first stack takes
/// that.
fn and_all_below<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
) -> Result<VaRange, Early> {
    let its = |part: &Part| part.range.end() > range.start.get() && is_its_own(part);
    let first = all.find(at, me, its)?;
    let first = first
        .filter(|first| first.range.start.get() < range.end() || wrong!(AHoleBelongsToTheNextOne));
    let first = first.ok_or(Errno::ENOMEM)?;
    if !Kept::of(&first).grows_down {
        return Err(Errno::EINVAL.into());
    }
    if wrong!(OnlyTheseGrowDown) {
        return Ok(range);
    }
    Ok(VaRange::up_to(first.range.start, range.end()))
}
arguments! {
    pub(crate) struct MremapArgs<C: Cpu> {
        at: MarkedVa<C>,
        old: Length,
        new: Length,
        flags: MoveFlags | EINVAL,
        to: Option<UserVa>,
    }
}
/// mremap(2), for a program's own memory: a mapping gets another length, or another place, or both. No page is copied.
///
/// The order is that of Linux 6.12 *(records of `moves` and `remaps`. Where 7.0 has another one, `mremap_is_as_on_linux_6_12` in
/// `tests/linux.rs`)*: the flags, an address inside a page, and a new length of 0 (EINVAL). Then that something is there at all
/// (EFAULT). Then a new place that is no whole page of the user half, or that meets the old one, and an old length of 0 (EINVAL). A
/// length that stays is right, however long it is, and what is cut off may have holes. All that moves or gets longer has to be in one
/// mapping (EFAULT). Then come a new place that is too low (EPERM), and memory and room (ENOMEM).
///
/// Here nothing has changed after any of these. Linux has made room at the new place by then, and cut off what is too long
/// (docs/linux.md).
pub(crate) fn mremap<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MremapArgs<CpuOf<S>>,
) -> Result<UserVa, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (goes, longer) = mremap_in(&cx.space, &mut cx.at, &cx.me, me.about(), args)?;
    if let Some((new, access)) = longer {
        populate::of_a_mapping(cx, new, access)?
    }
    Ok(goes)
}
/// The new pages of a mapping that has got longer, if it's locked. Then they come at once: mremap(2).
fn locked_and_longer<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    goes: UserVa,
    (old, new): (Length, Length),
) -> Option<(VaRange, Access)> {
    let pages = |len: Length| len.pages().filter(|_| new > old);
    let (old, new) = (pages(old)?, pages(new)?);
    let behind = |pages: Pages| goes.get().checked_add(pages.bytes());
    let range = VaRange::up_to(UserVa::new(behind(old)?)?, behind(new)?);
    let part = all.first_in(at, me, range)?;
    let is_locked = Kept::of(&part).is_locked && !wrong!(LockedPagesAreAwaited);
    Some((range, comes_as(&part)?)).filter(|_| is_locked)
}
fn mremap_in<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    about: &About<S>,
    args: MremapArgs<CpuOf<S>>,
) -> Result<(UserVa, Option<(VaRange, Access)>), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (flags, from) = (args.flags.read()?, args.at.read());
    let (old, new) = (args.old.read().or_none(), args.new.read().or_none());
    let is_other = matches!(flags, MoveFlags::LeavesZeros { .. }) && new != old;
    if !from.is_whole_page() || new.is_none() || is_other {
        return Err(Errno::EINVAL.into());
    }
    let start = from.start().ok_or(Errno::EFAULT)?;
    let early = EarlyPolicy {
        most: wrong!(LimitsReadBeforeChange).then(|| Most::of_about(about, at)),
        locked: None,
        no_new_code: None,
    };
    let (goes, moved, longer) = space.change(at, me, |all, at| {
        let most = Most {
            locked: about.locked_memory(at),
            ..early.most(about, at)
        };
        let page = VaRange {
            start,
            pages: Pages(1),
        };
        // What is kept free below a stack is nothing to a program.
        let is_its = |part: &Part| part.shows != Shows::Nothing || wrong!(WhatIsKeptFreeMoves);
        let first = all.first_in(at, me, page).filter(is_its);
        let first = first.ok_or(Errno::EFAULT)?;
        let stretch = from.stretch(old);
        let place = match flags {
            MoveFlags::Stays | MoveFlags::May => None,
            MoveFlags::To | MoveFlags::LeavesZeros { .. } => {
                Some(beside(stretch, args.to.read(), new).ok_or(Errno::EINVAL)?)
            }
        };
        if old.is_none() {
            let second = again(all, at, me, most, first, (place, new), flags)?;
            let longer = locked_and_longer(all, at, me, second, (old, new));
            return Ok::<_, Early>((second, None, longer));
        }
        if new == old && place.is_none() {
            return Ok((start, None, None));
        }
        let (goes, moved) = mremap_move(
            all,
            at,
            me,
            about,
            most,
            (start, stretch, old, new),
            (place, flags),
        )?;
        let longer = locked_and_longer(all, at, me, goes, (old, new));
        Ok((goes, moved, longer))
    })?;
    if let Some(pages) = moved.filter(|_| wrong!(WayBackMovesOutsideChange)) {
        about.its_way_back_moves(at, pages, goes)
    }
    Ok((goes, longer))
}
fn mremap_move<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    about: &About<S>,
    most: Most,
    (start, stretch, old, new): (UserVa, Stretch, Length, Length),
    (place, flags): (Option<VaRange>, MoveFlags),
) -> Result<(UserVa, Option<VaRange>), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let Stretch::Whole(range) = stretch else {
        let why = if new < old {
            Errno::EINVAL
        } else {
            Errno::EFAULT
        };
        return Err(why.into());
    };
    let pages = new.pages();
    let its = VaRange {
        pages: pages.map_or(range.pages, |new| new.min(range.pages)),
        ..range
    };
    let goes = match place {
        Some(to) => elsewhere(all, at, me, most, its, to, flags)?,
        None if new < old => start,
        None => longer(all, at, me, most, its, pages.ok_or(Errno::ENOMEM), flags)?,
    };
    if !wrong!(WayBackMovesOutsideChange) {
        about.its_way_back_moves(at, its, goes)
    }
    // Last, because it needs no memory any more: it's in no mapping with what goes.
    let cut_off = UserVa::new(its.end()).map(|start| VaRange::up_to(start, range.end()));
    let cut_off = cut_off.filter(|cut_off| cut_off.pages.0 > 0);
    if let Some(cut_off) = cut_off.filter(|_| !wrong!(WhatIsCutOffStays)) {
        all.unmap(at, me, cut_off).map_err(refused)?
    }
    Ok((goes, Some(its)))
}
/// An old length of 0: shared memory gets a second place, and stays at the first one. mremap(2) has that under its bugs, and says
/// that programs use it. `first` is the first page. All pages of the new place count for the limits *(record: `remaps shared`)*.
fn again<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    most: Most,
    first: Part,
    (place, new): (Option<VaRange>, Length),
    flags: MoveFlags,
) -> Result<UserVa, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let start = first.range.start;
    let covers = |to: VaRange| to.start < start && start.get() < to.end();
    if first.shows != Shows::Shared || place.is_some_and(covers) {
        return Err(Errno::EINVAL.into());
    }
    // It begins where the first one does. Linux has emptied that by then (docs/linux.md).
    if place.is_some_and(|to| to.start == start) {
        return Err(Errno::EFAULT.into());
    }
    let pages = new.pages().ok_or(Errno::ENOMEM)?;
    let goes = place.unwrap_or(NOWHERE);
    may_lock_more(all, at, me, most, &first, pages)?;
    if !may_have_more(all, at, me, most, &first, pages, goes)? && !wrong!(ASecondPlaceHasNoLimit) {
        return Err(Errno::ENOMEM.into());
    }
    let to = match place {
        Some(to) => fixed::<CpuOf<S>>(Some(to.start), to.pages, Pages(1))?,
        None if flags == MoveFlags::May => all.gap(at, me, pages).ok_or(Errno::ENOMEM)?,
        None => return Err(Errno::ENOMEM.into()),
    };
    all.map_again(at, me, start, to).map_err(refused)?;
    Ok(to.start)
}
/// The new place of what is in `old` now, or a hint at one. It may not even meet what is cut off.
fn beside(old: Stretch, to: Option<UserVa>, new: Length) -> Option<VaRange> {
    let (start, pages) = (to?, new.pages()?);
    let to = Some(VaRange { start, pages }).filter(is_inside)?;
    let (Stretch::Whole(mut old) | Stretch::CutOff(mut old)) = old else {
        return None;
    };
    if wrong!(ANewPlaceMeetsWhatIsCutOff) {
        old.pages = old.pages.min(pages)
    }
    let is_whole_page = start.get().is_multiple_of(PAGE as u64);
    (is_whole_page && !to.meets(old)).then_some(to)
}
/// The part of a mapping that this is, if all of it is in one. Otherwise it's EFAULT.
fn in_one<S: Sys>(
    all: &Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    range: VaRange,
) -> Result<Part, Errno> {
    let part = all.first_in(at, me, range);
    let part = part.filter(|part| part.range == range);
    part.ok_or(Errno::EFAULT)
}
/// More pages for the mapping that has `its`: behind them if it ends there and nothing else is in the way, or at a place where all
/// of them fit.
fn longer<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    most: Most,
    its: VaRange,
    new: Result<Pages, Errno>,
    flags: MoveFlags,
) -> Result<UserVa, Early> {
    let part = in_one(all, at, me, its)?;
    let new = new?;
    let more = Pages(new.0.saturating_sub(its.pages.0));
    may_lock_more(all, at, me, most, &part, more)?;
    if !may_have_more(all, at, me, most, &part, more, NOWHERE)? {
        return Err(Errno::ENOMEM.into());
    }
    Kept::of(&part)
        .promise
        .grows::<S>(more)
        .ok_or(Errno::ENOMEM)?;
    if let Some(start) = UserVa::new(its.end()) {
        match all.extend(at, me, VaRange { start, pages: more }) {
            Ok(()) => return Ok(its.start),
            Err(MapError::Refused) => {}
            Err(why) => return Err(refused(why)),
        }
    }
    if flags != MoveFlags::May && !wrong!(AMappingMovesUnasked) {
        return Err(Errno::ENOMEM.into());
    }
    let to = all.gap(at, me, new).ok_or(Errno::ENOMEM)?;
    all.relocate(at, me, its, to, Leaves::Nothing)
        .map_err(refused)?;
    Ok(to.start)
}
/// `its` go to a place that the program has named. It's a hint, unless it's fixed.
fn elsewhere<S: Sys>(
    all: &mut Mappings<'_, S>,
    at: &mut At<'_, ChangeL>,
    me: &Current<'_, S>,
    most: Most,
    its: VaRange,
    to: VaRange,
    flags: MoveFlags,
) -> Result<UserVa, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let part = in_one(all, at, me, its)?;
    // Both places have memory from then on, so all of it is promised once more.
    let (leaves, had) = match flags {
        MoveFlags::LeavesZeros { .. } if wrong!(BothPlacesShareAPromise) => {
            (Leaves::Zeros, its.pages)
        }
        MoveFlags::LeavesZeros { .. } => (Leaves::Zeros, Pages(0)),
        MoveFlags::Stays | MoveFlags::May | MoveFlags::To => (Leaves::Nothing, its.pages),
    };
    let is_hint = flags == MoveFlags::LeavesZeros { is_fixed: false };
    let more = Pages(to.pages.0.saturating_sub(had.0));
    // That it's at both places for a moment doesn't count.
    let longer = Pages(to.pages.0.saturating_sub(its.pages.0));
    may_lock_more(all, at, me, most, &part, longer)?;
    let goes = if is_hint { NOWHERE } else { to };
    if !may_have_more(all, at, me, most, &part, more, goes)? {
        return Err(Errno::ENOMEM.into());
    }
    // Unlike mmap(2), it takes no hint that is too low.
    let named = if is_hint && (to.start.get() == 0 || wrong!(ANewPlaceIsNoMatter)) {
        None
    } else {
        Some(fixed::<CpuOf<S>>(Some(to.start), to.pages, Pages(1))?)
    };
    let named = named.filter(|to| !is_hint || all.first_in(at, me, *to).is_none());
    let to = match named {
        Some(to) => to,
        None => all.gap(at, me, to.pages).ok_or(Errno::ENOMEM)?,
    };
    Kept::of(&part)
        .promise
        .grows::<S>(more)
        .ok_or(Errno::ENOMEM)?;
    all.relocate(at, me, its, to, leaves).map_err(refused)?;
    if leaves == Leaves::Zeros && Kept::of(&part).is_locked && !wrong!(BothPlacesAreLocked) {
        locks::has_moved(all, at, me, its)?
    }
    Ok(to.start)
}

pub(crate) mod advice;
pub(crate) mod locks;
pub(crate) mod mincore;
mod populate;
#[cfg(test)]
mod tests;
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
            for (over_a_file, grows_down, is_shared) in [
                (false, false, false),
                (true, false, false),
                (false, true, false),
                (false, false, true),
            ] {
                let mut kept = Kept {
                    promise,
                    over_a_file,
                    grows_down,
                    is_shared,
                    stays_here: true,
                    is_wiped: false,
                    is_locked: false,
                };
                assert!(Kept::from(kept.mark()) == kept, "a mark loses something");
                (kept.stays_here, kept.is_wiped) = (false, true);
                assert!(Kept::from(kept.mark()) == kept, "a mark loses something");
                (kept.is_wiped, kept.is_locked) = (false, true);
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
