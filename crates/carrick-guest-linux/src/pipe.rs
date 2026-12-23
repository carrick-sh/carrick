//! Pipes: pipe(7).
//!
//! **A pipe is 16 pages, and not 65,536 bytes.** Each page has bytes of one write, or of several short ones. What
//! follows from that is what programs see of Linux, and `pages` and `sleepers` in `carrick-ladder/native` have its
//! answers:
//!
//! - **A short write goes into the last page if it fits there,** whoever else waits. It goes past them, but only into
//!   what is left of one page.
//! - **Everything else needs a page that is free,** and those go to whoever has waited longest. Here Linux differs: it
//!   wakes that one, and whoever comes before it is awake takes the page. `docs/design/SLICE2.md`, 2.5, says why nobody
//!   can count on that.
//! - **A page goes in whole or not at all,** and comes out so too. If the program's memory ends in the middle, what
//!   went before counts.
//!
//! **Nobody holds the kernel's lock while bytes move,** and nobody waits while holding anything that others need:
//!
//! - **A writer with a free page** fills a frame that nobody else knows, and then puts it into the pipe. So long
//!   writers don't wait for each other, and a writer's own pages are in its order.
//! - **A writer into the last page** has a turn, which it takes only when there is room, and gives back after the copy.
//!   Meanwhile the page says that it grows, so no reader frees it.
//! - **A reader** has a turn from when it is granted something until its last copy is over. Bytes leave the pipe only
//!   then.
//!
//! **Whoever is granted something owns it, also if it's killed at that moment.** So there is no way out of
//! [`Writing::write`] or [`Reading::read`] between the grant and giving back what is left of it.
//!
//! **Each lock hold wakes a bounded number,** at most one for each page that comes free. News for everybody, such as
//! that nobody reads any more, goes from one to the next.
use crate::{
    CpuOf, LinuxRegs, Place, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::{Arch, PAGE, Pages};
use carrick_kernel::{Cx, StreamEnd};
use carrick_linux_abi::{Cpu, Errno, FdWord, PipeFlags, PollEvent, PollEvents};
use carrick_mem::{AccessError, Counted, NoMemory, Pool, Pooled, Ref, Sys, Transfer};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Law, Level, Locked, MayWaitForever, Mutex, ObjectL, SizeL,
    State, Top, Until,
};
use carrick_wire::{Racy, check, must, wrong};
use core::ops::Range;

/// How many pages a pipe has, unless somebody changes it.
const PAGES: usize = 16;

/// No other pipe of this kernel ever had this number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PipeId(pub(crate) u64);
impl Law for PipeId {
    /// Nobody waits for a number.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Where all pipes come from.
pub(crate) struct Pipes<S: Sys> {
    all: Pool<Pipe<S>>,
    next: Locked<PipeId, ObjectL, S>,
}
impl<S: Sys> Default for Pipes<S> {
    fn default() -> Self {
        Pipes {
            all: Pool::new::<S>(),
            next: Locked::new(PipeId(0)),
        }
    }
}
impl<S: Sys> Pipes<S> {
    /// A new one. Each end belongs into one open file, which closes it.
    pub(crate) fn open(
        &'static self,
        at: &mut At<'_, Top>,
    ) -> Result<(Reading<S>, Writing<S>), NoMemory> {
        let id = self.next.with(at, |next, _| {
            let id = *next;
            next.0 = id.0.saturating_add(1);
            id
        });
        let pipe = Pipe {
            id,
            filled: Gate::new(Filled {
                pages: Ring::new(),
                reading: false,
                writers_gone: false,
                readers_gone: false,
            }),
            free: Gate::new(Free {
                pages: Pages(PAGES),
                readers_gone: false,
                telling: false,
            }),
            last_page: Mutex::new(()),
        };
        let pipe = Ref::new(at, &self.all, pipe)?;
        Ok((Reading(pipe.clone()), Writing(pipe)))
    }
}

struct Pipe<S: Sys> {
    id: PipeId,
    /// What is in it. Readers wait here.
    filled: Gate<Filled<S>, ObjectL, S>,
    /// What isn't. Writers wait here.
    free: Gate<Free, ObjectL, S>,
    /// For whoever writes into the last page. It's held only while bytes are copied.
    last_page: Mutex<(), SizeL, S>,
}
impl<S: Sys> Pooled for Pipe<S> {
    /// It has no page any more: the last reader has freed them all.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}

/// One page of a pipe.
struct Page<S: Sys> {
    frame: Counted<S>,
    bytes: InPage,
    /// Somebody copies behind these bytes. So the page stays, even without any.
    grows: bool,
}
/// Which bytes of a page.
#[derive(Clone, Debug, PartialEq, Eq)]
struct InPage(Range<usize>);
impl InPage {
    /// Bare: a count of bytes.
    fn first(&self, most: usize) -> InPage {
        let end = self.0.start.saturating_add(most).min(self.0.end);
        InPage(self.0.start..end)
    }
    fn of<'a, S: Sys>(&self, frame: &'a Counted<S>) -> Racy<'a> {
        let part = frame.bytes().part(self.0.start, self.0.len());
        must(part, "inside a page")
    }
}
/// A piece of a page, and the frame stays as long as somebody copies.
struct Piece<S: Sys> {
    frame: Counted<S>,
    bytes: InPage,
}

/// The pages in the order in which they are read.
struct Ring<S: Sys> {
    slots: [Option<Page<S>>; PAGES],
    /// Bare: which of the slots has the first one.
    first: usize,
    /// Bare: a count of pages.
    len: usize,
}
impl<S: Sys> Ring<S> {
    fn new() -> Ring<S> {
        Ring {
            slots: [const { None }; PAGES],
            first: 0,
            len: 0,
        }
    }
    /// Bare: a place in the line, counted from the first page.
    fn slot(&mut self, n: usize) -> &mut Option<Page<S>> {
        let n = self.first.wrapping_add(n) % PAGES;
        must(self.slots.get_mut(n), "below the number of slots")
    }
    fn first(&self) -> Option<&Page<S>> {
        self.slots.get(self.first)?.as_ref()
    }
    fn first_mut(&mut self) -> Option<&mut Page<S>> {
        self.slot(0).as_mut()
    }
    fn last(&mut self) -> Option<&mut Page<S>> {
        let last = self.len.checked_sub(1)?;
        self.slot(last).as_mut()
    }
    fn push(&mut self, page: Page<S>) {
        let end = self.len;
        let before = self.slot(end).replace(page);
        check(before.is_none(), "PIPE: more pages than a pipe has");
        self.len = end.saturating_add(1);
    }
    fn pop_first(&mut self) -> Option<Page<S>> {
        let page = self.slot(0).take()?;
        self.first = self.first.wrapping_add(1) % PAGES;
        self.len = self.len.saturating_sub(1);
        Some(page)
    }
    fn pop_last(&mut self) -> Option<Page<S>> {
        let last = self.len.checked_sub(1)?;
        self.len = last;
        self.slot(last).take()
    }
    fn growing(&mut self) -> Option<&mut Page<S>> {
        self.slots.iter_mut().flatten().find(|page| page.grows)
    }
}

/// What a pipe has for its readers.
///
/// Every page has bytes, but for one that grows. If that one has none, it's the last.
struct Filled<S: Sys> {
    pages: Ring<S>,
    /// Some reader has its turn.
    reading: bool,
    writers_gone: bool,
    readers_gone: bool,
}
/// A reader's turn, with something to read or the end of it. Whoever gets it gives it back.
#[derive(Clone, Copy, Debug)]
struct Turn;
enum Got<S: Sys> {
    Bytes(Piece<S>),
    End,
}
impl<S: Sys> State for Filled<S> {
    type Want = Turn;
    type Got = Got<S>;
    const NAME: &'static str = "bytes in a pipe";
    const FIFO: bool = true;
    fn ready(&self, _: &Turn) -> bool {
        !self.reading && (self.has_bytes() || self.has_ended())
    }
    fn take(&mut self, _: &Turn) -> Got<S> {
        self.reading = true;
        if wrong!(EndBeforeTheBytes) && self.writers_gone {
            return Got::End;
        }
        self.next().map_or(Got::End, Got::Bytes)
    }
}
impl<S: Sys> Filled<S> {
    fn has_bytes(&self) -> bool {
        let first = self.pages.first();
        first.is_some_and(|page| !page.bytes.0.is_empty())
    }
    fn has_ended(&self) -> bool {
        self.writers_gone && !self.has_bytes()
    }
    fn next(&self) -> Option<Piece<S>> {
        let page = self.pages.first().filter(|_| self.has_bytes())?;
        Some(Piece {
            frame: page.frame.clone(),
            bytes: page.bytes.clone(),
        })
    }
    /// Whoever has the turn has read `n` bytes of the first page. If nothing is left there, that page comes out.
    ///
    /// Bare: a count of bytes.
    fn read(&mut self, n: usize) -> Option<Page<S>> {
        let several = self.pages.len > 1;
        let page = must(self.pages.first_mut(), "whoever reads has a page");
        page.bytes.0.start = page.bytes.0.start.saturating_add(n);
        if !page.bytes.0.is_empty() {
            return None;
        }
        if !page.grows || wrong!(ReaderFreesAPageThatGrows) {
            return self.pages.pop_first();
        }
        // What will be there comes behind what is there now.
        if several && let Some(page) = self.pages.pop_first() {
            self.pages.push(page)
        }
        None
    }
    /// A page that nobody else knew until now.
    fn put(&mut self, page: Page<S>) {
        let last = self.pages.last();
        // Its bytes are there, and those of a page that grows aren't yet.
        let behind = last.is_some_and(|last| last.bytes.0.is_empty());
        let grows = if behind { self.pages.pop_last() } else { None };
        self.pages.push(page);
        if let Some(grows) = grows {
            self.pages.push(grows)
        }
    }
    /// Is there room for these in the last page? Somebody else may still take it.
    ///
    /// Bare: a count of bytes.
    fn may_fit(&mut self, n: usize) -> bool {
        let last = self.pages.last();
        last.is_some_and(|page| room_behind(page, n).is_some()) && !wrong!(NobodyGoesPast)
    }
    /// A place for these in the last page. It grows from now on.
    ///
    /// Bare: a count of bytes.
    fn grow(&mut self, n: usize) -> Option<Piece<S>> {
        let page = self.pages.last()?;
        check(!page.grows, "PIPE: two write into the last page");
        let bytes = room_behind(page, n)?;
        page.grows = true;
        let frame = page.frame.clone();
        Some(Piece { frame, bytes })
    }
    /// The copy is over, and so many bytes have come. If the page has none at all, it comes out.
    ///
    /// Bare: a count of bytes.
    fn grown(&mut self, n: usize) -> Option<Page<S>> {
        // It has gone with the last reader.
        let page = self.pages.growing()?;
        page.grows = false;
        page.bytes.0.end = page.bytes.0.end.saturating_add(n);
        if page.bytes.0.is_empty() {
            self.pages.pop_last()
        } else {
            None
        }
    }
}
/// Where `n` more bytes would go in this page. What has been read is no room.
///
/// Bare: a count of bytes.
fn room_behind<S: Sys>(page: &Page<S>, n: usize) -> Option<InPage> {
    let start = page.bytes.0.end;
    let mut end = start.saturating_add(n);
    if wrong!(SmallWritesSplit) && start < PAGE {
        end = end.min(PAGE)
    }
    (end <= PAGE).then_some(InPage(start..end))
}

/// What a pipe has for its writers.
struct Free {
    /// Those that no writer has been given.
    pages: Pages,
    readers_gone: bool,
    /// One writer has just been told that, and tells the next one.
    telling: bool,
}
/// Up to so many pages.
#[derive(Clone, Copy, Debug)]
struct UpTo(Pages);
enum Given {
    Some(Pages),
    /// Whoever hears this says so, and then the next one hears it.
    NobodyReads,
}
impl State for Free {
    type Want = UpTo;
    type Got = Given;
    const NAME: &'static str = "a free page in a pipe";
    const FIFO: bool = true;
    fn ready(&self, _: &UpTo) -> bool {
        if self.readers_gone {
            !self.telling
        } else {
            self.pages.0 > 0
        }
    }
    fn take(&mut self, UpTo(Pages(most)): &UpTo) -> Given {
        if self.readers_gone {
            self.telling = true;
            return Given::NobodyReads;
        }
        let pages = self.pages.0.min(*most);
        if !wrong!(APromisedPageIsFree) {
            self.pages.0 = self.pages.0.saturating_sub(pages)
        }
        Given::Some(Pages(pages))
    }
}
impl Free {
    fn give_back(&mut self, Pages(pages): Pages) {
        self.pages.0 = self.pages.0.saturating_add(pages);
        check(
            self.pages.0 <= PAGES,
            "PIPE: more free pages than a pipe has",
        );
    }
}

/// Why a pipe took or gave nothing.
#[derive(Debug)]
pub(crate) enum PipeEnd {
    /// The program hears of it.
    Refused(Errno),
    /// The same can happen with a stream.
    Ended(StreamEnd),
}
impl From<Errno> for PipeEnd {
    fn from(why: Errno) -> Self {
        PipeEnd::Refused(why)
    }
}
impl From<Ended> for PipeEnd {
    fn from(why: Ended) -> Self {
        PipeEnd::Ended(why.into())
    }
}
impl From<AccessError> for PipeEnd {
    fn from(why: AccessError) -> Self {
        PipeEnd::Ended(why.into())
    }
}
impl From<NoMemory> for PipeEnd {
    /// For a page of the pipe, and not for one of the program.
    fn from(_: NoMemory) -> Self {
        Errno::ENOMEM.into()
    }
}
/// Whoever asks for the rest hears why there wasn't more.
///
/// Bare: a count of bytes.
fn so_far(done: usize, all: Result<(), PipeEnd>) -> Result<usize, PipeEnd> {
    if done > 0 { Ok(done) } else { all.map(|()| 0) }
}

/// The reading end.
pub(crate) struct Reading<S: Sys>(Ref<Pipe<S>>);
impl<S: Sys> Reading<S> {
    pub(crate) fn id(&self) -> PipeId {
        self.0.id
    }
    /// Waits for bytes, and takes all that there are, if there's room for them. 0 is the end. Without an `until` it
    /// mustn't wait, and if it would have to, that is EAGAIN. That goes for another reader's copy too: it takes what is
    /// there.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S>,
        until: Option<Until>,
    ) -> Result<usize, PipeEnd> {
        let Pipe { filled, free, .. } = &*self.0;
        if to.left() == 0 {
            return Ok(0);
        }
        let mut got = match until {
            Some(until) => filled.wait(at, me, Turn, until)?,
            None => filled.try_now(at, &Turn).ok_or(Errno::EAGAIN)?,
        };
        let (mut done, mut emptied, mut all) = (0usize, 0usize, Ok(()));
        while let Got::Bytes(piece) = got {
            let bytes = piece.bytes.first(to.left());
            all = to.put(at, me, &bytes.of(&piece.frame));
            if wrong!(KilledReaderKeepsItsTurn) {
                me.word().alive().map_err(Ended::Killed)?
            }
            let n = if all.is_ok() { bytes.0.len() } else { 0 };
            let more = all.is_ok() && to.left() > 0;
            let (page, next) = filled.with(at, |filled, _| {
                let gone = if wrong!(BytesGoBeforeTheCopy) {
                    bytes.0.len()
                } else {
                    n
                };
                let page = filled.read(gone);
                (page, filled.next().filter(|_| more))
            });
            done = done.saturating_add(n);
            emptied = emptied.saturating_add(page.iter().len());
            got = next.map_or(Got::End, Got::Bytes);
        }
        filled.with(at, |filled, _| filled.reading = false);
        if emptied > 0 {
            free.with(at, |free, _| free.give_back(Pages(emptied)))
        }
        so_far(done, all.map_err(PipeEnd::from))
    }
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        self.0.filled.with(at, |filled, _| {
            let mut found = PollEvents::NONE;
            if filled.has_bytes() {
                found = PollEvent::IN.with(PollEvent::RDNORM)
            }
            if filled.writers_gone {
                found = found.with(PollEvent::HUP)
            }
            found
        })
    }
    /// Nobody reads any more, so nobody needs what is there. The pages stay taken, because Linux says so in poll(2).
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        let Pipe { filled, free, .. } = &*self.0;
        let pages = filled.with(at, |filled, _| {
            filled.readers_gone = true;
            core::mem::replace(&mut filled.pages, Ring::new())
        });
        drop(pages);
        if !wrong!(HangUpTellsNoWriter) {
            free.with(at, |free, _| free.readers_gone = true)
        }
    }
}

/// The writing end.
pub(crate) struct Writing<S: Sys>(Ref<Pipe<S>>);
impl<S: Sys> Writing<S> {
    pub(crate) fn id(&self) -> PipeId {
        self.0.id
    }
    /// Waits until all of it is in the pipe. Up to [`PAGE`] bytes go in as one or not at all, and nobody else's come in
    /// between. If they fail, `from` may be used up all the same. Without an `until` it mustn't wait for a reader. It
    /// writes what there is room for, and if there is none, that is EAGAIN.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S>,
        until: Option<Until>,
    ) -> Result<usize, PipeEnd> {
        let Pipe {
            filled, last_page, ..
        } = &*self.0;
        let all = from.left();
        // What is no whole page goes first, if it can go into the last one.
        let first = all % PAGE;
        if all == 0 {
            return Ok(0);
        }
        let (nobody_reads, may_fit) = filled.with(at, |filled, _| {
            (filled.readers_gone, first > 0 && filled.may_fit(first))
        });
        if nobody_reads {
            return Err(Errno::EPIPE.into());
        }
        let mut done = 0;
        if may_fit {
            // Whoever has the turn only copies, so this isn't what O_NONBLOCK is about.
            let turn = until.unwrap_or_default();
            done = last_page.with(at, me, turn, |(), at| self.append(at, me, from, first))??
        }
        let mut all = Ok(());
        while all.is_ok() && from.left() > 0 {
            all = self.write_pages(at, me, from, until, &mut done)
        }
        so_far(done, all)
    }
    /// Writes the next `n` bytes into the last page, if they fit there. How many have gone: all or none.
    ///
    /// Bare: counts of bytes.
    fn append<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S>,
        n: usize,
    ) -> Result<usize, PipeEnd> {
        let Pipe { filled, free, .. } = &*self.0;
        // It may have changed since the first look.
        let Some(to) = filled.with(at, |filled, _| filled.grow(n)) else {
            return Ok(0);
        };
        let copied = from.get(at, me, &to.bytes.of(&to.frame));
        if wrong!(FaultLeavesThePageGrowing)
            && let Err(why) = copied
        {
            return Err(why.into());
        }
        let n = if copied.is_ok() || wrong!(HalfAWriteShows) {
            to.bytes.0.len()
        } else {
            0
        };
        // A reader may have read all that was there before.
        if filled.with(at, |filled, _| filled.grown(n)).is_some() {
            free.with(at, |free, _| free.give_back(Pages(1)))
        }
        copied?;
        Ok(n)
    }
    /// Waits for free pages, and fills as many of them as it gets.
    ///
    /// Bare: a count of bytes.
    fn write_pages<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S>,
        until: Option<Until>,
        done: &mut usize,
    ) -> Result<(), PipeEnd> {
        let free = &self.0.free;
        let most = UpTo(Pages(from.left().div_ceil(PAGE)));
        let given = match until {
            Some(until) => free.wait(at, me, most, until)?,
            None => free.try_now(at, &most).ok_or(Errno::EAGAIN)?,
        };
        let Given::Some(Pages(mut pages)) = given else {
            free.with(at, |free, _| free.telling = false);
            return Err(Errno::EPIPE.into());
        };
        if wrong!(KilledWriterKeepsThePages) {
            me.word().alive().map_err(Ended::Killed)?
        }
        let mut all = Ok(());
        while pages > 0 && from.left() > 0 {
            match self.fill(at, me, from) {
                Ok(n) => *done = done.saturating_add(n),
                Err(why) => {
                    all = Err(why);
                    break;
                }
            }
            pages = pages.saturating_sub(1)
        }
        if pages > 0 && !wrong!(FaultKeepsThePages) {
            free.with(at, |free, _| free.give_back(Pages(pages)))
        }
        all
    }
    /// Fills a new page, and puts it into the pipe. Whoever calls this has been given one.
    ///
    /// Bare: a count of bytes.
    fn fill<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S>,
    ) -> Result<usize, PipeEnd> {
        let frame = S::memory().frames.take(at)?;
        let n = from.left().min(PAGE);
        let bytes = InPage(0..n);
        from.get(at, me, &bytes.of(&frame))?;
        let page = Page {
            frame,
            bytes,
            grows: false,
        };
        let left_over = self.0.filled.with(at, |filled, _| {
            if filled.readers_gone {
                return Some(page);
            }
            filled.put(page);
            None
        });
        match left_over {
            Some(_) => Err(Errno::EPIPE.into()),
            None => Ok(n),
        }
    }
    /// What poll(2) finds. A page that somebody has been given isn't free.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        self.0.free.with(at, |free, _| {
            let mut found = PollEvents::NONE;
            if free.pages.0 > 0 {
                found = PollEvent::OUT.with(PollEvent::WRNORM)
            }
            if free.readers_gone {
                found = found.with(PollEvent::ERR)
            }
            found
        })
    }
    /// Nobody writes any more. What is there can still be read.
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        if !wrong!(HangUpTellsNoReader) {
            let filled = &self.0.filled;
            filled.with(at, |filled, _| filled.writers_gone = true)
        }
    }
}

#[derive(Default)]
pub(crate) struct OfProcess {}
#[derive(Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) unwritten struct PipeArgs {
        to: Place<[FdWord; 2]>,
    }
}
/// pipe(2)
pub(crate) fn pipe<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: PipeArgs,
) -> Result<(), Early> {
    Err(Early::Unwritten)
}
arguments! {
    pub(crate) unwritten struct Pipe2Args<C: Cpu> {
        to: Place<[FdWord; 2]>,
        flags: PipeFlags<C> | EINVAL,
    }
}
/// pipe2(2). Linux's order: the flags (EINVAL), whether two descriptors are free (EMFILE), then the place (EFAULT).
pub(crate) fn pipe2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: Pipe2Args<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    Err(Early::Unwritten)
}

#[cfg(test)]
mod tests;
