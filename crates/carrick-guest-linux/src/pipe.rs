//! Pipes: pipe(7).
//!
//! **A pipe is 16 pages, and not 65,536 bytes.** Each page has bytes of one write, or of several short ones. What
//! follows from that is what programs see of Linux, and `pages` and `sleepers` in `carrick-ladder/native` have its
//! answers:
//!
//! - **A short write goes into the last page if it fits there,** whoever sleeps. It goes past them, but only into what
//!   is left of one page. Everything else needs a page that is free.
//! - **A page's piece goes in whole or not at all,** and comes out so too. If the program's memory ends in the middle,
//!   what went before counts.
//!
//! **One program at a time has the pipe's turn,** reader or writer. In its turn it looks, copies, and looks again until
//! it is done or finds nothing more. It never sleeps for the other side meanwhile. So a turn is over soon, and
//! everybody waits for it, also with `O_NONBLOCK`. Nobody else ever sees a page that is half done.
//!
//! **Whoever has found nothing sleeps without the turn,** and in a line: one line for readers, and one for writers.
//! Only the first in line is woken, and it owns nothing by that. It takes a turn and looks, like anybody else, and
//! somebody may have been faster. Whoever comes to the front looks before it sleeps. So nobody has to pass a wake on,
//! however it leaves the line, and each lock hold wakes one reader or writer.
//!
//! **Whoever only polls is in no line,** because it takes nothing away from those behind it. It sleeps where the first in line does.
//! The same lock hold wakes all who poll, and tells each what is there at that moment.
//!
//! `model.rs` tries this in every order. `docs/design/SLICE2.md`, 2.5, says what we tried before, and what Linux does.
use crate::{
    Arg, CpuOf, LinuxRegs, Place, arguments,
    descriptors::{Descriptor, FileFlags, OpenFile, What},
    files,
    linux::{Early, LinuxThread},
    signal::{self, NotYet},
    write,
};
use carrick_arch::{Arch, PAGE, Pages};
use carrick_kernel::{Cx, StreamEnd};
use carrick_linux_abi::{
    Access, CloseOnExec, ControlNumber, Cpu, Errno, Fd, FdWord, OpenFlag, PipeFlags, PipeSize,
    PollEvent, PollEvents,
};
use carrick_mem::{
    AccessError, Array, Counted, Held, NoMemory, Pool, Pooled, Ref, Sys, TakeError, Tally,
    Transfer, UserRange,
};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Law, Level, Locked, MayWaitForever, Mutex, ObjectL, PositionL,
    SizeL, State, Top, Until,
};
use carrick_wire::{Racy, check, must, wrong};
use core::ops::Range;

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
        by: &Ref<Tally<S>>,
    ) -> Result<(Reading<S>, Writing<S>), TakeError> {
        let ring = Ring::new(at, PipeSize::FIRST, Held::nothing(by.clone()))?;
        let id = self.next.with(at, |next, _| {
            let id = *next;
            next.0 = id.0.saturating_add(1);
            id
        });
        let pipe = Pipe {
            id,
            by: by.clone(),
            turn: Mutex::new(ring),
            readers: Side::new(There::Nothing),
            writers: Side::new(There::Something),
        };
        let pipe = Ref::new(at, &self.all, pipe)?;
        Ok((Reading(pipe.clone()), Writing(pipe)))
    }
}

struct Pipe<S: Sys> {
    id: PipeId,
    /// Its container's. All programs that ever have one of its ends are in there.
    by: Ref<Tally<S>>,
    /// Whoever has it only looks and copies. It never waits for a reader or a writer: see [`Side::sleeps`].
    turn: Mutex<Ring<S>, SizeL, S>,
    readers: Side<S>,
    writers: Side<S>,
}
impl<S: Sys> Pooled for Pipe<S> {
    /// Its pages go with it.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Those who read, or those who write.
struct Side<S: Sys> {
    /// Whoever has it is the first in line, and the only one of its side who sleeps at `seen` to read or write.
    line: Mutex<(), PositionL, S>,
    seen: Gate<Seen, ObjectL, S>,
}
/// Is there something for this side: bytes, or a free page?
#[derive(Clone, Copy, PartialEq, Eq)]
enum There {
    Nothing,
    Something,
}
/// What this side can see without a turn.
#[derive(Clone, Copy)]
struct Seen {
    /// As the last turn left it.
    there: There,
    /// The other side's last end is closed.
    others_gone: bool,
    /// Planted mistake `PollBlindAfterFailedWrite`: a write to this pipe failed.
    #[cfg(carrick_planted)]
    failed_write: bool,
}
/// Until when somebody sleeps.
#[derive(Clone, Copy, Debug)]
enum Awaits {
    /// Something is there, or nothing can come any more. It may be gone again by the time of the turn.
    Something,
    /// Nothing can come any more. Whoever polls hears that, whatever it has asked for.
    TheEnd,
}
impl State for Seen {
    type Shared = ();
    type Want = Awaits;
    /// As it was when the sleep was over.
    type Got = Seen;
    const NAME: &'static str = "a pipe's other side";
    fn ready(&self, _: &(), awaits: &Awaits) -> bool {
        match awaits {
            Awaits::Something => self.there == There::Something || self.others_gone,
            Awaits::TheEnd => self.others_gone,
        }
    }
    fn take(&mut self, _: &(), _: &Awaits) -> Seen {
        *self
    }
}
/// How poll(2) says what one side sees.
struct Polled {
    /// There are bytes, or there is room.
    there: PollEvents,
    /// The other side's last end is closed.
    gone: PollEvent,
}
impl Seen {
    fn polled(self, Polled { there, gone }: Polled) -> PollEvents {
        #[cfg(carrick_planted)]
        let blind = wrong!(PollBlindAfterFailedWrite) && self.failed_write;
        #[cfg(not(carrick_planted))]
        let blind = false;
        let found = match self.there {
            There::Something if !blind => there,
            There::Something | There::Nothing => PollEvents::NONE,
        };
        if self.others_gone {
            if wrong!(PollHidesBytesAfterHangUp) {
                PollEvents::NONE.with(gone)
            } else {
                found.with(gone)
            }
        } else {
            found
        }
    }
}
impl<S: Sys> Side<S> {
    fn new(there: There) -> Side<S> {
        let others_gone = false;
        Side {
            line: Mutex::new(()),
            seen: Gate::new(Seen {
                there,
                others_gone,
                #[cfg(carrick_planted)]
                failed_write: false,
            }),
        }
    }
    fn others_gone<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.seen.with(at, |seen, _| seen.others_gone)
    }
    fn others_go(&self, at: &mut At<'_, Drain>) {
        self.seen.with(at, |seen, _| seen.others_gone = true)
    }
    /// Sleeps until [`Something`](Awaits::Something), which may be for ever. Only the first in line has a token of this level. Whoever
    /// has the pipe's turn hasn't, so a wait through this with that turn doesn't build.
    fn sleeps(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<(), Ended> {
        self.seen.wait(at, me, Awaits::Something, until).map(|_| ())
    }
    /// What poll(2) finds.
    fn look<H: Level>(&self, at: &mut At<'_, H>, says: Polled) -> PollEvents {
        self.seen.with(at, |seen, _| *seen).polled(says)
    }
    /// Sleeps until poll(2) finds something of `wanted`, and says all that it finds then. It has no lock meanwhile, and no place in the
    /// line.
    fn polls(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        says: Polled,
        wanted: PollEvents,
        until: Until,
    ) -> Result<PollEvents, Ended> {
        let asks = says.there.only(wanted) != PollEvents::NONE;
        let awaits = if asks || wrong!(APollForTheEndHearsOfBytes) {
            Awaits::Something
        } else {
            Awaits::TheEnd
        };
        let seen = if wrong!(APollStandsInLine) {
            let waits = |(): &mut (), at: &mut At<'_, _>| self.seen.wait(at, me, awaits, until);
            self.line.with(at, me, until, waits)??
        } else {
            self.seen.wait(at, me, awaits, until)?
        };
        Ok(seen.polled(says))
    }
}

/// How a turn ended.
enum Turn {
    Ends(Rest),
    /// The call isn't done, and there is nothing more for it. So long may it wait. `None` is not at all.
    FoundNothing(Option<Until>),
}
/// What is left to do when nobody waits at the pipe any more.
#[derive(Clone, Copy)]
enum Rest {
    Nothing,
    /// Others should have this CPU for once, and then the call goes on.
    AfterABreath,
}
/// So many bytes go in before a writer breathes. It may never sleep, if somebody reads as fast as it writes. The largest pipe
/// holds as many.
const UNTIL_A_BREATH: usize = 256 * PAGE;
impl<S: Sys> Pipe<S> {
    /// Takes turns until the call is done, and sleeps in between, first come, first served. If a turn finds nothing and
    /// mustn't wait, it is EAGAIN.
    ///
    /// Whoever comes new looks before it lines up, and may go past those who sleep. With `lines_up` it doesn't: a call that
    /// goes on after a breath isn't new.
    fn call<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        side: &Side<S>,
        lines_up: Option<Until>,
        mut turn: impl FnMut(&mut Ring<S>, &mut At<'_, SizeL>) -> Result<Turn, PipeEnd>,
    ) -> Result<Rest, PipeEnd> {
        let until = match lines_up {
            Some(until) => until,
            None => match self.turn(at, me, &mut turn)? {
                Turn::Ends(rest) => return Ok(rest),
                Turn::FoundNothing(until) => until.ok_or(Errno::EAGAIN)?,
            },
        };
        side.line.with(at, me, until, |(), at| {
            if wrong!(TheNextOneDoesntLook) {
                side.sleeps(at, me, until)?
            }
            loop {
                match self.turn(at, me, &mut turn)? {
                    Turn::Ends(rest) => return Ok(rest),
                    Turn::FoundNothing(until) => {
                        let until = until.ok_or(Errno::EAGAIN)?;
                        side.sleeps(at, me, until)?
                    }
                }
            }
        })?
    }
    /// One turn. Whatever comes of it, both sides see what it leaves behind.
    ///
    /// Only a kill ends the wait for it, because whoever has it isn't waiting for anybody.
    fn turn<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        turn: impl FnOnce(&mut Ring<S>, &mut At<'_, SizeL>) -> Result<Turn, PipeEnd>,
    ) -> Result<Turn, PipeEnd> {
        self.turn.with(at, me, Until::default(), |ring, at| {
            #[cfg(carrick_planted)]
            let tracks_turn = carrick_mem::later::Later::<S>::pipe_turn_mistake();
            #[cfg(carrick_planted)]
            if tracks_turn {
                S::memory().later.enter_pipe_turn(at);
            }
            let end = turn(ring, at);
            #[cfg(carrick_planted)]
            if tracks_turn {
                S::memory().later.leave_pipe_turn(at);
            }
            if wrong!(AFaultTellsNobody) && end.is_err() {
                return end;
            }
            let there = |is| if is { There::Something } else { There::Nothing };
            let (bytes, room) = (there(ring.len() > 0), there(ring.has_room()));
            self.readers.seen.with(at, |seen, _| seen.there = bytes);
            self.writers.seen.with(at, |seen, _| seen.there = room);
            end
        })?
    }
}

/// One page of a pipe. It has bytes, or it isn't there.
struct Page<S: Sys> {
    frame: Counted<S>,
    bytes: InPage,
}
/// Which bytes of a page.
struct InPage(Range<usize>);
impl InPage {
    /// Bare: a count of bytes.
    fn first(&self, most: usize) -> InPage {
        let end = self.0.start.saturating_add(most).min(self.0.end);
        InPage(self.0.start..end)
    }
    /// Where `n` more bytes would go. What has been read is no room.
    ///
    /// Bare: a count of bytes.
    fn behind(&self, n: usize) -> Option<InPage> {
        let start = self.0.end;
        let mut end = start.saturating_add(n);
        if wrong!(SmallWritesSplit) && start < PAGE {
            end = end.min(PAGE)
        }
        (end <= PAGE).then_some(InPage(start..end))
    }
    /// Bare: a count of bytes.
    fn len(&self) -> usize {
        self.0.len()
    }
    fn of<'a, S: Sys>(&self, frame: &'a Counted<S>) -> Racy<'a> {
        let part = frame.bytes().part(self.0.start, self.len());
        must(part, "inside a page")
    }
}

/// The pages in the order in which they are read.
struct Ring<S: Sys> {
    size: PipeSize,
    /// As many as the size says.
    slots: Array<Option<Page<S>>, S>,
    /// Bare: which of the slots has the first one.
    first: usize,
    /// How many pages are in it. They count for the container whose program has made the pipe.
    held: Held<S>,
}
impl<S: Sys> Ring<S> {
    fn new(at: &mut At<'_, Top>, size: PipeSize, held: Held<S>) -> Result<Ring<S>, TakeError> {
        let mut slots = Array::new();
        slots.reserve(at, size.pages())?;
        for _ in 0..size.pages() {
            must(slots.push(None).ok(), "there is room for each")
        }
        Ok(Ring {
            size,
            slots,
            first: 0,
            held,
        })
    }
    /// Bare: a count of pages.
    fn len(&self) -> usize {
        self.held.here().0
    }
    fn has_room(&self) -> bool {
        if wrong!(ANewSizeTellsNobody) {
            return self.len() < PipeSize::FIRST.pages();
        }
        self.len() < self.slots.len()
    }
    /// All pages go into an empty ring of another size, which takes the place of this one. EBUSY if they don't fit.
    fn moves_into(&mut self, mut other: Ring<S>) -> Result<(), Errno> {
        if self.len() > other.slots.len() && !wrong!(ASmallPipeLosesPages) {
            return Err(Errno::EBUSY);
        }
        while other.has_room()
            && let Some(page) = self.pop()
        {
            other.push(page)
        }
        *self = other;
        Ok(())
    }
    /// Bare: which slot has the `n`th page in the line.
    fn place(&self, n: usize) -> usize {
        let n = self.first.wrapping_add(n).checked_rem(self.slots.len());
        must(n, "a pipe has at least a page")
    }
    /// Bare: a place in the line, counted from the first page.
    fn slot(&mut self, n: usize) -> &mut Option<Page<S>> {
        let n = self.place(n);
        must(self.slots.get_mut(n), "below the number of slots")
    }
    fn last(&mut self) -> Option<&mut Page<S>> {
        let last = self.len().checked_sub(1)?;
        self.slot(last).as_mut()
    }
    fn push(&mut self, page: Page<S>) {
        let end = self.len();
        let before = self.slot(end).replace(page);
        check(before.is_none(), "PIPE: more pages than a pipe has");
        self.held.more(Pages(1))
    }
    /// How many are in it, in all pages.
    ///
    /// Bare: a count of bytes.
    fn bytes(&self) -> usize {
        let counted = if wrong!(OnlyTheFirstPageIsReady) {
            1
        } else {
            self.slots.len()
        };
        let all = self.slots.iter().flatten().take(counted);
        all.map(|page| page.bytes.len()).sum()
    }
    fn pop(&mut self) -> Option<Page<S>> {
        let page = self.slot(0).take()?;
        self.first = self.place(1);
        self.held.fewer(Pages(1));
        Some(page)
    }

    /// Copies out as much as there is room for. Bytes leave the pipe only once the program has them.
    ///
    /// Bare: `done` counts bytes.
    fn read(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        done: &mut usize,
    ) -> Result<(), PipeEnd> {
        while to.left() > 0
            && let Some(page) = self.slot(0)
        {
            let some = page.bytes.first(to.left());
            let copied = to.put(at, me, &some.of(&page.frame));
            if copied.is_ok() || wrong!(BytesGoBeforeTheCopy) {
                page.bytes.0.start = some.0.end
            }
            if page.bytes.len() == 0 {
                drop(self.pop())
            }
            copied?;
            *done = done.saturating_add(some.len())
        }
        Ok(())
    }
    /// Copies in as much as there is room for. A piece is in the pipe once all of it has come.
    ///
    /// Bare: `done` counts bytes.
    fn write(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        done: &mut usize,
    ) -> Result<(), PipeEnd> {
        if wrong!(AWriteTakesASpare) {
            drop(S::memory().frames.take(at)?)
        }
        // What is no whole page goes first, if it can go into the last one.
        let odd = from.left() % PAGE;
        let room = self.has_room();
        if *done == 0
            && odd > 0
            && let Some(page) = self.last()
            && let Some(to) = page.bytes.behind(odd)
            && (room || !wrong!(NobodyGoesPast))
        {
            let copied = from.get(at, me, &to.of(&page.frame));
            if copied.is_ok() || wrong!(HalfAWriteShows) {
                page.bytes.0.end = to.0.end
            }
            copied?;
            *done = to.len()
        }
        while from.left() > 0 && self.has_room() {
            let frame = S::memory().frames.take(at)?;
            let bytes = InPage(0..from.left().min(PAGE));
            let len = bytes.len();
            let copied = from.get(at, me, &bytes.of(&frame));
            if copied.is_ok() || wrong!(AFailedWriteLeavesAPage) {
                self.push(Page { frame, bytes })
            }
            copied?;
            *done = done.saturating_add(len)
        }
        Ok(())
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
impl From<TakeError> for PipeEnd {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoMemory.into(),
            TakeError::Killed(why) => Ended::Killed(why).into(),
        }
    }
}
impl From<NoMemory> for PipeEnd {
    /// For a page of the pipe, and not for one of the program.
    fn from(_: NoMemory) -> Self {
        Errno::ENOMEM.into()
    }
}
impl PipeEnd {
    /// What the call answers. If the program has no memory for its own buffer, this ends it.
    pub(crate) fn early<S: Sys>(self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> NotYet {
        match self {
            PipeEnd::Refused(why) => why.into(),
            PipeEnd::Ended(why) => write::early(cx, me, why),
        }
    }
}
/// Whoever asks for the rest hears why there wasn't more. But a program that has to end hears no count, or it would go on. A signal
/// is no such case: the thread takes it before it goes on with its count.
///
/// Bare: a count of bytes.
fn so_far(done: usize, all: Result<(), PipeEnd>) -> Result<usize, PipeEnd> {
    match all {
        Err(PipeEnd::Ended(StreamEnd::NoMemory | StreamEnd::Ended(Ended::Killed(_))))
            if !wrong!(ACountHidesTheEnd) =>
        {
            all.map(|()| done)
        }
        Ok(()) | Err(_) if done > 0 => Ok(done),
        Ok(()) | Err(_) => all.map(|()| 0),
    }
}

/// The reading end.
pub(crate) struct Reading<S: Sys>(Ref<Pipe<S>>);
impl<S: Sys> Reading<S> {
    pub(crate) fn id(&self) -> PipeId {
        self.0.id
    }
    /// Waits for bytes, and takes all that there are, if there's room for them. 0 is the end. Once it finds nothing it
    /// asks how long it may wait. With `None` it mustn't wait for a writer, and that is EAGAIN.
    ///
    /// It asks only once. Linux's reader sleeps on too if `O_NONBLOCK` comes later, also when somebody else has been
    /// faster (`docs/design/SLICE2.md`, 2.5).
    ///
    /// Bare: a count of bytes.
    pub(crate) fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        until: impl Fn(&mut At<'_, SizeL>) -> Option<Until>,
    ) -> Result<usize, PipeEnd> {
        let (pipe, mut done, mut asked) = (&*self.0, 0, None);
        if to.left() == 0 {
            return Ok(0);
        }
        let all = pipe.call(at, me, &pipe.readers, None, |ring, at| {
            // Before the look at the bytes: whoever wrote the last ones did so before it went.
            let end = pipe.readers.others_gone(at);
            if wrong!(EndBeforeTheBytes) && end {
                return Ok(Turn::Ends(Rest::Nothing));
            }
            ring.read(at, me, to, &mut done)?;
            if done > 0 || end {
                return Ok(Turn::Ends(Rest::Nothing));
            }
            if wrong!(BlockingReadNeverWaits) {
                return Ok(Turn::FoundNothing(None));
            }
            if wrong!(AReaderAsksAgain) {
                asked = None
            }
            Ok(Turn::FoundNothing(*asked.get_or_insert_with(|| until(at))))
        });
        so_far(done, all.map(|_| ()))
    }
    const POLLED: Polled = Polled {
        there: PollEvent::IN.with(PollEvent::RDNORM),
        gone: PollEvent::HUP,
    };
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        self.0.readers.look(at, Self::POLLED)
    }
    /// Sleeps until poll(2) finds something of `wanted` or the end, and says all that it finds then.
    pub(crate) fn polls(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        wanted: PollEvents,
        until: Until,
    ) -> Result<PollEvents, Ended> {
        self.0.readers.polls(at, me, Self::POLLED, wanted, until)
    }
    /// Nobody reads any more. What is there stays until the writing end closes too, and so does what poll(2) says of
    /// it.
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        if !wrong!(HangUpTellsNoWriter) {
            self.0.writers.others_go(at)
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
    /// between. Once it finds no room it asks how long it may wait. With `None` it mustn't wait for a reader, and if
    /// nothing has gone in, that is EAGAIN.
    ///
    /// Whenever some of it has gone in, it asks again. So `O_NONBLOCK` ends a write that sleeps, but only once somebody has
    /// read a page. Linux's writer does the same (`docs/design/SLICE2.md`, 2.5).
    ///
    /// The answer is `None` if the write isn't over yet, and should go on after a [`breathe`](Cx::breathe).
    ///
    /// It calls `nobody_reads` when nobody does, and that says what the answer is if nothing has gone in.
    ///
    /// Bare: counts of bytes. `done` is how many have gone in, in all calls for this write.
    pub(crate) fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        done: &mut usize,
        until: impl Fn(&mut At<'_, SizeL>) -> Option<Until>,
        nobody_reads: impl Fn(&mut At<'_, SizeL>) -> Errno,
    ) -> Result<Option<usize>, PipeEnd> {
        let (pipe, begun, mut asked) = (&*self.0, *done, None);
        if from.left() == 0 {
            return Ok(Some(*done));
        }
        let goes_on = (begun > 0 && !wrong!(ABreathGoesPast)).then(|| {
            if wrong!(WhoGoesOnIsDeaf) {
                return Until::default();
            }
            signal::until_a_signal()
        });
        let all = pipe.call(at, me, &pipe.writers, goes_on, |ring, at| {
            if pipe.writers.others_gone(at) {
                return Err(nobody_reads(at).into());
            }
            let before = *done;
            let wrote = ring.write(at, me, from, done);
            #[cfg(carrick_planted)]
            if wrong!(PollBlindAfterFailedWrite) && wrote.is_err() {
                pipe.readers
                    .seen
                    .with(at, |seen, _| seen.failed_write = true);
            }
            wrote?;
            if from.left() == 0 {
                return Ok(Turn::Ends(Rest::Nothing));
            }
            if *done > before && !wrong!(AWriterAsksOnce) {
                asked = None
            }
            let until = *asked.get_or_insert_with(|| until(at));
            let long = done.saturating_sub(begun) >= UNTIL_A_BREATH;
            Ok(if long && until.is_some() {
                Turn::Ends(Rest::AfterABreath)
            } else {
                Turn::FoundNothing(until)
            })
        });
        match all {
            Ok(Rest::AfterABreath) => Ok(None),
            Ok(Rest::Nothing) | Err(_) => so_far(*done, all.map(|_| ())).map(Some),
        }
    }
    const POLLED: Polled = Polled {
        there: PollEvent::OUT.with(PollEvent::WRNORM),
        gone: PollEvent::ERR,
    };
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        self.0.writers.look(at, Self::POLLED)
    }
    /// As for a [reading end](Reading::polls).
    pub(crate) fn polls(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        wanted: PollEvents,
        until: Until,
    ) -> Result<PollEvents, Ended> {
        self.0.writers.polls(at, me, Self::POLLED, wanted, until)
    }
    /// Nobody writes any more. What is there can still be read.
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        if !wrong!(HangUpTellsNoReader) {
            self.0.readers.others_go(at)
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

/// `F_GETPIPE_SZ` in fcntl(2). Both ends say the same.
pub(crate) fn size<S: Sys>(cx: &mut Cx<'_, S>, file: &OpenFile<S>) -> Result<PipeSize, Early> {
    let pipe = pipe_of(file)?;
    let size = |ring: &mut Ring<S>, _: &mut At<'_, SizeL>| ring.size;
    let size = pipe.turn.with(&mut cx.at, &cx.me, Until::default(), size);
    size.map_err(|why| NotYet::from(why).without_a_signal())
}
/// `FIONREAD` in ioctl(2): how many bytes are in it. Both ends say the same.
pub(crate) fn ready<S: Sys>(
    cx: &mut Cx<'_, S>,
    file: &OpenFile<S>,
) -> Result<ControlNumber, Early> {
    let pipe = pipe_of(file)?;
    let bytes = |ring: &mut Ring<S>, _: &mut At<'_, SizeL>| ring.bytes();
    let bytes = pipe.turn.with(&mut cx.at, &cx.me, Until::default(), bytes);
    let bytes = bytes.map_err(|why| NotYet::from(why).without_a_signal())?;
    // At most 1 MiB.
    Ok(ControlNumber::new(i64::try_from(bytes).unwrap_or(i64::MAX)))
}
/// `F_SETPIPE_SZ`. Linux 7.0 (x86-64) says EBADF before it looks at the size, and what is in the pipe counts in whole pages. If
/// the pipe grows, a writer that sleeps goes on.
pub(crate) fn set_size<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    asked: Arg,
) -> Result<PipeSize, Early> {
    let pipe = pipe_of(file)?;
    let size: PipeSize = asked.read(Errno::EINVAL)?;
    if size > PipeSize::MOST {
        return Err(Errno::EPERM.into());
    }
    let by = pipe.by.clone();
    #[cfg(carrick_planted)]
    let by = if wrong!(ANewSizeCountsForNobody) {
        Tally::new(&mut cx.at)?
    } else {
        by
    };
    let ring = Ring::new(&mut cx.at, size, Held::nothing(by))?;
    let turn = pipe.turn(&mut cx.at, &cx.me, |now, _| {
        now.moves_into(ring)?;
        Ok(Turn::Ends(Rest::Nothing))
    });
    turn.map(|_| size)
        .map_err(|why| why.early(cx, me).without_a_signal())
}
fn pipe_of<S: Sys>(file: &OpenFile<S>) -> Result<&Pipe<S>, Early> {
    match file.what() {
        What::Reading(Reading(pipe)) | What::Writing(Writing(pipe)) => Ok(pipe),
        What::Null(_) | What::File(..) | What::Folder(..) | What::Place(_) => {
            Err(Errno::EBADF.into())
        }
        // To a program it's a pipe, and nobody has asked for its size yet.
        What::Input(_) | What::Output(_) => Err(Early::Unwritten),
    }
}

arguments! {
    pub(crate) struct PipeArgs {
        to: Place<[FdWord; 2]>,
    }
}
/// pipe(2). The same as `pipe2` without a flag.
pub(crate) fn pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PipeArgs,
) -> Result<(), Early> {
    new_pipe(
        cx,
        me,
        args.to.read(),
        CloseOnExec(wrong!(PipeMarksItsEnds)),
        FileFlags::default(),
    )
}
arguments! {
    pub(crate) struct Pipe2Args<C: Cpu> {
        to: Place<[FdWord; 2]>,
        flags: PipeFlags<C> | EINVAL,
    }
}
/// pipe2(2). Linux's order: the flags (EINVAL), whether two descriptors are free (EMFILE), then the place (EFAULT).
pub(crate) fn pipe2<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Pipe2Args<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let flags = args.flags.read()?.flags();
    // A pipe of packets.
    if flags.has(OpenFlag::DIRECT) && !wrong!(PacketsAreBytes) {
        return Err(Early::Unwritten);
    }
    let closes = CloseOnExec(flags.has(OpenFlag::CLOEXEC));
    let both = FileFlags {
        nonblocking: flags.has(OpenFlag::NONBLOCK) && !wrong!(PipeForgetsItsFlags),
        ..FileFlags::default()
    };
    new_pipe(cx, me, args.to.read(), closes, both)
}
/// Both descriptors or none. Nobody can use the numbers before the program has them in its memory.
fn new_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: Place<[FdWord; 2]>,
    closes: CloseOnExec,
    both: FileFlags,
) -> Result<(), Early> {
    let (linux, numbers) = (me.process.linux, files::from(cx, me, Fd::STDIN));
    let open = &me.process.files.open;
    open.open_new(
        cx,
        |cx| &mut cx.at,
        numbers,
        |cx, fds| {
            let (reading, writing) = {
                let by = cx.process().container().tally().clone();
                #[cfg(carrick_planted)]
                let by = if wrong!(APipeCountsForNobody) {
                    Tally::new(&mut cx.at)?
                } else {
                    by
                };
                linux.pipes.open(&mut cx.at, &by)?
            };
            let mut end = |what, access| {
                let forgets = wrong!(AWriterForgetsItsFlags) && matches!(access, Access::Write);
                let both = if forgets { FileFlags::default() } else { both };
                let file = Ref::new(&mut cx.at, &linux.files, OpenFile::new(what, access))?;
                file.change_flags(&mut cx.at, |flags| *flags = both);
                Ok::<_, Early>(Descriptor { file, closes })
            };
            let ends = [
                end(What::Reading(reading), Access::Read)?,
                end(What::Writing(writing), Access::Write)?,
            ];
            to.put(cx, fds.map(FdWord::from))?;
            Ok(ends)
        },
    )
}

#[cfg(test)]
mod model;
#[cfg(test)]
mod tests;
