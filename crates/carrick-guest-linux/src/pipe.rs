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
//! however it leaves the line, and each lock hold wakes one.
//!
//! `model.rs` tries this in every order. `docs/design/SLICE2.md`, 2.5, says what we tried before, and what Linux does.
use crate::{
    CpuOf, LinuxRegs, Place, arguments,
    descriptors::{FileFlags, OpenFile, What},
    files,
    linux::{Early, LinuxThread},
    write,
};
use carrick_arch::{Arch, PAGE};
use carrick_kernel::{Cx, StreamEnd};
use carrick_linux_abi::{
    Access, CloseOnExec, Cpu, Errno, Fd, FdWord, OpenFlag, PipeFlags, PollEvent, PollEvents,
};
use carrick_mem::{AccessError, Counted, NoMemory, Pool, Pooled, Ref, Sys, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Law, Level, Locked, MayWaitForever, Mutex, ObjectL, PositionL,
    SizeL, State, Top, Until,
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
            turn: Mutex::new(Ring::new()),
            readers: Side::new(There::Nothing),
            writers: Side::new(There::Something),
        };
        let pipe = Ref::new(at, &self.all, pipe)?;
        Ok((Reading(pipe.clone()), Writing(pipe)))
    }
}

struct Pipe<S: Sys> {
    id: PipeId,
    /// Whoever has it only looks and copies. It never waits for a reader or a writer.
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
    /// Whoever has it is the first in line, and the only one who sleeps at `seen`.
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
struct Seen {
    /// As the last turn left it.
    there: There,
    /// The other side's last end is closed.
    others_gone: bool,
}
/// Until something is there, or nothing can come any more. It may be gone again by the time of the turn.
#[derive(Clone, Copy, Debug)]
struct Something;
impl State for Seen {
    type Want = Something;
    type Got = ();
    const NAME: &'static str = "a pipe's other side";
    fn ready(&self, _: &Something) -> bool {
        self.there == There::Something || self.others_gone
    }
    fn take(&mut self, _: &Something) {}
}
impl<S: Sys> Side<S> {
    fn new(there: There) -> Side<S> {
        let others_gone = false;
        Side {
            line: Mutex::new(()),
            seen: Gate::new(Seen { there, others_gone }),
        }
    }
    fn others_gone<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.seen.with(at, |seen, _| seen.others_gone)
    }
    fn others_go(&self, at: &mut At<'_, Drain>) {
        self.seen.with(at, |seen, _| seen.others_gone = true)
    }
    /// What poll(2) finds.
    fn look<H: Level>(&self, at: &mut At<'_, H>, there: PollEvents, gone: PollEvent) -> PollEvents {
        self.seen.with(at, |seen, _| {
            let found = match seen.there {
                There::Something => there,
                There::Nothing => PollEvents::NONE,
            };
            if seen.others_gone {
                found.with(gone)
            } else {
                found
            }
        })
    }
}

/// How a turn ended.
enum Turn {
    Over,
    /// The call isn't done, and there is nothing more for it.
    FoundNothing,
}
impl<S: Sys> Pipe<S> {
    /// Takes turns until the call is done, and sleeps in between, first come, first served. Without an `until` it takes
    /// one, and if that finds nothing it is EAGAIN.
    fn call<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        side: &Side<S>,
        until: Option<Until>,
        mut turn: impl FnMut(&mut Ring<S>, &mut At<'_, SizeL>) -> Result<Turn, PipeEnd>,
    ) -> Result<(), PipeEnd> {
        let looks = !wrong!(NobodyGoesPast) || side.seen.with(at, |seen, _| seen.ready(&Something));
        if looks && let Turn::Over = self.turn(at, me, &mut turn)? {
            return Ok(());
        }
        let until = until.ok_or(Errno::EAGAIN)?;
        side.line.with(at, me, until, |(), at| {
            if wrong!(TheNextOneDoesntLook) {
                side.seen.wait(at, me, Something, until)?
            }
            while let Turn::FoundNothing = self.turn(at, me, &mut turn)? {
                side.seen.wait(at, me, Something, until)?
            }
            Ok(())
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
            let end = turn(ring, at);
            if wrong!(AFaultTellsNobody) && end.is_err() {
                return end;
            }
            let there = |is| if is { There::Something } else { There::Nothing };
            let (bytes, room) = (there(ring.len > 0), there(ring.len < PAGES));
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
    fn last(&mut self) -> Option<&mut Page<S>> {
        let last = self.len.checked_sub(1)?;
        self.slot(last).as_mut()
    }
    fn push(&mut self, page: Page<S>) {
        let end = self.len;
        let before = self.slot(end).replace(page);
        check(before.is_none(), "PIPE: more pages than a pipe has");
        self.len = end.saturating_add(1)
    }
    fn pop(&mut self) -> Option<Page<S>> {
        let page = self.slot(0).take()?;
        self.first = self.first.wrapping_add(1) % PAGES;
        self.len = self.len.saturating_sub(1);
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
        // What is no whole page goes first, if it can go into the last one.
        let odd = from.left() % PAGE;
        if *done == 0
            && odd > 0
            && let Some(page) = self.last()
            && let Some(to) = page.bytes.behind(odd)
        {
            let copied = from.get(at, me, &to.of(&page.frame));
            if copied.is_ok() || wrong!(HalfAWriteShows) {
                page.bytes.0.end = to.0.end
            }
            copied?;
            *done = to.len()
        }
        while from.left() > 0 && self.len < PAGES {
            let frame = S::memory().frames.take(at)?;
            let bytes = InPage(0..from.left().min(PAGE));
            from.get(at, me, &bytes.of(&frame))?;
            *done = done.saturating_add(bytes.len());
            self.push(Page { frame, bytes })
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
impl From<NoMemory> for PipeEnd {
    /// For a page of the pipe, and not for one of the program.
    fn from(_: NoMemory) -> Self {
        Errno::ENOMEM.into()
    }
}
impl PipeEnd {
    /// What the call answers. If the program has no memory for its own buffer, this ends it.
    pub(crate) fn early<S: Sys>(self, cx: &mut Cx<'_, S>) -> Early {
        match self {
            PipeEnd::Refused(why) => why.into(),
            PipeEnd::Ended(why) => write::early(cx, why),
        }
    }
}
/// Whoever asks for the rest hears why there wasn't more. But a program that has to end hears no count, or it would go on.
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
    /// Waits for bytes, and takes all that there are, if there's room for them. 0 is the end. Without an `until` it
    /// mustn't wait for a writer, and if it would have to, that is EAGAIN.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        until: Option<Until>,
    ) -> Result<usize, PipeEnd> {
        let (pipe, mut done) = (&*self.0, 0);
        if to.left() == 0 {
            return Ok(0);
        }
        let all = pipe.call(at, me, &pipe.readers, until, |ring, at| {
            // Before the look at the bytes: whoever wrote the last ones did so before it went.
            let end = pipe.readers.others_gone(at);
            if wrong!(EndBeforeTheBytes) && end {
                return Ok(Turn::Over);
            }
            ring.read(at, me, to, &mut done)?;
            Ok(if done > 0 || end {
                Turn::Over
            } else {
                Turn::FoundNothing
            })
        });
        so_far(done, all)
    }
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        let there = PollEvent::IN.with(PollEvent::RDNORM);
        self.0.readers.look(at, there, PollEvent::HUP)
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
    /// between. Without an `until` it mustn't wait for a reader. It writes what there is room for, and if there is
    /// none, that is EAGAIN.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        until: Option<Until>,
    ) -> Result<usize, PipeEnd> {
        let (pipe, mut done) = (&*self.0, 0);
        if from.left() == 0 {
            return Ok(0);
        }
        let all = pipe.call(at, me, &pipe.writers, until, |ring, at| {
            if pipe.writers.others_gone(at) {
                return Err(Errno::EPIPE.into());
            }
            ring.write(at, me, from, &mut done)?;
            Ok(if from.left() == 0 {
                Turn::Over
            } else {
                Turn::FoundNothing
            })
        });
        so_far(done, all)
    }
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        let there = PollEvent::OUT.with(PollEvent::WRNORM);
        self.0.writers.look(at, there, PollEvent::ERR)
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
        CloseOnExec(false),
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
    if flags.has(OpenFlag::DIRECT) {
        return Err(Early::Unwritten);
    }
    let closes = CloseOnExec(flags.has(OpenFlag::CLOEXEC));
    let both = FileFlags {
        nonblocking: flags.has(OpenFlag::NONBLOCK) && !wrong!(PipeForgetsItsFlags),
        ..FileFlags::default()
    };
    new_pipe(cx, me, args.to.read(), closes, both)
}
/// Both descriptors or none. If the second one can't be, the first is closed again. Another thread could see it meanwhile,
/// close it and get the number for a file of its own, so this has to change before a process has two of them (#4653).
fn new_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: Place<[FdWord; 2]>,
    closes: CloseOnExec,
    both: FileFlags,
) -> Result<(), Early> {
    let (linux, open) = (me.process.linux, &me.process.files.open);
    let (reading, writing) = linux.pipes.open(&mut cx.at)?;
    let mut end = |what, access| {
        let file = Ref::new(&mut cx.at, &linux.files, OpenFile::new(what, access))?;
        file.change_flags(&mut cx.at, |flags| *flags = both);
        Ok::<_, Early>(open.open(&mut cx.at, file, files::from(Fd::STDIN), closes)?)
    };
    let first = end(What::Reading(reading), Access::Read)?;
    let second = end(What::Writing(writing), Access::Write);
    let done = second.and_then(|second| {
        let put = to.put(cx, [first, second].map(FdWord::from));
        if put.is_err() && !wrong!(ABadPlaceKeepsTheNumbers) {
            open.close(&mut cx.at, second)?
        }
        Ok(put?)
    });
    if done.is_err() && !wrong!(ABadPlaceKeepsTheNumbers) {
        open.close(&mut cx.at, first)?
    }
    done
}

#[cfg(test)]
mod model;
#[cfg(test)]
mod tests;
