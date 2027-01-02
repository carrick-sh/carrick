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
//! **The core has the pipe itself,** [`carrick_kernel::pipe`]: its pages, whose turn it is, and who waits. Here is what Linux makes of that: its numbers, flags and
//! errors, SIGPIPE, how large a pipe may be, and what poll(2) says.
//!
//! `docs/design/SLICE2.md`, 2.5, says what we tried before, and what Linux does.
use crate::{
    Arg, CpuOf, LinuxRegs, Place, arguments,
    descriptors::{Descriptor, FileFlags, OpenFile, What},
    fifo::{Ends, NewPipe, Opened},
    files,
    linux::{Early, LinuxThread},
    node::{self, Node},
    signal::{self, NotYet},
    write,
};
use carrick_arch::{Arch, Pages};
use carrick_kernel::{
    AllIdle, Cx, Finding, StreamEnd,
    lookout::{self, Saw},
    pipe::{
        self, Awaits, Begins, Counts, End, Goes, Moved, NoRoom, Others, Reader, Seen, Sees, There,
        View, Writer,
    },
};
use carrick_linux_abi::{
    Access, CloseOnExec, ControlNumber, Cpu, Errno, Fd, FdWord, OpenFlag, PipeFlags, PipeSize,
    PollEvent, PollEvents,
};
use carrick_mem::{Ref, Sys, TakeError, Tally, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Ended, Law, Level, Locked, MayWaitForever, Node as Waiting, ObjectL,
    Observer, StreamL, Top, Until, Watch, WatchL,
};
use carrick_wire::{check, must, wrong};

/// No other pipe of this kernel ever had this number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PipeId(pub(crate) u64);
impl Law for PipeId {
    /// Nobody waits for a number.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Where all of Linux's pipes come from.
pub(crate) struct Pipes<S: Sys> {
    all: pipe::Pipes<S>,
    next: Locked<PipeId, ObjectL, S>,
}
impl<S: Sys> Default for Pipes<S> {
    fn default() -> Self {
        Pipes {
            all: pipe::Pipes::default(),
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
        let (end, other) = self.all.open(at, Pages(PipeSize::FIRST.pages()), by)?;
        let id = self.next.with(at, |next, _| {
            let id = *next;
            next.0 = id.0.saturating_add(1);
            id
        });
        Ok((Reading { id, end }, Writing { id, end: other }))
    }
    /// What a pipe with a name is made of: pages for the same number of bytes as any other one.
    pub(crate) fn with_a_name<'a>(&'static self, by: &'a Ref<Tally<S>>) -> NewPipe<'a, S> {
        NewPipe {
            from: &self.all,
            room: Pages(PipeSize::FIRST.pages()),
            by,
        }
    }
}

/// How poll(2) says what one side sees.
struct Polled {
    /// There are bytes, or there is room.
    there: PollEvents,
    /// The other side's last end is closed. A pipe with a name that nobody has opened there yet says nothing of it.
    gone: PollEvent,
}
impl Polled {
    fn of(&self, seen: View) -> PollEvents {
        let Polled { there, gone } = *self;
        let found = match seen.there {
            There::Something => there,
            There::Nothing => PollEvents::NONE,
        };
        if seen.others == Others::Gone {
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
/// What it is at a pipe that counts for somebody. `None` if nothing of it ever comes.
fn what_counts(says: &Polled, counts: PollEvents) -> Option<Counts> {
    if says.there.only(counts) != PollEvents::NONE || wrong!(APollForTheEndHearsOfBytes) {
        // The end wakes them too, so it has to count, or they would never sleep.
        check(
            counts.has(says.gone),
            "somebody waits for bytes or room, and not for the end",
        );
        return Some(Counts::All);
    }
    counts.has(says.gone).then_some(Counts::TheEnd)
}

/// What one end sees, for a set of descriptors that watches it. It keeps no end open.
pub(crate) struct Side<S: Sys> {
    sees: Sees<S>,
    says: &'static Polled,
}
impl<S: Sys> Side<S> {
    /// `None` if nothing of these ever comes here.
    pub(crate) fn counts(&self, signs: PollEvents) -> Option<Counts> {
        what_counts(self.says, signs)
    }
    /// By the same look what is there, and whether it counts.
    pub(crate) fn looks(&self, at: &mut At<'_, WatchL>, counts: Counts) -> Saw<PollEvents> {
        let seen = self.sees.look(at);
        Saw {
            sight: seen.sight(counts),
            signs: self.says.of(seen),
        }
    }
    pub(crate) fn enrol<O: Observer<Seen>>(
        &self,
        at: &mut At<'_, WatchL>,
        of: &O::Ref,
        node: fn(&O) -> &Waiting<Seen, ObjectL, S>,
        (counts, awaits): (Counts, lookout::Awaits),
    ) {
        self.sees.enrol(at, of, node, Awaits::new(counts, awaits))
    }
    pub(crate) fn withdraw(&self, at: &mut At<'_, WatchL>, node: &Waiting<Seen, ObjectL, S>) {
        self.sees.withdraw(at, node)
    }
    pub(crate) fn audit(
        &self,
        idle: &mut AllIdle<'_, S>,
        node: &Waiting<Seen, ObjectL, S>,
    ) -> Result<(), Finding> {
        self.sees.audit(idle, node)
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
pub(crate) fn so_far(Moved { bytes, end }: Moved) -> Result<usize, PipeEnd> {
    let why = match end {
        // A write that pauses isn't over, and says so before it comes here. A reader's end is a count of 0.
        End::Done | End::Pause | End::NobodyWrites => return Ok(bytes),
        End::Ended(why @ (StreamEnd::NoMemory | StreamEnd::Ended(Ended::Killed(_))))
            if !wrong!(ACountHidesTheEnd) =>
        {
            return Err(PipeEnd::Ended(why));
        }
        End::Ended(why) => PipeEnd::Ended(why),
        End::WouldWait => Errno::EAGAIN.into(),
        End::NobodyReads => Errno::EPIPE.into(),
        End::NoPage => Errno::ENOMEM.into(),
    };
    if bytes > 0 { Ok(bytes) } else { Err(why) }
}

/// The reading end.
pub(crate) struct Reading<S: Sys> {
    id: PipeId,
    end: Reader<S>,
}
impl<S: Sys> Reading<S> {
    pub(crate) fn id(&self) -> PipeId {
        self.id
    }
    pub(crate) fn takes(&self) -> Takes<'_, S> {
        Takes(&self.end)
    }
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        self.end.close(at)
    }
}
/// What an open file does at its reading end, whether or not the pipe has a name.
pub(crate) struct Takes<'a, S: Sys>(&'a Reader<S>);
impl<'a, S: Sys> Takes<'a, S> {
    /// Waits for bytes, and takes all that there are, if there's room for them. 0 is the end. With `None` from `until` it mustn't wait for a
    /// writer, and that is EAGAIN.
    ///
    /// It asks that only once. Linux's reader sleeps on too if `O_NONBLOCK` comes later, also when somebody else has been
    /// faster (`docs/design/SLICE2.md`, 2.5).
    ///
    /// Bare: a count of bytes.
    pub(crate) fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
    ) -> Result<usize, PipeEnd> {
        so_far(self.0.read(at, me, to, Begins::New, until))
    }
    /// For bytes that go into a file.
    pub(crate) fn end(&self) -> &'a Reader<S> {
        self.0
    }
    const POLLED: Polled = Polled {
        there: PollEvent::IN.with(PollEvent::RDNORM),
        gone: PollEvent::HUP,
    };
    pub(crate) fn side(&self) -> Side<S> {
        let (sees, says) = (self.0.sees(), &Self::POLLED);
        Side { sees, says }
    }
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        Self::POLLED.of(self.0.look(at))
    }
    /// Wakes whoever waits once poll(2) finds something of what counts here. `None` if it never does.
    pub(crate) fn watch(
        &self,
        me: &Current<'a, S>,
        counts: PollEvents,
    ) -> Option<Watch<'a, Seen, ObjectL, S>> {
        let counts = what_counts(&Self::POLLED, counts)?;
        Some(
            self.0
                .watch(me, Awaits::new(counts, lookout::Awaits::Something)),
        )
    }
}

/// The writing end.
pub(crate) struct Writing<S: Sys> {
    id: PipeId,
    end: Writer<S>,
}
impl<S: Sys> Writing<S> {
    pub(crate) fn id(&self) -> PipeId {
        self.id
    }
    pub(crate) fn puts(&self) -> Puts<'_, S> {
        Puts(&self.end)
    }
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        self.end.close(at)
    }
}
/// What an open file does at its writing end, whether or not the pipe has a name.
pub(crate) struct Puts<'a, S: Sys>(&'a Writer<S>);
impl<'a, S: Sys> Puts<'a, S> {
    /// Waits until all of it is in the pipe. Up to [`PAGE`] bytes go in as one or not at all, and nobody else's come in
    /// between. With `None` from `until` it mustn't wait for a reader, and if nothing has gone in, that is EAGAIN.
    ///
    /// Whenever some of it has gone in, it asks that again. So `O_NONBLOCK` ends a write that sleeps, but only once somebody has
    /// read a page. Linux's writer does the same (`docs/design/SLICE2.md`, 2.5).
    ///
    /// The answer is `None` if the write isn't over yet, and should go on after a [`breathe`](Cx::breathe).
    ///
    /// It calls `nobody_reads` when nobody does, also if something has gone in.
    ///
    /// Bare: counts of bytes. `done` is how many have gone in, in all calls for this write.
    pub(crate) fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        (done, goes): (&mut usize, Goes),
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
        nobody_reads: impl Fn(&mut At<'_, H>),
    ) -> Result<Option<usize>, PipeEnd> {
        let begins = if *done == 0 || wrong!(ABreathGoesPast) {
            Begins::New
        } else if wrong!(WhoGoesOnIsDeaf) {
            Begins::GoesOn(Until::default())
        } else {
            Begins::GoesOn(signal::until_a_signal())
        };
        let Moved { bytes, end } = self.0.write_as(at, me, from, (begins, goes), until);
        *done = done.saturating_add(bytes);
        match end {
            End::Pause => return Ok(None),
            End::NobodyReads if bytes == 0 || !wrong!(ACountHidesABrokenPipe) => nobody_reads(at),
            End::NobodyReads
            | End::NobodyWrites
            | End::Done
            | End::WouldWait
            | End::NoPage
            | End::Ended(_) => {}
        }
        so_far(Moved { bytes: *done, end }).map(Some)
    }
    /// For bytes that come from a file.
    pub(crate) fn end(&self) -> &'a Writer<S> {
        self.0
    }
    const POLLED: Polled = Polled {
        there: PollEvent::OUT.with(PollEvent::WRNORM),
        gone: PollEvent::ERR,
    };
    pub(crate) fn side(&self) -> Side<S> {
        let (sees, says) = (self.0.sees(), &Self::POLLED);
        Side { sees, says }
    }
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        Self::POLLED.of(self.0.look(at))
    }
    /// As for a [reading end](Takes::watch).
    pub(crate) fn watch(
        &self,
        me: &Current<'a, S>,
        counts: PollEvents,
    ) -> Option<Watch<'a, Seen, ObjectL, S>> {
        let counts = what_counts(&Self::POLLED, counts)?;
        Some(
            self.0
                .watch(me, Awaits::new(counts, lookout::Awaits::Something)),
        )
    }
}

/// An open file of a pipe with a name: fifo(7). [`fifo`](crate::fifo) says when its pipe is there.
pub(crate) struct Named<S: Sys> {
    place: node::Place<S>,
    opened: Opened<S>,
    /// As long as this is here, the file keeps its record, and that keeps the pipe.
    _file: Node<S>,
}
impl<S: Sys> Named<S> {
    pub(crate) fn new(place: node::Place<S>, opened: Opened<S>, file: Node<S>) -> Self {
        Named {
            place,
            opened,
            _file: file,
        }
    }
    pub(crate) fn place(&self) -> &node::Place<S> {
        &self.place
    }
    /// `None` if it only writes.
    pub(crate) fn takes(&self) -> Option<Takes<'_, S>> {
        match self.opened.ends() {
            Ends::Reads(end) | Ends::Both(end, _) => Some(Takes(end)),
            Ends::Writes(_) => None,
        }
    }
    /// `None` if it only reads.
    pub(crate) fn puts(&self) -> Option<Puts<'_, S>> {
        match self.opened.ends() {
            Ends::Writes(end) | Ends::Both(_, end) => Some(Puts(end)),
            Ends::Reads(_) => None,
        }
    }
    /// What poll(2) finds. With both ends it's what each of them sees.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        let to_take = self.takes().map(|end| end.look(at));
        let to_put = self.puts().map(|end| end.look(at));
        match (to_take, to_put) {
            (Some(one), Some(other)) if !wrong!(OnlyOneEndIsPolled) => one.or(other),
            (Some(one), _) | (None, Some(one)) => one,
            (None, None) => PollEvents::NONE,
        }
    }
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        self.opened.close(at)
    }
}

#[derive(Clone, Default)]
pub(crate) struct OfProcess {}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

/// `F_GETPIPE_SZ` in fcntl(2). Both ends say the same.
pub(crate) fn size<S: Sys>(cx: &mut Cx<'_, S>, file: &OpenFile<S>) -> Result<PipeSize, Early> {
    let room = pipe_of(file)?.room(&mut cx.at, &cx.me);
    let room = room.map_err(|why| NotYet::from(why).without_a_signal())?;
    Ok(must(
        PipeSize::of(room),
        "a program's pipe has room for as many pages as a size says",
    ))
}
/// `FIONREAD` in ioctl(2): how many bytes are in it. Both ends say the same.
pub(crate) fn ready<S: Sys>(
    cx: &mut Cx<'_, S>,
    file: &OpenFile<S>,
) -> Result<ControlNumber, Early> {
    let bytes = pipe_of(file)?.bytes(&mut cx.at, &cx.me);
    let bytes = bytes.map_err(|why| NotYet::from(why).without_a_signal())?;
    // At most 1 MiB.
    Ok(ControlNumber::new(i64::try_from(bytes).unwrap_or(i64::MAX)))
}
/// `F_SETPIPE_SZ`. Linux 7.0 (x86-64) says EBADF before it looks at the size, and what is in the pipe counts in whole pages.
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
    let room = pipe.set_room(&mut cx.at, &cx.me, Pages(size.pages()));
    room.map(|()| size).map_err(|why| {
        let why = match why {
            NoRoom::Busy => Errno::EBUSY.into(),
            NoRoom::NoMemory => Errno::ENOMEM.into(),
            NoRoom::Ended(why) => PipeEnd::Ended(why.into()),
        };
        why.early(cx, me).without_a_signal()
    })
}
fn pipe_of<S: Sys>(file: &OpenFile<S>) -> Result<&pipe::Pipe<S>, Early> {
    match file.what() {
        What::Reading(reading) => Ok(reading.end.pipe()),
        What::Writing(writing) => Ok(writing.end.pipe()),
        What::Named(named) => match named.opened.ends() {
            Ends::Reads(end) | Ends::Both(end, _) => Ok(end.pipe()),
            Ends::Writes(end) => Ok(end.pipe()),
        },
        What::Device(..)
        | What::File(..)
        | What::Folder(..)
        | What::Place(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Socket(_)
        | What::Signals(_) => Err(Errno::EBADF.into()),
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
    let closes = CloseOnExec(flags.has(OpenFlag::CLOEXEC));
    let both = FileFlags {
        nonblocking: flags.has(OpenFlag::NONBLOCK) && !wrong!(PipeForgetsItsFlags),
        direct: flags.has(OpenFlag::DIRECT),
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
                let mut both = if forgets { FileFlags::default() } else { both };
                // Only who writes makes packets, and only that end says so.
                if matches!(access, Access::Read) && !wrong!(BothEndsSayPackets) {
                    both.direct = false
                }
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
mod tests;
