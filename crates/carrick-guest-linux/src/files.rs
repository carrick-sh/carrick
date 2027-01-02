//! Descriptors, and what a program does with an open file. `write` has a file of its own, and [`Files`] is the table.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, CpuOf, Dup3Fds, LinuxRegs, PieceList, ReadOrWriteBuffer,
    args::{list_of_pieces, not_copied},
    arguments,
    descriptors::{Closing, Copying, FileFlags, Files, NoChange, NoInfo, Numbers, OpenFile, What},
    devices::{self, MemDevice},
    eventfd,
    linux::{Early, LinuxThread},
    pieces_of, pipe, read,
    signal::{self, Cut, waits},
    signalfd,
    table::{Table, Uses},
    timers,
    write::{self, split},
};
use carrick_arch::{Arch, PAGE};
use carrick_kernel::{Cx, Found, Stream, StreamEnd};
use carrick_linux_abi::{
    Access, Answer, ByteCount, CloseOnExec, CloseRangeFlags, Control, ControlNumber, Cpu,
    Dup3Flags, Errno, Fd, FdRange, Feature, FileAdvice, FileCommand, Limit, Offset, OpenFlag,
    OpenFlags,
};
use carrick_mem::{AccessError, Pool, Ref, Sys, TakeError, Transfer, UserRange};
use carrick_sync::{At, Level, Top};
use carrick_wire::wrong;
use core::iter;

const STAYS: CloseOnExec = CloseOnExec(false);

/// The table that it uses. One thread has it from another one of its process, and a child gets a copy, or the same one if its maker asks for that.
pub(crate) struct OfThread<S: Sys> {
    uses: Uses<S>,
}
impl<S: Sys> OfThread<S> {
    /// For a program that the host starts. 0 can only be read, and 1 and 2 can only be written. Each is the null device if nobody
    /// has bytes for it, or wants its bytes.
    pub(crate) fn first(
        at: &mut At<'_, Top>,
        (tables, pool): (&'static Pool<Table<S>>, &'static Pool<OpenFile<S>>),
        [input, out, err]: &[Option<Ref<Stream<S>>>; 3],
    ) -> Result<Self, TakeError> {
        let first = Self::with(at, tables, Files::new())?;
        let output = |to: &Option<_>| {
            to.clone()
                .map_or(What::Device(MemDevice::Null, None), What::Output)
        };
        let input = input.clone().filter(|_| !wrong!(NobodyHandsTheInputOver));
        let input = input.map_or(What::Device(MemDevice::Null, None), What::Input);
        first.opens(at, pool, input, Access::Read)?;
        first.opens(at, pool, output(out), Access::Write)?;
        first.opens(at, pool, output(err), Access::Write)?;
        Ok(first)
    }
    fn with(
        at: &mut At<'_, Top>,
        tables: &'static Pool<Table<S>>,
        open: Files<S>,
    ) -> Result<Self, TakeError> {
        let uses = Uses::new(Ref::new(at, tables, Table::of_one(open))?);
        Ok(OfThread { uses })
    }
    /// The one that it uses now. A call that looks for it again may find the same one, because only the thread itself changes that.
    pub(crate) fn table<H: Level>(&self, at: &mut At<'_, H>) -> Ref<Table<S>> {
        self.uses.now(at)
    }
    /// For a new thread of the same process, or for a child that has the same table. Whoever makes that one [counts](Table::has_one_more) it.
    pub(crate) fn beside(&self, at: &mut At<'_, Top>) -> Self {
        let uses = Uses::new(self.table(at));
        OfThread { uses }
    }
    /// One of the three, by the lowest number that is free. In a function of its own, or `first` would keep room for all three.
    #[inline(never)]
    fn opens(
        &self,
        at: &mut At<'_, Top>,
        pool: &'static Pool<OpenFile<S>>,
        what: What<S>,
        access: Access,
    ) -> Result<(), TakeError> {
        let any = Numbers {
            from: Fd::STDIN,
            below: Limit::INFINITY,
        };
        let file = Ref::new(at, pool, OpenFile::new(what, access))?;
        (self.table(at).open)
            .open(at, file, any, STAYS)
            .map_err(NoChange::at_the_start)?;
        Ok(())
    }
    /// For a child, before its fork is committed: fork(2).
    pub(crate) fn copy(&self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Self, Early> {
        let table = self.table(&mut cx.at);
        let open = copy_of(cx, me, &table.open, signal::breathe)?;
        let tables = &me.process.linux.tables;
        Ok(Self::with(&mut cx.at, tables, open)?)
    }
    /// For a new program, whose process has no other thread any more: execve(2). The old one is gone. So if there is no memory for a copy, the process ends.
    fn of_a_new_program(&self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Early> {
        self.has_its_own(cx, me).map_err(|why| match why {
            Early::Dying => Early::Dying,
            _ => not_copied(cx, AccessError::NoMemory).into(),
        })
    }
    /// From now on nobody but this thread uses its table. If somebody does, in this process or in another one, this one goes on with a copy. Without memory for
    /// that nothing has changed.
    #[inline(never)]
    fn has_its_own(&self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Early> {
        let now = self.table(&mut cx.at);
        if now.is_only_mine(&mut cx.at) {
            return Ok(());
        }
        // Only a kill ends this. A new program has no handlers yet, and a `close_range` goes on all the same.
        let open = copy_of(cx, me, &now.open, |cx, _| Ok(cx.breathe()?))?;
        let own = Ref::new(&mut cx.at, &me.process.linux.tables, Table::of_one(open))?;
        // The others may have gone meanwhile.
        let mut closing = self.uses.goes_over_to(&mut cx.at, own);
        while closing.as_mut().is_some_and(Closing::goes_on) {
            // Whoever is killed here closes the rest all the same.
            let (Ok(()) | Err(_)) = cx.breathe();
        }
        Ok(())
    }
    /// Only for a mistake.
    pub(crate) fn opens_its_own_input(
        &self,
        at: &mut At<'_, Top>,
        pool: &'static Pool<OpenFile<S>>,
    ) -> Result<(), TakeError> {
        let input = Ref::new(
            at,
            pool,
            OpenFile::new(What::Device(MemDevice::Null, None), Access::Read),
        )?;
        let any = Numbers {
            from: Fd::STDIN,
            below: Limit::INFINITY,
        };
        (self.table(at).open)
            .close(at, Fd::STDIN)
            .or(Err(TakeError::NoMemory))?;
        (self.table(at).open)
            .open(at, input, any, STAYS)
            .map_err(NoChange::at_the_start)?;
        Ok(())
    }
}

/// All of `from` as it is at one moment. `breathes` says between two holds of its lock if that has to end.
fn copy_of<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    from: &Files<S>,
    breathes: impl Fn(&mut Cx<'_, S>, &LinuxThread<S>) -> Result<(), Early>,
) -> Result<Files<S>, Early> {
    let mut copying = signal::wait_until_fatal(cx, me, |cx, fatal| {
        Copying::new(from, &mut cx.at, &cx.me, fatal)
    })??;
    loop {
        if let Some(open) = copying.goes_on(&mut cx.at)? {
            return Ok(open);
        }
        if !wrong!(ALongForkNeverBreathes)
            && let Err(why) = breathes(cx, me)
        {
            copying.breaks_off(&mut cx.at);
            return Err(why);
        }
    }
}

arguments! {
    pub(crate) struct ReadArgs {
        fd: Fd | EBADF,
        to(at, len): ReadOrWriteBuffer,
    }
}
/// Whether this file can never be read from (`EINVAL` before checking the buffer or `iovec` list).
fn cannot_read<S: Sys>(file: &OpenFile<S>) -> bool {
    match file.what() {
        What::Set(_) | What::Somebody(_) => true,
        What::Device(..)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Signals(_)
        | What::Socket(_)
        | What::File(..)
        | What::Folder(..)
        | What::Place(_) => false,
    }
}
/// read(2). The descriptor (EBADF) and whether the file can be read from (EINVAL) come before the buffer (EFAULT).
pub(crate) fn read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ReadArgs,
) -> Result<ByteCount, Early> {
    let fd = args.fd.read()?;
    let file = to_read(cx, me, fd)?;
    if !wrong!(ReadChecksAddressBeforeNonReadable) && cannot_read(&file) {
        return Err(Errno::EINVAL.into());
    }
    let whole = args.to.read()?;
    let (all, _) = split(whole, ByteCount::MAX);
    take(
        cx,
        me,
        &file,
        #[cfg(carrick_planted)]
        fd,
        whole.len(),
        all.len(),
        iter::once(all),
    )
}
arguments! {
    pub(crate) struct ReadvArgs { fd: Fd | EBADF, list(at, count): PieceList }
}
/// readv(2). One read that fills one buffer after the other. Its errors are those of `writev`, in the same order. If the
/// buffers have no bytes, it's 0, also for a folder. There `read` of 0 bytes is EISDIR.
#[inline(never)]
pub(crate) fn readv<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ReadvArgs,
) -> Result<ByteCount, Early> {
    let fd = args.fd.read()?;
    let file = to_read(cx, me, fd)?;
    if !wrong!(ReadvReadsListBeforeNonReadableCheck) && cannot_read(&file) {
        return Err(Errno::EINVAL.into());
    }
    let at = args.list.read()?;
    let all = list_of_pieces(cx, at)?;
    let len = pieces_of(&all)?.map(UserRange::len).sum();
    if len == 0 && !wrong!(NoBytesOfAFolder) {
        return Ok(ByteCount::capped(0));
    }
    take(
        cx,
        me,
        &file,
        #[cfg(carrick_planted)]
        fd,
        len,
        len,
        pieces_of(&all)?,
    )
}
/// EBADF if it isn't open for reading.
fn to_read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    fd: Fd,
) -> Result<Ref<OpenFile<S>>, Errno> {
    let file = me.files.table(&mut cx.at).open.get(&mut cx.at, fd)?;
    if file.access().reads() {
        Ok(file)
    } else {
        Err(Errno::EBADF)
    }
}
/// What there is now, into one buffer behind the other, and at most `len` bytes. If there's nothing, it waits.
///
/// `asked` is what the program has asked for. That is more if it's more than one call moves, and only a file looks at it.
///
/// Bare: counts of bytes.
fn take<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    #[cfg(carrick_planted)] fd: Fd,
    asked: usize,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    match file.what() {
        What::Device(device, _) => devices::read(cx, me, *device, buffers),
        What::Reading(end) => {
            let got = take_from_a_pipe(cx, me, file, end.takes(), len, buffers.clone());
            #[cfg(carrick_planted)]
            if wrong!(ReadLooksUpFdAgain)
                && let Ok(other) = me.files.table(&mut cx.at).open.get(&mut cx.at, fd)
                && let What::Reading(other_end) = other.what()
                && other_end.id() != end.id()
            {
                return take_from_a_pipe(cx, me, &other, other_end.takes(), len, buffers);
            }
            got
        }
        What::Named(named) => {
            let end = named.takes().ok_or(Errno::EBADF)?;
            take_from_a_pipe(cx, me, file, end, len, buffers)
        }
        What::Counter(counter) => eventfd::read(cx, me, (file, counter), len, buffers),
        What::Timer(bell) => timers::read(cx, me, (file, bell), len, buffers),
        What::Set(_) | What::Somebody(_) => Err(Errno::EINVAL.into()),
        // Bytes come with the next piece (#5840).
        What::Socket(_) => Err(Early::Unwritten),
        What::Signals(watches) => signalfd::read(cx, me, (file, watches), len, buffers),
        What::File(node, next) => read::on(cx, me, (file, node, next), asked, len, buffers),
        What::Folder(_, next) => Err(read::of_a_folder(cx, me, next, asked)),
        What::Input(from) => waits(cx, me, Cut::Restarts, |cx| {
            let mut to = Transfer::of_pieces(&cx.space, buffers.clone(), len);
            let got = match file.waits(&mut cx.at) {
                Some(until) => (from.read(&mut cx.at, &cx.me, &mut to, until)).map(Some),
                None => from.read_at_once(&mut cx.at, &cx.me, &mut to),
            };
            match got {
                Ok(Some(n)) => Ok(ByteCount::capped(n)),
                Ok(None) => Err(Errno::EAGAIN.into()),
                // Whatever the reason is: 0 would be the end, and then half of the input looks like all of it.
                Err(StreamEnd::Host(_)) if !wrong!(ABrokenInputIsAPipe) => Err(Errno::EIO.into()),
                Err(why) => Err(write::early(cx, me, why)),
            }
        }),
        // They are never open for reading.
        What::Output(_) | What::Writing(_) | What::Place(_) => Err(Early::Unwritten),
    }
}
/// Bare: a count of bytes.
fn take_from_a_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    end: pipe::Takes<'_, S>,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    let len = if wrong!(AReadEndsWithAPage) {
        len.min(PAGE)
    } else {
        len
    };
    let got = waits(cx, me, Cut::Restarts, |cx| {
        let mut to = Transfer::of_pieces(&cx.space, buffers.clone(), len);
        let got = end.read(&mut cx.at, &cx.me, &mut to, |at| file.waits(at));
        got.map_err(|why| why.early(cx, me))
    });
    got.map(ByteCount::capped)
}
arguments! {
    pub(crate) struct CloseArgs {
        fd: Fd | EBADF,
    }
}
/// close(2)
pub(crate) fn close<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: CloseArgs,
) -> Result<(), Early> {
    let fd = args.fd.read()?;
    Ok(me.files.table(&mut cx.at).open.close(&mut cx.at, fd)?)
}
arguments! {
    pub(crate) struct CloseRangeArgs {
        which(first, last): FdRange,
        flags: CloseRangeFlags | EINVAL,
    }
}
/// close_range(2). EINVAL for both of its arguments, and ENOMEM if it's to have a table of its own and there is no memory for that. Then nothing is closed. A range
/// where nothing is open is no error.
pub(crate) fn close_range<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: CloseRangeArgs,
) -> Result<(), Early> {
    let (which, flags) = (args.which.read()?, args.flags.read()?);
    if flags.only_for_itself && !wrong!(ACloseRangeNeverUnshares) {
        me.files.has_its_own(cx, me)?
    }
    let table = me.files.table(&mut cx.at);
    let open = &table.open;
    in_stretches(cx, which, |at, which| open.close_range(at, which, flags))
}
/// For `execve`: the new program has none of the descriptors with close-on-exec. They stay open for another process that has had the same table.
pub(crate) fn close_for_exec<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Early> {
    me.files.of_a_new_program(cx, me)?;
    let table = me.files.table(&mut cx.at);
    let open = &table.open;
    in_stretches(cx, Fd::STDIN, |at, first| open.close_for_exec(at, first))
}
/// Whoever is ready has a turn after each stretch, and a kill is heard there. `one` says what is left.
fn in_stretches<S: Sys, T>(
    cx: &mut Cx<'_, S>,
    all: T,
    mut one: impl FnMut(&mut At<'_, Top>, T) -> Option<T>,
) -> Result<(), Early> {
    let mut left = one(&mut cx.at, all);
    while let Some(some) = left {
        let alive = cx.breathe();
        if !wrong!(ClosingIsDeaf) {
            alive.or(Err(Early::Dying))?
        }
        if wrong!(ClosingStopsAtABreath) {
            break;
        }
        left = one(&mut cx.at, some)
    }
    Ok(())
}
arguments! {
    pub(crate) struct DupArgs {
        old: Fd | EBADF,
    }
}
/// dup(2). Linux's order: the old one (EBADF), then whether a number is free (EMFILE).
pub(crate) fn dup<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: DupArgs,
) -> Result<Fd, Early> {
    let (old, any) = (args.old.read()?, from(cx, me, Fd::STDIN));
    Ok(me
        .files
        .table(&mut cx.at)
        .open
        .dup(&mut cx.at, old, any, STAYS)?)
}
arguments! {
    pub(crate) struct Dup2Args {
        old: Fd | EBADF,
        new: Fd | EBADF,
    }
}
/// dup2(2). Unlike in `dup3`, the same descriptor twice is no error if it's open, and EBADF if it isn't.
pub(crate) fn dup2<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Dup2Args,
) -> Result<Fd, Early> {
    let (old, new) = (args.old.read()?, args.new.read()?);
    dup_over(cx, me, old, new, STAYS)
}
arguments! {
    pub(crate) struct Dup3Args {
        fds(old, new): Dup3Fds,
        flags: Dup3Flags | EINVAL,
    }
}
/// dup3(2). Linux's order: the flags (EINVAL), the same descriptor twice (EINVAL), then a bad one (EBADF).
pub(crate) fn dup3<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Dup3Args,
) -> Result<Fd, Early> {
    let (flags, fds) = if wrong!(DescriptorsBeforeTheFlags) {
        let fds = args.fds.read()?;
        (args.flags.read()?, fds)
    } else {
        (args.flags.read()?, args.fds.read()?)
    };
    dup_over(cx, me, fds.old, fds.new, flags.closes())
}
fn dup_over<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    old: Fd,
    new: Fd,
    closes: CloseOnExec,
) -> Result<Fd, Early> {
    let below = me.about().open_files(&mut cx.at).soft;
    let table = me.files.table(&mut cx.at);
    let open = &table.open;
    Ok(open.dup_over(&mut cx.at, old, new, below, closes)?)
}
/// The free numbers from there up.
pub(crate) fn from<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, from: Fd) -> Numbers {
    let below = me.about().open_files(&mut cx.at).soft;
    Numbers { from, below }
}
arguments! {
    pub(crate) struct FcntlArgs {
        fd: Fd | EBADF,
        command: FileCommand | EINVAL,
        with: Arg,
    }
}
/// Commands of `fcntl` that act on the open file after looking up its descriptor once.
enum FcntlFileCommand {
    Flags,
    SetFlags,
    PipeSize,
    SetPipeSize,
    Lock,
    Another,
}
/// What [`fcntl_one`] did: either the table command finished in one hold, or the caller goes on with the open file.
enum FcntlOne<S: Sys> {
    Done(Answer),
    File(Ref<OpenFile<S>>, FcntlFileCommand, Arg),
}
/// `O_PATH` in open(2) refuses operations on the file itself with EBADF.
pub(crate) fn not_a_place<S: Sys>(file: Ref<OpenFile<S>>) -> Result<Ref<OpenFile<S>>, Errno> {
    if let What::Place(_) = file.what() {
        return Err(Errno::EBADF);
    }
    Ok(file)
}
fn fcntl_dup<S: Sys>(
    at: &mut At<'_, Top>,
    open: &Files<S>,
    fd: Fd,
    closes: CloseOnExec,
    with: Arg,
    limit: impl FnOnce(&mut At<'_, Top>) -> Limit,
) -> Result<FcntlOne<S>, Early> {
    let numbers = with.read(Errno::EINVAL).and_then(|from| {
        let numbers = Numbers {
            from,
            below: limit(at),
        };
        // From the limit on there is no number at all, and that isn't the same as none that is free (EMFILE).
        if !numbers.any() && !wrong!(NoSuchNumberIsNoneFree) {
            Err(Errno::EINVAL)
        } else {
            Ok(numbers)
        }
    });
    match numbers {
        Ok(numbers) if !wrong!(FcntlDupLooksUpTwice) => {
            Ok(FcntlOne::Done(open.dup(at, fd, numbers, closes)?.into()))
        }
        Ok(numbers) => {
            let file = open.get(at, fd)?;
            Ok(FcntlOne::Done(open.open(at, file, numbers, closes)?.into()))
        }
        Err(why) => {
            let _ = open.get(at, fd)?;
            Err(why.into())
        }
    }
}
fn fcntl_one<S: Sys>(
    at: &mut At<'_, Top>,
    open: &Files<S>,
    fd: Fd,
    command: Result<FileCommand, Errno>,
    with: Arg,
    limit: impl FnOnce(&mut At<'_, Top>) -> Limit,
) -> Result<FcntlOne<S>, Early> {
    let command = match command {
        Ok(FileCommand::Dup(closes)) => return fcntl_dup(at, open, fd, closes, with, limit),
        Ok(FileCommand::CloseOnExec) => {
            if wrong!(FcntlGetFdLooksUpTwice) {
                let _ = open.get(at, fd)?;
            }
            return Ok(FcntlOne::Done(open.closes_on_exec(at, fd)?.into()));
        }
        Ok(FileCommand::SetCloseOnExec) => {
            if wrong!(FcntlSetFdLooksUpTwice) {
                let _ = open.get(at, fd)?;
            }
            open.set_closes_on_exec(at, fd, with.any())?;
            return Ok(FcntlOne::Done(().into()));
        }
        Ok(FileCommand::Flags) => Ok(FcntlFileCommand::Flags),
        Ok(FileCommand::SetFlags) => Ok(FcntlFileCommand::SetFlags),
        Ok(FileCommand::PipeSize) => Ok(FcntlFileCommand::PipeSize),
        Ok(FileCommand::SetPipeSize) => Ok(FcntlFileCommand::SetPipeSize),
        Ok(FileCommand::Lock) => Ok(FcntlFileCommand::Lock),
        Ok(FileCommand::Another) => Ok(FcntlFileCommand::Another),
        Err(why) => Err(why),
    };
    let file = open.get(at, fd)?;
    if matches!(file.what(), What::Place(_)) && !matches!(command, Ok(FcntlFileCommand::Flags)) {
        return Err(Errno::EBADF.into());
    }
    Ok(FcntlOne::File(file, command?, with))
}
/// fcntl(2). The descriptor (EBADF) comes before the command (EINVAL). What it answers depends on the command: an `Fd`, a
/// `CloseOnExec`, some `OpenFlags`, or nothing.
pub(crate) fn fcntl<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FcntlArgs,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let fd = args.fd.read()?;
    let command = args.command.read();
    let with = args.with.read();
    let table = me.files.table(&mut cx.at);
    let (file, command, with) = match fcntl_one(&mut cx.at, &table.open, fd, command, with, |at| {
        me.about().open_files(at).soft
    })? {
        FcntlOne::Done(answer) => return Ok(answer),
        FcntlOne::File(file, command, with) => (file, command, with),
    };
    Ok(match command {
        FcntlFileCommand::Flags => flags_of::<S>(cx, &file).into(),
        FcntlFileCommand::SetFlags => {
            set_flags(cx, &file, with.any::<OpenFlags<CpuOf<S>>>())?.into()
        }
        FcntlFileCommand::PipeSize => pipe::size(cx, &file)?.into(),
        FcntlFileCommand::SetPipeSize => pipe::set_size(cx, me, &file, with)?.into(),
        // Linux says that of any command that it doesn't know.
        FcntlFileCommand::Lock
            if !me.process.features.has(Feature::FileLocks) && !wrong!(LocksStayReachable) =>
        {
            return Err(Errno::EINVAL.into());
        }
        FcntlFileCommand::Lock | FcntlFileCommand::Another => return Err(Early::Unwritten),
    })
}
/// `F_GETFL`
fn flags_of<S: Sys>(cx: &mut Cx<'_, S>, file: &OpenFile<S>) -> OpenFlags<CpuOf<S>>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (now, kept) = (file.flags(&mut cx.at), file.kept());
    let (access, more) = match file.what() {
        // Whoever has opened it is a 64-bit program. Nobody opens a pipe without a name.
        What::Device(..) | What::File(..) | What::Folder(..) | What::Named(_) => {
            (file.access(), Some(OpenFlag::LARGEFILE))
        }
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Socket(_)
        | What::Signals(_) => (file.access(), None),
        What::Somebody(one) => (file.access(), one.flag()),
        What::Place(_) => (Access::Read, Some(OpenFlag::PATH)),
    };
    let all = [
        (now.append && !wrong!(GetFlForgetsAppend), OpenFlag::APPEND),
        (now.nonblocking, OpenFlag::NONBLOCK),
        (now.direct, OpenFlag::DIRECT),
        (now.no_atime, OpenFlag::NOATIME),
        (kept.folder, OpenFlag::DIRECTORY),
        (kept.no_follow, OpenFlag::NOFOLLOW),
        (kept.data_sync, OpenFlag::DATA_SYNC),
        (kept.file_sync, OpenFlag::FILE_SYNC),
        (kept.signals, OpenFlag::ASYNC),
    ];
    let all = all.into_iter().filter_map(|(is, flag)| is.then_some(flag));
    all.chain(more)
        .fold(OpenFlags::new(access), OpenFlags::with)
}
/// `F_SETFL`. It keeps the access, and forgets what it can't change. The null device can't do without the page cache
/// (EINVAL), and has nobody to signal. Nor can its like. What Linux would keep and we don't have is unwritten.
fn set_flags<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    file: &OpenFile<S>,
    to: OpenFlags<C>,
) -> Result<(), Early> {
    let unwritten = match file.what() {
        What::Device(..) | What::Folder(..) if to.has(OpenFlag::DIRECT) => {
            return Err(Errno::EINVAL.into());
        }
        // These two keep it, and nobody has written yet whom they would signal.
        What::Device(MemDevice::Random | MemDevice::Urandom, _) if to.has(OpenFlag::ASYNC) => true,
        What::Device(..) => to.has(OpenFlag::NOATIME),
        What::File(..) | What::Folder(..) | What::Place(_) => false,
        // An input or an output is a pipe to the program.
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Socket(_)
        | What::Signals(_) => {
            let ours = [OpenFlag::NOATIME, OpenFlag::DIRECT, OpenFlag::ASYNC];
            ours.iter().any(|flag| to.has(*flag))
        }
    };
    if unwritten {
        return Err(Early::Unwritten);
    }
    file.change_flags(&mut cx.at, |flags| {
        *flags = FileFlags {
            append: to.has(OpenFlag::APPEND),
            nonblocking: to.has(OpenFlag::NONBLOCK),
            direct: to.has(OpenFlag::DIRECT),
            no_atime: to.has(OpenFlag::NOATIME),
        }
    });
    Ok(())
}
arguments! {
    pub(crate) struct IoctlArgs {
        fd: Fd | EBADF,
        what: Control | ENOTTY,
        with: Arg,
    }
}
enum IoctlFile {
    Nonblocking,
    Ready,
    SharesBlocks,
    Another,
}
enum IoctlOne<S: Sys> {
    Done,
    Nonblocking(Ref<OpenFile<S>>),
    Ready(Ref<OpenFile<S>>),
    SharesBlocks(Ref<OpenFile<S>>),
}
fn ioctl_one<S: Sys>(
    at: &mut At<'_, Top>,
    open: &Files<S>,
    fd: Fd,
    what: Result<Control, Errno>,
) -> Result<IoctlOne<S>, Early> {
    let what = match what {
        Ok(Control::CloseOnExec(closes)) => {
            if wrong!(IoctlLooksUpTwice) {
                let _ = not_a_place(open.get(at, fd)?)?;
                open.set_closes_on_exec(at, fd, closes)?;
            } else {
                open.set_closes_on_exec_of_file(at, fd, closes)?;
            }
            return Ok(IoctlOne::Done);
        }
        Ok(Control::Nonblocking) => Ok(IoctlFile::Nonblocking),
        Ok(Control::Ready) => Ok(IoctlFile::Ready),
        Ok(Control::SharesBlocks) => Ok(IoctlFile::SharesBlocks),
        Ok(Control::Another) => Ok(IoctlFile::Another),
        Err(why) => Err(why),
    };
    let file = not_a_place(open.get(at, fd)?)?;
    let what = match (what, file.what()) {
        (Err(_), What::Device(device, _)) => Err(device.unknown_control()),
        (what, _) => what,
    };
    match what? {
        IoctlFile::Nonblocking => Ok(IoctlOne::Nonblocking(file)),
        IoctlFile::Ready => Ok(IoctlOne::Ready(file)),
        IoctlFile::SharesBlocks => Ok(IoctlOne::SharesBlocks(file)),
        IoctlFile::Another => Err(Early::Unwritten),
    }
}
/// ioctl(2), for what every file has. The descriptor (EBADF) comes before the question (ENOTTY), and that before where the answer
/// goes (EFAULT). Nothing here is a terminal.
pub(crate) fn ioctl<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: IoctlArgs,
) -> Result<(), Early> {
    let fd = args.fd.read()?;
    let table = me.files.table(&mut cx.at);
    match ioctl_one(&mut cx.at, &table.open, fd, args.what.read())? {
        IoctlOne::Done => {}
        IoctlOne::Nonblocking(file) => {
            let on = args.with.read().place::<ControlNumber>().get(cx)?.is_on();
            file.change_flags(&mut cx.at, |flags| {
                if wrong!(FionbioForgetsTheRest) {
                    *flags = FileFlags::default()
                }
                flags.nonblocking = on
            })
        }
        IoctlOne::Ready(file) => {
            let ready = match file.what() {
                What::File(node, next) => read::left(cx, me, &file, node, next)?,
                What::Reading(_) | What::Writing(_) | What::Named(_) => pipe::ready(cx, &file)?,
                What::Device(device, _) => return Err(device.unknown_control().into()),
                What::Folder(..) | What::Place(_) => {
                    return Err(Errno::ENOTTY.into());
                }
                What::Input(from) => count_of(from.count_bytes(&mut cx.at)),
                // How much of its output nobody has taken yet.
                What::Output(_)
                | What::Counter(_)
                | What::Timer(_)
                | What::Set(_)
                | What::Somebody(_)
                | What::Socket(_)
                | What::Signals(_) => {
                    return Err(Early::Unwritten);
                }
            };
            args.with.read().place::<ControlNumber>().put(cx, ready)?
        }
        IoctlOne::SharesBlocks(to) => {
            let from = open_file_of(cx, me, args.with.read())?;
            let appends = to.flags(&mut cx.at).append;
            return Err(shares_no_blocks(&from, (&to, appends)).into());
        }
    }
    Ok(())
}
fn open_file_of<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    fd: Arg,
) -> Result<Ref<OpenFile<S>>, Errno> {
    not_a_place(me.files.table(&mut cx.at).open.get(&mut cx.at, fd.fd()?)?)
}
/// No tree here has blocks that two files can share. `cp` tries that first, and copies after EOPNOTSUPP. Which other mistakes come before it, Linux
/// 6.12 has said, for each of a file, a folder, the null device and a pipe.
fn shares_no_blocks<S: Sys>(from: &OpenFile<S>, (to, appends): (&OpenFile<S>, bool)) -> Errno {
    let place = |file| match OpenFile::info(file) {
        Err(NoInfo::Of(place)) => Some(place),
        Ok(_) | Err(NoInfo::NobodyKnows) => None,
    };
    let (Some(one), Some(other)) = (place(from), place(to)) else {
        return if place(from).is_some() || place(to).is_some() {
            Errno::EXDEV
        } else {
            Errno::EINVAL
        };
    };
    if one.id().tree != other.id().tree {
        return Errno::EXDEV;
    }
    let either = |is: fn(&What<S>) -> bool| is(from.what()) || is(to.what());
    if either(|what| matches!(what, What::Folder(..))) {
        Errno::EISDIR
    } else if either(|what| matches!(what, What::Device(..))) {
        Errno::EINVAL
    } else if !from.access().reads() || !to.access().writes() || appends {
        Errno::EBADF
    } else {
        Errno::EOPNOTSUPP
    }
}
/// `FIONREAD` of an input: what a `read` would get at once. At the end that is nothing, and so it is if the input has broken. A `read`
/// says which of the two it is.
fn count_of(input: Found) -> ControlNumber {
    let count = match input {
        Found::Bytes { count, .. } if !wrong!(AnInputIsNeverCounted) => count,
        Found::Bytes { .. } | Found::Nothing | Found::Over | Found::Broken(_) => 0,
    };
    ControlNumber::new(count.into())
}
arguments! {
    pub(crate) struct Fadvise64Args {
        fd: Fd | EBADF,
        #[expect(dead_code, reason = "any place will do")]
        from: Offset,
        len: Offset,
        advice: FileAdvice | EINVAL,
    }
}
/// posix_fadvise(2). All of an image is in memory, so there is nothing to do for any advice. Linux's order: the descriptor (EBADF),
/// whether it has places at all (ESPIPE), and then the rest (EINVAL).
pub(crate) fn fadvise64<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Fadvise64Args,
) -> Result<(), Early> {
    let file = me
        .files
        .table(&mut cx.at)
        .open
        .get(&mut cx.at, args.fd.read()?)?;
    match file.what() {
        What::Device(..) | What::File(..) | What::Folder(..) => {}
        What::Place(_) => return Err(Errno::EBADF.into()),
        What::Input(_) | What::Output(_) | What::Reading(_) | What::Writing(_) | What::Named(_) => {
            return Err(Errno::ESPIPE.into());
        }
        What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Socket(_)
        | What::Signals(_) => {
            return Err(Early::Unwritten);
        }
    }
    if !wrong!(AnyLengthWillDo) {
        args.len.read().as_a_place().ok_or(Errno::EINVAL)?;
    }
    let _: FileAdvice = args.advice.read()?;
    Ok(())
}
#[cfg(test)]
mod tests;
