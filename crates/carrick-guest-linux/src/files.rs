//! Descriptors, and what a program does with an open file. `write` has a file of its own, and [`Files`] is the table.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    Arg, CpuOf, Dup3Fds, LengthOf, LinuxRegs, PieceList, PlaceOrNull, PollList, ReadOrWriteBuffer,
    args::{NotYet, list_of_pieces, tell_what_poll_found},
    arguments,
    descriptors::{Copying, FileFlags, Files, NoChange, Numbers, OpenFile, What},
    linux::{Early, LinuxThread},
    long_list::LongList,
    pieces_of, pipe, read,
    signal::{self, Cut, waits},
    write::{self, split},
};
use carrick_arch::{Arch, PAGE};
use carrick_kernel::{Cx, Found, Stream, StreamEnd};
use carrick_linux_abi::{
    Access, Answer, ByteCount, CloseOnExec, CloseRangeFlags, Control, ControlNumber, Cpu,
    Dup3Flags, Errno, Fd, FdRange, Feature, FileAdvice, FileCommand, Limit, Offset, OpenFlag,
    OpenFlags, Patience, PollEvent, PollEvents, PollFd, ReadyCount, SignalSet, TimeSpec, Umask,
};
use carrick_mem::{Pool, Ref, Sys, TakeError, Transfer, UserRange};
use carrick_sync::{At, Law, Level, Locked, ObjectL, Top};
use carrick_wire::{must, wrong};
use core::{iter, mem::replace};

const STAYS: CloseOnExec = CloseOnExec(false);

pub(crate) struct OfProcess<S: Sys> {
    pub(crate) open: Files<S>,
    mask: Locked<Mask, ObjectL, S>,
}
struct Mask(Umask);
impl Law for Mask {
    /// Any will do.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfProcess<S> {
    /// For a program that the host starts. 0 can only be read, and 1 and 2 can only be written. Each is the null device if nobody
    /// has bytes for it, or wants its bytes.
    pub(crate) fn first(
        at: &mut At<'_, Top>,
        pool: &'static Pool<OpenFile<S>>,
        [input, out, err]: &[Option<Ref<Stream<S>>>; 3],
    ) -> Result<Self, TakeError> {
        let open = Files::new();
        let output = |to: &Option<_>| to.clone().map_or(What::Null(None), What::Output);
        let input = input.clone().filter(|_| !wrong!(NobodyHandsTheInputOver));
        let three = [
            (input.map_or(What::Null(None), What::Input), Access::Read),
            (output(out), Access::Write),
            (output(err), Access::Write),
        ];
        let any = Numbers {
            from: Fd::STDIN,
            below: Limit::INFINITY,
        };
        for (what, access) in three {
            let file = Ref::new(at, pool, OpenFile::new(what, access))?;
            open.open(at, file, any, STAYS)
                .map_err(NoChange::at_the_start)?;
        }
        let mask = Locked::new(Mask(Umask::USUAL));
        Ok(OfProcess { open, mask })
    }
    /// For a child, before its fork is committed: fork(2), umask(2).
    pub(crate) fn copy(&self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Self, Early> {
        let mut copying = signal::wait_until_fatal(cx, me, |cx, fatal| {
            Copying::new(&self.open, &mut cx.at, &cx.me, fatal)
        })??;
        let open = loop {
            if let Some(open) = copying.goes_on(&mut cx.at)? {
                break open;
            }
            if !wrong!(ALongForkNeverBreathes)
                && let Err(why) = signal::breathe(cx, me)
            {
                copying.breaks_off(&mut cx.at);
                return Err(why);
            }
        };
        let mut mask = self.mask.with(&mut cx.at, |now, _| now.0);
        if wrong!(AChildHasTheUsualMask) {
            mask = Umask::USUAL
        }
        let mask = Locked::new(Mask(mask));
        Ok(OfProcess { open, mask })
    }
    /// Only for a mistake.
    pub(crate) fn opens_its_own_input(
        &self,
        at: &mut At<'_, Top>,
        pool: &'static Pool<OpenFile<S>>,
    ) -> Result<(), TakeError> {
        let input = Ref::new(at, pool, OpenFile::new(What::Null(None), Access::Read))?;
        let any = Numbers {
            from: Fd::STDIN,
            below: Limit::INFINITY,
        };
        self.open
            .close(at, Fd::STDIN)
            .or(Err(TakeError::NoMemory))?;
        self.open
            .open(at, input, any, STAYS)
            .map_err(NoChange::at_the_start)?;
        Ok(())
    }
}
#[derive(Clone, Default)]
pub(crate) struct OfThread {}

arguments! {
    pub(crate) struct ReadArgs {
        fd: Fd | EBADF,
        to(at, len): ReadOrWriteBuffer,
    }
}
/// read(2). The descriptor (EBADF) comes before the buffer (EFAULT).
pub(crate) fn read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ReadArgs,
) -> Result<ByteCount, Early> {
    let fd = args.fd.read()?;
    let file = to_read(cx, me, fd)?;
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
    let file = me.process.files.open.get(&mut cx.at, fd)?;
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
        // Its end, before the first byte. So it never looks at the buffer's bytes.
        What::Null(_) => Ok(ByteCount::capped(0)),
        What::Reading(end) => {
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
            #[cfg(carrick_planted)]
            if wrong!(ReadLooksUpFdAgain)
                && let Ok(other) = me.process.files.open.get(&mut cx.at, fd)
                && let What::Reading(other_end) = other.what()
                && other_end.id() != end.id()
            {
                let other_got = waits(cx, me, Cut::Restarts, |cx| {
                    let mut to = Transfer::of_pieces(&cx.space, buffers.clone(), len);
                    other_end
                        .read(&mut cx.at, &cx.me, &mut to, |at| other.waits(at))
                        .map_err(|why| why.early(cx, me))
                });
                return other_got.map(ByteCount::capped);
            }
            got.map(ByteCount::capped)
        }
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
    Ok(me.process.files.open.close(&mut cx.at, fd)?)
}
arguments! {
    pub(crate) struct CloseRangeArgs {
        which(first, last): FdRange,
        flags: CloseRangeFlags | EINVAL,
    }
}
/// close_range(2). Both of its errors are EINVAL, and there is none for a range where nothing is open.
pub(crate) fn close_range<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: CloseRangeArgs,
) -> Result<(), Early> {
    let (which, flags) = (args.which.read()?, args.flags.read()?);
    let open = &me.process.files.open;
    in_stretches(cx, which, |at, which| open.close_range(at, which, flags))
}
/// For `execve`: the new program has none of the descriptors with close-on-exec.
pub(crate) fn close_for_exec<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Early> {
    let open = &me.process.files.open;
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
    Ok(me.process.files.open.dup(&mut cx.at, old, any, STAYS)?)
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
    let open = &me.process.files.open;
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
fn not_a_place<S: Sys>(file: Ref<OpenFile<S>>) -> Result<Ref<OpenFile<S>>, Errno> {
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
    let (file, command, with) = match fcntl_one(
        &mut cx.at,
        &me.process.files.open,
        fd,
        command,
        with,
        |at| me.about().open_files(at).soft,
    )? {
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
        // Whoever has opened it is a 64-bit program. Nobody opens a pipe.
        What::Null(_) | What::File(..) | What::Folder(..) => {
            (file.access(), Some(OpenFlag::LARGEFILE))
        }
        What::Input(_) | What::Output(_) | What::Reading(_) | What::Writing(_) => {
            (file.access(), None)
        }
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
/// (EINVAL), and has nobody to signal. What Linux would keep and we don't have is unwritten.
fn set_flags<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    file: &OpenFile<S>,
    to: OpenFlags<C>,
) -> Result<(), Early> {
    let unwritten = match file.what() {
        What::Null(_) | What::Folder(..) if to.has(OpenFlag::DIRECT) => {
            return Err(Errno::EINVAL.into());
        }
        What::Null(_) => to.has(OpenFlag::NOATIME),
        What::File(..) | What::Folder(..) | What::Place(_) => false,
        // An input or an output is a pipe to the program.
        What::Input(_) | What::Output(_) | What::Reading(_) | What::Writing(_) => {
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
    Another,
}
enum IoctlOne<S: Sys> {
    Done,
    Nonblocking(Ref<OpenFile<S>>),
    Ready(Ref<OpenFile<S>>),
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
        Ok(Control::Another) => Ok(IoctlFile::Another),
        Err(why) => Err(why),
    };
    let file = not_a_place(open.get(at, fd)?)?;
    match what? {
        IoctlFile::Nonblocking => Ok(IoctlOne::Nonblocking(file)),
        IoctlFile::Ready => Ok(IoctlOne::Ready(file)),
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
    match ioctl_one(&mut cx.at, &me.process.files.open, fd, args.what.read())? {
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
                What::Reading(_) | What::Writing(_) => pipe::ready(cx, &file)?,
                What::Null(_) | What::Folder(..) | What::Place(_) => {
                    return Err(Errno::ENOTTY.into());
                }
                What::Input(from) => count_of(from.count_bytes(&mut cx.at)),
                // How much of its output nobody has taken yet.
                What::Output(_) => return Err(Early::Unwritten),
            };
            args.with.read().place::<ControlNumber>().put(cx, ready)?
        }
    }
    Ok(())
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
    let file = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    match file.what() {
        What::Null(_) | What::File(..) | What::Folder(..) => {}
        What::Place(_) => return Err(Errno::EBADF.into()),
        What::Input(_) | What::Output(_) | What::Reading(_) | What::Writing(_) => {
            return Err(Errno::ESPIPE.into());
        }
    }
    if !wrong!(AnyLengthWillDo) {
        args.len.read().as_a_place().ok_or(Errno::EINVAL)?;
    }
    let _: FileAdvice = args.advice.read()?;
    Ok(())
}
arguments! {
    pub(crate) struct PollArgs {
        list(at, count): PollList,
        time: Patience,
    }
}
/// poll(2). `Arg::polled` is where the list is. It goes by the process's `RLIMIT_NOFILE`, and too many (EINVAL) come before
/// a bad address (EFAULT).
pub(crate) fn poll<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PollArgs,
) -> Result<ReadyCount, Early> {
    look(cx, me, args.list.read(), args.time.read(), None)
}
arguments! {
    pub(crate) struct PpollArgs {
        list(at, count): PollList,
        time: PlaceOrNull<TimeSpec>,
        mask: PlaceOrNull<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// ppoll(2), like `poll`. Its fifth argument is one that only the kernel knows: poll(2), "C library/kernel differences".
///
/// Linux's order: the time (EFAULT, then EINVAL), how long the mask is (EINVAL), the mask (EFAULT), and then the list as in
/// `poll`. Without a mask nobody looks at its length.
///
/// If the time wasn't zero, Linux writes the rest back once it has looked at the list — even if that failed with EINVAL or
/// EFAULT, and ignoring EFAULT on the write-back itself. A time of zero is never written back.
pub(crate) fn ppoll<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PpollArgs,
) -> Result<ReadyCount, Early> {
    let (mut patience, mut rest) = (Patience::Forever, None);
    if let Some(time) = args.time.read() {
        let (time, back) = time.get_to_change(cx)?;
        patience = time.duration().ok_or(Errno::EINVAL)?.into();
        if patience != Patience::None || wrong!(ALookWritesItsTime) {
            rest = Some((time, back))
        }
    }
    let mut meanwhile = None;
    if let Some(mask) = args.mask.read() {
        args.mask_len.read()?;
        meanwhile = Some(mask.get(cx)?)
    }
    let found = look(cx, me, args.list.read(), patience, meanwhile);
    let writes = match &found {
        Ok(_) => true,
        Err(Early::Refused(_) | Early::NoMemory(_)) => !wrong!(AnErrorKeepsTheTime),
        Err(Early::Dying | Early::Unwritten | Early::Again | Early::Moved) => false,
    };
    if writes && let Some((time, back)) = rest {
        match back.put(cx, time) {
            Ok(()) | Err(crate::args::NotCopied::Fault) => {}
            Err(why) => return Err(why.into()),
        }
    }
    found
}
/// Whether each of them is ready now. If none is, the thread sleeps until the only one is, without a time limit: [`sleeps`]. Nobody has
/// written yet how to wait for several, or for a time.
///
/// `meanwhile` is what the thread holds back for as long as it sleeps.
fn look<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: PollList,
    patience: Patience,
    meanwhile: Option<SignalSet>,
) -> Result<ReadyCount, Early> {
    let range = asked.within(me.about().open_files(&mut cx.at))?;
    let mut all = LongList::<PollFd, S>::copy(cx, range)?;
    let for_ever = patience == Patience::Forever || wrong!(ATimeLimitIsForEver);
    let may_sleep = for_ever && all.only_one().is_some();
    let (mut ready, mut only) = (0u32, None);
    all.each_page(cx, |cx, page, _| {
        for one in page.iter_mut() {
            one.revents = PollEvents::NONE;
            // A program leaves one out with a negative number.
            if let Some(fd) = one.fd.fd() {
                one.revents = match me.process.files.open.get(&mut cx.at, fd) {
                    Ok(file) => {
                        // These come whether or not anybody has asked.
                        let wanted = one.events.with(PollEvent::ERR).with(PollEvent::HUP);
                        let wanted = wanted.with(PollEvent::NVAL);
                        let found = file.found(&mut cx.at).only(wanted);
                        if may_sleep {
                            only = Some((file, wanted))
                        }
                        found
                    }
                    Err(_) => PollEvent::NVAL.into(),
                }
            }
            if one.revents != PollEvents::NONE {
                ready = ready.saturating_add(1)
            }
        }
        Ok(())
    })?;
    let mut cut = None;
    if ready == 0 && patience != Patience::None && !wrong!(PollNeverWaits) {
        let (file, wanted) = only.ok_or(Early::Unwritten)?;
        match sleeps(cx, me, &file, wanted, meanwhile) {
            Ok(found) => {
                must(all.only_one(), "it was the only one").revents = found;
                ready = 1
            }
            // A handler has ended the sleep. The list says all the same that nothing was found.
            Err(Early::Refused(why)) if !wrong!(ACutPollTellsNothing) => cut = Some(why),
            Err(why) => return Err(why),
        }
    }
    all.each_page(cx, |cx, page, part| tell_what_poll_found(cx, part, page))?;
    match cut {
        Some(why) => Err(why.into()),
        None => Ok(ReadyCount(ready)),
    }
}
/// Until poll(2) finds something of `wanted` in this file. `file` stays open meanwhile, whoever closes its descriptor. A handler ends the
/// sleep with EINTR, whatever its flags say.
///
/// The thread holds back `meanwhile` for as long as it sleeps, if there is such a set. So a shell that holds back every signal hears them
/// here, and nowhere else.
fn sleeps<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    wanted: PollEvents,
    meanwhile: Option<SignalSet>,
) -> Result<PollEvents, Early> {
    if wrong!(APollMindsItsFlag) && file.waits(&mut cx.at).is_none() {
        return Ok(PollEvents::NONE);
    }
    if let Some(these) = meanwhile
        && !wrong!(APollForgetsItsMask)
    {
        let thread = cx.thread();
        me.signals().suspends(&mut cx.at, these, thread)?;
    }
    let cut = if wrong!(APollIsMadeAgain) {
        Cut::Restarts
    } else {
        Cut::Interrupted
    };
    let found = signal::waits(cx, me, cut, |cx| {
        file.polls(cx, wanted, signal::until_a_signal())
    });
    if meanwhile.is_some() {
        let thread = cx.thread();
        me.signals().wakes(&mut cx.at, thread)
    }
    Ok(found?.only(wanted))
}
arguments! {
    pub(crate) struct UmaskArgs { mask: Umask }
}
/// umask(2). It answers the mask from before.
pub(crate) fn umask<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UmaskArgs,
) -> Result<Umask, Early> {
    let new = args.mask.read();
    let mask = &me.process.files.mask;
    Ok(mask.with(&mut cx.at, |now, _| replace(&mut now.0, new)))
}

/// `ppoll`'s own declaration has room for what it does with the time. This only has to build. Its name begins with `_`
/// because then the compiler still counts the arguments as unread, which they are.
#[cfg(test)]
mod the_time_goes_back {
    use super::{Cx, Early, PpollArgs, Sys};

    fn _ppoll<S: Sys>(cx: &mut Cx<'_, S>, args: PpollArgs) -> Result<(), Early> {
        if let Some(time) = args.time.read() {
            let (left, back) = time.get_to_change(cx)?;
            let _ = back.put(cx, left);
        }
        Ok(())
    }
}

/// select(2). SLICE5.md, 5.6, writes it.
pub(crate) fn select<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// pselect6(2). SLICE5.md, 5.6, writes it.
pub(crate) fn pselect6<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
#[cfg(test)]
mod tests;
