//! Bytes into a file, and how long it is: write(2), writev(2) and pwrite(2) of a file, truncate(2), ftruncate(2), fsync(2).
//!
//! **Whatever one call writes goes to the tree in one piece,** however long it is, so what somebody else writes at the end never comes in between. A write
//! without a place of its own has the open file's position meanwhile. So two of them that share one stand behind each other, and whoever reads next begins
//! behind both.
use crate::{
    PieceList, ReadOrWriteBuffer, Text,
    args::{list_of_pieces, not_copied},
    arguments,
    descriptors::{Next, OpenFile, Reads, What},
    devices,
    folders::in_turn,
    linux::{Early, LinuxThread},
    load::Steps,
    names::written_at,
    node::{Node, NodeStays, Place},
    paths::{Last, Wanted, Who, find_there, may, path_of, walk_end},
    pieces_of,
    signal::{self, AtWait},
    write::split,
};
use carrick_files::{
    ChangeEnd, FileEnd, Kind, Refused, SeenCut, SyncLevel, Writable, WriteAt, Written,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    ByteCount, Errno, Fd, Offset, Position, RelativeTo, Resource, Signal, SyncFileRangeFlags,
};
use carrick_mem::{AccessError, NoMemory, Space, Sys, Transfer, UserRange};
use carrick_sync::{Mutex, PositionL};
use carrick_wire::{WallTime, wrong};
use core::iter;

/// Where a call wants its bytes. If the file was opened with `O_APPEND`, all of them go to the end, also those with a place: pwrite(2), "BUGS".
#[derive(Clone, Copy)]
pub(crate) enum Where {
    /// Where the last one has ended.
    Next,
    At(Position),
}
/// Why nothing is in.
pub(crate) enum Unwritten {
    Memory(AccessError),
    Stays(NodeStays),
}
/// How long this process may make a file: `RLIMIT_FSIZE`.
///
/// Bare: a file's length in bytes.
fn longest<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> u64 {
    if wrong!(NoFileIsTooLong) {
        return u64::MAX;
    }
    me.process
        .family
        .member
        .about
        .limit(&mut cx.at, Resource::FileSize)
        .soft
        .0
}
/// Whoever wants a file longer than [that](longest) gets SIGXFSZ, and if it lives on, its call answers EFBIG: setrlimit(2). A file that no number
/// reaches is only EFBIG.
///
/// Bare: a file's length in bytes.
fn too_long<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, longest: u64) -> Early {
    if longest <= Position::LAST && !wrong!(NobodyHearsOfAFileTooLong) {
        signal::Writer::new(cx, me).hears(&mut cx.at, Signal::SIGXFSZ)
    }
    Errno::EFBIG.into()
}
/// Linux's order *(record: `writes_files`)*: whether a file can be so long at all (EINVAL), whether there is anything to write, how long the file may
/// get (EFBIG), and only then the bytes (EFAULT) and the room for them (ENOSPC).
///
/// Bare: counts of bytes: what the program has asked for, and what one call writes of it.
pub(crate) fn bytes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (open, file, next): (&OpenFile<S>, &Place<S>, &Mutex<Next, PositionL, S>),
    to: Where,
    (asked, len): (usize, usize),
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    let appends = open.flags(&mut cx.at).append && !wrong!(AnAppendGoesToItsPlace);
    let (longest, kernel) = (longest(cx, me), cx.kernel());
    let now = || kernel.now().wall;
    let how: How<'_> = (longest, &now);
    let to_place = |place: Position| {
        place.behind(asked as u64).ok_or(Errno::EINVAL)?;
        Ok::<_, Errno>(if appends {
            WriteAt::End
        } else {
            WriteAt::Place(place.get())
        })
    };
    let done = match to {
        #[cfg(carrick_planted)]
        Where::Next if wrong!(TwoWriteAtOnePlace) => {
            let here = in_turn(cx, me, next, |next, _| next.at())?;
            let to = to_place(here)?;
            let done = without_a_turn(cx, me, file, to, how, (len, &buffers));
            if let Ok((Written { end, .. }, _)) = done {
                let end = Position::new(end).unwrap_or(here);
                in_turn(cx, me, next, |next, _| next.set(end))?;
            }
            done
        }
        Where::Next => in_its_turn(cx, me, (file, next), &to_place, how, (len, &buffers))?,
        Where::At(place) => {
            let to = to_place(place)?;
            let done = without_a_turn(cx, me, file, to, how, (len, &buffers));
            if let Ok((Written { end, .. }, _)) = done
                && wrong!(PwriteMovesThePosition)
            {
                let end = Position::new(end).unwrap_or(place);
                in_turn(cx, me, next, |next, _| next.set(end))?;
            }
            done
        }
    };
    match done {
        // A hole in the program's memory: what came before it is in.
        Ok((Written { count, .. }, None)) => Ok(ByteCount::capped(count)),
        // But a page that has no memory ends the program.
        Ok((_, Some(NoMemory))) => Err(not_copied(cx, AccessError::NoMemory).into()),
        Err(Unwritten::Memory(why)) => Err(not_copied(cx, why).into()),
        Err(Unwritten::Stays(NodeStays::Because(ChangeEnd::TooLarge))) => {
            Err(too_long(cx, me, longest))
        }
        Err(Unwritten::Stays(why)) => Err(why.into_early(None)),
    }
}
/// How many bytes a file may get, and what time it is then.
type How<'a> = (u64, &'a dyn Fn() -> WallTime);
type Done = Result<(Written, Option<NoMemory>), Unwritten>;
/// It has the position for as long as it writes, and then sets it behind what it has written.
///
/// Bare: a count of bytes.
#[inline(never)]
fn in_its_turn<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, next): (&Place<S>, &Mutex<Next, PositionL, S>),
    to_place: &dyn Fn(Position) -> Result<WriteAt, Errno>,
    how: How<'_>,
    bytes: (usize, &(impl Iterator<Item = UserRange> + Clone)),
) -> Result<Done, Early> {
    Ok(in_turn(cx, me, next, |next, mut turn| {
        let to = to_place(next.at())?;
        let space = turn.space();
        let done = once(&mut turn, me, (file, space), to, how, bytes);
        if let Ok((Written { end, count: 1.. }, _)) = done
            && !wrong!(AWriteStaysWhereItWas)
        {
            // A write of nothing at the end leaves it where it was. And the tree writes nothing behind the last place.
            next.set(Position::new(end).unwrap_or(next.at()));
        }
        Ok::<_, Errno>(done)
    })??)
}
/// Bare: a count of bytes.
#[inline(never)]
fn without_a_turn<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Place<S>,
    to: WriteAt,
    how: How<'_>,
    bytes: (usize, &(impl Iterator<Item = UserRange> + Clone)),
) -> Done {
    let (process, thread, space) = (cx.process(), cx.thread(), &*cx.space);
    let mut at = (&mut cx.at, &cx.me, &**process, &**thread);
    once(&mut at, me, (file, space), to, how, bytes)
}
/// It has a frame of its own, because what it needs for the tree is much.
///
/// Bare: a file's length in bytes, and a count of bytes.
#[inline(never)]
fn once<S: Sys, W: AtWait<S>>(
    at: &mut W,
    me: &LinuxThread<S>,
    (file, space): (&Place<S>, &Space<S>),
    to: WriteAt,
    (longest, now): How<'_>,
    (len, buffers): (usize, &(impl Iterator<Item = UserRange> + Clone)),
) -> Done {
    let times = &|| written_at(now());
    // If nothing has come of it, the next try has all the bytes again.
    file.node().write(at, me, (to, longest, times), &mut || {
        Transfer::of_pieces(space, buffers.clone(), len)
    })
}

arguments! {
    pub(crate) struct Pwrite64Args {
        fd: Fd | EBADF,
        data(from, len): ReadOrWriteBuffer,
        to: Offset,
    }
}
/// pwrite(2). It neither asks nor changes where the next `write` begins.
///
/// Linux's order: a place below 0 (EINVAL), the descriptor (EBADF), whether it has places at all (ESPIPE), whether it's open for writing (EBADF), and
/// then as in `write`.
///
/// A socket and a named pipe have no places, and neither `ftruncate` nor `fsync` takes one (EINVAL) *(asked once, 6.12)*.
pub(crate) fn pwrite64<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Pwrite64Args,
) -> Result<ByteCount, Early> {
    let to = args.to.read().as_a_place().ok_or(Errno::EINVAL)?;
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    let (file, next) = match open.what() {
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Signals(_)
        | What::Socket(_)
        | What::File(_, Reads::Text(_)) => return Err(Errno::ESPIPE.into()),
        What::Somebody(_) => return Err(Errno::EINVAL.into()),
        What::File(..) | What::Folder(..) | What::Device(..) | What::Place(_)
            if !open.access().writes() =>
        {
            return Err(Errno::EBADF.into());
        }
        What::File(file, Reads::InPlace(next)) => (file, next),
        // It has no places, and takes each of them.
        What::Device(device, _) => {
            let (all, _) = split(args.data.read()?, ByteCount::MAX);
            return devices::write(cx, me, *device, all.len(), iter::once(all));
        }
        // Nobody has asked Linux yet.
        What::Folder(..) | What::Place(_) => return Err(Early::Unwritten),
    };
    let whole = args.data.read()?;
    let (all, _) = split(whole, ByteCount::MAX);
    let lens = (whole.len(), all.len());
    bytes(
        cx,
        me,
        (&open, file, next),
        Where::At(to),
        lens,
        iter::once(all),
    )
}

arguments! {
    pub(crate) struct PwritevArgs {
        fd: Fd | EBADF,
        list(at, count): PieceList,
        to: Offset,
    }
}
/// pwritev(2). Same order as [`pwrite64`], writing a list of pieces without moving the open position.
#[inline(never)]
pub(crate) fn pwritev<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PwritevArgs,
) -> Result<ByteCount, Early> {
    let to = args.to.read().as_a_place().ok_or(Errno::EINVAL)?;
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    match open.what() {
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Signals(_)
        | What::Socket(_)
        | What::Named(_)
        | What::File(_, Reads::Text(_)) => return Err(Errno::ESPIPE.into()),
        What::Somebody(_) => return Err(Errno::EINVAL.into()),
        What::File(..) | What::Folder(..) | What::Device(..) | What::Place(_)
            if !open.access().writes() =>
        {
            return Err(Errno::EBADF.into());
        }
        What::File(_, Reads::InPlace(_)) | What::Device(..) => {}
        What::Folder(..) | What::Place(_) => return Err(Early::Unwritten),
    }
    let at = args.list.read()?;
    let all = list_of_pieces(cx, at)?;
    pwritev_pieces(cx, me, &open, to, &all)
}

/// Separate frame so `pwritev` keeps its stack frame below the bare-metal limit alongside `Pieces`.
#[inline(never)]
fn pwritev_pieces<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    open: &OpenFile<S>,
    to: Position,
    all: &crate::args::Pieces<S>,
) -> Result<ByteCount, Early> {
    let len: usize = pieces_of(all)?.map(UserRange::len).sum();
    to.behind(len as u64).ok_or(Errno::EINVAL)?;
    if len == 0 {
        return Ok(ByteCount::capped(0));
    }
    match open.what() {
        What::Device(device, _) => devices::write(cx, me, *device, len, pieces_of(all)?),
        What::File(file, Reads::InPlace(next)) => bytes(
            cx,
            me,
            (open, file, next),
            Where::At(to),
            (len, len),
            pieces_of(all)?,
        ),
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Counter(_)
        | What::Signals(_)
        | What::Socket(_)
        | What::Named(_)
        | What::File(_, Reads::Text(_))
        | What::Folder(..)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Place(_) => Err(Early::Unwritten),
    }
}

arguments! {
    pub(crate) struct FtruncateArgs { fd: Fd | EBADF, len: Offset }
    pub(crate) struct TruncateArgs { path: Text, len: Offset }
}
/// ftruncate(2). Linux's order *(record: `writes_files`)*: a length below 0 (EINVAL), the descriptor (EBADF), and then whether it's a file that is open
/// for writing. If not, that's EINVAL too.
pub(crate) fn ftruncate<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FtruncateArgs,
) -> Result<(), Early> {
    let len = args.len.read().as_a_place().ok_or(Errno::EINVAL)?;
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    match open.what() {
        What::Place(_) => Err(Errno::EBADF.into()),
        What::File(_, Reads::InPlace(_))
            if !open.access().writes() && !wrong!(WhoeverReadsMayCut) =>
        {
            Err(Errno::EINVAL.into())
        }
        What::File(file, Reads::InPlace(_)) => cut(cx, me, &file.node(), len),
        // Nobody has asked Linux what comes of a file of `/proc`.
        What::File(_, Reads::Text(_)) => Err(Early::Unwritten),
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Signals(_)
        | What::Device(..)
        | What::Folder(..)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Socket(_) => Err(Errno::EINVAL.into()),
    }
}
/// truncate(2). A length below 0 comes before the path, and what is there before whether anybody may write there *(record: `writes_files`)*.
pub(crate) fn truncate<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TruncateArgs,
) -> Result<(), Early> {
    let len = args.len.read().as_a_place().ok_or(Errno::EINVAL)?;
    let path = path_of(cx, args.path.read())?.ok_or(Errno::ENOENT)?;
    let there = find_there(cx, me, RelativeTo::WorkingFolder, &path, Last::Follow)?;
    match there.attr.kind {
        Kind::File => {}
        Kind::Folder => return Err(Errno::EISDIR.into()),
        Kind::Link | Kind::Special => return Err(Errno::EINVAL.into()),
    }
    let mounts = me.process.paths.mounts(&mut cx.at);
    if mounts.writable(&there.place) == Writable::No {
        return Err(Errno::EROFS.into());
    }
    if !there.place.can().makes.files {
        return Err(Early::Unwritten);
    }
    // Whoever adds other users finds this by `Who::Root`.
    let wants = Wanted {
        read: false,
        write: true,
        run: false,
    };
    may(Who::Root, &there.attr, wants)?;
    is_cut_by_a_writer(cx, me, &there.place, len)
}
/// First it's kept, so that all the rest is about one file. Then it's written for as long as the cut takes. Linux says that somebody runs it before it looks
/// at the limit *(asked once, 6.12)*.
#[inline(never)]
fn is_cut_by_a_writer<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &Place<S>,
    len: Position,
) -> Result<(), Early> {
    let kept = kept(cx, me, place)?;
    let notes = &me.process.linux.at_files.notes;
    let writes = kept.is_written(&mut Steps::new(cx, me), notes);
    let writes = match writes.map_err(|why| walk_end(cx, me, why)) {
        Err(_) if wrong!(ATruncateAsksNobody) => None,
        writes => writes?,
    };
    cut(cx, me, &kept, len)?;
    drop(writes);
    Ok(())
}
/// A file that a walk has just found. If it can't be had any more, it's as if its name had gone a moment before: ENOENT.
fn kept<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &Place<S>,
) -> Result<Node<S>, Early> {
    place.keeps(cx, me).map_err(|why| {
        if let NodeStays::Because(ChangeEnd::File(FileEnd::Gone)) = why {
            return Errno::ENOENT.into();
        }
        why.into_early(None)
    })
}
/// `O_TRUNC`. Whoever asks for it keeps the file already, and counts as one who writes.
pub(crate) fn is_cut<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &Place<S>,
    len: Position,
) -> Result<(), Early> {
    cut(cx, me, &place.node(), len)
}
/// Also if it stays as long, its times are new *(record: `writes_files`)*.
fn cut<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Node<S>,
    len: Position,
) -> Result<(), Early> {
    let (longest, kernel) = (longest(cx, me), cx.kernel());
    let mut is_too_long = false;
    let done = file.cut(
        cx,
        me,
        (len.get(), &|| written_at(kernel.now().wall)),
        &mut |_, SeenCut { from, to, .. }| {
            // Whatever it was before, shorter is always allowed.
            is_too_long = to > from && to > longest;
            if is_too_long { Err(Refused) } else { Ok(()) }
        },
    );
    match done {
        Err(_) if is_too_long => Err(too_long(cx, me, longest)),
        Err(why) => Err(why.into_early(None)),
        Ok(()) => Ok(()),
    }
}

arguments! {
    pub(crate) struct FsyncArgs { fd: Fd | EBADF }
}
/// fsync(2), and fdatasync(2) with the other level. What has no tree of files behind it is EINVAL *(record: `writes_files`)*.
pub(crate) fn fsync<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FsyncArgs,
    level: SyncLevel,
) -> Result<(), Early> {
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    match open.what() {
        What::Place(_) => Err(Errno::EBADF.into()),
        What::File(file, Reads::InPlace(_)) | What::Folder(file, _) => {
            let done = file.node().sync(cx, me, level);
            done.map_err(|why| why.into_early(None))
        }
        // Nobody has asked Linux what comes of a file of `/proc`.
        What::File(_, Reads::Text(_)) => Err(Early::Unwritten),
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Signals(_)
        | What::Device(..)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Socket(_) => Err(Errno::EINVAL.into()),
    }
}

arguments! {
    pub(crate) struct SyncFileRangeArgs {
        fd: Fd | EBADF,
        from: Offset,
        len: Offset,
        flags: SyncFileRangeFlags | EINVAL,
    }
}
/// sync_file_range(2). Nothing waits to be written anywhere, so after checking the descriptor,
/// flags, range, and kind of file, there is nothing to do *(record: `pieces_at`)*.
pub(crate) fn sync_file_range<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SyncFileRangeArgs,
) -> Result<(), Early> {
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    if matches!(open.what(), What::Place(_)) {
        return Err(Errno::EBADF.into());
    }
    let _flags = args.flags.read()?;
    let from = args.from.read().as_a_place().ok_or(Errno::EINVAL)?;
    let len = args.len.read().as_a_place().ok_or(Errno::EINVAL)?;
    from.behind(len.get()).ok_or(Errno::EINVAL)?;
    match open.what() {
        What::File(..) | What::Folder(..) | What::Somebody(_) => Ok(()),
        What::Device(..)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Signals(_)
        | What::Socket(_)
        | What::Named(_) => Err(Errno::ESPIPE.into()),
        What::Place(_) => Err(Errno::EBADF.into()),
    }
}

#[cfg(test)]
mod tests;
