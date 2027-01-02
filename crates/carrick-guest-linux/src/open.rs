//! open(2), and the other calls that only have to know where a path leads: chdir(2), fchdir(2), getcwd(2), readlink(2).
//!
//! Where a mount can't be written, as the root, nothing is made, and whoever wants to write hears EROFS. What can be written is a tree in memory.
use crate::{
    CpuOf, LinuxRegs, RoomForALink, RoomForAPath, Text,
    args::not_copied,
    arguments,
    at_file::Writes,
    descriptors::{Descriptor, FileFlags, Kept, List, Next, OpenFile, Reads, TextState, What},
    devices::MemDevice,
    fifo::{Fifo, OpenEnd, OpensTo},
    files,
    linux::{Early, LinuxThread},
    load::Steps,
    names,
    node::{NodeEnd, NodeStays, Place},
    paths::{
        Devices, Found, Last, Path, There, To, Wanted, Wants, Who, find, find_there, may, path_of,
        place_of, walk_end, way_to, what_is,
    },
    pipe::Named,
    signal::{self, Cut, NotYet},
    write_file,
};
use carrick_arch::Arch;
use carrick_files::{Data, FileEnd, Kind, Made, MayGetAName, NewTimes, Writable};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Access, ByteCount, CloseOnExec, Cpu, Errno, Fd, FileKind, How, Make, OpenFlag, OpenFlags,
    Owner, Position, RelativeTo, Rights,
};
use carrick_mem::{Ref, Sys, Transfer, UserRange};
use carrick_sync::Mutex;
use carrick_wire::{Count, must, wrong};

arguments! {
    pub(crate) struct OpenArgs<C: Cpu> {
        path: Text,
        flags: OpenFlags<C>,
        rights: Rights,
    }
}
/// open(2). Only x86-64 has it.
pub(crate) fn open<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: OpenArgs<CpuOf<S>>,
) -> Result<Fd, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    open_at(
        cx,
        me,
        (RelativeTo::WorkingFolder, args.path.read()),
        (args.flags.read(), args.rights.read()),
    )
}
arguments! {
    pub(crate) struct CreatArgs { path: Text, rights: Rights }
}
/// creat(2): `open` with `O_CREAT`, `O_WRONLY` and `O_TRUNC`. Only x86-64 has it.
pub(crate) fn creat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: CreatArgs,
) -> Result<Fd, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let flags = OpenFlags::new(Access::Write).with(OpenFlag::CREAT);
    open_at(
        cx,
        me,
        (RelativeTo::WorkingFolder, args.path.read()),
        (flags.with(OpenFlag::TRUNC), args.rights.read()),
    )
}
arguments! {
    pub(crate) struct OpenatArgs<C: Cpu> {
        folder: RelativeTo,
        path: Text,
        flags: OpenFlags<C>,
        rights: Rights,
    }
}
pub(crate) fn openat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: OpenatArgs<CpuOf<S>>,
) -> Result<Fd, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    open_at(
        cx,
        me,
        (args.folder.read(), args.path.read()),
        (args.flags.read(), args.rights.read()),
    )
}
/// The flags (EINVAL), the path's own text, whether a number is free (EMFILE), and only then where the path leads. That is Linux
/// 6.12's order. 7.0 looks for the number before the text, and carrick does as 6.12 for now: #4936.
fn open_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, path): (RelativeTo, Text),
    (flags, rights): (OpenFlags<CpuOf<S>>, Rights),
) -> Result<Fd, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let how = How::of(flags).ok_or(Errno::EINVAL)?;
    let numbers = files::from(cx, me, Fd::STDIN);
    let open = &me.process.files.open;
    if wrong!(ANumberComesFirst) {
        let none = open.open_new(
            cx,
            |cx| &mut cx.at,
            numbers,
            |_, [_]| Err::<_, Early>(Errno::ENOENT.into()),
        );
        if matches!(none, Err(Early::Refused(Errno::EMFILE))) {
            return Err(Errno::EMFILE.into());
        }
    }
    let path = path_of(cx, path)?.ok_or(Errno::ENOENT)?;
    let closes = CloseOnExec(flags.has(OpenFlag::CLOEXEC) && !wrong!(OpenatForgetsCloexec));
    let mut number = None;
    let got = open.open_new(
        cx,
        |cx| &mut cx.at,
        numbers,
        |cx, [fd]| {
            number = Some(fd);
            let file = finds_or_makes(cx, me, (folder, &path), how, (flags, rights))?;
            Ok::<_, Early>([Descriptor { file, closes }])
        },
    );
    if got.is_err() && number.is_some() && wrong!(AnOpenKeepsItsNumber) {
        let _kept = open.dup(&mut cx.at, Fd::STDIN, numbers, CloseOnExec(false));
    }
    got?;
    Ok(must(number, "it has a number, or it isn't open"))
}
/// The file that the path leads to, or a new one. The walk and the making have the deepest stack of an open, so nothing of the open file is on it
/// yet: all of that is [`opens`]'s.
#[inline(never)]
fn finds_or_makes<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, path): (RelativeTo, &Path<S>),
    how: How,
    (flags, rights): (OpenFlags<C>, Rights),
) -> Result<Ref<OpenFile<S>>, Early> {
    let its = if matches!(how, How::Nameless { .. }) {
        ItsFile::Nameless(nameless(cx, me, (folder, path), (how, flags), rights)?)
    } else {
        found_or_new(cx, me, (folder, path), how, rights)?
    };
    opens(cx, me, its, how, flags)
}
#[inline(never)]
fn found_or_new<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, path): (RelativeTo, &Path<S>),
    how: How,
    rights: Rights,
) -> Result<ItsFile<S>, Early> {
    let mut found = find(cx, me, folder, path, last(how))?;
    let is_new = makes(cx, me, &mut found, how, rights)?;
    let came = if is_new { Came::New } else { Came::WasThere };
    Ok(ItsFile::AtItsPath(found, came))
}
/// What is left of an open once its file is there. Whoever empties the file and then only reads writes until it's empty, and no longer.
#[inline(never)]
fn opens<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    its: ItsFile<S>,
    how: How,
    flags: OpenFlags<C>,
) -> Result<Ref<OpenFile<S>>, Early> {
    let end = at_the_end_of(&its, how, flags)?;
    if wrong!(TheRecordComesLast)
        && let (End::WasThere(Kind::File), How::File { truncate: true, .. }) = (end, how)
        && let ItsFile::AtItsPath(
            Found {
                to: To::There(there),
                ..
            },
            _,
        ) = &its
    {
        write_file::is_cut(cx, me, &there.place, Position::START)?
    }
    let (mut writes, file) = match end {
        End::Pipe(access) => (None, new_end(cx, me, its, (access, flags))?),
        End::New | End::WasThere(_) => has_its_record(cx, me, (its, end), how, flags)?,
    };
    if wrong!(WhoeverEmptiesStopsCountingFirst) {
        writes = None
    }
    may_write(cx, me, (&file, end), how)?;
    drop(writes);
    Ok(file)
}
/// Whoever only reads from the file counts as a writer beside it, until it's empty.
type ItsRecord<S> = (Option<Writes<S>>, Ref<OpenFile<S>>);
/// An open file is large, and has left the stack before the file's bytes are cut or copied (#6012).
#[inline(never)]
fn has_its_record<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (its, end): (ItsFile<S>, End),
    how: How,
    flags: OpenFlags<C>,
) -> Result<ItsRecord<S>, Early> {
    let mut file = its_file(its, end, how, flags)?;
    let mut writes = is_written(cx, me, &file, how)?;
    if file.access().writes() {
        file.writes_to(writes.take())
    }
    if wrong!(ATextIsMadeAtOpen)
        && let What::File(place, Reads::Text(state)) = file.what()
    {
        let call = cx.current_call();
        crate::folders::in_turn(cx, me, state, |state, mut cx| {
            place
                .fill(&mut cx, me, call, &mut state.shown)
                .map_err(|why| why.into_early(Errno::EINVAL))
        })??;
    }
    let file = file.has_a_place(&mut cx.at, &me.process.linux.files)?;
    Ok((writes, file))
}
/// The file of an open: a new one that no folder has, or what its path leads to by now.
enum ItsFile<S: Sys> {
    Nameless(There<S>),
    AtItsPath(Found<S>, Came),
}
/// Whether open(2) has made the file.
enum Came {
    New,
    WasThere,
}
/// What open(2) finds at the end of its path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// It has just made the file.
    New,
    WasThere(Kind),
    /// A pipe with a name. It's open once somebody has the other end: [`named_pipe`].
    Pipe(Access),
}
/// Nobody may open it if this says no.
#[inline(never)]
fn at_the_end_of<S: Sys, C: Cpu>(
    its: &ItsFile<S>,
    how: How,
    flags: OpenFlags<C>,
) -> Result<End, Early> {
    let ItsFile::AtItsPath(found, Came::WasThere) = its else {
        return Ok(End::New);
    };
    let kind = at_the_end(how, flags, found.kind(), found.wants, found.writable)?;
    let end = match (&found.to, how) {
        (
            To::There(there),
            How::File {
                access, truncate, ..
            },
        ) => {
            // With access 3 it wants both, and gets neither: open(2), "Notes".
            let want = Wanted {
                read: access != Access::Write,
                write: access != Access::Read || truncate,
                run: false,
            };
            may(Who::Root, &there.attr, want)?;
            let mode = there.attr.owner.read::<Owner>().mode;
            if kind == Kind::Special && mode.kind() == Some(FileKind::Pipe) {
                End::Pipe(access)
            } else {
                End::WasThere(kind)
            }
        }
        _ => End::WasThere(kind),
    };
    Ok(end)
}
/// What the walk found has left the stack before the file's bytes are cut (#6012).
#[inline(never)]
fn its_file<S: Sys, C: Cpu>(
    its: ItsFile<S>,
    end: End,
    how: How,
    flags: OpenFlags<C>,
) -> Result<OpenFile<S>, Early> {
    match (its, end) {
        (ItsFile::AtItsPath(found, _), End::WasThere(kind)) => opened((found, kind), how, flags),
        (its, _) => Ok(new_file(its.there()?, how, flags)),
    }
}
impl<S: Sys> ItsFile<S> {
    fn there(self) -> Result<There<S>, Errno> {
        match self {
            ItsFile::Nameless(there) => Ok(there),
            ItsFile::AtItsPath(found, _) => found.there(),
        }
    }
    #[inline(never)]
    fn place(self) -> Result<Place<S>, Errno> {
        Ok(self.there()?.place)
    }
}
/// What the walk found has gone by the time that somebody waits for a pipe's other end, which may be long in coming. And the open file is made after that,
/// because it's large (#6012).
#[inline(never)]
fn new_end<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    its: ItsFile<S>,
    (access, flags): (Access, OpenFlags<C>),
) -> Result<Ref<OpenFile<S>>, Early> {
    let place = its.place()?;
    let named = named_pipe(cx, me, place, (access, flags))?;
    an_open_end(cx, me, named, (access, flags))
}
#[inline(never)]
fn an_open_end<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    named: Named<S>,
    (access, flags): (Access, OpenFlags<C>),
) -> Result<Ref<OpenFile<S>>, Early> {
    let (now, kept) = remembered(flags);
    let file = OpenFile::opened(What::Named(named), access, now, kept);
    Ok(file.has_a_place(&mut cx.at, &me.process.linux.files)?)
}
/// Before anything in it changes, and after all else that can be wrong: nobody runs it.
///
/// A new file is made in one hold and counted in this one. If somebody runs it in between, its maker hears ETXTBSY, and the file stays. That ends once
/// a look at [something new](carrick_files::SeenNew) has a place for a note.
#[inline(never)]
fn is_written<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    how: How,
) -> Result<Option<Writes<S>>, Early> {
    let (access, truncate) = match how {
        How::File {
            access, truncate, ..
        } => (access, truncate),
        How::Nameless { access, .. } if !wrong!(NobodyWritesToANamelessFile) => (access, false),
        How::Nameless { .. } | How::Place { .. } => return Ok(None),
    };
    let What::File(place, _) = file.what() else {
        return Ok(None);
    };
    if !access.writes() && !truncate {
        return Ok(None);
    }
    let writes = place
        .node()
        .is_written(&mut Steps::new(cx, me), &me.process.linux.at_files.notes);
    writes.map_err(|why| walk_end(cx, me, why))
}
/// What becomes of the last name.
fn last(how: How) -> Last {
    let follows = |follow| if follow { Last::Follow } else { Last::Itself };
    match how {
        How::Place { follow, .. } | How::Nameless { follow, .. } => follows(follow),
        How::File { make, follow, .. } => match make {
            Some(Make::IfMissing | Make::New) => Last::Make { follow },
            None => follows(follow),
        },
    }
}
/// Makes a file if there's none, and somebody has asked for one. In between another program may have made it, and then that one is found, or it's EEXIST.
/// It says whether the file is new.
#[inline(never)]
fn makes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    found: &mut Found<S>,
    how: How,
    rights: Rights,
) -> Result<bool, Early> {
    let How::File {
        make: Some(make), ..
    } = how
    else {
        return Ok(false);
    };
    let To::Free(free) = &found.to else {
        return Ok(false);
    };
    if found.writable == Writable::No || !found.makes_files {
        return Ok(false);
    }
    let (place, is_new) = match names::make_file(cx, me, free, rights)? {
        Made::New(place) => (place, true),
        Made::There(_) if matches!(make, Make::New) => return Err(Errno::EEXIST.into()),
        Made::There(place) => (place, false),
    };
    let attr = place.attr(cx, me);
    let attr = attr.map_err(|why| why.into_early(Errno::EIO))?;
    found.to = To::There(There { place, attr });
    Ok(is_new)
}
/// `O_TMPFILE`: a new file that no folder has.
#[inline(never)]
fn nameless<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    path: (RelativeTo, &Path<S>),
    (how, flags): (How, OpenFlags<C>),
    rights: Rights,
) -> Result<There<S>, Early> {
    let never = matches!(how, How::Nameless { never_named, .. } if never_named);
    let later = if never && !wrong!(AnExclusiveFileGetsAName) {
        MayGetAName::No
    } else {
        MayGetAName::Yes
    };
    let folder = folder_for_it(cx, me, path, (how, flags))?;
    let mode = rights.of_a_file(me.process.paths.mask(&mut cx.at));
    names::make_nameless(cx, me, &folder, (mode, later))
}
/// Linux's order: what is there, whether anybody may write there (EROFS), and whether that tree has files without a name (EOPNOTSUPP) *(record:
/// `nameless`)*.
#[inline(never)]
fn folder_for_it<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, path): (RelativeTo, &Path<S>),
    (how, flags): (How, OpenFlags<C>),
) -> Result<There<S>, Early> {
    let found = find(cx, me, folder, path, last(how))?;
    at_the_end(how, flags, found.kind(), found.wants, found.writable)?;
    let there = found.there()?;
    if !there.place.can().makes.nameless {
        return Err(Errno::EOPNOTSUPP.into());
    }
    Ok(there)
}
/// Whatever its rights say, who has made it has it open as they asked. Nobody asks for more than that it's a file.
#[inline(never)]
fn new_file<S: Sys, C: Cpu>(there: There<S>, how: How, flags: OpenFlags<C>) -> OpenFile<S> {
    let access = match how {
        How::File { access, .. } | How::Nameless { access, .. } => access,
        How::Place { .. } => Access::Neither,
    };
    #[cfg(carrick_planted)]
    let kept_attr = there.attr;
    let reads = Reads::InPlace(Mutex::new(Next::beginning()));
    let (now, kept) = remembered(flags);
    let open = OpenFile::opened(What::File(there.place, reads), access, now, kept);
    #[cfg(carrick_planted)]
    let open = open.with_kept_attr(kept_attr);
    open
}
/// **Every descriptor by which a program may write to a file of a tree comes through here,** and so does `O_TRUNC`. A file of an image is copied, and that may find
/// no room, or a kill. So it comes once nothing else can go wrong, also not for want of memory: a refused open changes nothing. What has just been made has
/// nothing that anybody could copy or cut. A file of `/proc` takes `O_TRUNC`, and nothing happens *(asked)*.
#[inline(never)]
fn may_write<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, end): (&OpenFile<S>, End),
    how: How,
) -> Result<(), Early> {
    let (
        What::File(place, _),
        How::File {
            access, truncate, ..
        },
    ) = (file.what(), how)
    else {
        return Ok(());
    };
    if end == End::New || !place.can().makes.files {
        return Ok(());
    }
    let kernel = cx.kernel();
    if truncate && !wrong!(AnEmptyFileStaysAsOld) {
        return write_file::is_cut(cx, me, place, Position::START);
    }
    if !access.writes() || wrong!(AnOpenAsksForNoBytes) {
        return Ok(());
    }
    let changed = || NewTimes {
        changed: Some(kernel.now().wall),
        #[cfg(carrick_planted)]
        written: wrong!(AnOpenSetsTheTimeOfWriting).then(|| kernel.now().wall),
        ..NewTimes::default()
    };
    let done = place.for_writing(cx, me, &changed);
    done.map_err(NodeStays::before_a_copy)
}
/// The file that open(2) opens, once the walk has come to its end.
#[inline(never)]
fn opened<S: Sys, C: Cpu>(
    (found, kind): (Found<S>, Kind),
    how: How,
    flags: OpenFlags<C>,
) -> Result<OpenFile<S>, Early> {
    let devices = found.devices;
    let there = found.there()?;
    #[cfg(carrick_planted)]
    let kept_attr = there.attr;
    let (what, access) = match how {
        How::Place { .. } => (What::Place(there.place), Access::Neither),
        How::File { access, .. } => {
            let what = match kind {
                Kind::File => what_a_file_is(there.place),
                Kind::Folder => What::Folder(there.place, Mutex::new(List::beginning())),
                Kind::Special => special(there, devices, flags)?,
                Kind::Link => return Err(Errno::ELOOP.into()),
            };
            (what, access)
        }
        // `nameless` makes those.
        How::Nameless { .. } => return Err(Early::Unwritten),
    };
    let (now, kept) = remembered(flags);
    let open = OpenFile::opened(what, access, now, kept);
    #[cfg(carrick_planted)]
    let open = open.with_kept_attr(kept_attr);
    Ok(open)
}
#[inline(never)]
fn what_a_file_is<S: Sys>(place: Place<S>) -> What<S> {
    let begin = Next::beginning();
    let reads = if place.data() == Data::AsAText {
        Reads::Text(Mutex::new(TextState {
            shown: carrick_files::Shown::new(),
            pos: begin,
        }))
    } else {
        Reads::InPlace(Mutex::new(begin))
    };
    What::File(place, reads)
}
/// Whether that can be opened, or which mistake comes first. The table is on #4846, and each line of it is what Linux said.
/// The root is only *mounted* for reading, as Docker does it. If the file system itself were, access mode 3 would be EROFS too.
fn at_the_end<C: Cpu>(
    how: How,
    flags: OpenFlags<C>,
    there: Option<Kind>,
    wants: Wants,
    writable: Writable,
) -> Result<Kind, Errno> {
    let or_a_folder = |folder| if folder { Wants::AFolder } else { wants };
    let (access, make, truncate, folder) = match how {
        How::Place { folder, .. } => return what_is(there, or_a_folder(folder)),
        How::File {
            access,
            make,
            truncate,
            folder,
            ..
        } => (access, make, truncate, folder),
        How::Nameless { .. } => (Access::Read, None, false, true),
    };
    let read_only = writable == Writable::No;
    match (make, there) {
        (Some(_), None) => {
            return Err(if read_only {
                Errno::EROFS
            } else {
                Errno::ENOENT
            });
        }
        (Some(Make::New), Some(_)) => return Err(Errno::EEXIST),
        (Some(Make::IfMissing), Some(_)) | (None, _) => {}
    }
    let writes = access.writes() || truncate;
    let kind = what_is(there, or_a_folder(folder))?;
    match kind {
        Kind::Link => Err(Errno::ELOOP),
        Kind::Folder if matches!(how, How::Nameless { .. }) => {
            if read_only {
                Err(Errno::EROFS)
            } else {
                Ok(kind)
            }
        }
        Kind::Folder
            if (make.is_some() || truncate || access != Access::Read)
                && !wrong!(AFolderCanBeWritten) =>
        {
            Err(Errno::EISDIR)
        }
        Kind::Folder if flags.has(OpenFlag::DIRECT) => Err(Errno::EINVAL),
        Kind::File if writes && read_only => Err(Errno::EROFS),
        // What is behind a device or a pipe isn't on the root.
        Kind::File | Kind::Folder | Kind::Special => Ok(kind),
    }
}
/// `/dev/null` in an image is the same as everybody's, and so are its like. Nobody has written another device yet. "No such
/// device" (ENXIO) is what open(2) has for that, but Docker has a few more, so it's counted.
fn special<S: Sys, C: Cpu>(
    There { place, attr }: There<S>,
    devices: Devices,
    flags: OpenFlags<C>,
) -> Result<What<S>, Early> {
    let owner = attr.owner.read::<Owner>();
    match owner.mode.kind() {
        // A name is all that it is. connect(2) leads to who listens there.
        Some(FileKind::Socket) => return Err(Errno::ENXIO.into()),
        Some(FileKind::Characters | FileKind::Blocks) if devices == Devices::Never => {
            return Err(Errno::EACCES.into());
        }
        _ => {}
    }
    let Some(device) = MemDevice::of(&owner) else {
        S::count(Count::UnknownCall);
        return Err(Errno::ENXIO.into());
    };
    // It can't do without the page cache.
    if flags.has(OpenFlag::DIRECT) && !wrong!(ADeviceTakesODirect) {
        return Err(Errno::EINVAL.into());
    }
    Ok(What::Device(device, Some(place)))
}
/// It's in the walk's own order: all that can be wrong comes first, and then it waits for somebody at the other end. Linux says EINVAL for `O_DIRECT` after that (docs/linux.md).
#[inline(never)]
fn named_pipe<S: Sys, C: Cpu>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: Place<S>,
    (access, flags): (Access, OpenFlags<C>),
) -> Result<Named<S>, Early> {
    let to = match access {
        Access::Read => OpensTo::Read,
        Access::Write => OpensTo::Write,
        Access::Both => OpensTo::ReadAndWrite,
        // `open(2)` has access 3 for a device that one only sets up *(record: `pipe_by_path`)*.
        Access::Neither => return Err(Errno::EINVAL.into()),
    };
    // Only `pipe2` and `F_SETFL` make a pipe of packets *(the same record)*.
    if flags.has(OpenFlag::DIRECT) {
        return Err(Errno::EINVAL.into());
    }
    let linux = me.process.linux;
    let pipe = place.node().pipe(&mut Steps::new(cx, me), linux);
    let pipe = pipe.map_err(|why| walk_end(cx, me, why))?;
    // An image without a layer has no place for the pipe. It's as with a device that nobody has written yet.
    let Some((pipe, file)) = pipe else {
        S::count(Count::UnknownCall);
        return Err(Errno::ENXIO.into());
    };
    let by = cx.process().container().tally().clone();
    let new = linux.pipes.with_a_name(&by);
    let may_wait = !flags.has(OpenFlag::NONBLOCK) || wrong!(AnOpenAlwaysWaits);
    let opened = signal::waits(cx, me, Cut::Restarts, |cx| {
        let until = may_wait.then(signal::until_a_signal);
        Ok(Fifo::opens(&pipe, &mut cx.at, &cx.me, to, &new, until)?)
    })?;
    Ok(Named::new(place, opened, file))
}
impl From<OpenEnd> for NotYet {
    fn from(why: OpenEnd) -> NotYet {
        match why {
            OpenEnd::NobodyReads => Errno::ENXIO.into(),
            OpenEnd::Ended(why) => why.into(),
            OpenEnd::Take(why) => Early::from(why).into(),
        }
    }
}
/// What `F_GETFL` will show, beside the access: first what `F_SETFL` can change, and then the rest. Whatever else came with the
/// call, nobody ever hears of again.
fn remembered<C: Cpu>(flags: OpenFlags<C>) -> (FileFlags, Kept) {
    let has = |flag| flags.has(flag);
    let (folder, no_follow) = (has(OpenFlag::DIRECTORY), has(OpenFlag::NOFOLLOW));
    if has(OpenFlag::PATH) {
        let kept = Kept {
            folder,
            no_follow,
            ..Kept::default()
        };
        return (FileFlags::default(), kept);
    }
    let file_sync = has(OpenFlag::FILE_SYNC) && !wrong!(OpenForgetsItsFlags);
    let now = FileFlags {
        append: has(OpenFlag::APPEND),
        nonblocking: has(OpenFlag::NONBLOCK),
        direct: has(OpenFlag::DIRECT),
        no_atime: has(OpenFlag::NOATIME),
    };
    let kept = Kept {
        folder,
        no_follow,
        data_sync: has(OpenFlag::DATA_SYNC) || file_sync,
        file_sync,
        signals: has(OpenFlag::ASYNC),
    };
    (now, kept)
}

arguments! {
    pub(crate) struct ChdirArgs { path: Text }
}
/// chdir(2). After a mistake the process is where it was.
pub(crate) fn chdir<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ChdirArgs,
) -> Result<(), Early> {
    let path = path_of(cx, args.path.read())?.ok_or(Errno::ENOENT)?;
    let there = find_there(cx, me, RelativeTo::WorkingFolder, &path, Last::Follow)?;
    goes_into(cx, me, there)
}
arguments! {
    pub(crate) struct FchdirArgs { fd: Fd | EBADF }
}
/// fchdir(2): the same with a folder that is open, however it was opened. After `O_PATH` too.
pub(crate) fn fchdir<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FchdirArgs,
) -> Result<(), Early> {
    let file = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    if matches!(file.what(), What::Place(_)) && wrong!(APlaceIsNoFolderToGoTo) {
        return Err(Errno::EBADF.into());
    }
    let place = place_of(&file).ok_or(Errno::ENOTDIR)?;
    let attr = place
        .attr(cx, me)
        .map_err(|why| why.into_early(Errno::ENOTDIR))?;
    if !wrong!(FchdirSkipsAliveCheck) {
        place
            .alive(cx, me, carrick_files::Asks::Stands)
            .map_err(|why| why.into_early(Errno::ENOTDIR))?;
    }
    goes_into(cx, me, There { place, attr })
}
/// The process is there from now on, if that is a folder that it may go through.
fn goes_into<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    there: There<S>,
) -> Result<(), Early> {
    if there.attr.kind != Kind::Folder && !wrong!(AProcessCanBeInAFile) {
        return Err(Errno::ENOTDIR.into());
    }
    may(Who::Root, &there.attr, Wanted::RUN)?;
    me.process.paths.goes_to(&mut cx.at, there.place);
    Ok(())
}
arguments! {
    pub(crate) struct GetcwdArgs { to(at, len): RoomForAPath }
}
/// getcwd(2), as the kernel answers it: how long the path is, with its zero. It writes no byte more.
///
/// Linux's order: a way that is too long (ENAMETOOLONG), too little room (ERANGE), and only then a bad address (EFAULT).
pub(crate) fn getcwd<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetcwdArgs,
) -> Result<ByteCount, Early> {
    let location = me.process.paths.now(&mut cx.at);
    let mounts = me.process.paths.mounts(&mut cx.at);
    let way =
        way_to(&mut Steps::new(cx, me), &mounts, location).map_err(|why| walk_end(cx, me, why))?;
    let to = args.to.read().whole(way.len())?;
    put(cx, to, &way)
}
arguments! {
    pub(crate) struct ReadlinkArgs { path: Text, to(at, len): RoomForALink }
}
/// readlink(2). Only x86-64 has it.
pub(crate) fn readlink<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ReadlinkArgs,
) -> Result<ByteCount, Early> {
    let to = args.to.read()?;
    way_of(cx, me, RelativeTo::WorkingFolder, args.path.read(), to)
}
arguments! {
    pub(crate) struct ReadlinkatArgs {
        folder: RelativeTo,
        path: Text,
        to(at, len): RoomForALink,
    }
}
pub(crate) fn readlinkat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ReadlinkatArgs,
) -> Result<ByteCount, Early> {
    let to = args.to.read()?;
    way_of(cx, me, args.folder.read(), args.path.read(), to)
}
/// As much of it as there is room for, without a zero, and without a word if that isn't all. Anything but a link is EINVAL, and
/// that comes before a bad address.
fn way_of<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: RelativeTo,
    path: Text,
    to: RoomForALink,
) -> Result<ByteCount, Early> {
    let link = match path_of(cx, path)? {
        Some(path) => link_at(cx, me, folder, path)?,
        None => itself(cx, me, folder)?,
    };
    let way = link.target(cx, me);
    let way = way.map_err(|why| match why {
        NodeEnd::File(FileEnd::Gone) => Errno::ENOENT.into(),
        other @ (NodeEnd::Early(_)
        | NodeEnd::File(
            FileEnd::Ended(_)
            | FileEnd::NoMemory
            | FileEnd::Damaged
            | FileEnd::OtherKind
            | FileEnd::Perm
            | FileEnd::Denied
            | FileEnd::TooLong,
        )) => other.into_early(Errno::ENOENT),
    })?;
    put(cx, to.first(way.len())?, &way)
}
fn link_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: RelativeTo,
    path: Path<S>,
) -> Result<Place<S>, Early> {
    let there = find(cx, me, folder, &path, Last::Itself)?.there()?;
    if there.attr.kind != Kind::Link {
        return Err(Errno::EINVAL.into());
    }
    Ok(there.place)
}
/// An empty path is the descriptor itself, if that is a link's place: readlink(2). Whatever else it is, that is ENOENT.
fn itself<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: RelativeTo,
) -> Result<Place<S>, Errno> {
    let fd = match folder {
        RelativeTo::WorkingFolder => return Err(Errno::ENOENT),
        RelativeTo::Nothing => return Err(Errno::EBADF),
        RelativeTo::Descriptor(fd) => fd,
    };
    let file = me.process.files.open.get(&mut cx.at, fd)?;
    match file.what() {
        What::Place(place) => Ok(place.clone()),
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
        | What::File(..)
        | What::Folder(..) => Err(Errno::ENOENT),
    }
}
/// The first bytes of `from`, as many as `to` is long.
///
/// Bare: a path, as the program gets it.
fn put<S: Sys>(cx: &mut Cx<'_, S>, to: UserRange, from: &[u8]) -> Result<ByteCount, Early> {
    let some = must(from.get(..to.len()), "at most all of it");
    let mut to = Transfer::new(&cx.space, to);
    let end = to.put_bytes(&mut cx.at, &cx.me, some);
    end.map_err(|why| not_copied(cx, why))?;
    Ok(ByteCount::capped(some.len()))
}

#[cfg(test)]
mod tests;
