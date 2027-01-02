//! What makes a name or takes one away: mkdir(2), mknod(2), rmdir(2), unlink(2), and the half of open(2) that makes a file.
//!
//! The walk ends one name early, and the tree does the last one in a single step. So of two who make the same name one is told that it's there, and
//! nobody removes something else than what they have looked at.
//!
//! **Where nobody may write, nothing is made and nothing goes:** EROFS. That comes before Linux asks whether the name is there, but for what is
//! [made](made_nowhere).
use crate::{
    Text, arguments,
    linux::{Early, LinuxThread},
    load::Steps,
    node::{NodeStays, Place},
    paths::{
        Free, LastName, Path, There, ToAName, Wants, Who, find_name, may, no_name, path_of,
        walk_end,
    },
};
use carrick_files::{
    Attr, Kind, Made, MayGetAName, Name, New, NewKind, NewNameless, NewTimes, OwnerBytes, Refused,
    Seen, SeenMove, Stamps, Writable,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Device, Errno, FileKind, Gid, KindAndRights, Mode, NewDevice, Owner, RelativeTo, Removes,
    Rights, Uid, Wanted,
};
use carrick_mem::Sys;
use carrick_sync::{At, TreeL};
use carrick_wire::{WallTime, wrong};

/// A look for a tree. Why it says no is kept in `why`, because a tree only hears that it does.
pub(crate) fn looks<'a>(
    why: &'a mut Option<Errno>,
    mut look: impl FnMut(Seen<'_>) -> Result<(), Errno> + 'a,
) -> impl FnMut(&mut At<'_, TreeL>, Seen<'_>) -> Result<(), Refused> + 'a {
    move |_, seen| {
        look(seen).map_err(|no| {
            *why = Some(no);
            Refused
        })
    }
}
/// The same for whoever gives a file another name.
pub(crate) fn looks_at_a_move<'a>(
    why: &'a mut Option<Errno>,
    mut look: impl FnMut(SeenMove<'_>) -> Result<(), Errno> + 'a,
) -> impl FnMut(&mut At<'_, TreeL>, SeenMove<'_>) -> Result<(), Refused> + 'a {
    move |_, seen| {
        look(seen).map_err(|no| {
            *why = Some(no);
            Refused
        })
    }
}
/// To change which names are in a folder.
pub(crate) fn may_change(folder: Option<&Attr>) -> Result<(), Errno> {
    let want = Wanted {
        read: false,
        write: true,
        run: true,
    };
    folder.map_or(Ok(()), |folder| may(Who::Root, folder, want))
}
pub(crate) fn all_at(now: WallTime) -> NewTimes {
    let now = Some(now);
    NewTimes {
        made: now,
        read: now,
        written: now,
        changed: now,
    }
}
/// A folder whose names have changed has been written.
pub(crate) fn written_at(now: WallTime) -> NewTimes {
    NewTimes {
        written: Some(now),
        changed: Some(now),
        ..NewTimes::default()
    }
}
/// Whoever makes a file owns it, and every program here is root's. But in a folder that says so the file belongs to the folder's group, and a folder
/// says so in turn: inode(7).
fn belongs(owner: &mut OwnerBytes, kind: Kind, folder: Option<&Attr>) {
    let Some(folder) = folder.map(|folder| folder.owner.read::<Owner>()) else {
        return;
    };
    if !folder.mode.gives_its_group() || wrong!(AFolderKeepsItsGroup) {
        return;
    }
    let its = owner.read::<Owner>();
    let mode = if kind == Kind::Folder {
        its.mode.and_gives_its_group()
    } else {
        its.mode
    };
    *owner = OwnerBytes::of(&Owner::new(its.is, its.user, folder.group, mode))
}
/// Makes it, or finds what has the name by now. Whoever calls this has asked whether anybody may write there.
#[inline(never)]
pub(crate) fn make<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, name): (&Place<S>, Name<'_>),
    (kind, mode, is): (NewKind<'_>, Mode, Device),
) -> Result<Made<Place<S>>, Early> {
    let now = cx.kernel().now().wall;
    let new = New {
        name,
        kind,
        runnable: matches!(kind, NewKind::File) && mode.lets_somebody_run(),
        owner: OwnerBytes::of(&Owner::new(is, Uid(0), Gid(0), mode)),
        stamps: Stamps {
            folder: written_at(now),
            node: all_at(now),
        },
    };
    let its = match kind {
        NewKind::File => Kind::File,
        NewKind::Folder => Kind::Folder,
        NewKind::Link(_) => Kind::Link,
        NewKind::Special => Kind::Special,
    };
    let mut why = None;
    let made = {
        let look = &mut looks(&mut why, |Seen { folder, new, .. }| {
            let Some(new) = new else { return Ok(()) };
            may_change(folder)?;
            belongs(new.owner, its, folder);
            Ok(())
        });
        folder.make(cx, me, new, look)
    };
    made.map_err(|stays| stays.into_early(why))
}
/// The file that open(2) makes. If somebody else was faster, theirs.
pub(crate) fn make_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    free: &Free<S>,
    rights: Rights,
) -> Result<Made<Place<S>>, Early> {
    let mode = rights.of_a_file(me.process.paths.mask(&mut cx.at));
    let new = (NewKind::File, mode, Device::NONE);
    make(cx, me, (&free.folder, free.name()), new)
}

/// A file without a name, for open(2) with `O_TMPFILE` and for memfd_create(2). This folder has to let somebody make a name in it, and it keeps its times.
#[inline(never)]
pub(crate) fn make_nameless<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: &There<S>,
    (mode, later): (Mode, MayGetAName),
) -> Result<There<S>, Early> {
    let mut owner = OwnerBytes::of(&Owner::new(Device::NONE, Uid(0), Gid(0), mode));
    belongs(&mut owner, Kind::File, Some(&folder.attr));
    let new = NewNameless {
        runnable: mode.lets_somebody_run(),
        owner,
        times: all_at(cx.kernel().now().wall),
        later,
    };
    let mut why = None;
    let made = {
        let look = &mut looks(&mut why, |Seen { folder, .. }| may_change(folder));
        folder.place.make_nameless(cx, me, new, look)
    };
    let place = made.map_err(|stays| stays.into_early(why))?;
    let attr = place.attr(cx, me);
    let attr = attr.map_err(|why| why.into_early(Errno::EIO))?;
    Ok(There { place, attr })
}

arguments! {
    pub(crate) struct MkdirArgs { path: Text, rights: Rights }
    pub(crate) struct MkdiratArgs { folder: RelativeTo, path: Text, rights: Rights }
}
/// mkdir(2). Only x86-64 has it.
pub(crate) fn mkdir<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MkdirArgs,
) -> Result<(), Early> {
    let (path, rights) = (args.path.read(), args.rights.read());
    make_folder(cx, me, RelativeTo::WorkingFolder, path, rights)
}
pub(crate) fn mkdirat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MkdiratArgs,
) -> Result<(), Early> {
    let (path, rights) = (args.path.read(), args.rights.read());
    make_folder(cx, me, args.folder.read(), path, rights)
}
/// A slash behind the name changes nothing. Whatever has the name already, a link to nothing too, is EEXIST.
fn make_folder<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: Text,
    rights: Rights,
) -> Result<(), Early> {
    let path = path_of(cx, path)?.ok_or(Errno::ENOENT)?;
    let ToAName { folder, name, .. } = find_name(cx, me, to, &path)?;
    let name = match name {
        LastName::Name(name) => Name::new(name).map_err(no_name)?,
        LastName::Itself | LastName::Above | LastName::Root => return Err(Errno::EEXIST.into()),
    };
    made_nowhere(cx, me, (&folder, name), Kind::Folder)?;
    let mode = rights.of_a_folder(me.process.paths.mask(&mut cx.at));
    match make(
        cx,
        me,
        (&folder, name),
        (NewKind::Folder, mode, Device::NONE),
    )? {
        Made::New(_) => Ok(()),
        Made::There(_) if wrong!(AFolderThatIsThereIsNew) => Ok(()),
        Made::There(_) => Err(Errno::EEXIST.into()),
    }
}

arguments! {
    pub(crate) struct MknodArgs { path: Text, mode: KindAndRights, device: NewDevice }
    pub(crate) struct MknodatArgs { folder: RelativeTo, path: Text, mode: KindAndRights, device: NewDevice }
}
/// mknod(2). Only x86-64 has it.
pub(crate) fn mknod<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MknodArgs,
) -> Result<(), Early> {
    let new = (args.mode.read(), args.device.read());
    make_any(cx, me, (RelativeTo::WorkingFolder, args.path.read()), new)
}
pub(crate) fn mknodat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MknodatArgs,
) -> Result<(), Early> {
    let new = (args.mode.read(), args.device.read());
    make_any(cx, me, (args.folder.read(), args.path.read()), new)
}
/// A named pipe, a device, a socket's name or a file. Every program here is root's, and in Docker root may make devices.
fn make_any<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (to, path): (RelativeTo, Text),
    (mode, NewDevice(device)): (KindAndRights, NewDevice),
) -> Result<(), Early> {
    let kind = mode.kind()?;
    let path = path_of(cx, path)?.ok_or(Errno::ENOENT)?;
    let (folder, name) = name_of_any(cx, me, (to, &path), kind)?;
    let new = new_one(cx, me, (kind, mode.rights()), device);
    match make(cx, me, (&folder, name), new)? {
        Made::New(_) => Ok(()),
        Made::There(_) => Err(Errno::EEXIST.into()),
    }
}
/// Where it goes, if anything of this kind can be made there.
#[inline(never)]
fn name_of_any<'p, S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (to, path): (RelativeTo, &'p Path<S>),
    kind: FileKind,
) -> Result<(Place<S>, Name<'p>), Early> {
    let ToAName {
        folder,
        name,
        wants,
    } = find_name(cx, me, to, path)?;
    let name = match name {
        LastName::Name(name) => Name::new(name).map_err(no_name)?,
        LastName::Itself | LastName::Above | LastName::Root => return Err(Errno::EEXIST.into()),
    };
    let its = if kind == FileKind::File {
        Kind::File
    } else {
        Kind::Special
    };
    made_nowhere(cx, me, (&folder, name), its)?;
    if wants == Wants::AFolder {
        return Err(only_a_folder(cx, me, (&folder, name)));
    }
    Ok((folder, name))
}
/// Only a folder may have a name with a slash behind it. What anything else hears depends on whether the name is free.
#[inline(never)]
fn only_a_folder<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: (&Place<S>, Name<'_>),
) -> Early {
    match is_there(cx, me, place) {
        Ok(true) => Errno::EEXIST.into(),
        Ok(false) => Errno::ENOENT.into(),
        Err(why) => why,
    }
}
/// What goes to the tree for it. Only a device keeps its number.
fn new_one<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (kind, rights): (FileKind, Rights),
    device: Device,
) -> (NewKind<'static>, Mode, Device) {
    let rights = if wrong!(ANewPipeForgetsTheMask) {
        rights.of(kind)
    } else {
        rights.of_a_new(kind, me.process.paths.mask(&mut cx.at))
    };
    match kind {
        FileKind::Characters | FileKind::Blocks => (NewKind::Special, rights, device),
        FileKind::Pipe if wrong!(APipeHasADevice) => (NewKind::Special, rights, device),
        FileKind::File => (NewKind::File, rights, Device::NONE),
        FileKind::Pipe | FileKind::Socket | FileKind::Folder | FileKind::Link => {
            (NewKind::Special, rights, Device::NONE)
        }
    }
}
/// Where nothing can be made, whoever makes something hears first that the name isn't free. Otherwise it's EROFS, and in `/proc` ENOENT
/// *(asked: Linux 6.12)*. A name on which something is mounted is one of the tree below too, so the tree says itself that it isn't free.
pub(crate) fn made_nowhere<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, name): (&Place<S>, Name<'_>),
    kind: Kind,
) -> Result<(), Early> {
    let mounts = me.process.paths.mounts(&mut cx.at);
    let writable = mounts.writable(folder) == Writable::Yes;
    let can = folder.can().makes;
    let makes = match kind {
        Kind::File => can.files,
        Kind::Folder => can.folders,
        Kind::Link => can.links,
        Kind::Special => can.special,
    };
    if writable && makes {
        return Ok(());
    }
    if is_there(cx, me, (folder, name))? {
        return Err(Errno::EEXIST.into());
    }
    Err(if writable {
        Errno::ENOENT
    } else {
        Errno::EROFS
    }
    .into())
}

arguments! {
    pub(crate) struct RmdirArgs { path: Text }
    pub(crate) struct UnlinkArgs { path: Text }
    pub(crate) struct UnlinkatArgs { folder: RelativeTo, path: Text, what: Removes | EINVAL }
}
/// rmdir(2). Only x86-64 has it.
pub(crate) fn rmdir<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RmdirArgs,
) -> Result<(), Early> {
    let path = args.path.read();
    remove(cx, me, RelativeTo::WorkingFolder, path, Removes::AFolder)
}
/// unlink(2). Only x86-64 has it.
pub(crate) fn unlink<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UnlinkArgs,
) -> Result<(), Early> {
    let path = args.path.read();
    remove(cx, me, RelativeTo::WorkingFolder, path, Removes::AFile)
}
/// Both of them: unlink(2). Flags that nobody knows come before the path.
pub(crate) fn unlinkat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UnlinkatArgs,
) -> Result<(), Early> {
    let what = args.what.read()?;
    remove(cx, me, args.folder.read(), args.path.read(), what)
}
fn remove<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: Text,
    what: Removes,
) -> Result<(), Early> {
    let path = path_of(cx, path)?.ok_or(Errno::ENOENT)?;
    let ToAName {
        folder,
        name,
        wants,
    } = find_name(cx, me, to, &path)?;
    // What it is when no name leads there, or one that something is mounted on. To `unlink` that is always a folder.
    let never = |as_a_folder| match what {
        Removes::AFolder => Early::from(as_a_folder),
        Removes::AFile => Errno::EISDIR.into(),
    };
    let name = match name {
        LastName::Name(name) => name,
        LastName::Itself => return Err(never(Errno::EINVAL)),
        LastName::Above => return Err(never(Errno::ENOTEMPTY)),
        LastName::Root => return Err(never(Errno::EBUSY)),
    };
    let mounts = me.process.paths.mounts(&mut cx.at);
    if mounts.writable(&folder) == Writable::No {
        return Err(Errno::EROFS.into());
    }
    let name = Name::new(name).map_err(no_name)?;
    if mounts.is_mounted_on(&folder, name) && !wrong!(AMountsNameCanGo) {
        return Err(never(Errno::EBUSY));
    }
    let mut why = None;
    match goes(cx, me, (&folder, name), (what, wants), &mut why) {
        Ok(()) => Ok(()),
        // Nothing of `/proc` can go, and what isn't there is ENOENT there too.
        Err(NodeStays::Because(carrick_files::ChangeEnd::ReadOnly)) => {
            Err(if is_there(cx, me, (&folder, name))? {
                Errno::EPERM
            } else {
                Errno::ENOENT
            }
            .into())
        }
        Err(stays) => Err(stays.into_early(why)),
    }
}
/// The tree takes the name away, if the look finds nothing against it.
#[inline(never)]
fn goes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, name): (&Place<S>, Name<'_>),
    (what, wants): (Removes, Wants),
    why: &mut Option<Errno>,
) -> Result<(), NodeStays> {
    let now = cx.kernel().now().wall;
    let stamps = Stamps {
        folder: written_at(now),
        node: NewTimes {
            changed: Some(now),
            ..NewTimes::default()
        },
    };
    let look = &mut looks(why, |Seen { folder, node, .. }| {
        may_change(folder)?;
        node.map_or(Ok(()), |node| may_go(node.attr.kind, what, wants))
    });
    folder.remove(cx, me, (name, stamps), look)
}
/// Whether anything has this name for the process, a mount included.
#[inline(never)]
pub(crate) fn is_there<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (folder, name): (&Place<S>, Name<'_>),
) -> Result<bool, Early> {
    let mounts = me.process.paths.mounts(&mut cx.at);
    let there = mounts.lookup_by(&mut Steps::new(cx, me), folder, name);
    Ok(there.map_err(|why| walk_end(cx, me, why.into()))?.is_some())
}
/// Each of the two calls takes only its own kind, and that comes before a folder that isn't empty. A slash behind the name of a file is ENOTDIR.
fn may_go(there: Kind, what: Removes, wants: Wants) -> Result<(), Errno> {
    let is_a_folder = there == Kind::Folder;
    match what {
        Removes::AFile if is_a_folder && !wrong!(AnUnlinkTakesAnything) => Err(Errno::EISDIR),
        Removes::AFile if wants == Wants::AFolder && !is_a_folder => Err(Errno::ENOTDIR),
        Removes::AFolder if !is_a_folder && !wrong!(ARmdirTakesAnything) => Err(Errno::ENOTDIR),
        Removes::AFile | Removes::AFolder => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
