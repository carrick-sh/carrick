//! What changes a file's attributes and not what is in it: chmod(2), chown(2), utimensat(2), each with its older forms.
//!
//! Each makes the new ones from those that it finds in the tree's own step. So of a `chmod` and a `chown` at once neither loses what the other one did.
use crate::{
    PlaceOrNull, Text, arguments,
    descriptors::What,
    linux::{Early, LinuxThread},
    node::Place,
    paths::{Last, find_there, path_of, place_of},
};
use carrick_files::{Attr, Change, Kind, NewTimes, OwnerBytes, Refused, Seen, Writable};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    ChangeFlags, Errno, Fd, NewGroup, NewTimesOf, NewUser, Owner, PathFlags, RelativeTo, Rights,
    TwoSeconds, TwoTimeVals, TwoTimes,
};
use carrick_mem::Sys;
use carrick_sync::{At, TreeL};
use carrick_wire::{WallTime, wrong};

/// At the end of a path, or the descriptor itself if the path is empty and may be.
pub(crate) fn at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: Text,
    flags: PathFlags,
) -> Result<Place<S>, Early> {
    let last = if flags.follow {
        Last::Follow
    } else {
        Last::Itself
    };
    match path_of(cx, path)? {
        Some(path) => Ok(find_there(cx, me, to, &path, last)?.place),
        None if flags.may_be_empty => itself(cx, me, to),
        None => Err(Errno::ENOENT.into()),
    }
}
/// `AT_EMPTY_PATH`. It takes what was opened with `O_PATH` too.
fn itself<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
) -> Result<Place<S>, Early> {
    match to {
        RelativeTo::WorkingFolder => Ok(me.process.paths.now(&mut cx.at).folder),
        RelativeTo::Nothing => Err(Errno::EBADF.into()),
        RelativeTo::Descriptor(fd) => {
            let file = me.process.files.open.get(&mut cx.at, fd)?;
            if let What::Device(_, Some(place)) = file.what() {
                return Ok(place.clone());
            }
            place_of(&file).ok_or(Early::Unwritten)
        }
    }
}
/// What has been opened by this descriptor. Only a place in the tree is EBADF. Nobody has written yet what a pipe says to this.
fn opened<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, fd: Fd) -> Result<Place<S>, Early> {
    let file = me.process.files.open.get(&mut cx.at, fd)?;
    if matches!(file.what(), What::Place(_)) && !wrong!(APlaceIsAnOpenFile) {
        return Err(Errno::EBADF.into());
    }
    drop(file);
    itself(cx, me, RelativeTo::Descriptor(fd))
}
/// Where nobody may write, nobody changes anything of a file either: EROFS.
#[inline(never)]
fn change<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &Place<S>,
    mut to: impl FnMut(&Attr, WallTime) -> Result<Change, Errno>,
) -> Result<(), Early> {
    let mounts = me.process.paths.mounts(&mut cx.at);
    if mounts.writable(place) == Writable::No && !wrong!(AReadOnlyFileGetsNewRights) {
        return Err(Errno::EROFS.into());
    }
    let now = cx.kernel().now().wall;
    let mut why = None;
    let done = {
        let look = &mut |_: &mut At<'_, TreeL>, Seen { node, .. }: Seen<'_>| {
            let Some(node) = node else {
                return Ok(Change::default());
            };
            to(node.attr, now).map_err(|no| {
                why = Some(no);
                Refused
            })
        };
        place.change(cx, me, look)
    };
    done.map_err(|stays| stays.into_early(why))
}
/// A program has written to a pipe with a name. Its bytes are in no file, and still the file says when that was *(record: `read_otherwise`)*.
#[inline(never)]
pub(crate) fn was_written<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, place: &Place<S>) {
    let to = |_: &Attr, now| {
        Ok(Change {
            times: NewTimes {
                written: Some(now),
                changed: Some(now),
                ..NewTimes::default()
            },
            ..Change::default()
        })
    };
    match change(cx, me, place, to) {
        Ok(()) => {}
        // The bytes are in the pipe, and that is what the program hears. Where nobody may write, no time moves either.
        Err(_) => {}
    }
}
/// It's changed, and its other times stay.
fn with_owner(owner: &Owner, now: WallTime) -> Change {
    Change {
        runnable: None,
        owner: Some(OwnerBytes::of(owner)),
        times: NewTimes {
            changed: Some(now),
            ..NewTimes::default()
        },
    }
}

arguments! {
    pub(crate) struct ChmodArgs { path: Text, rights: Rights }
    pub(crate) struct FchmodArgs { fd: Fd | EBADF, rights: Rights }
    pub(crate) struct FchmodatArgs { folder: RelativeTo, path: Text, rights: Rights }
    pub(crate) struct Fchmodat2Args {
        folder: RelativeTo,
        path: Text,
        rights: Rights,
        flags: ChangeFlags | EINVAL,
    }
}
/// chmod(2). Only x86-64 has it.
pub(crate) fn chmod<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ChmodArgs,
) -> Result<(), Early> {
    let place = at(
        cx,
        me,
        RelativeTo::WorkingFolder,
        args.path.read(),
        PathFlags::NONE,
    )?;
    gets_rights(cx, me, &place, args.rights.read())
}
pub(crate) fn fchmod<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FchmodArgs,
) -> Result<(), Early> {
    let place = opened(cx, me, args.fd.read()?)?;
    gets_rights(cx, me, &place, args.rights.read())
}
pub(crate) fn fchmodat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FchmodatArgs,
) -> Result<(), Early> {
    let place = at(
        cx,
        me,
        args.folder.read(),
        args.path.read(),
        PathFlags::NONE,
    )?;
    gets_rights(cx, me, &place, args.rights.read())
}
/// The same with flags. They come before the path.
pub(crate) fn fchmodat2<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Fchmodat2Args,
) -> Result<(), Early> {
    let ChangeFlags(flags) = args.flags.read()?;
    let place = at(cx, me, args.folder.read(), args.path.read(), flags)?;
    gets_rights(cx, me, &place, args.rights.read())
}
/// A link has no rights of its own: EOPNOTSUPP.
fn gets_rights<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &Place<S>,
    rights: Rights,
) -> Result<(), Early> {
    change(cx, me, place, |attr, now| {
        if attr.kind == Kind::Link {
            return Err(Errno::EOPNOTSUPP);
        }
        let kind = crate::attributes::kind_of(attr.kind, &attr.owner).ok_or(Errno::EIO)?;
        let its = attr.owner.read::<Owner>();
        let mode = rights.of(kind);
        let owner = Owner::new(its.is, its.user, its.group, mode);
        Ok(Change {
            runnable: (attr.kind == Kind::File).then(|| mode.lets_somebody_run()),
            ..with_owner(&owner, now)
        })
    })
}

arguments! {
    pub(crate) struct ChownArgs { path: Text, user: NewUser, group: NewGroup }
    pub(crate) struct LchownArgs { path: Text, user: NewUser, group: NewGroup }
    pub(crate) struct FchownArgs { fd: Fd | EBADF, user: NewUser, group: NewGroup }
    pub(crate) struct FchownatArgs {
        folder: RelativeTo,
        path: Text,
        user: NewUser,
        group: NewGroup,
        flags: ChangeFlags | EINVAL,
    }
}
/// chown(2). Only x86-64 has it.
pub(crate) fn chown<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ChownArgs,
) -> Result<(), Early> {
    let (path, whose) = (args.path.read(), (args.user.read(), args.group.read()));
    let place = at(cx, me, RelativeTo::WorkingFolder, path, PathFlags::NONE)?;
    gets_owner(cx, me, &place, whose)
}
/// The same for a link itself. Only x86-64 has it.
pub(crate) fn lchown<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: LchownArgs,
) -> Result<(), Early> {
    let (path, whose) = (args.path.read(), (args.user.read(), args.group.read()));
    let flags = PathFlags {
        follow: false,
        ..PathFlags::NONE
    };
    let place = at(cx, me, RelativeTo::WorkingFolder, path, flags)?;
    gets_owner(cx, me, &place, whose)
}
pub(crate) fn fchown<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FchownArgs,
) -> Result<(), Early> {
    let place = opened(cx, me, args.fd.read()?)?;
    gets_owner(cx, me, &place, (args.user.read(), args.group.read()))
}
/// All of them in one. Its flags come before the path.
pub(crate) fn fchownat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FchownatArgs,
) -> Result<(), Early> {
    let ChangeFlags(flags) = args.flags.read()?;
    let place = at(cx, me, args.folder.read(), args.path.read(), flags)?;
    gets_owner(cx, me, &place, (args.user.read(), args.group.read()))
}
/// Every program is root's, so it may give a file to anybody. Also if nothing changes, the file [no longer runs as its
/// owner](carrick_linux_abi::Mode::for_another_owner), and its time moves *(asked)*.
fn gets_owner<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &Place<S>,
    (NewUser(user), NewGroup(group)): (NewUser, NewGroup),
) -> Result<(), Early> {
    change(cx, me, place, |attr, now| {
        let its = attr.owner.read::<Owner>();
        let group = if wrong!(AChownForgetsTheGroup) {
            its.group
        } else {
            group.unwrap_or(its.group)
        };
        let user = user.unwrap_or(its.user);
        let owner = Owner::new(its.is, user, group, its.mode.for_another_owner());
        Ok(with_owner(&owner, now))
    })
}

arguments! {
    pub(crate) struct UtimeArgs { path: Text, times: PlaceOrNull<TwoSeconds> }
    pub(crate) struct UtimesArgs { path: Text, times: PlaceOrNull<TwoTimeVals> }
    pub(crate) struct FutimesatArgs {
        folder: RelativeTo,
        path: Text,
        times: PlaceOrNull<TwoTimeVals>,
    }
    pub(crate) struct UtimensatArgs {
        folder: RelativeTo,
        path: Text,
        times: PlaceOrNull<TwoTimes>,
        flags: ChangeFlags | EINVAL,
    }
}
/// utime(2), with whole seconds. Only x86-64 has it.
pub(crate) fn utime<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UtimeArgs,
) -> Result<(), Early> {
    let times = match args.times.read() {
        Some(times) => times.get(cx)?.new_times(),
        None => NewTimesOf::NOW,
    };
    let path = args.path.read();
    let place = at(cx, me, RelativeTo::WorkingFolder, path, PathFlags::NONE)?;
    gets_times(cx, me, &place, Some(times))
}
/// The same with microseconds: utimes(2). Only x86-64 has it.
pub(crate) fn utimes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UtimesArgs,
) -> Result<(), Early> {
    let times = in_micros(cx, args.times.read())?;
    let path = args.path.read();
    let place = at(cx, me, RelativeTo::WorkingFolder, path, PathFlags::NONE)?;
    gets_times(cx, me, &place, Some(times))
}
/// futimesat(2). Only x86-64 has it.
pub(crate) fn futimesat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FutimesatArgs,
) -> Result<(), Early> {
    let times = in_micros(cx, args.times.read())?;
    let place = at_or_opened(
        cx,
        me,
        (args.folder.read(), args.path.read()),
        PathFlags::NONE,
    )?;
    gets_times(cx, me, &place, Some(times))
}
/// A bad time (EINVAL) comes before the path here.
fn in_micros<S: Sys>(
    cx: &mut Cx<'_, S>,
    times: Option<crate::Place<TwoTimeVals>>,
) -> Result<NewTimesOf, Early> {
    match times {
        Some(times) => Ok(times.get(cx)?.new_times().ok_or(Errno::EINVAL)?),
        None => Ok(NewTimesOf::NOW),
    }
}
/// utimensat(2). Linux's order *(asked)*: where the times are (EFAULT), and whether they change anything at all: if not, it looks at nothing else. The
/// flags (EINVAL), the path, the times themselves (EINVAL), and then whether anybody may write there (EROFS).
pub(crate) fn utimensat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UtimensatArgs,
) -> Result<(), Early> {
    let times = match args.times.read() {
        Some(times) => times.get(cx)?.new_times(),
        None => Some(NewTimesOf::NOW),
    };
    if times.is_some_and(NewTimesOf::changes_nothing) {
        return Ok(());
    }
    let ChangeFlags(flags) = args.flags.read()?;
    let place = at_or_opened(cx, me, (args.folder.read(), args.path.read()), flags)?;
    gets_times(cx, me, &place, times)
}
/// Without a path it's the descriptor itself, and then flags mean nothing: EINVAL. That isn't in the manual page for the system call, but under "C
/// library/kernel differences".
fn at_or_opened<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (to, path): (RelativeTo, Text),
    flags: PathFlags,
) -> Result<Place<S>, Early> {
    match (path.unless_null(), to) {
        (Some(path), _) => at(cx, me, to, path, flags),
        // So is a null pointer without one.
        (None, RelativeTo::WorkingFolder) => Err(Errno::EFAULT.into()),
        (None, _) if flags != PathFlags::NONE => Err(Errno::EINVAL.into()),
        (None, RelativeTo::Nothing) => Err(Errno::EBADF.into()),
        (None, RelativeTo::Descriptor(fd)) => opened(cx, me, fd),
    }
}
/// Without times they were no good.
fn gets_times<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &Place<S>,
    times: Option<NewTimesOf>,
) -> Result<(), Early> {
    let NewTimesOf { read, written } = times.ok_or(Errno::EINVAL)?;
    change(cx, me, place, |_, now| {
        Ok(Change {
            times: NewTimes {
                made: None,
                read: read.at(now),
                written: written.at(now),
                changed: Some(now).filter(|_| !wrong!(ATimeMovesAlone)),
            },
            ..Change::default()
        })
    })
}

/// sync(2): all that somebody has written is where it stays. A tree in memory stays nowhere else, and nobody can write in any other.
pub(crate) fn sync() -> Result<(), Early> {
    Ok(())
}

#[cfg(test)]
mod tests;
