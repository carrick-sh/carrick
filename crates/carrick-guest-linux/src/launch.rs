//! The first program of a container: which file that is, and where it begins.
//!
//! From there on it goes the way of an `execve`. Only two things are different. Nobody counts its strings, and a name without a
//! slash is looked for in the environment's `PATH`, as Docker does it.
use crate::{
    Brought, LinuxRegs, Start,
    chain::{self, Chain, Given, NotRun, Ran, WalkFrom, look_up},
    linux::LinuxThread,
    load::{Loader, Steps},
    mounting,
    node::Place,
    paths::{Last, Path, WalkEnd, walk},
    signal,
};
use carrick_arch::Arch;
use carrick_files::{FileEnd, Kind};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, Payload};
use carrick_mem::Sys;
use carrick_wire::{StartError, wrong};
use core::ffi::CStr;

/// Loads it into the space that the thread already has.
pub(crate) fn begin<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    payload: &Payload<'_>,
) -> Result<Start, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let mut by = Steps::new(cx, me);
    mounting::mounts(&mut by, me, &payload.first())?;
    goes_to(&mut by, me, payload.first().folder)?;
    let location = me.process.paths.now(&mut by.cx.at);
    let mounts = me.process.paths.mounts(&mut by.cx.at);
    let from = WalkFrom {
        mounts: &mounts,
        location: &location,
        at_files: &me.process.linux.at_files,
    };
    let found = find(&mut by, &from, payload)?;
    let start = enter(&mut by, me, &from, found, payload)?;
    let space = by.cx.space.share();
    let way_back = signal::maps(&space, &mut by)?;
    me.about().comes_back_to(&mut by.cx.at, way_back);
    Ok(start)
}
// In a function of its own, or `begin` would have room for this and for its own at once.
#[inline(never)]
fn enter<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    from: &WalkFrom<'_, S>,
    Found { path, ran }: Found<S>,
    payload: &Payload<'_>,
) -> Result<Start, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let first = payload.args().next();
    let mut given = Given {
        told: payload.told(),
        first: first.map_or(0, |text| text.to_bytes_with_nul().len()),
        room: None,
    };
    let chain = match Chain::of(by, from, ran, path.text(), &mut given) {
        Ok(chain) => chain,
        Err(why) => return Err(not_run(why)),
    };
    if !wrong!(TheFirstProgramHasNoName) {
        me.signals().set_name(&mut by.cx.at, chain.name)
    }
    me.about().runs(&mut by.cx.at, chain.loaded.its.clone());
    let taken = given.first.saturating_mul(chain.takes_away());
    let mut rest = Brought(payload.strings().get(taken..).unwrap_or_default());
    let space = by.cx.space.share();
    chain::begin(&chain, &space, by, given.told, path.text(), &mut rest)
}
/// Where a path in a launch leads, and the path. It may be in parts.
///
/// Bare: a path without a zero.
pub(crate) fn path_of<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    parts: &[&[u8]],
) -> Result<Path<S>, StartError> {
    let path = by.with(|at, _| Path::of(at, parts));
    path?.ok_or(StartError::BadProgram)
}
/// The folder that the launch names is the process's own from now on. If it isn't there, it's made, as Docker does, unless the root can only be read.
// In a function of its own, or `begin` would keep room for its walk while the program is loaded.
#[inline(never)]
fn goes_to<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    folder: &CStr,
) -> Result<(), StartError> {
    let path = path_of(by, &[folder.to_bytes()])?;
    if !path.is_absolute() {
        return Err(StartError::BadProgram);
    }
    let folder = match folder_at(by, me, &path) {
        Err(StartError::NotFound) if mounting::makes_way(by, me, folder)? => {
            folder_at(by, me, &path)?
        }
        found => found?,
    };
    if !wrong!(ItBeginsInTheRoot) {
        me.process.paths.goes_to(&mut by.cx.at, folder)
    }
    Ok(())
}
#[inline(never)]
fn folder_at<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    path: &Path<S>,
) -> Result<Place<S>, StartError> {
    let root = me.process.paths.now(&mut by.cx.at);
    let mounts = me.process.paths.mounts(&mut by.cx.at);
    let there = match walk(by, &mounts, root, path, Last::Follow) {
        Ok(found) => found.there().map_err(|why| no_file(why.into()))?,
        Err(why) => return Err(no_file(why)),
    };
    if there.attr.kind != Kind::Folder {
        return Err(StartError::NotFound);
    }
    Ok(there.place)
}
/// The program's file, and the path that led there.
struct Found<S: Sys> {
    path: Path<S>,
    ran: Ran<S>,
}
fn find<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    from: &WalkFrom<'_, S>,
    payload: &Payload<'_>,
) -> Result<Found<S>, StartError> {
    let name = payload.first().path.to_bytes();
    if name.contains(&b'/') || name.is_empty() {
        return find_direct(by, from, name);
    }
    let mut list = payload.env().map(CStr::to_bytes);
    let list = list.find_map(|one| one.strip_prefix(b"PATH="));
    let mut folders = list
        .ok_or(StartError::NotFound)?
        .split(|byte| *byte == b':');
    loop {
        let folder = if wrong!(PathIsSearchedBackwards) {
            folders.next_back()
        } else {
            folders.next()
        };
        let folder = folder.ok_or(StartError::NotFound)?;
        if let Some(found) = find_in(by, from, folder, name)? {
            return Ok(found);
        }
    }
}
/// Looks up a direct path (containing `/`) against the process's mounts.
///
/// Bare: path bytes.
fn find_direct<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    from: &WalkFrom<'_, S>,
    name: &[u8],
) -> Result<Found<S>, StartError> {
    let path = path_of(by, &[name])?;
    let ran = look_up(by, from, from.location.clone(), &path).map_err(no_file)?;
    Ok(Found { path, ran })
}
/// `None` if it isn't there, or if nobody may run it. A later folder may have a better one.
///
/// Bare: a path and a name in it, both without a zero.
fn find_in<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    from: &WalkFrom<'_, S>,
    folder: &[u8],
    name: &[u8],
) -> Result<Option<Found<S>>, StartError> {
    // As in every shell, an empty one is where the program begins.
    let is_whole = folder.is_empty() || folder.ends_with(b"/");
    let slash: &[u8] = if is_whole { b"" } else { b"/" };
    let path = by.with(|at, _| Path::of(at, &[folder, slash, name]));
    let Some(path) = path? else {
        return Ok(None);
    };
    match look_up(by, from, from.location.clone(), &path) {
        Ok(ran) => Ok(Some(Found { path, ran })),
        Err(WalkEnd::Refused(why)) if why != Errno::ENOMEM => Ok(None),
        Err(why) => Err(no_file(why)),
    }
}
fn not_run(why: NotRun) -> StartError {
    match why {
        NotRun::Way(why) => no_file(why),
        NotRun::Program(why) => why,
    }
}
pub(crate) fn no_file(why: WalkEnd) -> StartError {
    match why {
        WalkEnd::Refused(Errno::ENOENT | Errno::ENOTDIR) | WalkEnd::File(FileEnd::Gone) => {
            StartError::NotFound
        }
        WalkEnd::Refused(Errno::ENOMEM) | WalkEnd::File(FileEnd::NoMemory) => StartError::NoMemory,
        WalkEnd::Killed | WalkEnd::File(FileEnd::Ended(_)) => StartError::Killed,
        WalkEnd::Refused(_)
        | WalkEnd::File(
            FileEnd::Damaged
            | FileEnd::OtherKind
            | FileEnd::Perm
            | FileEnd::Denied
            | FileEnd::TooLong,
        ) => StartError::BadProgram,
    }
}
