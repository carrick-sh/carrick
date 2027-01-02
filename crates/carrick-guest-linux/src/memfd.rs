//! memfd_create(2): a file in memory that no folder has, and that never gets a name. It's in a tree of its container that is mounted nowhere.
//!
//! **Nobody can seal one yet (#5825).** `MFD_ALLOW_SEALING` only says that somebody may do so later, and doing it is a command of `fcntl` without code. `MFD_NOEXEC_SEAL`
//! would be a promise that nobody keeps, so that is a call without code.
use crate::{
    Text,
    args::not_copied,
    arguments,
    descriptors::{Next, OpenFile, Reads, What},
    files,
    linux::{Early, LinuxThread},
    load::Steps,
    names,
    node::Place,
    paths::{There, walk_end},
};
use carrick_files::MayGetAName;
use carrick_kernel::Cx;
use carrick_linux_abi::{Access, Errno, Fd, FileKind, MemfdFlags, Mode};
use carrick_mem::{Ref, Sys};
use carrick_sync::Mutex;
use carrick_wire::{must, wrong};

/// A name may have so many bytes, with its zero.
const LONGEST: usize = 250;

arguments! {
    pub(crate) struct MemfdCreateArgs { name: Text, flags: MemfdFlags | EINVAL }
}
/// Linux's order *(record: `nameless`)*: the flags (EINVAL), the name (EFAULT, or EINVAL if it's too long), and then whether a descriptor is free (EMFILE).
///
/// The name is only for people who look into `/proc`, where nobody finds it yet. So nobody keeps it.
pub(crate) fn memfd_create<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: MemfdCreateArgs,
) -> Result<Fd, Early> {
    let flags = args.flags.read()?;
    is_a_name(cx, args.name.read())?;
    if flags.wants_large_pages() || flags.never_runs() {
        return Err(Early::Unwritten);
    }
    let file = new(cx, me)?;
    let file = Ref::new(&mut cx.at, &me.process.linux.files, file)?;
    let numbers = files::from(cx, me, Fd::STDIN);
    let open = &me.process.files.open;
    Ok(open.open(&mut cx.at, file, numbers, flags.closes())?)
}
#[inline(never)]
fn is_a_name<S: Sys>(cx: &mut Cx<'_, S>, mut name: Text) -> Result<(), Early> {
    let (mut room, mut read) = ([0; LONGEST], 0_usize);
    while let Some(into) = room.get_mut(read..).filter(|into| !into.is_empty()) {
        let come = name.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(|why| not_copied(cx, why))?;
        if come.contains(&0) {
            return Ok(());
        }
        read = read.saturating_add(come.len())
    }
    if wrong!(AMemfdsNameIsAsLongAsItLikes) {
        return Ok(());
    }
    Err(Errno::EINVAL.into())
}
/// Who has made it may write to it, so nobody runs it meanwhile.
#[inline(never)]
fn new<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<OpenFile<S>, Early> {
    let place = without_a_name(cx, me)?;
    let notes = &me.process.linux.at_files.notes;
    let writes = (place.node()).is_written(&mut Steps::new(cx, me), notes);
    let writes = writes.map_err(|why| walk_end(cx, me, why))?;
    let reads = Reads::InPlace(Mutex::new(Next::beginning()));
    let mut file = OpenFile::new(What::File(place, reads), Access::Both);
    file.writes_to(writes);
    Ok(file)
}
/// Everybody may do everything with it, whatever the program's mask says.
#[inline(never)]
fn without_a_name<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Place<S>, Early> {
    let mounts = me.process.paths.mounts(&mut cx.at);
    let place = must(mounts.apart(), "each container has such a tree");
    let attr = place.attr(cx, me);
    let attr = attr.map_err(|why| why.into_early(Errno::EIO))?;
    let all = Mode(0o777).of_a(FileKind::File);
    let new = (all, MayGetAName::No);
    Ok(names::make_nameless(cx, me, &There { place, attr }, new)?.place)
}

#[cfg(test)]
mod tests;
