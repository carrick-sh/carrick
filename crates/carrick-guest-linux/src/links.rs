//! What gives a file one more name, and what makes a link: link(2), symlink(2).
//!
//! As in [`names`](crate::names), the walk ends one name early, and the tree does the last one in a single step. **A name that isn't free is said
//! before everything else that can be wrong with it,** also where nothing can be made *(record: `makes_links`)*.
use crate::{
    Text, arguments,
    change::at,
    linux::{Early, LinuxThread},
    names::{is_there, looks_at_a_move, made_nowhere, make, may_change, written_at},
    node::Place,
    paths::{LastName, Path, ToAName, Wants, find_name, no_name, path_of},
};
use carrick_files::{Kind, Made, Name, NewKind, NewTimes, Stamps};
use carrick_kernel::Cx;
use carrick_linux_abi::{Device, Errno, FileKind, LinkFlags, Mode, RelativeTo};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct SymlinkArgs { way: Text, path: Text }
    pub(crate) struct SymlinkatArgs { way: Text, folder: RelativeTo, path: Text }
}
/// symlink(2). Only x86-64 has it.
pub(crate) fn symlink<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SymlinkArgs,
) -> Result<(), Early> {
    let (way, path) = (args.way.read(), args.path.read());
    make_link(cx, me, way, (RelativeTo::WorkingFolder, path))
}
pub(crate) fn symlinkat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SymlinkatArgs,
) -> Result<(), Early> {
    let (way, path) = (args.way.read(), args.path.read());
    make_link(cx, me, way, (args.folder.read(), path))
}
/// Nobody looks where it leads, only that it leads somewhere. Its rights mean nothing, and the program's mask takes none of them.
fn make_link<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    way: Text,
    (to, path): (RelativeTo, Text),
) -> Result<(), Early> {
    let way = path_of(cx, way)?.ok_or(Errno::ENOENT)?;
    let path = path_of(cx, path)?.ok_or(Errno::ENOENT)?;
    leads(cx, me, &way, (to, &path))
}
/// Both paths are good. So the rest hangs on the folder.
#[inline(never)]
fn leads<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    way: &Path<S>,
    (to, path): (RelativeTo, &Path<S>),
) -> Result<(), Early> {
    let (folder, name) = free_name(cx, me, (to, path))?;
    let mode = Mode(0o777).of_a(FileKind::Link);
    let new = (NewKind::Link(way.names()), mode, Device::NONE);
    match make(cx, me, (&folder, name), new)? {
        Made::New(_) => Ok(()),
        Made::There(_) => Err(Errno::EEXIST.into()),
    }
}
/// A name for something that is no folder. Nobody has it, or else whoever makes it hears that somebody was faster.
#[inline(never)]
fn free_name<'p, S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (to, path): (RelativeTo, &'p Path<S>),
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
    // Only a folder can get a name with a slash behind it.
    if wants == Wants::AFolder && !wrong!(ASlashMeansNothingToALink) {
        return Err(if is_there(cx, me, (&folder, name))? {
            Errno::EEXIST
        } else {
            Errno::ENOENT
        }
        .into());
    }
    made_nowhere(cx, me, (&folder, name), Kind::Link)?;
    Ok((folder, name))
}

arguments! {
    pub(crate) struct LinkArgs { old: Text, new: Text }
    pub(crate) struct LinkatArgs {
        old_folder: RelativeTo,
        old: Text,
        new_folder: RelativeTo,
        new: Text,
        flags: LinkFlags | EINVAL,
    }
}
/// link(2). Only x86-64 has it.
pub(crate) fn link<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: LinkArgs,
) -> Result<(), Early> {
    let (old, new) = (args.old.read(), args.new.read());
    let here = RelativeTo::WorkingFolder;
    gets_a_name(cx, me, (here, old, LinkFlags::NONE), (here, new))
}
/// Flags that nobody knows come before both paths.
pub(crate) fn linkat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: LinkatArgs,
) -> Result<(), Early> {
    let flags = args.flags.read()?;
    let old = (args.old_folder.read(), args.old.read(), flags);
    gets_a_name(cx, me, old, (args.new_folder.read(), args.new.read()))
}
fn gets_a_name<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (from, old, LinkFlags(flags)): (RelativeTo, Text, LinkFlags),
    (to, new): (RelativeTo, Text),
) -> Result<(), Early> {
    let file = at(cx, me, from, old, flags)?;
    let path = path_of(cx, new)?.ok_or(Errno::ENOENT)?;
    let new = free_name(cx, me, (to, &path))?;
    if !file.in_one_mount(&new.0) && !wrong!(AMountIsNoBorder) {
        let taken = is_there(cx, me, (&new.0, new.1))?;
        return Err(if taken { Errno::EEXIST } else { Errno::EXDEV }.into());
    }
    links(cx, me, &file, (&new.0, new.1))
}
/// The tree does it. It says itself that a folder never gets a second name (EPERM), and that a file without any gets none (ENOENT).
#[inline(never)]
fn links<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Place<S>,
    (folder, name): (&Place<S>, Name<'_>),
) -> Result<(), Early> {
    let now = cx.kernel().now().wall;
    let stamps = Stamps {
        folder: written_at(now),
        node: NewTimes {
            changed: Some(now),
            ..NewTimes::default()
        },
    };
    let mut why = None;
    let done = {
        let look = &mut looks_at_a_move(&mut why, |seen| may_change(Some(seen.to)));
        file.link(cx, me, (folder, name, stamps), look)
    };
    done.map_err(|stays| stays.into_early(why))
}

#[cfg(test)]
mod tests;
