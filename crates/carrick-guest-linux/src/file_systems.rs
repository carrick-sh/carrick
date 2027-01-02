//! Which file system something is on: statfs(2) and fstatfs(2).
//!
//! Each image is one of its own, as large as its packed file, and nobody can write there. A container's root over it has what was written there too. `docs/linux.md` says what differs from what
//! Docker shows.
use crate::descriptors::NoInfo;
use crate::{
    Place, Text, arguments,
    attributes::device_of,
    linux::{Early, LinuxThread},
    node::Place as NodePlace,
    paths::{Last, find_there, path_of},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Device, Errno, Fd, FileKind, FileSystem, FileSystemKind, Programs, RelativeTo, Statfs,
};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct StatfsArgs { path: Text, to: Place<Statfs> }
    pub(crate) struct FstatfsArgs { fd: Fd | EBADF, to: Place<Statfs> }
}
/// statfs(2). The path comes before the place, and a link at its end is followed.
pub(crate) fn statfs<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: StatfsArgs,
) -> Result<(), Early> {
    let path = path_of(cx, args.path.read())?.ok_or(Errno::ENOENT)?;
    let last = if wrong!(StatfsStopsAtALink) {
        Last::Itself
    } else {
        Last::Follow
    };
    let its = statfs_at_path(cx, me, &path, last)?;
    Ok(args.to.read().put(cx, its.into())?)
}
#[inline(never)]
fn statfs_at_path<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    path: &crate::paths::Path<S>,
    last: Last,
) -> Result<FileSystem, Early> {
    let there = find_there(cx, me, RelativeTo::WorkingFolder, path, last)?;
    of_a_tree(cx, me, &there.place)
}
/// fstatfs(2). It also takes a descriptor that is only a place in the tree.
pub(crate) fn fstatfs<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FstatfsArgs,
) -> Result<(), Early> {
    let file = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    let its = match file.info() {
        Err(NoInfo::NobodyKnows) => return Err(Early::Unwritten),
        Err(NoInfo::Of(node)) => of_a_tree(cx, me, node)?,
        Ok(info) => FileSystem {
            kind: if info.mode.is_a(FileKind::Pipe) || wrong!(TheNullDeviceIsAPipe) {
                FileSystemKind::Pipes
            } else {
                FileSystemKind::Devices
            },
            device: info.device,
            programs: Programs::MayRun,
            bytes: 0,
            free: 0,
            files: 0,
        },
    };
    Ok(args.to.read().put(cx, its.into())?)
}
fn of_a_tree<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    node: &NodePlace<S>,
) -> Result<FileSystem, Early> {
    let tree = node.whole_tree(cx, me);
    let tree = tree.map_err(|why| why.into_early(Errno::EIO))?;
    let mount = me.process.paths.mounts(&mut cx.at).kind_of(node);
    Ok(FileSystem {
        kind: mount.is,
        programs: mount.programs,
        device: if wrong!(AnImageIsOnAnotherDevice) {
            Device::NONE
        } else {
            device_of(node.id())
        },
        bytes: tree.bytes,
        free: tree.free,
        files: if wrong!(AnImageHasNoFiles) {
            0
        } else {
            tree.files
        },
    })
}

#[cfg(test)]
mod tests;
