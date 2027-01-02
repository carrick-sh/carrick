//! What a file is: the stat family, and access(2).
//!
//! All of them say the same about a file, however it was named, because one function makes it: [`info_of`]. Nobody keeps it.
//! Each call asks the file again.
use crate::descriptors::NoInfo;
use crate::{
    CpuOf, LinuxRegs, Place, RoomForNames, Text, arguments,
    linux::{Early, LinuxThread},
    node::Place as NodePlace,
    paths::{Last, Who, find, find_there, may_with, path_of},
};
use carrick_arch::{Arch, Pages};
use carrick_files::{Attr, FileId, Kind, OwnerBytes, TreeId, Writable};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    AccessFlags, Blocks, ByteCount, Cpu, Device, Errno, Fd, FileInfo, FileKind, FileSystemKind,
    Inode, Links, Mode, Owner, PathFlags, Programs, RelativeTo, StatFlags, Statx, StatxFlags,
    StatxMask, Wanted,
};
use carrick_mem::Sys;
use carrick_wire::wrong;

/// Trees count from 1, and the null device and all pipes are on devices of their own, with small numbers.
const BEFORE_THE_TREES: u64 = 0x100;
/// So many numbers are there for trees in memory.
const ALL_IN_MEMORY: u64 = 0xd_0000;
/// How much a program had best read at once. It's also what every folder has as its size.
const PAGE: u32 = 4096;

/// What the stat family says of something in an image or made-up tree.
///
/// An image has only one time, because the host's packer keeps no other. There all three are that one, and so they are in each tree that we have so
/// far.
fn info_of(file: &Attr, on: FileSystemKind, pages: Option<Pages>) -> Result<FileInfo, Errno> {
    let owner = file.owner.read::<Owner>();
    // An image doesn't say how large a folder is, and `/proc` says 0.
    let size = match file.kind {
        Kind::Folder if on == FileSystemKind::Image => PAGE.into(),
        Kind::Folder | Kind::File | Kind::Link | Kind::Special => file.size,
    };
    Ok(FileInfo {
        device: device_of(file.id),
        inode: Inode(file.id.nr),
        mode: mode_of(file)?,
        links: Links(file.links),
        user: owner.user,
        group: owner.group,
        is: owner.is,
        size,
        at_once: PAGE,
        blocks: match pages {
            Some(pages) if !wrong!(AHoleHasBlocks) => blocks_of(pages.0 as u64),
            Some(_) | None => in_blocks(size),
        },
        accessed: if wrong!(AReadIsAWrite) {
            file.times.written.into()
        } else {
            file.times.read.into()
        },
        modified: file.times.written.into(),
        changed: file.times.changed.into(),
    })
}
/// What the stat family says of what is at this place.
fn info_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Attr,
    place: &NodePlace<S>,
) -> Result<FileInfo, Early> {
    let (on, pages) = (kind_at(cx, me, place), place.pages(&mut cx.at));
    Ok(info_of(file, on, pages)?)
}
fn kind_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &NodePlace<S>,
) -> FileSystemKind {
    me.process.paths.mounts(&mut cx.at).kind_of(place).is
}
/// Each tree is a device of its own, and all that is in it is on that one.
pub(crate) fn device_of(FileId { tree, .. }: FileId) -> Device {
    let tree = if wrong!(AllImagesAreOneDevice) {
        1
    } else {
        tree.get()
    };
    // A program sees 20 bits. Those of trees in memory come round some day, and never to the numbers of an image or of `/proc`. No
    // test makes so many trees.
    let tree = match tree.checked_sub(TreeId::IN_MEMORY) {
        Some(nr) => TreeId::IN_MEMORY.saturating_add(nr % ALL_IN_MEMORY),
        None => tree,
    };
    Device::unnamed(tree.saturating_add(BEFORE_THE_TREES))
}
/// Whole pages, in units of 512 bytes. For whatever has no count of its pages.
///
/// Bare: a count of bytes.
fn in_blocks(size: u64) -> Blocks {
    blocks_of(size.div_ceil(PAGE.into()))
}
/// Bare: a count of pages.
fn blocks_of(pages: u64) -> Blocks {
    Blocks(pages.saturating_mul(8))
}
/// Its rights, and its kind. EIO if the image is [damaged](kind_of) there.
pub(crate) fn mode_of(file: &Attr) -> Result<Mode, Errno> {
    let kind = kind_of(file.kind, &file.owner).ok_or(Errno::EIO)?;
    Ok(file.owner.read::<Owner>().mode.of_a(kind))
}
/// What an image says about the kind counts more than what its owner's bytes say, but for a device, a named pipe or a socket: only those say
/// which. `None` if they name anything else, and then the image is damaged.
pub(crate) fn kind_of(kind: Kind, owner: &OwnerBytes) -> Option<FileKind> {
    match kind {
        Kind::File => Some(FileKind::File),
        Kind::Folder => Some(FileKind::Folder),
        Kind::Link => Some(FileKind::Link),
        Kind::Special => {
            let kind = owner.read::<Owner>().mode.kind()?;
            let is_special = match kind {
                FileKind::Pipe | FileKind::Characters | FileKind::Blocks | FileKind::Socket => true,
                FileKind::Folder | FileKind::File | FileKind::Link => false,
            };
            (is_special || wrong!(ADeviceMayBeAFolder)).then_some(kind)
        }
    }
}

/// What is there: at the end of a path, or the descriptor itself if the path is empty and may be.
///
/// Linux's order: the path's own text, and only then the descriptor or the way.
fn at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: Option<Text>,
    flags: PathFlags,
) -> Result<FileInfo, Early> {
    let path = path.map(|text| path_of(cx, text)).transpose()?.flatten();
    let last = if flags.follow {
        Last::Follow
    } else {
        Last::Itself
    };
    match path {
        Some(path) => {
            let there = find_there(cx, me, to, &path, last)?;
            info_at(cx, me, &there.attr, &there.place)
        }
        None if flags.may_be_empty => itself(cx, me, to),
        None => Err(Errno::ENOENT.into()),
    }
}
/// `AT_EMPTY_PATH`. Without a descriptor it's the folder where the process is.
fn itself<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
) -> Result<FileInfo, Early> {
    match to {
        RelativeTo::Descriptor(fd) => open(cx, me, fd),
        RelativeTo::Nothing => Err(Errno::EBADF.into()),
        RelativeTo::WorkingFolder => {
            let place = me.process.paths.now(&mut cx.at);
            now(cx, me, &place.folder)
        }
    }
}
fn open<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, fd: Fd) -> Result<FileInfo, Early> {
    let file = me.process.files.open.get(&mut cx.at, fd)?;
    match file.info() {
        Ok(info) => Ok(info),
        Err(NoInfo::NobodyKnows) => Err(Early::Unwritten),
        Err(NoInfo::Of(node)) => {
            let attr = crate::read::attr_of(cx, me, &file, node, Errno::EIO)?;
            info_at(cx, me, &attr, node)
        }
    }
}
fn now<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &NodePlace<S>,
) -> Result<FileInfo, Early> {
    let attr = file.attr(cx, me);
    // Everything has attributes, of whatever kind it is.
    let attr = attr.map_err(|why| why.into_early(Errno::EIO))?;
    info_at(cx, me, &attr, file)
}

arguments! {
    pub(crate) struct StatArgs<C: Cpu> { path: Text, to: Place<C::Stat> }
}
/// stat(2). Only x86-64 has it.
pub(crate) fn stat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: StatArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let path = Some(args.path.read());
    let info = at(cx, me, RelativeTo::WorkingFolder, path, PathFlags::NONE)?;
    Ok(args.to.read().put(cx, info.into())?)
}
/// lstat(2): the same, but a link at the end is meant itself. Only x86-64 has it.
pub(crate) fn lstat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: StatArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (path, follow) = (Some(args.path.read()), wrong!(LstatFollows));
    let flags = PathFlags {
        follow,
        ..PathFlags::NONE
    };
    let info = at(cx, me, RelativeTo::WorkingFolder, path, flags)?;
    Ok(args.to.read().put(cx, info.into())?)
}
arguments! {
    pub(crate) struct FstatArgs<C: Cpu> { fd: Fd | EBADF, to: Place<C::Stat> }
}
/// fstat(2). A bad descriptor comes before a bad address. It also takes one that is only a place in the tree.
pub(crate) fn fstat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FstatArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let info = open(cx, me, args.fd.read()?)?;
    Ok(args.to.read().put(cx, info.into())?)
}
arguments! {
    pub(crate) struct NewfstatatArgs<C: Cpu> {
        folder: RelativeTo,
        path: Text,
        to: Place<C::Stat>,
        flags: StatFlags | EINVAL,
    }
}
/// fstatat(2). Linux's order: the flags (EINVAL), the path (EFAULT, ENOENT), the way, and at last where the answer goes (EFAULT).
pub(crate) fn newfstatat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: NewfstatatArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let StatFlags(flags) = args.flags.read()?;
    let path = or_none(args.path.read(), flags);
    let info = at(cx, me, args.folder.read(), path, flags)?;
    Ok(args.to.read().put(cx, info.into())?)
}
/// With `AT_EMPTY_PATH` a null pointer is an empty path too. Linux 6.12 says so for a descriptor, and later ones for the working
/// folder as well.
fn or_none(path: Text, flags: PathFlags) -> Option<Text> {
    if flags.may_be_empty {
        path.unless_null()
    } else {
        Some(path)
    }
}
arguments! {
    pub(crate) struct StatxArgs {
        folder: RelativeTo,
        path: Text,
        flags: StatxFlags | EINVAL,
        mask: StatxMask | EINVAL,
        to: Place<Statx>,
    }
}
/// statx(2), in the same order. It always fills all that `stat` has.
pub(crate) fn statx<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: StatxArgs,
) -> Result<(), Early> {
    let (StatxFlags(flags), _) = (args.flags.read()?, args.mask.read()?);
    let path = or_none(args.path.read(), flags);
    let info = at(cx, me, args.folder.read(), path, flags)?;
    Ok(args.to.read().put(cx, info.into())?)
}

arguments! {
    pub(crate) struct AccessArgs { path: Text, want: Wanted | EINVAL }
}
/// access(2). Only x86-64 has it.
pub(crate) fn access<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: AccessArgs,
) -> Result<(), Early> {
    let (want, path) = (args.want.read()?, args.path.read());
    may_they(
        cx,
        me,
        RelativeTo::WorkingFolder,
        path,
        want,
        PathFlags::NONE,
    )
}
arguments! {
    pub(crate) struct FaccessatArgs { folder: RelativeTo, path: Text, want: Wanted | EINVAL }
}
/// The same with a folder to begin in. A C library's `faccessat` has flags, and the kernel's hasn't.
pub(crate) fn faccessat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FaccessatArgs,
) -> Result<(), Early> {
    let (want, path) = (args.want.read()?, args.path.read());
    may_they(cx, me, args.folder.read(), path, want, PathFlags::NONE)
}
arguments! {
    pub(crate) struct Faccessat2Args {
        folder: RelativeTo,
        path: Text,
        want: Wanted | EINVAL,
        flags: AccessFlags | EINVAL,
    }
}
/// The same with flags.
pub(crate) fn faccessat2<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Faccessat2Args,
) -> Result<(), Early> {
    let (want, AccessFlags(flags)) = (args.want.read()?, args.flags.read()?);
    may_they(cx, me, args.folder.read(), args.path.read(), want, flags)
}
/// What `access` has to know of a thing.
struct MayBe {
    mode: Mode,
    writable: Writable,
    programs: Programs,
}
#[inline(never)]
fn itself_may_be<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: RelativeTo,
) -> Result<MayBe, Early> {
    match folder {
        RelativeTo::Descriptor(fd) => {
            let file = me.process.files.open.get(&mut cx.at, fd)?;
            match file.info() {
                Ok(info) => Ok(MayBe {
                    mode: info.mode,
                    writable: Writable::No,
                    programs: Programs::MayRun,
                }),
                Err(NoInfo::NobodyKnows) => Err(Early::Unwritten),
                Err(NoInfo::Of(node)) => {
                    let attr = crate::read::attr_of(cx, me, &file, node, Errno::EIO)?;
                    let mounts = me.process.paths.mounts(&mut cx.at);
                    Ok(MayBe {
                        mode: mode_of(&attr)?,
                        writable: mounts.writable(node),
                        programs: mounts.programs(node),
                    })
                }
            }
        }
        RelativeTo::Nothing => Err(Errno::EBADF.into()),
        RelativeTo::WorkingFolder => {
            let place = me.process.paths.now(&mut cx.at);
            let mode = now(cx, me, &place.folder)?.mode;
            let mounts = me.process.paths.mounts(&mut cx.at);
            Ok(MayBe {
                mode,
                writable: mounts.writable(&place.folder),
                programs: mounts.programs(&place.folder),
            })
        }
    }
}

#[inline(never)]
fn what_is_there<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: RelativeTo,
    path: &crate::paths::Path<S>,
    flags: PathFlags,
) -> Result<MayBe, Early> {
    let last = if flags.follow {
        Last::Follow
    } else {
        Last::Itself
    };
    let found = find(cx, me, folder, path, last)?;
    let writable = found.writable;
    let there = found.there()?;
    let mounts = me.process.paths.mounts(&mut cx.at);
    Ok(MayBe {
        mode: mode_of(&there.attr)?,
        writable,
        programs: mounts.programs(&there.place),
    })
}

/// EACCES for a file that nobody may run comes before EROFS.
fn may_they<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: RelativeTo,
    path: Text,
    want: Wanted,
    flags: PathFlags,
) -> Result<(), Early> {
    let MayBe {
        mode,
        writable,
        programs,
    } = match path_of(cx, path)? {
        Some(path) => what_is_there(cx, me, folder, &path, flags)?,
        None if flags.may_be_empty => itself_may_be(cx, me, folder)?,
        None => return Err(Errno::ENOENT.into()),
    };
    may_with(Who::Root, mode, want)?;
    // Whoever goes into a folder runs nothing.
    if want.run
        && mode.is_a(FileKind::File)
        && programs == Programs::NeverRun
        && !wrong!(AccessIgnoresItsMount)
    {
        return Err(Errno::EACCES.into());
    }
    // What is behind a device or a pipe isn't on a read-only mount.
    let is_on_the_mount = [FileKind::File, FileKind::Folder, FileKind::Link]
        .into_iter()
        .any(|kind| mode.is_a(kind));
    if want.write
        && (writable == Writable::No || wrong!(AccessIgnoresWritable))
        && (is_on_the_mount || wrong!(ADeviceIsOnTheRoot))
    {
        return Err(Errno::EROFS.into());
    }
    Ok(())
}

arguments! {
    pub(crate) struct ListxattrArgs {
        path: Text,
        #[expect(dead_code, reason = "no file has any")]
        to(at, len): RoomForNames,
    }
    pub(crate) struct FlistxattrArgs {
        fd: Fd | EBADF,
        #[expect(dead_code, reason = "no file has any")]
        to(at, len): RoomForNames,
    }
}
/// listxattr(2). No file has such an attribute, so the list is empty: nobody looks where it would go *(asked: a null pointer, and room for 100,000
/// bytes)*.
pub(crate) fn listxattr<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ListxattrArgs,
) -> Result<ByteCount, Early> {
    lists_none(cx, me, args.path.read(), Last::Follow)
}
pub(crate) fn llistxattr<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ListxattrArgs,
) -> Result<ByteCount, Early> {
    lists_none(cx, me, args.path.read(), Last::Itself)
}
fn lists_none<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    path: Text,
    last: Last,
) -> Result<ByteCount, Early> {
    let path = path_of(cx, path)?.ok_or(Errno::ENOENT)?;
    find_there(cx, me, RelativeTo::WorkingFolder, &path, last)?;
    Ok(ByteCount::capped(0))
}
/// Only a place in the tree is EBADF.
pub(crate) fn flistxattr<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FlistxattrArgs,
) -> Result<ByteCount, Early> {
    let file = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    crate::files::not_a_place(file)?;
    Ok(ByteCount::capped(0))
}

#[cfg(test)]
pub(crate) mod tests;
