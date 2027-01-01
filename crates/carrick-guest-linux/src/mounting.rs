//! What is mounted in a container. Its first thread makes that table before the program begins, and nobody ever changes it: no program may mount.
//!
//! It's made here and not as the container is admitted, because a mount's path is walked, and whoever walks may have to wait for the host.
use crate::{
    LinuxRegs,
    launch::{no_file, path_of},
    linux::LinuxThread,
    load::Steps,
    node::{Called, MountKind, Mounts, Node},
    paths::{Last, Location, There, WalkEnd, walk},
    proc::Proc,
};
use carrick_arch::Arch;
use carrick_files::{
    AsTree, FileEnd, Kind, Limits, MemoryTrees, MountError, Name, New, NewKind, NewTimes, NewTree,
    OwnerBytes, SameNames, Stamps, TreeId, Whose, Writable,
};
use carrick_kernel::Secret;
use carrick_linux_abi::{
    Device, Errno, FileKind, FileSystemKind, Gid, MOST_MOUNTS, Mode, MountAt, MountList, Owner,
    TreeLimit, Uid,
};
use carrick_mem::{Ref, Sys, TakeError};
use carrick_wire::{StartError, WallTime, builds_if, must, wrong};

/// Trees in memory, and a secret of this machine for all of them.
pub(crate) struct Trees<S: Sys> {
    its: MemoryTrees<S>,
    secret: Secret,
}
impl<S: Sys> Trees<S> {
    pub(crate) const fn new(secret: Secret) -> Trees<S> {
        let its = MemoryTrees::new();
        Trees { its, secret }
    }
}

/// Makes the whole table, and only then the process has it.
#[inline(never)]
pub(crate) fn mounts<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    asked: MountList<'_>,
) -> Result<(), StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    const {
        // The root and `/proc` are there too.
        builds_if(
            MOST_MOUNTS + 2 <= carrick_files::Mounts::<S>::MAX_MOUNTS,
            "a launch may ask for more than there is room for",
        )
    }
    let root = me.process.paths.now(&mut by.cx.at).root;
    let mut mounts = Mounts::new(root.node(), Writable::No);
    mount_proc(by, me, &mut mounts)?;
    for one in asked.iter() {
        if wrong!(NoMountIsMade) {
            break;
        }
        mount_memory(by, me, &mut mounts, one)?
    }
    let mounts = Ref::new(&mut by.cx.at, &me.process.linux.mounts, mounts)?;
    me.process.paths.sees(&mut by.cx.at, mounts);
    Ok(())
}
#[inline(never)]
fn mount_proc<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    mounts: &mut Mounts<S>,
) -> Result<(), StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let proc = Proc::new(
        me.process.family.member.family(),
        <S::A as Arch>::Regs::STOPPED_IN_A_CALL,
    );
    let tree = Ref::new(&mut by.cx.at, &me.process.linux.procs, AsTree(proc))?;
    let tree = Node::from_raw(Proc::root_node(tree));
    let name = must(Name::new(b"proc").ok(), "a name");
    let (top, how) = (mounts.root(), (Writable::Yes, FileSystemKind::Proc));
    let done = mounts.mount(&mut by.cx.at, top, name, None, tree, how);
    done.map(drop).map_err(not_mounted)
}
/// The folder where a mount goes, and the one that it is in.
struct Covered<S: Sys> {
    there: There<S>,
    called: Called<S>,
}
#[inline(never)]
fn covered<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    one: MountAt<'_>,
) -> Result<Covered<S>, StartError> {
    let path = one.path.to_bytes();
    let there = match folder(by, mounts, path)? {
        Some(there) => there,
        None => make_all(by, mounts, path)?,
    };
    let called = mounts.called_by(by, &there.place).map_err(not_called)?;
    Ok(Covered {
        // A link may lead to the root.
        called: called.ok_or(StartError::BadMount)?,
        there,
    })
}
/// The folder that this path leads to, if anything is there.
///
/// Bare: a path as the launch has it.
#[inline(never)]
fn folder<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    path: &[u8],
) -> Result<Option<There<S>>, StartError> {
    let path = path_of(by, &[path])?;
    if !path.is_absolute() {
        return Err(StartError::BadMount);
    }
    let [root, folder] = [(); 2].map(|()| mounts.root());
    let found = walk(by, mounts, Location { root, folder }, &path, Last::Follow);
    match found.and_then(|found| Ok(found.there()?)) {
        Ok(there) if there.attr.kind == Kind::Folder => Ok(Some(there)),
        Ok(_) | Err(WalkEnd::Refused(Errno::ENOTDIR)) => Err(StartError::BadMount),
        Err(WalkEnd::Refused(Errno::ENOENT)) => Ok(None),
        Err(why) => Err(no_folder(no_file(why))),
    }
}
/// Makes each folder on this path that isn't there, and gives back the last. That works in a tree in memory, such as one that this launch has mounted
/// before. An image can't be changed.
///
/// Bare: a path as the launch has it.
#[inline(never)]
fn make_all<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    path: &[u8],
) -> Result<There<S>, StartError> {
    let mut last = None;
    let mut before = &b"/"[..];
    let ends = path
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, byte)| **byte == b'/');
    for end in ends.map(|(at, _)| at).chain([path.len()]) {
        let all = must(path.get(..end), "an end is in the path");
        last = match folder(by, mounts, all)? {
            None => {
                make_one(by, mounts, before, all)?;
                folder(by, mounts, all)?
            }
            there => there,
        };
        before = all
    }
    last.ok_or(StartError::BadMount)
}
/// Makes the last folder of `all`. All `before` it is there.
///
/// Bare: paths as the launch has them.
#[inline(never)]
fn make_one<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    before: &[u8],
    all: &[u8],
) -> Result<(), StartError> {
    let above = folder(by, mounts, before)?.ok_or(StartError::BadMount)?;
    let name = all.rsplit(|byte| *byte == b'/').next();
    let name = name.and_then(|name| Name::new(name).ok());
    let now = by.cx.kernel().now().wall;
    let mode = if wrong!(AFolderForAMountIsPrivate) {
        Mode(0o700)
    } else {
        Mode(0o755)
    };
    let new = New {
        name: name.ok_or(StartError::BadMount)?,
        kind: NewKind::Folder,
        runnable: false,
        owner: OwnerBytes::of(&roots(mode)),
        stamps: Stamps {
            folder: NewTimes {
                written: Some(now),
                changed: Some(now),
                ..NewTimes::default()
            },
            node: all_at(now),
        },
    };
    let made = above.place.node().make_for_a_mount(by, new);
    if wrong!(AMountThatIsNowhereIsNoProgram) {
        return made.or(Err(StartError::NotFound));
    }
    made
}
#[inline(never)]
fn mount_memory<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    mounts: &mut Mounts<S>,
    one: MountAt<'_>,
) -> Result<(), StartError> {
    let to = covered(by, mounts, one)?;
    let root = grow(by, me, one.limit, to.there.attr.owner)?;
    let kind = MountKind {
        is: FileSystemKind::Memory,
        programs: one.programs,
    };
    let Called { above, name } = to.called;
    let name = must(Name::new(&name).ok(), "a folder has it");
    let covers = Some(&to.there.place.node());
    let how = (Writable::Yes, kind);
    let done = mounts.mount(&mut by.cx.at, above, name, covers, root, how);
    done.map(drop).map_err(not_mounted)
}
/// An empty tree. Its root belongs to root, and has the rights of the folder that it covers *(Docker 26, Linux 6.12)*.
#[inline(never)]
fn grow<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    limit: Option<TreeLimit>,
    covers: OwnerBytes,
) -> Result<Node<S>, StartError> {
    let Owner { mode, .. } = covers.read();
    let mode = if wrong!(AMountHasTheUsualRights) {
        Mode(0o755)
    } else {
        mode
    };
    let now = by.cx.kernel().now().wall;
    let Trees { its, secret } = me.process.linux.trees;
    let new = NewTree {
        id: TreeId::next::<S>(),
        limits: Limits {
            files: None,
            bytes: limit.map(|TreeLimit(most)| most.get()),
        },
        by: by.cx.process().container().tally().clone(),
        secret: *secret,
        same: SameNames::Bytes,
        owner: (Whose::First, OwnerBytes::of(&roots(mode))),
        times: all_at(now),
    };
    let root = its.grow(&mut by.cx.at, new)?;
    Ok(Node::from_raw(root))
}
/// A folder of root's.
fn roots(mode: Mode) -> Owner {
    Owner::new(Device::NONE, Uid(0), Gid(0), mode.of_a(FileKind::Folder))
}
fn all_at(now: WallTime) -> NewTimes {
    let now = Some(now);
    NewTimes {
        made: now,
        read: now,
        written: now,
        changed: now,
    }
}
/// The program is there, and the place for a mount isn't. So nobody looks for the wrong one.
fn no_folder(why: StartError) -> StartError {
    match why {
        StartError::NotFound | StartError::BadProgram => StartError::BadMount,
        other @ (StartError::NoMemory
        | StartError::NoPersonality
        | StartError::Killed
        | StartError::SharedPage
        | StartError::BadMount) => other,
    }
}
fn not_called(why: FileEnd) -> StartError {
    no_folder(no_file(WalkEnd::File(why)))
}
fn not_mounted(why: MountError) -> StartError {
    match why {
        MountError::Killed(why) => TakeError::Killed(why).into(),
        MountError::NoMemory => StartError::NoMemory,
        // There is no more room in the table, or somebody wants a mount in `/proc`.
        MountError::TooMany | MountError::HasBirth => StartError::BadMount,
    }
}

#[cfg(test)]
mod tests;
