//! What is mounted in a container. Its first thread makes that table before the program begins, and nobody ever changes it: no program may mount.
//!
//! Every container has `/proc`, `/dev` and `/dev/shm`, as in Docker, and then what its launch asks for.
//!
//! It's made here and not as the container is admitted, because a mount's path is walked, and whoever walks may have to wait for the host.
use crate::{
    LinuxRegs,
    devices::MemDevice,
    launch::{no_file, path_of},
    linux::LinuxThread,
    listed::Listed,
    load::Steps,
    node::{Called, MountKind, Mounts, Node},
    paths::{Last, Location, Path, There, WalkEnd, walk},
    proc::Proc,
};
use carrick_arch::Arch;
use carrick_files::{
    AsTree, FileEnd, Kind, Layers, Limits, MemoryTrees, MountError, Name, New, NewKind, NewLayer,
    NewTimes, NewTree, NoLayer, OwnerBytes, SameNames, Stamps, TreeId, Whose, Writable,
};
use carrick_kernel::Secret;
use carrick_linux_abi::{
    Device, Errno, FileKind, FileSystemKind, First, Gid, MOST_MOUNTS, Mode, MountAt, MountList,
    Owner, Programs, RootIs, TreeLimit, Uid,
};
#[cfg(carrick_planted)]
use carrick_mem::Tally;
use carrick_mem::{Ref, Sys, TakeError};
use carrick_wire::{StartError, WallTime, builds_if, must, stop, wrong};
use core::{ffi::CStr, num::NonZeroU64};

/// Trees in memory, and a secret of this machine for all of them.
pub(crate) struct Trees<S: Sys> {
    its: MemoryTrees<S>,
    layers: &'static Layers<S>,
    secret: Secret,
}
impl<S: Sys> Trees<S> {
    pub(crate) const fn new(layers: &'static Layers<S>, secret: Secret) -> Trees<S> {
        Trees {
            its: MemoryTrees::new(),
            layers,
            secret,
        }
    }
}

/// Makes the whole table, and only then the process has it.
#[inline(never)]
pub(crate) fn mounts<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    asked: &First<'_>,
) -> Result<(), StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    const {
        // The root, `/proc`, `/dev` and `/dev/shm` are there too.
        builds_if(
            MOST_MOUNTS + 4 <= carrick_files::Mounts::<S>::MAX_MOUNTS,
            "a launch may ask for more than there is room for",
        )
    }
    let root = me.process.paths.now(&mut by.cx.at).root;
    let mut mounts = root_for(by, me, &root.node(), asked.root)?;
    fills(by, me, &mut mounts, asked.mounts)?;
    let mounts = Ref::new(&mut by.cx.at, &me.process.linux.mounts, mounts)?;
    me.process.paths.sees(&mut by.cx.at, mounts);
    Ok(())
}
/// All that is mounted over the root. `/proc` lists it.
#[inline(never)]
fn fills<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    mounts: &mut Mounts<S>,
    asked: MountList<'_>,
) -> Result<(), StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let proc = mount_proc(by, me, mounts)?;
    mount_devices(by, me, mounts)?;
    mount_all(by, me, mounts, asked)?;
    let listed = Listed::of(by, mounts)?;
    proc.lists(&mut by.cx.at, listed);
    Ok(())
}
/// What every container has in memory, and what this launch asks for.
#[inline(never)]
fn mount_all<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    mounts: &mut Mounts<S>,
    asked: MountList<'_>,
) -> Result<(), StartError> {
    if !wrong!(NothingIsSharedInMemory) {
        mount_memory(by, me, mounts, SHARED)?
    }
    for one in asked.iter() {
        if wrong!(NoMountIsMade) {
            break;
        }
        mount_memory(by, me, mounts, one)?
    }
    keep_memory_apart(by, me, mounts)?;
    Ok(())
}
/// A table with nothing but the root. If programs may write there, that's a layer of this container's own over its image. It counts for the container, and has
/// no limit of its own.
#[inline(never)]
fn root_for<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    image: &Node<S>,
    is: RootIs,
) -> Result<Mounts<S>, StartError> {
    if is == RootIs::ReadOnly || wrong!(EveryRootIsTheImage) {
        return Ok(Mounts::new(image.clone(), Writable::No));
    }
    let Trees { layers, secret, .. } = me.process.linux.trees;
    let tally = by.cx.process().container().tally().clone();
    #[cfg(carrick_planted)]
    let tally = if wrong!(ARootCountsForNobody) {
        Tally::new(&mut by.cx.at)?
    } else {
        tally
    };
    let new = NewLayer {
        id: TreeId::next::<S>(),
        by: tally,
        secret: *secret,
    };
    let root = image.with_a_layer(&mut by.cx.at, layers, new);
    let root = root.map_err(|why| match why {
        NoLayer::Memory(why) => StartError::from(why),
        NoLayer::NotFrozen => stop("nobody changes an image"),
    })?;
    Ok(Mounts::new(root, Writable::Yes))
}
#[inline(never)]
fn mount_proc<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    mounts: &mut Mounts<S>,
) -> Result<Ref<AsTree<Proc<S>>>, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let proc = Proc::new(
        me.process.family.member.family(),
        <S::A as Arch>::Regs::STOPPED_IN_A_CALL,
    );
    let tree = Ref::new(&mut by.cx.at, &me.process.linux.procs, AsTree(proc))?;
    let proc = tree.clone();
    let tree = Node::from_raw(Proc::root_node(tree));
    let name = must(Name::new(b"proc").ok(), "a name");
    let kind = MountKind {
        is: FileSystemKind::Proc,
        programs: Programs::NeverRun,
    };
    let (top, how) = (mounts.root(), (Writable::Yes, kind));
    let done = mounts.mount(&mut by.cx.at, top, name, None, tree, how);
    done.map(|_| proc).map_err(not_mounted)
}
/// Where memfd_create(2) makes its files. No path leads there, and only the container's memory limits it.
#[inline(never)]
fn keep_memory_apart<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    mounts: &mut Mounts<S>,
) -> Result<(), StartError> {
    let root = grow(by, me, None, OwnerBytes::of(&roots(Mode(0o1777))))?;
    let kept = mounts.keeps_apart(&mut by.cx.at, root, FileSystemKind::Memory);
    kept.map_err(not_mounted)
}
/// How much fits into `/dev`, and how much into `/dev/shm` *(Docker 26)*.
const ROOM: Option<TreeLimit> = Some(TreeLimit(
    NonZeroU64::new(64 << 20).expect("it isn't nothing"),
));
/// Where shm_open(3) makes its files. Everybody may write there, as its folder in `/dev` says.
const SHARED: MountAt<'_> = MountAt {
    path: c"/dev/shm",
    limit: ROOM,
    programs: Programs::NeverRun,
};
/// `/dev`, a tree in memory. It hides what an image has there.
#[inline(never)]
fn mount_devices<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    mounts: &mut Mounts<S>,
) -> Result<(), StartError> {
    let limit = ROOM.filter(|_| !wrong!(DevicesHaveNoLimit));
    let root = grow(by, me, limit, OwnerBytes::of(&roots(Mode(0o755))))?;
    for (device, name) in MemDevice::ALL {
        let name = must(Name::new(name).ok(), "a name");
        make_in(by, &root, name, (NewKind::Special, device.owner()))?
    }
    let shared = (NewKind::Folder, roots(Mode(0o1777)));
    make_in(by, &root, must(Name::new(b"shm").ok(), "a name"), shared)?;
    let name = must(Name::new(b"dev").ok(), "a name");
    let (top, how) = (mounts.root(), (Writable::Yes, FileSystemKind::Devices));
    let done = mounts.mount(&mut by.cx.at, top, name, None, root, how);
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
    let there = there_by_now(by, mounts, one.path.to_bytes())?;
    let called = called(by, mounts, &there)?;
    Ok(Covered { there, called })
}
#[inline(never)]
fn called<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    there: &There<S>,
) -> Result<Called<S>, StartError> {
    let called = mounts.called_by(by, &there.place).map_err(not_called)?;
    // A link may lead to the root.
    called.ok_or(StartError::BadMount)
}
/// Everybody may write in a folder that is made for a mount, as in Docker.
///
/// Bare: a path as the launch has it.
#[inline(never)]
fn there_by_now<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    path: &[u8],
) -> Result<There<S>, StartError> {
    if let Some(there) = folder(by, mounts, path)? {
        return Ok(there);
    }
    let everybodys = if wrong!(OnlyRootWritesInAMadeMount) {
        ROOTS
    } else {
        Mode(0o1777)
    };
    make_all(by, mounts, path, everybodys)?;
    folder(by, mounts, path)?.ok_or(StartError::BadMount)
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
    match leads(by, mounts, &path) {
        Ok(there) if there.attr.kind == Kind::Folder => Ok(Some(there)),
        Ok(_) | Err(WalkEnd::Refused(Errno::ENOTDIR)) => Err(StartError::BadMount),
        Err(WalkEnd::Refused(Errno::ENOENT)) => Ok(None),
        Err(why) => Err(no_folder(no_file(why))),
    }
}
#[inline(never)]
fn leads<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    path: &Path<S>,
) -> Result<There<S>, WalkEnd> {
    let [root, folder] = [(); 2].map(|()| mounts.root());
    let found = walk(by, mounts, Location { root, folder }, path, Last::Follow);
    found.and_then(|found| Ok(found.there()?))
}
/// What a launch makes is for everybody to read, and only root may write there.
const ROOTS: Mode = Mode(0o755);
/// Makes each folder on this path that isn't there. That works in a root where programs may write, and in a tree in memory that this launch has mounted
/// before. An image can't be changed.
///
/// The last one gets these rights, and only root may write in those on the way *(Docker 26, Linux 6.12)*.
///
/// Bare: a path as the launch has it.
#[inline(never)]
fn make_all<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    path: &[u8],
    last: Mode,
) -> Result<(), StartError> {
    let mut before = &b"/"[..];
    let ends = path
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, byte)| **byte == b'/');
    for end in ends.map(|(at, _)| at).chain([path.len()]) {
        let all = must(path.get(..end), "an end is in the path");
        if !is_there(by, mounts, all)? {
            let is_last = all.len() == path.len();
            let mode = if is_last { last } else { ROOTS };
            make_one(by, mounts, (before, all), mode)?
        }
        before = all
    }
    Ok(())
}
/// Makes the folder where the program begins, and says whether it may be there now. In a root that can only be read nobody makes one. Only root may write
/// there, as with `docker run --workdir`.
#[inline(never)]
pub(crate) fn makes_way<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    folder: &CStr,
) -> Result<bool, StartError> {
    let mounts = me.process.paths.mounts(&mut by.cx.at);
    if mounts.writable(&mounts.root()) == Writable::No || wrong!(NobodyMakesTheFirstFolder) {
        return Ok(false);
    }
    let rights = if wrong!(EverybodyWritesInTheFirstFolder) {
        Mode(0o1777)
    } else {
        ROOTS
    };
    match make_all(by, &mounts, folder.to_bytes(), rights) {
        Ok(()) => Ok(true),
        // A file is in the way, and that is no mount.
        Err(StartError::BadMount) => Ok(false),
        Err(why) => Err(why),
    }
}
/// Bare: a path as the launch has it.
#[inline(never)]
fn is_there<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    path: &[u8],
) -> Result<bool, StartError> {
    Ok(folder(by, mounts, path)?.is_some())
}
/// Makes the last folder of `all`. All `before` it is there.
///
/// Bare: paths as the launch has them.
#[inline(never)]
fn make_one<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    mounts: &Mounts<S>,
    (before, all): (&[u8], &[u8]),
    mode: Mode,
) -> Result<(), StartError> {
    let above = folder(by, mounts, before)?.ok_or(StartError::BadMount)?;
    let name = all.rsplit(|byte| *byte == b'/').next();
    let name = name.and_then(|name| Name::new(name).ok());
    let mode = if wrong!(AFolderForAMountIsPrivate) {
        Mode(0o700)
    } else {
        mode
    };
    let name = name.ok_or(StartError::BadMount)?;
    let new = (NewKind::Folder, roots(mode));
    let made = make_in(by, &above.place.node(), name, new);
    if wrong!(AMountThatIsNowhereIsNoProgram) {
        return made.or(Err(StartError::NotFound));
    }
    made
}
#[inline(never)]
fn make_in<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    above: &Node<S>,
    name: Name<'_>,
    (kind, owner): (NewKind<'_>, Owner),
) -> Result<(), StartError> {
    let now = by.cx.kernel().now().wall;
    let new = New {
        name,
        kind,
        runnable: false,
        owner: OwnerBytes::of(&owner),
        stamps: Stamps {
            folder: NewTimes {
                written: Some(now),
                changed: Some(now),
                ..NewTimes::default()
            },
            node: all_at(now),
        },
    };
    above.make_for_a_mount(by, new)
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
    let writable = if wrong!(AMountIsOnlyRead) {
        Writable::No
    } else {
        Writable::Yes
    };
    let how = (writable, kind);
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
    let Trees { its, secret, .. } = me.process.linux.trees;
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
pub(crate) mod tests;
