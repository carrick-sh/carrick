//! From a path to what is there: path_resolution(7).
//!
//! `carrick-files` knows single names. Links, `..`, slashes and rights are Linux's, and they are here. A walk goes from name
//! to name in a loop, and keeps nothing for the next one.
//!
//! **No program leaves its root.** `..` stays there, and a link that begins with a slash begins there. Whoever adds another
//! way to get at a folder, such as `/proc/self/root` or a mount, has to think of it.
use crate::{
    Text, arguments, attributes,
    descriptors::{OpenFile, What},
    exec,
    linux::{Early, LinuxThread},
    load::{Loader, Steps},
    node::{Called, Mounts, Place},
    signal,
};
use carrick_files::{Attr, BadName, FileEnd, Kind, Name, Writable};
use carrick_kernel::Cx;
pub(crate) use carrick_linux_abi::Wanted;
use carrick_linux_abi::{Errno, FileKind, FileSystemKind, LONGEST_PATH, Mode, RelativeTo, Umask};
use carrick_mem::{Array, Bytes, NoMemory, Pool, Pooled, Ref, Sys, TakeError};
use carrick_sync::{At, Drain, Killed, Law, Level, Locked, ObjectL, Top};
use carrick_wire::{check, must, stop, wrong};
use core::{ffi::CStr, mem::replace};

/// The path that a program gave: 1 to 4095 bytes, and then its zero.
pub(crate) struct Path<S: Sys>(Array<u8, S>);
impl<S: Sys> Path<S> {
    /// One that no program gave: it came with a launch, or it is in a file. `None` if it's empty or too long.
    ///
    /// Bare: what it's put together from, one behind the other. None of them has a zero in it.
    pub(crate) fn of(at: &mut At<'_, Top>, parts: &[&[u8]]) -> Result<Option<Path<S>>, TakeError> {
        let len = parts
            .iter()
            .fold(1usize, |all, part| all.saturating_add(part.len()));
        if !(2..=LONGEST_PATH).contains(&len) {
            return Ok(None);
        }
        let mut path = Array::new();
        path.reserve(at, len)?;
        for byte in parts.iter().copied().flatten().chain(&[0]) {
            must(path.push(*byte).ok(), "there is room for all of it");
        }
        Ok(Some(Path(path)))
    }
    pub(crate) fn is_absolute(&self) -> bool {
        self.0.starts_with(b"/")
    }
    /// All but the zero.
    ///
    /// Bare: a path. [`Name`] makes the type of each part.
    pub(crate) fn names(&self) -> &[u8] {
        let zero = self.0.split_last();
        zero.map_or(&[], |(_, names)| names)
    }
    /// All before its last name, that name, and whether there's a slash behind it.
    ///
    /// Bare: a path.
    fn last_name(&self) -> (&[u8], LastName<'_>, Wants) {
        let all = self.names();
        let Some(left) = Left::<S>::of(Words::Path(all)) else {
            return (all, LastName::Root, Wants::AFolder);
        };
        let (names, wants) = (must(all.get(..left.end), "it ends there"), left.wants());
        let slash = names.iter().rposition(|byte| *byte == b'/');
        let (before, name) = names.split_at(slash.map_or(0, |slash| slash.saturating_add(1)));
        let name = match name {
            b"." => LastName::Itself,
            b".." => LastName::Above,
            name => LastName::Name(name),
        };
        (before, name, wants)
    }
    /// As whoever gave it wrote it.
    pub(crate) fn text(&self) -> &CStr {
        let text = CStr::from_bytes_with_nul(&self.0);
        must(text.ok(), "it ends with its first zero")
    }
}
/// What becomes of the last name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Last {
    /// A link is followed.
    Follow,
    /// It isn't, unless there's a slash behind it.
    Itself,
    /// For `O_CREAT`. A slash behind the name is EISDIR, before anybody looks whether something has it.
    Make { follow: bool },
}
impl Last {
    fn follows(self) -> bool {
        match self {
            Last::Follow => true,
            Last::Itself => false,
            Last::Make { follow } => follow,
        }
    }
}

/// What the text of a path says about its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wants {
    Anything,
    /// There's a slash behind it. `O_DIRECTORY` says the same.
    AFolder,
}
impl Wants {
    /// A folder, if one of the two wants that.
    pub(crate) fn or(self, other: Wants) -> Wants {
        match self {
            Wants::Anything => other,
            Wants::AFolder => Wants::AFolder,
        }
    }
}

/// Something in the tree, and what it was when the walk came by.
pub(crate) struct There<S: Sys> {
    pub(crate) place: Place<S>,
    pub(crate) attr: Attr,
}
/// A name that nothing has, and the folder that it would be in. Whoever makes something there may still find that somebody else was faster.
pub(crate) struct Free<S: Sys> {
    pub(crate) folder: Place<S>,
    name: Bytes<S>,
}
impl<S: Sys> Free<S> {
    pub(crate) fn name(&self) -> Name<'_> {
        must(Name::new(&self.name).ok(), "the walk has asked for it")
    }
}
/// What has the last name of a path.
pub(crate) enum To<S: Sys> {
    There(There<S>),
    /// Nothing has it, and somebody may want to [make](Last::Make) it.
    Free(Free<S>),
    Nothing,
}
/// Whether a device opens in this mount. Docker mounts each tree in memory so that none does, but for `/dev` itself: mount(2), `MS_NODEV`. `statfs` says so
/// too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Devices {
    Open,
    Never,
}
/// Where a path leads. The folder is there, or nobody would have one of these.
pub(crate) struct Found<S: Sys> {
    pub(crate) to: To<S>,
    /// Whether the target mount permits writes.
    pub(crate) writable: Writable,
    pub(crate) devices: Devices,
    /// Whether files can be made in the last folder.
    pub(crate) makes_files: bool,
    /// A folder, if it ended with a slash, or a link at its end did.
    pub(crate) wants: Wants,
}
impl<S: Sys> Found<S> {
    /// What kind of thing has the last name, if anything has.
    pub(crate) fn kind(&self) -> Option<Kind> {
        match &self.to {
            To::There(there) => Some(there.attr.kind),
            To::Free(_) | To::Nothing => None,
        }
    }
    /// For whoever wants what is there. ENOENT if nothing is, and ENOTDIR if there's a slash behind something else than a
    /// folder.
    pub(crate) fn there(self) -> Result<There<S>, Errno> {
        what_is(self.kind(), self.wants)?;
        match self.to {
            To::There(there) => Ok(there),
            To::Free(_) | To::Nothing => Err(Errno::ENOENT),
        }
    }
}
pub(crate) fn what_is(there: Option<Kind>, wants: Wants) -> Result<Kind, Errno> {
    let kind = there.ok_or(Errno::ENOENT)?;
    if wants == Wants::AFolder && kind != Kind::Folder && !wrong!(ASlashIsForgotten) {
        return Err(Errno::ENOTDIR);
    }
    Ok(kind)
}

/// Why a walk has come to nothing.
#[derive(Debug)]
pub(crate) enum WalkEnd {
    Refused(Errno),
    File(FileEnd),
    Killed,
}
impl From<Errno> for WalkEnd {
    fn from(why: Errno) -> WalkEnd {
        WalkEnd::Refused(why)
    }
}
impl From<FileEnd> for WalkEnd {
    fn from(why: FileEnd) -> WalkEnd {
        WalkEnd::File(why)
    }
}
impl From<TakeError> for WalkEnd {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoMemory.into(),
            TakeError::Killed(why) => why.into(),
        }
    }
}
impl From<NoMemory> for WalkEnd {
    fn from(_: NoMemory) -> WalkEnd {
        Errno::ENOMEM.into()
    }
}
impl From<Killed> for WalkEnd {
    fn from(_: Killed) -> WalkEnd {
        WalkEnd::Killed
    }
}

/// The path that a program gave. `None` if it's empty. Most calls say ENOENT then, and some take it.
pub(crate) fn path_of<S: Sys>(cx: &mut Cx<'_, S>, from: Text) -> Result<Option<Path<S>>, Early> {
    let path = Path(exec::path(cx, from)?);
    let is_there = !path.names().is_empty() || wrong!(AnEmptyPathIsTheFolder);
    Ok(is_there.then_some(path))
}
/// The whole way, for a call that got a path. EBADF comes before all that the walk can find.
pub(crate) fn find<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: &Path<S>,
    last: Last,
) -> Result<Found<S>, Early> {
    let location = begin(cx, me, to, path)?;
    let mounts = me.process.paths.mounts(&mut cx.at);
    let found = walk(&mut Steps::new(cx, me), &mounts, location, path, last);
    found.map_err(|why| walk_end(cx, me, why))
}
/// The same for whoever wants [what is there](Found::there).
#[inline(never)]
pub(crate) fn find_there<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: &Path<S>,
    last: Last,
) -> Result<There<S>, Early> {
    Ok(find(cx, me, to, path, last)?.there()?)
}
pub(crate) fn walk_end<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: WalkEnd) -> Early {
    match why {
        WalkEnd::Refused(Errno::ENOMEM) | WalkEnd::File(FileEnd::NoMemory)
            if wrong!(NoMemoryIsNoFile) =>
        {
            Errno::ENOENT.into()
        }
        WalkEnd::Refused(why) => why.into(),
        WalkEnd::File(why) => early(cx, me, why, Errno::ENOTDIR),
        WalkEnd::Killed => Early::Dying,
    }
}
/// The process's root, and where this walk stands first.
fn begin<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: &Path<S>,
) -> Result<Location<S>, Errno> {
    let location = me.process.paths.now(&mut cx.at);
    if path.is_absolute() && !wrong!(TheDescriptorIsAlwaysAsked) {
        return Ok(location);
    }
    let fd = match to {
        RelativeTo::WorkingFolder => return Ok(location),
        RelativeTo::Descriptor(fd) => fd,
        RelativeTo::Nothing => return Err(Errno::EBADF),
    };
    let file = me.process.files.open.get(&mut cx.at, fd)?;
    // The walk says ENOTDIR if it's no folder.
    let folder = place_of(&file).ok_or(Errno::ENOTDIR)?;
    Ok(Location { folder, ..location })
}
/// What is open there, if that is in a tree. It needn't be a folder.
pub(crate) fn place_of<S: Sys>(file: &OpenFile<S>) -> Option<Place<S>> {
    match file.what() {
        What::Folder(..) if wrong!(OnlyAPlaceIsAFolder) => None,
        What::File(place, _) | What::Folder(place, _) | What::Place(place) => Some(place.clone()),
        What::Named(named) => Some(named.place().clone()),
        What::Device(..)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Signals(_)
        | What::Socket(_) => None,
    }
}
/// What a mistake with a file is for a program. `other_kind` is what this call says of a node that is of another kind.
pub(crate) fn early<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    why: FileEnd,
    other_kind: Errno,
) -> Early {
    match why {
        FileEnd::Ended(why) => signal::NotYet::from(why).without_a_signal(),
        FileEnd::NoMemory => Errno::ENOMEM.into(),
        FileEnd::Damaged => Errno::EIO.into(),
        FileEnd::OtherKind => other_kind.into(),
        FileEnd::Gone => Errno::ESRCH.into(),
        FileEnd::Perm => Errno::EPERM.into(),
        FileEnd::Denied => Errno::EACCES.into(),
        FileEnd::TooLong => Errno::ENAMETOOLONG.into(),
    }
}

/// Recorded parent folder and final component name from a walk, used to build `/proc/<pid>/exe`.
struct LastStep<S: Sys> {
    parent: Place<S>,
    name: Bytes<S>,
}

/// From name to name. It begins at a location, so whoever starts a program can use it before there is a thread.
///
/// It breathes, so nobody calls it who has a turn that others wait for.
pub(crate) fn walk<S: Sys>(
    by: &mut impl Loader<S>,
    mounts: &Mounts<S>,
    from: Location<S>,
    path: &Path<S>,
    last: Last,
) -> Result<Found<S>, WalkEnd> {
    walk_inner(by, mounts, from, path.names(), last, None)
}

/// Like [`walk`], also writing the canonical absolute path of the found file (without a NUL byte)
/// into `exe` for `/proc/<pid>/exe`. A path longer than `PATH_MAX` (4,096 bytes) is recorded as
/// [`ExePath::TooLong`] so `execve` still succeeds and only `readlink` reports `ENAMETOOLONG`.
#[inline(never)]
pub(crate) fn walk_way<S: Sys>(
    by: &mut impl Loader<S>,
    mounts: &Mounts<S>,
    from: Location<S>,
    path: &Path<S>,
    last: Last,
    exe: &mut Option<crate::about::ExePath<S>>,
) -> Result<Found<S>, WalkEnd> {
    let root = from.root.clone();
    let mut step = None;
    // It's large, and stays where the caller wants it: a `?` would have a copy of its own here.
    let found = walk_inner(by, mounts, from, path.names(), last, Some(&mut step));
    if let Ok(it) = &found
        && it.kind().is_some()
        && let Some(step) = step
    {
        *exe = Some(build_way(by, mounts, root, step)?);
    }
    found
}

#[inline(never)]
fn build_way<S: Sys>(
    by: &mut impl Loader<S>,
    mounts: &Mounts<S>,
    root: Place<S>,
    LastStep { parent, name }: LastStep<S>,
) -> Result<crate::about::ExePath<S>, WalkEnd> {
    let mut full = match way_to(
        by,
        mounts,
        Location {
            root,
            folder: parent,
        },
    ) {
        Ok(full) => full,
        Err(WalkEnd::Refused(Errno::ENAMETOOLONG)) if !wrong!(ExecFailsOnLongExePath) => {
            return Ok(crate::about::ExePath::TooLong);
        }
        Err(why) => return Err(why),
    };
    // `way_to` ends with a NUL byte; strip it before appending the file name.
    let _ = full.pop();
    let needs_slash = full.last() != Some(&b'/');
    let final_len = full
        .len()
        .saturating_add(usize::from(needs_slash))
        .saturating_add(name.len());
    // Include the NUL terminator in the PATH_MAX check, matching `way_to` / Linux.
    if final_len.saturating_add(1) > LONGEST_PATH {
        if wrong!(ExecFailsOnLongExePath) {
            return Err(Errno::ENAMETOOLONG.into());
        }
        return Ok(crate::about::ExePath::TooLong);
    }
    if needs_slash {
        by.with(|at, _| full.reserve(at, 1))?;
        must(full.push(b'/').ok(), "room reserved");
    }
    by.with(|at, _| full.reserve(at, name.len()))?;
    for &byte in &*name {
        must(full.push(byte).ok(), "room reserved");
    }
    Ok(crate::about::ExePath::Path(
        by.with(|at, _| Bytes::from_array(full).share(at))?,
    ))
}

#[inline(never)]
fn record_last_step<S: Sys>(
    by: &mut impl Loader<S>,
    slot: &mut Option<LastStep<S>>,
    parent: &Place<S>,
    name: Name<'_>,
) -> Result<(), WalkEnd> {
    let saved = by.with(|at, _| Bytes::new(at, name.bytes()))?;
    *slot = Some(LastStep {
        parent: parent.clone(),
        name: saved,
    });
    Ok(())
}

/// The last name of a path that leads to a folder's name, and not to what has it.
pub(crate) enum LastName<'p> {
    Name(
        /// Bare: whoever needs it asks whether it can be a [`Name`]. Linux says at a place of its own, for each call, that it's too long.
        &'p [u8],
    ),
    /// `.`
    Itself,
    /// `..`
    Above,
    /// There are only slashes.
    Root,
}
/// For a call that makes a name or takes one away. **A link at the end is never followed,** not even with a slash behind it *(asked: `mkdir`, `rmdir`,
/// `unlink`)*.
pub(crate) struct ToAName<'p, S: Sys> {
    pub(crate) folder: Place<S>,
    pub(crate) name: LastName<'p>,
    pub(crate) wants: Wants,
}
/// Only the folder is walked to. What the name is in there, nobody has asked yet.
#[inline(never)]
pub(crate) fn find_name<'p, S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: &'p Path<S>,
) -> Result<ToAName<'p, S>, Early> {
    let (before, name, wants) = path.last_name();
    let from = begin(cx, me, to, path)?;
    let mounts = me.process.paths.mounts(&mut cx.at);
    let by = &mut Steps::new(cx, me);
    let folder = find_folder(by, &mounts, from, before);
    Ok(ToAName {
        folder: folder.map_err(|why| walk_end(cx, me, why))?,
        name,
        wants,
    })
}
/// A folder in which somebody may look for a name.
///
/// Bare: the beginning of a path.
#[inline(never)]
fn find_folder<S: Sys>(
    by: &mut impl Loader<S>,
    mounts: &Mounts<S>,
    from: Location<S>,
    before: &[u8],
) -> Result<Place<S>, WalkEnd> {
    let found = walk_inner(by, mounts, from, before, Last::Follow, None)?;
    let there = found.there()?;
    if there.attr.kind != Kind::Folder {
        return Err(Errno::ENOTDIR.into());
    }
    may(Who::Root, &there.attr, Wanted::RUN)?;
    Ok(there.place)
}

/// Bare: a path, or its beginning.
#[inline(never)]
fn walk_inner<S: Sys>(
    by: &mut impl Loader<S>,
    mounts: &Mounts<S>,
    from: Location<S>,
    path: &[u8],
    last: Last,
    step: Option<&mut Option<LastStep<S>>>,
) -> Result<Found<S>, WalkEnd> {
    match Walk::begins(by, (mounts, from), path, last, step) {
        Ok(walk) => walk.finds(by),
        Err(why) => Err(why),
    }
}
/// As much as so many names: it takes memory for the text, and copies up to 4 KiB.
const A_LINK_COSTS: usize = 8;
/// path_resolution(7): 40, in one path.
const MOST_LINKS: u32 = 40;

struct Walk<'p, 'm, S: Sys> {
    mounts: &'m Mounts<S>,
    root: Place<S>,
    /// Where the last name led to. If that is no folder, the next name finds it out.
    here: There<S>,
    /// What is left to go: the path, and on top of it a text for each link that isn't done yet. Each has a name left.
    texts: Array<Left<'p, S>, S>,
    last: Last,
    /// How many have been followed.
    ///
    /// Bare: a count of links.
    links: u32,
    /// What the text said whose end is the end of the way.
    wants: Wants,
    step: Option<&'m mut Option<LastStep<S>>>,
}
impl<'p, 'm, S: Sys> Walk<'p, 'm, S> {
    /// Bare: a path, or its beginning. An empty one is where the walk begins.
    #[inline(never)]
    fn begins(
        by: &mut impl Loader<S>,
        (mounts, Location { root, folder }): (&'m Mounts<S>, Location<S>),
        path: &'p [u8],
        last: Last,
        step: Option<&'m mut Option<LastStep<S>>>,
    ) -> Result<Self, WalkEnd> {
        let place = if path.starts_with(b"/") {
            root.clone()
        } else {
            folder
        };
        let attr = place.attr_by(by)?;
        let mut texts = Array::new();
        by.with(|at, _| goes_by(&mut texts, at, Words::Path(path)))?;
        Ok(Walk {
            mounts,
            root,
            here: There { place, attr },
            texts,
            last,
            links: 0,
            wants: Wants::Anything,
            step,
        })
    }
    fn finds(mut self, by: &mut impl Loader<S>) -> Result<Found<S>, WalkEnd> {
        match self.arrives(by) {
            Ok(end) => Ok(self.ends(end)),
            Err(why) => Err(self.has_gone(why)),
        }
    }
    /// What it has found, once it has gone all of its way.
    ///
    /// On a stack frame of its own: what it says is large, and the walk waits from deep enough without room for that (#6012).
    #[inline(never)]
    fn ends(self, end: End<S>) -> Found<S> {
        let writable = self.mounts.writable(&self.here.place);
        let makes_files = self.here.place.can().makes.files;
        let is = self.mounts.kind_of(&self.here.place).is;
        let devices = if is == FileSystemKind::Memory && !wrong!(ADeviceOpensAnywhere) {
            Devices::Never
        } else {
            Devices::Open
        };
        let to = match end {
            End::Here => To::There(self.here),
            End::Free(name) => To::Free(Free {
                folder: self.here.place,
                name,
            }),
            End::Nothing => To::Nothing,
        };
        Found {
            to,
            writable,
            devices,
            makes_files,
            wants: self.wants,
        }
    }
    /// Goes all of it.
    #[inline(never)]
    fn arrives(&mut self, by: &mut impl Loader<S>) -> Result<End<S>, WalkEnd> {
        let end = self.goes_on(by)?;
        if matches!(end, End::Here) {
            (self.here.place).alive_by(by, carrick_files::Asks::Stands)?;
        }
        Ok(end)
    }
    /// A walk finds a name, and somebody removes it before the next step. That is as if it had never been there: ENOENT. Only where things
    /// [go by themselves](carrick_files::Lasts::MayGo), as what is told of a process, it's ESRCH.
    ///
    /// A mount's folder and the root of what is mounted stay. So what has gone is in the tree where the walk is.
    fn has_gone(&self, why: WalkEnd) -> WalkEnd {
        match why {
            WalkEnd::File(FileEnd::Gone)
                if !self.here.place.may_go() && !wrong!(ANameThatGoesIsAProcess) =>
            {
                Errno::ENOENT.into()
            }
            WalkEnd::File(_) | WalkEnd::Refused(_) | WalkEnd::Killed => why,
        }
    }
}
/// What is left of a text.
struct Left<'p, S: Sys> {
    text: Words<'p, S>,
    /// Bare: a count of bytes.
    done: usize,
    /// Its last name ends here. Behind it are only slashes.
    ///
    /// Bare: a count of bytes.
    end: usize,
}
enum Words<'p, S: Sys> {
    Path(
        /// Bare: a path. [`Name`] makes the type of each part.
        &'p [u8],
    ),
    Link(Bytes<S>),
}
impl<S: Sys> Words<'_, S> {
    /// Bare: a path. [`Name`] makes the type of each part.
    fn all(&self) -> &[u8] {
        match self {
            Words::Path(path) => path,
            Words::Link(way) => way,
        }
    }
}
impl<'p, S: Sys> Left<'p, S> {
    /// `None` if there are only slashes.
    fn of(text: Words<'p, S>) -> Option<Left<'p, S>> {
        let last = text.all().iter().rposition(|byte| *byte != b'/')?;
        let (done, end) = (0, last.saturating_add(1));
        Some(Left { text, done, end })
    }
    /// The next name, and the place behind it.
    ///
    /// Bare: a name that nobody has looked at yet, and a count of bytes.
    fn name(&self) -> (&[u8], usize) {
        const LEFT: &str = "each text has a name left";
        let left = must(self.text.all().get(self.done..self.end), LEFT);
        let first = must(left.iter().position(|byte| *byte != b'/'), LEFT);
        let left = must(left.get(first..), LEFT);
        let slash = left.iter().position(|byte| *byte == b'/');
        let (name, rest) = must(left.split_at_checked(slash.unwrap_or(left.len())), LEFT);
        (name, self.end.saturating_sub(rest.len()))
    }
    fn wants(&self) -> Wants {
        if self.end < self.text.all().len() {
            Wants::AFolder
        } else {
            Wants::Anything
        }
    }
}
/// What a walk has come to. Where that is, it knows itself: [`Walk::here`] is large, and each copy would lie on a small stack.
enum One<S: Sys> {
    Name,
    /// The way goes on where this link leads.
    Link(Place<S>),
    End(End<S>),
}
enum End<S: Sys> {
    /// The way ends here.
    Here,
    /// Its last name isn't in the folder here.
    Nothing,
    /// The same, and somebody wants to make that one.
    Free(Bytes<S>),
}
/// One more text, if it has a name.
fn goes_by<'p, S: Sys>(
    texts: &mut Array<Left<'p, S>, S>,
    at: &mut At<'_, Top>,
    text: Words<'p, S>,
) -> Result<(), WalkEnd> {
    if let Some(left) = Left::of(text) {
        texts.reserve(at, 1)?;
        must(texts.push(left).ok(), "there is room for it")
    }
    Ok(())
}
impl<'p, S: Sys> Walk<'p, '_, S> {
    /// Until no name is left, or a last one that isn't there.
    ///
    /// A name and a link have a stack frame each, one after the other. Either may wait, and would have the other's room below it (#6012).
    fn goes_on(&mut self, by: &mut impl Loader<S>) -> Result<End<S>, WalkEnd> {
        loop {
            let cost = match self.one_name(by)? {
                One::End(end) => return Ok(end),
                One::Name => 1,
                One::Link(link) => {
                    self.follows(by, &link)?;
                    A_LINK_COSTS
                }
            };
            if wrong!(AWalkNeverBreathes) {
                continue;
            }
            for _ in 0..cost {
                by.step()?
            }
        }
    }
    /// One name, or the end if none is left.
    #[inline(never)]
    fn one_name(&mut self, by: &mut impl Loader<S>) -> Result<One<S>, WalkEnd> {
        let Some(text) = self.texts.last() else {
            return Ok(One::End(End::Here));
        };
        if self.here.attr.kind != Kind::Folder {
            return Err(Errno::ENOTDIR.into());
        }
        may(Who::Root, &self.here.attr, Wanted::RUN)?;
        if !wrong!(WalkSkipsAliveCheck) {
            self.here.place.alive_by(by, carrick_files::Asks::Stands)?;
        }
        let (name, behind) = text.name();
        let is_last = behind == text.end && self.texts.len() == 1;
        let place = match name {
            b"." => None,
            b".." if self.here.place.same(&self.root) && !wrong!(DotsLeaveTheRoot) => None,
            b".." => Some(self.mounts.parent_by(by, &self.here.place)?),
            name => {
                let wants_a_folder = is_last && self.wants.or(text.wants()) == Wants::AFolder;
                let makes = matches!(self.last, Last::Make { .. });
                if wants_a_folder && makes && !wrong!(TheNameComesBeforeTheSlash) {
                    return Err(Errno::EISDIR.into());
                }
                let name = Name::new(name).map_err(no_name)?;
                let place = self.mounts.lookup_by(by, &self.here.place, name)?;
                if place.is_none() {
                    if !is_last {
                        return Err(Errno::ENOENT.into());
                    }
                    let end = self.comes_to_nothing(by, name);
                    self.passes(behind);
                    return end;
                }
                if is_last && let Some(slot) = self.step.as_deref_mut() {
                    record_last_step(by, slot, &self.here.place, name)?;
                }
                place
            }
        };
        self.passes(behind);
        match place {
            Some(place) => self.comes_to(by, place),
            None => Ok(One::Name),
        }
    }
    /// Nothing has the last name.
    #[inline(never)]
    fn comes_to_nothing(&self, by: &mut impl Loader<S>, name: Name<'_>) -> Result<One<S>, WalkEnd> {
        Ok(One::End(match self.last {
            Last::Make { .. } => End::Free(by.with(|at, _| Bytes::new(at, name.bytes()))?),
            Last::Follow | Last::Itself => End::Nothing,
        }))
    }
    /// The name before led there.
    fn comes_to(&mut self, by: &mut impl Loader<S>, place: Place<S>) -> Result<One<S>, WalkEnd> {
        let attr = place.attr_by(by)?;
        let goes_on = !self.texts.is_empty() || self.wants == Wants::AFolder;
        if attr.kind == Kind::Link && (goes_on || self.last.follows()) {
            return Ok(One::Link(place));
        }
        self.here = There { place, attr };
        Ok(One::Name)
    }
    /// The text on top is done up to that place.
    ///
    /// Bare: a count of bytes.
    fn passes(&mut self, behind: usize) {
        let Some(text) = self.texts.last_mut() else {
            return;
        };
        text.done = behind;
        if behind == text.end {
            let wants = text.wants();
            drop(self.texts.pop());
            if self.texts.is_empty() {
                self.wants = self.wants.or(wants)
            }
        }
    }
    /// A link's own folder is where its way begins, unless that begins with a slash.
    #[inline(never)]
    fn follows(&mut self, by: &mut impl Loader<S>, link: &Place<S>) -> Result<(), WalkEnd> {
        self.links = self.links.saturating_add(1);
        let one_more = u32::from(wrong!(FortyOneLinks));
        if self.links > MOST_LINKS.saturating_add(one_more) {
            return Err(Errno::ELOOP.into());
        }
        if wrong!(DotsGoBackInTheText)
            && let Some((b"..", behind)) = self.texts.last().map(Left::name)
        {
            self.passes(behind);
            return Ok(());
        }
        if wrong!(ALinksSlashIsForgotten) {
            self.wants = Wants::Anything
        }
        let way = link.target_by(by).map_err(|why| match why {
            FileEnd::Gone => WalkEnd::Refused(Errno::ENOENT),
            FileEnd::Denied => WalkEnd::Refused(Errno::EACCES),
            FileEnd::TooLong => WalkEnd::Refused(Errno::ENAMETOOLONG),
            other @ (FileEnd::Ended(_)
            | FileEnd::NoMemory
            | FileEnd::Damaged
            | FileEnd::OtherKind
            | FileEnd::Perm) => WalkEnd::File(other),
        })?;
        if let Some(slot) = self.step.as_deref_mut() {
            *slot = None;
        }
        if way.starts_with(b"/") {
            let mut root = self.root.clone();
            if wrong!(AnAbsoluteLinkLeaves) {
                root = self.mounts.root()
            }
            self.here.attr = root.attr_by(by)?;
            self.here.place = root
        }
        by.with(|at, _| goes_by(&mut self.texts, at, Words::Link(way)))
    }
}
/// A path has no zeros, and neither has a link's way. So a part of it can only be too long.
pub(crate) fn no_name(why: BadName) -> Errno {
    match why {
        BadName::TooLong => Errno::ENAMETOOLONG,
        BadName::Empty | BadName::Dots | BadName::HasSlash | BadName::HasZero => {
            stop("a part of a path is a name")
        }
    }
}

/// Who asks. In this slice every program is root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Who {
    Root,
}
/// EACCES if not, and EIO if the image is damaged there. Whether anything can be written at all, on a read-only root, is another question.
///
/// Root may do anything, but for one thing: to run a file that nobody may run. capabilities(7), `CAP_DAC_OVERRIDE`.
pub(crate) fn may(who: Who, file: &Attr, want: Wanted) -> Result<(), Errno> {
    may_with(who, attributes::mode_of(file)?, want)
}
/// The same for something that is in no image, such as a pipe.
pub(crate) fn may_with(who: Who, file: Mode, want: Wanted) -> Result<(), Errno> {
    let has = match who {
        Who::Root => Wanted {
            read: true,
            write: true,
            run: file.is_a(FileKind::Folder) || file.lets_somebody_run() || wrong!(RootNeedsNoX),
        },
    };
    let all = [
        (want.read, has.read),
        (want.write, has.write),
        (want.run, has.run),
    ];
    if all.iter().any(|(wants, has)| *wants && !has) {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// A root, and a folder to begin in.
pub(crate) struct Location<S: Sys> {
    pub(crate) root: Place<S>,
    pub(crate) folder: Place<S>,
}
impl<S: Sys> Clone for Location<S> {
    fn clone(&self) -> Self {
        let (root, folder) = (self.root.clone(), self.folder.clone());
        Location { root, folder }
    }
}
/// Where a process is, and what it takes off the rights of a new file: chdir(2) and umask(2). Real Linux keeps the two together, and two processes
/// may have one of these: `CLONE_FS`. It's theirs then for as long as either of them lives, also after an `execve` *(record: `clone-folder`)*.
pub(crate) struct Stand<S: Sys>(Locked<Now<S>, ObjectL, S>);
struct Now<S: Sys> {
    /// So many processes stand in it: [`OfProcess::comes`] and [`OfProcess::leaves`].
    ///
    /// Bare: a count of processes.
    processes: usize,
    /// The container's table, which never changes. `None` until the [first thread has made it](crate::mounting), before its program begins.
    mounts: Option<Ref<Mounts<S>>>,
    /// `None` once the last process has left.
    location: Option<Location<S>>,
    mask: Umask,
}
impl<S: Sys> Law for Now<S> {
    /// The folder is in the root. Whoever sets one has just come from there. And any mask will do.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Stand<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Whose folder and umask a child has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stands {
    /// Its own, which begin as its parent's are now.
    ByItself,
    /// Its parent's, from now on: `CLONE_FS`.
    WithItsParent,
}
/// Nobody asks where a process is once all of its threads have gone.
const GONE: &str = "a process is somewhere until it ends";
/// Where a process stands, and the container's mount table.
pub(crate) struct OfProcess<S: Sys> {
    stand: Ref<Stand<S>>,
    counts: Locked<Counts, ObjectL, S>,
}
/// Whether this process is one of those that [stand there](Now::processes). Only the process itself knows, and not its family: a child may never have
/// begun, and then nobody else can say for it that it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counts {
    No,
    Yes,
}
impl Law for Counts {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfProcess<S> {
    fn at(stand: Ref<Stand<S>>) -> Self {
        let counts = Locked::new(Counts::No);
        OfProcess { stand, counts }
    }
    /// In the root, with the usual umask. Nothing is mounted yet, and until [`sees`](OfProcess::sees) nobody may ask for a mount.
    pub(crate) fn new(
        at: &mut At<'_, Top>,
        pool: &'static Pool<Stand<S>>,
        root: Place<S>,
    ) -> Result<OfProcess<S>, TakeError> {
        let folder = root.clone();
        let now = Now {
            processes: 0,
            mounts: None,
            location: Some(Location { root, folder }),
            mask: Umask::USUAL,
        };
        let stand = Ref::new(at, pool, Stand(Locked::new(now)))?;
        Ok(Self::at(stand))
    }
    /// From now on these are its mounts. That happens once, in one step, and before it has a second thread or a child: so nobody ever sees a table that isn't
    /// finished.
    pub(crate) fn sees<H: Level>(&self, at: &mut At<'_, H>, mounts: Ref<Mounts<S>>) {
        let before = (self.stand.0).with(at, |now, _| now.mounts.replace(mounts));
        check(before.is_none(), "a container's mounts never change")
    }
    /// For a child: fork(2) and clone(2). It has the mount table with its parent.
    pub(crate) fn copy(
        &self,
        at: &mut At<'_, Top>,
        pool: &'static Pool<Stand<S>>,
        stands: Stands,
    ) -> Result<OfProcess<S>, TakeError> {
        let shares = match stands {
            Stands::WithItsParent => !wrong!(CloneFsIsForgotten),
            Stands::ByItself => wrong!(EveryChildStandsWithItsParent),
        };
        let stand = match shares {
            true => self.stand.clone(),
            false => {
                let mut now = self.stand.0.with(at, |now, _| Now {
                    processes: if wrong!(ACopyIsCountedTwice) {
                        now.processes
                    } else {
                        0
                    },
                    mounts: now.mounts.clone(),
                    location: now.location.clone(),
                    mask: now.mask,
                });
                if wrong!(AChildHasTheUsualMask) {
                    now.mask = Umask::USUAL
                }
                Ref::new(at, pool, Stand(Locked::new(now)))?
            }
        };
        Ok(Self::at(stand))
    }
    /// The process stands here from now on. Only its object can take that back, so it has to be there: if there's no memory for that, nobody would.
    pub(crate) fn comes(&self, at: &mut At<'_, Top>) {
        self.counts.with(at, |counts, _| *counts = Counts::Yes);
        (self.stand.0).with(at, |now, _| {
            if now.processes == 0 || !wrong!(ASharedFolderCountsOnce) {
                now.processes = now.processes.saturating_add(1)
            }
        })
    }
    pub(crate) fn mounts<H: Level>(&self, at: &mut At<'_, H>) -> Ref<Mounts<S>> {
        let mounts = (self.stand.0).with(at, |now, _| now.mounts.clone());
        must(mounts, "the first thread has made the table")
    }
    /// Both in one hold, so nobody gets the root of one moment and the folder of another.
    pub(crate) fn now<H: Level>(&self, at: &mut At<'_, H>) -> Location<S> {
        let location = self.stand.0.with(at, |now, _| now.location.clone());
        must(location, GONE)
    }
    /// What it takes off the rights of a new file now.
    pub(crate) fn mask<H: Level>(&self, at: &mut At<'_, H>) -> Umask {
        self.stand.0.with(at, |now, _| now.mask)
    }
    pub(crate) fn goes_to<H: Level>(&self, at: &mut At<'_, H>, folder: Place<S>) {
        // The old one goes once the lock is open.
        let _old = (self.stand.0).with(at, |now, _| {
            let location = must(now.location.as_mut(), GONE);
            replace(&mut location.folder, folder)
        });
    }
    /// The process has come to its end, and the last one lets go of the folder and of the mounts. A removed folder keeps the one that it was in, and a tree in
    /// memory may have a great many names. Both [end in parts](carrick_kernel::finishes), and only a thread can finish that. So it has to happen while the last
    /// one is there, and not when this object goes.
    ///
    /// Whoever never was a process leaves when its object goes, and beside it stands the one that wanted it. For all others that comes a second time, and is
    /// nothing any more.
    pub(crate) fn leaves<H: Level>(&self, at: &mut At<'_, H>) {
        if (self.counts).with(at, |counts, _| replace(counts, Counts::No)) == Counts::No {
            return;
        }
        let _all = (self.stand.0).with(at, |now, _| {
            now.processes = now.processes.saturating_sub(1);
            let is_last = now.processes == 0 || wrong!(TheFirstToEndTakesTheFolder);
            is_last.then(|| (now.location.take(), now.mounts.take()))
        });
    }
}
arguments! {
    pub(crate) struct UmaskArgs { mask: Umask }
}
/// umask(2). It answers the mask from before.
pub(crate) fn umask<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: UmaskArgs,
) -> Result<Umask, Early> {
    let new = args.mask.read();
    let stand = &me.process.paths.stand;
    Ok((stand.0).with(&mut cx.at, |now, _| replace(&mut now.mask, new)))
}

/// The names from the root down to where a process is, with a `/` in front of each and a zero at the end: getcwd(2).
/// ENAMETOOLONG for more than 4096 bytes. A process can be in such a folder all the same.
///
/// Bare: a path, as the program gets it.
pub(crate) fn way_to<S: Sys>(
    by: &mut impl Loader<S>,
    mounts: &Mounts<S>,
    Location { root, folder }: Location<S>,
) -> Result<Array<u8, S>, WalkEnd> {
    // Check whether the starting folder may still be named (`Asks::Named`) before climbing:
    // `above` takes the last part off the key without looking up any entity, so a gone
    // `/proc/<pid>` or `/proc/P/task/T` returns ENOENT here while `/proc/T/task/U` (where T has
    // gone and U lives) still returns `/proc/T/task/U`.
    let asks = if wrong!(GetcwdAsksStands) {
        carrick_files::Asks::Stands
    } else {
        carrick_files::Asks::Named
    };
    folder.alive_by(by, asks).map_err(|why| match why {
        FileEnd::Gone => WalkEnd::Refused(Errno::ENOENT),
        other @ (FileEnd::Ended(_)
        | FileEnd::NoMemory
        | FileEnd::Damaged
        | FileEnd::OtherKind
        | FileEnd::Perm
        | FileEnd::Denied
        | FileEnd::TooLong) => WalkEnd::File(other),
    })?;
    // It climbs from folder to folder, so this grows from the end to the front.
    let (mut here, mut way) = (folder, Array::new());
    puts(by, &mut way, b"\0")?;
    while !here.same(&root) {
        let above = mounts.called_by(by, &here).map_err(|why| match why {
            FileEnd::Gone => WalkEnd::Refused(Errno::ENOENT),
            other @ (FileEnd::Ended(_)
            | FileEnd::NoMemory
            | FileEnd::Damaged
            | FileEnd::OtherKind
            | FileEnd::Perm
            | FileEnd::Denied
            | FileEnd::TooLong) => WalkEnd::File(other),
        })?;
        let Some(Called { above, name }) = above else {
            break;
        };
        puts(by, &mut way, &name)?;
        puts(by, &mut way, b"/")?;
        here = above;
        by.step()?
    }
    if way.len() == 1 {
        puts(by, &mut way, b"/")?
    }
    way.reverse();
    Ok(way)
}
/// Bare: a path from its end to its beginning, and the next part of it.
fn puts<S: Sys>(
    by: &mut impl Loader<S>,
    way: &mut Array<u8, S>,
    part: &[u8],
) -> Result<(), WalkEnd> {
    let len = way.len().saturating_add(part.len());
    if len > LONGEST_PATH && !wrong!(GetcwdLooksAtTheEnd) {
        return Err(Errno::ENAMETOOLONG.into());
    }
    by.with(|at, _| way.reserve(at, part.len()))?;
    for byte in part.iter().rev() {
        must(way.push(*byte).ok(), "there is room for all of it")
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
