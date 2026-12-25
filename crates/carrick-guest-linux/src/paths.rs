//! From a path to what is there: path_resolution(7).
//!
//! `carrick-files` knows single names. Links, `..`, slashes and rights are Linux's, and they are here. A walk goes from name
//! to name in a loop, and keeps nothing for the next one.
//!
//! **No program leaves its root.** `..` stays there, and a link that begins with a slash begins there. Whoever adds another
//! way to get at a folder, such as `/proc/self/root` or a mount, has to think of it.
use crate::{
    Text,
    descriptors::{OpenFile, What},
    exec,
    linux::{Early, LinuxThread},
    load::{Loader, Steps},
    signal,
};
use carrick_files::{Attr, BadName, Called, FileEnd, Kind, Name, Node};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, Owner, RelativeTo};
use carrick_mem::{Array, Bytes, NoMemory, Sys};
use carrick_sync::{At, Current, Killed, Law, Level, Locked, ObjectL, Top, Until};
use carrick_wire::{must, stop, wrong};

/// The path that a program gave: 1 to 4095 bytes without a zero.
pub(crate) struct Path<S: Sys>(Array<u8, S>);
impl<S: Sys> Path<S> {
    fn is_absolute(&self) -> bool {
        self.0.starts_with(b"/")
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
    pub(crate) node: Node<S>,
    pub(crate) attr: Attr,
}
/// Where a path leads. The folder is there, or nobody would have one of these. Slice 6 needs it too, and the last name, to
/// make something new.
pub(crate) struct Found<S: Sys> {
    /// What has the last name, if anything has.
    pub(crate) there: Option<There<S>>,
    /// A folder, if it ended with a slash, or a link at its end did.
    pub(crate) wants: Wants,
}
impl<S: Sys> Found<S> {
    /// For whoever wants what is there. ENOENT if nothing is, and ENOTDIR if there's a slash behind something else than a
    /// folder.
    pub(crate) fn there(self) -> Result<There<S>, Errno> {
        what_is(self.there.as_ref().map(|there| there.attr.kind), self.wants)?;
        self.there.ok_or(Errno::ENOENT)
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
    let mut text = exec::path(cx, from)?;
    must(
        text.pop().filter(|zero| *zero == 0),
        "it ends with its zero",
    );
    let is_there = !text.is_empty() || wrong!(AnEmptyPathIsTheFolder);
    Ok(is_there.then_some(Path(text)))
}
/// The whole way, for a call that got a path. EBADF comes before all that the walk can find.
pub(crate) fn find<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: RelativeTo,
    path: Path<S>,
    last: Last,
) -> Result<Found<S>, Early> {
    let place = begin(cx, me, to, &path)?;
    let found = walk(&mut Steps::new(cx), place, path, last);
    found.map_err(|why| walk_end(cx, me, why))
}
pub(crate) fn walk_end<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: WalkEnd) -> Early {
    match why {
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
) -> Result<Place<S>, Errno> {
    // Without an image nothing is there. But a descriptor that is none is heard of first.
    let place = me.process.paths.now(&mut cx.at).ok_or(Errno::ENOENT);
    if path.is_absolute() && !wrong!(TheDescriptorIsAlwaysAsked) {
        return place;
    }
    let fd = match to {
        RelativeTo::WorkingFolder => return place,
        RelativeTo::Descriptor(fd) => fd,
        RelativeTo::Nothing => return Err(Errno::EBADF),
    };
    let file = me.process.files.open.get(&mut cx.at, fd)?;
    // The walk says ENOTDIR if it's no folder.
    let folder = node_of(&file).ok_or(Errno::ENOTDIR)?;
    Ok(Place { folder, ..place? })
}
/// What is open there, if that is in a tree. It needn't be a folder.
pub(crate) fn node_of<S: Sys>(file: &OpenFile<S>) -> Option<Node<S>> {
    match file.what() {
        What::Folder(..) if wrong!(OnlyAPlaceIsAFolder) => None,
        What::File(node, _) | What::Folder(node, _) | What::Place(node) => Some(node.clone()),
        What::Null | What::Stream(_) | What::Reading(_) | What::Writing(_) => None,
    }
}
/// What a mistake with a file is for a program. `other_kind` is what this call says of a node that is of another kind.
pub(crate) fn early<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    why: FileEnd,
    other_kind: Errno,
) -> Early {
    match why {
        FileEnd::Ended(why) => signal::ended(cx, me, why),
        FileEnd::NoMemory => Errno::ENOMEM.into(),
        FileEnd::Damaged => Errno::EIO.into(),
        FileEnd::OtherKind => other_kind.into(),
    }
}

/// From name to name. It begins at a place, so whoever starts a program can use it before there is a thread.
///
/// It breathes, so nobody calls it who has a turn that others wait for.
pub(crate) fn walk<S: Sys>(
    by: &mut impl Loader<S>,
    from: Place<S>,
    path: Path<S>,
    last: Last,
) -> Result<Found<S>, WalkEnd> {
    let Place { root, folder } = from;
    let node = if path.is_absolute() {
        root.clone()
    } else {
        folder
    };
    let attr = by.with(|at, me| node.attr(at, me, Until::default()))?;
    let mut walk = Walk {
        root,
        here: There { node, attr },
        texts: Array::new(),
        last,
        links: 0,
        wants: Wants::Anything,
    };
    by.with(|at, _| walk.goes_by(at, Words::Path(path)))?;
    let there = match walk.goes_on(by)? {
        End::Here => Some(walk.here),
        End::Nothing => None,
    };
    let wants = walk.wants;
    Ok(Found { there, wants })
}
/// As much as so many names: it takes memory for the text, and copies up to 4 KiB.
const A_LINK_COSTS: usize = 8;
/// path_resolution(7): 40, in one path.
const MOST_LINKS: u32 = 40;

struct Walk<S: Sys> {
    root: Node<S>,
    /// Where the last name led to. If that is no folder, the next name finds it out.
    here: There<S>,
    /// What is left to go: the path, and on top of it a text for each link that isn't done yet. Each has a name left.
    texts: Array<Left<S>, S>,
    last: Last,
    /// How many have been followed.
    ///
    /// Bare: a count of links.
    links: u32,
    /// What the text said whose end is the end of the way.
    wants: Wants,
}
/// What is left of a text.
struct Left<S: Sys> {
    text: Words<S>,
    /// Bare: a count of bytes.
    done: usize,
    /// Its last name ends here. Behind it are only slashes.
    ///
    /// Bare: a count of bytes.
    end: usize,
}
enum Words<S: Sys> {
    Path(Path<S>),
    Link(Bytes<S>),
}
impl<S: Sys> Words<S> {
    /// Bare: a path. [`Name`] makes the type of each part.
    fn all(&self) -> &[u8] {
        match self {
            Words::Path(path) => &path.0,
            Words::Link(way) => way,
        }
    }
}
impl<S: Sys> Left<S> {
    /// `None` if there are only slashes.
    fn of(text: Words<S>) -> Option<Left<S>> {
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
enum One {
    Name,
    Link,
    End(End),
}
enum End {
    /// The way ends here.
    Here,
    /// Its last name isn't in the folder here.
    Nothing,
}
impl<S: Sys> Walk<S> {
    /// Until no name is left, or a last one that isn't there.
    fn goes_on(&mut self, by: &mut impl Loader<S>) -> Result<End, WalkEnd> {
        loop {
            let cost = match by.with(|at, me| self.one_name(at, me))? {
                One::End(end) => return Ok(end),
                One::Name => 1,
                One::Link => A_LINK_COSTS,
            };
            if wrong!(AWalkNeverBreathes) {
                continue;
            }
            for _ in 0..cost {
                by.step()?
            }
        }
    }
    fn goes_by(&mut self, at: &mut At<'_, Top>, text: Words<S>) -> Result<(), WalkEnd> {
        if let Some(left) = Left::of(text) {
            self.texts.reserve(at, 1)?;
            must(self.texts.push(left).ok(), "there is room for it")
        }
        Ok(())
    }
    /// One name, or the end if none is left.
    fn one_name(&mut self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> Result<One, WalkEnd> {
        let Some(text) = self.texts.last() else {
            return Ok(One::End(End::Here));
        };
        if self.here.attr.kind != Kind::Folder {
            return Err(Errno::ENOTDIR.into());
        }
        may(Who::Root, &self.here.attr, Wanted::RUN)?;
        let (name, behind) = text.name();
        let is_last = behind == text.end && self.texts.len() == 1;
        let node = match name {
            b"." => None,
            b".." if self.here.node.id() == self.root.id() && !wrong!(DotsLeaveTheRoot) => None,
            b".." => Some(self.here.node.parent(at, me, Until::default())?),
            name => {
                let wants_a_folder = is_last && self.wants.or(text.wants()) == Wants::AFolder;
                let makes = matches!(self.last, Last::Make { .. });
                if wants_a_folder && makes && !wrong!(TheNameComesBeforeTheSlash) {
                    return Err(Errno::EISDIR.into());
                }
                let name = Name::new(name).map_err(no_name)?;
                let node = self.here.node.lookup(at, me, name, Until::default())?;
                if node.is_none() {
                    if !is_last {
                        return Err(Errno::ENOENT.into());
                    }
                    self.passes(behind);
                    return Ok(One::End(End::Nothing));
                }
                node
            }
        };
        self.passes(behind);
        match node {
            Some(node) => self.comes_to(at, me, node),
            None => Ok(One::Name),
        }
    }
    /// The name before led there.
    fn comes_to(
        &mut self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        node: Node<S>,
    ) -> Result<One, WalkEnd> {
        let attr = node.attr(at, me, Until::default())?;
        let goes_on = !self.texts.is_empty() || self.wants == Wants::AFolder;
        if attr.kind == Kind::Link && (goes_on || self.last.follows()) {
            return self.follows(at, me, &node);
        }
        self.here = There { node, attr };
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
    fn follows(
        &mut self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        link: &Node<S>,
    ) -> Result<One, WalkEnd> {
        self.links = self.links.saturating_add(1);
        let one_more = u32::from(wrong!(FortyOneLinks));
        if self.links > MOST_LINKS.saturating_add(one_more) {
            return Err(Errno::ELOOP.into());
        }
        if wrong!(DotsGoBackInTheText)
            && let Some((b"..", behind)) = self.texts.last().map(Left::name)
        {
            self.passes(behind);
            return Ok(One::Link);
        }
        if wrong!(ALinksSlashIsForgotten) {
            self.wants = Wants::Anything
        }
        let way = link.target(at, me, Until::default())?;
        if way.starts_with(b"/") {
            let mut root = self.root.clone();
            if wrong!(AnAbsoluteLinkLeaves) {
                while let Some(its) = root.called(at, me, Until::default())? {
                    root = its.above
                }
            }
            self.here.attr = root.attr(at, me, Until::default())?;
            self.here.node = root
        }
        self.goes_by(at, Words::Link(way))?;
        Ok(One::Link)
    }
}
/// A path has no zeros, and neither has a link's way. So a part of it can only be too long.
fn no_name(why: BadName) -> Errno {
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
/// What somebody may do with a file, or wants to. To go through a folder is `run`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Wanted {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) run: bool,
}
impl Wanted {
    pub(crate) const RUN: Wanted = Wanted {
        read: false,
        write: false,
        run: true,
    };
}
/// EACCES if not. Whether anything can be written at all, on a read-only root, is another question.
///
/// Root may do anything, but for one thing: to run a file that nobody may run. capabilities(7), `CAP_DAC_OVERRIDE`.
pub(crate) fn may(who: Who, file: &Attr, want: Wanted) -> Result<(), Errno> {
    let has = match who {
        Who::Root => Wanted {
            read: true,
            write: true,
            run: file.kind == Kind::Folder
                || file.owner.read::<Owner>().mode.lets_somebody_run()
                || wrong!(RootNeedsNoX),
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
pub(crate) struct Place<S: Sys> {
    pub(crate) root: Node<S>,
    pub(crate) folder: Node<S>,
}
impl<S: Sys> Clone for Place<S> {
    fn clone(&self) -> Self {
        let (root, folder) = (self.root.clone(), self.folder.clone());
        Place { root, folder }
    }
}
impl<S: Sys> Law for Place<S> {
    /// The folder is in the root. Whoever sets one has just come from there.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Where a process is: chdir(2). `None` if its container has no image, and then no path leads anywhere.
pub(crate) struct OfProcess<S: Sys>(Option<Locked<Place<S>, ObjectL, S>>);
impl<S: Sys> OfProcess<S> {
    /// In the root of the image.
    pub(crate) fn new(root: Option<Node<S>>) -> OfProcess<S> {
        let folder = root.clone();
        let place = root
            .zip(folder)
            .map(|(root, folder)| Place { root, folder });
        OfProcess(place.map(Locked::new))
    }
    /// For a child: fork(2). It goes its own ways from then on.
    pub(crate) fn copy<H: Level>(&self, at: &mut At<'_, H>) -> OfProcess<S> {
        OfProcess(self.now(at).map(Locked::new))
    }
    /// Both in one hold, so nobody gets the root of one moment and the folder of another.
    pub(crate) fn now<H: Level>(&self, at: &mut At<'_, H>) -> Option<Place<S>> {
        let place = self.0.as_ref()?;
        Some(place.with(at, |now, _| now.clone()))
    }
    pub(crate) fn goes_to<H: Level>(&self, at: &mut At<'_, H>, folder: Node<S>) {
        if let Some(place) = &self.0 {
            place.with(at, |now, _| now.folder = folder)
        }
    }
}

/// The names from the root down to where a process is, with a `/` in front of each and a zero at the end: getcwd(2).
/// ENAMETOOLONG for more than 4096 bytes. A process can be in such a folder all the same.
///
/// Bare: a path, as the program gets it.
pub(crate) fn way_to<S: Sys>(
    by: &mut impl Loader<S>,
    Place { root, folder }: Place<S>,
) -> Result<Array<u8, S>, WalkEnd> {
    // It climbs from folder to folder, so this grows from the end to the front.
    let (mut here, mut way) = (folder, Array::new());
    puts(by, &mut way, b"\0")?;
    while here.id() != root.id() {
        let above = by.with(|at, me| here.called(at, me, Until::default()))?;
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
    if len > exec::LONGEST_PATH && !wrong!(GetcwdLooksAtTheEnd) {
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
