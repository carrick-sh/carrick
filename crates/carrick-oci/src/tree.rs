//! The files of an image, out of all its layers.
//!
//! Each layer is first read into a tree of its own, and that is laid over what those below it have made. So a mark that
//! removes something can't touch what its own layer brings, whichever comes first, and a name that was removed is free
//! again. Docker does it the same way.
//!
//! This makes no file on the host, and no name from an archive ever gets to the host's file system.
use crate::{
    Error, Image, Layer, Watch,
    tar::{Archive, Head, LONGEST_PATH, What},
    unpack::{Allowed, Unpacked},
};
use carrick_wire::wrong;
use std::{
    collections::{BTreeMap, BTreeSet, btree_map, btree_set},
    io::{self, BufRead, Read},
    mem,
};

/// How much an image may take when somebody unpacks it. It's packed so well that a small one may have no end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeLimits {
    /// The most bytes that may come out of all its layers together, also of files that a later layer removes.
    pub unpacked: u64,
    /// The most bytes of memory that all names together may take, with what belongs to each file beside its contents. A
    /// file counts for 512 bytes, and each of its names for 512 bytes and the length of the whole way. Files that a later
    /// layer removes count too, and so does everything that a layer says twice. Beside that, up to 16 MiB are for the layer
    /// that is being read.
    ///
    /// It's the limit for the work with the names too. So an extended head counts like a name, and so does each link on the
    /// way to a file, every time that somebody follows it.
    pub names: u64,
}

impl Default for TreeLimits {
    /// All images of a machine have 16 GiB together. The layers may have more, because later ones replace files. And
    /// with a gibibyte there may be more than half a million files, each with an extended head.
    fn default() -> TreeLimits {
        TreeLimits {
            unpacked: 64 << 30,
            names: 1 << 30,
        }
    }
}

// `Mode`, `UserId` and `GroupId` are types of this crate, because it doesn't know `carrick-linux-abi`. Whoever packs a
// tree for the machine turns them into `Mode`, `Uid` and `Gid` there, in one place, with a test that no value gets lost.
/// Who may do what with a file: the lowest twelve bits that `stat` shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mode(u16);

impl Mode {
    pub(crate) const LINK: Mode = Mode(0o777);
    /// For a folder that no layer says anything about.
    const FOLDER: Mode = Mode(0o755);
    /// Old archives also have the kind of the file in there.
    pub(crate) fn new(bits: u64) -> Mode {
        Mode(u16::try_from(bits & 0o7777).unwrap_or_default())
    }
    /// The twelve bits.
    pub fn bits(self) -> u16 {
        self.0
    }
}

/// The number of a user. It's never the highest one, because that is nobody's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserId(pub u32);
/// The number of a group. It's never the highest one, because that is nobody's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId(pub u32);

/// When a file was changed: seconds since 1970, and billionths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time {
    seconds: u64,
    billionths: u32,
}

impl Time {
    /// The last second that fits into 63 bits of billionths, in the year 2262. Docker makes 1970 of anything later, and
    /// so do we.
    const LAST: u64 = i64::MAX.unsigned_abs() / 1_000_000_000;
    pub(crate) fn new(seconds: u64, billionths: u32) -> Time {
        if seconds > Time::LAST {
            return Time::default();
        }
        Time {
            seconds,
            billionths,
        }
    }
    /// Whole seconds since 1970.
    pub fn seconds(self) -> u64 {
        self.seconds
    }
    /// Billionths of a second on top. There are fewer than a billion.
    pub fn billionths(self) -> u32 {
        self.billionths
    }
}

/// The number of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Device {
    major: u32,
    minor: u32,
}

impl Device {
    /// Linux has 12 bits for the first number and 20 for the second.
    pub(crate) fn new(major: u32, minor: u32) -> Option<Device> {
        (major < 1 << 12 && minor < 1 << 20).then_some(Device { major, minor })
    }
    /// Which driver.
    pub fn major(self) -> u32 {
        self.major
    }
    /// Which of its devices.
    pub fn minor(self) -> u32 {
        self.minor
    }
}

/// All that a file has beside its names and its contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attributes {
    /// Who may do what.
    pub mode: Mode,
    /// Whose it is.
    pub user: UserId,
    /// Which group's it is.
    pub group: GroupId,
    /// When it was last changed.
    pub modified: Time,
    /// Such as `security.capability`, by name.
    pub extended: BTreeMap<Box<[u8]>, Box<[u8]>>,
}

impl Attributes {
    /// A folder that a layer only passes through. Docker says the same, and the time at which it unpacks.
    fn of_a_folder() -> Attributes {
        Attributes {
            mode: Mode::FOLDER,
            user: UserId(0),
            group: GroupId(0),
            modified: Time::default(),
            extended: BTreeMap::new(),
        }
    }
}

/// Which file it is. Two names with the same one are the same file, as after `ln`. Numbers may be left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(usize);

const ROOT: FileId = FileId(0);

/// What a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind<'t> {
    /// Its names come right after it.
    Folder,
    /// It has so many bytes. [`Tree::contents`] has them.
    File {
        /// How many.
        size: u64,
    },
    /// A symbolic link, and what it says. Nobody has looked where it leads. It has 1 to 4,095 bytes, and none is zero.
    Link(&'t [u8]),
    /// A device that gives characters, such as a terminal.
    Characters(Device),
    /// A device that gives blocks, such as a disk.
    Blocks(Device),
    /// A pipe with a name.
    Pipe,
}

/// A name in the tree, and the file that has it.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'t> {
    folder: FileId,
    name: &'t [u8],
    id: FileId,
    node: &'t Node,
}

impl<'t> Entry<'t> {
    /// The folder that it's in. The root is in itself.
    pub fn folder(&self) -> FileId {
        self.folder
    }
    /// Its name in there: 1 to 255 bytes, never `.` or `..`, with no slash and no zero. Only the root has none.
    pub fn name(&self) -> &'t [u8] {
        self.name
    }
    /// Which file it is.
    pub fn id(&self) -> FileId {
        self.id
    }
    /// What it is.
    pub fn kind(&self) -> Kind<'t> {
        match &self.node.what {
            Inside::Folder(_) => Kind::Folder,
            Inside::File(place) => Kind::File { size: place.size },
            Inside::Link(text) => Kind::Link(text),
            Inside::Characters(device) => Kind::Characters(*device),
            Inside::Blocks(device) => Kind::Blocks(*device),
            Inside::Pipe => Kind::Pipe,
        }
    }
    /// All else about it.
    pub fn attributes(&self) -> &'t Attributes {
        &self.node.attributes
    }
}

type Children = BTreeMap<Box<[u8]>, FileId>;

#[derive(Debug)]
struct Node {
    attributes: Attributes,
    what: Inside,
}

#[derive(Debug)]
enum Inside {
    Folder(Children),
    File(Place),
    Link(Box<[u8]>),
    Characters(Device),
    Blocks(Device),
    Pipe,
}

/// Where the bytes of a file are: how far into the tar of which layer. They sort as somebody comes past them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    layer: usize,
    at: u64,
    size: u64,
}

/// The files of an image, as its first program finds them.
///
/// It has every name, and knows where the bytes of each file are. The bytes themselves stay in the layers until somebody
/// reads them.
///
/// ```no_run
/// # use carrick_oci::{Image, TreeLimits};
/// # fn f(image: &Image<'_>) -> Result<(), Box<dyn std::error::Error>> {
/// # use std::ops::ControlFlow;
/// let mut watch = |_: carrick_oci::Step<'_>| ControlFlow::Continue(());
/// let tree = image.tree(&TreeLimits::default(), &mut watch)?;
/// for entry in tree.walk() {
///     println!("{:?} is {:?}", entry.name(), entry.kind());
/// }
/// let mut contents = tree.contents(&mut watch);
/// while let Some(mut file) = contents.next()? {
///     println!("{:?}:", file.id());
///     std::io::copy(&mut file, &mut std::io::stdout())?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Tree<'image> {
    layers: &'image [Layer],
    limits: TreeLimits,
    /// All files that any layer has brought, also those that have no name any more. They are in one row, and not inside
    /// each other, so a tree of any depth goes without a deep stack.
    nodes: Vec<Node>,
    names: Budget,
    #[cfg(carrick_planted)]
    gone: BTreeSet<(FileId, Box<[u8]>)>,
}

/// What one layer has brought so far.
struct Own {
    root: FileId,
    /// Those folders of which the layer says who may do what. It only passes through all others.
    said: BTreeSet<FileId>,
    marks: BTreeMap<FileId, Marks>,
}

/// What a layer removes in a folder from the layers below it.
#[derive(Default)]
struct Marks {
    all: bool,
    names: BTreeSet<Box<[u8]>>,
}

/// A folder that a layer has, and what the same way led to until now.
struct Passed {
    new: FileId,
    /// How many names are before its own, on the way from the root.
    depth: usize,
    name: Box<[u8]>,
    old: FileId,
    /// There is a link from below on this way. So the old folder stays where it is, and the new one is another.
    by_link: bool,
}

const MARK: &[u8] = b".wh.";
const MARK_FOR_ALL: &[u8] = b".wh..wh..opq";

/// How much of [`TreeLimits::names`] is left.
#[derive(Debug)]
pub(crate) struct Budget {
    left: u64,
    most: u64,
    /// How much was left when somebody was last asked for the sake of this.
    asked: u64,
}
pub(crate) struct TooMany;
impl Budget {
    pub(crate) fn new(most: u64) -> Budget {
        Budget {
            left: most,
            most,
            asked: most,
        }
    }
    /// For one thing with so many bytes of text. 512 more are enough for a file or for a name: the largest part of a name is
    /// a node of the map that it's in, and a folder with a single name has one of its own. `tests/broken.rs` measures it.
    pub(crate) fn take(&mut self, text: u64) -> Result<(), TooMany> {
        self.take_only(text.checked_add(512).ok_or(TooMany)?)
    }
    fn take_only(&mut self, bytes: u64) -> Result<(), TooMany> {
        match self.left.checked_sub(bytes) {
            Some(left) => self.left = left,
            None if wrong!(AnyNumberOfNames) => {}
            None => return Err(TooMany),
        }
        Ok(())
    }
    /// Was there so much work with the names that whoever waits should be asked again? That's several
    /// hundred files.
    fn is_long(&mut self) -> bool {
        let long = self.asked.saturating_sub(self.left) >= 1 << 20;
        if long {
            self.asked = self.left;
        }
        long
    }
    pub(crate) fn too_many(&self) -> Error {
        Error::TooBig {
            what: "the list of the image's files",
            most: self.most,
        }
    }
}
fn len(text: &[u8]) -> u64 {
    u64::try_from(text.len()).unwrap_or(u64::MAX)
}

/// Why a name can't go into the tree.
enum Why {
    /// It's the archive's fault, and this is what is wrong.
    Bad(&'static str),
    TooMany,
}
impl From<TooMany> for Why {
    fn from(_: TooMany) -> Why {
        Why::TooMany
    }
}
impl From<&'static str> for Why {
    fn from(why: &'static str) -> Why {
        Why::Bad(why)
    }
}

impl Image<'_> {
    /// Puts the layers over each other, and gives back all names that are there in the end. It reads every layer once,
    /// and checks its digest.
    ///
    /// The rules are those of the
    /// [OCI image specification](https://github.com/opencontainers/image-spec/blob/v1.1.1/layer.md). `docs/linux.md`
    /// says where Docker does something else.
    ///
    /// `limits` say how much work that may be. `watch` hears [`Step::Unpacks`](crate::Step::Unpacks) all the time, and can
    /// stop it.
    pub fn tree(&self, limits: &TreeLimits, watch: Watch<'_>) -> Result<Tree<'_>, Error> {
        Tree::new(self.layers(), limits, watch)
    }
}

impl<'image> Tree<'image> {
    fn new(
        layers: &'image [Layer],
        limits: &TreeLimits,
        watch: Watch<'_>,
    ) -> Result<Tree<'image>, Error> {
        let mut tree = Tree {
            layers,
            limits: *limits,
            nodes: Vec::new(),
            names: Budget::new(limits.names),
            #[cfg(carrick_planted)]
            gone: BTreeSet::new(),
        };
        tree.add_folder().map_err(|_| tree.names.too_many())?;
        let mut allowed = Allowed::new(limits.unpacked, &mut *watch);
        for (n, layer) in layers.iter().enumerate() {
            let mut archive = Archive::new(Unpacked::new(layer, allowed)?);
            let root = tree.add_folder().map_err(|_| tree.names.too_many())?;
            let mut own = Own {
                root,
                said: BTreeSet::new(),
                marks: BTreeMap::new(),
            };
            while let Some(Head {
                name,
                attributes,
                what,
            }) = archive.next(&mut tree.names)?
            {
                match tree.put(&mut own, n, &name, attributes, what) {
                    Ok(()) => {}
                    Err(Why::Bad(why)) => return Err(archive.bad(&name, why)),
                    Err(Why::TooMany) => return Err(tree.names.too_many()),
                }
                // One piece of a layer has many heads, and nobody says how much there is to do for each.
                if tree.names.is_long() && !wrong!(NobodyAsksForNames) {
                    archive.ask()?;
                }
            }
            tree.keep_rights(&own, &mut archive)?;
            allowed = archive.finish()?;
            tree.lay_over(own);
        }
        Ok(tree)
    }

    /// Every name, folder by folder: first the folder, and then what is in it, sorted by its bytes. The root comes first.
    pub fn walk(&self) -> Walk<'_> {
        Walk {
            nodes: &self.nodes,
            root: self.nodes.first(),
            open: Vec::new(),
        }
    }

    /// The bytes of every file that still has a name, each file once, in the order in which they lie in the layers. A
    /// file without any bytes doesn't come. `watch` can stop it, also where it goes past a large file that nobody wants.
    pub fn contents<'t>(&'t self, watch: Watch<'t>) -> Contents<'t> {
        Contents {
            tree: self,
            allowed: Some(Allowed::new(self.limits.unpacked, watch)),
            files: None,
            open: None,
            failed: false,
        }
    }
    /// All files that have contents and a name, as [`contents`](Tree::contents) wants them.
    fn files(&self, allowed: &mut Allowed<'_>) -> Result<BTreeSet<(Place, FileId)>, Error> {
        // A file with two names is in here once.
        let mut files = BTreeSet::new();
        for (n, entry) in self.walk().enumerate() {
            // It takes a moment for so many, and there may be millions.
            if n % 4096 == 4095
                && let Some(layer) = self.layers.first()
                && !wrong!(NobodyAsksForTheList)
            {
                allowed.ask(layer.digest(), 0)?;
            }
            match &entry.node.what {
                Inside::File(place) if place.size > 0 => drop(files.insert((*place, entry.id))),
                Inside::Folder(_)
                | Inside::File(_)
                | Inside::Link(_)
                | Inside::Characters(_)
                | Inside::Blocks(_)
                | Inside::Pipe => {}
            }
        }
        Ok(files)
    }

    fn takes_extended(&mut self, attributes: &Attributes) -> Result<(), Why> {
        for (name, value) in &attributes.extended {
            self.names.take(len(name).saturating_add(len(value)))?;
        }
        Ok(())
    }
    fn add(&mut self, attributes: Attributes, what: Inside) -> Result<FileId, Why> {
        self.names.take(match &what {
            Inside::Link(text) => len(text),
            Inside::Folder(_)
            | Inside::File(_)
            | Inside::Characters(_)
            | Inside::Blocks(_)
            | Inside::Pipe => 0,
        })?;
        self.takes_extended(&attributes)?;
        let id = FileId(self.nodes.len());
        self.nodes.push(Node { attributes, what });
        Ok(id)
    }
    fn add_folder(&mut self) -> Result<FileId, Why> {
        self.add(Attributes::of_a_folder(), Inside::Folder(Children::new()))
    }
    /// What is in a folder. `None` if this isn't one.
    fn folder(&self, id: FileId) -> Option<&Children> {
        match &self.nodes.get(id.0)?.what {
            Inside::Folder(children) => Some(children),
            Inside::File(_)
            | Inside::Link(_)
            | Inside::Characters(_)
            | Inside::Blocks(_)
            | Inside::Pipe => None,
        }
    }
    fn folder_mut(&mut self, id: FileId) -> Option<&mut Children> {
        match &mut self.nodes.get_mut(id.0)?.what {
            Inside::Folder(children) => Some(children),
            Inside::File(_)
            | Inside::Link(_)
            | Inside::Characters(_)
            | Inside::Blocks(_)
            | Inside::Pipe => None,
        }
    }
    /// Gives a file a name in a folder. Whatever had that name loses it.
    fn give(&mut self, folder: FileId, name: &[u8], id: FileId) -> Result<(), Why> {
        let long = if wrong!(NamesAreShort) { 0 } else { len(name) };
        self.names.take(long)?;
        let children = self.folder_mut(folder).ok_or(NO_FOLDER)?;
        children.insert(name.into(), id);
        Ok(())
    }

    /// One file of a layer goes into the layer's own tree.
    fn put(
        &mut self,
        own: &mut Own,
        layer: usize,
        name: &[u8],
        attributes: Attributes,
        what: What,
    ) -> Result<(), Why> {
        let mut way = parts(name)?;
        let Some(last) = way.pop() else {
            self.names.take(0)?;
            // Docker leaves the root's attributes as they are, whatever an archive says.
            return match what {
                What::Folder if wrong!(TheRootIsAsItSays) => self.say(ROOT, attributes),
                What::Folder => Ok(()),
                What::File { .. }
                | What::Link(_)
                | What::Same(_)
                | What::Characters(_)
                | What::Blocks(_)
                | What::Pipe => Err("the root has to be a folder".into()),
            };
        };
        let folder = self.find(own.root, &way, Missing::Made)?.ok_or(NO_FOLDER)?;
        if last == MARK_FOR_ALL {
            self.names.take(0)?;
            own.marks.entry(folder).or_default().all = true;
            return Ok(());
        }
        if let Some(gone) = last.strip_prefix(MARK) {
            if matches!(gone, b"" | b"." | b"..") {
                return Err("it's a mark for a name that can't be".into());
            }
            self.names.take(len(gone))?;
            own.marks
                .entry(folder)
                .or_default()
                .names
                .insert(gone.into());
            return Ok(());
        }
        let inside = match what {
            What::Folder => {
                let there = self.folder(folder).and_then(|all| all.get(last)).copied();
                let id = match there.filter(|&id| self.folder(id).is_some()) {
                    Some(id) => {
                        // It takes no memory, but time.
                        if !wrong!(NamesAgainAreFree) {
                            self.names.take(0)?;
                        }
                        id
                    }
                    None => {
                        let id = self.add_folder()?;
                        self.give(folder, last, id)?;
                        id
                    }
                };
                own.said.insert(id);
                return self.say(id, attributes);
            }
            What::Same(other) => {
                let id = self.other_name(own, &other)?;
                self.say(id, attributes)?;
                return self.give(folder, last, id);
            }
            What::File { size, at } => Inside::File(Place { layer, at, size }),
            What::Link(text) => Inside::Link(text),
            What::Characters(device) => Inside::Characters(device),
            What::Blocks(device) => Inside::Blocks(device),
            What::Pipe => Inside::Pipe,
        };
        let id = self.add(attributes, inside)?;
        self.give(folder, last, id)
    }

    /// The file that already has this name. If the layer itself hasn't brought it, the layers below may have. It doesn't
    /// matter whether this layer also removes that name: the file stays under its new one.
    fn other_name(&mut self, own: &Own, name: &[u8]) -> Result<FileId, Why> {
        const NONE: &str = "it's another name for a file that isn't there";
        let mut way = parts(name)?;
        let last = way.pop().ok_or(NONE)?;
        for root in [own.root, ROOT] {
            if root == ROOT && wrong!(AHardLinkToALowerLayerIsLost) {
                break;
            }
            let Some(folder) = self.find(root, &way, Missing::Left)? else {
                continue;
            };
            if let Some(&id) = self.folder(folder).and_then(|all| all.get(last)) {
                if self.folder(id).is_some() {
                    return Err(
                        "it's another name for a folder, and Linux has no such thing".into(),
                    );
                }
                return Ok(id);
            }
        }
        Err(NONE.into())
    }

    /// What a layer says about a file that is there. A second name for a file can say it too.
    fn say(&mut self, id: FileId, new: Attributes) -> Result<(), Why> {
        if !wrong!(AttributesAgainAreFree) {
            self.takes_extended(&new)?;
        }
        if let Some(node) = self.nodes.get_mut(id.0) {
            let is_link = matches!(node.what, Inside::Link(_));
            let mut extended = mem::take(&mut node.attributes.extended);
            if wrong!(ASecondNameForgets) {
                extended.clear();
            }
            extended.extend(new.extended);
            node.attributes = Attributes {
                mode: if is_link { Mode::LINK } else { new.mode },
                extended,
                ..new
            };
        }
        Ok(())
    }

    /// The folder at the end of this way. It follows links as a program would whose root this is, so no way leads out.
    ///
    /// Each part costs a step, and the budget for names pays for all of them: for the way itself here, and for the text of
    /// each link that is followed.
    fn find(
        &mut self,
        root: FileId,
        way: &[&[u8]],
        missing: Missing,
    ) -> Result<Option<FileId>, Why> {
        if !wrong!(WaysAreFree) {
            // With the `/` behind each.
            let bytes = way.iter().map(|part| len(part).saturating_add(1));
            self.names.take_only(bytes.sum())?;
        }
        let most = if wrong!(ALongWayWillDo) {
            400
        } else {
            MOST_LINKS
        };
        let mut links = 0u32;
        let mut left: Vec<Box<[u8]>> = way.iter().rev().map(|&part| part.into()).collect();
        // From the root to where we are, because `..` goes back.
        let mut here = vec![root];
        while let Some(part) = left.pop() {
            match &*part {
                b"" | b"." => continue,
                b".." => {
                    if here.len() > 1 {
                        here.pop();
                    }
                    continue;
                }
                _ => {}
            }
            let at = here.last().copied().unwrap_or(root);
            let next = self.folder(at).and_then(|all| all.get(&part)).copied();
            let Some(next) = next else {
                if missing == Missing::Left {
                    return Ok(None);
                }
                // A part may come out of a link's text, and nobody has looked at that.
                if !wrong!(ALinksTextIsTrusted) {
                    fits(&part)?;
                }
                if part.starts_with(MARK) {
                    return Err("it's in a folder that has the name of a mark".into());
                }
                let new = self.add_folder()?;
                self.give(at, &part, new)?;
                here.push(new);
                continue;
            };
            match self.nodes.get(next.0).map(|node| &node.what) {
                Some(Inside::Folder(_)) => here.push(next),
                Some(Inside::Link(text)) => {
                    links = links.saturating_add(1);
                    if links > most {
                        return missing.or("the way there leads through more than 40 links");
                    }
                    if !wrong!(LinksAreFree) {
                        self.names.take(len(text))?;
                    }
                    if text.starts_with(b"/") && !wrong!(TheRootOfALinkIsItsFolder) {
                        here.truncate(1);
                    }
                    left.extend(text.split(|&byte| byte == b'/').rev().map(Into::into));
                }
                Some(
                    Inside::File(_) | Inside::Characters(_) | Inside::Blocks(_) | Inside::Pipe,
                )
                | None => {
                    return missing.or(NO_FOLDER);
                }
            }
        }
        Ok(here.last().copied())
    }

    /// A folder that a layer only passes through may take the place of a link from below. Then it gets the owner and the
    /// mode of the folder that the link led to, and the same goes for each folder in it. Else what the layer puts into a
    /// private folder, by way of the link, would be in one that is open to everybody. Containerd does it too.
    ///
    /// All links lead to where they led before this layer. If that is no folder, nobody says anything about the new one.
    fn keep_rights(&mut self, own: &Own, archive: &mut Archive<'_>) -> Result<(), Error> {
        let mut open = vec![Passed {
            new: own.root,
            depth: 0,
            name: Box::default(),
            old: ROOT,
            by_link: false,
        }];
        // The names from the root to here. The root's own is empty, and leads nowhere else.
        let mut way: Vec<Box<[u8]>> = Vec::new();
        while let Some(here) = open.pop() {
            way.truncate(here.depth);
            way.push(here.name);
            let marks = own.marks.get(&here.new);
            // What the layer removes says nothing about what comes after it.
            let gone = |name: &[u8]| {
                marks.is_some_and(|marks| marks.all || marks.names.contains(name))
                    && !wrong!(ARemovedLinkHasRights)
            };
            let new = self.folder(here.new).into_iter().flatten();
            let new = new.filter(|&(name, &id)| self.folder(id).is_some() && !gone(name));
            let new: Vec<_> = new.map(|(name, &id)| (name.clone(), id)).collect();
            for (name, new) in new {
                let Some(&old) = self.folder(here.old).and_then(|all| all.get(&name)) else {
                    continue;
                };
                let (old, by_link) = if self.folder(old).is_some() {
                    (Some(old), here.by_link)
                } else {
                    let whole: Vec<_> = way.iter().chain([&name]).map(|part| &**part).collect();
                    let old = self.find(ROOT, &whole, Missing::Left);
                    (old.map_err(|_| self.names.too_many())?, true)
                };
                // Also if the way leads to no folder: it can be as long.
                if self.names.is_long() && !wrong!(NobodyAsksForRights) {
                    archive.ask()?;
                }
                let Some(old) = old else { continue };
                if by_link && !own.said.contains(&new) {
                    self.has_rights_of(new, old)
                        .map_err(|_| self.names.too_many())?;
                }
                open.push(Passed {
                    new,
                    depth: way.len(),
                    name,
                    old,
                    by_link,
                });
            }
        }
        Ok(())
    }
    /// It gets all that the other folder has, but not the time.
    fn has_rights_of(&mut self, id: FileId, other: FileId) -> Result<(), Why> {
        let Some(other) = self.nodes.get(other.0) else {
            return Ok(());
        };
        let mut rights = Attributes {
            modified: Time::default(),
            ..other.attributes.clone()
        };
        if wrong!(APrivateFolderIsRoots) {
            (rights.user, rights.group) = (UserId(0), GroupId(0));
        }
        if wrong!(APrivateFolderIsOpen) {
            rights.mode = Mode::FOLDER;
        }
        self.takes_extended(&rights)?;
        if let Some(node) = self.nodes.get_mut(id.0) {
            node.attributes = rights;
        }
        Ok(())
    }

    /// Lays the tree of a layer over what is there: first it removes what the layer wants gone, and then comes what the
    /// layer has.
    fn lay_over(&mut self, mut own: Own) {
        let mut both = vec![(ROOT, own.root)];
        while let Some((below, above)) = both.pop() {
            let marks = own.marks.remove(&above).unwrap_or_default();
            let new = self.folder_mut(above).map(mem::take).unwrap_or_default();
            let mut there = self.folder_mut(below).map(mem::take).unwrap_or_default();
            if marks.all && !wrong!(OpaqueHidesItsOwnLayer) {
                there.clear();
            }
            if !wrong!(AWhiteoutHidesItsOwnLayer) {
                self.remove(below, &marks, &mut there);
            }
            for (name, id) in new {
                #[cfg(carrick_planted)]
                if wrong!(ARemovedNameStaysRemoved) && self.gone.contains(&(below, name.clone())) {
                    continue;
                }
                match there.get(&name) {
                    Some(&old) if self.folder(old).is_some() && self.folder(id).is_some() => {
                        if own.said.contains(&id) {
                            let new = self.nodes.get_mut(id.0);
                            let new = new.map(|node| {
                                mem::replace(&mut node.attributes, Attributes::of_a_folder())
                            });
                            if let (Some(new), Some(node)) = (new, self.nodes.get_mut(old.0)) {
                                node.attributes = new;
                            }
                        }
                        both.push((old, id));
                    }
                    Some(_) | None => {
                        there.insert(name, id);
                    }
                }
            }
            if marks.all && wrong!(OpaqueHidesItsOwnLayer) {
                there.clear();
            }
            if wrong!(AWhiteoutHidesItsOwnLayer) {
                self.remove(below, &marks, &mut there);
            }
            if let Some(children) = self.folder_mut(below) {
                *children = there;
            }
        }
    }
    /// Only a planted mistake needs to know which folder it was.
    fn remove(&mut self, _folder: FileId, marks: &Marks, there: &mut Children) {
        for name in &marks.names {
            there.remove(name);
            #[cfg(carrick_planted)]
            self.gone.insert((_folder, name.clone()));
        }
    }
}

const NO_FOLDER: &str = "what it's in is no folder";
/// Linux follows no more of them on one way: path_resolution(7).
const MOST_LINKS: u32 = 40;

/// What to do about a folder on the way that isn't there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missing {
    Made,
    Left,
}
impl Missing {
    /// A way that leads nowhere is an error only for whoever wants to go there.
    fn or(self, why: &'static str) -> Result<Option<FileId>, Why> {
        match self {
            Missing::Made => Err(why.into()),
            Missing::Left => Ok(None),
        }
    }
}

/// The parts of a name from an archive. All of them can be names on Linux.
fn parts(name: &[u8]) -> Result<Vec<&[u8]>, &'static str> {
    if name.len() >= LONGEST_PATH {
        return Err("its name is longer than Linux takes");
    }
    let parts = name.split(|&byte| byte == b'/');
    let parts = parts.filter(|&part| !matches!(part, b"" | b"."));
    let parts = parts.map(|part| fits(part).map(|()| part));
    parts.collect()
}
fn fits(part: &[u8]) -> Result<(), &'static str> {
    if part == b".." && !wrong!(DotsAreAName) {
        return Err("its name has `..` in it");
    }
    if part.len() > 255 {
        return Err("a part of its name has more than 255 bytes");
    }
    if part.contains(&0) {
        return Err("its name has a zero in it");
    }
    Ok(())
}

/// All names of a tree. [`Tree::walk`] says in which order.
#[derive(Debug)]
pub struct Walk<'t> {
    nodes: &'t [Node],
    root: Option<&'t Node>,
    /// The folders that we are in, and what is left of each.
    open: Vec<(FileId, Names<'t>)>,
}
type Names<'t> = btree_map::Iter<'t, Box<[u8]>, FileId>;

impl<'t> Iterator for Walk<'t> {
    type Item = Entry<'t>;
    fn next(&mut self) -> Option<Entry<'t>> {
        let entry = match self.root.take() {
            Some(node) => Entry {
                folder: ROOT,
                name: b"",
                id: ROOT,
                node,
            },
            None => loop {
                let (folder, names) = self.open.last_mut()?;
                let Some((name, &id)) = names.next() else {
                    self.open.pop();
                    continue;
                };
                break Entry {
                    folder: *folder,
                    name,
                    id,
                    node: self.nodes.get(id.0)?,
                };
            },
        };
        if let Inside::Folder(children) = &entry.node.what {
            self.open.push((entry.id, children.iter()));
        }
        Some(entry)
    }
}

/// The bytes of a tree's files, one file after the other. [`Tree::contents`] says in which order.
///
/// Once [`next`](Contents::next) says that there are no more, the digest of every layer that it has read was right.
#[derive(Debug)]
pub struct Contents<'t> {
    tree: &'t Tree<'t>,
    /// The layer that is being read has it, if there is one.
    allowed: Option<Allowed<'t>>,
    /// What is left. Nobody has made the list before the first call.
    files: Option<btree_set::IntoIter<(Place, FileId)>>,
    /// The layer that is being read, and its number.
    open: Option<(usize, Unpacked<'t>)>,
    failed: bool,
}

impl<'t> Contents<'t> {
    /// The next file. It goes past what nobody has read of the last one. After an error, here or in a file's bytes, it
    /// only says [`Error::Stopped`].
    #[expect(
        clippy::should_implement_trait,
        reason = "an iterator can't give what borrows from itself"
    )]
    pub fn next(&mut self) -> Result<Option<Content<'_, 't>>, Error> {
        if self.failed {
            return Err(Error::Stopped);
        }
        self.failed = true;
        let files = match (&mut self.files, &mut self.allowed) {
            (Some(files), _) => files,
            (none, allowed) => {
                let allowed = allowed.as_mut().ok_or(Error::Stopped)?;
                none.insert(self.tree.files(allowed)?.into_iter())
            }
        };
        let next = files.next();
        // The rest of a layer is read too, or nobody would know its digest.
        if let Some((n, open)) = self.open.take() {
            if next.is_some_and(|(place, _)| place.layer == n) {
                self.open = Some((n, open));
            } else {
                self.allowed = Some(open.finish()?);
            }
        }
        let Some((place, id)) = next else {
            self.failed = false;
            return Ok(None);
        };
        if self.open.is_none() {
            let layer = self.tree.layers.get(place.layer).ok_or(Error::Stopped)?;
            let allowed = self.allowed.take().ok_or(Error::Stopped)?;
            self.open = Some((place.layer, Unpacked::new(layer, allowed)?));
        }
        let (_, from) = self.open.as_mut().ok_or(Error::Stopped)?;
        let far = place.at.saturating_sub(from.place());
        if !wrong!(WhereTheLastOneEnded) {
            from.skip(far)?;
        }
        self.failed = false;
        Ok(Some(Content {
            id,
            left: place.size,
            from,
        }))
    }
}

/// The bytes of one file.
#[derive(Debug)]
pub struct Content<'c, 't> {
    id: FileId,
    left: u64,
    from: &'c mut Unpacked<'t>,
}

impl Content<'_, '_> {
    /// Whose they are.
    pub fn id(&self) -> FileId {
        self.id
    }
    /// How many are left.
    pub fn left(&self) -> u64 {
        self.left
    }
}

impl BufRead for Content<'_, '_> {
    /// Straight from where they were unpacked.
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.left == 0 {
            return Ok(&[]);
        }
        let some = self.from.some().map_err(io::Error::other)?;
        if some.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let left = usize::try_from(self.left).unwrap_or(usize::MAX);
        if wrong!(AFileHasNoEnd) {
            return Ok(some);
        }
        Ok(some.get(..left).unwrap_or(some))
    }
    fn consume(&mut self, n: usize) {
        let n = n.min(usize::try_from(self.left).unwrap_or(usize::MAX));
        self.from.used(n);
        self.left = self
            .left
            .saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
    }
}
impl Read for Content<'_, '_> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let mut some = self.fill_buf()?;
        let n = some.read(to)?;
        self.consume(n);
        Ok(n)
    }
}
