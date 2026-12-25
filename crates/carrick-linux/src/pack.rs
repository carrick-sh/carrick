//! A tree of files, and how it becomes one packed file. [`carrick_wire::image`] has the format.
use carrick_linux_abi::{Device, FileKind, Gid, HOST_NAME, Mode, Owner, Uid};
use carrick_wire::{
    WallTime, bytes_of,
    image::{
        self, BadImage, Facts, LONGEST_TARGET, Name, NameNr, NodeNr, OwnerBytes, PAGE, PackedHead,
        PackedName, PackedNode, Sizes,
    },
    low_half, wrong,
};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    fs::File,
    io::{self, BufWriter, Seek, SeekFrom, Write},
    mem,
    path::PathBuf,
};

/// Where a file is in an image: `/`, or names with a `/` before each, such as `/bin/sh`.
///
/// No name is empty, `.` or `..`, or has more than 255 bytes. None has a zero in it, and none needs to be UTF-8.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreePath(Vec<u8>);
impl TreePath {
    /// Refuses anything else with [`PackError::BadPath`].
    pub fn new(path: impl Into<Vec<u8>>) -> Result<TreePath, PackError> {
        let path = TreePath(path.into());
        let good = match path.0.as_slice() {
            b"/" => true,
            [b'/', names @ ..] => {
                let mut names = names.split(|byte| *byte == b'/');
                let fits = |name| !wrong!(OnlyTextIsAName) || str::from_utf8(name).is_ok();
                names.all(|name| Name::new(name).is_ok() && fits(name))
            }
            _ => false,
        };
        if good {
            Ok(path)
        } else {
            Err(PackError::BadPath(path.0))
        }
    }
    /// All of it, as it was given.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub(crate) fn root() -> TreePath {
        TreePath(b"/".into())
    }
    /// The path of something in this folder.
    pub(crate) fn with(&self, name: &[u8]) -> Result<TreePath, PackError> {
        let folder = self.names().flat_map(|name| [b"/", name.bytes()]);
        TreePath::new(folder.chain([&b"/"[..], name]).collect::<Vec<_>>().concat())
    }
    /// The root has none.
    fn names(&self) -> impl DoubleEndedIterator<Item = Name<'_>> {
        let parts = self.0.split(|byte| *byte == b'/');
        // Only what comes before the first `/` is none, and behind the root's.
        parts.filter_map(|name| Name::new(name).ok())
    }
}
impl fmt::Display for TreePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.escape_ascii().fmt(f)
    }
}
impl fmt::Debug for TreePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

/// What `stat` shows of a file beside its size and its names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct About {
    /// Whose it is.
    pub user: Uid,
    /// Which group's it is.
    pub group: Gid,
    /// Who may do what: the lowest twelve bits. The [`Packer`] knows itself what kind of file it is, and ignores the others.
    pub mode: Mode,
    /// When it was last changed.
    pub modified: WallTime,
}
impl About {
    /// Root's, and from the beginning of 1970.
    fn roots(mode: u32) -> About {
        About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(mode),
            modified: WallTime(0),
        }
    }
}

/// Where a file's bytes come from. Nobody asks for them before [`Packer::write`].
///
/// **Some are never asked for.** Carrick puts [files of its own](Packer) over some of the image's, and whatever has lost its
/// last name is passed over. So whoever reads files out of an archive, one after the other, can't just take the next one.
/// It has to go on until this file comes.
pub enum Contents<'a> {
    /// They are here.
    Here(Vec<u8>),
    /// All that is in this file of the host by then.
    HostFile(PathBuf),
    /// Whatever this writes.
    From(WritesIt<'a>),
}
/// It's called once at most, and writes all bytes of a file. An error ends the packing.
pub type WritesIt<'a> = Box<dyn FnOnce(&mut dyn Write) -> io::Result<()> + 'a>;
impl fmt::Debug for Contents<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Contents::Here(bytes) => write!(f, "{} bytes", bytes.len()),
            Contents::HostFile(path) => path.fmt(f),
            Contents::From(_) => f.write_str("bytes that somebody writes"),
        }
    }
}
impl Contents<'_> {
    fn copy(self, into: &mut Bounded<'_>) -> io::Result<()> {
        match self {
            Contents::Here(bytes) => into.write_all(&bytes),
            Contents::HostFile(path) => io::copy(&mut File::open(path)?, into).map(|_| ()),
            Contents::From(write) => write(into),
        }
    }
}
/// Takes no more bytes than there is room for.
struct Bounded<'a> {
    into: &'a mut File,
    written: u64,
    room: u64,
    /// Somebody wanted more.
    full: bool,
}
impl Write for Bounded<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let after = self.written.saturating_add(bytes.len() as u64);
        if after > self.room && !wrong!(AnyAmountIsPacked) {
            self.full = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let done = self.into.write(bytes)?;
        self.written = self.written.saturating_add(done as u64);
        Ok(done)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.into.flush()
    }
}

/// What is neither a file nor a folder nor a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special {
    /// A device that gives one character after another, such as a terminal.
    Characters(Device),
    /// A device that gives blocks, such as a disk.
    Blocks(Device),
    /// A named pipe, as mkfifo(3) makes one.
    Pipe,
}

/// Builds a tree of files, and writes it into one packed file.
///
/// The folder that something goes into has to be there already. A name can't be given twice, but whoever adds a folder
/// again changes what is said [about](About) it, and that's how the root gets its own.
///
/// ```
/// use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
///
/// let mut files = Packer::new();
/// let about = About { user: Uid(0), group: Gid(0), mode: Mode(0o755), modified: WallTime(0) };
/// files.folder(&TreePath::new("/bin")?, about)?;
/// files.file(&TreePath::new("/bin/hello")?, about, Contents::Here(b"#!/bin/sh\necho hello\n".into()))?;
/// files.link(&TreePath::new("/bin/hi")?, about, b"hello")?;
/// let image = Image::of(files)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// **Carrick puts files of its own over each image,** where Docker mounts something: `/dev/null`, `/etc/hostname`,
/// `/etc/hosts` and an empty `/etc/resolv.conf`. They take the place of whatever has the name. And `/dev`, `/etc`, `/proc`,
/// `/sys` and `/tmp` are there, empty if nobody brought them.
#[derive(Debug)]
pub struct Packer<'a> {
    /// Also those that have no name any more. The root is the first.
    nodes: Vec<Node>,
    /// In the order in which somebody added the files.
    contents: Vec<Waiting<'a>>,
}
/// Which of the [`Packer::nodes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Id(usize);
const ROOT: Id = Id(0);
#[derive(Debug)]
struct Node {
    about: About,
    is: Inside,
}
type Names = BTreeMap<Box<[u8]>, Id>;
#[derive(Debug)]
enum Inside {
    Folder(Names),
    /// Its bytes are in [`Packer::contents`].
    File,
    Link(Box<[u8]>),
    Special(Special),
}
#[derive(Debug)]
struct Waiting<'a> {
    file: Id,
    at: TreePath,
    bytes: Contents<'a>,
}
impl Default for Packer<'_> {
    fn default() -> Self {
        Packer::new()
    }
}
impl<'a> Packer<'a> {
    /// Only the root is there.
    pub fn new() -> Packer<'a> {
        let root = Node {
            about: About::roots(0o755),
            is: Inside::Folder(Names::new()),
        };
        Packer {
            nodes: vec![root],
            contents: Vec::new(),
        }
    }
    /// If the folder is there already, only what is said about it changes.
    pub fn folder(&mut self, at: &TreePath, about: About) -> Result<(), PackError> {
        if let Some(there) = self.find(at.names())
            && let Some(node) = self.nodes.get_mut(there.0)
            && matches!(node.is, Inside::Folder(_))
        {
            node.about = about;
            return Ok(());
        }
        self.add(at, about, Inside::Folder(Names::new())).map(drop)
    }
    /// A file. Its bytes are asked for later, in the order in which the files were added.
    pub fn file(
        &mut self,
        at: &TreePath,
        about: About,
        bytes: Contents<'a>,
    ) -> Result<(), PackError> {
        let file = self.add(at, about, Inside::File)?;
        let at = at.clone();
        self.contents.push(Waiting { file, at, bytes });
        Ok(())
    }
    /// A symbolic link. Where it leads has 1 to 4,095 bytes, none of them zero. There needn't be anything.
    pub fn link(&mut self, at: &TreePath, about: About, target: &[u8]) -> Result<(), PackError> {
        if !(1..=LONGEST_TARGET).contains(&target.len()) || target.contains(&0) {
            return Err(PackError::BadLink(at.clone()));
        }
        self.add(at, about, Inside::Link(target.into())).map(drop)
    }
    /// One more name for something that is there and isn't a folder, as `ln` makes one.
    pub fn same_file(&mut self, at: &TreePath, as_: &TreePath) -> Result<(), PackError> {
        let there = self.find(as_.names());
        let there = there.filter(|there| self.names_in(*there).is_none());
        let there = there.ok_or_else(|| PackError::NotAFile(as_.clone()))?;
        self.name(at, there)
    }
    /// A device, or a named pipe.
    pub fn device(&mut self, at: &TreePath, about: About, which: Special) -> Result<(), PackError> {
        self.add(at, about, Inside::Special(which)).map(drop)
    }

    /// Writes the tree into the file, and nothing of what was in there stays.
    ///
    /// The same tree gives the same bytes on every host, if its files were added in the same order. In another order each
    /// file's bytes lie elsewhere, because they are written as they come, and all else is the same.
    pub fn write(self, into: &mut File) -> Result<(), PackError> {
        self.write_up_to(image::MOST, into)
    }
    /// The same, but the file may only have so many bytes. No machine takes more than 16 GiB, whatever `most` says. If it
    /// gets larger, that's [`PackError::TooLarge`]. So whoever packs an image of a stranger keeps some room on the disk.
    pub fn write_up_to(self, most: u64, into: &mut File) -> Result<(), PackError> {
        self.pack(most.min(image::MOST), into)
    }

    fn node(&self, id: Id) -> Option<&Node> {
        self.nodes.get(id.0)
    }
    /// What is in a folder, sorted by the bytes of the names. `None` if this isn't one.
    fn names_in(&self, id: Id) -> Option<Vec<(&[u8], Id)>> {
        let Inside::Folder(names) = &self.node(id)?.is else {
            return None;
        };
        let mut names: Vec<_> = names.iter().map(|(name, id)| (&**name, *id)).collect();
        if wrong!(NamesAreNotSorted) {
            names.reverse();
        }
        Some(names)
    }
    fn find<'n>(&self, mut names: impl Iterator<Item = Name<'n>>) -> Option<Id> {
        names.try_fold(ROOT, |folder, name| match &self.node(folder)?.is {
            Inside::Folder(names) => names.get(name.bytes()).copied(),
            Inside::File | Inside::Link(_) | Inside::Special(_) => None,
        })
    }
    /// The folder that has this name, or could have it, and what the name is there. The root has none.
    fn place<'n>(&mut self, at: &'n TreePath) -> Result<(&mut Names, Name<'n>), PackError> {
        let mut names = at.names();
        let last = names.next_back();
        let last = last.ok_or_else(|| PackError::AlreadyThere(at.clone()))?;
        let folder = self.find(names);
        match folder.and_then(|folder| self.nodes.get_mut(folder.0)) {
            Some(Node {
                is: Inside::Folder(names),
                ..
            }) => Ok((names, last)),
            _ => Err(PackError::NoFolder(at.clone())),
        }
    }
    fn add(&mut self, at: &TreePath, about: About, is: Inside) -> Result<Id, PackError> {
        let id = Id(self.nodes.len());
        self.name(at, id)?;
        self.nodes.push(Node { about, is });
        Ok(id)
    }
    fn name(&mut self, at: &TreePath, id: Id) -> Result<(), PackError> {
        let (names, last) = self.place(at)?;
        if names.contains_key(last.bytes()) {
            return Err(PackError::AlreadyThere(at.clone()));
        }
        names.insert(last.bytes().into(), id);
        Ok(())
    }

    /// What Docker mounts into each container. There are no mounts yet, and all containers have one name. So each image has
    /// these files.
    fn add_ours(&mut self) -> Result<(), PackError> {
        for (path, mode) in [
            ("/dev", 0o755),
            ("/etc", 0o755),
            ("/proc", 0o755),
            ("/sys", 0o755),
            ("/tmp", 0o1777),
        ] {
            let path = TreePath::new(path)?;
            if self.find(path.names()).is_none() {
                self.folder(&path, About::roots(mode))?;
            }
        }
        let null = TreePath::new("/dev/null")?;
        self.forget(&null)?;
        self.device(
            &null,
            About::roots(0o666),
            Special::Characters(Device::NULL),
        )?;

        let name = HOST_NAME.to_string_lossy();
        let more = match wrong!(OtherBytesHaveTheSameVersion) {
            false => "",
            true => "127.0.0.1\tmore\n",
        };
        // The first two lines are Debian's for a machine without an address of its own.
        let hosts = format!(
            "127.0.0.1\tlocalhost\n\
             127.0.1.1\t{name}\n\
             ::1\tlocalhost ip6-localhost ip6-loopback\n\
             fe00::\tip6-localnet\n\
             ff00::\tip6-mcastprefix\n\
             ff02::1\tip6-allnodes\n\
             ff02::2\tip6-allrouters\n\
             {more}"
        );
        for (path, text) in [
            ("/etc/hostname", format!("{name}\n")),
            ("/etc/hosts", hosts),
            ("/etc/resolv.conf", String::new()),
        ] {
            let path = TreePath::new(path)?;
            self.forget(&path)?;
            self.file(&path, About::roots(0o644), Contents::Here(text.into()))?;
        }
        Ok(())
    }
    /// If there is something with this name, it goes.
    fn forget(&mut self, at: &TreePath) -> Result<(), PackError> {
        let (names, last) = self.place(at)?;
        if !wrong!(TheImagesOwnFilesStay) {
            names.remove(last.bytes());
        }
        Ok(())
    }

    /// `most` is how long the file may get. It always has whole blocks.
    fn pack(mut self, most: u64, into: &mut File) -> Result<(), PackError> {
        self.add_ours()?;
        let mut contents = mem::take(&mut self.contents);
        if wrong!(ContentsComeByName) {
            contents.sort_by(|one, next| one.at.cmp(&next.at));
        }
        let too_large = || PackError::TooLarge(TreePath::root());
        let mut rows = self.rows().ok_or_else(too_large)?;
        let head = PackedHead::new(rows.sizes).filter(|head| head.file_len() <= most);
        let start = head.ok_or_else(too_large)?.data_at();

        // What nobody writes is zero then: all that lies between two files.
        if !wrong!(WhatWasThereStays) {
            into.set_len(0).map_err(PackError::Write)?;
        }
        let mut next = start;
        for Waiting { file, at, bytes } in contents {
            // It has lost its name.
            let Some(row) = rows.find(file) else {
                continue;
            };
            into.seek(SeekFrom::Start(next)).map_err(PackError::Write)?;
            let mut out = Bounded {
                into: &mut *into,
                written: 0,
                room: most.saturating_sub(next),
                full: false,
            };
            let done = bytes.copy(&mut out);
            let (size, full) = (out.written, out.full);
            // Whoever writes needn't say that there was no room.
            if full {
                return Err(PackError::TooLarge(at));
            }
            done.map_err(|why| PackError::Contents { at, why })?;
            (row.at, row.size) = (next, size);
            next = next.saturating_add(size).next_multiple_of(PAGE);
            if wrong!(TheLastPageHasMore) && !size.is_multiple_of(PAGE) {
                into.write_all(b"more").map_err(PackError::Write)?;
            }
        }
        rows.sizes.data = next.saturating_sub(start);
        let head = PackedHead::new(rows.sizes).filter(|head| head.file_len() <= most);
        let head = head.ok_or_else(too_large)?;
        self.write_tables(&head, &rows, into)
            .map_err(PackError::Write)
    }
    /// All that has a name, folder by folder: first the root, then what is in it, and then what is in each of its folders.
    /// So the numbers don't depend on who came first. `None` if there are more than the tables can have.
    fn rows(&self) -> Option<Rows> {
        let mut rows = Rows {
            all: vec![Row::new(ROOT, NodeNr::ROOT, NodeNr::ROOT, None)],
            places: BTreeMap::from([(ROOT, 0)]),
            sizes: Sizes::default(),
        };
        let (mut last, mut name_nr) = (NodeNr::ROOT, NameNr::FIRST);
        let mut place = 0_usize;
        while let Some(row) = rows.all.get_mut(place) {
            row.first = name_nr;
            let (folder, nr) = (row.id, row.nr);
            let mut names = self.names_in(folder).unwrap_or_default();
            if wrong!(WhoCameFirstIsFirst) {
                names.sort_by_key(|(_, id)| *id);
            }
            for (name, id) in names {
                let is = &self.node(id)?.is;
                if let Some(again) = rows.find(id) {
                    again.links = again.links.checked_add(1)?;
                } else {
                    last = last.next()?;
                    rows.places.insert(id, rows.all.len());
                    rows.all.push(Row::new(id, last, nr, Some(name_nr)));
                    match is {
                        Inside::Folder(_) => {
                            let above = rows.all.get_mut(place)?;
                            above.links = above.links.checked_add(1)?;
                        }
                        Inside::Link(_) if wrong!(LinksTakeNoRoom) => {}
                        Inside::Link(way) => rows.has_text(way)?,
                        Inside::File | Inside::Special(_) => {}
                    }
                }
                if !wrong!(NamesTakeNoRoom) {
                    rows.has_text(name)?;
                }
                rows.sizes.names = rows.sizes.names.checked_add(1)?;
                name_nr = name_nr.next()?;
            }
            place = place.checked_add(1)?;
        }
        rows.sizes.nodes = u32::try_from(rows.all.len()).ok()?;
        Some(rows)
    }
    /// Everything but the files' bytes: the head, the nodes, the names, the text of the names, and then of the links.
    fn write_tables(&self, head: &PackedHead, rows: &Rows, into: &mut File) -> io::Result<()> {
        into.set_len(head.file_len())?;
        into.rewind()?;
        let mut out = BufWriter::new(into);
        out.write_all(bytes_of(head))?;

        let names = |row: &Row| self.names_in(row.id).unwrap_or_default();
        let all_names = || rows.all.iter().flat_map(names);
        let mut text = head.text_at();
        // Where the next text begins, and how long it is.
        let mut place = |bytes: &[u8]| {
            let (at, len) = (text, bytes.len() as u64);
            text = text.saturating_add(len);
            (at, len)
        };
        let places: Vec<_> = all_names().map(|(name, _)| place(name)).collect();
        for row in &rows.all {
            let Some(Node { about, is }) = self.node(row.id) else {
                continue;
            };
            let facts = |kind, device| row.facts(about, kind, device);
            let node = match is {
                Inside::Folder(names) => PackedNode::folder(
                    facts(FileKind::Folder, Device::NONE),
                    row.first,
                    low_half(names.len() as u64),
                    row.parent,
                    row.own,
                ),
                Inside::File => {
                    PackedNode::file(facts(FileKind::File, Device::NONE), row.at, row.size)
                }
                Inside::Link(way) => {
                    let (at, len) = place(way);
                    PackedNode::link(facts(FileKind::Link, Device::NONE), at, len)
                }
                Inside::Special(Special::Characters(device)) => {
                    PackedNode::special(facts(FileKind::Characters, *device))
                }
                Inside::Special(Special::Blocks(device)) => {
                    PackedNode::special(facts(FileKind::Blocks, *device))
                }
                Inside::Special(Special::Pipe) => {
                    let kind = match wrong!(APipeIsADevice) {
                        false => FileKind::Pipe,
                        true => FileKind::Characters,
                    };
                    PackedNode::special(facts(kind, Device::NONE))
                }
            };
            out.write_all(bytes_of(&node))?;
        }
        for ((_, id), (at, len)) in all_names().zip(places) {
            if let Some(row) = rows.get(id) {
                out.write_all(bytes_of(&PackedName::new(at, low_half(len), row.nr)))?;
            }
        }
        for (name, _) in all_names() {
            out.write_all(name)?;
        }
        for row in &rows.all {
            if let Some(Inside::Link(way)) = self.node(row.id).map(|node| &node.is) {
                out.write_all(way)?;
            }
        }
        out.flush()
    }
}
/// The table of nodes, before anybody writes it.
struct Rows {
    all: Vec<Row>,
    /// Where each node is in there.
    places: BTreeMap<Id, usize>,
    sizes: Sizes,
}
struct Row {
    id: Id,
    nr: NodeNr,
    links: u32,
    /// The number that the first name in it has, if it's a folder.
    first: NameNr,
    parent: NodeNr,
    own: Option<NameNr>,
    /// Where a file's bytes are, and how many.
    at: u64,
    size: u64,
}
impl Rows {
    fn get(&self, id: Id) -> Option<&Row> {
        self.all.get(*self.places.get(&id)?)
    }
    fn find(&mut self, id: Id) -> Option<&mut Row> {
        self.all.get_mut(*self.places.get(&id)?)
    }
    fn has_text(&mut self, text: &[u8]) -> Option<()> {
        self.sizes.text = self.sizes.text.checked_add(text.len() as u64)?;
        Some(())
    }
}
impl Row {
    /// It has the name that led to it.
    fn new(id: Id, nr: NodeNr, parent: NodeNr, own: Option<NameNr>) -> Row {
        Row {
            id,
            nr,
            links: 1,
            first: NameNr::FIRST,
            parent,
            own,
            at: 0,
            size: 0,
        }
    }
    fn facts(&self, about: &About, kind: FileKind, is: Device) -> Facts {
        let folder = kind == FileKind::Folder;
        let owner = Owner::new(is, about.user, about.group, about.mode.of_a(kind));
        Facts {
            // `.` in itself is one more name for a folder.
            links: self.links.saturating_add(folder.into()),
            runnable: kind == FileKind::File && about.mode.lets_somebody_run(),
            modified: about.modified,
            owner: OwnerBytes::of(&owner),
        }
    }
}

/// Why there is no packed image.
#[derive(Debug)]
#[non_exhaustive]
pub enum PackError {
    /// This can't be a [`TreePath`].
    BadPath(Vec<u8>),
    /// The folder that this should go into isn't there, or is something else.
    NoFolder(TreePath),
    /// Something has this name already.
    AlreadyThere(TreePath),
    /// A folder can't have one more name, and neither can what isn't there.
    NotAFile(TreePath),
    /// This link has to lead somewhere: 1 to 4,095 bytes, none of them zero.
    BadLink(TreePath),
    /// With this file, the image gets larger than any machine can map, which is 16 GiB, or larger than you allow. The root
    /// stands for the names alone.
    TooLarge(TreePath),
    /// The bytes of this file didn't come.
    Contents {
        /// Where it is in the image.
        at: TreePath,
        /// What went wrong.
        why: io::Error,
    },
    /// A pipe, a socket or a device of the host. What it would be in an image isn't clear.
    Unfit(PathBuf),
    /// The host didn't let us read this.
    Host {
        /// The host's path.
        path: PathBuf,
        /// What it said.
        why: io::Error,
    },
    /// The packed file couldn't be written, or read.
    Write(io::Error),
    /// This is no packed image, or one for another version of carrick, or it's damaged.
    BadImage(BadImage),
}
impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PackError::BadPath(path) => {
                write!(f, "\"{}\" is no path in an image", path.escape_ascii())
            }
            PackError::NoFolder(at) => write!(f, "there is no folder for {at}"),
            PackError::AlreadyThere(at) => write!(f, "{at} is there already"),
            PackError::NotAFile(at) => write!(f, "{at} is no file that can have another name"),
            PackError::BadLink(at) => write!(f, "the link {at} can't lead anywhere"),
            PackError::TooLarge(at) => write!(f, "with {at}, the image is too large"),
            PackError::Contents { at, why } => write!(f, "couldn't get what is in {at}: {why}"),
            PackError::Unfit(path) => {
                write!(f, "{} is no file, folder or link", path.display())
            }
            PackError::Host { path, why } => write!(f, "couldn't read {}: {why}", path.display()),
            PackError::Write(why) => write!(f, "couldn't use the packed file: {why}"),
            PackError::BadImage(BadImage(word)) => {
                write!(
                    f,
                    "this is no packed image that we can use: {word} is wrong"
                )
            }
        }
    }
}
impl Error for PackError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            PackError::Contents { why, .. }
            | PackError::Host { why, .. }
            | PackError::Write(why) => Some(why),
            PackError::BadPath(_)
            | PackError::NoFolder(_)
            | PackError::AlreadyThere(_)
            | PackError::NotAFile(_)
            | PackError::BadLink(_)
            | PackError::TooLarge(_)
            | PackError::Unfit(_)
            | PackError::BadImage(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With less room than a machine has, or the test would write 16 GiB.
    #[test]
    fn an_image_that_no_machine_can_map_is_refused() {
        let write = |second: usize, says_so: bool| {
            let mut packer = Packer::new();
            let mut file = |name: &str, bytes: usize| {
                let writer = move |out: &mut dyn Write| {
                    let done = (0..bytes).try_for_each(|_| out.write_all(&[1; 4096]));
                    if says_so { done } else { Ok(()) }
                };
                let at = TreePath::new(name).expect("a path");
                let done = packer.file(&at, About::roots(0), Contents::From(Box::new(writer)));
                done.expect("a new file");
            };
            file("/first", 100);
            file("/second", second);
            let mut into = crate::image::nameless().expect("a file");
            packer.write_up_to(image::BLOCK, &mut into)
        };
        // One page has the tables, two are carrick's own files, and 100 are the first file.
        let room = usize::try_from(image::BLOCK / PAGE).expect("few") - 103;
        write(room, true).expect("it just fits");
        for says_so in [true, false] {
            let why = write(room + 1, says_so).expect_err("there is no room");
            let which = matches!(&why, PackError::TooLarge(_));
            assert!(which, "nobody saw that it is too large: {why}");
        }
        let why = write(1000, true).expect_err("there is no room");
        assert_eq!(why.to_string(), "with /second, the image is too large");
    }
}
