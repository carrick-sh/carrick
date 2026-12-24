//! A packed image: all files of a tree in one file, which the host writes and the kernel reads.
//!
//! | Part | What is in it |
//! |---|---|
//! | [`PackedHead`] | where the other parts begin, and how much is in each |
//! | nodes | a [`PackedNode`] for each file, folder, link and device |
//! | names | a [`PackedName`] for each name in a folder. One folder's names lie together, sorted by their bytes |
//! | text | the bytes of the names, and where the links lead |
//! | data | each file's bytes, from the beginning of a page |
//!
//! Each part begins where the one before it ends. Zeros fill the text up to a whole [`PAGE`], and the data up to a whole
//! [`BLOCK`]. Both count as part of it. What lies behind a file's end in its last page is zero too, because a program
//! that maps the file sees it.
//!
//! The file may be damaged, so nobody gets a number out of it unchecked. A [`Piece`] is inside the file, and only a check
//! makes one.
use crate::{Record, WallTime, bytes_of, check, filled, laid_out, numbered, record, wrong};
use core::mem::offset_of;

/// Raise it with any change of the layout. Images are packed again then.
pub const VERSION: u32 = 1;
/// "carrick" and a zero, as they lie in the file.
const MAGIC: u64 = 0x006b_6369_7272_6163;
/// A file's bytes begin at a multiple of this.
pub const PAGE: u64 = 4096;
/// The whole file is a multiple of this, because it's mapped into the machine with large pages.
pub const BLOCK: u64 = 2 << 20;
/// All images of one machine have this much room together.
pub const MOST: u64 = 16 << 30;

record! {
    /// A node's place in its table, plus 1. The root is 1, and 0 is no node.
    pub struct NodeNr(u32);
    /// A name's place in its table, plus 1. 0 is no name.
    pub struct NameNr(u32);
}
impl NodeNr {
    pub const ROOT: NodeNr = NodeNr(1);
    /// The next one in the table. `None` if there can't be more.
    pub fn next(self) -> Option<NodeNr> {
        self.0.checked_add(1).map(NodeNr)
    }
    /// What programs see as the inode's number.
    pub fn get(self) -> u32 {
        self.0
    }
}
impl NameNr {
    const NONE: NameNr = NameNr(0);
    pub const FIRST: NameNr = NameNr(1);
    /// The next one in the table. `None` if there can't be more.
    pub fn next(self) -> Option<NameNr> {
        self.0.checked_add(1).map(NameNr)
    }
}

record! {
    /// How the file begins.
    pub struct PackedHead {
        magic: u64,
        version: u32,
        spare: u32,
        /// Of the whole file.
        len: u64,
        nodes: Table,
        names: Table,
        text: Table,
        data: Table,
    }
}
record! {
    struct Table {
        at: u64,
        /// Records, or bytes.
        many: u64,
    }
}
impl Table {
    /// The first byte behind it, if one entry takes so much.
    fn end(self, one: usize) -> Option<u64> {
        self.many.checked_mul(one as u64)?.checked_add(self.at)
    }
    /// Entry number `nr`, counted from 1.
    fn entry<T: Record>(self, nr: u32) -> Option<Piece> {
        let before = u64::from(nr.checked_sub(1)?);
        let len = size_of::<T>() as u64;
        let at = before.checked_mul(len)?.checked_add(self.at)?;
        let there = before < self.many || wrong!(AnyRowIsThere);
        there.then_some(Piece { at, len })
    }
    /// So many bytes, from `at` on in the whole file.
    fn bytes(self, at: u64, len: u64) -> Option<Piece> {
        let inside = at >= self.at && at.checked_add(len)? <= self.end(1)?;
        (inside || wrong!(APlaceMayBeOutside)).then_some(Piece { at, len })
    }
}
numbered! {
    enum Kind {
        File = 1,
        Folder = 2,
        Link = 3,
        Special = 4,
    }
}
record! {
    /// A file, a folder, a link or a device.
    pub struct PackedNode {
        /// A [`Kind`].
        kind: u32,
        links: u32,
        /// 1 or 0.
        runnable: u32,
        /// A folder's. 0 for anything else.
        parent: NodeNr,
        /// How many bytes a file has, or the way of a link. How many names are in a folder.
        size: u64,
        /// Where they begin: a byte of the whole file, or a place in the table of names.
        at: u64,
        modified: WallTime,
        /// What a folder is called.
        own: NameNr,
        spare: u32,
        owner: OwnerBytes,
    }
}
record! {
    /// A name in a folder.
    pub struct PackedName {
        /// Where its bytes are in the whole file, and how many.
        at: u64,
        len: u32,
        node: NodeNr,
    }
}
record! {
    /// What only the kind of program understands that the image is for, such as who owns the file.
    pub struct OwnerBytes([u8; 24]);
}
const _: () = {
    laid_out(size_of::<PackedHead>() == 88 && VERSION == 1);
    laid_out(offset_of!(PackedHead, magic) == 0 && offset_of!(PackedHead, version) == 8);
    laid_out(offset_of!(PackedHead, len) == 16 && offset_of!(PackedHead, nodes) == 24);
    laid_out(offset_of!(PackedHead, names) == 40 && offset_of!(PackedHead, text) == 56);
    laid_out(offset_of!(PackedHead, data) == 72);
    laid_out(size_of::<PackedNode>() == 72 && size_of::<PackedName>() == 16);
    laid_out(offset_of!(PackedNode, kind) == 0 && offset_of!(PackedNode, links) == 4);
    laid_out(offset_of!(PackedNode, runnable) == 8 && offset_of!(PackedNode, parent) == 12);
    laid_out(offset_of!(PackedNode, size) == 16 && offset_of!(PackedNode, at) == 24);
    laid_out(offset_of!(PackedNode, modified) == 32 && offset_of!(PackedNode, own) == 40);
    laid_out(offset_of!(PackedNode, owner) == 48);
    laid_out(offset_of!(PackedName, at) == 0 && offset_of!(PackedName, len) == 8);
    laid_out(offset_of!(PackedName, node) == 12);
};

impl OwnerBytes {
    /// It builds only if the record has exactly as many bytes.
    pub fn of<T: Record>(record: &T) -> OwnerBytes {
        const { check(size_of::<T>() == size_of::<OwnerBytes>(), "24 bytes") };
        filled(|to| to.copy_from_slice(bytes_of(record)))
    }
    /// The other way.
    pub fn read<T: Record>(&self) -> T {
        const { check(size_of::<T>() == size_of::<OwnerBytes>(), "24 bytes") };
        filled(|to| to.copy_from_slice(bytes_of(self)))
    }
}

/// So many bytes at a place inside the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    at: u64,
    len: u64,
}
impl Piece {
    /// Counted from the beginning of the file.
    pub fn at(self) -> u64 {
        self.at
    }
    pub fn len(self) -> u64 {
        self.len
    }
    pub fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Which word of a packed image's head makes no sense.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadImage(pub &'static str);

/// How much is in a tree, for its [`PackedHead`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sizes {
    pub nodes: u32,
    pub names: u32,
    /// The bytes of all names, and of where all links lead.
    pub text: u64,
    /// The bytes of all files, each in whole pages.
    pub data: u64,
}
impl PackedHead {
    /// `None` if a number is too large for the file.
    pub fn new(sizes: Sizes) -> Option<PackedHead> {
        let nodes = Table {
            at: size_of::<PackedHead>() as u64,
            many: sizes.nodes.into(),
        };
        let names = Table {
            at: nodes.end(size_of::<PackedNode>())?,
            many: sizes.names.into(),
        };
        let text = names.end(size_of::<PackedName>())?;
        let data = (text.checked_add(sizes.text)?).checked_next_multiple_of(PAGE)?;
        let len = (data.checked_add(sizes.data)?).checked_next_multiple_of(BLOCK)?;
        Some(PackedHead {
            magic: MAGIC,
            version: VERSION,
            spare: 0,
            len,
            nodes,
            names,
            text: Table {
                at: text,
                many: data.checked_sub(text)?,
            },
            data: Table {
                at: data,
                many: len.checked_sub(data)?,
            },
        })
    }
    /// How long the whole file is.
    pub fn file_len(&self) -> u64 {
        self.len
    }
    /// Where the bytes of the names begin.
    pub fn text_at(&self) -> u64 {
        self.text.at
    }
    /// Where the first file's bytes begin.
    pub fn data_at(&self) -> u64 {
        self.data.at
    }
    /// `len` is how long the file really is. Every word of the head follows from the others and from that, so a head with
    /// one wrong word is never taken.
    pub fn tables(&self, len: u64) -> Result<Tables, BadImage> {
        let after = |table: Table, one| table.end(one).ok_or(BadImage("a number of entries"));
        let nodes = after(self.nodes, size_of::<PackedNode>())?;
        let names = after(self.names, size_of::<PackedName>())?;
        let head = size_of::<PackedHead>() as u64;
        let rules = [
            (self.magic == MAGIC, "the magic number"),
            (self.version == VERSION, "the version"),
            (self.spare == 0, "the spare word"),
            (self.len == len, "the length"),
            (len.is_multiple_of(BLOCK), "the length"),
            (self.nodes.at == head, "where the nodes begin"),
            (self.nodes.many != 0, "the number of nodes"),
            (self.names.at == nodes, "where the names begin"),
            (self.text.at == names, "where the text begins"),
            (
                self.data.at == after(self.text, 1)? || wrong!(AnyTextIsLongEnough),
                "where the data begins",
            ),
            (self.data.at.is_multiple_of(PAGE), "where the data begins"),
            (after(self.data, 1)? == len, "how much data there is"),
        ];
        match rules.into_iter().find(|(holds, _)| !holds) {
            Some((_, word)) => Err(BadImage(word)),
            None => Ok(Tables {
                nodes: self.nodes,
                names: self.names,
                text: self.text,
                data: self.data,
            }),
        }
    }
}

/// Where everything is in an image whose head is right. All else in the file is checked here, each time that somebody
/// asks. `None` is always a damaged file.
#[derive(Clone, Copy, Debug)]
pub struct Tables {
    nodes: Table,
    names: Table,
    text: Table,
    data: Table,
}
impl Tables {
    /// Where the [`PackedNode`] with this number is.
    pub fn node(&self, nr: NodeNr) -> Option<Piece> {
        self.nodes.entry::<PackedNode>(nr.0)
    }
    /// Where the [`PackedName`] with this number is.
    pub fn name(&self, nr: NameNr) -> Option<Piece> {
        self.names.entry::<PackedName>(nr.0)
    }
    /// Where the bytes of a name are: 1 to 255.
    pub fn text(&self, name: &PackedName) -> Option<Piece> {
        let fits = matches!(name.len, 1..=255);
        self.text.bytes(name.at, name.len.into()).filter(|_| fits)
    }
    /// What a node is, and where all is that belongs to it.
    pub fn what(&self, node: &PackedNode) -> Option<What> {
        Some(match Kind::numbered(node.kind)? {
            Kind::File => {
                let bytes = self.data.bytes(node.at, node.size)?;
                let whole = bytes.at.is_multiple_of(PAGE) || wrong!(AFileBeginsAnywhere);
                What::File(whole.then_some(bytes)?)
            }
            Kind::Folder => {
                let end = node.at.checked_add(node.size)?;
                let inside = end <= self.names.many;
                let own = (node.own != NameNr::NONE).then_some(node.own);
                What::Folder(Folder {
                    first: u32::try_from(node.at).ok().filter(|_| inside)?,
                    many: u32::try_from(node.size).ok()?,
                    parent: node.parent,
                    own,
                })
            }
            Kind::Link => What::Link(self.text.bytes(node.at, node.size)?),
            Kind::Special => What::Special,
        })
    }
}
/// What a node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// Its bytes, from the beginning of a page.
    File(Piece),
    Folder(Folder),
    /// Where it leads.
    Link(Piece),
    /// A device. The owner's bytes say which.
    Special,
}
/// A folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Folder {
    /// How many names come before its own in the table.
    first: u32,
    many: u32,
    parent: NodeNr,
    own: Option<NameNr>,
}
impl Folder {
    /// The folder that it's in. The root is in itself.
    pub fn parent(&self) -> NodeNr {
        self.parent
    }
    /// What it's called there. Only the root has no name.
    pub fn own_name(&self) -> Option<NameNr> {
        self.own
    }
    /// How many names are in it.
    pub fn len(&self) -> u32 {
        self.many
    }
    pub fn is_empty(&self) -> bool {
        self.many == 0
    }
    /// Its name number `place`, counted from 0. They are sorted by their bytes. `None` behind the last one.
    pub fn name(&self, place: u32) -> Option<NameNr> {
        let before = self.first.checked_add(place)?;
        (place < self.many).then_some(NameNr(before.checked_add(1)?))
    }
}

/// What the table says of every node, whatever it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    /// How many names it has. A folder has 2, and 1 for each folder in it.
    pub links: u32,
    /// May anybody run it?
    pub runnable: bool,
    pub modified: WallTime,
    pub owner: OwnerBytes,
}
impl PackedNode {
    fn new(kind: Kind, facts: Facts, at: u64, size: u64) -> PackedNode {
        PackedNode {
            kind: kind as u32,
            links: facts.links,
            runnable: facts.runnable.into(),
            parent: NodeNr(0),
            size,
            at,
            modified: facts.modified,
            own: NameNr::NONE,
            spare: 0,
            owner: facts.owner,
        }
    }
    /// Its bytes are at `at` in the whole file.
    pub fn file(facts: Facts, at: u64, size: u64) -> PackedNode {
        PackedNode::new(Kind::File, facts, at, size)
    }
    /// The bytes that say where it leads are at `at` in the whole file.
    pub fn link(facts: Facts, at: u64, size: u64) -> PackedNode {
        PackedNode::new(Kind::Link, facts, at, size)
    }
    pub fn special(facts: Facts) -> PackedNode {
        PackedNode::new(Kind::Special, facts, 0, 0)
    }
    /// `first` is the first name of it that the table has, or would have. `own` is what it's called in `parent`.
    pub fn folder(
        facts: Facts,
        first: NameNr,
        many: u32,
        parent: NodeNr,
        own: Option<NameNr>,
    ) -> PackedNode {
        PackedNode {
            parent,
            own: own.unwrap_or(NameNr::NONE),
            ..PackedNode::new(
                Kind::Folder,
                facts,
                first.0.saturating_sub(1).into(),
                many.into(),
            )
        }
    }
    pub fn facts(&self) -> Facts {
        Facts {
            links: self.links,
            runnable: self.runnable != 0,
            modified: self.modified,
            owner: self.owner,
        }
    }
}
impl PackedName {
    /// Its bytes are at `at` in the whole file.
    pub fn new(at: u64, len: u32, node: NodeNr) -> PackedName {
        PackedName { at, len, node }
    }
    /// Whose name it is.
    pub fn node(&self) -> NodeNr {
        self.node
    }
}
