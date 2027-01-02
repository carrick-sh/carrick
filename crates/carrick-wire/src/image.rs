//! A packed image: all files of a tree in one file, which the host writes and the kernel reads.
//!
//! | Part | What is in it |
//! |---|---|
//! | [`PackedHead`] | where the other parts begin, and how much is in each |
//! | nodes | a [`PackedNode`] for each file, folder, link, device and named pipe |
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
use crate::{
    Gpa, Record, WallTime, builds_if, bytes_of, filled, laid_out, numbered, record, wrong, x86,
};
use core::{fmt, mem::offset_of, num::NonZeroU32, ops::Range};

/// Raise it whenever the same files would give other bytes. That is so with another layout, but also if carrick puts other
/// files of its own over each image, if [`OwnerBytes`] mean something else, or if a rule for layers is mended.
///
/// The kernel refuses any other version. Whoever keeps packed images has the number in their names, and packs them again.
/// So an old file would be used for ever if the number stayed. `carrick-linux`'s test `other_bytes_have_another_version`
/// has the digest of a small image beside it.
pub const VERSION: u32 = 1;
/// "carrick" and a zero, as they lie in the file.
const MAGIC: u64 = 0x006b_6369_7272_6163;
/// A file's bytes begin at a multiple of this.
pub const PAGE: u64 = 4096;
/// The whole file is a multiple of this, because it's mapped into the machine with large pages.
pub const BLOCK: u64 = 2 << 20;
/// All images of one machine have this much room together. So none is longer.
pub const MOST: u64 = 16 << 30;

record! {
    /// A node's place in its table, plus 1. The root is 1, and 0 is no node.
    pub struct NodeNr(u32);
    /// A [`NameNr`] in a record. 0 is no name.
    struct NameOrNone(u32);
}
record! {
    /// A stretch of the area for images, of which the kernel will soon want some pages: 256 KiB that begin at a multiple of that.
    /// Whoever maps images may bring all of it at once. So nobody can ask for more than this with one request.
    ///
    /// Images are whole [`BLOCK`]s, so it never lies in two of them.
    pub struct Soon(u32);
}
impl Soon {
    /// Bare: a count of bytes.
    pub const LEN: u64 = 256 << 10;
    /// So many there are at most.
    pub const MANY: usize = (MOST / Soon::LEN) as usize;
    /// The one that has this place. `None` if that isn't in the area for `images`.
    pub fn with(images: &Range<Gpa>, at: Gpa) -> Option<Soon> {
        let inside = at.0.checked_sub(images.start.0)?;
        let number = u32::try_from(inside / Soon::LEN).ok()?;
        let number = if wrong!(TheNextStretchIsMeant) {
            number.saturating_add(1)
        } else {
            number
        };
        (at < images.end).then_some(Soon(number))
    }
    /// Which one it is, counted from the beginning of the area.
    pub fn number(self) -> u32 {
        self.0
    }
    /// Where it is, if the area for images begins at `first`. `None` if no address is so high.
    pub fn place(self, first: Gpa) -> Option<Range<Gpa>> {
        let start = u64::from(self.0).checked_mul(Soon::LEN)?;
        let start = start.checked_add(first.0)?;
        Some(Gpa(start)..Gpa(start.checked_add(Soon::LEN)?))
    }
}
const _: () = builds_if(
    BLOCK.is_multiple_of(Soon::LEN) && Soon::MANY < x86::NEVER_BRINGS as usize,
    "no stretch lies in two images, and none has the number that means no",
);
/// A name's place in its table, plus 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameNr(NonZeroU32);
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
    /// The one that [`get`](NodeNr::get) has given. Any other number is none's, or another's: whoever looks it up in a table hears that.
    ///
    /// Bare: this makes it a number of its own again.
    pub const fn of(nr: u32) -> NodeNr {
        NodeNr(nr)
    }
}
impl NameNr {
    pub const FIRST: NameNr = NameNr(NonZeroU32::MIN);
    /// `None` for 0, because no name has that number.
    ///
    /// Bare: this makes it a number of its own.
    pub fn new(nr: u32) -> Option<NameNr> {
        NonZeroU32::new(nr).map(NameNr)
    }
    /// The next one in the table. `None` if there can't be more.
    pub fn next(self) -> Option<NameNr> {
        self.0.checked_add(1).map(NameNr)
    }
    /// Bare: its place in the table, counted from 1. [`new`](NameNr::new) makes it a number of a name again.
    pub fn get(self) -> u32 {
        self.0.get()
    }
    /// Bare: how many names come before it in the table.
    fn before(self) -> u32 {
        self.0.get().saturating_sub(1)
    }
}
impl From<Option<NameNr>> for NameOrNone {
    fn from(nr: Option<NameNr>) -> NameOrNone {
        NameOrNone(nr.map_or(0, |nr| nr.0.get()))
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
        if wrong!(SumsWrapAround) {
            return Some(self.many.wrapping_mul(one as u64).wrapping_add(self.at));
        }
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
    /// A file, a folder, a link, a device or a named pipe.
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
        own: NameOrNone,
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
    laid_out(size_of::<PackedHead>() == 88);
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
    /// All-zero owner bytes for empty stack slots before initialization.
    pub const ZERO: OwnerBytes = OwnerBytes([0; 24]);
    /// It builds only if the record has exactly as many bytes.
    pub fn of<T: Record>(record: &T) -> OwnerBytes {
        const { builds_if(size_of::<T>() == size_of::<OwnerBytes>(), "24 bytes") };
        filled(|to| to.copy_from_slice(bytes_of(record)))
    }
    /// The other way.
    pub fn read<T: Record>(&self) -> T {
        const { builds_if(size_of::<T>() == size_of::<OwnerBytes>(), "24 bytes") };
        filled(|to| to.copy_from_slice(bytes_of(self)))
    }
}

/// So many bytes at a place inside the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Piece {
    at: u64,
    len: u64,
}
impl Piece {
    /// Where every packed image has its [`PackedHead`]. All other pieces come from [`Tables`]. A file may still be too short
    /// for it.
    pub const HEAD: Piece = Piece {
        at: 0,
        len: size_of::<PackedHead>() as u64,
    };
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
/// All bytes of one file. They begin with a page of the data, so a program may map them.
///
/// Only [`Tables::what`] makes one. Any other [`Piece`] can be of the tables, and no program gets those:
/// ```compile_fail,E0423
/// use carrick_wire::image::{FileBytes, Piece};
/// let _ = FileBytes(Piece::HEAD);
/// ```
/// ```compile_fail,E0308
/// use carrick_wire::image::{FileBytes, Piece};
/// fn a_program_maps(_: FileBytes) {}
/// a_program_maps(Piece::HEAD)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileBytes(Piece);
impl FileBytes {
    pub fn piece(self) -> Piece {
        self.0
    }
}

/// What something is called in a folder: 1 to 255 bytes without a `/` or a zero, and neither `.` nor `..`. It needn't be
/// UTF-8.
///
/// Whoever writes a name into an image, finds one in a layer or gets one from a program makes this out of it first. And so
/// does whoever reads one from a packed file, because that may be damaged. In a folder, names are sorted as these are.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name<'a>(&'a [u8]);
impl<'a> Name<'a> {
    /// It has no more bytes than this.
    pub const LONGEST: usize = 255;
    pub fn new(bytes: &'a [u8]) -> Result<Name<'a>, BadName> {
        let why = match bytes {
            [] => BadName::Empty,
            _ if bytes.len() > Name::LONGEST => BadName::TooLong,
            b"." | b".." => BadName::Dots,
            _ if bytes.contains(&b'/') && !wrong!(ANameMayHaveASlash) => BadName::HasSlash,
            _ if bytes.contains(&0) => BadName::HasZero,
            _ => return Ok(Name(bytes)),
        };
        Err(why)
    }
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}
impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{}\"", self.0.escape_ascii())
    }
}
/// Why some bytes are no [`Name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadName {
    Empty,
    /// More than 255 bytes, whatever they are.
    TooLong,
    /// `.` or `..`, which every folder has without a name.
    Dots,
    HasSlash,
    HasZero,
}
/// Where a link leads has no more bytes than this, and at least one.
pub const LONGEST_TARGET: usize = 4095;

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
    /// `None` if the file would be longer than [`MOST`].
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
        if !may_be_so_long(len) {
            return None;
        }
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
        let data = self.data.at;
        let may_be = len.is_multiple_of(BLOCK) && may_be_so_long(len);
        let follows = Some(data) == self.text.end(1) || wrong!(AnyTextIsLongEnough);
        // A part that would end behind every number has no end, and nothing begins there.
        let word = if self.magic != MAGIC {
            "the magic number"
        } else if self.version != VERSION {
            "the version"
        } else if self.spare != 0 {
            "the spare word"
        } else if self.len != len || !may_be {
            "the length"
        } else if self.nodes.at != size_of::<PackedHead>() as u64 {
            "where the nodes begin"
        } else if self.nodes.many == 0 {
            "the number of nodes"
        } else if Some(self.names.at) != self.nodes.end(size_of::<PackedNode>()) {
            "where the names begin"
        } else if Some(self.text.at) != self.names.end(size_of::<PackedName>()) {
            "where the text begins"
        } else if !follows || !data.is_multiple_of(PAGE) {
            "where the data begins"
        } else if self.data.end(1) != Some(len) {
            "how much data there is"
        } else {
            return Ok(Tables {
                nodes: self.nodes,
                names: self.names,
                text: self.text,
                data: self.data,
            });
        };
        Err(BadImage(word))
    }
}

/// Whoever writes an image and whoever reads it ask the same.
///
/// Bare: a count of bytes, as the packed file has it.
fn may_be_so_long(len: u64) -> bool {
    len <= MOST || wrong!(AnImageHasNoLimit)
}

/// Where everything is in an image whose head is right. All else in the file is checked here, each time that somebody
/// asks. `None` is always a damaged file.
///
/// Two things show only to whoever goes from one record to the next. A name can lead to a folder that is somewhere else, or
/// even above: [`Folder::parent`] and [`Folder::own_name`] say then that this isn't the way to it. And the names of a folder
/// can be out of order.
#[derive(Clone, Copy, Debug)]
pub struct Tables {
    nodes: Table,
    names: Table,
    text: Table,
    data: Table,
}
impl Tables {
    /// Bare: how many files, folders, links and devices there are.
    pub fn nodes(&self) -> u64 {
        self.nodes.many
    }
    /// Bare: how many names there are, in all folders together.
    pub fn names(&self) -> u64 {
        self.names.many
    }
    /// Where the [`PackedNode`] with this number is.
    pub fn node(&self, nr: NodeNr) -> Option<Piece> {
        self.nodes.entry::<PackedNode>(nr.0)
    }
    /// Where the [`PackedName`] with this number is.
    pub fn name(&self, nr: NameNr) -> Option<Piece> {
        self.names.entry::<PackedName>(nr.0.get())
    }
    /// Where the bytes of a name are: as many as a name can have. What they are, only [`Name::new`] can say.
    pub fn text(&self, name: &PackedName) -> Option<Piece> {
        self.some_text(name.at, name.len.into(), Name::LONGEST)
    }
    /// At least one byte, or it would be damaged.
    fn some_text(&self, at: u64, len: u64, most: usize) -> Option<Piece> {
        let fits = (1..=most as u64).contains(&len) || wrong!(ATextHasAnyLength);
        self.text.bytes(at, len).filter(|_| fits)
    }
    /// What node number `nr` is, and where all is that belongs to it.
    ///
    /// The root is a folder in itself, without a name. Any other folder has a name, and a larger number than the one that
    /// it's in. So whoever goes up from folder to folder gets to the root.
    pub fn what(&self, nr: NodeNr, node: &PackedNode) -> Option<What> {
        let (kind, is_root) = (Kind::numbered(node.kind)?, nr == NodeNr::ROOT);
        if is_root && kind != Kind::Folder && !wrong!(AnythingIsTheRoot) {
            return None;
        }
        let yes_or_no = node.runnable <= 1 || wrong!(ANumberIsAYes);
        let nothing_spare = node.spare == 0 || wrong!(ASpareWordIsAnything);
        if !(yes_or_no && nothing_spare) {
            return None;
        }
        Some(match kind {
            Kind::File => {
                let bytes = self.data.bytes(node.at, node.size)?;
                let whole = bytes.at.is_multiple_of(PAGE) || wrong!(AFileBeginsAnywhere);
                What::File(FileBytes(whole.then_some(bytes)?))
            }
            Kind::Folder => {
                let end = node.at.checked_add(node.size)?;
                let inside = end <= self.names.many;
                let own = NameNr::new(node.own.0);
                let above = (NodeNr::ROOT..nr).contains(&node.parent)
                    || is_root && node.parent == NodeNr::ROOT
                    || wrong!(AnyFolderIsAbove);
                let called = match own {
                    None => is_root,
                    Some(own) => !is_root && self.name(own).is_some(),
                } || wrong!(AFolderNeedsNoName);
                if !(above && called) {
                    return None;
                }
                What::Folder(Folder {
                    first: u32::try_from(node.at).ok().filter(|_| inside)?,
                    many: u32::try_from(node.size).ok()?,
                    parent: node.parent,
                    own,
                })
            }
            Kind::Link => What::Link(self.some_text(node.at, node.size, LONGEST_TARGET)?),
            Kind::Special => What::Special,
        })
    }
}
/// What a node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// Its bytes, from the beginning of a page. **A file without any has a place too, but maybe no page:** the place may be
    /// the end of the image. That is no damage.
    File(FileBytes),
    Folder(Folder),
    /// Where it leads: 1 to [`LONGEST_TARGET`] bytes. In a damaged file there may be a zero among them.
    Link(Piece),
    /// A device or a named pipe. The owner's bytes say which.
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
        NameNr::new(before.checked_add(1)?).filter(|_| place < self.many)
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
            own: None.into(),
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
            own: own.into(),
            ..PackedNode::new(Kind::Folder, facts, first.before().into(), many.into())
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
