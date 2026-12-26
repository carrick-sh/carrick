//! Reads 64-bit little-endian ELF files. It says what is in one and never whether that's any good,
//! so the loader, a personality and the test runner can all use it. Each keeps its own rules.
//!
//! It refuses only what it can't read. What it doesn't look at is in [`Elf::header`] for whoever
//! cares: the versions, the header's own length, what kind of file it is.
//!
//! The layout is the System V ABI's, chapters 4 and 5.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::todo)]
use carrick_wire::{Cursor, index, laid_out, record};

record! {
    /// How far into the file.
    pub struct FileOffset(pub u64);
    /// Where the file wants something in memory. Nobody has checked it.
    pub struct Address(pub u64);
    /// Which CPU it is for.
    pub struct Machine(pub u16);
    pub struct FileKind(pub u16);
    pub struct SegmentKind(pub u32);
    pub struct SegmentFlags(pub u32);
}
impl Machine {
    pub const X86_64: Machine = Machine(62);
    pub const AARCH64: Machine = Machine(183);
}
impl FileKind {
    /// A program that says where it goes, and can't go elsewhere.
    pub const FIXED: FileKind = FileKind(2);
    /// A library, or a program that can go anywhere.
    pub const MOVABLE: FileKind = FileKind(3);
}
impl SegmentKind {
    pub const LOAD: SegmentKind = SegmentKind(1);
    pub const DYNAMIC: SegmentKind = SegmentKind(2);
    pub const INTERPRETER: SegmentKind = SegmentKind(3);
    pub const NOTE: SegmentKind = SegmentKind(4);
}
impl SegmentFlags {
    pub const EXECUTE: SegmentFlags = SegmentFlags(1);
    pub const WRITE: SegmentFlags = SegmentFlags(2);
    pub const READ: SegmentFlags = SegmentFlags(4);
    /// All of them, if `other` is several.
    pub const fn has(self, other: SegmentFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

record! {
    /// The first 16 bytes, which say how to read the rest.
    pub struct Ident {
        pub magic: [u8; 4],
        /// 32 or 64 bits.
        pub class: u8,
        /// Which byte of a number comes first.
        pub order: u8,
        pub version: u8,
        pub abi: u8,
        pub abi_version: u8,
        pub _unused: [u8; 7],
    }
    pub struct FileHeader {
        pub ident: Ident,
        pub kind: FileKind,
        pub machine: Machine,
        pub version: u32,
        pub entry: Address,
        /// Where the [`Segment`]s are.
        pub segments: FileOffset,
        pub sections: FileOffset,
        pub flags: u32,
        pub own_len: u16,
        pub segment_len: u16,
        pub segment_count: u16,
        pub section_len: u16,
        pub section_count: u16,
        pub section_names: u16,
    }
    /// A program header: one piece of the file, and where it goes in memory.
    pub struct Segment {
        pub kind: SegmentKind,
        pub flags: SegmentFlags,
        pub offset: FileOffset,
        pub address: Address,
        pub physical: Address,
        pub file_len: u64,
        pub memory_len: u64,
        pub align: u64,
    }
    /// Then come the owner and the contents, each padded to four bytes.
    pub struct NoteHeader {
        pub owner_len: u32,
        pub len: u32,
        pub kind: u32,
    }
}
impl Ident {
    /// What an ordinary file begins with.
    pub const ELF64: Ident = Ident {
        magic: *b"\x7fELF",
        class: 2,
        order: 1,
        version: 1,
        abi: 0,
        abi_version: 0,
        _unused: [0; 7],
    };
}
const _: () = laid_out(size_of::<FileHeader>() == 64 && size_of::<Segment>() == 56);
/// Then there are at least as many, and the real count is in the first section's header (elf(5),
/// `PN_XNUM`). We don't look there.
const COUNT_IS_ELSEWHERE: u16 = 0xffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadElf {
    /// Not even a whole [`FileHeader`].
    TooShort,
    /// Not ELF, or not 64-bit and little-endian.
    NotElf64,
    AnotherMachine(Machine),
    /// The segments' headers aren't all in the file, or have another size than ours, or are too many
    /// for the file's header to say how many.
    BadSegments,
}

/// A stretch of a file. Whoever has one knows that the file is so long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileRange {
    from: FileOffset,
    /// Bare: a count of bytes.
    len: u64,
}
impl FileRange {
    /// `None` if a file of `size` bytes hasn't got all of it.
    ///
    /// Bare: counts of bytes.
    pub fn new(from: FileOffset, len: u64, size: u64) -> Option<FileRange> {
        let end = from.0.checked_add(len)?;
        (end <= size).then_some(FileRange { from, len })
    }
    /// Where it begins.
    pub fn from(self) -> FileOffset {
        self.from
    }
    /// Bare: a count of bytes.
    pub fn len(self) -> u64 {
        self.len
    }
    pub fn is_empty(self) -> bool {
        self.len == 0
    }
}

impl FileHeader {
    /// `start` is the beginning of a file, and may be all of it.
    ///
    /// Bare: a file's bytes, and this makes the type of them.
    pub fn read(start: &[u8], ours: Machine) -> Result<FileHeader, BadElf> {
        let header: FileHeader = Cursor::new(start).take().ok_or(BadElf::TooShort)?;
        let (theirs, good) = (header.ident, Ident::ELF64);
        if (theirs.magic, theirs.class, theirs.order) != (good.magic, good.class, good.order) {
            return Err(BadElf::NotElf64);
        }
        if header.machine != ours {
            return Err(BadElf::AnotherMachine(header.machine));
        }
        Ok(header)
    }
    /// Where the segments' headers are in a file of `size` bytes, for [`Segments::read`].
    ///
    /// Bare: a count of bytes.
    pub fn segments_in(&self, size: u64) -> Result<FileRange, BadElf> {
        let (from, count) = match self.segment_count {
            // Then the other fields say nothing either.
            0 => (FileOffset(0), 0),
            COUNT_IS_ELSEWHERE => return Err(BadElf::BadSegments),
            _ if usize::from(self.segment_len) != size_of::<Segment>() => {
                return Err(BadElf::BadSegments);
            }
            count => (self.segments, u64::from(count)),
        };
        let len = count.checked_mul(size_of::<Segment>() as u64);
        let there = len.and_then(|len| FileRange::new(from, len, size));
        there.ok_or(BadElf::BadSegments)
    }
}
/// The segments, in the file's order.
#[derive(Clone, Copy)]
pub struct Segments<'a> {
    /// Whole [`Segment`]s, and nothing else.
    all: Cursor<'a>,
}
impl<'a> Segments<'a> {
    /// `headers` are the bytes that [`FileHeader::segments_in`] names. Whatever is behind the last whole one, nobody sees.
    ///
    /// Bare: a file's bytes, and this makes the type of them.
    pub fn read(headers: &'a [u8]) -> Segments<'a> {
        let all = Cursor::new(headers);
        Segments { all }
    }
    pub fn each(&self) -> impl Iterator<Item = Segment> + use<'a> {
        let mut left = self.all;
        core::iter::from_fn(move || left.take())
    }
}

/// All of a file.
#[derive(Clone, Copy)]
pub struct Elf<'a> {
    file: &'a [u8],
    header: FileHeader,
    segments: Segments<'a>,
}
impl<'a> Elf<'a> {
    pub fn parse(file: &'a [u8], ours: Machine) -> Result<Elf<'a>, BadElf> {
        let header = FileHeader::read(file, ours)?;
        let there = header.segments_in(file.len() as u64)?;
        let headers = bytes_of_range(file, there).ok_or(BadElf::BadSegments)?;
        let segments = Segments::read(headers);
        Ok(Elf {
            file,
            header,
            segments,
        })
    }
    pub fn header(&self) -> &FileHeader {
        &self.header
    }
    /// All of them, in the file's order.
    pub fn segments(&self) -> impl Iterator<Item = Segment> + use<'a> {
        self.segments.each()
    }
    /// What the file has of it, or `None` if that's not all in the file. The rest of `memory_len` is
    /// zero.
    pub fn contents(&self, of: &Segment) -> Option<&'a [u8]> {
        if of.file_len == 0 {
            // It has nothing, wherever that is: a tool that cuts off the end of a file can leave
            // the offset of an empty segment behind it.
            return Some(&[]);
        }
        let there = FileRange::new(of.offset, of.file_len, self.file.len() as u64)?;
        bytes_of_range(self.file, there)
    }
    /// `None` if they aren't all in the file.
    ///
    /// Each part of a note is padded to four bytes, also in a segment that is aligned to 8, where
    /// `readelf` pads to eight. No file that we tried shows the difference.
    pub fn notes(&self, of: &Segment) -> Option<Notes<'a>> {
        Some(Notes(Cursor::new(self.contents(of)?)))
    }
}
/// Bare: a file, and a part of it.
fn bytes_of_range(file: &[u8], there: FileRange) -> Option<&[u8]> {
    Cursor::starting(file, index(there.from.0))?.bytes(index(there.len))
}

/// The notes in one segment. It ends before the first that isn't all there.
#[derive(Clone, Debug)]
pub struct Notes<'a>(Cursor<'a>);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note<'a> {
    /// With its final zero, if it has one.
    pub owner: &'a [u8],
    /// Means something only to the owner.
    pub kind: u32,
    pub contents: &'a [u8],
}
impl<'a> Iterator for Notes<'a> {
    type Item = Note<'a>;
    fn next(&mut self) -> Option<Note<'a>> {
        // A copy, so that nobody who asks again gets something from inside a damaged note.
        let mut at = self.0;
        let NoteHeader {
            owner_len,
            len,
            kind,
        } = at.take()?;
        let owner = at.bytes(index(owner_len.into()))?;
        at.align(4)?;
        let contents = at.bytes(index(len.into()))?;
        // The last one may end without its padding. What is left then is too short for another.
        at.align(4).unwrap_or(());
        self.0 = at;
        Some(Note {
            owner,
            kind,
            contents,
        })
    }
}
