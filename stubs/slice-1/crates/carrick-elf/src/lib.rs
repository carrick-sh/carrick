//! Reads 64-bit little-endian ELF files. It says what is in one and never what that's good for, so the
//! loader, a personality and the test runner can all use it. The layout is the System V ABI's, chapters
//! 4 and 5.
#![no_std]
use carrick_wire::{Cursor, index, record};

record! {
    /// How far into the file.
    pub struct FileOffset(pub u64);
    /// Where the file wants something in memory. Nobody has checked it.
    pub struct Address(pub u64);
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
    /// It says where it goes, and can't go elsewhere.
    pub const FIXED: FileKind = FileKind(2);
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
    pub const fn has(self, other: SegmentFlags) -> bool {
        self.0 & other.0 == other.0
    }
}
record! {
    pub struct Ident {
        pub magic: [u8; 4],
        pub class: u8,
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
    struct NoteHeader {
        owner_len: u32,
        len: u32,
        kind: u32,
    }
}
impl Ident {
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
const _: () = assert!(size_of::<FileHeader>() == 64 && size_of::<Segment>() == 56);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadElf {
    TooShort,
    /// Not ELF, or not 64-bit and little-endian.
    NotElf64,
    AnotherMachine(Machine),
    /// The segments aren't where the header says, or have another size.
    BadSegments,
}

#[derive(Clone, Copy)]
pub struct Elf<'a> {
    file: &'a [u8],
    header: FileHeader,
}
impl<'a> Elf<'a> {
    pub fn parse(file: &'a [u8], ours: Machine) -> Result<Elf<'a>, BadElf> {
        let header: FileHeader = Cursor::new(file).take().ok_or(BadElf::TooShort)?;
        let (theirs, good) = (header.ident, Ident::ELF64);
        if (theirs.magic, theirs.class, theirs.order, theirs.version) != (good.magic, good.class, good.order, good.version) {
            return Err(BadElf::NotElf64);
        }
        if header.machine != ours {
            return Err(BadElf::AnotherMachine(header.machine));
        }
        let elf = Elf { file, header };
        let there = elf.segments().count() == usize::from(header.segment_count);
        let sized = usize::from(header.segment_len) == size_of::<Segment>();
        (there && sized).then_some(elf).ok_or(BadElf::BadSegments)
    }
    pub fn header(&self) -> &FileHeader {
        &self.header
    }
    /// In the file's order.
    pub fn segments(&self) -> impl Iterator<Item = Segment> + use<'a> {
        let mut at = Cursor::starting(self.file, index(self.header.segments.0));
        (0..self.header.segment_count).map_while(move |_| at.as_mut()?.take())
    }
    /// What the file has of it. The rest of `memory_len` is zero.
    pub fn contents(&self, of: &Segment) -> Option<&'a [u8]> {
        Cursor::starting(self.file, index(of.offset.0))?.bytes(index(of.file_len))
    }
    /// `None` as soon as one is damaged.
    pub fn notes(&self, of: &Segment) -> Option<Notes<'a>> {
        Some(Notes(Cursor::new(self.contents(of)?)))
    }
}
/// The notes in one segment. Names and contents are each padded to four bytes.
pub struct Notes<'a>(Cursor<'a>);
pub struct Note<'a> {
    /// With its final zero.
    pub owner: &'a [u8],
    pub kind: u32,
    pub contents: &'a [u8],
}
impl<'a> Iterator for Notes<'a> {
    type Item = Note<'a>;
    fn next(&mut self) -> Option<Note<'a>> {
        let NoteHeader { owner_len, len, kind } = self.0.take()?;
        let owner = self.0.bytes(index(owner_len.into()))?;
        self.0.align(4)?;
        let contents = self.0.bytes(index(len.into()))?;
        let _ = self.0.align(4); // the last one may end without its padding
        Some(Note { owner, kind, contents })
    }
}
