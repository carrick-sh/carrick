//! What is in a 64-bit little-endian ELF file, and not whether it is any good (BYTES).
//!
//! Each caller keeps its own policy: the kernel loader wants a note and physical addresses, while
//! Linux wants a fixed, static program whose parts do not overlap.
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]
#![warn(
    clippy::little_endian_bytes,
    clippy::host_endian_bytes,
    clippy::big_endian_bytes,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::unwrap_used,
    clippy::wildcard_enum_match_arm,
    clippy::let_underscore_must_use,
    clippy::unused_result_ok,
    clippy::undocumented_unsafe_blocks,
    clippy::mem_forget,
    clippy::fn_params_excessive_bools,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::ignore_without_reason,
    clippy::panic,
    clippy::expect_used,
    clippy::unreachable,
    clippy::unimplemented,
    clippy::large_stack_frames
)]

use carrick_wire::{Cursor, index, record};

record! {
    pub struct FileOffset(pub u64);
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
    /// Fixed-address executable (`ET_EXEC`).
    pub const FIXED: FileKind = FileKind(2);
    /// Position-independent executable or shared object (`ET_DYN`).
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

#[derive(Clone, Copy, Debug)]
pub struct Elf<'a> {
    file: &'a [u8],
    header: FileHeader,
}

impl<'a> Elf<'a> {
    pub fn parse(file: &'a [u8], ours: Machine) -> Result<Elf<'a>, BadElf> {
        let header: FileHeader = Cursor::new(file).take().ok_or(BadElf::TooShort)?;
        let (theirs, good) = (header.ident, Ident::ELF64);
        if (theirs.magic, theirs.class, theirs.order, theirs.version)
            != (good.magic, good.class, good.order, good.version)
        {
            return Err(BadElf::NotElf64);
        }
        if header.machine != ours {
            return Err(BadElf::AnotherMachine(header.machine));
        }
        let elf = Elf { file, header };
        let sized = usize::from(header.segment_len) == size_of::<Segment>();
        let there = elf.segments().count() == usize::from(header.segment_count);
        (there && sized).then_some(elf).ok_or(BadElf::BadSegments)
    }

    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    /// Program headers, in file order.
    pub fn segments(&self) -> impl Iterator<Item = Segment> + use<'a> {
        let mut at = Cursor::starting(self.file, index(self.header.segments.0));
        (0..self.header.segment_count).map_while(move |_| at.as_mut()?.take())
    }

    /// What the file holds for this segment. Bytes past `file_len` up to `memory_len` are zero.
    pub fn contents(&self, of: &Segment) -> Option<&'a [u8]> {
        Cursor::starting(self.file, index(of.offset.0))?.bytes(index(of.file_len))
    }

    /// Notes in a segment. Stops with `None` as soon as one is damaged.
    pub fn notes(&self, of: &Segment) -> Option<Notes<'a>> {
        Some(Notes(Cursor::new(self.contents(of)?)))
    }
}

/// The notes in one segment. Owners and contents are each padded to four bytes.
#[derive(Clone, Copy, Debug)]
pub struct Notes<'a>(Cursor<'a>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note<'a> {
    /// With its final zero byte if present in the file.
    pub owner: &'a [u8],
    pub kind: u32,
    pub contents: &'a [u8],
}

impl<'a> Iterator for Notes<'a> {
    type Item = Note<'a>;

    fn next(&mut self) -> Option<Note<'a>> {
        let NoteHeader {
            owner_len,
            len,
            kind,
        } = self.0.take()?;
        let owner = self.0.bytes(index(u64::from(owner_len)))?;
        self.0.align(4)?;
        let contents = self.0.bytes(index(u64::from(len)))?;
        // The final note in a segment may omit its trailing padding.
        let _ = self.0.align(4);
        Some(Note {
            owner,
            kind,
            contents,
        })
    }
}
