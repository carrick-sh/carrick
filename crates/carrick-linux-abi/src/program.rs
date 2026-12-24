//! Which files are programs that we run, and where their parts go.
//!
//! The rules are the ELF specification's (System V ABI, chapter 5) and what real Linux does with a file.
//! `tests/program.rs` asks it. Linux also runs some files that we refuse:
//!
//! - One that isn't ELF, and begins with `#!` and the path of an interpreter. Those come in slice 3.
//! - One that doesn't say that it is 64-bit and little-endian, and one that really is for the 32-bit CPU of
//!   the same family.
//! - One that wants an interpreter. Those come in slice 3 too.
//! - One that can go anywhere, and has addresses above 46 bits all the same. Linux puts its lowest part where it
//!   likes. We add the same to all its addresses, whatever they are.
//! - One where two parts have the same address, or share a page. There Linux gives the page the rights of
//!   the last one. The specification wants a single set of rights for each page.
//! - More than 73 segments, which Linux runs only since some version after 6.12.
//! - One with addresses above 47 bits. Linux has them on arm64, and on x86-64 if the CPU has five levels of
//!   page tables.
//! - One with a part below 64 KiB. For Linux, that is a setting of the machine.
//! - A part that goes on behind the end of the file, or a program that starts in the page of a part and
//!   not in the part itself.
//!
//! A part is whole pages of the file, as on Linux: around its own bytes a program finds what the file has there. The
//! specification leaves that open. Where a part has more in memory than in the file, it wants zeros. In the last page that
//! has bytes of the file, a program finds them only if the part can be written, on Linux too.
//!
//! We also take a program that Linux begins to start and then kills, because its parts leave no room for a
//! stack. Whether there is room, for that and in memory, is for whoever loads it. And we take one that can go anywhere
//! whose first part has nothing in the file. Linux 6.12 kills it on x86-64, but nothing in the specification is against it.
use carrick_arch::{PAGE as PAGE_LEN, Pages, Rights, UserVa, VaRange};
use carrick_elf::{
    Address, BadElf, FileHeader, FileKind, FileRange, Machine, Segment, SegmentFlags, SegmentKind,
    Segments,
};
use carrick_wire::{Cursor, index, wrong};

const PAGE: u64 = PAGE_LEN as u64;
/// So much of a file `execve` looks at first. That has the segments' headers in it, or [`Parsed::More`] says where they are.
pub const HEAD: usize = PAGE_LEN;
/// A page of them. Linux 6.12 reads no more, and 7.0 reads 64 KiB. Each part is compared with all those
/// before it, so with many more a file could keep us busy.
pub const MOST_SEGMENTS: usize = PAGE_LEN / size_of::<Segment>();
/// `PT_GNU_STACK`.
const STACK: SegmentKind = SegmentKind(0x6474_e551);
/// How far a program that can go anywhere is moved: into the middle of the user half. So there is much room above it, for
/// its heap and for what it maps, and its own lowest address may be 0.
///
/// The ELF specification wants a multiple of every alignment that the file asks for. This is one of all that Linux can meet
/// on x86-64 too: there it kills a program that wants 2^47. It's the same in every run. Linux takes another place each
/// time, so that nobody can guess it.
const MOVED: u64 = 1 << 46;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadProgram {
    /// It can't be read, or is for another CPU.
    Elf(BadElf),
    /// It's an object file, a core dump, or something that nobody knows.
    NotAProgram(FileKind),
    /// It wants an interpreter to load it, such as `ld.so`.
    NotStatic,
    /// More than a page of segments' headers.
    TooMany,
    /// A part isn't all in the file, has more there than in memory, or begins at another place in its page
    /// than in the file.
    BadPart(Segment),
    /// A part isn't all in the user half, or is where a null pointer points, or wants an alignment that no place has.
    OutOfReach(Segment),
    /// It shares a page with a part before it.
    Overlaps(Segment),
    /// It starts where there is no code.
    BadEntry(Address),
}

/// A static program for this CPU, and where it goes. No two of its parts share a page.
///
/// One that can go anywhere has been moved in all that is said here. Its own code sees to the addresses in its memory,
/// before its `main`, and nobody else may: they would be moved twice.
#[derive(Clone, Copy)]
pub struct Program<'a> {
    pub entry: UserVa,
    file: Placed<'a>,
}
/// A file, and how far its parts are moved.
#[derive(Clone, Copy)]
struct Placed<'a> {
    header: FileHeader,
    segments: Segments<'a>,
    /// Bare: a count of bytes.
    size: u64,
    /// Bare: a distance between addresses.
    moved: u64,
}
impl Placed<'_> {
    /// Where something is that has this address in the file.
    ///
    /// Bare: a number from the file, and it may be too large for any place.
    fn place(&self, address: Address) -> Option<u64> {
        address.0.checked_add(self.moved)
    }
    /// Whether a part that is moved so far has the alignment that it asks for. A number that isn't a power of two is none,
    /// and Linux forgets it.
    fn is_aligned(&self, part: &Segment) -> bool {
        !part.align.is_power_of_two()
            || self.moved.is_multiple_of(part.align)
            || wrong!(NobodyAsksForTheAlignment)
    }
}
/// Something to map. It may begin and end inside a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    /// Where its first byte goes.
    pub at: UserVa,
    /// What it begins with. That is at the same place in the file's page as in memory. `None` if it has nothing in the file.
    pub from: Option<FileRange>,
    /// It is longer than that, and there it wants zeros.
    pub has_zeros: bool,
    /// All that it lies in. At least one.
    pub pages: VaRange,
    /// `None` if the program may do nothing there.
    pub rights: Option<Rights>,
}
/// What the beginning of a file says.
pub enum Parsed<'a> {
    Program(Program<'a>),
    /// Its segments' headers are further on.
    More(More),
}
/// A file whose segments' headers nobody has read yet.
pub struct More {
    header: FileHeader,
    there: FileRange,
    /// Bare: a count of bytes.
    size: u64,
}
impl More {
    /// Where they are. At most a page.
    pub fn range(&self) -> FileRange {
        self.there
    }
    /// With what the file has there.
    ///
    /// Bare: a part of a file, and this makes the type of it.
    pub fn parse<'a>(&self, headers: &'a [u8]) -> Result<Program<'a>, BadProgram> {
        if headers.len() as u64 != self.there.len() {
            return Err(BadProgram::Elf(BadElf::BadSegments));
        }
        Program::with(self.header, Segments::read(headers), self.size)
    }
}
impl<'a> Program<'a> {
    /// `head` is how a file of `size` bytes begins: as much of it as [`HEAD`], or more. Every number in it may be wrong.
    ///
    /// Bare: a file's bytes, and how many it has. This makes the type of them.
    pub fn parse(head: &'a [u8], size: u64, ours: Machine) -> Result<Parsed<'a>, BadProgram> {
        let header = FileHeader::read(head, ours).map_err(BadProgram::Elf)?;
        let there = header.segments_in(size).map_err(BadProgram::Elf)?;
        // A file may name 65,534 of them, and nobody reads so many.
        if usize::from(header.segment_count) > MOST_SEGMENTS {
            moved(&header)?;
            return Err(BadProgram::TooMany);
        }
        let headers = Cursor::starting(head, index(there.from().0));
        let headers = headers.and_then(|mut at| at.bytes(index(there.len())));
        let Some(headers) = headers else {
            let more = More {
                header,
                there,
                size,
            };
            return Ok(Parsed::More(more));
        };
        Program::with(header, Segments::read(headers), size).map(Parsed::Program)
    }
    /// Bare: a count of bytes.
    fn with(
        header: FileHeader,
        segments: Segments<'a>,
        size: u64,
    ) -> Result<Program<'a>, BadProgram> {
        let file = Placed {
            header,
            segments,
            size,
            moved: moved(&header)?,
        };
        let entry = check(&file)?;
        Ok(Program { entry, file })
    }
    /// How many segments the file has, and where the program finds their headers: in the last part whose bytes
    /// they begin in. `None` if they are in none of them.
    ///
    /// Bare: a count of segments.
    pub fn headers(&self) -> (Option<UserVa>, u16) {
        let header = &self.file.header;
        let there = |s: Segment| {
            let into = header.segments.0.checked_sub(s.offset.0)?;
            let start = if wrong!(HeadersStayBehind) {
                s.address.0
            } else {
                self.file.place(s.address)?
            };
            let there = (into < s.file_len).then_some(start.checked_add(into)?);
            there.and_then(UserVa::new)
        };
        let at = loaded(&self.file).filter_map(there).last();
        (at, header.segment_count)
    }
    /// What the program may do with its stack. The file says so in the flags of a segment of its own, elf(5),
    /// and the last one counts. It can always be written.
    pub fn stack(&self) -> Rights {
        let segments = self.file.segments.each().filter(|s| s.kind == STACK);
        let last = segments.last();
        Rights {
            write: true,
            execute: last.is_some_and(|s| s.flags.has(SegmentFlags::EXECUTE)),
        }
    }
    /// In the file's order.
    pub fn parts(&self) -> impl Iterator<Item = Part> + use<'a> {
        parts(&self.file)
    }
}
/// How far a program of this kind is moved.
///
/// Bare: a distance between addresses.
fn moved(header: &FileHeader) -> Result<u64, BadProgram> {
    match header.kind {
        FileKind::FIXED => Ok(0),
        FileKind::MOVABLE if wrong!(NobodyMovesIt) => Ok(0),
        FileKind::MOVABLE => Ok(MOVED),
        other => Err(BadProgram::NotAProgram(other)),
    }
}
/// Returns where it starts.
fn check(file: &Placed<'_>) -> Result<UserVa, BadProgram> {
    let header = &file.header;
    let mut segments = file.segments.each();
    if segments.any(|s| s.kind == SegmentKind::INTERPRETER) {
        return Err(BadProgram::NotStatic);
    }
    let mut starts = false;
    for (n, segment) in loaded(file).enumerate() {
        starts |= check_part(file, n, &segment)?;
    }
    let entry = file.place(header.entry).and_then(UserVa::new);
    let entry = entry.filter(|_| starts);
    entry.ok_or(BadProgram::BadEntry(header.entry))
}
/// Whether the program starts in this part, before which there are `n` others.
///
/// Bare: a count of parts.
fn check_part(file: &Placed<'_>, n: usize, segment: &Segment) -> Result<bool, BadProgram> {
    let part = part(file, segment)?;
    if meets_earlier(file, n, part.pages) {
        return Err(BadProgram::Overlaps(*segment));
    }
    let into = file.header.entry.0.checked_sub(segment.address.0);
    let here = into.is_some_and(|into| into < segment.memory_len);
    Ok(here && part.rights.is_some_and(|rights| rights.execute))
}
/// Those that are good. [`Program::parse`] lets no others through.
fn parts<'a>(file: &Placed<'a>) -> impl Iterator<Item = Part> + use<'a> {
    let file = *file;
    loaded(&file).filter_map(move |segment| part(&file, &segment).ok())
}
/// What has a place in memory, or none that is allowed, with the addresses that the file has. A linker may leave a segment
/// that is empty. Linux passes over it if its place is in the user half and has the alignment that it asks for, and
/// otherwise doesn't run the program.
fn loaded<'a>(file: &Placed<'a>) -> impl Iterator<Item = Segment> + use<'a> {
    let file = *file;
    let harmless = move |s: &Segment| {
        let at = file.place(s.address).and_then(UserVa::new);
        s.memory_len == 0 && s.file_len == 0 && at.is_some() && file.is_aligned(s)
    };
    let segments = file.segments.each();
    segments.filter(move |s| s.kind == SegmentKind::LOAD && !harmless(s))
}
fn part(file: &Placed<'_>, segment: &Segment) -> Result<Part, BadProgram> {
    let Segment {
        offset,
        address,
        file_len,
        memory_len,
        ..
    } = *segment;
    // It may have nothing there, wherever that is: a tool that cuts off the end of a file can leave the offset of such a
    // segment behind it.
    let from = match file_len {
        0 => None,
        len => {
            let there = FileRange::new(offset, len, file.size);
            Some(there.ok_or(BadProgram::BadPart(*segment))?)
        }
    };
    let same_place = offset.0 % PAGE == address.0 % PAGE;
    if file_len > memory_len || file_len > 0 && !same_place {
        return Err(BadProgram::BadPart(*segment));
    }
    let start = file.place(address).filter(|_| file.is_aligned(segment));
    let place = start.and_then(|start| UserVa::new(start).zip(pages(start, memory_len)));
    let (at, pages) = place.ok_or(BadProgram::OutOfReach(*segment))?;
    Ok(Part {
        at,
        from,
        has_zeros: memory_len > file_len,
        pages,
        rights: rights(segment.flags),
    })
}
/// Those that `len` bytes from `at` on lie in. `None` if one of them is where a null pointer points, or outside the user
/// half.
///
/// Bare: a place and a length that came from the file, and this says whether they are any good.
fn pages(at: u64, len: u64) -> Option<VaRange> {
    let end = at.checked_add(len)?;
    let start = at.checked_sub(at % PAGE)?;
    let pages = end.checked_sub(start)?.div_ceil(PAGE);
    (start >= UserVa::LOWEST.get() && end <= UserVa::END).then_some(VaRange {
        start: UserVa::new(start)?,
        pages: Pages(index(pages)),
    })
}
/// Whether one of the first `n` parts has a page of these.
///
/// Bare: a count of parts.
fn meets_earlier(file: &Placed<'_>, n: usize, pages: VaRange) -> bool {
    let first = if wrong!(OnlyNeighboursMeet) {
        n.saturating_sub(1)
    } else {
        0
    };
    let mut earlier = parts(file).take(n).skip(first);
    earlier.any(|part| part.pages.meets(pages))
}
/// The specification lets us give more than a file asks for, but nothing if it asks for nothing.
fn rights(flags: SegmentFlags) -> Option<Rights> {
    let (write, execute) = (
        flags.has(SegmentFlags::WRITE),
        flags.has(SegmentFlags::EXECUTE),
    );
    let any = write || execute || flags.has(SegmentFlags::READ);
    any.then_some(Rights { write, execute })
}
