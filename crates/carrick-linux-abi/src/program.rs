//! Which files are programs that we run, and where their parts go.
//!
//! The rules are the ELF specification's (System V ABI, chapter 5) and what real Linux does with a file.
//! `tests/program.rs` asks it. Linux also runs some files that we refuse:
//!
//! - One that doesn't say that it is 64-bit and little-endian, and one that really is for the 32-bit CPU of
//!   the same family.
//! - One that can go anywhere, or that wants an interpreter. Those come with exec, in slice 3.
//! - One where two parts have the same address, or share a page. There Linux gives the page the rights of
//!   the last one. The specification wants a single set of rights for each page.
//! - More than 73 segments, which Linux runs only since some version after 6.12.
//! - One with addresses above 47 bits. Linux has them on arm64, and on x86-64 if the CPU has five levels of
//!   page tables.
//! - One with a part below 64 KiB. For Linux, that is a setting of the machine.
//! - A part that goes on behind the end of the file, or a program that starts in the page of a part and
//!   not in the part itself.
//!
//! And we map a part as if it were alone: whatever isn't among its bytes in the file is zero, in all of its
//! pages. Linux shows what the file has there. The specification leaves that open for what is around the part.
//! Where a part has more in memory than in the file, it wants zeros, and Linux has them only if the part can
//! be written.
//!
//! We also take a program that Linux begins to start and then kills, because its parts leave no room for a
//! stack. Whether there is room, for that and in memory, is for whoever loads it.
use carrick_arch::{PAGE as PAGE_LEN, Pages, Rights, UserVa, VaRange};
use carrick_elf::{Address, BadElf, Elf, FileKind, Machine, Segment, SegmentFlags, SegmentKind};
use carrick_wire::{index, wrong};

const PAGE: u64 = PAGE_LEN as u64;
/// A page of them. Linux 6.12 reads no more, and 7.0 reads 64 KiB. Each part is compared with all those
/// before it, so with many more a file could keep us busy.
const MOST_SEGMENTS: usize = PAGE_LEN / size_of::<Segment>();
/// Below it we map nothing, so that a null pointer finds nothing. Linux does the same, and where it begins is
/// a setting, `/proc/sys/vm/mmap_min_addr` in mmap(2). This is what Debian has.
const LOWEST: u64 = 1 << 16;
/// `PT_GNU_STACK`.
const STACK: SegmentKind = SegmentKind(0x6474_e551);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadProgram {
    /// It can't be read, or is for another CPU.
    Elf(BadElf),
    /// It's a library, or can go anywhere, or isn't a program at all.
    NotFixed(FileKind),
    /// It wants an interpreter to load it, such as `ld.so`.
    NotStatic,
    /// More than a page of segments' headers.
    TooMany,
    /// A part isn't all in the file, has more there than in memory, or begins at another place in its page
    /// than in the file.
    BadPart(Segment),
    /// A part isn't all in the user half, or is where a null pointer points.
    OutOfReach(Segment),
    /// It shares a page with a part before it.
    Overlaps(Segment),
    /// It starts where there is no code.
    BadEntry(Address),
}

/// A fixed, static program for this CPU. No two of its parts share a page.
#[derive(Clone, Copy)]
pub struct Program<'a> {
    pub entry: UserVa,
    elf: Elf<'a>,
}
/// Something to map. It may begin and end inside a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part<'a> {
    /// Where its first byte goes.
    pub at: UserVa,
    /// What it begins with. Everything else in its pages is zero.
    pub bytes: &'a [u8],
    /// All that it lies in. At least one.
    pub pages: VaRange,
    /// `None` if the program may do nothing there.
    pub rights: Option<Rights>,
}
impl<'a> Program<'a> {
    /// Every number in the file may be wrong.
    pub fn parse(file: &'a [u8], ours: Machine) -> Result<Program<'a>, BadProgram> {
        let elf = Elf::parse(file, ours).map_err(BadProgram::Elf)?;
        let entry = check(&elf)?;
        Ok(Program { entry, elf })
    }
    /// How many segments the file has, and where the program finds their headers: in the last part whose bytes
    /// they begin in. `None` if they are in none of them.
    pub fn headers(&self) -> (Option<UserVa>, u16) {
        let header = self.elf.header();
        let there = |s: Segment| {
            let into = header.segments.0.checked_sub(s.offset.0)?;
            let there = (into < s.file_len).then_some(s.address.0.checked_add(into)?);
            there.and_then(UserVa::new)
        };
        let at = loaded(&self.elf).filter_map(there).last();
        (at, header.segment_count)
    }
    /// What the program may do with its stack. The file says so in the flags of a segment of its own, elf(5),
    /// and the last one counts. It can always be written.
    pub fn stack(&self) -> Rights {
        let segments = self.elf.segments().filter(|s| s.kind == STACK);
        let last = segments.last();
        Rights {
            write: true,
            execute: last.is_some_and(|s| s.flags.has(SegmentFlags::EXECUTE)),
        }
    }
    /// In the file's order.
    pub fn parts(&self) -> impl Iterator<Item = Part<'a>> + use<'a> {
        parts(&self.elf)
    }
}
/// Returns where it starts.
fn check(elf: &Elf<'_>) -> Result<UserVa, BadProgram> {
    let header = elf.header();
    if header.kind != FileKind::FIXED {
        return Err(BadProgram::NotFixed(header.kind));
    }
    if usize::from(header.segment_count) > MOST_SEGMENTS {
        return Err(BadProgram::TooMany);
    }
    if elf.segments().any(|s| s.kind == SegmentKind::INTERPRETER) {
        return Err(BadProgram::NotStatic);
    }
    let mut starts = false;
    for (n, segment) in loaded(elf).enumerate() {
        starts |= check_part(elf, n, &segment)?;
    }
    let entry = UserVa::new(header.entry.0).filter(|_| starts);
    entry.ok_or(BadProgram::BadEntry(header.entry))
}
/// Whether the program starts in this part, before which there are `n` others.
fn check_part(elf: &Elf<'_>, n: usize, segment: &Segment) -> Result<bool, BadProgram> {
    let part = part(elf, segment)?;
    if meets_earlier(elf, n, part.pages) {
        return Err(BadProgram::Overlaps(*segment));
    }
    let into = elf.header().entry.0.checked_sub(segment.address.0);
    let here = into.is_some_and(|into| into < segment.memory_len);
    Ok(here && part.rights.is_some_and(|rights| rights.execute))
}
/// Those that are good. [`Program::parse`] lets no others through.
fn parts<'a>(elf: &Elf<'a>) -> impl Iterator<Item = Part<'a>> + use<'a> {
    let elf = *elf;
    loaded(&elf).filter_map(move |segment| part(&elf, &segment).ok())
}
/// What has a place in memory, or none that is allowed. A linker may leave a segment that is empty. Linux
/// passes over it if its address is in the user half, and otherwise doesn't run the program.
fn loaded<'a>(elf: &Elf<'a>) -> impl Iterator<Item = Segment> + use<'a> {
    let empty = |s: &Segment| s.memory_len == 0 && s.file_len == 0;
    let harmless = move |s: &Segment| empty(s) && UserVa::new(s.address.0).is_some();
    let segments = elf.segments();
    segments.filter(move |s| s.kind == SegmentKind::LOAD && !harmless(s))
}
fn part<'a>(elf: &Elf<'a>, segment: &Segment) -> Result<Part<'a>, BadProgram> {
    let Segment {
        offset,
        address,
        file_len,
        memory_len,
        ..
    } = *segment;
    let bytes = elf.contents(segment);
    let bytes = bytes.ok_or(BadProgram::BadPart(*segment))?;
    let same_place = offset.0 % PAGE == address.0 % PAGE;
    if file_len > memory_len || file_len > 0 && !same_place {
        return Err(BadProgram::BadPart(*segment));
    }
    let place = UserVa::new(address.0).zip(pages(address.0, memory_len));
    let (at, pages) = place.ok_or(BadProgram::OutOfReach(*segment))?;
    Ok(Part {
        at,
        bytes,
        pages,
        rights: rights(segment.flags),
    })
}
/// Those that these bytes lie in. `None` if one of them is where a null pointer points, or outside the user
/// half.
fn pages(at: u64, len: u64) -> Option<VaRange> {
    let end = at.checked_add(len)?;
    let start = at.checked_sub(at % PAGE)?;
    let pages = end.checked_sub(start)?.div_ceil(PAGE);
    (start >= LOWEST && end <= UserVa::END).then_some(VaRange {
        start: UserVa::new(start)?,
        pages: Pages(index(pages)),
    })
}
/// Whether one of the first `n` parts has a page of these.
fn meets_earlier(elf: &Elf<'_>, n: usize, pages: VaRange) -> bool {
    let first = if wrong!(OnlyNeighboursMeet) {
        n.saturating_sub(1)
    } else {
        0
    };
    let mut earlier = parts(elf).take(n).skip(first);
    earlier.any(|part| meet(part.pages, pages))
}
fn meet(a: VaRange, b: VaRange) -> bool {
    // Whether the lower one goes on to where the other one begins. The sum can't be too large, because
    // both are in the user half.
    let (low, high) = if a.start <= b.start { (a, b) } else { (b, a) };
    let len = low.pages.0.saturating_mul(PAGE_LEN) as u64;
    low.start.get().saturating_add(len) > high.start.get()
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
