//! The kernel file: an ordinary ELF file with one note.
use crate::{GuestRam, OutsideRam, RegisterValue};
use carrick_elf::{BadElf, Elf, Machine, Segment, SegmentKind};
use carrick_wire::{BootRecord, Cursor, Gpa, KernelNote, PROTOCOL, bytes_of};

/// The record gets a page of its own.
const PAGE: u64 = 4096;

pub struct KernelFile {
    note: KernelNote,
    entry: u64,
    segments: Vec<LoadSegment>,
}
struct LoadSegment {
    at: Gpa,
    /// What the file has. The rest of `len` is zero.
    bytes: Vec<u8>,
    len: u64,
}
impl KernelFile {
    /// Parses a 64-bit little-endian ELF kernel built for `machine` (from
    /// [`Backend::ELF_MACHINE`](crate::Backend::ELF_MACHINE)).
    pub fn parse(file: &[u8], machine: u32) -> Result<KernelFile, BadKernel> {
        let ours = Machine(u16::try_from(machine).map_err(|_| BadKernel::NotElf)?);
        let elf = Elf::parse(file, ours).map_err(|err| match err {
            BadElf::AnotherMachine(theirs) => BadKernel::Machine {
                ours: machine,
                theirs: u32::from(theirs.0),
            },
            BadElf::TooShort | BadElf::NotElf64 | BadElf::BadSegments => BadKernel::NotElf,
        })?;
        let note = find_note(&elf).ok_or(BadKernel::NoNote)?;
        let note = read_note(note)?;
        if note.machine != machine {
            return Err(BadKernel::Machine {
                ours: machine,
                theirs: note.machine,
            });
        }
        // Overlapping LOAD headers could otherwise copy the same file bytes many times over.
        let mut total = 0u64;
        let segment = |seg: Segment| {
            total = total.checked_add(seg.file_len)?;
            if total > file.len() as u64 {
                return None;
            }
            let bytes = elf.contents(&seg)?.to_vec();
            let (at, len) = (Gpa(seg.physical.0), seg.memory_len);
            (len >= bytes.len() as u64).then_some(LoadSegment { at, bytes, len })
        };
        let load = elf.segments().filter(|seg| seg.kind == SegmentKind::LOAD);
        Ok(KernelFile {
            note,
            entry: elf.header().entry.0,
            segments: load
                .map(segment)
                .collect::<Option<_>>()
                .ok_or(BadKernel::NotElf)?,
        })
    }
    pub fn note(&self) -> &KernelNote {
        &self.note
    }
    /// Copies the kernel and the record into RAM that nobody has touched yet, so that it is still
    /// zero. It fills in what only it knows: the protocol, the record's size, where RAM is, and
    /// where the free part begins.
    pub fn load(&self, ram: &GuestRam, record: BootRecord) -> Result<EntryState, BadKernel> {
        let mut end = ram.base().0;
        for s in &self.segments {
            ram.bytes(s.at, s.len)?;
            write(ram, s.at, &s.bytes)?;
            end = end.max(s.at.0 + s.len);
        }
        // RAM is whole pages, so where the record fits, its page does.
        let at = Gpa(end.next_multiple_of(PAGE));
        let record = BootRecord {
            protocol: PROTOCOL,
            bytes: size_of::<BootRecord>() as u32,
            ram_base: ram.base().0,
            ram_len: ram.len(),
            free_base: at.0 + PAGE,
            ..record
        };
        write(ram, at, bytes_of(&record))?;
        Ok(EntryState {
            pc: self.entry,
            record: at.0,
            registers: (self.note.registers.into_iter())
                .filter(|r| r.register != 0)
                .collect(),
        })
    }
}

fn find_note<'a>(elf: &Elf<'a>) -> Option<&'a [u8]> {
    const OWNER: &[u8] = b"carrick\0";
    elf.segments()
        .filter(|seg| seg.kind == SegmentKind::NOTE)
        .filter_map(|seg| elf.notes(&seg))
        .flatten()
        .find(|note| note.owner == OWNER)
        .map(|note| note.contents)
}

/// The protocol comes first, because another one may have another size.
fn read_note(contents: &[u8]) -> Result<KernelNote, BadKernel> {
    let mut cur = Cursor::new(contents);
    let theirs: u32 = cur.take().ok_or(BadKernel::NoNote)?;
    if theirs != PROTOCOL {
        return Err(BadKernel::Protocol {
            ours: PROTOCOL,
            theirs,
        });
    }
    let mut whole = Cursor::new(contents);
    let note: KernelNote = whole.take().ok_or(BadKernel::NoNote)?;
    if !whole.is_empty() {
        return Err(BadKernel::NoNote);
    }
    Ok(note)
}

fn write(ram: &GuestRam, at: Gpa, bytes: &[u8]) -> Result<(), OutsideRam> {
    let len = bytes.len() as u64;
    ram.bytes(at, len)?.copy_from(bytes);
    ram.wrote(at, len);
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadKernel {
    NotElf,
    NoNote,
    Protocol { ours: u32, theirs: u32 },
    Machine { ours: u32, theirs: u32 },
    TooBig,
}
impl From<OutsideRam> for BadKernel {
    fn from(_: OutsideRam) -> BadKernel {
        BadKernel::TooBig
    }
}

/// What every CPU starts with. Its own number goes into the second argument register.
#[derive(Clone, Debug)]
pub struct EntryState {
    pub pc: u64,
    /// The boot record's guest address, for the first argument register.
    pub record: u64,
    pub registers: Vec<RegisterValue>,
}
/// One CPU's registers, for a crash report.
#[derive(Clone, Debug)]
pub struct RegisterFile(pub Vec<RegisterValue>);
