//! The kernel file: an ordinary ELF file with one note.
use crate::{GuestRam, OutsideRam, RegisterValue};
use carrick_wire::{BootRecord, Gpa, KernelNote, PROTOCOL, planted};

/// The record gets a page of its own.
const PAGE: u64 = 4096;

pub struct KernelFile {
    note: KernelNote,
    entry: u64,
    segments: Vec<Segment>,
}
struct Segment {
    at: Gpa,
    /// What the file has. The rest of `len` is zero.
    bytes: Vec<u8>,
    len: u64,
}
impl KernelFile {
    /// Parses a 64-bit little-endian ELF kernel built for `machine` (from
    /// [`Backend::ELF_MACHINE`](crate::Backend::ELF_MACHINE)).
    pub fn parse(elf: &[u8], machine: u32) -> Result<KernelFile, BadKernel> {
        let headers = headers(elf).ok_or(BadKernel::NotElf)?;
        let notes = headers.iter().filter(|h| h.kind == NOTE);
        let note = notes
            .filter_map(|h| our_note(h.bytes(elf)?))
            .next()
            .ok_or(BadKernel::NoNote)?;
        let note = read_note(note)?;
        // The note and the file's own header must both agree.
        let ours = machine;
        for theirs in [note.machine, u16_at(elf, 18).map_or(0, u32::from)] {
            if theirs != ours {
                return Err(BadKernel::Machine { ours, theirs });
            }
        }
        // Overlapping LOAD headers could otherwise copy the same file bytes many times over.
        let mut total = 0u64;
        let segment = |h: &Header| {
            total = total.checked_add(h.file_len)?;
            if total > elf.len() as u64 {
                return None;
            }
            let bytes = h.bytes(elf)?.to_vec();
            let (at, len) = (Gpa(h.physical), h.memory_len);
            (len >= bytes.len() as u64).then_some(Segment { at, bytes, len })
        };
        let load = headers.iter().filter(|h| h.kind == LOAD);
        Ok(KernelFile {
            note,
            entry: u64_at(elf, 24).ok_or(BadKernel::NotElf)?,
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
    /// zero. It fills in what only it knows: the protocol, the record's size, what is planted, where
    /// RAM is, and where the free part begins.
    pub fn load(&self, ram: &GuestRam, record: BootRecord) -> Result<EntryState, BadKernel> {
        let mut end = ram.base().0;
        for s in &self.segments {
            ram.bytes(s.at, s.len)?;
            write(ram, s.at, &s.bytes)?;
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            forget_old_code(ram, s.at, s.bytes.len());
            end = end.max(s.at.0 + s.len);
        }
        // RAM is whole pages, so where the record fits, its page does.
        let at = Gpa(end.next_multiple_of(PAGE));
        let record = BootRecord {
            protocol: PROTOCOL,
            bytes: u32::try_from(size_of::<BootRecord>()).expect("the record is small"),
            planted: planted(),
            ram_base: ram.base().0,
            ram_len: ram.len(),
            free_base: at.0 + PAGE,
            ..record
        };
        // SAFETY: plain numbers, with no padding between them.
        let bytes = unsafe {
            std::slice::from_raw_parts((&raw const record).cast(), size_of::<BootRecord>())
        };
        write(ram, at, bytes)?;
        Ok(EntryState {
            pc: self.entry,
            record: at.0,
            registers: (self.note.registers.into_iter())
                .filter(|r| r.register != 0)
                .collect(),
        })
    }
}
/// An arm64 Mac's CPUs may still have what was there before in their instruction caches, and the
/// guest can't say otherwise before its first instruction. x86-64 hardware keeps the caches in
/// step itself, and the guest handles code it writes later through `publish_code`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn forget_old_code(ram: &GuestRam, at: Gpa, len: usize) {
    if len == 0 {
        return;
    }
    unsafe extern "C" {
        fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
    }
    let (host, ram_len) = ram.mapping();
    let skip = at.0.checked_sub(ram.base().0).expect("segment inside RAM");
    assert!(
        len as u64 <= ram_len.saturating_sub(skip),
        "segment inside RAM"
    );
    let skip = usize::try_from(skip).expect("segment inside RAM");
    // SAFETY: `write` just checked and copied `len` bytes at `at` inside this mapping.
    unsafe {
        let start = host.add(skip);
        sys_icache_invalidate(start.as_ptr().cast(), len);
    }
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

const LOAD: u32 = 1;
const NOTE: u32 = 4;
/// A program header.
struct Header {
    kind: u32,
    offset: u64,
    physical: u64,
    file_len: u64,
    memory_len: u64,
}
impl Header {
    fn bytes<'a>(&self, elf: &'a [u8]) -> Option<&'a [u8]> {
        piece(elf, self.offset, self.file_len)
    }
}
/// `None` if this isn't a whole 64-bit little-endian ELF file.
fn headers(elf: &[u8]) -> Option<Vec<Header>> {
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let (first, size, count) = (u64_at(elf, 32)?, u16_at(elf, 54)?, u16_at(elf, 56)?);
    let header = |i: u16| {
        let h = piece(elf, first.checked_add(i as u64 * size as u64)?, 56)?;
        Some(Header {
            kind: u32_at(h, 0)?,
            offset: u64_at(h, 8)?,
            physical: u64_at(h, 24)?,
            file_len: u64_at(h, 32)?,
            memory_len: u64_at(h, 40)?,
        })
    };
    (0..count).map(header).collect()
}
/// What the note with our name holds. Names and contents are each padded to four bytes.
fn our_note(mut notes: &[u8]) -> Option<&[u8]> {
    const OWNER: &[u8] = b"carrick\0";
    loop {
        let (name_len, len) = (u32_at(notes, 0)? as u64, u32_at(notes, 4)? as u64);
        let name = piece(notes, 12, name_len)?;
        let at = 12 + name_len.next_multiple_of(4);
        if name == OWNER {
            return piece(notes, at, len);
        }
        notes = notes.get(usize::try_from(at + len.next_multiple_of(4)).ok()?..)?;
    }
}
/// The protocol comes first, because another one may have another size.
fn read_note(note: &[u8]) -> Result<KernelNote, BadKernel> {
    let (ours, theirs) = (PROTOCOL, u32_at(note, 0).ok_or(BadKernel::NoNote)?);
    if theirs != ours {
        return Err(BadKernel::Protocol { ours, theirs });
    }
    if note.len() != size_of::<KernelNote>() {
        return Err(BadKernel::NoNote);
    }
    // SAFETY: as many bytes as it needs, and any bytes make a note.
    Ok(unsafe { note.as_ptr().cast::<KernelNote>().read_unaligned() })
}

fn piece(from: &[u8], at: u64, len: u64) -> Option<&[u8]> {
    let at = usize::try_from(at).ok()?;
    from.get(at..at.checked_add(usize::try_from(len).ok()?)?)
}
fn u16_at(from: &[u8], at: u64) -> Option<u16> {
    Some(u16::from_le_bytes(piece(from, at, 2)?.try_into().ok()?))
}
fn u32_at(from: &[u8], at: u64) -> Option<u32> {
    Some(u32::from_le_bytes(piece(from, at, 4)?.try_into().ok()?))
}
fn u64_at(from: &[u8], at: u64) -> Option<u64> {
    Some(u64::from_le_bytes(piece(from, at, 8)?.try_into().ok()?))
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
