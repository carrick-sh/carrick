//! Static 64-bit little-endian ELF reader.
//!
//! Input comes from outside the kernel, so every field is checked with bounded arithmetic and
//! slice helpers that cannot panic.

use carrick_arch::{Rights, UserVa};

const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const EV_CURRENT_U32: u32 = 1;
const ET_EXEC: u16 = 2;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const PN_XNUM: u16 = 0xffff;
const MAX_LOAD_SEGMENTS: usize = 64;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

const PF_X: u32 = 1;
const PF_W: u32 = 2;

/// Why a byte slice was rejected as a static ELF64 executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadProgram {
    Truncated,
    BadMagic,
    NotElf64,
    NotLittleEndian,
    BadVersion,
    NotExecutable,
    WrongMachine { expected: u32, found: u32 },
    Dynamic,
    BadHeaderSize,
    BadProgramHeaders,
    TooManySegments,
    NoLoadSegments,
    EmptySegment,
    SegmentSizeMismatch,
    SegmentOutOfBounds,
    SegmentAddressOutOfRange,
    BadAlignment,
    OverlappingSegments,
    BadEntry,
}

/// A validated static ELF64 executable, borrowing the input bytes.
#[derive(Clone, Copy, Debug)]
pub struct Program<'a> {
    entry: UserVa,
    file: &'a [u8],
    phoff: usize,
    phnum: u16,
    load_count: usize,
}

impl<'a> Program<'a> {
    pub const fn entry(&self) -> UserVa {
        self.entry
    }

    pub const fn segment_count(&self) -> usize {
        self.load_count
    }

    pub fn segments(&self) -> Segments<'a> {
        Segments {
            file: self.file,
            phoff: self.phoff,
            next: 0,
            phnum: self.phnum,
            left: self.load_count,
        }
    }
}

/// One loadable segment of a [`Program`].
///
/// Segments may start in the middle of a page. Bytes between `data.len()` and `memsz` are zeroed
/// by the loader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    pub vaddr: UserVa,
    pub memsz: u64,
    pub rights: Rights,
    pub data: &'a [u8],
}

/// Iterator over a [`Program`]'s `PT_LOAD` segments.
#[derive(Clone, Copy, Debug)]
pub struct Segments<'a> {
    file: &'a [u8],
    phoff: usize,
    next: u16,
    phnum: u16,
    left: usize,
}

impl<'a> Iterator for Segments<'a> {
    type Item = Segment<'a>;

    fn next(&mut self) -> Option<Segment<'a>> {
        while self.next < self.phnum {
            let idx = self.next;
            self.next = idx.checked_add(1)?;
            let ph = read_phdr(self.file, self.phoff, idx)?;
            if ph.kind != PT_LOAD {
                continue;
            }
            let data = slice_at(self.file, ph.offset, ph.filesz)?;
            let vaddr = UserVa::new(ph.vaddr)?;
            self.left = self.left.checked_sub(1)?;
            return Some(Segment {
                vaddr,
                memsz: ph.memsz,
                rights: Rights {
                    write: (ph.flags & PF_W) != 0,
                    execute: (ph.flags & PF_X) != 0,
                },
                data,
            });
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl ExactSizeIterator for Segments<'_> {}

#[derive(Clone, Copy)]
struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

/// Parses a static 64-bit little-endian ELF executable built for `machine`.
pub fn parse(file: &[u8], machine: u32) -> Result<Program<'_>, BadProgram> {
    let ehdr = file.get(..EHDR_SIZE).ok_or(BadProgram::Truncated)?;
    check_header(ehdr, machine)?;

    let entry_raw = u64_at(ehdr, 24).ok_or(BadProgram::Truncated)?;
    let entry = UserVa::new(entry_raw).ok_or(BadProgram::BadEntry)?;
    let phoff_u64 = u64_at(ehdr, 32).ok_or(BadProgram::Truncated)?;
    let ehsize = u16_at(ehdr, 52).ok_or(BadProgram::Truncated)?;
    let phentsize = u16_at(ehdr, 54).ok_or(BadProgram::Truncated)?;
    let phnum = u16_at(ehdr, 56).ok_or(BadProgram::Truncated)?;

    if usize::from(ehsize) != EHDR_SIZE
        || usize::from(phentsize) != PHDR_SIZE
        || phnum == 0
        || phnum == PN_XNUM
    {
        return Err(BadProgram::BadHeaderSize);
    }

    let phoff = usize::try_from(phoff_u64).map_err(|_| BadProgram::BadProgramHeaders)?;
    let table_len = usize::from(phnum)
        .checked_mul(PHDR_SIZE)
        .ok_or(BadProgram::BadProgramHeaders)?;
    let table_end = phoff
        .checked_add(table_len)
        .ok_or(BadProgram::BadProgramHeaders)?;
    if table_end > file.len() {
        return Err(BadProgram::BadProgramHeaders);
    }

    let file_len_u64 = u64::try_from(file.len()).map_err(|_| BadProgram::BadProgramHeaders)?;
    let (load_count, entry_executable) =
        validate_segments(file, phoff, phnum, file_len_u64, entry)?;

    if load_count == 0 {
        return Err(BadProgram::NoLoadSegments);
    }
    if !entry_executable {
        return Err(BadProgram::BadEntry);
    }

    Ok(Program {
        entry,
        file,
        phoff,
        phnum,
        load_count,
    })
}

fn check_header(ehdr: &[u8], machine: u32) -> Result<(), BadProgram> {
    if ehdr.get(..4) != Some(&ELF_MAGIC) {
        return Err(BadProgram::BadMagic);
    }
    if ehdr.get(4) != Some(&ELFCLASS64) {
        return Err(BadProgram::NotElf64);
    }
    if ehdr.get(5) != Some(&ELFDATA2LSB) {
        return Err(BadProgram::NotLittleEndian);
    }
    if ehdr.get(6) != Some(&EV_CURRENT) {
        return Err(BadProgram::BadVersion);
    }
    let kind = u16_at(ehdr, 16).ok_or(BadProgram::Truncated)?;
    if kind != ET_EXEC {
        return Err(BadProgram::NotExecutable);
    }
    let found = u32::from(u16_at(ehdr, 18).ok_or(BadProgram::Truncated)?);
    if found != machine {
        return Err(BadProgram::WrongMachine {
            expected: machine,
            found,
        });
    }
    let version = u32_at(ehdr, 20).ok_or(BadProgram::Truncated)?;
    if version != EV_CURRENT_U32 {
        return Err(BadProgram::BadVersion);
    }
    Ok(())
}

fn validate_segments(
    file: &[u8],
    phoff: usize,
    phnum: u16,
    file_len_u64: u64,
    entry: UserVa,
) -> Result<(usize, bool), BadProgram> {
    let mut load_count = 0usize;
    let mut total_filesz = 0u64;
    let mut entry_executable = false;

    for idx in 0..phnum {
        let ph = read_phdr(file, phoff, idx).ok_or(BadProgram::BadProgramHeaders)?;
        match ph.kind {
            PT_DYNAMIC | PT_INTERP => return Err(BadProgram::Dynamic),
            PT_LOAD => {}
            _ => continue,
        }

        load_count = load_count
            .checked_add(1)
            .ok_or(BadProgram::TooManySegments)?;
        if load_count > MAX_LOAD_SEGMENTS {
            return Err(BadProgram::TooManySegments);
        }

        let (v_end, f_end) = validate_load_segment(ph, file_len_u64)?;
        total_filesz = total_filesz
            .checked_add(ph.filesz)
            .ok_or(BadProgram::SegmentOutOfBounds)?;
        if total_filesz > file_len_u64 {
            return Err(BadProgram::SegmentOutOfBounds);
        }

        check_no_overlap(file, phoff, idx, ph, v_end, f_end)?;

        if (ph.flags & PF_X) != 0 && ph.vaddr <= entry.get() && entry.get() < v_end {
            entry_executable = true;
        }
    }

    Ok((load_count, entry_executable))
}

fn validate_load_segment(ph: Phdr, file_len_u64: u64) -> Result<(u64, u64), BadProgram> {
    if ph.filesz > ph.memsz {
        return Err(BadProgram::SegmentSizeMismatch);
    }
    if ph.memsz == 0 {
        return Err(BadProgram::EmptySegment);
    }
    let f_end = ph
        .offset
        .checked_add(ph.filesz)
        .ok_or(BadProgram::SegmentOutOfBounds)?;
    if f_end > file_len_u64 {
        return Err(BadProgram::SegmentOutOfBounds);
    }
    let v_end = ph
        .vaddr
        .checked_add(ph.memsz)
        .ok_or(BadProgram::SegmentAddressOutOfRange)?;
    if ph.vaddr >= UserVa::END || v_end > UserVa::END {
        return Err(BadProgram::SegmentAddressOutOfRange);
    }
    if ph.align != 0 {
        if !ph.align.is_power_of_two() {
            return Err(BadProgram::BadAlignment);
        }
        if ph.vaddr.checked_rem(ph.align) != ph.offset.checked_rem(ph.align) {
            return Err(BadProgram::BadAlignment);
        }
    }
    Ok((v_end, f_end))
}

fn check_no_overlap(
    file: &[u8],
    phoff: usize,
    idx: u16,
    cur: Phdr,
    cur_vend: u64,
    cur_fend: u64,
) -> Result<(), BadProgram> {
    for prev_idx in 0..idx {
        let prev = read_phdr(file, phoff, prev_idx).ok_or(BadProgram::BadProgramHeaders)?;
        if prev.kind != PT_LOAD {
            continue;
        }
        let prev_vend = prev
            .vaddr
            .checked_add(prev.memsz)
            .ok_or(BadProgram::SegmentAddressOutOfRange)?;
        if cur.vaddr < prev_vend && prev.vaddr < cur_vend {
            return Err(BadProgram::OverlappingSegments);
        }
        if cur.filesz > 0 && prev.filesz > 0 {
            let prev_fend = prev
                .offset
                .checked_add(prev.filesz)
                .ok_or(BadProgram::SegmentOutOfBounds)?;
            if cur.offset < prev_fend && prev.offset < cur_fend {
                return Err(BadProgram::OverlappingSegments);
            }
        }
    }
    Ok(())
}

fn read_phdr(file: &[u8], phoff: usize, idx: u16) -> Option<Phdr> {
    let rel = usize::from(idx).checked_mul(PHDR_SIZE)?;
    let start = phoff.checked_add(rel)?;
    let end = start.checked_add(PHDR_SIZE)?;
    let bytes = file.get(start..end)?;
    Some(Phdr {
        kind: u32_at(bytes, 0)?,
        flags: u32_at(bytes, 4)?,
        offset: u64_at(bytes, 8)?,
        vaddr: u64_at(bytes, 16)?,
        filesz: u64_at(bytes, 32)?,
        memsz: u64_at(bytes, 40)?,
        align: u64_at(bytes, 48)?,
    })
}

fn slice_at(bytes: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    let end = start.checked_add(len)?;
    bytes.get(start..end)
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let raw: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw))
}
