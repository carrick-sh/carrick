//! The kernel file: an ordinary ELF file with one note.
use crate::{GuestRam, Machine, OutsideRam, RegisterValue};
use carrick_elf::{BadElf, Elf, SegmentKind};
use carrick_wire::{BootRecord, Cursor, Gpa, KernelNote, PROTOCOL, bytes_of, planted};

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
    /// Parses a kernel file for `ours`, which is [`Backend::MACHINE`](crate::Backend::MACHINE).
    pub fn parse(file: &[u8], ours: Machine) -> Result<KernelFile, BadKernel> {
        let another = |theirs| BadKernel::Machine {
            ours: ours.0.into(),
            theirs,
        };
        let elf = Elf::parse(file, ours).map_err(|bad| match bad {
            BadElf::AnotherMachine(theirs) => another(theirs.0.into()),
            BadElf::TooShort | BadElf::NotElf64 | BadElf::BadSegments => BadKernel::Elf(bad),
        })?;
        let notes = elf.segments().filter(|s| s.kind == SegmentKind::NOTE);
        let note = notes
            .filter_map(|s| elf.notes(&s))
            .flatten()
            .find(|note| note.owner == b"carrick\0")
            .ok_or(BadKernel::NoNote)?;
        let note = read_note(note.contents)?;
        // The note and the file's own header must both agree.
        if note.machine != u32::from(ours.0) {
            return Err(another(note.machine));
        }
        // Overlapping LOAD headers could otherwise copy the same file bytes many times over.
        let mut left = file.len() as u64;
        let load = elf.segments().filter(|s| s.kind == SegmentKind::LOAD);
        let segments = load.map(|s| {
            left = left.checked_sub(s.file_len)?;
            let bytes = elf.contents(&s)?.to_vec();
            (s.memory_len >= s.file_len).then_some(Segment {
                at: Gpa(s.physical.0),
                bytes,
                len: s.memory_len,
            })
        });
        Ok(KernelFile {
            note,
            entry: elf.header().entry.0,
            segments: segments
                .collect::<Option<_>>()
                .ok_or(BadKernel::BadSegment)?,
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
    /// We can't read it. If it's for another machine, that is `Machine`.
    Elf(BadElf),
    /// There's no note of ours, or it has another size than the protocol says.
    NoNote,
    Protocol {
        ours: u32,
        theirs: u32,
    },
    /// In the file's header, or in the note.
    Machine {
        ours: u32,
        theirs: u32,
    },
    /// It isn't all in the file, has more there than in memory, or shares it with others so often
    /// that they add up to more than the file.
    BadSegment,
    TooBig,
}
impl From<OutsideRam> for BadKernel {
    fn from(_: OutsideRam) -> BadKernel {
        BadKernel::TooBig
    }
}

/// The protocol comes first, because another one may have another size.
fn read_note(note: &[u8]) -> Result<KernelNote, BadKernel> {
    let theirs = Cursor::new(note).take().ok_or(BadKernel::NoNote)?;
    if theirs != PROTOCOL {
        let ours = PROTOCOL;
        return Err(BadKernel::Protocol { ours, theirs });
    }
    let mut all = Cursor::new(note);
    let note = all.take().ok_or(BadKernel::NoNote)?;
    all.is_empty().then_some(note).ok_or(BadKernel::NoNote)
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
