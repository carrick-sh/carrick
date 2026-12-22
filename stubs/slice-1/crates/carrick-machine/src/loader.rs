//! The kernel file: an ordinary ELF file with one note.
use crate::{CpuCount, GuestRam, HostFacts, OutsideRam, RegisterValue};
use carrick_elf::{Address, BadElf, Elf, Machine, SegmentKind};
use carrick_wire::{BootRecord, CrashRecord, Cursor, Gpa, KernelNote, PROTOCOL, Record, SlotTable, TraceRing};

/// Whatever both sides use starts on a page of its own.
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
/// What the kernel file can't know.
pub struct Start<'a> {
    pub cpus: CpuCount,
    pub facts: &'a HostFacts,
    pub seed: [u8; 32],
    /// Bytes for whoever starts the machine, such as a test. The kernel never looks there.
    pub own: u64,
}
/// Where everything is now.
pub struct Loaded {
    pub entry: EntryState,
    /// As the kernel will read it.
    pub record: BootRecord,
    /// The start of [`Start::own`].
    pub own: Gpa,
}
impl KernelFile {
    pub fn parse(file: &[u8], ours: Machine) -> Result<KernelFile, BadKernel> {
        let elf = Elf::parse(file, ours).map_err(BadKernel::Elf)?;
        let mut notes = elf.segments().filter(|s| s.kind == SegmentKind::NOTE).filter_map(|s| elf.notes(&s)).flatten();
        let note = notes.find(|n| n.owner == b"carrick\0").ok_or(BadKernel::NoNote)?;
        // The protocol comes first, because another one may have another size.
        let theirs: u32 = Cursor::new(note.contents).take().ok_or(BadKernel::NoNote)?;
        if theirs != PROTOCOL {
            return Err(BadKernel::Protocol { ours: PROTOCOL, theirs });
        }
        let mut contents = Cursor::new(note.contents);
        let note: KernelNote = contents.take().filter(|_| contents.is_empty()).ok_or(BadKernel::NoNote)?;
        let segments = elf.segments().filter(|s| s.kind == SegmentKind::LOAD).map(|s| {
            let bytes = elf.contents(&s).filter(|b| b.len() as u64 <= s.memory_len)?.to_vec();
            Some(Segment { at: Gpa(s.physical.0), bytes, len: s.memory_len })
        });
        let Address(entry) = elf.header().entry;
        Ok(KernelFile { note, entry, segments: segments.collect::<Option<_>>().ok_or(BadKernel::Elf(BadElf::BadSegments))? })
    }
    pub fn note(&self) -> &KernelNote {
        &self.note
    }
    /// Puts the kernel and all that both sides use into RAM that nobody has touched, so that it is still
    /// zero.
    pub fn load(&self, ram: &GuestRam, start: &Start<'_>) -> Result<Loaded, BadKernel> {
        let mut end = ram.base().0;
        for s in &self.segments {
            ram.bytes(s.at, s.len)?;
            ram.bytes(s.at, s.bytes.len() as u64)?.copy_from(&s.bytes);
            ram.wrote(s.at, s.bytes.len() as u64);
            end = end.max(s.at.0 + s.len);
        }
        let mut next = end;
        let mut place = |len: u64| {
            let at = Gpa(next.next_multiple_of(PAGE));
            next = at.0.checked_add(len).ok_or(OutsideRam)?;
            ram.bytes(at, len).map(|_| at)
        };
        let cpus = u64::from(start.cpus.get());
        let at = place(size_of::<BootRecord>() as u64)?;
        let crash = place(cpus * size_of::<CrashRecord>() as u64)?;
        let slots = place(size_of::<SlotTable>() as u64)?;
        let trace = place(cpus * size_of::<TraceRing>() as u64)?;
        let own = place(start.own)?;
        let free = place(0)?;
        let record = BootRecord {
            protocol: PROTOCOL,
            bytes: size_of::<BootRecord>() as u32,
            cpus: start.cpus.get(),
            planted: carrick_wire::planted(),
            ram_base: ram.base().0,
            ram_len: ram.len(),
            free_base: free.0,
            images_base: start.facts.images_base.0,
            images_len: start.facts.images_len,
            counter_hz: start.facts.counter_hz.get(),
            slots: slots.0,
            trace: trace.0,
            crash: crash.0,
            platform: start.facts.platform,
            seed: start.seed,
        };
        put(ram, at, &record)?;
        let registers = self.note.registers.into_iter().filter(|r| r.register != 0).collect();
        Ok(Loaded { entry: EntryState { pc: self.entry, record: at.0, registers }, record, own })
    }
}
fn put<T: Record>(ram: &GuestRam, at: Gpa, record: &T) -> Result<(), OutsideRam> {
    let len = size_of::<T>() as u64;
    ram.bytes(at, len)?.write(0, record).ok_or(OutsideRam)?;
    ram.wrote(at, len);
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadKernel {
    Elf(BadElf),
    NoNote,
    Protocol { ours: u32, theirs: u32 },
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
