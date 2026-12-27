//! The kernel file: an ordinary ELF file with one note.
use crate::{CpuCount, GuestRam, HostFacts, Machine, RegisterValue, most_ram, ram::BLOCK};
use carrick_elf::{BadElf, Elf, SegmentKind};
use carrick_wire::{
    BootRecord, CrashRecord, Cursor, Gpa, KERNEL_NEEDS, KernelNote, PROTOCOL, PersonalityName,
    REACH, Seed, Setting, SlotTable, Stumbling, TraceRing, WallClock, WallTime, bytes_of, planted,
    wrong,
};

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
#[derive(Clone, Copy, Debug)]
pub struct Start<'a> {
    pub cpus: CpuCount,
    pub facts: &'a HostFacts,
    pub seed: [u8; 32],
    /// What the wall clock said when the counter was 0: [`wall_at_zero`](crate::wall_at_zero).
    pub wall: WallTime,
    /// Whether per-CPU pockets are enabled before the machine starts.
    pub pockets: bool,
    /// So many bytes for whoever starts the machine, such as a test. No kernel looks there.
    pub own: u64,
}
/// A kernel that is ready to run.
#[derive(Clone, Debug)]
pub struct Loaded {
    pub entry: EntryState,
    /// As the kernel will read it.
    pub record: BootRecord,
    /// Where [`Start::own`] is.
    pub own: Gpa,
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
    /// No kernel, for a test whose kernel is code of its own. It gets what a kernel finds around it in RAM.
    #[doc(hidden)]
    pub fn none() -> KernelFile {
        let nothing = RegisterValue {
            register: 0,
            _pad: 0,
            value: 0,
        };
        KernelFile {
            note: KernelNote {
                protocol: PROTOCOL,
                machine: 0,
                personalities: [PersonalityName::of(b""); 4],
                registers: [nothing; 12],
            },
            entry: 0,
            segments: Vec::new(),
        }
    }
    pub fn note(&self) -> &KernelNote {
        &self.note
    }
    /// Puts the kernel, and all that both sides use, into RAM that nobody has touched yet, so that the rest
    /// of it is zero. If it doesn't all fit, it touches nothing.
    ///
    /// In this order: the kernel, the boot record, a crash record for each CPU, the slot table, a trace
    /// ring for each CPU, the seed, the wall clock, a [`Stumbling`] in a build with planted mistakes, [`Start::own`]. What follows is free, and there are at least [`KERNEL_NEEDS`] bytes
    /// of it.
    pub fn load(&self, ram: &GuestRam, start: &Start<'_>) -> Result<Loaded, LoadError> {
        let mut places = Places {
            base: ram.base(),
            end: ram.base(),
        };
        for s in &self.segments {
            places.keep(s.at, s.len)?;
        }
        let cpus = start.cpus.get();
        let at = places.next::<BootRecord>(1)?;
        let crash = places.next::<CrashRecord>(cpus.into())?;
        let slots = places.next::<SlotTable>(1)?;
        let rings = if wrong!(RingsForOneCpu) { 1 } else { cpus };
        let trace = places.next::<TraceRing>(rings.into())?;
        let seed = places.next::<Seed>(1)?;
        let wall = places.next::<WallClock>(1)?;
        let stumbling = if cfg!(carrick_planted) {
            places.next::<Stumbling>(1)?
        } else {
            Gpa(0)
        };
        let own = places.next::<u8>(start.own)?;
        let free = places.next::<u8>(0)?;
        if !wrong!(KernelNeedsForgotten) {
            places.next::<u8>(KERNEL_NEEDS)?;
        }
        let least = places.ram().filter(|&least| least <= most_ram(REACH));
        let least = least.ok_or(BadKernel::TooBig)?;
        if least > ram.len() {
            return Err(LoadError::TooLittleMemory { least });
        }
        for s in &self.segments {
            write(ram, s.at, &s.bytes);
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            forget_old_code(ram, s.at, s.bytes.len());
        }
        let record = BootRecord {
            protocol: PROTOCOL,
            bytes: u32::try_from(size_of::<BootRecord>()).expect("the record is small"),
            planted: planted(),
            cpus,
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
            seed: seed.0,
            stumbling: stumbling.0,
            wall: wall.0,
            no_pockets: u32::from(!start.pockets),
            _pad: 0,
        };
        write(ram, at, bytes_of(&record));
        write(ram, seed, &start.seed);
        wall_clock(ram, &record).set(Setting::always(start.wall));
        ram.wrote(wall, size_of::<WallClock>() as u64);
        let entry = EntryState {
            pc: self.entry,
            record: at.0,
            registers: (self.note.registers.into_iter())
                .filter(|r| r.register != 0)
                .collect(),
        };
        Ok(Loaded { entry, record, own })
    }
}
/// Where the host sets the guest's wall clock. Only for whoever has loaded a kernel into this RAM, and one of their threads at a time.
#[expect(clippy::expect_used, reason = "the loader found room for it")]
pub fn wall_clock<'a>(ram: &'a GuestRam, record: &BootRecord) -> &'a WallClock {
    let place = ram.bytes(Gpa(record.wall), size_of::<WallClock>() as u64);
    let place = place.ok().and_then(|place| place.view(0));
    place.expect("the wall clock")
}
/// Hands out RAM from the front, however much there is.
struct Places {
    base: Gpa,
    /// Nobody has anything from here on.
    end: Gpa,
}
impl Places {
    /// Somebody else has chosen this place. It is no good if no RAM has it.
    fn keep(&mut self, at: Gpa, len: u64) -> Result<(), BadKernel> {
        let end = at.0.checked_add(len).filter(|_| at >= self.base);
        self.end = self.end.max(Gpa(end.ok_or(BadKernel::TooBig)?));
        Ok(())
    }
    /// Room for `n` of them side by side, from the next page on.
    fn next<T>(&mut self, n: u64) -> Result<Gpa, BadKernel> {
        const { assert!(align_of::<T>() as u64 <= PAGE) };
        let at = self.end.0.checked_next_multiple_of(PAGE);
        let at = Gpa(at.ok_or(BadKernel::TooBig)?);
        let len = n.checked_mul(size_of::<T>() as u64);
        self.keep(at, len.ok_or(BadKernel::TooBig)?)?;
        Ok(at)
    }
    /// The least RAM that has room for all of them. RAM comes in whole blocks.
    fn ram(&self) -> Option<u64> {
        let len = self.end.0.checked_sub(self.base.0)?;
        len.checked_next_multiple_of(BLOCK as u64)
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
fn write(ram: &GuestRam, at: Gpa, bytes: &[u8]) {
    if wrong!(LoaderTellsNobody) {
        let place = ram.bytes(at, bytes.len() as u64).expect("inside RAM");
        return place.copy_from(bytes);
    }
    ram.write(at, &[bytes]).expect("inside RAM");
}

/// Why a kernel can't start in this RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// No other RAM would do.
    BadKernel(BadKernel),
    /// This much would do, with as many CPUs.
    TooLittleMemory { least: u64 },
}
impl From<BadKernel> for LoadError {
    fn from(why: BadKernel) -> LoadError {
        LoadError::BadKernel(why)
    }
}
/// Why a file is no kernel for this machine.
#[deny(missing_docs, reason = "an embedder sees these through `carrick`")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadKernel {
    /// We can't read it. If it's for another machine, that is `Machine`.
    Elf(BadElf),
    /// There's no note of ours, or it has another size than the protocol says.
    NoNote,
    /// The kernel was built with another version of carrick than this library.
    Protocol {
        /// What this library speaks.
        ours: u32,
        /// What the file says.
        theirs: u32,
    },
    /// It is for another CPU. So says the file's header, or the note.
    Machine {
        /// This host's CPU, in the ELF header's numbers.
        ours: u32,
        /// The file's.
        theirs: u32,
    },
    /// It isn't all in the file, has more there than in memory, or shares it with others so often
    /// that they add up to more than the file.
    BadSegment,
    /// It wants to be where no machine can have RAM.
    TooBig,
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
