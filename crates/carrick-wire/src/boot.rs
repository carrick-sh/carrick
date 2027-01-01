//! What each side tells the other before the first instruction runs.
use crate::{Atomics, laid_out, record, wrong};
use core::{
    ops::Range,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

/// Compared for equality: the kernel and the monitor ship together. Raise it with any layout, and, once
/// a kernel file sends slots, with any number that changes its meaning.
///
/// It was 2 once the seed had a place of its own, and `Offer::NONE` was an output that takes everything (1.5b). It was
/// 3 once counters 11 and 12 counted pieces of the heap, and no longer whole objects (1.2a). It is 4 because a `Send`
/// names its stream's whole ring, and a word of the slot says how much the stream has had (#4570). It is 5 because the
/// boot record says where a test and the kernel find each other (#4752). It is 6 because a launch says where its
/// image is (#4838). It is 7 because a `Recv` names its stream's ring, a `Close` says what came before it, and the
/// record has the wall clock (#4862). It is 9 because the wall clock has a place of its own, where the host sets it (#5146).
/// It is 10 because a test may say that no time slice ends (#5280). 11 was taken while this was written (#5295). It is 12 because the
/// list of places where a program may stumble is longer (#5245). It is 13 because there is one more count (#5402). It is 14 because nobody counts
/// handlers that should have run any more, so all counters behind that one have moved (#5400, 5.2).
/// It is 15 because an embedder may ask a program to stop or to end (#4825). It is 16 because a launch says how many
/// threads and processes its container may have (#5219).
pub const PROTOCOL: u32 = 16;
/// The most CPUs a machine can have.
pub const MAX_CPUS: usize = 64;
/// So many personalities may be in one kernel file.
pub const MAX_PERSONALITIES: usize = 4;
/// The first guest address that no kernel sees, whatever the hardware could do. RAM and images end below it.
pub const REACH: u64 = 512 << 30;
/// So much RAM has to be free from [`BootRecord::free_base`] on, or the kernel can't start. The loader gives it no
/// less, and the kernel looks when it is built whether its own place fits in. With exactly this much, a small
/// program runs too.
pub const KERNEL_NEEDS: u64 = 3 << 20;

/// One of the machine's CPUs, counted from 0.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CpuId(pub u32);

/// An address in the guest's physical memory.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gpa(pub u64);

/// Why the guest stopped the machine.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HaltCode(pub u32);
impl HaltCode {
    /// The machine was asked to stop, and has.
    pub const DONE: HaltCode = HaltCode(0);
    /// The kernel contradicted itself. The crash record says how.
    pub const FATAL: HaltCode = HaltCode(1);
}

record! {
    /// Written by the monitor into RAM before any CPU runs. Its address is each CPU's first argument,
    /// and the CPU's number is the second.
    pub struct BootRecord {
        pub protocol: u32,
        pub bytes: u32,
        pub cpus: u32,
        /// The number of the [`Planted`](crate::Planted) mistake that is on. The loader fills it in, and it
        /// is 0 in every build but one with `--cfg carrick_planted`.
        pub planted: u32,
        pub ram_base: u64,
        pub ram_len: u64,
        /// The first byte that the loader didn't use.
        pub free_base: u64,
        /// Guest addresses kept for mapped images.
        pub images_base: u64,
        pub images_len: u64,
        pub counter_hz: u64,
        /// Where the [`SlotTable`](crate::SlotTable) is.
        pub slots: u64,
        /// The first of the [`TraceRing`](crate::TraceRing)s, one for each CPU.
        pub trace: u64,
        /// The first of the [`CrashRecord`](crate::CrashRecord)s, one for each CPU.
        pub crash: u64,
        /// From the backend to the CPU leaf, such as the interrupt controller's addresses.
        pub platform: [u64; 4],
        /// Where the [`Seed`] is.
        pub seed: u64,
        /// Where a [`Stumbling`](crate::Stumbling) is. It is 0 in every build but one with `--cfg carrick_planted`.
        pub stumbling: u64,
        /// Where the [`WallClock`](crate::WallClock) is. The loader has set it.
        pub wall: u64,
    }
}
impl BootRecord {
    /// Where images may be.
    pub fn images(&self) -> Range<Gpa> {
        Gpa(self.images_base)..Gpa(self.images_base.saturating_add(self.images_len))
    }
}
const _: () = {
    use core::mem::offset_of;
    laid_out(size_of::<BootRecord>() == 144 && PROTOCOL == 16);
    laid_out(offset_of!(BootRecord, protocol) == 0 && offset_of!(BootRecord, bytes) == 4);
    laid_out(offset_of!(BootRecord, cpus) == 8);
    laid_out(offset_of!(BootRecord, ram_base) == 16 && offset_of!(BootRecord, ram_len) == 24);
    laid_out(offset_of!(BootRecord, free_base) == 32);
    laid_out(offset_of!(BootRecord, images_base) == 40);
    laid_out(offset_of!(BootRecord, images_len) == 48);
    laid_out(offset_of!(BootRecord, counter_hz) == 56 && offset_of!(BootRecord, slots) == 64);
    laid_out(offset_of!(BootRecord, trace) == 72 && offset_of!(BootRecord, crash) == 80);
    laid_out(offset_of!(BootRecord, platform) == 88 && offset_of!(BootRecord, seed) == 120);
    laid_out(offset_of!(BootRecord, stumbling) == 128);
    laid_out(offset_of!(BootRecord, wall) == 136);
};

/// All of the machine's chance comes from these 32 bytes. The boot record can't have them, because everybody reads
/// it for as long as the machine runs, and whoever knows the seed knows every random number.
#[repr(transparent)]
pub struct Seed([AtomicU32; 8]);
const _: () = laid_out(size_of::<Seed>() == 32 && PROTOCOL == 16);
// SAFETY: every field is an atomic, and nothing is between them.
unsafe impl Atomics for Seed {}
impl Seed {
    /// Nobody finds it here again.
    pub fn take(&self, into: &mut [u32; 8]) {
        for (to, from) in into.iter_mut().zip(&self.0) {
            *to = if wrong!(SeedStays) {
                from.load(Relaxed)
            } else {
                from.swap(0, Relaxed)
            }
        }
    }
}

record! {
    /// An ELF note in the kernel file, with owner "carrick". The leaf writes it, the loader reads it.
    pub struct KernelNote {
        pub protocol: u32,
        /// The ELF machine number, checked again.
        pub machine: u32,
        /// Unused places have an empty name.
        pub personalities: [PersonalityName; MAX_PERSONALITIES],
        /// What the first instruction expects to find.
        pub registers: [RegisterValue; 12],
    }
}
const _: () = {
    use core::mem::offset_of;
    laid_out(size_of::<KernelNote>() == 264 && PROTOCOL == 16);
    laid_out(offset_of!(KernelNote, protocol) == 0 && offset_of!(KernelNote, machine) == 4);
    laid_out(offset_of!(KernelNote, personalities) == 8 && offset_of!(KernelNote, registers) == 72);
    laid_out(offset_of!(RegisterValue, register) == 0 && offset_of!(RegisterValue, value) == 8);
};

record! {
    /// The note with the header that an ELF file wants before it. A kernel file has one, in the section
    /// `.note.carrick`.
    #[repr(packed(4))]
    pub struct ElfNote {
        owner_len: u32,
        len: u32,
        kind: u32,
        owner: [u8; 8],
        note: KernelNote,
    }
}
impl ElfNote {
    pub const fn new(note: KernelNote) -> ElfNote {
        ElfNote {
            owner_len: 8,
            len: NOTE_LEN,
            kind: 1,
            owner: *b"carrick\0",
            note,
        }
    }
}
const NOTE_LEN: u32 = 264;
const _: () = laid_out(size_of::<KernelNote>() == NOTE_LEN as usize);
const _: () = laid_out(size_of::<ElfNote>() == 20 + 264 && PROTOCOL == 16);

record! {
    /// A register's number means something only to a leaf and to the adapters for the same CPU.
    /// Zero is an unused place.
    pub struct RegisterValue {
        pub register: u32,
        pub _pad: u32,
        pub value: u64,
    }
}

record! {
    /// What a launch asks for, and what a kernel file says it has. Up to 16 bytes, padded with zeros.
    pub struct PersonalityName([u8; 16]);
}
/// A [`PersonalityName`] has room for 16 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameTooLong;
impl core::fmt::Display for NameTooLong {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the name of a personality has at most 16 bytes")
    }
}
impl core::error::Error for NameTooLong {}
#[deny(missing_docs, reason = "an embedder sees these through `carrick`")]
impl PersonalityName {
    /// For a name that is known only when the program runs. For one in the source, take [`PersonalityName::of`].
    pub fn new(name: &str) -> Result<PersonalityName, NameTooLong> {
        let mut bytes = [0; 16];
        let place = bytes.get_mut(..name.len()).ok_or(NameTooLong)?;
        place.copy_from_slice(name.as_bytes());
        Ok(PersonalityName(bytes))
    }
    /// For a name that is in the source, such as `PersonalityName::of(b"toy")`. One that doesn't fit fails to
    /// build:
    ///
    /// ```compile_fail,E0080
    /// const NAME: carrick_wire::PersonalityName = carrick_wire::PersonalityName::of(b"seventeen letters");
    /// ```
    pub const fn of<const N: usize>(name: &[u8; N]) -> PersonalityName {
        const { laid_out(N <= 16) };
        let mut bytes = [0; 16];
        bytes.split_at_mut(N).0.copy_from_slice(name);
        PersonalityName(bytes)
    }
    /// The same as `==`, for a constant.
    pub const fn is(self, other: PersonalityName) -> bool {
        let (mut ours, mut theirs) = (self.0.as_slice(), other.0.as_slice());
        while let (Some((our, more)), Some((their, others))) =
            (ours.split_first(), theirs.split_first())
        {
            if *our != *their {
                return false;
            }
            (ours, theirs) = (more, others)
        }
        true
    }
}
