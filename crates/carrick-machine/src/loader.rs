//! The kernel file: an ordinary ELF file with one note.
use crate::{GuestRam, RegisterValue};
use carrick_wire::{BootRecord, KernelNote};

pub struct KernelFile {
    note: KernelNote,
}
impl KernelFile {
    pub fn parse(elf: &[u8]) -> Result<KernelFile, BadKernel> {
        todo!()
    }
    pub fn note(&self) -> &KernelNote {
        &self.note
    }
    /// Copies the kernel and the record into RAM.
    pub fn load(&self, ram: &GuestRam, record: BootRecord) -> Result<EntryState, BadKernel> {
        todo!()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadKernel {
    NotElf,
    NoNote,
    Protocol { ours: u32, theirs: u32 },
    Machine { ours: u32, theirs: u32 },
    TooBig,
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
