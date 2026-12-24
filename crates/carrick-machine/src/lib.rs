//! The host's half of a virtual machine: RAM, one thread per CPU, and the trait that each
//! hypervisor and soft CPU implements. It names none of them.
//!
//! Four things cross the VM boundary, and none carries data: the guest rings or halts, the host
//! interrupts or kicks. Everything else is bytes in RAM.
#![deny(clippy::todo)]

mod kick;
mod loader;
#[cfg(carrick_planted)]
pub mod mistakes;
mod ram;
mod roster;
#[deny(missing_docs, reason = "an embedder sees these through `carrick`")]
mod wreck;

pub use kick::{AlreadyListening, Kick};
pub use loader::*;
pub use ram::*;
pub use roster::*;
pub use wreck::*;

pub use carrick_elf::Machine;
pub use carrick_wire::{CpuId, Gpa, HaltCode, RegisterValue};
use std::{io, num::NonZeroU64, sync::Arc};

/// One virtual machine. Any thread may call any method.
pub trait Backend: Sized + Send + Sync + 'static {
    type Cpu: Cpu;
    /// What only this backend needs.
    type Options;
    /// What a file for this backend's guests says that it's for.
    const MACHINE: Machine;

    fn create(
        cfg: &VmConfig,
        own: Self::Options,
        bell: Arc<dyn Bell>,
    ) -> Result<(Self, HostFacts), CreateError>;
    /// One mapping, which never moves.
    fn ram(&self) -> &Arc<GuestRam>;
    /// Read-only, until the machine ends.
    fn map_image(&self, image: ImageFile) -> Result<Gpa, MapError>;
    /// Makes a CPU on the thread that will run it.
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<Self::Cpu, CpuError>;
    /// Wakes the CPU if it is idle. Several may merge. An interrupt sent before the guest turns its
    /// interrupt controller on (not only before a CPU's first run) is dropped.
    ///
    /// Once it has come, the CPU sees everything that was done before this call, and before each call that
    /// merged into it.
    ///
    /// # Panics
    /// Panics before touching anything if `cpu` is not a CPU of this machine.
    fn interrupt(&self, cpu: CpuId);
    /// The current or next `run` returns `Kicked`. If a kick is pending at entry, it returns
    /// before any guest instruction. Several may merge, and none is lost: whoever gets `Kicked` sees what
    /// was done before each of them.
    ///
    /// # Panics
    /// Panics before touching anything if `cpu` is not a CPU of this machine.
    fn kick(&self, cpu: CpuId);
    /// How many times the host refused to enter a guest and the backend entered again.
    fn entry_refusals(&self) -> u64;
    /// How many times a CPU's thread went to another CPU of the host, because the one that it was on kept refusing.
    fn entry_moves(&self) -> u64;
    /// How many times a CPU came back from the guest, whatever for: also when the backend saw to it and went on by
    /// itself. A refused entry isn't one, because no guest ran.
    fn exits(&self) -> u64;
}

/// One CPU. It is made, run and dropped on one thread.
pub trait Cpu {
    /// A [`Seated`] can't leave its thread, so nothing that has one can either.
    fn seat(&self) -> &Seated;
    /// Runs until only the monitor can help. Doorbells and idle are handled inside.
    fn run(&mut self, all: &Sealed) -> Stop;
    /// For crash capture.
    fn registers(&mut self) -> Result<RegisterFile, CpuError>;
}

#[derive(Debug)]
pub enum Stop {
    Kicked,
    Halted(HaltCode),
    Broken(BackendFault),
}
/// An exit that the backend can't explain, in its own words.
#[derive(Debug)]
pub struct BackendFault(pub String);

/// What a doorbell calls, on the thread of the CPU that rang, while that CPU is stopped. It never
/// does I/O.
pub trait Bell: Send + Sync {
    fn ring(&self, cpu: CpuId);
}

#[derive(Clone, Copy, Debug)]
pub struct HostFacts {
    pub counter_hz: NonZeroU64,
    /// As much as the guest's physical addresses can reach.
    pub max_ram: u64,
    /// Where [`Images`] go, for the boot record.
    pub images_base: Gpa,
    pub images_len: u64,
    /// For the CPU leaf, through [`BootRecord::platform`](carrick_wire::BootRecord::platform).
    pub platform: [u64; 4],
}

#[derive(Clone, Copy, Debug)]
pub struct VmConfig {
    pub cpus: CpuCount,
    pub ram: u64,
}
/// 1 to [`MAX_CPUS`](carrick_wire::MAX_CPUS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuCount(u32);
impl CpuCount {
    pub const fn new(n: u32) -> Option<CpuCount> {
        if n >= 1 && n as usize <= carrick_wire::MAX_CPUS {
            Some(CpuCount(n))
        } else {
            None
        }
    }
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Debug)]
pub enum CreateError {
    /// No such facility here. The only case in which another backend may be tried.
    Absent,
    /// No entitlement, or no permission.
    Denied,
    /// The host has no more machines to give.
    Busy,
    /// This process has the one machine that its host lets it have.
    OnePerProcess,
    /// A kick needs this signal, and somebody in this process has a handler for it.
    SignalInUse(i32),
    /// No guest can have so much RAM here. This is the most.
    TooMuch {
        most: u64,
    },
    /// It is here, but lacks something that we need.
    Lacks(&'static str),
    Host(io::Error),
}
#[derive(Debug)]
pub enum MapError {
    /// The file isn't whole blocks of 2 MiB, or it's empty.
    NotWhole,
    /// The space kept for images is full.
    NoRoom {
        /// How many bytes they can have together.
        most: u64,
    },
    Host(io::Error),
}
#[derive(Debug)]
pub struct CpuError(pub io::Error);
