//! The host's half of a virtual machine: RAM, one thread per CPU, and the trait that each
//! hypervisor and soft CPU implements. It names none of them.
//!
//! Four things cross the VM boundary, and none carries data: the guest rings or halts, the host
//! interrupts or kicks. Everything else is bytes in RAM.

mod kick;
mod loader;
mod ram;
mod roster;
mod wreck;

pub use kick::{AlreadyListening, Kick};
pub use loader::*;
pub use ram::*;
pub use roster::*;
pub use wreck::*;

pub use carrick_wire::{CpuId, Gpa, HaltCode, RegisterValue};
use carrick_elf::Machine;
use std::{io, num::NonZeroU64, sync::Arc};

/// One virtual machine. Any thread may call any method.
pub trait Backend: Sized + Send + Sync + 'static {
    type Cpu: Cpu;
    /// What only this backend needs.
    type Options;
    /// The ELF `e_machine` number that this backend's guests use (e.g. 62 for x86-64, 183 for arm64).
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
    /// # Panics
    /// Panics before touching anything if `cpu` is not a CPU of this machine.
    fn interrupt(&self, cpu: CpuId);
    /// The current or next `run` returns `Kicked`. If a kick is pending at entry, it returns
    /// before any guest instruction. Several may merge, and none is lost.
    ///
    /// # Panics
    /// Panics before touching anything if `cpu` is not a CPU of this machine.
    fn kick(&self, cpu: CpuId);
    /// How often the host refused to enter the guest, and the adapter entered again (#4436). No guest
    /// instruction had run, so nothing was lost. 0 on a healthy host.
    fn entry_refusals(&self) -> u64;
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
    /// This process has a machine already, and its OS allows no second one.
    OnePerProcess,
    /// Somebody else in this process uses the signal, or it is ignored.
    SignalInUse(i32),
    /// More RAM than the guest can see. This is the most.
    TooMuch { most: u64 },
    /// It is here, but lacks something that we need.
    Lacks(&'static str),
    Host(io::Error),
}
#[derive(Debug)]
pub enum MapError {
    /// The space kept for images is full.
    NoRoom,
    Host(io::Error),
}
#[derive(Debug)]
pub struct CpuError(pub io::Error);
