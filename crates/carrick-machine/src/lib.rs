//! The host's half of a virtual machine: RAM, one thread per CPU, and the trait that each
//! hypervisor and soft CPU implements. It names none of them.
//!
//! Four things cross the VM boundary, and none carries data: the guest rings or halts, the host
//! interrupts or kicks. Everything else is bytes in RAM.
#![deny(clippy::todo)]

mod counter;
mod kick;
mod loader;
mod look;
#[cfg(carrick_planted)]
pub mod mistakes;
mod ram;
mod roster;
#[deny(missing_docs, reason = "an embedder sees these through `carrick`")]
mod stand;
#[deny(missing_docs, reason = "an embedder sees these through `carrick`")]
mod wreck;

pub use counter::{Counter, HostTicks};
pub use kick::{AlreadyListening, Kick};
pub use loader::*;
pub use look::*;
pub use ram::*;
pub use roster::*;
pub use stand::*;
pub use wreck::*;

pub use carrick_elf::Machine;
use carrick_wire::wrong;
pub use carrick_wire::{CpuId, Gpa, HaltCode, RegisterValue, Ticks, WallTime};
use std::{
    io,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, SystemTime},
};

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
    /// What a CPU of the machine would read from its counter now.
    fn now(&self) -> Ticks;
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
    /// How many times the kernel said that it will want pages of an image soon, and the host couldn't read one of them. A backend that brings
    /// each page only when a CPU uses it has none.
    fn image_misses(&self) -> u64;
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

/// So often [`wall_at_zero`] looks at both clocks.
///
/// Bare: a count of looks.
pub const LOOKS: usize = 8;
/// What the wall clock said when the counter was 0. Perhaps nobody had a wall clock then. It's only what a guest adds to its
/// own counter.
///
/// `counter` is [`Backend::now`], and `wall` is `SystemTime::now`, or what an embedder has instead. Nobody can read both at once, and between two
/// reads the host may let something else run. So this reads the counter before and after the wall clock, [`LOOKS`] times, and
/// goes by the look whose two counts are closest together. The wall clock was read somewhere between those, so half their
/// distance is the most that a guest's clock can be off by.
///
/// It's always as many looks. Whoever went on until one is good enough would have to say how good that is, and on a busy host
/// it might never come.
pub fn wall_at_zero(
    hz: NonZeroU64,
    counter: impl FnMut() -> Ticks,
    wall: impl FnMut() -> SystemTime,
) -> WallTime {
    let best = best_look(counter, wall);
    wall_from_look(hz, best)
}
/// Like [`wall_at_zero`], but skips the look if even the tightest of [`LOOKS`] took longer than
/// `max_span`, or if `counter` returned `None` (the machine has stopped).
pub fn wall_at_zero_if_prompt(
    hz: NonZeroU64,
    max_span: Duration,
    mut counter: impl FnMut() -> Option<Ticks>,
    mut wall: impl FnMut() -> SystemTime,
) -> Option<WallTime> {
    let mut look = || -> Option<Look> {
        let Ticks(before) = counter()?;
        let wall = wall();
        let Ticks(after) = counter()?;
        Some(Look {
            took: after.wrapping_sub(before),
            middle: Ticks(before.midpoint(after)),
            wall,
        })
    };
    let mut best = look()?;
    for _ in 1..LOOKS {
        let next = look()?;
        if next.took < best.took && !wrong!(TheFirstLookCounts) {
            best = next
        }
    }
    if Ticks(best.took).since_zero(hz) > max_span {
        return None;
    }
    Some(wall_from_look(hz, best))
}
fn best_look(mut counter: impl FnMut() -> Ticks, mut wall: impl FnMut() -> SystemTime) -> Look {
    let mut look = || {
        let (Ticks(before), wall, Ticks(after)) = (counter(), wall(), counter());
        Look {
            // If the counter has gone back meanwhile, that is the longest of all.
            took: after.wrapping_sub(before),
            middle: Ticks(before.midpoint(after)),
            wall,
        }
    };
    let mut best = look();
    for _ in 1..LOOKS {
        let next = look();
        if next.took < best.took && !wrong!(TheFirstLookCounts) {
            best = next
        }
    }
    best
}
fn wall_from_look(hz: NonZeroU64, best: Look) -> WallTime {
    let mut runs = best.middle.since_zero(hz);
    if wrong!(TheCounterBeganNow) {
        runs = Duration::ZERO
    }
    wall_time(best.wall).saturating_sub(runs)
}
/// What this host's wall clock says, as a guest has it.
pub fn wall_time(now: SystemTime) -> WallTime {
    let in_1970 = WallTime(0);
    match now.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => in_1970.saturating_add(after),
        Err(before) => in_1970.saturating_sub(before.duration()),
    }
}
/// At both clocks, one between two looks at the other.
struct Look {
    /// Bare: a count of ticks, and no point in time.
    took: u64,
    middle: Ticks,
    wall: SystemTime,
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
