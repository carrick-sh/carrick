//! What a machine leaves behind: how its kernel died, and what it had counted.
use crate::{CpuId, Gpa, GuestRam};
use carrick_wire::{BootRecord, Count, CrashRecord, TraceRing};
use std::{fmt, sync::atomic::Ordering::*};

/// One CPU's last words.
#[derive(Clone, Debug)]
pub struct Crash {
    pub cpu: CpuId,
    pub thread: u64,
    pub why: String,
    /// The program counter, the stack pointer, the frame pointer, the cause and the address.
    pub site: [u64; 5],
}
/// The registers of one CPU. Only its adapter knows their names.
#[derive(Clone, Debug)]
pub struct RegisterFile(pub Vec<(&'static str, u64)>);
/// All of it, for whoever has to explain why the machine died.
#[derive(Clone, Debug)]
pub struct Wreck {
    /// What ended it, in the words of whoever noticed.
    pub why: String,
    pub crashes: Vec<Crash>,
    pub registers: Vec<(CpuId, RegisterFile)>,
}
/// What the kernel says about each CPU that gave up. Good at any time.
pub fn crashes(ram: &GuestRam, record: &BootRecord) -> Vec<Crash> {
    todo!()
}
/// How often each [`Count`] happened, over all CPUs. Exact once every CPU has stopped.
pub fn counts(ram: &GuestRam, record: &BootRecord) -> [u64; Count::ALL] {
    todo!()
}
impl fmt::Display for Wreck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}
