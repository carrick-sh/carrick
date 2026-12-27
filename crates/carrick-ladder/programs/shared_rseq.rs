//! The record of rseq(2), and the CPUs that a thread may use.
use super::shared::*;
use core::sync::atomic::{AtomicU32, AtomicU64};

pub const RSEQ: u64 = number(334, 293);
pub const SETAFFINITY: u64 = number(203, 122);
pub const GETAFFINITY: u64 = number(204, 123);
/// The first form of the record has so many bytes: "This structure size needs to be at least 32 bytes."
pub const LEN: u64 = 32;
/// It stands before the place where a thread goes on that has left its sequence. Any number will do.
pub const SIGNATURE: u32 = 0x5ca1_ab1e;

/// `struct rseq`
#[repr(C, align(32))]
pub struct Area {
    pub cpu_at_first: AtomicU32,
    pub cpu: AtomicU32,
    pub sequence: AtomicU64,
    pub flags: AtomicU32,
    pub node: AtomicU32,
    pub concurrency: AtomicU32,
    _nothing: u32,
}
impl Area {
    /// As the page says that a program should leave it. What only the kernel writes begins with a number that it never says.
    pub const fn new() -> Area {
        Area {
            cpu_at_first: AtomicU32::new(0),
            cpu: AtomicU32::new(u32::MAX),
            sequence: AtomicU64::new(0),
            flags: AtomicU32::new(0),
            node: AtomicU32::new(u32::MAX),
            concurrency: AtomicU32::new(u32::MAX),
            _nothing: 0,
        }
    }
    pub fn at(&self) -> u64 {
        &raw const *self as u64
    }
}
pub fn rseq(at: u64, len: u64, flags: u64, signature: u32) -> i64 {
    call(RSEQ, [at, len, flags, signature.into()])
}
/// Room for the numbers of 8,192 CPUs.
pub type Cpus = [u64; 128];
/// The two lowest CPUs that this thread may use, and how many there are.
#[track_caller]
pub fn two_cpus() -> ([u32; 2], u32) {
    let mut set: Cpus = [0; 128];
    let args = [0, size_of::<Cpus>() as u64, set.as_mut_ptr() as u64];
    must(call(GETAFFINITY, args));
    let mut all = (0..8192).filter(|cpu| set[cpu / 64] & 1 << (cpu % 64) != 0);
    match (all.next(), all.next()) {
        (Some(one), Some(other)) => ([one as u32, other as u32], 2 + all.count() as u32),
        _ => stop(b"  it needs two CPUs ", -1),
    }
}
/// This thread may only use that CPU from now on: 0 is the one that calls.
#[track_caller]
pub fn goes_to(thread: u64, cpu: u32) {
    let mut set: Cpus = [0; 128];
    set[cpu as usize / 64] = 1 << (cpu % 64);
    let args = [thread, size_of::<Cpus>() as u64, set.as_ptr() as u64];
    must(call(SETAFFINITY, args));
}
