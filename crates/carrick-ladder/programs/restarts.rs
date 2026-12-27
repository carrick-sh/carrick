#![no_std]
#![no_main]

//! What rseq(2) is for: each thread adds to the number of its CPU, with no lock and no atomic operation. It reads the number, takes its
//! time, and writes one more. So if another thread adds there meanwhile, that is lost, unless the kernel sends one of the two back.
//!
//! There are more threads than CPUs, and nearly all of a thread's time is between the two. So whoever loses its CPU loses it there. It
//! goes to another CPU then, and all of them go on until each one has been sent back often enough. In the end no addition is missing.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_rseq;
mod shared_signals;
use shared::*;
use shared_rseq::*;
use shared_signals::*;

const THREADS: usize = 4;
/// Each thread is sent back so often.
const GOAL: u32 = 10;

// The record, the numbers of all CPUs, the sequence, and how long it takes: in rdi, rsi, rdx and rcx, or in x0 to x3.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl adds",
    "adds:",
    "mov [rdi + 8], rdx",
    ".globl adds_from",
    "adds_from:",
    "mov eax, [rdi + 4]",
    "mov r8, [rsi + rax * 8]",
    "2:",
    "pause",
    "dec rcx",
    "jnz 2b",
    "inc r8",
    "mov [rsi + rax * 8], r8",
    ".globl adds_to",
    "adds_to:",
    "xor eax, eax",
    "ret",
    ".long 0x5ca1ab1e",
    ".globl adds_nothing",
    "adds_nothing:",
    "mov eax, 1",
    "ret",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl adds",
    "adds:",
    "str x2, [x0, #8]",
    ".globl adds_from",
    "adds_from:",
    "ldr w4, [x0, #4]",
    "ldr x5, [x1, x4, lsl #3]",
    "2:",
    "yield",
    "subs x3, x3, #1",
    "b.ne 2b",
    "add x5, x5, #1",
    "str x5, [x1, x4, lsl #3]",
    ".globl adds_to",
    "adds_to:",
    "mov x0, #0",
    "ret",
    ".long 0x5ca1ab1e",
    ".globl adds_nothing",
    "adds_nothing:",
    "mov x0, #1",
    "ret",
);
unsafe extern "C" {
    /// Adds one to the number of the CPU that `area` says, and answers 0. Or it's sent back, and has added nothing: 1.
    fn adds(area: *const Area, numbers: *const AtomicU64, which: *const Sequence, long: u64)
    -> u64;
    fn adds_from();
    fn adds_to();
    fn adds_nothing();
}
/// `struct rseq_cs`
#[repr(C, align(32))]
struct Sequence {
    version: u32,
    flags: u32,
    from: u64,
    len: u64,
    goes_on: u64,
}
static AREAS: [Area; THREADS] = [const { Area::new() }; THREADS];
/// Each CPU has one, by its number.
static NUMBERS: [AtomicU64; 8192] = [const { AtomicU64::new(0) }; 8192];
/// The two that these threads use.
static CPUS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
/// How often anybody has added one, and how many threads have reached their goal.
static ADDED: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);

extern "C" fn works(which: u64) {
    /// Some microseconds.
    const LONG: u64 = 500;
    let area = &AREAS[which as usize];
    let from = adds_from as *const () as u64;
    let sequence = Sequence {
        version: 0,
        flags: 0,
        from,
        len: adds_to as *const () as u64 - from,
        goes_on: adds_nothing as *const () as u64,
    };
    must(rseq(area.at(), LEN, 0, SIGNATURE));
    let (mut added, mut back) = (0, 0u32);
    let end = time_by(MONOTONIC) + 60_000_000_000;
    // Nobody stops before all are done, or the last one would have a CPU for itself.
    while DONE.load(Ordering::Relaxed) < THREADS as u32 {
        // SAFETY: the record is this thread's, there is a number for each CPU, and the sequence uses only registers that a call may use.
        if unsafe { adds(area, NUMBERS.as_ptr(), &sequence, LONG) } == 0 {
            added += 1;
            // It asks for the time only now and then: whoever loses its CPU in a call isn't sent back.
            if added % 1024 == 0 && time_by(MONOTONIC) > end {
                stop(
                    b"  after a minute a thread has been sent back only so often ",
                    back.into(),
                )
            }
            continue;
        }
        back += 1;
        if back == GOAL {
            DONE.fetch_add(1, Ordering::Relaxed);
        }
        goes_to(0, CPUS[back as usize % 2].load(Ordering::Relaxed));
    }
    ADDED.fetch_add(added, Ordering::Relaxed);
}
fn main(_: Start) {
    let (cpus, _) = two_cpus();
    for (place, cpu) in CPUS.iter().zip(cpus) {
        place.store(cpu, Ordering::Relaxed)
    }
    goes_to(0, cpus[0]);
    title(b"four threads add to the numbers of two CPUs, until each has been sent back ten times");
    let threads: [Thread; THREADS] = core::array::from_fn(|which| Thread::new(works, which as u64));
    threads.into_iter().for_each(Thread::join);
    let numbers = cpus.map(|cpu| NUMBERS[cpu as usize].load(Ordering::Relaxed));
    let all: u64 = NUMBERS.iter().map(|one| one.load(Ordering::Relaxed)).sum();
    say(b"  both have been used ", (!numbers.contains(&0)).into());
    // If something is missing, this is how many.
    let missing = ADDED.load(Ordering::Relaxed).wrapping_sub(all);
    say(b"  so many additions are missing ", missing as i64);
}
