//! What the host and the guest agree on: one identity-mapped layout, one
//! shared page of per-CPU slots, and the test commands.
#![allow(dead_code)]
use core::ops::Deref;
use core::sync::atomic::{AtomicU32, AtomicU64};

pub const MAX_CPUS: usize = 16;
pub const LOW: u64 = 0x4000_0000; // image, tables, stacks, samples
pub const LOW_SIZE: u64 = 0x400_0000;
pub const TABLES: u64 = LOW + 0x40_0000;
pub const SHARED: u64 = LOW + 0x60_0000;
/// Per CPU: 64 KiB of user stack, then 64 KiB of kernel stack.
pub const STACKS: u64 = LOW + 0x80_0000;
pub const STACK_SIZE: u64 = 0x2_0000;
/// The two frames the flush test maps in turn.
pub const FRAMES: u64 = LOW + 0xc0_0000;
pub const SAMPLES: u64 = LOW + 0x100_0000;
pub const SAMPLE_MAX: u64 = 1 << 18; // u64s per CPU
/// The one page the flush test unmaps and maps, and its table entry.
pub const WINDOW: u64 = 0x8000_0000;
pub const WINDOW_PTE: u64 = TABLES + 0x4000;
/// The flat memory: one host mapping, one hypervisor mapping.
pub const FLAT: u64 = 0x2_0000_0000;
pub const BLOCK: u64 = 2 << 20;
pub const GICD: u64 = 0x0800_0000;
pub const GICR: u64 = 0x0a00_0000;
/// arm64: each CPU has one interrupt of each kind, first + its id.
pub const SPI_FIRST: u64 = 64;
pub const MSI_FIRST: u64 = 128;

/// Codes a guest passes when it leaves for the host's CPU thread.
pub const CALL_DONE: u64 = 1; // command finished; wait for the next
pub const CALL_NOP: u64 = 2; // measure the exit itself
pub const CALL_BELL: u64 = 3; // a request is posted; tell the service thread
pub const CALL_CRASH: u64 = 4; // out[] holds vector, code, pc, address

pub const CMD_EXITS: u64 = 1; // n, kind (0 = to the CPU thread, 1 = in-kernel)
pub const CMD_WAKE: u64 = 2; // busy ticks, broken idle
pub const CMD_REQUEST: u64 = 3; // n, bell, idle while waiting, think ticks
pub const CMD_RING: u64 = 4; // n, next CPU, mode, starts
pub const CMD_FLUSH: u64 = 5; // n, how, CPUs, gap ticks, wait for a parked CPU
pub const CMD_TARGET: u64 = 6; // mode, kernel section ticks
pub const CMD_ALARM: u64 = 7; // n, longest delay in ticks, busy while it waits
pub const CMD_TOUCH: u64 = 8; // base, len, step, tag, block parity, read first
pub const CMD_CHURN: u64 = 9; // base, len, step, tag, block parity
pub const CMD_CLOCK: u64 = 10;
pub const CMD_FACTS: u64 = 11; // what the CPU says about itself
pub const CMD_SPACES: u64 = 12; // rounds, spaces, ids, how to flush reused ids
pub const CMD_CODE: u64 = 13; // rounds, how to publish, CPUs
pub const CMD_RUN_CODE: u64 = 14; // rounds
pub const CMD_WATCH: u64 = 15; // base, len, wait for the host's word
pub const CMD_WORK: u64 = 16; // bytes in each hole
pub const CMD_IMAGE: u64 = 17; // len

/// A host file mapped straight into the guest, read-only. Each 4 KiB page
/// starts with its own offset, and holds a function returning its number.
pub const IMAGE: u64 = 0x1_0000_0000;
pub const IMAGE_LEN: u64 = 64 << 20;
pub const IMAGE_CODE: u64 = 64; // where in each page

/// The live give-back test: the start of the flat memory is four stretches,
/// each with a hole in its second half that the host takes and puts back.
pub const STRETCH: u64 = 64 << 20;
pub const HOLE_AT: u64 = 32 << 20;
pub const ARENA: u64 = 4 * STRETCH;

/// An address each test address space maps to its own page.
pub const SPACE: u64 = 0xc000_0000;
pub const FLUSH_IDS: [&str; 3] = ["CONTROL-none", "this-cpu", "all-cpus"];
/// One frame of code, written at `CODE` and run through 16 other addresses.
pub const CODE: u64 = FRAMES + 0x1_0000;
pub const ALIAS: u64 = WINDOW + 16 * 4096;
pub const PUBLISH: [&str; 4] = ["CONTROL-nothing", "the-written-address", "the-run-address", "everything"];

/// `CMD_RING` modes: how a CPU waits for its turn.
pub const RING_SLEEP: u64 = 0;
pub const RING_POLL: u64 = 1; // watch the word, no interrupt
pub const RING_RUNNING: u64 = 2; // interrupt a CPU that is running

/// `CMD_FLUSH` ways to reach the other CPUs.
pub const HOW_IRQ: u64 = 0; // one send reaches every CPU in the test
pub const HOW_EACH: u64 = 1; // one interrupt per CPU
pub const HOW_NMI: u64 = 2; // x86: one send, non-maskable
pub const HOW_WORD: u64 = 3; // no interrupt; CPUs poll a word
pub const HOW_HARDWARE: u64 = 4; // arm64: the CPU broadcasts it
pub const HOW_NOBODY: u64 = 5; // control: no flush at all
/// Interrupt only CPUs that run. An idle one flushes as it wakes; one whose
/// thread KVM has parked is marked, and KVM flushes it before it runs again.
pub const HOW_SKIP: u64 = 6;
pub const HOW_SKIP_UNMARKED: u64 = 7; // control: skip it and don't mark it

/// `CMD_TARGET` modes: what the flushed CPUs are doing.
pub const AT_USER: u64 = 0;
pub const AT_KERNEL_ON: u64 = 1;
pub const AT_KERNEL_OFF: u64 = 2; // interrupts off for a section at a time
pub const AT_KERNEL_POLL: u64 = 3; // interrupts off, polling the word
pub const AT_IDLE: u64 = 4;

/// A whole function, as one word of machine code.
pub fn function_returning(value: u64) -> u64 {
    if cfg!(target_arch = "aarch64") {
        0x5280_0000 | value << 5 | 0xd65f_03c0 << 32 // mov w0, #value; ret
    } else {
        0xb8 | value << 8 | 0xc3 << 40 // mov eax, value; ret
    }
}

#[repr(C, align(128))]
pub struct Line(pub AtomicU64);
impl Deref for Line {
    type Target = AtomicU64;
    fn deref(&self) -> &AtomicU64 {
        &self.0
    }
}

/// KVM's steal-time record: word 4 is 1 while the host has this CPU parked.
#[repr(C, align(128))]
pub struct Steal(pub [AtomicU32; 16]);

#[repr(C, align(4096))]
pub struct Slot {
    pub id: u64,
    pub cmd: AtomicU64,
    pub arg: [AtomicU64; 6],
    pub out: [AtomicU64; 8],
    // Host interrupts: the host raises `want`; the handler counts `taken`;
    // the loop that was idle answers with `seen`.
    pub want: Line,
    pub taken: Line,
    pub seen: Line,
    pub idle_at: Line,
    pub raised_at: Line,
    /// What the CPU was doing when the host raised each interrupt it took.
    pub landed: [AtomicU64; 3],
    // One host request.
    pub post: Line,
    pub done: Line,
    pub picked_up: Line,
    // Peer wakes.
    pub token: Line,
    pub sleeping: Line,
    pub peer_irqs: Line,
    pub flushed: Line,
    pub alarm: Line,
    /// When this CPU last committed to idling; 0 while it is awake.
    pub idle_since: Line,
    pub window_faults: Line,
    pub steal: Steal,
}

#[repr(C, align(4096))]
pub struct Shared {
    pub cpu: [Slot; MAX_CPUS],
    pub stop: Line,
    pub published: Line,
    pub flush_want: Line,
    pub ready: Line,
    pub ticks_per_us: Line,
}
