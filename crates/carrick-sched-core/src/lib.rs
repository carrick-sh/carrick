//! The in-guest scheduler's shared objects (EL1 plan 1b): private futex wait
//! queues and the per-vCPU run queues through which guest EL1 hands a CPU
//! from one guest thread to another without a host exit.
//!
//! One implementation, two venues: guest EL1 (`carrick-el1`) and the host
//! runtime operate on the same [`ZoneTables`] in the shared EL1 region, under
//! the same bucket locks, through the functions here.
//!
//! # Ownership: one owner per parked thread
//!
//! A thread that waits on a private futex of a zone process is represented by
//! a [`ZoneRecord`]: its EL0 register context ([`ThreadCtx`]) and a single
//! 64-bit claim word ([`Claim`]). The claim word names the one owner of that
//! context at every instant, and every transfer is one compare-and-swap:
//!
//! - [`Claim::Parked`]: queued on one or more futex wait queues. Nobody runs
//!   it. Any waker (EL1 or host) may claim it, as may the host for a signal,
//!   a timeout or a teardown; exactly one CAS wins.
//! - [`Claim::Queued`] / [`Claim::OnCpu`] / [`Claim::OnCpuRequested`]: an EL1 waker on vCPU slot `s`
//!   claimed it; it waits on, or runs from, `s`'s run queue. Only `s` may
//!   touch it: EL1 while `s`'s vCPU runs, the executor holding `s` while it is
//!   stopped at an exit. A host request closes new park admission atomically
//!   with OnCpuRequested, then kicks `s`; it never writes the live context.
//! - [`Claim::Transferring`]: a producer owns cleanup and payload publication.
//!   Host requests/cancellation are recorded atomically; nobody may load or
//!   free it until the producer publishes readiness or retires it.
//! - [`Claim::Host`]: the host claimed it (a wake, a signal, a timeout, a
//!   teardown, or `s`'s executor handing it back at an exit). The context is
//!   frozen until the host loads the thread and frees the record.
//!
//! The context is written only by the party that is about to publish
//! `Parked` (the thread's current runner) or that holds `Queued`/`OnCpu`,
//! and read only after a successful claim, so no two parties ever touch it at
//! once.
//!
//! # Scheduling across vCPUs (EL1 plan 1c)
//!
//! Each vCPU slot has a run queue, a lock and a [`SlotState`] other vCPUs
//! read. EL1 on one slot may queue a woken thread on ANOTHER slot's run queue
//! only under that slot's lock and only while that slot is in the guest
//! (not [`SlotState::Host`]); the executor sets `Host` under the same lock
//! before it drains the slot at an exit, so nothing is ever queued on a slot
//! nobody will run. Lock order: a futex bucket lock, then one slot lock;
//! never two slot locks at once.
//!
//! A record EL1 allocated for the thread the host LOADED on a slot (the
//! slot's `host_record`) is that slot's *home* record: the host still
//! believes the thread runs there, so it may run on that slot only, and the
//! slot switching it back in simply frees it. When the executor settles the
//! thread into a host zone wait at an exit, the record stops being homed and
//! may run on any slot of its address space that its affinity allows.
//!
//! A slot with nothing runnable idles in EL1 ([`SlotState::IdleSpin`], then
//! [`SlotState::IdleWfi`] after a short spin); a waker that queues a thread
//! on a slot that is running a thread or waiting in WFI sends it a
//! reschedule SGI to the [`ZoneSlot::sgi_target`] the slot published.
//! Timed waits of a slot's loaded thread end on that slot's virtual timer,
//! which also bounds how long a queued thread waits behind a running one
//! ([`PREEMPT_SLICE_NS`]).
//!
//! # EL1 as the scheduler (EL1 plan 1d)
//!
//! A slot's run queue is a FIFO linked through the records, with no capacity
//! but the records themselves. It holds two kinds of runnable thread:
//!
//! - threads ready to run at EL0 (woken, timed out, preempted), whose
//!   context is in the record, and
//! - threads runnable on the host's side ([`Handback::Service`]): a completed
//!   host wait, a first run, a control action. The host queues them
//!   ([`ZoneTables::place_from_host`]); EL1 orders them with the rest but
//!   never runs one at EL0: when one reaches the head of a switch, the vCPU
//!   leaves for its executor, which loads the thread and serves it.
//!
//! An idle vCPU takes a queued thread it may run from another slot
//! ([`ZoneTables::steal`], never a home record), so a queue whose vCPU is
//! stopped at a long host exit does not strand its threads. The host cannot
//! send an SGI: a placement that needs one sets the slot's reschedule flag
//! and forces the vCPU out, and its run loop raises the SGI
//! ([`ZoneTables::take_resched`]).

#![no_std]

extern crate alloc;

#[cfg(any(test, not(target_os = "none")))]
extern crate std;

/// Shared deadline-index publication protocol, authenticated by the image ABI.
pub const TIMER_INDEX_PROTOCOL: u64 = 2;
/// Reschedule through the carrier when no architectural SGI route exists.
pub const HOST_RESCHEDULE_TARGET: u64 = 1 << 63;
pub mod affinity;
pub mod affinity_source;
pub use affinity_source::AffinitySource;
pub mod process;
pub mod process_alarm;
pub use carrick_guest_arch::host_shared_abi;
pub use carrick_guest_arch::{CounterTick, NativeReturnWord};
pub mod lock_order;
mod timer_index;

mod aarch64_context;
pub mod completion_queue;
pub mod cpu_time;
pub mod idle;
pub use idle::{IdleLeave, IdlePass, IdleStop, IdleVenue, idle_pass};
pub mod object_wait;
pub mod occupancy;
pub mod refusal;
pub mod seat;
pub mod spaces;
mod x86_context;
pub use aarch64_context::{AARCH64_ROOT_ADDRESS_MASK, Aarch64EntryContext, Aarch64ParkedContext};
pub use carrick_guest_arch::{GuestIsa, SavedSyscallPc};
pub use cpu_time::CpuTickPair;
pub use process::{
    Aarch64ThreadPointerRegister, ProcessContext, ThreadContext, ThreadPointerRegister,
    X86ThreadPointerRegister,
};
pub use x86_context::{
    ParkedContextWords, X86_XSAVE_BYTES, X86ParkedGpr, signal_return_flags, valid_user_return_words,
};

/// Syscall registers normalized by the ISA-specific saved-context accessor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SavedSyscallRegisters {
    pub isa: carrick_guest_arch::GuestIsa,
    pub number: u64,
    pub args: [u64; 6],
    pub sp: u64,
    pub pc: u64,
    pub lr: Option<u64>,
}

/// Contention encountered while reading a parked record's saved registers.
/// Contention is transient ("not now"), never an absent thread or errno.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParkedSnapshotBusy;

/// Point-in-time observation of one zone record's syscall/execution state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneSyscallObservation {
    /// Record is `Claim::Parked` and its saved syscall registers were copied
    /// under the owning wait queue's lock.
    Parked(SavedSyscallRegisters),
    /// Record is `Claim::Parked`, but carries no futex or object wait queue
    /// whose lock authenticates a race-free register copy.
    ParkedUnavailable,
    /// Record is queued, held, or running in the zone.
    Running,
    /// Record is currently owned by the host (`Claim::Host` / `FirstEntryHost`).
    HostOwned { serial: u64 },
    /// No live zone record matched the requested identity.
    NotFound,
}

/// Actual result of the compare that admitted the wait. The original address
/// survives a requeue, which may replace the linked wait key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FutexEnrollment {
    pub address: carrick_guest_arch::UserVa,
    pub expected: u32,
    pub observed: u32,
    pub frame: Option<carrick_guest_arch::UserWordFrame>,
}

#[repr(C)]
struct FutexEnrollmentWords {
    address: AtomicU64,
    compared: AtomicU64,
    frame_id: AtomicU64,
    generation: AtomicU64,
}

impl FutexEnrollmentWords {
    // These words are written before linking the entry and copied only under
    // its current bucket lock. Futex addresses are 4-byte aligned. The low
    // bits encode sample presence and provenance source, respectively.
    fn store(&self, enrollment: Option<FutexEnrollment>) {
        let Some(enrollment) = enrollment else {
            self.address.store(0, Ordering::Relaxed);
            return;
        };
        let frame = enrollment.frame;
        self.compared.store(
            (u64::from(enrollment.expected) << 32) | u64::from(enrollment.observed),
            Ordering::Relaxed,
        );
        self.frame_id
            .store(frame.map_or(0, |frame| frame.id.get()), Ordering::Relaxed);
        self.generation.store(
            frame.map_or(0, |frame| frame.generation.get()),
            Ordering::Relaxed,
        );
        let source = frame.is_some_and(|frame| {
            frame.source == carrick_guest_arch::UserWordFrameSource::RetainedCopy
        });
        self.address.store(
            enrollment.address.raw() | 1 | (u64::from(source) << 1),
            Ordering::Relaxed,
        );
    }

    fn load(&self) -> Option<FutexEnrollment> {
        let address = self.address.load(Ordering::Relaxed);
        if address & 1 == 0 {
            return None;
        }
        let compared = self.compared.load(Ordering::Relaxed);
        use carrick_guest_arch::{UserWordFrame, UserWordFrameSource};
        let frame_id = core::num::NonZeroU64::new(self.frame_id.load(Ordering::Relaxed));
        let generation = core::num::NonZeroU64::new(self.generation.load(Ordering::Relaxed));
        Some(FutexEnrollment {
            address: carrick_guest_arch::UserVa::new(address & !3),
            expected: (compared >> 32) as u32,
            observed: compared as u32,
            frame: frame_id
                .zip(generation)
                .map(|(id, generation)| UserWordFrame {
                    id,
                    generation,
                    source: if address & 2 == 0 {
                        UserWordFrameSource::CommittedGrant
                    } else {
                        UserWordFrameSource::RetainedCopy
                    },
                }),
        })
    }
}

/// Read-only evidence from the first linked futex entry and its record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParkedFutexSnapshot {
    pub sequence: u32,
    pub mm: u64,
    pub scheduler_address: u64,
    pub bitset: u32,
    pub deadline_ticks: Option<u64>,
    pub enrollment: Option<FutexEnrollment>,
    pub registers: SavedSyscallRegisters,
}

pub trait CensusContext {
    fn syscall_registers(&self) -> SavedSyscallRegisters;
}

impl CensusContext for ThreadCtx {
    fn syscall_registers(&self) -> SavedSyscallRegisters {
        SavedSyscallRegisters {
            isa: carrick_guest_arch::GuestIsa::Aarch64,
            number: self.x[8],
            args: [
                self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5],
            ],
            sp: self.sp_el0,
            pc: self.pc,
            lr: Some(self.x[30]),
        }
    }
}

impl CensusContext for Aarch64ParkedContext {
    fn syscall_registers(&self) -> SavedSyscallRegisters {
        self.native.syscall_registers()
    }
}

pub use occupancy::{
    AddressSpaceKey, EXECUTION_SLOTS, ExecutionSlot, HOST_EXECUTION_SLOTS, KeptAuthority,
    KeptGrant, Occupancy, SlotBusy, SwitchInRoot, switch_in_root,
};
pub use spaces::{
    ADDRESS_SPACES, AddressSpaces, EDITOR_HOLDER_BITS, EDITOR_HOLDER_SHIFT,
    EDITOR_WORD_LAYOUT_HASH, EDITOR_WORD_LAYOUT_VERSION, EditorHolder, EditorRefusalKind,
    ExcludedEditor, FORK_INTENT_RECORD_BITS, FORK_INTENT_RECORD_SHIFT, FORK_INTENT_SERIAL_BITS,
    FORK_INTENT_SERIAL_SHIFT, ForkIntent, ForkIntentClaim, ForkIntentSlot, GATE_CLOSED,
    InitialRootBinding, IntendingEditRefusal, IntentSerial, JournalFull,
    SPACE_ENTRY_ACTIVE_EDITOR_OFFSET, SpaceEditor, SpaceGrant, SpaceIndex, VMA_JOURNAL_ENTRIES,
    VmaEdit,
};

/// What [`ZoneTables::release_space`] took off a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VacatedSpace {
    /// No address space was installed there.
    Nothing,
    /// An open space: it may be installed again.
    Open,
    /// A space that is never installed again: its gate is closed, or its
    /// entry is already retired. Custody retained until its last slot left
    /// (a retired fork child's quarantined tables) may now be reclaimed.
    Retiring,
}

use core::cell::UnsafeCell;
#[cfg(not(all(test, feature = "loom")))]
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
#[cfg(all(test, feature = "loom"))]
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

/// Parked-thread records (index 0 is reserved as "none").
#[cfg(not(all(test, feature = "loom")))]
pub const ZONE_RECORDS: usize = 4096;
#[cfg(all(test, feature = "loom"))]
pub const ZONE_RECORDS: usize = 2;
/// Futex wait-queue entries (index 0 is reserved as "none"). A plain wait
/// uses one; a `futex_waitv` uses one per futex.
#[cfg(not(all(test, feature = "loom")))]
pub const ZONE_ENTRIES: usize = 8192;
#[cfg(all(test, feature = "loom"))]
pub const ZONE_ENTRIES: usize = 2;
/// Futex hash buckets.
#[cfg(not(all(test, feature = "loom")))]
pub const ZONE_BUCKETS: usize = 1024;
#[cfg(all(test, feature = "loom"))]
pub const ZONE_BUCKETS: usize = 2;
/// vCPU slots (one per syscall-mailbox slot).
#[cfg(not(all(test, feature = "loom")))]
pub const ZONE_SLOTS: usize = 256;
/// Two under loom: a migrating slot and an idle scan on another (#3053).
#[cfg(all(test, feature = "loom"))]
pub const ZONE_SLOTS: usize = 2;
/// Words of a per-slot bitmap.
pub const ZONE_SLOT_WORDS: usize = ZONE_SLOTS.div_ceil(64);

/// How long a thread queued behind a running one waits before the virtual
/// timer preempts the running thread (the bound the 1b run-queue guard gave
/// a queued thread, now enforced in the guest).
pub const PREEMPT_SLICE_NS: u64 = 2_000_000;

/// How long an idle vCPU polls its run queue before it parks in WFI. Waking
/// a vCPU parked in WFI costs several microseconds of host thread wakeup,
/// so a vCPU whose next thread is imminent (a handoff partner) keeps running.
pub const IDLE_SPIN_NS: u64 = 20_000;

const NIL: u32 = 0;

/// The slot's current record has an unresolved consumed wake.
const SWITCHED_WAKE: u32 = 1 << 31;
const _: () = assert!(ZONE_RECORDS <= SWITCHED_WAKE as usize);

/// A record index in `1..ZONE_RECORDS`.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::core::cmp::Ord,
    ::core::cmp::PartialOrd,
    ::core::hash::Hash,
)]
#[repr(transparent)]
pub struct RecordId(u32);

impl RecordId {
    /// Filler for result arrays; never read before the callee writes it.
    pub const PLACEHOLDER: Self = Self(1);

    /// A record id from its raw index; `None` for 0 or out of range.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        if raw == 0 || raw as usize >= ZONE_RECORDS {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    const fn index(self) -> usize {
        self.0 as usize
    }
}

pub use carrick_guest_arch::SlotId;

/// A vCPU slot's run state, as the other vCPUs see it.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(u32)]
pub enum SlotState {
    /// Stopped at a host exit, or never entered: its executor owns the slot
    /// and nothing may be queued on it.
    Host = 0,
    /// In the guest, running a thread.
    Running = 1,
    /// In the guest with nothing to run, polling its run queue.
    IdleSpin = 2,
    /// In the guest with nothing to run, parked in WFI: a waker must send it
    /// an SGI.
    IdleWfi = 3,
}

impl SlotState {
    const fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::Running,
            2 => Self::IdleSpin,
            3 => Self::IdleWfi,
            _ => Self::Host,
        }
    }

    /// In the guest (queueing on it is allowed).
    pub const fn in_guest(self) -> bool {
        !matches!(self, Self::Host)
    }

    pub const fn is_idle(self) -> bool {
        matches!(self, Self::IdleSpin | Self::IdleWfi)
    }
}

/// The single ownership word for a scheduler record.
///
/// `Free` is allocatable; `Parked`, `Queued`, and `OnCpu*` belong to EL1;
/// `Transferring` belongs to the producer named by its typed `HostTransfer`;
/// `Host` is published host custody; `FirstEntryHost` additionally carries
/// the exact birth incarnation; `Placing*` belongs to exactly one typed
/// first-entry placement token; `Activating` belongs to one executor token;
/// and `Retiring` belongs to the activation token completing destruction.
/// Every ownership change is an exact compare-exchange on this word.
/// Producers may perform FirstEntryHost -> Placing -> Queued/FirstEntryHost,
/// executors may perform FirstEntryHost -> Activating -> Retiring/FirstEntryHost,
/// and only the retiring owner may
/// perform Retiring -> Free. Host claimants defer while a transfer,
/// activation, or retirement owner exists.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum Claim {
    /// The record is not in use.
    Free,
    /// On futex wait queue(s), claimable by one CAS. `seq` names this park.
    Parked { seq: u32 },
    /// Claimed by EL1 on `slot` and waiting on its run queue.
    Queued { slot: SlotId, seq: u32 },
    /// Running on `slot` (EL1 switched it in); the record's context is stale.
    OnCpu { slot: SlotId, seq: u32 },
    /// Still running, but a host request has atomically closed park admission.
    OnCpuRequested { slot: SlotId, seq: u32 },
    /// An exclusive producer is finishing a host handback. Cancellation
    /// delegates retirement to that producer; this is never readiness.
    Transferring {
        seq: u32,
        cancelled: bool,
        host_requested: bool,
    },
    /// Owned by the host; the context is frozen until the thread is loaded.
    Host { seq: u32 },
    /// Native runnable custody waiting for an allowed driven slot.
    Held { seq: u32 },
    /// A producer is routing a first entry; a claimant may record a request.
    Placing {
        incarnation: u64,
        host_requested: bool,
    },
    /// Exclusive first-entry placement or executor activation custody.
    Activating { incarnation: u64 },
    /// Terminal activation custody; no publication is permitted.
    Retiring { incarnation: u64 },
    /// Frozen unadopted birth; the acquisition CAS authenticates its epoch.
    FirstEntryHost { incarnation: u64 },
}

/// The first execution generation of a freshly published execution; equal to
/// `carrick_core_abi::SnapshotGeneration::INITIAL` (asserted in
/// `carrick-core`, which sees both crates).
pub const FIRST_EXECUTION_GENERATION: u64 = 1;

const STATE_FREE: u64 = 0;
const STATE_PARKED: u64 = 1;
const STATE_QUEUED: u64 = 2;
const STATE_ONCPU: u64 = 3;
const STATE_HOST: u64 = 4;
const STATE_TRANSFERRING: u64 = 5;
const STATE_TRANSFER_CANCELLED: u64 = 6;
const STATE_TRANSFER_REQUESTED: u64 = 7;
const STATE_ONCPU_REQUESTED: u64 = 8;
const STATE_PLACING: u64 = 9;
const STATE_PLACING_REQUESTED: u64 = 10;
const STATE_ACTIVATING: u64 = 11;
const STATE_RETIRING: u64 = 12;
const STATE_FIRST_ENTRY_HOST: u64 = 13;
const STATE_HELD: u64 = 14;

/// First-entry words carry their entire 60-bit incarnation above a 4-bit tag.
pub const CLAIM_WORD_PROTOCOL: u64 = 2;

impl Claim {
    pub const fn encode(self) -> u64 {
        match self {
            Self::Free => STATE_FREE,
            Self::Parked { seq } => STATE_PARKED | ((seq as u64) << 16),
            Self::Queued { slot, seq } => {
                STATE_QUEUED | ((slot.raw() as u64) << 8) | ((seq as u64) << 16)
            }
            Self::OnCpu { slot, seq } => {
                STATE_ONCPU | ((slot.raw() as u64) << 8) | ((seq as u64) << 16)
            }
            Self::OnCpuRequested { slot, seq } => {
                STATE_ONCPU_REQUESTED | ((slot.raw() as u64) << 8) | ((seq as u64) << 16)
            }
            Self::Held { seq } => STATE_HELD | ((seq as u64) << 16),
            Self::Host { seq } => STATE_HOST | ((seq as u64) << 16),
            Self::Placing {
                incarnation,
                host_requested,
            } => {
                (if host_requested {
                    STATE_PLACING_REQUESTED
                } else {
                    STATE_PLACING
                }) | (incarnation << 4)
            }
            Self::Activating { incarnation } => STATE_ACTIVATING | (incarnation << 4),
            Self::Retiring { incarnation } => STATE_RETIRING | (incarnation << 4),
            Self::FirstEntryHost { incarnation } => STATE_FIRST_ENTRY_HOST | (incarnation << 4),
            Self::Transferring {
                seq,
                cancelled,
                host_requested,
            } => {
                (if cancelled {
                    STATE_TRANSFER_CANCELLED
                } else if host_requested {
                    STATE_TRANSFER_REQUESTED
                } else {
                    STATE_TRANSFERRING
                }) | ((seq as u64) << 16)
            }
        }
    }

    pub const fn decode(word: u64) -> Self {
        // First-entry states use the full remaining word for identity;
        // ordinary parked/queued records retain their slot/sequence encoding.
        let incarnation = word >> 4;
        match word & 0xf {
            STATE_PLACING => {
                return Self::Placing {
                    incarnation,
                    host_requested: false,
                };
            }
            STATE_PLACING_REQUESTED => {
                return Self::Placing {
                    incarnation,
                    host_requested: true,
                };
            }
            STATE_ACTIVATING => return Self::Activating { incarnation },
            STATE_RETIRING => return Self::Retiring { incarnation },
            STATE_FIRST_ENTRY_HOST => return Self::FirstEntryHost { incarnation },
            _ => {}
        }
        let seq = (word >> 16) as u32;
        let slot = SlotId::new(((word >> 8) & 0xff) as u8);
        match word & 0xff {
            STATE_PARKED => Self::Parked { seq },
            STATE_QUEUED => Self::Queued { slot, seq },
            STATE_ONCPU => Self::OnCpu { slot, seq },
            STATE_ONCPU_REQUESTED => Self::OnCpuRequested { slot, seq },
            STATE_HOST => Self::Host { seq },
            STATE_HELD => Self::Held { seq },
            STATE_TRANSFERRING => Self::Transferring {
                seq,
                cancelled: false,
                host_requested: false,
            },
            STATE_TRANSFER_REQUESTED => Self::Transferring {
                seq,
                cancelled: false,
                host_requested: true,
            },
            STATE_TRANSFER_CANCELLED => Self::Transferring {
                seq,
                cancelled: true,
                host_requested: false,
            },
            _ => Self::Free,
        }
    }

    /// A producer's fresh exclusive transfer of park `seq`, with no request.
    pub const fn transfer(seq: u32) -> Self {
        Self::Transferring {
            seq,
            cancelled: false,
            host_requested: false,
        }
    }

    /// The park this claim belongs to (0 for Free and incarnation-owned births).
    pub const fn seq(self) -> u32 {
        match self {
            Self::Free => 0,
            Self::Parked { seq }
            | Self::Queued { seq, .. }
            | Self::OnCpu { seq, .. }
            | Self::OnCpuRequested { seq, .. }
            | Self::Host { seq }
            | Self::Held { seq }
            | Self::Transferring { seq, .. } => seq,
            Self::FirstEntryHost { .. }
            | Self::Placing { .. }
            | Self::Activating { .. }
            | Self::Retiring { .. } => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FirstEntryOperation {
    AdmitPlacement,
    MintActivation,
    Release,
    Retire,
    FinishRetire,
}

const fn first_entry_transition(claim: Claim, operation: FirstEntryOperation) -> Option<Claim> {
    match (claim, operation) {
        (Claim::FirstEntryHost { incarnation }, FirstEntryOperation::AdmitPlacement) => {
            Some(Claim::Placing {
                incarnation,
                host_requested: false,
            })
        }
        (Claim::FirstEntryHost { incarnation }, FirstEntryOperation::MintActivation) => {
            Some(Claim::Activating { incarnation })
        }
        (
            Claim::Placing { incarnation, .. } | Claim::Activating { incarnation },
            FirstEntryOperation::Release,
        ) => Some(Claim::FirstEntryHost { incarnation }),
        (Claim::Activating { incarnation }, FirstEntryOperation::Retire) => {
            Some(Claim::Retiring { incarnation })
        }
        (Claim::Retiring { .. }, FirstEntryOperation::FinishRetire) => Some(Claim::Free),
        _ => None,
    }
}

/// Why the host owns a record, set with the transition to [`Claim::Host`].
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(u32)]
pub enum Handback {
    /// Woken by a futex wake: apply [`ZoneRecord::result`] as the syscall's
    /// return value.
    Woken = 1,
    /// It ran in-guest after its wait and was stopped at an exit; its context
    /// is its current state, with nothing to apply.
    Resumed = 2,
    /// Its wait's deadline passed while it was parked.
    Timeout = 3,
    /// A signal interrupts its wait.
    Signal = 4,
    /// The host needs it runnable for a control action (exit or exec drain).
    Control = 5,
    /// Its host continuation was cancelled; the thread will not run again.
    Cancelled = 6,
    /// Runnable on the host's side (EL1 plan 1d): its registers are not in
    /// the record, and resuming it needs host service (a completed host wait,
    /// a first run, a control action). EL1 schedules it like any queued
    /// thread but never runs it at EL0: switching to it makes the vCPU leave
    /// for its executor, which loads the thread and serves it there.
    Service = 7,
    /// The kernel published a group stop while this operation was blocked.
    /// This is an owned handback reason, not a second job-control state.
    GroupStop = 8,
}

impl Handback {
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Woken),
            2 => Some(Self::Resumed),
            3 => Some(Self::Timeout),
            4 => Some(Self::Signal),
            5 => Some(Self::Control),
            6 => Some(Self::Cancelled),
            7 => Some(Self::Service),
            8 => Some(Self::GroupStop),
            _ => None,
        }
    }
}

/// A guest thread's EL0 register context while it is parked in the zone:
/// what an in-guest switch saves and restores. FP/SIMD state is 16-byte
/// aligned for `stp q`/`ldp q` (`v` at offset 304, FPSR and FPCR after it).
#[repr(C, align(16))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::zerocopy::FromZeros,
)]
pub struct ThreadCtx {
    /// X0..X30.
    pub x: [u64; 31],
    /// The EL0 resume PC (for a thread parked in a syscall, the instruction
    /// after its `svc`).
    pub pc: u64,
    /// The EL0 PSTATE paired with `pc`.
    pub pstate: u64,
    pub sp_el0: u64,
    pub tpidr_el0: u64,
    pub tpidrro_el0: u64,
    pub contextidr_el1: u64,
    _pad: u64,
    /// V0..V31.
    pub v: [u128; 32],
    /// Written by the EL1 FP/SIMD routine right after `v`: FPSR, then FPCR.
    pub fpsr: u64,
    pub fpcr: u64,
}
const _: () = {
    assert!(core::mem::offset_of!(ThreadCtx, x) == 0);
    assert!(core::mem::offset_of!(ThreadCtx, pc) == 248);
    assert!(core::mem::offset_of!(ThreadCtx, pstate) == 256);
    assert!(core::mem::offset_of!(ThreadCtx, sp_el0) == 264);
    assert!(core::mem::offset_of!(ThreadCtx, tpidr_el0) == 272);
    assert!(core::mem::offset_of!(ThreadCtx, tpidrro_el0) == 280);
    assert!(core::mem::offset_of!(ThreadCtx, contextidr_el1) == 288);
    assert!(core::mem::offset_of!(ThreadCtx, _pad) == 296);
    assert!(core::mem::offset_of!(ThreadCtx, v) == 304);
    assert!(core::mem::offset_of!(ThreadCtx, fpsr) == 816);
    assert!(core::mem::offset_of!(ThreadCtx, fpcr) == 824);
    assert!(core::mem::size_of::<ThreadCtx>() == 832);
    assert!(core::mem::align_of::<ThreadCtx>() == 16);
};

/// Byte offset of [`ThreadCtx::v`] (the FP/SIMD save area).
pub const THREAD_CTX_V_OFFSET: usize = core::mem::offset_of!(ThreadCtx, v);
/// Byte offset of [`ThreadCtx::fpsr`] (FPCR follows it).
pub const THREAD_CTX_FPSR_OFFSET: usize = core::mem::offset_of!(ThreadCtx, fpsr);
const _: () = assert!(THREAD_CTX_V_OFFSET.is_multiple_of(16));
const _: () = assert!(THREAD_CTX_FPSR_OFFSET + 8 == core::mem::offset_of!(ThreadCtx, fpcr));

impl ThreadCtx {
    pub const ZERO: Self = Self {
        x: [0; 31],
        pc: 0,
        pstate: 0,
        sp_el0: 0,
        tpidr_el0: 0,
        tpidrro_el0: 0,
        contextidr_el1: 0,
        _pad: 0,
        v: [0; 32],
        fpsr: 0,
        fpcr: 0,
    };
}

impl ThreadContext for ThreadCtx {
    fn thread_pointer(&self, register: ThreadPointerRegister) -> u64 {
        match register {
            ThreadPointerRegister::Aarch64(Aarch64ThreadPointerRegister::TpidrEl0) => {
                self.tpidr_el0
            }
            ThreadPointerRegister::Aarch64(Aarch64ThreadPointerRegister::X18) => self.x[18],
            _ => 0,
        }
    }

    fn set_thread_pointer(&mut self, register: ThreadPointerRegister, value: u64) {
        match register {
            ThreadPointerRegister::Aarch64(Aarch64ThreadPointerRegister::TpidrEl0) => {
                self.tpidr_el0 = value;
            }
            ThreadPointerRegister::Aarch64(Aarch64ThreadPointerRegister::X18) => {
                self.x[18] = value;
            }
            _ => {}
        }
    }
}

/// Outcome of [`ZoneTables::read_parked_context`]: a thread's EL1 save area
/// is data no host code owns while `Claim::Parked` (see the crate docs), so a
/// post-mortem reader that is not the claim protocol's next owner must be
/// explicit about which of the three things it found.
///
/// This is a cold, rare post-mortem path (crash capture), never a per-switch
/// hot one: boxing `Found` would add an allocation this `no_std` crate's
/// guest side cannot make on every call solely to shrink the two empty
/// variants, for a type read at most once per thread per crash generation.
#[allow(clippy::large_enum_variant)]
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub enum ParkedContextRead<C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    /// No record matching that exact thread identity is `Parked` right now:
    /// it is running (`Queued`/`OnCpu`), host-owned, or its record is gone.
    /// The caller's own safe-point protocol owns the answer instead.
    NotParked,
    /// The save area, read and re-validated unchanged across the read.
    Found(C),
    /// A record matched the identity when the scan reached it, but its
    /// identity or claim had changed by the time the read completed: the
    /// bytes just read cannot be trusted to belong to that thread. Never
    /// silently attribute them; report the gap instead.
    Unauthenticated,
}

#[derive(Debug, PartialEq, Eq)]
struct AuthenticatedNativeOwner {
    record: RecordRef,
    tid: u64,
    serial: u64,
    mm: u64,
    generation: u64,
    control_slot: u64,
}

/// Authenticated proof that a retained [`RecordRef`] names a live,
/// native-owned [`ZoneRecord`] whose incarnation, `tid`, `serial`, `mm`,
/// execution `generation`, and `control_slot` all match the caller's stopped
/// task binding.
///
/// Constructed only by [`ZoneRecord::authenticate_live_native_owner`].
///
/// ```compile_fail,E0603
/// use carrick_sched_core::{LiveRecordIncarnation, RecordRef};
/// let _forged = LiveRecordIncarnation(RecordRef::PLACEHOLDER);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct LiveRecordIncarnation(AuthenticatedNativeOwner);

impl LiveRecordIncarnation {
    /// The authenticated scheduler record reference.
    pub const fn record(&self) -> RecordRef {
        self.0.record
    }

    /// The authenticated Linux tid (`El1TaskId`).
    pub const fn tid(&self) -> u64 {
        self.0.tid
    }

    /// The authenticated host thread serial.
    pub const fn serial(&self) -> u64 {
        self.0.serial
    }

    /// The authenticated address-space id.
    pub const fn mm(&self) -> u64 {
        self.0.mm
    }

    /// The authenticated execution generation.
    pub const fn generation(&self) -> u64 {
        self.0.generation
    }

    /// The authenticated retained control-slot address.
    pub const fn control_slot(&self) -> u64 {
        self.0.control_slot
    }
}

/// The identity a parked thread carries so the host can find its kernel
/// thread and EL1 can publish it as the running task after a switch.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ThreadIdentity {
    /// The `El1TaskId` word (zero-extended Linux tid).
    pub tid: u64,
    /// The host's thread serial (with `tid`, the exact kernel thread).
    pub serial: u64,
    /// The zone key: the process's address-space id. Threads switch only
    /// among records of the same `mm`.
    pub mm: u64,
    /// The thread's file table (EL1's file zone reads it).
    pub file_table: u64,
    /// The host task generation published with the thread.
    pub generation: u64,
    /// Fixture fallback when no live source is bound (zero means any CPU).
    /// Production placement reads `affinity_source` directly.
    pub affinity: u64,
    /// Live authority retained until this identity's scheduler record retires.
    pub affinity_source: AffinitySource,
    /// Carrier-retained EL1 lifecycle binding, restored with thread identity.
    pub lifecycle_page: u64,
    pub control_slot: u64,
}

/// A deferred request belongs to one non-wrapping record incarnation.
/// Old publishers may finish after reuse, but cannot set or erase a newer
/// incarnation's request. Only the record owner clears a request.
#[repr(transparent)]
struct IncarnationRequest(AtomicU64);

impl IncarnationRequest {
    fn publish(&self, incarnation: u64) {
        self.0.fetch_max(incarnation, Ordering::SeqCst);
    }

    fn is_for(&self, incarnation: u64) -> bool {
        incarnation != 0 && self.0.load(Ordering::SeqCst) == incarnation
    }

    fn clear(&self) {
        self.0.store(0, Ordering::SeqCst);
    }

    fn clear_if(&self, incarnation: u64) -> bool {
        incarnation != 0
            && self
                .0
                .compare_exchange(incarnation, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
    }
}

/// A host request carries its reason in the same incarnation-tagged word.
/// Group-stop intent survives control nudges and delayed EL1 handback; a
/// completed operation has no token and therefore ignores this request.
#[repr(transparent)]
struct HostRequest(AtomicU64);
impl HostRequest {
    fn publish(&self, incarnation: u64, kind: Handback) {
        self.0
            .fetch_max((incarnation << 4) | kind as u64, Ordering::SeqCst);
    }
    fn kind(&self, incarnation: u64) -> Option<Handback> {
        let word = self.0.load(Ordering::SeqCst);
        if incarnation != 0 && word >> 4 == incarnation {
            Handback::from_raw((word & 15) as u32)
        } else {
            None
        }
    }
    fn is_for(&self, incarnation: u64) -> bool {
        self.kind(incarnation).is_some()
    }
    fn take(&self, incarnation: u64) -> Option<Handback> {
        let word = self.0.load(Ordering::SeqCst);
        if incarnation == 0 || word >> 4 != incarnation {
            return None;
        }
        self.0
            .compare_exchange(word, 0, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .and_then(|word| Handback::from_raw((word & 15) as u32))
    }
    fn clear(&self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

/// Incarnation-tagged host request encoding; included in the shared ABI hash.
pub const HOST_REQUEST_PROTOCOL: u64 = 2;

mod record {
    use super::{
        AtomicU32, AtomicU64, Handback, HostRequest, IncarnationRequest, Ordering, ThreadCtx,
        UnsafeCell, WakeLink, object_wait,
    };

    /// Outcome of writing a record's owner wake state (`handback`, `result`,
    /// or `deadline`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum OwnerWake {
        /// The write committed to the owner's wake-state field(s).
        Written,
        /// `SERVICE_PARK` is set on the record: the owner's wake state was
        /// left untouched (only [`Handback::Cancelled`] may overwrite under
        /// `SERVICE_PARK`).
        ServiceParked,
    }

    /// One parked thread. See the crate docs for the ownership protocol.
    ///
    /// The owner wake-state fields (`result`, `handback`, `deadline`) are
    /// private to this module so every mutation passes through
    /// `ZoneRecord::store_owner_wake` or `ZoneRecord::set_owner_deadline`
    /// (enforcing the `SERVICE_PARK` owner-untouched invariant in the type).
    ///
    /// The public record view cannot publish an owner wake directly:
    ///
    /// ```compile_fail,E0624
    /// use carrick_sched_core::{Handback, RecordId, ZoneTables};
    /// fn external_owner_write(tables: &ZoneTables, id: RecordId) {
    ///     let _ = tables.record(id).store_owner_wake(Handback::Signal, None);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0624
    /// use carrick_sched_core::{RecordId, ZoneTables};
    /// fn external_deadline_write(tables: &ZoneTables, id: RecordId) {
    ///     let _ = tables.record(id).set_owner_deadline(0xe319_5b70_8c42_d6af);
    /// }
    /// ```
    #[repr(C, align(64))]
    pub struct ZoneRecord<C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
        pub(super) claim: AtomicU64,
        /// Bumped on every allocation; with the index it names one use.
        pub(super) incarnation: AtomicU64,
        pub(super) tid: AtomicU64,
        pub(super) serial: AtomicU64,
        pub(super) mm: AtomicU64,
        pub(super) file_table: AtomicU64,
        pub(super) generation: AtomicU64,
        pub(super) lifecycle_page: AtomicU64,
        pub(super) control_slot: AtomicU64,
        /// The syscall return value to apply when woken (0, or a waitv index).
        result: AtomicU64,
        handback: AtomicU32,
        /// First queue entry of the current park (entries chain via `sibling`).
        pub(super) first_entry: AtomicU32,
        pub(super) entry_count: AtomicU32,
        /// The last park's sequence number (the next park uses +1).
        pub(super) last_seq: AtomicU32,
        /// The host retired the thread while EL1 held its record: whoever next
        /// owns the record discards it instead of running or handing it back.
        pub(super) cancelled: IncarnationRequest,
        /// `slot + 1` while this is that slot's home record (the host-loaded
        /// thread's own record): it may run on that slot only. 0: not homed.
        pub(super) home: AtomicU32,
        /// `slot + 1` of the slot it last ran on (0: never ran in-guest).
        pub(super) last_slot: AtomicU32,
        /// The next record on the run queue it is queued on (0: the tail).
        /// Written only under that slot's run-queue lock.
        pub(super) next: AtomicU32,
        /// The native process owner, rather than a host scheduler thread, owns
        /// this record's next execution. It may enter EL0 from an idle vCPU.
        pub(super) native_owned: AtomicU32,
        /// The host wants the thread back (a signal, an exit or exec drain)
        /// while EL1 held its record: the slot's executor hands it back at its
        /// next exit ([`crate::ZoneTables::take_host_wanted`]) instead of leaving it
        /// queued.
        pub(super) host_wanted: HostRequest,
        /// CNTVCT deadline of the current park (0: untimed).
        deadline: AtomicU64,
        /// Host authority address when bound; otherwise the fixture mask.
        pub(super) affinity: AtomicU64,
        pub(super) object: object_wait::ObjectRecord,
        pub(super) affinity_source: AtomicU64,
        pub(super) ctx: UnsafeCell<C>,
        /// The futex wake holding this record's `Transferring` custody chains it
        /// here, between collection and delivery ([`WakeLink`]).
        pub(super) wake: WakeLink,
        /// Incarnation-tagged host continuation marker, published only when a
        /// [`crate::HostZonePark`] proof is minted for `ZoneWait::new` and cleared on
        /// consume or drop (§2.1 rule 1). Placed in trailing padding after
        /// `wake` (offset 1048) to keep `ZoneRecord` at 1088 bytes.
        pub(super) host_continuation: IncarnationRequest,
    }

    #[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
    impl<C: Copy + Send + Sync + zerocopy::FromZeros>
        carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ZoneRecord<C>
    {
        fn describe_host_shared_abi<
            S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
        >(
            base_offset: u64,
            sink: &mut S,
        ) {
            let _exhaustive = |value: &Self| {
                let Self {
                    claim: _,
                    incarnation: _,
                    tid: _,
                    serial: _,
                    mm: _,
                    file_table: _,
                    generation: _,
                    lifecycle_page: _,
                    control_slot: _,
                    result: _,
                    handback: _,
                    first_entry: _,
                    entry_count: _,
                    last_seq: _,
                    cancelled: _,
                    home: _,
                    last_slot: _,
                    next: _,
                    native_owned: _,
                    host_wanted: _,
                    deadline: _,
                    affinity: _,
                    object: _,
                    affinity_source: _,
                    wake: _,
                    ctx: _,
                    host_continuation: _,
                } = value;
            };
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.claim,
                base_offset + ::core::mem::offset_of!(Self, claim) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.incarnation,
                base_offset + ::core::mem::offset_of!(Self, incarnation) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.tid,
                base_offset + ::core::mem::offset_of!(Self, tid) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.serial,
                base_offset + ::core::mem::offset_of!(Self, serial) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.mm,
                base_offset + ::core::mem::offset_of!(Self, mm) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.file_table,
                base_offset + ::core::mem::offset_of!(Self, file_table) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.generation,
                base_offset + ::core::mem::offset_of!(Self, generation) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.lifecycle_page,
                base_offset + ::core::mem::offset_of!(Self, lifecycle_page) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.control_slot,
                base_offset + ::core::mem::offset_of!(Self, control_slot) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.result,
                base_offset + ::core::mem::offset_of!(Self, result) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.handback,
                base_offset + ::core::mem::offset_of!(Self, handback) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.first_entry,
                base_offset + ::core::mem::offset_of!(Self, first_entry) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.entry_count,
                base_offset + ::core::mem::offset_of!(Self, entry_count) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.last_seq,
                base_offset + ::core::mem::offset_of!(Self, last_seq) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.cancelled,
                base_offset + ::core::mem::offset_of!(Self, cancelled) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.home,
                base_offset + ::core::mem::offset_of!(Self, home) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.last_slot,
                base_offset + ::core::mem::offset_of!(Self, last_slot) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.next,
                base_offset + ::core::mem::offset_of!(Self, next) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.native_owned,
                base_offset + ::core::mem::offset_of!(Self, native_owned) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.host_wanted,
                base_offset + ::core::mem::offset_of!(Self, host_wanted) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.deadline,
                base_offset + ::core::mem::offset_of!(Self, deadline) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.affinity,
                base_offset + ::core::mem::offset_of!(Self, affinity) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.object,
                base_offset + ::core::mem::offset_of!(Self, object) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.affinity_source,
                base_offset + ::core::mem::offset_of!(Self, affinity_source) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.wake,
                base_offset + ::core::mem::offset_of!(Self, wake) as u64,
                sink,
            );
            carrick_guest_arch::host_shared_abi::describe_field_via(
                |value: &Self| &value.host_continuation,
                base_offset + ::core::mem::offset_of!(Self, host_continuation) as u64,
                sink,
            );
        }
    }

    impl<C: Copy + Send + Sync + zerocopy::FromZeros> ZoneRecord<C> {
        /// CNTVCT deadline of the current park, if it is timed.
        pub fn deadline(&self) -> Option<u64> {
            match self.deadline.load(Ordering::Acquire) {
                0 => None,
                deadline => Some(deadline),
            }
        }

        pub fn result(&self) -> u64 {
            self.result.load(Ordering::Acquire)
        }

        pub(super) fn raw_handback(&self) -> u32 {
            self.handback.load(Ordering::Acquire)
        }

        /// The sole production store to `handback` and `result`. Refuses
        /// everything except [`Handback::Cancelled`] while `SERVICE_PARK` is set.
        fn write_owner_wake_raw(&self, raw_handback: u32, result: Option<u64>) -> OwnerWake {
            if self.service_parked() && raw_handback != Handback::Cancelled as u32 {
                return OwnerWake::ServiceParked;
            }
            if let Some(result) = result {
                self.result.store(result, Ordering::Relaxed);
            }
            self.handback.store(raw_handback, Ordering::Release);
            OwnerWake::Written
        }

        /// Write the owner's wake reason (`handback`) and optional syscall
        /// `result`. Under `SERVICE_PARK`, refuses every kind except
        /// [`Handback::Cancelled`] without storing.
        pub(super) fn store_owner_wake(&self, kind: Handback, result: Option<u64>) -> OwnerWake {
            self.write_owner_wake_raw(kind as u32, result)
        }

        /// Write the owner's park `deadline` (0: untimed). Refuses without
        /// storing while `SERVICE_PARK` is set.
        pub(super) fn set_owner_deadline(&self, deadline: u64) -> OwnerWake {
            if self.service_parked() {
                return OwnerWake::ServiceParked;
            }
            self.deadline.store(deadline, Ordering::Release);
            OwnerWake::Written
        }

        /// Clear the owner wake-state fields for a freshly allocated,
        /// unpublished record (caller already cleared `SERVICE_PARK`).
        pub(super) fn reset_owner_wake_for_alloc(&self) {
            let wake = self.write_owner_wake_raw(0, Some(0));
            let deadline = self.set_owner_deadline(0);
            debug_assert_eq!(wake, OwnerWake::Written);
            debug_assert_eq!(deadline, OwnerWake::Written);
        }

        /// Clear `handback` to 0 when publishing a non-service owner park,
        /// returning the prior raw value for CAS-failure rollback. Returns
        /// `None` without storing if `SERVICE_PARK` is set.
        pub(super) fn clear_owner_handback_for_park(&self) -> Option<u32> {
            let previous = self.handback.load(Ordering::Relaxed);
            match self.write_owner_wake_raw(0, None) {
                OwnerWake::Written => Some(previous),
                OwnerWake::ServiceParked => None,
            }
        }

        /// Restore a previous raw `handback` after a failed owner-park CAS.
        pub(super) fn restore_owner_handback_after_failed_park(&self, previous: u32) {
            let _ = self.write_owner_wake_raw(previous, None);
        }

        /// Hand back the wake `consumed` took from this record at a
        /// switch-in that is being undone (#3519): only while the record
        /// still holds the `Resumed` that consumption left, so a handback
        /// written since (a cancel, a host request) is never overwritten.
        /// The `result` word was never cleared, so the next switch-in
        /// delivers the same result. True when a wake was handed back.
        pub(super) fn return_consumed_wake(&self, consumed: &super::ConsumedWake) -> bool {
            let Some(raw) = consumed.raw() else {
                return false;
            };
            self.handback.load(Ordering::Acquire) == super::Handback::Resumed as u32
                && self.write_owner_wake_raw(raw, None) == OwnerWake::Written
        }

        /// Consume the wake [`Self::return_consumed_wake`] handed back, as
        /// the switch-in did, when the undo that handed it back failed.
        pub(super) fn retake_consumed_wake(&self) {
            let _ = self.write_owner_wake_raw(super::Handback::Resumed as u32, None);
        }

        #[cfg(all(test, feature = "loom"))]
        pub(super) unsafe fn new_zeroed_for_loom() -> Self {
            Self {
                claim: AtomicU64::new(0),
                incarnation: AtomicU64::new(0),
                tid: AtomicU64::new(0),
                serial: AtomicU64::new(0),
                mm: AtomicU64::new(0),
                file_table: AtomicU64::new(0),
                generation: AtomicU64::new(0),
                lifecycle_page: AtomicU64::new(0),
                control_slot: AtomicU64::new(0),
                result: AtomicU64::new(0),
                handback: AtomicU32::new(0),
                first_entry: AtomicU32::new(0),
                entry_count: AtomicU32::new(0),
                last_seq: AtomicU32::new(0),
                home: AtomicU32::new(0),
                last_slot: AtomicU32::new(0),
                next: AtomicU32::new(0),
                deadline: AtomicU64::new(0),
                affinity: AtomicU64::new(0),
                affinity_source: AtomicU64::new(0),
                cancelled: IncarnationRequest(AtomicU64::new(0)),
                host_wanted: HostRequest(AtomicU64::new(0)),
                // SAFETY: caller's loom fixture zero-initializes ObjectRecord.
                object: unsafe { core::mem::zeroed() },
                native_owned: AtomicU32::new(0),
                ctx: UnsafeCell::new(zerocopy::FromZeros::new_zeroed()),
                wake: WakeLink::default(),
                host_continuation: IncarnationRequest(AtomicU64::new(0)),
            }
        }

        #[cfg(all(test, not(feature = "loom")))]
        pub(super) fn seed_result_for_test(&self, result: u64) {
            debug_assert!(!self.service_parked());
            self.result.store(result, Ordering::Relaxed);
        }
    }

    #[cfg(all(test, not(feature = "loom")))]
    pub(super) fn assert_zone_record_abi_layout() {
        use core::mem::{align_of, offset_of, size_of};
        macro_rules! field {
            ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
                let _ = |record: &$record| {
                    let _: &$ty = &record.$field;
                };
                assert_eq!(
                    (
                        offset_of!($record, $field),
                        size_of::<$ty>(),
                        align_of::<$ty>()
                    ),
                    ($offset, $size, $align),
                    concat!(stringify!($record), "::", stringify!($field))
                );
            };
        }
        assert_eq!(
            (size_of::<ZoneRecord>(), align_of::<ZoneRecord>()),
            (1088, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |ZoneRecord {
                     claim: _,
                     incarnation: _,
                     tid: _,
                     serial: _,
                     mm: _,
                     file_table: _,
                     generation: _,
                     lifecycle_page: _,
                     control_slot: _,
                     result: _,
                     handback: _,
                     first_entry: _,
                     entry_count: _,
                     last_seq: _,
                     cancelled: _,
                     home: _,
                     last_slot: _,
                     next: _,
                     host_wanted: _,
                     deadline: _,
                     affinity: _,
                     object: _,
                     affinity_source: _,
                     native_owned: _,
                     ctx: _,
                     wake: _,
                     host_continuation: _,
                 }: ZoneRecord| {};
        field!(ZoneRecord, claim, AtomicU64, 0, 8, 8);
        field!(ZoneRecord, incarnation, AtomicU64, 8, 8, 8);
        field!(ZoneRecord, tid, AtomicU64, 16, 8, 8);
        field!(ZoneRecord, serial, AtomicU64, 24, 8, 8);
        field!(ZoneRecord, mm, AtomicU64, 32, 8, 8);
        field!(ZoneRecord, file_table, AtomicU64, 40, 8, 8);
        field!(ZoneRecord, generation, AtomicU64, 48, 8, 8);
        field!(ZoneRecord, lifecycle_page, AtomicU64, 56, 8, 8);
        field!(ZoneRecord, control_slot, AtomicU64, 64, 8, 8);
        field!(ZoneRecord, result, AtomicU64, 72, 8, 8);
        field!(ZoneRecord, handback, AtomicU32, 80, 4, 4);
        field!(ZoneRecord, first_entry, AtomicU32, 84, 4, 4);
        field!(ZoneRecord, entry_count, AtomicU32, 88, 4, 4);
        field!(ZoneRecord, last_seq, AtomicU32, 92, 4, 4);
        field!(ZoneRecord, cancelled, IncarnationRequest, 96, 8, 8);
        field!(ZoneRecord, home, AtomicU32, 104, 4, 4);
        field!(ZoneRecord, last_slot, AtomicU32, 108, 4, 4);
        field!(ZoneRecord, next, AtomicU32, 112, 4, 4);
        field!(ZoneRecord, host_wanted, HostRequest, 120, 8, 8);
        field!(ZoneRecord, deadline, AtomicU64, 128, 8, 8);
        field!(ZoneRecord, affinity, AtomicU64, 136, 8, 8);
        field!(ZoneRecord, object, object_wait::ObjectRecord, 144, 40, 8);
        field!(ZoneRecord, affinity_source, AtomicU64, 184, 8, 8);
        field!(ZoneRecord, native_owned, AtomicU32, 116, 4, 4);
        field!(ZoneRecord, ctx, UnsafeCell<ThreadCtx>, 192, 832, 16);
        field!(ZoneRecord, wake, WakeLink, 1024, 24, 8);
        field!(
            ZoneRecord,
            host_continuation,
            IncarnationRequest,
            1048,
            8,
            8
        );
    }
}

pub use record::{OwnerWake, ZoneRecord};

#[cfg(not(all(test, feature = "loom")))]
const _: () = {
    assert!(core::mem::offset_of!(ZoneRecord, ctx) == 192);
    assert!(core::mem::offset_of!(ZoneRecord, wake) == 1024);
    assert!(core::mem::offset_of!(ZoneRecord, host_continuation) == 1048);
    assert!(core::mem::size_of::<ZoneRecord>() == 1088);
    assert!(core::mem::align_of::<ZoneRecord>() == 64);
};

// SAFETY: the context is accessed only by the claim-word owner (crate docs);
// every other field is atomic.
unsafe impl<C: Copy + Send + Sync + zerocopy::FromZeros> Sync for ZoneRecord<C> {}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> ZoneRecord<C> {
    pub fn claim(&self) -> Claim {
        Claim::decode(self.claim.load(Ordering::Acquire))
    }

    pub fn incarnation(&self) -> u64 {
        self.incarnation.load(Ordering::Acquire)
    }

    /// Authenticate a retained [`RecordRef`] against this record's live
    /// incarnation, native-ownership flag, and full thread identity (`tid`,
    /// `serial`, `mm`, `generation`, `control_slot`).
    pub fn authenticate_live_native_owner(
        &self,
        expected: RecordRef,
        tid: u64,
        serial: u64,
        mm: u64,
        generation: u64,
        control_slot: u64,
    ) -> Option<LiveRecordIncarnation> {
        if self.incarnation() != expected.incarnation || !self.is_native_owned() {
            return None;
        }
        let identity = self.identity();
        if identity.tid != tid
            || identity.serial != serial
            || identity.mm != mm
            || identity.generation != generation
            || identity.control_slot != control_slot
        {
            return None;
        }
        Some(LiveRecordIncarnation(AuthenticatedNativeOwner {
            record: expected,
            tid,
            serial,
            mm,
            generation,
            control_slot,
        }))
    }

    pub fn identity(&self) -> ThreadIdentity {
        ThreadIdentity {
            tid: self.tid.load(Ordering::Relaxed),
            serial: self.serial.load(Ordering::Relaxed),
            mm: self.mm.load(Ordering::Relaxed),
            file_table: self.file_table.load(Ordering::Relaxed),
            generation: self.generation.load(Ordering::Relaxed),
            affinity: self.affinity(),
            affinity_source: self.affinity_source(),
            lifecycle_page: self.lifecycle_page.load(Ordering::Relaxed),
            control_slot: self.control_slot.load(Ordering::Relaxed),
        }
    }

    /// The affinity mask of this thread.
    pub fn affinity_source(&self) -> AffinitySource {
        let guest = self.affinity_source.load(Ordering::Acquire);
        let host = self.affinity.load(Ordering::Relaxed);
        AffinitySource::from_retained_raw(host, guest)
    }

    pub fn affinity(&self) -> u64 {
        let source = self.affinity_source();
        if source.is_bound() {
            source.load().unwrap_or(0)
        } else {
            self.affinity.load(Ordering::Relaxed)
        }
    }

    /// Update the affinity mask of this thread.
    pub fn set_affinity(&self, affinity: u64) {
        if !self.affinity_source().is_bound() {
            self.affinity.store(affinity, Ordering::Release);
        }
    }

    /// The slot whose home record this is, if it is one.
    pub fn home(&self) -> Option<SlotId> {
        SlotId::from_plus_one(self.home.load(Ordering::Acquire))
    }

    /// The slot it last ran on in-guest.
    pub fn last_slot(&self) -> Option<SlotId> {
        SlotId::from_plus_one(self.last_slot.load(Ordering::Relaxed))
    }

    /// The syscall result a selection hands this record, for every
    /// switch-in (`switch_in_full` and a steal): `None` resumes its saved
    /// context unchanged. The [`ConsumedWake`] names the wake handback the
    /// switch-in consumed (#3401), which an undo of this switch-in hands
    /// back (#3519).
    fn take_switch_in_result(&self) -> (Option<u64>, ConsumedWake) {
        match self.handback() {
            // A pending native service resumes at its own continuation and
            // owns its result; the owner's wake state waits for the owner.
            _ if self.service_parked() => (None, ConsumedWake::NONE),
            Some(Handback::Resumed) => (None, ConsumedWake::NONE),
            Some(Handback::Signal | Handback::Timeout)
                if self.is_native_owned()
                    && matches!(
                        self.object_operation_kind(),
                        Some(
                            object_wait::OperationKind::Adapter
                                | object_wait::OperationKind::AnonymousEdit
                        )
                    ) =>
            {
                (None, ConsumedWake::NONE)
            }
            Some(kind @ (Handback::Woken | Handback::Timeout | Handback::Signal)) => {
                let _ = self.store_owner_wake(Handback::Resumed, None);
                (Some(self.result()), ConsumedWake::of(kind))
            }
            _ => (Some(self.result()), ConsumedWake::NONE),
        }
    }

    pub fn handback(&self) -> Option<Handback> {
        if self.has_object_operation()
            && !self.service_parked()
            && !self.is_cancelled()
            && self.host_wanted.kind(self.incarnation()) == Some(Handback::GroupStop)
        {
            Some(Handback::GroupStop)
        } else {
            Handback::from_raw(self.raw_handback())
        }
    }

    /// Whether resuming it needs its executor ([`Handback::Service`]), or
    /// the host asked for it back while EL1 held it: EL1 never runs such a
    /// thread at EL0, it leaves the vCPU for the executor instead.
    /// A lifecycle birth has committed owned inactive execution capacity,
    /// but no execution generation until its first executor activation.
    pub fn is_unadopted_birth(&self) -> bool {
        self.generation.load(Ordering::Relaxed) == 0
            && self.lifecycle_page.load(Ordering::Relaxed) != 0
            && self.control_slot.load(Ordering::Relaxed) != 0
    }

    /// A native process record has no host scheduler thread to adopt it.
    pub fn is_native_owned(&self) -> bool {
        self.native_owned.load(Ordering::Acquire) != 0
    }

    /// Whether `incarnation` currently holds a host zone-wait continuation
    /// minted by [`ZoneTables::mint_host_zone_park`] (§2.1 rule 1).
    pub fn has_host_continuation(&self, incarnation: u64) -> bool {
        self.host_continuation.is_for(incarnation)
    }

    /// Exception owners and retained native object operations require their
    /// ring checkpoint. A syscall continuation without such an operation can
    /// still belong to the existing host wait/terminal owner.
    pub fn requires_native_entry(&self) -> bool {
        // A native service's link-only park resumes only in its native
        // owner, whatever its owner's slot holds (the model's
        // `NativeEntryMissesServicePark`).
        if self.service_parked() {
            return true;
        }
        match self.resume_disposition() {
            object_wait::ResumeDisposition::OwnerContinuation(
                object_wait::OwnerEntry::Exception,
            ) => true,
            object_wait::ResumeDisposition::OwnerContinuation(object_wait::OwnerEntry::Syscall) => {
                self.has_object_operation()
            }
            object_wait::ResumeDisposition::UserReturn => false,
        }
    }

    /// Physical host custody is insufficient to make a host continuation ready.
    pub fn host_resume_ready(&self) -> bool {
        matches!(
            self.claim(),
            Claim::Host { .. } | Claim::FirstEntryHost { .. }
        ) && !self.requires_native_entry()
    }

    /// Native readiness and wait interruption have no host syscall continuation.
    /// Retain the existing ring owner even when every driver is away. Control
    /// and terminal handbacks retain their separate settlement protocols.
    pub fn needs_native_handback(&self) -> bool {
        self.requires_native_entry()
            || (self.is_native_owned()
                && matches!(
                    self.handback(),
                    Some(
                        Handback::Resumed | Handback::Woken | Handback::Signal | Handback::Timeout
                    )
                ))
    }

    /// A queued record a vacating slot hands to the host is woken, unless
    /// its resumption reads its handback: a preempted or host-runnable
    /// record, or an object park the ring placed after interrupting it, whose
    /// operation's rerun ends the wait only on `Signal`/`Timeout` (#2620).
    fn settle_vacated_handback(&self) {
        let keep = match self.handback() {
            Some(Handback::Resumed | Handback::Service) => true,
            Some(Handback::Signal | Handback::Timeout) => self.has_object_operation(),
            _ => false,
        };
        if !keep {
            let _ = self.store_owner_wake(Handback::Woken, None);
        }
    }

    fn settle_claimed_handback(&self, kind: Handback) {
        if self.has_object_operation()
            || kind == Handback::Cancelled
            || !matches!(
                self.handback(),
                Some(Handback::Woken | Handback::Resumed | Handback::Service)
            )
        {
            let _ = self.store_owner_wake(kind, None);
        }
    }

    /// Adopted exception owners may predate the native-owned allocation hint.
    pub fn has_native_execution_owner(&self) -> bool {
        self.is_native_owned() || self.requires_native_entry()
    }

    /// The one decision of who performs an unadopted birth's first entry.
    ///
    /// A host birth's first entry is a host executor's adoption of its host
    /// thread. A native-owned birth has no host thread to adopt: its process
    /// runtime issues it at birth commit ([`ZoneTables::issue_native_birth`]),
    /// so it is never an unadopted birth and the ring switches it in like any
    /// issued execution. Before #1100 every unadopted birth was a host first
    /// entry; an executor took a native fork child's new thread, found no
    /// host thread, released it as [`Claim::FirstEntryHost`] and left it on
    /// no queue. The native-owner term still refuses host first-entry custody
    /// to an exception owner. ISA-neutral: x86 CPL0 births use these tables.
    pub fn needs_host_first_entry(&self) -> bool {
        self.is_unadopted_birth() && !self.has_native_execution_owner()
    }

    pub fn needs_host(&self) -> bool {
        if self.requires_native_entry() {
            return false;
        }
        self.handback() == Some(Handback::Service)
            || self.host_wanted()
            || (!self.is_cancelled()
                && self.has_object_operation()
                && !(self.is_native_owned()
                    && matches!(self.handback(), Some(Handback::Signal | Handback::Timeout)))
                && matches!(
                    self.handback(),
                    Some(
                        Handback::Signal
                            | Handback::GroupStop
                            | Handback::Control
                            | Handback::Cancelled
                            | Handback::Timeout
                    )
                ))
            || (self.is_cancelled() && self.needs_native_checkpoint())
    }

    /// Whether the slot's executor hands this queued record to its host
    /// owner at its next stop ([`ZoneTables::take_host_wanted`]).
    fn owes_host_drain(&self) -> bool {
        if self.is_cancelled() {
            self.needs_native_checkpoint()
        } else {
            self.host_wanted()
        }
    }

    /// The host asked for the thread back while EL1 held its record.
    pub fn host_wanted(&self) -> bool {
        self.host_wanted.is_for(self.incarnation())
    }

    pub fn entry_count(&self) -> u32 {
        self.entry_count.load(Ordering::Acquire)
    }

    /// Whether the host retired the thread while EL1 held this record.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.is_for(self.incarnation())
    }

    /// The host retires the thread while EL1 holds the record (a claim
    /// returned [`HostClaim::El1Held`]); the slot's executor discards it.
    fn request_cancel(&self, incarnation: u64) {
        self.cancelled.publish(incarnation);
    }

    fn advance_incarnation(&self) -> bool {
        self.incarnation
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1).filter(|next| *next <= u64::MAX >> 4)
            })
            .is_ok()
    }

    /// The context.
    ///
    /// # Safety
    ///
    /// The caller owns the record per the claim protocol: it is about to
    /// publish `Parked`, or holds `Queued`/`OnCpu` for its slot, or has
    /// claimed `Host`.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn ctx_mut(&self) -> &mut C {
        // SAFETY: exclusive access is the caller's contract.
        unsafe { &mut *self.ctx.get() }
    }

    fn set_identity(&self, id: ThreadIdentity) {
        self.tid.store(id.tid, Ordering::Relaxed);
        self.serial.store(id.serial, Ordering::Relaxed);
        self.mm.store(id.mm, Ordering::Relaxed);
        self.file_table.store(id.file_table, Ordering::Relaxed);
        self.generation.store(id.generation, Ordering::Relaxed);
        self.affinity.store(
            if id.affinity_source.is_bound() {
                id.affinity_source.raw_host()
            } else {
                id.affinity
            },
            Ordering::Relaxed,
        );
        self.affinity_source
            .store(id.affinity_source.encoded_guest(), Ordering::Release);
        self.lifecycle_page
            .store(id.lifecycle_page, Ordering::Relaxed);
        self.control_slot.store(id.control_slot, Ordering::Relaxed);
    }

    /// Replace the identity of the exact record held `OnCpu` by the caller.
    ///
    /// # Safety
    ///
    /// The caller must own this record through the claim protocol and must
    /// have excluded every scheduler publication for it. `expected` prevents
    /// an old exec continuation from rebinding a recycled record.
    pub unsafe fn rebind_owned(&self, expected: ThreadIdentity, successor: ThreadIdentity) -> bool {
        if !matches!(self.claim(), Claim::OnCpu { .. }) || self.identity() != expected {
            return false;
        }
        self.set_identity(successor);
        true
    }

    /// Publish an exec successor after the process owner validated the exact
    /// OnCpu predecessor and closed every competing member publication.
    ///
    /// # Safety
    ///
    /// The caller must own this record through the claim protocol, must have
    /// compared its current identity with the predecessor retained by the
    /// exec transaction, and must exclude every scheduler publisher until the
    /// complete successor cutover is visible.
    pub unsafe fn rebind_exec_owned(&self, successor: ThreadIdentity) {
        self.set_identity(successor);
    }

    /// Whether the thread may run on a slot bound to guest CPU `cpu_plus_one`
    /// (0: the slot's CPU is unknown, which allows any thread).
    fn allows_cpu(&self, cpu_plus_one: u32) -> bool {
        let source = self.affinity_source();
        let mask = if source.is_bound() {
            // A readable zero is unpublished policy (native process admission
            // may precede affinity topology). A missing venue alias is not:
            // never use the other venue's pointer or grant placement for it.
            let Some(mask) = source.load() else {
                return false;
            };
            mask
        } else {
            self.affinity.load(Ordering::Relaxed)
        };
        cpu_plus_one == 0 || mask == 0 || cpu_plus_one > 64 || mask & (1 << (cpu_plus_one - 1)) != 0
    }

    /// Whether this thread's affinity, readable in this venue, excludes the
    /// guest CPU `cpu_plus_one`. An affinity this venue cannot read (a bound
    /// source with no alias here) grants no placement ([`Self::allows_cpu`])
    /// but excludes nothing either: it never makes a CPU refuse the thread.
    fn excludes_cpu(&self, cpu_plus_one: u32) -> bool {
        let source = self.affinity_source();
        if source.is_bound() && source.load().is_none() {
            return false;
        }
        !self.allows_cpu(cpu_plus_one)
    }

    fn ready_host_claim(&self, seq: u32) -> Claim {
        if self.needs_host_first_entry() {
            Claim::FirstEntryHost {
                incarnation: self.incarnation(),
            }
        } else {
            Claim::Host { seq }
        }
    }

    fn parked_sequence(&self, claim: Claim) -> u32 {
        match claim {
            Claim::FirstEntryHost { .. }
            | Claim::Placing { .. }
            | Claim::Activating { .. }
            | Claim::Retiring { .. } => self.last_seq.load(Ordering::Acquire),
            _ => claim.seq(),
        }
    }

    fn apply_first_entry_request(&self, incarnation: u64) {
        if self.service_parked() {
            return;
        }
        // Only the exclusive first-entry owner writes the untagged payload.
        // A delayed requester can publish an old tagged intent after reuse,
        // but cannot change the replacement's return reason. The request
        // settles the handback as every other host claim does: a birth EL1
        // preempted at any instruction (`Resumed`), a woken wait (`Woken`)
        // or a host-runnable birth (`Service`) keeps it, so a request never
        // becomes the return of a call the thread is not parked in (#4099).
        if let Some(kind) = self.host_wanted.take(incarnation) {
            self.settle_claimed_handback(kind);
        }
    }

    fn release_first_entry_claim(&self, owned: Claim) -> bool {
        let Some(next) = first_entry_transition(owned, FirstEntryOperation::Release) else {
            return false;
        };
        if let Claim::Placing { incarnation, .. } | Claim::Activating { incarnation } = owned {
            self.apply_first_entry_request(incarnation);
        }
        if self.cas(owned, next) {
            return true;
        }
        if let Claim::Placing {
            incarnation,
            host_requested: false,
        } = owned
        {
            // Closing can only add the request bit. Keep custody across that
            // finite transition and publish every already-observed request.
            self.apply_first_entry_request(incarnation);
            return self.cas(
                Claim::Placing {
                    incarnation,
                    host_requested: true,
                },
                next,
            );
        }
        false
    }

    fn cas(&self, current: Claim, next: Claim) -> bool {
        self.claim
            .compare_exchange(
                current.encode(),
                next.encode(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

/// Disjoint futex wait-queue key domains in [`ZoneTables`] (#4275).
///
/// `ZoneEntry` stores MM-scoped keys with `object_ino == 0` and object-scoped
/// `MAP_SHARED` keys with `object_ino != 0` (and `uaddr = offset | 2`,
/// `mm = 0`), keeping all domains strictly disjoint with zero extra storage
/// inside `ZoneEntry`'s existing 64-byte alignment padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FutexQueueKey {
    Mm {
        mm: u64,
        uaddr: u64,
    },
    SharedObject {
        device: u64,
        inode: core::num::NonZeroU64,
        offset: u64,
    },
}

impl FutexQueueKey {
    /// Raw `(mm, uaddr, object_dev, object_ino)` tuple stored in [`ZoneEntry`].
    /// Returns `None` for a misaligned `SharedObject` offset.
    pub const fn into_entry_words(self) -> Option<(u64, u64, u64, u64)> {
        match self {
            Self::Mm { mm, uaddr } => Some((mm, uaddr, 0, 0)),
            Self::SharedObject {
                device,
                inode,
                offset,
            } => {
                if offset & 3 != 0 {
                    None
                } else {
                    Some((0, offset | 2, device, inode.get()))
                }
            }
        }
    }
}

/// One futex wait-queue entry: a record waiting on `(mm, uaddr)` or a shared
/// backing object `(object_dev, object_ino, offset)`.
#[repr(C, align(64))]
#[cfg_attr(all(test, feature = "loom"), derive(Default))]
pub struct ZoneEntry {
    next: AtomicU32,
    prev: AtomicU32,
    record: AtomicU32,
    /// The next entry of the same record (a `futex_waitv` park).
    sibling: AtomicU32,
    bucket: AtomicU32,
    seq: AtomicU32,
    bitset: AtomicU32,
    /// The waitv index this entry reports when it wakes the record.
    index: AtomicU32,
    mm: AtomicU64,
    uaddr: AtomicU64,
    /// Backing object `st_dev` for [`FutexQueueKey::SharedObject`] (0 for MM keys).
    object_dev: AtomicU64,
    /// Backing object `st_ino` for [`FutexQueueKey::SharedObject`] (0 for MM keys).
    object_ino: AtomicU64,
}
#[cfg(not(all(test, feature = "loom")))]
const _: () = assert!(core::mem::size_of::<ZoneEntry>() == 64);

/// A futex hash bucket: a lock and a doubly linked FIFO of entries.
#[repr(C, align(16))]
#[cfg_attr(all(test, feature = "loom"), derive(Default))]
pub struct ZoneBucket {
    lock: AtomicU32,
    head: AtomicU32,
    tail: AtomicU32,
    len: AtomicU32,
}

/// The earliest record served by a slot's shared deadline heap.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct TimerOwner {
    pub record: RecordRef,
    pub seq: u32,
}

/// [`ZoneTables::arm_timer`]: timer admission storage was exhausted.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct TimerBusy;

/// Departure receipt: host waits owe control delivery; native parks have
/// transferred serving custody to CarrierDeadline and must stay enrolled.
#[must_use = "deliver host handbacks and notify the native deadline server"]
#[derive(::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct ForeignTimer {
    pub record: RecordRef,
    pub seq: u32,
    /// Native ownership stays parked; only deadline serving custody moved.
    pub native: bool,
}

/// An authenticated native park served independently of execution slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTimedPark {
    pub record: RecordRef,
    pub seq: u32,
    pub deadline: CounterTick,
    pub completion: NativeTimerCompletion,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeTimerCompletion {
    Scalar(NativeReturnWord),
    Object,
}

/// Custody before physical retirement versus its owed completion wake.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum TerminalPhase {
    PendingRetirement,
    Retired,
}

/// Per-vCPU-slot scheduler state. The slot's own vCPU (EL1, while it runs)
/// and its executor (while the vCPU is stopped) own it in turn; other vCPUs
/// may only queue a woken thread on it, under `lock`, while it is in the
/// guest (see the crate docs), and read `state`, `mm`, `cpu`, `len` and
/// `sgi_target`.
#[repr(C, align(64))]
#[cfg_attr(all(test, feature = "loom"), derive(Default))]
pub struct ZoneSlot {
    /// The record EL1 switched in and its `SWITCHED_WAKE` bit (0: host loaded).
    current: AtomicU32,
    /// Threads on the run queue: a FIFO linked through [`ZoneRecord`]'s
    /// `next`, unbounded (the records are the only capacity).
    len: AtomicU32,
    head: AtomicU32,
    tail: AtomicU32,
    /// The record EL1 allocated when it parked the thread the host loaded on
    /// this slot (0: it has not parked since the host loaded it).
    host_record: AtomicU32,
    /// The run-queue lock (0 free, 1 held).
    lock: AtomicU32,
    /// CNTVCT when the run queue last became non-empty, or when the running
    /// thread last got the CPU while threads waited (the slice start).
    queued_since: AtomicU64,
    /// A [`SlotState`].
    state: AtomicU32,
    /// `guest CPU + 1` the executor holding the slot is bound to (0: any).
    cpu: AtomicU32,
    /// Guest alias of the host-loaded affinity authority. The old reserved
    /// timer-owner word supplies this binding without growing the slot.
    affinity_source: AtomicU64,
    /// `ICC_SGI1R_EL1` routing bits (Aff3/Aff2/Aff1 and the target-list bit
    /// of Aff0) of this slot's vCPU; EL1 writes it from `MPIDR_EL1` before
    /// the slot idles.
    sgi_target: AtomicU64,
    /// The zone key of the address space installed on this vCPU.
    mm: AtomicU64,
    /// Host-loaded authority address, or a fixture mask when unbound.
    affinity: AtomicU64,
    /// The `CNTV_CVAL_EL0` EL1 armed on this slot's vCPU (0: disarmed).
    timer_cval: AtomicU64,
    /// The host queued a thread here and forced the vCPU out: its run loop
    /// owes it a reschedule SGI before the vCPU runs on ([`ZoneTables::take_resched`]).
    resched_owed: AtomicU32,
    /// Who drives this slot's vCPU: 0 nobody, else the driving executor's
    /// identity, with [`SLOT_AWAY`] set while it waits on the host with its
    /// guest CPU lent. The slot's only liveness authority, written under
    /// `lock` ([`ZoneTables::drive`], [`ZoneTables::leave_slot`],
    /// [`ZoneTables::step_away`], [`ZoneTables::step_back`]): the host queues
    /// a thread that needs an executor on a slot only while an executor
    /// drives it and is not away, because only that executor comes back to
    /// the slot to serve it.
    drive: AtomicU64,
    /// Exact released execution, independent of reusable records. The slot's
    /// execution owner publishes it; the host authenticates at a CPU stop.
    terminal: [AtomicU64; 4],
    /// Seqlock guarding `(retained_home_id, retained_home_incarnation)` (even
    /// = stable, odd = writer active). Appended so offsets 0..128 stay fixed.
    retained_home_seq: AtomicU32,
    /// Retained home marker ([`HomeRetention`], #4225, #4258): `NIL` for none,
    /// [`RETAIN_FIRST_REGISTRATION`] while awaiting the first ring registration,
    /// else the record id paired with `retained_home_incarnation`.
    retained_home_id: AtomicU32,
    /// Incarnation of `retained_home_id` when it names a [`RecordRef`]; 0
    /// otherwise.
    retained_home_incarnation: AtomicU64,
}

/// Retained-home marker value while the loaded thread has no registered ring
/// record yet ([`ZoneTables::seat_first_registration`] settles it).
const RETAIN_FIRST_REGISTRATION: u32 = u32::MAX;
const _: () = assert!(ZONE_RECORDS < RETAIN_FIRST_REGISTRATION as usize);

/// What the head of a slot's run queue needs before EL1 can run it there
/// (#4258 §2.1 rule 2), decided by [`ZoneTables::head_demand`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadDemand {
    /// Nothing is queued, or the head runs in ring.
    Ring,
    /// Every thread queued is the ring's, held back by its address space's
    /// gate. No executor can run one either: the slot sleeps until the gate's
    /// release reschedules it (`ZoneTables::take_gate_sleepers`).
    Gate,
    /// `record` waits for the slot's stopped executor to sweep it or hand it
    /// back to its host owner.
    Drain(RecordRef),
    /// `record` is a host thread's: only its executor can load it.
    Load(RecordRef),
}

impl HeadDemand {
    /// Whether EL1 leaves the vCPU for the slot's executor.
    pub const fn needs_host(self) -> bool {
        matches!(self, Self::Drain(_) | Self::Load(_))
    }
}

/// Why a resident seat could not keep its slot (#4258 §2.1 rule 2). Each is
/// a broken invariant that ends the run, counted in
/// [`ZoneCounters::resident_head_refusals`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResidentHeadRefusal {
    /// The executor's drain left this [`HeadDemand::Drain`] head in place.
    Undrained(RecordRef),
    /// A host thread's record reached the head of a resident root's slot.
    HostHead(RecordRef),
    /// A host thread EL1 ran on a resident root's slot stopped there.
    HostSwitched(RecordRef),
}

/// The first thing a walk of a slot's run queue finds, runnable work first.
enum QueueHead {
    Empty,
    Runnable(RecordId),
    /// Only records whose threads the host retired, waiting for the sweep.
    Cancelled(RecordId),
    /// Only ring-owned records held back by their address spaces' gates.
    Gated,
}

/// What a host load asks its slot to keep as home across entries (#4225, #4258).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeRetention {
    /// The loaded thread's registered, native-owned ring record.
    Registered(RecordRef),
    /// The loaded thread has no ring record yet: its first ring registration
    /// switches its home in ([`ZoneTables::seat_first_registration`]).
    FirstRegistration,
}

/// A slot's retained home ([`ZoneSlot::retained_home`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedHome {
    None,
    AwaitingRegistration,
    Record(RecordRef),
}

/// Whether the process exit cancellation word holds a published terminal
/// (`ProcessCancellation::is_terminal`, #4258 edge 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedHomeTerminal {
    Clear,
    Published,
}

impl RetainedHomeTerminal {
    pub const fn from_published(published: bool) -> Self {
        if published {
            Self::Published
        } else {
            Self::Clear
        }
    }
}

/// The thread a host load puts on its slot, as [`ZoneTables::retain_home`]
/// checks a registered home against it (#4258 edge 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedLoad {
    pub tid: u64,
    pub serial: u64,
    pub mm: u64,
    /// The execution generation this load runs under. A host load renews it;
    /// nothing else of the thread's identity changes.
    pub generation: u64,
    pub file_table: u64,
}

/// What a stopped executor's unload did with its slot's retained home
/// ([`ZoneTables::rest_home`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum HomeRest {
    /// The slot retains no registered home.
    None,
    /// The record is at rest, claimed by nobody and homed nowhere: the
    /// thread's next load switches it in again.
    Rested(RecordRef),
    /// The ring still schedules the record (parked, queued or handed back):
    /// only the slot let go of it. A terminal unload, never a host wait's.
    Detached(RecordRef),
}

/// Why [`ZoneTables::retain_home`] refused a home (#4225, #4258).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedHomeRefusal {
    /// The record was freed or reused since the caller named it.
    Stale,
    /// The record is not the ring's (a host-owned lane record).
    NotNativeOwned,
    /// The record is parked, queued, switched in or handed back (not at rest).
    Claimed,
    /// Another slot, or a record already on this one, holds the home.
    Homed,
    /// The incoming identity names a different tid, serial or mm than the
    /// retained home.
    IdentityMismatch,
    /// The incoming identity's execution generation is lower than the
    /// retained home's.
    GenerationRegressed,
    /// The process exit cancellation word holds a published terminal.
    Terminal,
    /// The first registration committed no ring thread stock, so the host
    /// goes on scheduling the root ([`ZoneTables::withdraw_first_registration`]).
    NoRingStock,
    /// An entry found its slot's registered home not switched in: a load
    /// switches it in, so this is a broken invariant
    /// ([`ZoneTables::unswitched_home`]).
    Unswitched,
}

/// The bit of [`ZoneSlot`]'s drive word set while its driver waits on the
/// host ([`ZoneTables::step_away`]); driver identities never use it.
pub const SLOT_AWAY: u64 = 1 << 63;

/// Bit 0 of [`ZoneSlot::resched_owed`]: a host placement owes this slot a
/// reschedule SGI before re-entry ([`ZoneTables::owe_resched`] /
/// [`ZoneTables::take_resched`]).
const RESCHED_OWED_BIT: u32 = 1 << 0;
/// Bit 1 of [`ZoneSlot::resched_owed`]: a host neutral `Scheduler` with a live
/// `PreemptionDriver` owns fairness preemption for host-loaded threads on this
/// slot, so EL1 does not run a second competing slice timer (#4141/#4142).
/// Standalone EL1 fixtures without an attached host scheduler leave this bit 0
/// and keep EL1's slice timer.
const HOST_FAIRNESS_OWNER_BIT: u32 = 1 << 1;
/// Bit 2 of [`ZoneSlot::resched_owed`]: EL1 just completed a caught-signal
/// delivery or `rt_sigreturn` transition (`refresh_started_slice`) on a
/// host-fairness-owned slot and owes the host scheduler one fresh EL0 fairness
/// slice if a mid-EL1 fairness kick bounced the boundary before EL0 ran (#4142).
const HOST_SLICE_REFRESH_BIT: u32 = 1 << 2;

/// The running driver's linear fairness claim on one zone (#4142).
/// Retirement uses the same slot table that was asserted.
///
/// ```compile_fail,E0133
/// fn assert_without_a_driver(zone: &carrick_sched_core::ZoneTables) {
///     let _grant = carrick_sched_core::HostFairnessGrant::new_for_running_driver(zone);
/// }
/// ```
/// ```compile_fail,E0451
/// let _grant = carrick_sched_core::HostFairnessGrant { slots: &[] };
/// ```
/// ```compile_fail,E0599
/// fn duplicate(grant: carrick_sched_core::HostFairnessGrant<'_>) {
///     let _second = grant.clone();
/// }
/// ```
/// ```compile_fail,E0382
/// fn retire_twice(grant: carrick_sched_core::HostFairnessGrant<'_>) {
///     grant.retire();
///     grant.retire();
/// }
/// ```
/// ```compile_fail,E0599
/// fn rewrite(grant: &carrick_sched_core::HostFairnessGrant<'_>) {
///     grant.write_owner(true);
/// }
/// ```
/// ```compile_fail,E0599
/// fn retire_other_zone(
///     zone: &carrick_sched_core::ZoneTables,
///     grant: carrick_sched_core::HostFairnessGrant<'_>,
/// ) {
///     zone.retire_host_fairness_owner(grant);
/// }
/// ```
#[must_use = "retire the fairness claim before the driver stops"]
pub struct HostFairnessGrant<'zone> {
    slots: &'zone [ZoneSlot],
}

impl<'zone> HostFairnessGrant<'zone> {
    /// Hand this zone's host-loaded slots to its running preemption driver.
    /// Returns `None` if another kernel already holds this zone's grant.
    ///
    /// # Safety
    /// The caller must be the driver thread serving fairness for this zone
    /// and hold its kernel's admission lock. The owner must retire the grant
    /// before the driver stops serving fairness (including on unwind).
    pub unsafe fn new_for_running_driver<C: Copy + Send + Sync + zerocopy::FromZeros>(
        zone: &'zone ZoneTables<C>,
    ) -> Option<Self> {
        // The first slot's fairness bit is also the zone admission bit. A
        // kernel's ledger only serializes its own schedulers.
        let (first, rest) = zone.slots.split_first()?;
        first
            .resched_owed
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                (bits & HOST_FAIRNESS_OWNER_BIT == 0).then_some(bits | HOST_FAIRNESS_OWNER_BIT)
            })
            .ok()?;
        for slot in rest {
            slot.resched_owed
                .fetch_or(HOST_FAIRNESS_OWNER_BIT, Ordering::Release);
        }
        Some(Self { slots: &zone.slots })
    }

    /// Hand the grant's slots back to EL1's slice clock.
    pub fn retire(self) {
        drop(self);
    }
}

impl Drop for HostFairnessGrant<'_> {
    fn drop(&mut self) {
        // Release admission only after all other slots are handed back.
        for slot in self.slots.iter().rev() {
            slot.resched_owed
                .fetch_and(!HOST_FAIRNESS_OWNER_BIT, Ordering::Release);
        }
    }
}

impl ZoneSlot {
    /// The executor driving this slot, whether or not it is away.
    pub fn driver(&self) -> Option<u64> {
        match self.drive.load(Ordering::Acquire) & !SLOT_AWAY {
            0 => None,
            driver => Some(driver),
        }
    }

    /// Whether an executor drives this slot and is not away on the host: the
    /// host may queue a thread that needs an executor here.
    pub fn is_live(&self) -> bool {
        let drive = self.drive.load(Ordering::Acquire);
        drive != 0 && drive & SLOT_AWAY == 0
    }

    /// The record EL1 switched in, if any.
    pub fn current(&self) -> Option<RecordId> {
        RecordId::from_raw(self.current.load(Ordering::Acquire) & !SWITCHED_WAKE)
    }

    fn has_pending_switch_in(&self) -> bool {
        self.current.load(Ordering::Acquire) & SWITCHED_WAKE != 0
    }

    /// Threads EL1 woke onto this slot that have not run yet.
    pub fn queued(&self) -> usize {
        self.len.load(Ordering::Acquire) as usize
    }

    /// CNTVCT when the run queue last became non-empty.
    pub fn queued_since(&self) -> u64 {
        self.queued_since.load(Ordering::Acquire)
    }

    /// The record of the host-loaded thread, if EL1 parked it.
    pub fn host_record(&self) -> Option<RecordId> {
        RecordId::from_raw(self.host_record.load(Ordering::Acquire))
    }

    fn lock_retained_home(&self) -> u32 {
        loop {
            let seq = self.retained_home_seq.load(Ordering::Acquire);
            if seq & 1 == 0
                && self
                    .retained_home_seq
                    .compare_exchange_weak(
                        seq,
                        seq.wrapping_add(1),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                // Order the marker writes after the odd seqlock sequence is visible.
                core::sync::atomic::fence(Ordering::Release);
                return seq;
            }
            core::hint::spin_loop();
        }
    }

    fn unlock_retained_home(&self, old_even_seq: u32) {
        self.retained_home_seq
            .store(old_even_seq.wrapping_add(2), Ordering::Release);
    }

    fn read_retained_home_unlocked(&self) -> RetainedHome {
        match self.retained_home_id.load(Ordering::Relaxed) {
            NIL => RetainedHome::None,
            RETAIN_FIRST_REGISTRATION => RetainedHome::AwaitingRegistration,
            raw => RecordId::from_raw(raw).map_or(RetainedHome::None, |id| {
                RetainedHome::Record(RecordRef {
                    id,
                    incarnation: self.retained_home_incarnation.load(Ordering::Relaxed),
                })
            }),
        }
    }

    fn write_retained_home_unlocked(&self, value: RetainedHome) {
        let (id, incarnation) = match value {
            RetainedHome::None => (NIL, 0),
            RetainedHome::AwaitingRegistration => (RETAIN_FIRST_REGISTRATION, 0),
            RetainedHome::Record(record) => (record.id.raw(), record.incarnation),
        };
        self.retained_home_id.store(id, Ordering::Relaxed);
        self.retained_home_incarnation
            .store(incarnation, Ordering::Relaxed);
    }

    fn set_retained_home(&self, value: RetainedHome) {
        let seq = self.lock_retained_home();
        self.write_retained_home_unlocked(value);
        self.unlock_retained_home(seq);
    }

    fn clear_retained_home_if_record(&self, record: RecordRef) -> bool {
        let seq = self.lock_retained_home();
        let matched = self.read_retained_home_unlocked() == RetainedHome::Record(record);
        if matched {
            self.write_retained_home_unlocked(RetainedHome::None);
        }
        self.unlock_retained_home(seq);
        matched
    }

    /// The home the last host load retained here (#4225, #4258).
    pub fn retained_home(&self) -> RetainedHome {
        loop {
            let seq = self.retained_home_seq.load(Ordering::Acquire);
            if seq & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let value = self.read_retained_home_unlocked();
            core::sync::atomic::fence(Ordering::Acquire);
            if self.retained_home_seq.load(Ordering::Relaxed) == seq {
                return value;
            }
        }
    }

    pub fn state(&self) -> SlotState {
        SlotState::from_raw(self.state.load(Ordering::Acquire))
    }

    /// The zone key of the address space installed on this vCPU.
    pub fn mm(&self) -> u64 {
        self.mm.load(Ordering::Acquire)
    }

    /// The exact live authority of the thread the host loaded on this slot.
    pub fn affinity_source(&self) -> AffinitySource {
        let guest = self.affinity_source.load(Ordering::Acquire);
        let host = self.affinity.load(Ordering::Relaxed);
        AffinitySource::from_retained_raw(host, guest)
    }

    pub fn affinity(&self) -> u64 {
        let source = self.affinity_source();
        if source.is_bound() {
            source.load().unwrap_or(0)
        } else {
            self.affinity.load(Ordering::Relaxed)
        }
    }

    /// Whether the live host-loaded authority excludes this slot's CPU.
    /// An idle or fixture-only slot has no host residency to discharge.
    pub fn affinity_excludes_cpu(&self) -> bool {
        let source = self.affinity_source();
        if !source.is_guest_mapped() {
            return false;
        }
        match (source.load(), self.bound_cpu()) {
            (Some(mask), Some(cpu)) => cpu >= 64 || mask & (1u64 << cpu) == 0,
            (None, Some(_)) => false,
            _ => false,
        }
    }

    /// The guest CPU this slot's executor is bound to, if any.
    pub fn bound_cpu(&self) -> Option<u32> {
        let val = self.cpu.load(Ordering::Acquire);
        if val > 0 { Some(val - 1) } else { None }
    }

    pub fn sgi_target(&self) -> u64 {
        self.sgi_target.load(Ordering::Acquire)
    }

    /// EL1 publishes the SGI routing of its own vCPU.
    pub fn set_sgi_target(&self, target: u64) {
        self.sgi_target.store(target, Ordering::Release);
    }

    /// The `CNTV_CVAL_EL0` EL1 armed (0: disarmed).
    pub fn timer_cval(&self) -> u64 {
        self.timer_cval.load(Ordering::Relaxed)
    }

    pub fn set_timer_cval(&self, cval: u64) {
        self.timer_cval.store(cval, Ordering::Relaxed);
    }

    /// The slot starts a new slice (a switch or a rotation).
    pub fn restart_slice(&self, cntvct: u64) {
        self.queued_since.store(cntvct, Ordering::Release);
    }
}

/// The slot run-queue lock word's holder bit.
const SLOT_LOCK_HELD: u32 = 1;
/// The slot run-queue lock word's enrolment bit: an idle scan found the lock
/// held and gave up on this run queue "for now", so the release owes idle
/// slots another scan ([`ZoneTables::owe_scan_passes`], #3083). Set only
/// while [`SLOT_LOCK_HELD`] is.
const SLOT_LOCK_SCAN_OWED: u32 = 2;

/// The idle slots that released run-queue locks owe another scan (#3083): a
/// scan enrolled on a busy lock (`SLOT_LOCK_SCAN_OWED`) and its release
/// owes every idle slot an SGI, for a scan that already reached WFI. Every
/// lock-taking zone operation takes one, and its caller delivers it in its
/// own venue: folded into the [`WakeEffects`] it sends
/// ([`Self::fold_into`]), or sent slot by slot ([`Self::deliver`]). Those
/// are the only ways to empty it. Dropping one that still owes a pass is a
/// broken invariant, fatal in every build (a panic, which the EL1 and CPL0
/// images make fatal): a forgotten pass is a scan sleeping past work.
#[must_use = "an owed idle-scan pass must be delivered: fold it into the sent WakeEffects or deliver it"]
pub struct OwedPasses {
    // Plain atomics, never loom's: the sink is the caller's own, and a held
    // guard (which borrows it) may move between threads.
    slots: [core::sync::atomic::AtomicU64; ZONE_SLOT_WORDS],
}

impl OwedPasses {
    /// A sink that owes nothing yet.
    pub const fn new() -> Self {
        Self {
            slots: [const { core::sync::atomic::AtomicU64::new(0) }; ZONE_SLOT_WORDS],
        }
    }

    fn owe(&self, slot: SlotId) {
        self.slots[slot.index() / 64].fetch_or(1 << (slot.index() % 64), Ordering::Relaxed);
    }

    /// Whether `slot` is owed a pass.
    pub fn owes(&self, slot: SlotId) -> bool {
        self.slots[slot.index() / 64].load(Ordering::Relaxed) & (1 << (slot.index() % 64)) != 0
    }

    /// Whether no pass is owed.
    pub fn is_empty(&self) -> bool {
        self.slots
            .iter()
            .all(|word| word.load(Ordering::Relaxed) == 0)
    }

    fn take(&self) -> [u64; ZONE_SLOT_WORDS] {
        core::array::from_fn(|index| self.slots[index].swap(0, Ordering::Relaxed))
    }

    /// Fold the owed passes into the SGIs `effects` sends.
    pub fn fold_into(self, effects: &mut WakeEffects) {
        for (word, owed) in effects.sgi.iter_mut().zip(self.take()) {
            *word |= owed;
        }
    }

    /// Deliver each owed pass to `send` (a venue with no [`WakeEffects`],
    /// such as the host's reschedule kick).
    pub fn deliver(self, mut send: impl FnMut(SlotId)) {
        for (word_index, word) in self.take().into_iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if let Some(slot) = SlotId::from_index(word_index * 64 + bit) {
                    send(slot);
                }
            }
        }
    }

    /// Consume the sink of a venue where no idle scan can run (stopped
    /// vCPUs, a one-vCPU fixture), so nothing can be owed. `Err` names an
    /// owed slot: a broken invariant the caller reports through its own
    /// fatal or error path.
    pub fn expect_none(self) -> Result<(), SlotId> {
        let mut owed = None;
        self.deliver(|slot| {
            owed.get_or_insert(slot);
        });
        owed.map_or(Ok(()), Err)
    }
}

impl Default for OwedPasses {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for OwedPasses {
    fn drop(&mut self) {
        // Not a debug assertion: a release build must not forget it either.
        assert!(
            self.is_empty(),
            "an owed idle-scan pass was dropped undelivered"
        );
    }
}

/// A held slot run-queue lock. Its release is the one way the lock word is
/// cleared, and it delivers what the word owes: a release that finds an
/// idle scan enrolled (`SLOT_LOCK_SCAN_OWED`) owes idle slots a scan, into
/// the [`OwedPasses`] the lock was taken with.
pub struct SlotGuard<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    passes: &'a OwedPasses,
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for SlotGuard<'_, C> {
    fn drop(&mut self) {
        let word = self.zone.slots[self.slot.index()]
            .lock
            .swap(0, Ordering::AcqRel);
        if word & SLOT_LOCK_SCAN_OWED != 0 {
            self.zone.owe_scan_passes(self.slot, self.passes);
        }
    }
}

/// Zone event counters (carrier-wide, for tests and diagnostics).
#[repr(C)]
#[cfg_attr(all(test, feature = "loom"), derive(Default))]
pub struct ZoneCounters {
    /// Linear contention tickets abandoned without park or cancellation.
    pub contention_tickets_dropped: AtomicU64,
    /// Explicit ticket cancellations, indexed by CancelReason.
    pub contention_tickets_cancelled: [AtomicU64; 3],
    /// Threads parked by EL1 with a switch to another thread.
    pub el1_parks: AtomicU64,
    /// Threads parked by the host (forwarded or timed waits).
    pub host_parks: AtomicU64,
    /// In-guest switches to a woken thread.
    pub el1_switches: AtomicU64,
    /// Threads EL1 woke onto its run queue.
    pub el1_wakes: AtomicU64,
    /// Threads the host woke.
    pub host_wakes: AtomicU64,
    /// Host claims of parked records, by [`Handback`] (index = raw value).
    pub host_claims: [AtomicU64; 9],
    /// Handbacks at an executor exit: records run in-guest (`Resumed`).
    pub reconcile_resumed: AtomicU64,
    /// Handbacks at an executor exit: woken records that had not run yet.
    pub reconcile_woken: AtomicU64,
    /// Host claims refused because EL1 held the record (a slot kick follows).
    pub el1_held_refusals: AtomicU64,
    /// Record or entry allocation failures.
    pub exhausted: AtomicU64,
    /// Threads EL1 woke onto ANOTHER vCPU slot's run queue (a cross-vCPU
    /// handoff).
    pub el1_cross_wakes: AtomicU64,
    /// Wake SGIs EL1 sent to a vCPU parked in WFI.
    pub el1_sgis: AtomicU64,
    /// Running threads EL1 preempted at a virtual-timer tick.
    pub el1_preemptions: AtomicU64,
    /// Queued threads EL1 moved to an idle vCPU slot at a tick.
    pub el1_migrations: AtomicU64,
    /// Timed waits EL1 ended at their deadline.
    pub el1_timeouts: AtomicU64,
    /// Times a vCPU slot went idle in EL1 (nothing runnable).
    pub el1_idle_entries: AtomicU64,
    /// WFIs an idle vCPU executed.
    pub el1_wfi_entries: AtomicU64,
    /// Idle vCPUs that left the guest for host work (a kick).
    pub el1_idle_exits: AtomicU64,
    /// Woken threads EL1 could not place where they belong, queued on the
    /// waker's slot, which then exits so the host places them.
    pub el1_misplaced: AtomicU64,
    /// Queued threads an idle vCPU took from another slot's run queue.
    pub el1_steals: AtomicU64,
    /// Vcpus that left the guest to serve a queued thread that needs its
    /// executor ([`Handback::Service`]).
    pub el1_service_exits: AtomicU64,
    /// Threads the host queued in the guest: runnable on the host's side
    /// ([`Handback::Service`]), and woken zone threads ready to run at EL0.
    pub host_service_placements: AtomicU64,
    pub host_ready_placements: AtomicU64,
    /// Host placements that forced the target vCPU out to deliver a
    /// reschedule SGI.
    pub host_resched_kicks: AtomicU64,
    /// Threads an executor took from its own slot to serve (a service
    /// adoption), and threads it adopted from its vCPU at an exit.
    pub service_adoptions: AtomicU64,
    pub exit_adoptions: AtomicU64,
    /// Zone threads handed to their host continuation (no vCPU could run
    /// them, or the host asked for them), exit adoptions a racing wake or
    /// retirement took first, and service records whose generation retired.
    pub host_handbacks: AtomicU64,
    pub lost_adoptions: AtomicU64,
    pub stale_services: AtomicU64,
    /// Threads ready at EL0 in another address space than their slot's,
    /// which that slot's executor took off its run queue to load.
    pub foreign_adoptions: AtomicU64,
    /// Queued (not running) threads a host claimant took off a run queue.
    pub host_queue_takes: AtomicU64,
    /// Host executor handoffs: runnable threads an executor took from a host
    /// run queue, and host executors that parked on a run-queue condvar for
    /// work. Zero in steady state where the guest schedules (EL1 plan 1d).
    pub host_queue_claims: AtomicU64,
    pub host_executor_parks: AtomicU64,
    /// Address-space switches EL1 made on a vCPU itself (EL1 increment 2):
    /// installs of another process's address space for a thread it
    /// switched in, and installs it refused because the space's gate was
    /// raised or closed (the thread then went to its executor).
    pub el1_space_switches: AtomicU64,
    pub el1_space_refusals: AtomicU64,
    /// Broadcast ASID invalidations EL1 ran for a foreign-COW publication
    /// before installing an address space.
    pub el1_cow_invalidations: AtomicU64,
    /// Bucket acquisitions ([`ZoneTables::lock`], [`ZoneTables::short_lock`])
    /// whose first attempt found the bucket held: one per contended
    /// acquisition, however long it then waits. The observable "Busy once"
    /// a held-bucket witness orders its release on (#3191).
    pub bucket_contentions: AtomicU64,
    /// Ring-owned thread-group member EL0 crossings refused on a backend (HVF)
    /// that does not yet route native-owned member forwards through the shared
    /// member-service owner (#4118 P0 #1 / #4125).
    pub native_member_forward_refusals: AtomicU64,
    /// Host `GroupStop`/`Control` claims refused for a native-owned record
    /// holding no host zone-wait continuation (§2.1 rule 1, L7b.3a).
    pub native_host_claim_refusals: AtomicU64,
    /// Home-retention or retained-home refresh refusals (#4225, #4258), save
    /// [`RetainedHomeRefusal::Terminal`]: none is expected in any run.
    pub retained_home_refusals: AtomicU64,
    /// Loads refused because their process was already ending
    /// ([`RetainedHomeRefusal::Terminal`]): the executor retires the thread.
    pub retained_home_terminals: AtomicU64,
    /// Times a thread-group leader's registered member moved onto another
    /// lane record (`rehome_entry`): a ring-resident root never does
    /// (#4225, #4258 L7b.4).
    pub leader_rehomes: AtomicU64,
    /// Host zone waits refused because the record is a slot's retained home
    /// (#4258 §2.1 rule 1).
    pub resident_host_parks: AtomicU64,
    /// `Unmanaged` thread births refused on a ring-resident root's process,
    /// whose births are the ring's (#4258 M11).
    pub resident_unmanaged_births: AtomicU64,
    /// Run-queue heads a resident seat drained in place
    /// ([`HeadDemand::Drain`], #4258 §2.1 rule 2).
    pub resident_head_drains: AtomicU64,
    /// Run-queue heads a resident seat refused, by [`ResidentHeadRefusal`]:
    /// each ends the run (#4258 §2.1 rule 2).
    pub resident_head_refusals: AtomicU64,
}

/// [`ZoneTables::retire_exited_space`] found a different address space
/// installed on the slot than the one whose root exit crossed there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignInstalledSpace {
    pub running: u64,
}

/// The zone: every table, as one `repr(C)` object in the shared EL1 region.
/// All-zero bytes are a valid empty zone.
#[repr(C, align(64))]
pub struct ZoneTables<C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    buckets: [ZoneBucket; ZONE_BUCKETS],
    slots: [ZoneSlot; ZONE_SLOTS],
    record_map: [AtomicU64; ZONE_RECORDS.div_ceil(64)],
    entry_map: [AtomicU64; ZONE_ENTRIES.div_ceil(64)],
    /// One bit per slot that is idle in EL1 (a hint; the slot's lock and
    /// state decide).
    idle_map: [AtomicU64; ZONE_SLOTS.div_ceil(64)],
    /// One bit per slot whose run queue is not empty (a hint for stealing;
    /// the slot's lock decides).
    queued_map: [AtomicU64; ZONE_SLOTS.div_ceil(64)],
    pub counters: ZoneCounters,
    entries: [ZoneEntry; ZONE_ENTRIES],
    records: [ZoneRecord<C>; ZONE_RECORDS],
    /// Which address space each vCPU runs: the one occupancy authority
    /// (EL1 increment 2), shared so EL1 publishes its own switches.
    pub occupancy: Occupancy,
    /// Address spaces EL1 may install itself, with their gates.
    pub spaces: AddressSpaces,
    object_waits: [object_wait::ObjectQueue; object_wait::ORIGINAL_OBJECT_WAIT_QUEUES],
    /// Carrier-owned completion handbacks, appended after existing tables.
    completion_handbacks: completion_queue::CompletionQueue,
    completion_consumer: AtomicU32,
    /// Cause-specific MM queues append storage without moving previous fields.
    space_cause_waits: [object_wait::ObjectQueue; object_wait::EXTRA_CAUSE_QUEUES],
    /// Exact delegated-inode completion domain, appended after MM causes.
    delegated_file_waits: [object_wait::ObjectQueue; object_wait::DELEGATED_FILE_WAIT_QUEUES],
    /// Native external service operations retain their own exact-member queue.
    native_service_waits: [object_wait::ObjectQueue; ZONE_RECORDS],
    /// Final retained-control release has an independent progress source.
    member_release_waits: [object_wait::ObjectQueue; ZONE_RECORDS],
    /// IPC data-object and descriptor-table locks have independent sources.
    ipc_lock_release_waits:
        [object_wait::ObjectQueue; object_wait::ipc_release::IPC_LOCK_RELEASE_QUEUES],
    /// A native member's host-object readiness waits (host network sockets).
    native_host_ready_waits: [object_wait::ObjectQueue; ZONE_RECORDS],
    /// Saved host enrollment attempts handed back by the actual queue release.
    object_admission_handbacks:
        [completion_queue::CompletionQueue; object_wait::OBJECT_WAIT_QUEUES],
    /// Indexed owner-only delegated inode callbacks; no guest record is needed.
    delegated_host_pending: [AtomicU64; object_wait::DELEGATED_FILE_WAIT_QUEUES.div_ceil(64)],
    timers: timer_index::Index,
    /// One source for all task/thread births in this carrier. Appended so
    /// previously published tables keep their offsets. Source custody must be
    /// installed before the first host or guest birth, not during admission.
    serial_issuer: process::identity_allocator::SerialIssuerWord,
    mm_issuer: process::identity_allocator::MmIssuerWord,
    /// Installed carrier CPU policy, independent of transient executor slots.
    online_cpus: AtomicU64,
    /// One namespace allocator shared by host and ring; append-only ABI field.
    namespace: process::identity_allocator::NamespaceTable,
    /// Hint only; the Held claim is the custody authority. Appended ABI field.
    held_map: [AtomicU64; ZONE_RECORDS.div_ceil(64)],
    /// Diagnostic samples indexed by the linked entry, without moving shared fields.
    futex_enrollments: [FutexEnrollmentWords; ZONE_ENTRIES],
    /// Per-record and per-slot user/system guest CPU tick ledger. Appended ABI field.
    cpu_ledger: cpu_time::ZoneCpuLedger,
    /// The carrier's `CLOCK_REALTIME` minus counter nanoseconds, the same word
    /// it stamps into vvar pages. Zero until calibrated. Appended ABI field.
    realtime_offset_ns: AtomicU64,
    /// One immutable carrier-lifetime ABI record, shared by every process.
    carrier_capabilities: CarrierCapabilitiesSlot,
    /// The earliest in-ring process alarm and its claimed expiry (#3821).
    /// Appended ABI field.
    process_alarm: process_alarm::ProcessAlarmWord,
    /// One bit per slot asleep over a queue that only a gate release makes
    /// runnable ([`HeadDemand::Gate`], #4258). The release takes every bit.
    /// Appended ABI field.
    gate_sleep_map: [AtomicU64; ZONE_SLOTS.div_ceil(64)],
}

/// Zero is the unstamped state. The writer owns state 1 until it publishes
/// state 2; readers acquire that publication before decoding the words.
#[repr(C)]
pub struct CarrierCapabilitiesSlot {
    state: AtomicU32,
    facts: AtomicU64,
    frequency: AtomicU64,
    policies: AtomicU64,
}

/// The mapped publication protocol is distinct from the decoded value's ABI
/// row. Both layouts enter the ARM and x86 image hash.
pub const CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS: [u64; 7] = [2, 32, 8, 0, 8, 16, 24];
pub use process_alarm::PROCESS_ALARM_WORD_LAYOUT_FACTS;

// Literal wire layout pinned for both image ABIs (ARM EL1 and x86 CPL0).
#[cfg(not(feature = "loom"))]
const _: () = {
    assert!(core::mem::size_of::<CarrierCapabilitiesSlot>() == 32);
    assert!(core::mem::align_of::<CarrierCapabilitiesSlot>() == 8);
    assert!(core::mem::offset_of!(CarrierCapabilitiesSlot, state) == 0);
    assert!(core::mem::offset_of!(CarrierCapabilitiesSlot, facts) == 8);
    assert!(core::mem::offset_of!(CarrierCapabilitiesSlot, frequency) == 16);
    assert!(core::mem::offset_of!(CarrierCapabilitiesSlot, policies) == 24);
};

impl CarrierCapabilitiesSlot {
    /// An unstamped slot that can be used as retained zone storage or as a
    /// 32-byte local staging slot for a bare image.
    pub fn new() -> Self {
        Self {
            state: AtomicU32::new(0),
            facts: AtomicU64::new(0),
            frequency: AtomicU64::new(0),
            policies: AtomicU64::new(0),
        }
    }

    /// # Safety
    /// Only the HAL carrier mint may publish a production record. The caller
    /// must own a stopped carrier or a local staging slot before guest entry.
    pub unsafe fn publish_carrier_capabilities_unchecked(
        &self,
        value: carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
    ) -> bool {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        let facts = (u64::from(value.vcpu_budget().get().get()) << 16)
            | (u64::from(value.cpu_count().get().get()) << 8)
            | value.executors() as u64;
        self.facts.store(facts, Ordering::Relaxed);
        self.frequency
            .store(value.counter_frequency().raw().get(), Ordering::Relaxed);
        self.policies
            .store(value.encode_policies(), Ordering::Relaxed);
        self.state.store(2, Ordering::Release);
        true
    }

    pub fn read(&self) -> Option<carrick_guest_arch::carrier_capabilities::CarrierCapabilities> {
        (self.state.load(Ordering::Acquire) == 2).then_some(())?;
        let facts = self.facts.load(Ordering::Relaxed);
        let frequency = self.frequency.load(Ordering::Relaxed);
        let policies = self.policies.load(Ordering::Relaxed);
        carrick_guest_arch::carrier_capabilities::CarrierCapabilities::decode_from_wire(
            facts, frequency, policies,
        )
    }

    /// The published wire bytes for a bare-image GPA write.
    pub fn encoded(&self) -> Option<[u8; 32]> {
        (self.state.load(Ordering::Acquire) == 2).then_some(())?;
        let mut bytes = [0u8; 32];
        bytes[0..4].copy_from_slice(&2u32.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.facts.load(Ordering::Relaxed).to_ne_bytes());
        bytes[16..24].copy_from_slice(&self.frequency.load(Ordering::Relaxed).to_ne_bytes());
        bytes[24..32].copy_from_slice(&self.policies.load(Ordering::Relaxed).to_ne_bytes());
        Some(bytes)
    }
}

impl Default for CarrierCapabilitiesSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// A fallible acquisition policy for callers that retain work on refusal.
/// Syscall short sections use [`ShortLockWait`] instead: contention alone
/// cannot publish a guest errno or terminate a committed operation.
pub trait LockWait<C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    /// Called after the `attempt`-th failed acquisition; false gives up.
    fn wait(&self, attempt: u32) -> bool;
    /// Mandatory delivery venue when internal unlink holds a completion-enabled
    /// queue. Legacy venues fail closed rather than silently dropping effects.
    fn complete_object_wake(
        &self,
        _zone: &ZoneTables<C>,
        _effects: object_wait::OwnedObjectWakeEffects<'_, C>,
    ) {
        _effects.missing_venue();
    }
}

/// A short-lock wait that cannot refuse contention. Callers must release
/// guards before switching, crossing to a waiter, or dispatching nested work.
pub trait ShortLockWait {
    /// Observe contention and wait for the short holder to finish.
    fn wait_short(&self, attempt: u32);
}

impl<C, W> LockWait<C> for W
where
    C: Copy + Send + Sync + zerocopy::FromZeros,
    W: ShortLockWait,
{
    fn wait(&self, attempt: u32) -> bool {
        self.wait_short(attempt);
        true
    }
}

/// Wait for a short critical section, without a contention refusal.
pub struct ShortLockSpin;
impl ShortLockWait for ShortLockSpin {
    fn wait_short(&self, _attempt: u32) {
        core::hint::spin_loop();
    }
}

/// Decline acquisition after the requested spin budget (zero declines immediately).
/// The caller must retain owned work or choose another placement on refusal.
pub struct BoundedSpin(pub u32);

impl<C: Copy + Send + Sync + zerocopy::FromZeros> LockWait<C> for BoundedSpin {
    fn wait(&self, attempt: u32) -> bool {
        if self.0 == 0 {
            return false;
        }
        core::hint::spin_loop();
        attempt < self.0
    }
}

/// A held bucket lock.
pub struct BucketGuard<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    zone: &'a ZoneTables<C>,
    bucket: usize,
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for BucketGuard<'_, C> {
    fn drop(&mut self) {
        self.zone.buckets[self.bucket]
            .lock
            .store(0, Ordering::Release);
        lock_order::bucket_released();
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> BucketGuard<'_, C> {
    /// The retained zone owning this bucket guard.
    pub fn zone(&self) -> &ZoneTables<C> {
        self.zone
    }

    pub fn bucket(&self) -> usize {
        self.bucket
    }
}

/// What an EL1 wake did besides claiming its waiters: the slots owed a
/// reschedule SGI once the waker released its locks, and whether it had to
/// queue a waiter on its own slot although the waiter belongs elsewhere (the
/// waker then leaves through the host, whose exit hands that thread over).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct WakeEffects {
    /// One bit per slot to send a reschedule SGI to ([`ZoneSlot::sgi_target`]).
    pub sgi: [u64; ZONE_SLOT_WORDS],
    /// A woken thread that no other slot owns was queued on the waker's own
    /// slot, which may not run it at EL0 now but whose executor serves it:
    /// its address space needs the waker's executor, or it is homed on the
    /// waker's slot. The waker must exit to the host. A thread another slot
    /// owns is never misplaced: it goes to that slot, and one whose
    /// affinity excludes the waker's CPU goes to the host
    /// ([`ZoneTables::wake_placed`]).
    pub misplaced: bool,
    /// A woken waiter went to the carrier's completion chain: a
    /// `futex_waitv` waiter (a host park), or one no slot an executor drives
    /// may run whose affinity excludes the waker's CPU. The waker must exit
    /// to the host boundary that settles the chain and hands the waiter to
    /// its continuation.
    pub handed_to_host: bool,
    /// The waker's own run queue gained a thread.
    pub queued_own: bool,
    /// A host waker placed a woken thread straight onto a running slot's
    /// zone run queue (`Placement::Placed`), without handing it back: that
    /// queueing is demand on the slot's CPU, which the host scheduler must
    /// recompute (#4141). A handed-back thread publishes its own demand
    /// where the host places it.
    pub host_placed: bool,
}

impl WakeEffects {
    /// Whether the waker owes the host a boundary: a misplaced thread for
    /// its executor, or a completion chain for it to settle. Both ride
    /// the waker's pending-host-work doorbell.
    pub fn owes_host_boundary(&self) -> bool {
        self.misplaced || self.handed_to_host
    }

    /// Request a return-to-user reschedule through the existing IRQ lane.
    pub fn request_reschedule(&mut self, slot: SlotId) {
        self.push_sgi(slot);
    }
    fn push_sgi(&mut self, slot: SlotId) {
        self.sgi[slot.index() / 64] |= 1 << (slot.index() % 64);
    }

    /// The slots owed a reschedule SGI.
    pub fn sgi_slots(&self) -> impl Iterator<Item = SlotId> + '_ {
        self.sgi.iter().enumerate().flat_map(|(word, bits)| {
            let mut bits = *bits;
            core::iter::from_fn(move || {
                if bits == 0 {
                    return None;
                }
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                SlotId::from_index(word * 64 + bit)
            })
        })
    }
}

/// The waker's own run queue as it was before a wake, read before the
/// bucket lock: whether a thread the wake queues there starts the
/// queue's wait ([`ZoneSlot::queued_since`]).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum WakerQueue {
    /// It was empty: a thread queued on it starts the wait now.
    WasEmpty,
    /// It already held a thread, whose wait keeps its stamp.
    WasOccupied,
    /// Not read (an object-wait completion): a thread queued on it
    /// restamps the wait.
    Unobserved,
}

impl WakerQueue {
    /// Read `slot`'s run queue before the wake.
    pub fn observe<C: Copy + Send + Sync + zerocopy::FromZeros>(
        zone: &ZoneTables<C>,
        slot: SlotId,
    ) -> Self {
        if zone.slot(slot).queued() == 0 {
            Self::WasEmpty
        } else {
            Self::WasOccupied
        }
    }

    fn stamps(self) -> bool {
        !matches!(self, Self::WasOccupied)
    }
}

/// The ISA mechanics a waker's CPU lends [`WakeEffects::apply`]. Everything
/// else about consuming a wake's effects is shared by every ISA.
pub trait WakeMechanics {
    /// Send `slot` a reschedule kick. `false` when the slot has no route
    /// published yet (an ARM slot whose SGI target is still 0), so nothing
    /// was sent.
    fn send_resched(&mut self, slot: SlotId) -> bool;
    /// The waker CPU's counter now, the start of its run queue's wait.
    fn queue_tick(&self) -> u64;
    /// The waker's own run queue gained a thread: arm the deadline that
    /// makes the waker give way to it.
    fn arm_slice_timer(&mut self);
    /// Ring the waker's pending-host-work doorbell: it owes the host a
    /// boundary ([`WakeEffects::owes_host_boundary`]).
    fn mark_pending_host_work(&mut self);
}

impl WakeEffects {
    /// Send the reschedule kicks a wake owes other slots, counting each one
    /// sent in [`ZoneCounters::el1_sgis`].
    pub fn send_kicks<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        zone: &ZoneTables<C>,
        mechanics: &mut impl WakeMechanics,
    ) {
        for slot in self.sgi_slots() {
            if mechanics.send_resched(slot) {
                zone.counters.el1_sgis.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Consume a finished wake's effects on the waker's slot `waker`, after
    /// it released the bucket lock: kick the slots owed a reschedule, start
    /// the wait of a run queue that gained its first thread
    /// ([`WakerQueue`]), owe the host its boundary for a misplaced or
    /// host-handed waiter or for new demand on a host-loaded slot the
    /// neutral scheduler preempts (this one or another), and arm the slice
    /// for a thread queued here. The one consumer every ISA's EL1/CPL0
    /// waker uses (#1941).
    pub fn apply<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        zone: &ZoneTables<C>,
        waker: SlotId,
        before: WakerQueue,
        mechanics: &mut impl WakeMechanics,
    ) {
        self.send_kicks(zone, mechanics);
        if self.queued_own && before.stamps() {
            zone.note_queued_since(waker, mechanics.queue_tick());
        }
        // A woken thread sits here but may not run here, or a waitv waiter
        // is on the completion chain: the exit this causes hands it to the
        // host, which places or resumes it.
        let mut owes_host = self.owes_host_boundary();
        if self.queued_own {
            if zone.slot_host_loaded_on_scheduler(waker) {
                // One owner, no second slice clock for host-loaded slots
                // (#4141): hand the new zone demand to the neutral scheduler
                // through the host boundary instead of arming the ring's
                // competing 2 ms slice clock.
                owes_host = true;
            } else {
                mechanics.arm_slice_timer();
            }
        }
        // The same holds for a thread placed on ANOTHER slot that runs a
        // host-loaded thread under the neutral scheduler's fairness: that
        // slot's EL1 runs no slice clock, and the reschedule SGI it was just
        // sent stays in the guest, where its IRQ decision returns `Served`.
        // Only the host's demand recompute at this waker's boundary can
        // preempt the loaded thread for it (#4142 review P0).
        owes_host |= self
            .sgi_slots()
            .any(|slot| slot != waker && !zone.slot_owes_host_placement_resched(slot));
        if owes_host {
            // One doorbell, whatever the causes: the host settles them all
            // at the one boundary it rings.
            mechanics.mark_pending_host_work();
        }
    }
}

/// A selection whose wake must be committed or returned to the scheduler.
///
/// ```compile_fail,E0382
/// use carrick_sched_core::SwitchedIn;
/// fn duplicate(selection: SwitchedIn) {
///     drop(selection);
///     drop(selection);
/// }
/// ```
///
/// ```compile_fail,unused_must_use
/// #![deny(unused_must_use)]
/// use carrick_sched_core::{OwedPasses, SlotId, ZoneTables};
/// fn ignore_selection(zone: &ZoneTables, slot: SlotId) {
///     zone.switch_in_full(slot, &OwedPasses::new()).unwrap();
/// }
/// ```
#[must_use = "commit the switch-in or return it to the scheduler"]
#[derive(::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct SwitchedIn {
    // Split the optional result so the zone and slot fit in the original
    // stack footprint, even with an arbitrary 64-bit syscall result.
    result: u64,
    zone: usize,
    record: RecordId,
    slot: SlotId,
    has_result: bool,
    /// It is this slot's home record: the host-loaded thread runs again, as
    /// the host believes, and keeps the record (`current`) for its next park.
    pub home: bool,
    consumed: ConsumedWake,
}

impl SwitchedIn {
    /// The selected record's identity, for inspecting its context.
    pub fn record(&self) -> RecordId {
        self.record
    }

    /// Whether the selection would apply a syscall result after admission.
    pub fn has_result(&self) -> bool {
        self.has_result
    }

    fn result(&self) -> Option<u64> {
        self.has_result.then_some(self.result)
    }

    fn belongs_to<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        zone: &ZoneTables<C>,
        slot: SlotId,
    ) -> bool {
        self.zone == core::ptr::from_ref(zone).addr() && self.slot == slot
    }

    fn current_word(&self) -> u32 {
        self.record.raw()
            | if self.consumed.raw().is_some() {
                SWITCHED_WAKE
            } else {
                0
            }
    }
}

/// A wake handback taken by the scheduler. Zero means there is no wake
/// obligation. The one-byte representation keeps the selection compact.
///
/// ```compile_fail,E0382
/// use carrick_sched_core::ConsumedWake;
/// fn duplicate(wake: ConsumedWake) {
///     drop(wake);
///     drop(wake);
/// }
/// ```
///
/// ```compile_fail,unused_must_use
/// #![deny(unused_must_use)]
/// use carrick_sched_core::ConsumedWake;
/// fn discard(make_wake: fn() -> ConsumedWake) {
///     make_wake();
/// }
/// ```
#[must_use = "settle the consumed wake"]
#[derive(::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct ConsumedWake(u8);

impl ConsumedWake {
    const NONE: Self = Self(0);

    const fn of(kind: Handback) -> Self {
        Self(kind as u32 as u8)
    }

    fn raw(&self) -> Option<u32> {
        (self.0 != 0).then_some(u32::from(self.0))
    }

    fn settle(&mut self) {
        self.0 = 0;
    }
}

#[cfg(debug_assertions)]
impl Drop for ConsumedWake {
    fn drop(&mut self) {
        #[cfg(not(target_os = "none"))]
        if self.0 != 0 && std::thread::panicking() {
            return;
        }
        debug_assert!(self.0 == 0, "switched-in wake was not settled");
    }
}

/// Proof that `record` may enter a host zone wait (`ZoneWait::new`), setting
/// the record's incarnation-tagged `host_continuation` word (§2.1 rule 1).
/// Minted only by [`ZoneTables::mint_host_zone_park`].
#[must_use]
pub struct HostZonePark {
    record: RecordRef,
}

impl HostZonePark {
    /// The exact record incarnation covered by this host-wait proof.
    pub fn record(&self) -> RecordRef {
        self.record
    }
}

/// Proof that `record` is `slot`'s current `OnCpu | OnCpuRequested` record with
/// no switched wake, matching incarnation, and matching execution generation.
/// Required by [`ZoneTables::claim_self_yield`] to separate self-yields from
/// external `claim_for_host(Control)` refusals on native-owned records without
/// a host continuation.
///
/// Note (#4283): [`ZoneTables::self_yield_proof`] does not yet prove
/// calling-vCPU identity in the type system (like [`RunningRecord`], any holder
/// of `&ZoneTables` could call it); callers must only mint one from the seat
/// currently executing `slot`. External code still cannot construct the struct
/// directly:
///
/// ```compile_fail,E0451
/// use carrick_sched_core::SelfYieldProof;
/// fn forge<C: Copy + Send + Sync + zerocopy::FromZeros>(
///     running: carrick_sched_core::RunningRecord<'_, C>,
/// ) -> SelfYieldProof<'_, C> {
///     SelfYieldProof { running, generation: 1 }
/// }
/// ```
#[must_use]
pub struct SelfYieldProof<'a, C: Copy + Send + Sync + zerocopy::FromZeros> {
    running: RunningRecord<'a, C>,
    generation: u64,
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> SelfYieldProof<'_, C> {
    /// Queue the proven running record at the head for its host owner.
    pub fn unswitch(self, passes: &OwedPasses) -> bool {
        self.running.unswitch(passes)
    }
}

/// A running record with no outstanding switch-in wake. Only the scheduler
/// can issue this proof, and unswitch revalidates it before publishing.
///
/// ```compile_fail,E0599
/// use carrick_sched_core::{OwedPasses, RecordId, SlotId, ZoneTables};
/// fn bypass(zone: &ZoneTables, slot: SlotId, record: RecordId, passes: &OwedPasses) {
///     zone.unswitch(slot, record, passes);
/// }
/// ```
#[must_use]
pub struct RunningRecord<'a, C: Copy + Send + Sync + zerocopy::FromZeros> {
    zone: &'a ZoneTables<C>,
    record: RecordRef,
    slot: SlotId,
    seq: u32,
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> RunningRecord<'_, C> {
    /// Queue the already-running record at the head for the executor.
    pub fn unswitch(self, passes: &OwedPasses) -> bool {
        self.zone.unswitch_with(
            self.slot,
            self.record.id,
            &SpinForever,
            |from| {
                self.zone.record_ref(self.record.id) == self.record
                    && matches!(from, Claim::OnCpu { seq, .. } | Claim::OnCpuRequested { seq, .. } if seq == self.seq)
                    && !self.zone.has_switched_wake(self.slot, self.record.id)
            },
            || {},
            passes,
        )
    }
}

/// Who performs a wake.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum Waker {
    /// EL1 on `slot`: woken threads go to its run queue.
    El1 { slot: SlotId },
    /// The host, with no current EL1 slot. The operation may place a woken
    /// thread in an eligible guest slot or return an owned host handback.
    Host,
}

/// The outcome of [`ZoneTables::requeue_preempted`].
///
/// A refused requeue leaves the record on no run queue, so the caller owns
/// what happens next: it either still owns the record (it keeps running, or
/// its owner rolls the birth back) or an invariant broke and it fails
/// closed. Before #1100 the refusal was `()`, and a native birth whose claim
/// had moved was silently never queued.
///
/// Ignoring the outcome does not compile under the workspace's
/// `-D warnings`:
/// ```compile_fail
/// #![deny(unused_must_use)]
/// use carrick_sched_core::{OwedPasses, RecordId, SlotId, ZoneTables};
/// fn enqueue(zone: &ZoneTables, slot: SlotId, record: RecordId, passes: &OwedPasses) {
///     zone.requeue_preempted(slot, record, passes);
/// }
/// ```
/// Handling it does:
/// ```
/// #![deny(unused_must_use)]
/// use carrick_sched_core::{OwedPasses, RecordId, SlotId, ZoneTables};
/// fn enqueue(zone: &ZoneTables, slot: SlotId, record: RecordId, passes: &OwedPasses) -> bool {
///     zone.requeue_preempted(slot, record, passes).is_queued()
/// }
/// ```
#[must_use = "a refused requeue leaves the record on no run queue"]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum Requeue {
    /// The record is queued on the slot (claim `Queued`, `Handback::Resumed`).
    Queued,
    /// Not queued: the record held this claim, which is neither this slot's
    /// `OnCpu*` nor `Free`.
    Refused(Claim),
}

impl Requeue {
    pub const fn is_queued(self) -> bool {
        matches!(self, Self::Queued)
    }
}

/// What a guest `sched_yield` owes the CPU its caller runs on (#2354).
///
/// Linux gives the CPU to a runnable thread queued behind the yielder, so a
/// yield is a turn boundary whenever its slot's run queue has a runnable
/// head. Every ISA's yield asks [`ZoneTables::yield_turn`]; only the save
/// and switch that follow a [`Self::Rotate`] are ISA mechanics.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum YieldTurn {
    /// Nothing runnable waits on the slot: the caller keeps the CPU.
    Keep,
    /// A runnable thread waits on the slot: the caller goes to the tail of
    /// the run queue (a preempted requeue) and the head runs.
    Rotate,
}

/// The outcome of a host claim.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum HostClaim {
    /// The host now owns the record (and every queue entry was unlinked).
    Claimed,
    /// EL1 on `slot` holds it; kick the slot, and its executor hands it back.
    El1Held { slot: SlotId },
    /// A producer owns the transfer and will publish readiness or retire
    /// the record. The caller must not resume or free it in the meantime.
    Deferred,
    /// Another party already made it host-owned.
    AlreadyHost,
    /// The park named by the caller is over (`seq` mismatch), or the record
    /// is free or reused.
    Stale,
}

/// Exclusive first-entry executor custody after a service-queue take.
#[must_use = "activation custody must be released or retired"]
pub struct FirstEntryActivation {
    record: RecordRef,
}

impl FirstEntryActivation {
    pub fn record(&self) -> RecordRef {
        self.record
    }
}

/// Exclusive producer custody while routing an unadopted birth.
#[must_use = "first-entry placement custody must be placed or released"]
pub struct FirstEntryPlacement {
    record: RecordRef,
}

/// A service-queue take either carries ordinary host work or exclusive
/// custody of an unadopted birth through its first-entry activation.
pub enum ServiceHead {
    Record(RecordRef),
    FirstEntry(FirstEntryActivation),
}

/// Exclusive mutation authority between claiming a record and publishing
/// host readiness. A deferred wake carries this token, never a bare index.
#[must_use = "a host transfer must finish cleanup and publish or retire"]
pub struct HostTransfer<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    zone: &'a ZoneTables<C>,
    record: RecordRef,
    seq: u32,
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> HostTransfer<'_, C> {
    fn retire(self) {
        self.zone.free_record(self.record.id);
    }

    /// Complete remaining waitv cleanup after releasing all bucket locks,
    /// then publish a ready reference (or retire a cancelled transfer).
    pub fn finish(
        self,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
    ) -> Option<RecordRef> {
        self.zone.unlink_all(self.record.id, wait, completion);
        // A wake that took this transfer under a futex bucket left the
        // record's timer for here, after every bucket is released (#3191).
        self.zone.timers.cancel_record(self.record.id);
        self.publish()
    }

    fn publish(self) -> Option<RecordRef> {
        let rec = self.zone.record(self.record.id);
        // Requests can only advance to host-requested and then cancelled;
        // each failed CAS therefore consumes one of those finite transitions.
        loop {
            let claim = rec.claim();
            // Consume exactly the request observed here. A later request
            // changes Transferring or stays visible on the host-owned record;
            // it cannot be erased by a separate read followed by clear.
            // A service record carries scheduler custody through the host
            // handoff. Keep its interruption alongside that custody until
            // the executor consumes the record, instead of replacing it.
            if !matches!(rec.handback(), Some(Handback::Service))
                && !rec.service_parked()
                && rec.host_wanted.take(self.record.incarnation) == Some(Handback::GroupStop)
                && rec.has_object_operation()
            {
                let _ = rec.store_owner_wake(Handback::GroupStop, None);
            }
            match claim {
                Claim::Transferring { seq, cancelled, .. }
                    if seq == self.seq
                        && (cancelled
                            || (rec.is_cancelled()
                                && rec.object_wait_census().is_some_and(|census| {
                                    census.has_anonymous_edit_operation()
                                }))) =>
                {
                    rec.retire_terminal_metadata_operation();
                    rec.retire_cancelled_anonymous_operation();
                    if rec.holds_custody() {
                        // Cancellation must reach the adapter while its exact
                        // endpoint token is still retained by this incarnation.
                        let _ = rec.store_owner_wake(Handback::Cancelled, None);
                        if rec.cas(claim, rec.ready_host_claim(seq)) {
                            return Some(self.record);
                        }
                    } else {
                        self.retire();
                        return None;
                    }
                }
                Claim::Transferring {
                    seq,
                    cancelled: false,
                    ..
                } if seq == self.seq => {
                    if rec.cas(claim, rec.ready_host_claim(seq)) {
                        return Some(self.record);
                    }
                }
                _ => return None,
            }
        }
    }

    fn place_in_guest(self, except: SlotId, passes: &OwedPasses) -> Result<HostPlacement, Self> {
        let from = Claim::Transferring {
            seq: self.seq,
            cancelled: false,
            host_requested: false,
        };
        match self.zone.place_in_guest(
            self.record.id,
            from,
            Some(except),
            &SpinForever,
            |_| {},
            passes,
        ) {
            Placement::Placed(placement) => Ok(placement),
            Placement::NoSlot | Placement::Lost => Err(self),
        }
    }
}

/// The futex wait a signal claimed, as [`ZoneTables::interrupt_parked_futex`]
/// shows it before the thread can run.
pub struct InterruptedPark<C> {
    /// The saved context of the interrupted call.
    pub context: C,
    /// The counter value the wait would have ended at.
    pub deadline: Option<u64>,
    /// An object wait keeps its own restart custody.
    pub object_operation: bool,
}

/// A wake batch owns deferred host cleanup; guest-queued records carry
/// only their notification identity because their publication is complete.
pub enum WakeRecord<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    Empty,
    Guest(RecordRef),
    Host(HostTransfer<'a, C>),
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> WakeRecord<'_, C> {
    /// Consume a batch entry after dropping its futex bucket locks.
    pub fn take_ready(
        &mut self,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
    ) -> Option<RecordRef> {
        match core::mem::replace(self, Self::Empty) {
            Self::Empty => None,
            Self::Guest(record) => Some(record),
            Self::Host(transfer) => transfer.finish(wait, completion),
        }
    }
}

/// The intrusive link a futex wake chains its collected records through
/// (#3191). `FUTEX_WAKE(n)` is one atomic operation (futex(2)): a wake
/// collects every waiter it wakes under one bucket hold, with no batch limit
/// and no allocation, so a racing waker can never split its count. Only the
/// wake holding the record's `Transferring` custody writes it, between
/// collection and delivery; nothing else reads it.
#[repr(C)]
#[cfg_attr(all(test, feature = "loom"), derive(Default))]
struct WakeLink {
    /// The next collected record ([`WakeChain::key`]): 0 at the tail.
    next: AtomicU64,
    /// This record's park, the `Transferring { seq }` custody it was
    /// collected into.
    seq: AtomicU32,
    /// The waking entry's index, verbatim: a `futex_waitv` index, or any
    /// word a caller parks with (an x86 child wait parks its wake result
    /// there, so every bit is the caller's).
    index: AtomicU32,
    /// Nonzero: the record is a `futex_waitv` park.
    waitv: AtomicU32,
}

/// The wakes one futex wake collected under one bucket hold, chained
/// through their records' [`WakeLink`]s in queue order.
#[derive(Clone, Copy, Default)]
struct WakeChain {
    /// The first record's key ([`Self::key`]): 0 when empty.
    head: u64,
    tail: Option<RecordId>,
    len: u32,
}

impl WakeChain {
    /// A link names one use of one record: its index and the low half of
    /// its incarnation, so a link can never alias a reused record.
    fn key(record: RecordId, incarnation: u64) -> u64 {
        (incarnation << 32) | u64::from(record.0)
    }

    fn decode(key: u64) -> Option<(RecordId, u32)> {
        Some((RecordId::from_raw(key as u32)?, (key >> 32) as u32))
    }
}

/// One wake a futex wake took under a bucket: the record, now in
/// `Transferring { seq }` custody and off the bucket queue.
#[derive(Clone, Copy)]
struct CollectedWake {
    record: RecordId,
    seq: u32,
    index: u64,
    /// A `futex_waitv` park: its thread resumes through its host continuation.
    waitv: bool,
}

/// EL1 wakes collected under one futex bucket, owed placement. The only way
/// to place them is [`Self::release`], which consumes that bucket's guard,
/// then [`ReleasedWakes::deliver`]: no run-queue, timer or completion lock
/// can be taken while the bucket is held. A list dropped with wakes still
/// owed would strand their threads in `Transferring` custody: that is a
/// broken ownership invariant, fatal in every build.
///
/// ```compile_fail,E0599
/// use carrick_sched_core::{WakeList, WakeEffects};
/// fn place_under_bucket(list: WakeList<'_>, effects: &mut WakeEffects) {
///     list.deliver(effects); // only a released list delivers
/// }
/// ```
#[must_use = "release the bucket guard into the list, then deliver it"]
pub struct WakeList<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    zone: &'a ZoneTables<C>,
    bucket: usize,
    waker: SlotId,
    chain: WakeChain,
}

impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> WakeList<'a, C> {
    /// Wakes collected.
    pub fn len(&self) -> usize {
        self.chain.len as usize
    }

    /// Whether nothing was collected.
    pub fn is_empty(&self) -> bool {
        self.chain.len == 0
    }

    /// The collected records, in queue order.
    #[cfg(test)]
    fn records(&self) -> std::vec::Vec<RecordId> {
        let mut records = std::vec::Vec::new();
        let mut key = self.chain.head;
        while let Some((record, _)) = WakeChain::decode(key) {
            records.push(record);
            key = self.zone.record(record).wake.next.load(Ordering::Relaxed);
        }
        records
    }

    /// Drop the bucket's `guard`, the one this list was collected under,
    /// and hand back the wakes for placement.
    pub fn release(self, guard: BucketGuard<'_, C>) -> ReleasedWakes<'a, C> {
        assert!(
            core::ptr::eq(guard.zone, self.zone) && guard.bucket == self.bucket,
            "a wake list releases only the bucket it was collected under"
        );
        drop(guard);
        ReleasedWakes(self)
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for WakeList<'_, C> {
    fn drop(&mut self) {
        #[cfg(not(target_os = "none"))]
        if std::thread::panicking() {
            return;
        }
        assert!(
            self.chain.len == 0,
            "a futex wake list was dropped with wakes still owed"
        );
    }
}

/// A [`WakeList`] whose bucket is released: deliver it.
#[must_use = "deliver the released wakes"]
pub struct ReleasedWakes<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx>(
    WakeList<'a, C>,
);

impl<C: Copy + Send + Sync + zerocopy::FromZeros> ReleasedWakes<'_, C> {
    /// Place every collected wake, reporting what the waker owes in
    /// `effects` ([`WakeEffects::apply`]).
    pub fn deliver(mut self, effects: &mut WakeEffects) {
        let list = &mut self.0;
        let (zone, waker) = (list.zone, list.waker);
        // Queue order: the first collected is placed first.
        while let Some(woken) = zone.unchain(&mut list.chain) {
            zone.deliver_collected(woken, waker, effects);
        }
    }
}

/// What [`ZoneTables::drain_slot`] found on a slot.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct SlotDrain {
    /// Records handed back as woken (the first `woken` of the caller's buffer).
    pub woken: usize,
    /// Records of retired threads, host-owned for the caller to free.
    pub discarded: usize,
    /// The record EL1 switched in, if any.
    pub current: Option<RecordId>,
    /// The record of the host-loaded thread, if EL1 parked it.
    pub host_record: Option<RecordId>,
}

/// The custody a slot other than the waker gives a thread an EL1 wake
/// queues there ([`ZoneTables::owner_candidates`]). Read lock-free it is a
/// hint; under the slot's lock, which every drive change holds, it decides.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
enum OwnerCustody {
    /// Its home slot, while an executor drives it.
    Home,
    /// A slot an executor drives, live or away on the host, on a CPU its
    /// affinity allows.
    Driven,
}

impl OwnerCustody {
    fn holds<C: Copy + Send + Sync + zerocopy::FromZeros>(
        self,
        zone: &ZoneTables<C>,
        slot: SlotId,
        rec: &ZoneRecord<C>,
    ) -> bool {
        let s = zone.slot(slot);
        match self {
            Self::Home => s.driver().is_some(),
            Self::Driven => s.driver().is_some() && rec.allows_cpu(s.cpu.load(Ordering::Relaxed)),
        }
    }
}

/// How [`ZoneTables::place_in_guest`] ended.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
enum Placement {
    Placed(HostPlacement),
    /// No slot in the guest may run it now; its claim is unchanged.
    NoSlot,
    /// Its claim changed meanwhile (a host claimant took it).
    Lost,
}

/// Where [`ZoneTables::place_from_host`] queued a thread.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct HostPlacement {
    pub slot: SlotId,
    /// The slot's vCPU must be forced out to take a reschedule SGI.
    pub resched: bool,
}

/// Native completion custody after a host handback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePlacement {
    Placed(HostPlacement),
    Held,
}

/// Where [`ZoneTables::place_host_handback`] retained a record.
#[derive(Clone, Copy, Debug)]
pub struct HostHandback {
    pub placement: NativePlacement,
    /// The record has no home slot: any live eligible driver may take it.
    pub homeless: bool,
}

/// Effective `CAP_SYS_PTRACE` bit in [`ZoneCredentials::cap_flags`].
pub const ZONE_CRED_CAP_SYS_PTRACE: u32 = 1 << 0;
/// Effective `CAP_DAC_OVERRIDE` bit in [`ZoneCredentials::cap_flags`].
pub const ZONE_CRED_CAP_DAC_OVERRIDE: u32 = 1 << 1;
/// Effective `CAP_DAC_READ_SEARCH` bit in [`ZoneCredentials::cap_flags`].
pub const ZONE_CRED_CAP_DAC_READ_SEARCH: u32 = 1 << 2;

/// Real, effective, saved, and filesystem uid/gid tuple plus dumpable mode and
/// relevant effective capability bits published from a live thread's control
/// slot for ptrace-mode `/proc` access checks and file ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZoneCredentials {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub dumpable: u32,
    pub cap_flags: u32,
}

/// Namespace-scoped identity, member/group IDs, and credentials read from a
/// live zone record's retained supervisor `control_slot` and `lifecycle_page`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZoneNamespaceIds {
    pub namespace: process::identity_allocator::VisibleNamespace,
    pub member: core::num::NonZeroU32,
    pub group: Option<core::num::NonZeroU32>,
    pub credentials: Option<ZoneCredentials>,
}

/// Carrier-scoped reader for the namespace identity, `(member, group)`, and
/// credentials backed by a live zone record's retained supervisor
/// `control_slot` and `lifecycle_page`. Bound per-kernel (or supplied by
/// [`CarrierZoneWake`]), never through a process-global static.
pub trait ZoneNamespaceSource: Send + Sync {
    fn record_namespace_ids(
        &self,
        control_slot: u64,
        lifecycle_page: u64,
    ) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy>;
}

/// Authenticated live zone record matching a namespace member/group lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZoneNamespaceMatch {
    pub reference: RecordRef,
    pub namespace: process::identity_allocator::VisibleNamespace,
    pub tid: u64,
    pub serial: u64,
    pub mm: u64,
    pub member: core::num::NonZeroU32,
    pub group: Option<core::num::NonZeroU32>,
    pub credentials: Option<ZoneCredentials>,
}

/// A carrier-scoped zone a host thread can wake into. A carrier whose zone
/// lives in its own guest RAM (not the process-global tables) registers one
/// with its host IPC owner, so host-side object releases (exit drains)
/// reach the tasks parked in that zone.
pub trait CarrierZoneWake<C: Copy + Send + Sync + zerocopy::FromZeros>: Send + Sync {
    /// The carrier's retained zone tables.
    fn zone(&self) -> &ZoneTables<C>;
    /// Force a reschedule interrupt at `slot`'s guest CPU (the ISA
    /// mechanic). A stopped CPU takes it when it next enters the guest.
    fn resched(&self, slot: SlotId);
    /// The first reschedule this carrier could not deliver since last asked.
    /// The wake's record stays queued, but a halted CPU only runs it if the
    /// interrupt arrives, so the owner of the release must surface this.
    fn take_undelivered(&self) -> Option<WakeUndelivered>;
    /// Read the namespace identity, `(member, group)`, and credentials backed
    /// by a live zone record's supervisor `control_slot` and `lifecycle_page`,
    /// if this carrier retains direct host mappings for them.
    fn record_namespace_ids(
        &self,
        _control_slot: u64,
        _lifecycle_page: u64,
    ) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy> {
        Ok(None)
    }
}

/// A carrier reschedule the ISA mechanic could not deliver (for example a
/// missing APIC route or a failed MSI). A broken invariant, never contention.
#[derive(Debug)]
pub struct WakeUndelivered(pub &'static str);

/// Terminal release owns both alternatives until the scheduler decides.
/// `rollback` runs only after the OnCpu-to-Queued CAS succeeds, under the
/// slot lock and before queue publication. It must use lock-free atomics only:
/// no allocation, lock acquisition, callbacks, wake delivery or blocking Drop.
/// `commit` runs only when no requeue was published; false retains the record.
pub trait RecordRelease {
    fn commit(&mut self) -> bool;
    fn rollback(&mut self);
}

// Stateless releases need no membership/admission rollback.
impl<F: FnMut() -> bool> RecordRelease for F {
    fn commit(&mut self) -> bool {
        self()
    }
    fn rollback(&mut self) {}
}

/// Which owner releases a switched-in record: the host boundary, after which
/// the thread resumes (a pending call replays), or its terminal owner, after
/// which it never returns to user mode.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
enum ReleaseEnd {
    HostBoundary,
    Terminal,
}

/// The outcome of [`ZoneTables::release_current`]: either way the slot
/// holds nothing switched in afterwards.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[must_use = "a requeued record must be settled into its thread's zone wait"]
pub enum CurrentRelease {
    /// The thread is simply running again; its record is retired.
    Released,
    /// The thread is at the SVC of the pending object operation its record
    /// owns, never re-executed: the record is back at the head of the slot's
    /// run queue, still the slot's home record, and the caller settles the
    /// thread into its zone wait on it.
    Requeued,
}

/// The outcome of [`ZoneTables::handback_current`].
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CurrentHandback {
    /// Host-owned: publish it to its thread. Usually [`Handback::Resumed`];
    /// a cancelled pending object operation requires adapter cleanup first.
    HandedBack,
    /// Its thread was retired and the producer already freed its record.
    Retired,
    /// It was not the slot's switched-in record (a protocol violation).
    Lost,
}

/// A record and the incarnation that names one use of it.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::core::cmp::Ord,
    ::core::cmp::PartialOrd,
    ::core::hash::Hash,
)]
pub struct RecordRef {
    pub id: RecordId,
    pub incarnation: u64,
}

impl RecordRef {
    /// Filler for result arrays; never read before the producer writes it.
    pub const PLACEHOLDER: Self = Self {
        id: RecordId::PLACEHOLDER,
        incarnation: 0,
    };
}

/// Allocation of a table index failed.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct Exhausted;

fn mix(mm: u64, uaddr: u64) -> usize {
    let mut h = mm.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (uaddr >> 2);
    h ^= h >> 29;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 32;
    (h as usize) % ZONE_BUCKETS
}

fn mix_entry_words(mm: u64, uaddr: u64, dev: u64, ino: u64) -> usize {
    if ino == 0 {
        return mix(mm, uaddr);
    }
    let mut h = dev.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ ino.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (uaddr >> 2).wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 29;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 32;
    (h as usize) % ZONE_BUCKETS
}

impl ZoneTables<ThreadCtx> {
    /// The bucket that `(mm, uaddr)` hashes to.
    pub fn bucket_of(mm: u64, uaddr: u64) -> usize {
        Self::bucket_of_with_context(mm, uaddr)
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> ZoneTables<C> {
    pub fn carrier_capabilities(
        &self,
    ) -> Option<carrick_guest_arch::carrier_capabilities::CarrierCapabilities> {
        self.carrier_capabilities.read()
    }

    /// Borrow the exact slot used by the guest decoder.
    pub fn carrier_capabilities_slot(&self) -> &CarrierCapabilitiesSlot {
        &self.carrier_capabilities
    }

    pub const fn carrier_capabilities_offset() -> usize {
        core::mem::offset_of!(Self, carrier_capabilities)
    }

    /// ABI fact for image/host layout authentication (#3821): folded into both
    /// image ABI layout hashes so appending or moving `process_alarm` inside
    /// `ZoneTables`'s 64-byte alignment padding cannot go unseen.
    pub const fn process_alarm_offset() -> usize {
        core::mem::offset_of!(Self, process_alarm)
    }

    /// Borrow the carrier's birth source for no longer than this actual zone.
    /// This does not authenticate a host mapping or bind a kernel to a carrier.
    pub const fn serial_issuer(&self) -> process::identity_allocator::SerialIssuer<'_> {
        self.serial_issuer.issuer()
    }

    /// ABI fact for image/host layout authentication, without exposing mutable
    /// issuer storage or a raw-pointer construction path.
    pub const fn serial_issuer_offset() -> usize {
        core::mem::offset_of!(Self, serial_issuer)
    }
    /// Borrow the distinct MM source from this exact retained carrier zone.
    pub const fn mm_issuer(&self) -> process::identity_allocator::MmIssuer<'_> {
        self.mm_issuer.issuer()
    }
    pub const fn namespace(&self) -> &process::identity_allocator::NamespaceTable {
        &self.namespace
    }
    pub const fn namespace_offset() -> usize {
        core::mem::offset_of!(Self, namespace)
    }
    pub const fn mm_issuer_offset() -> usize {
        core::mem::offset_of!(Self, mm_issuer)
    }

    /// Context-independent hashing for an owner's actual saved-context ABI.
    pub fn bucket_of_with_context(mm: u64, uaddr: u64) -> usize {
        mix(mm, uaddr)
    }

    /// The bucket that `key` hashes to. Returns `None` for a misaligned
    /// [`FutexQueueKey::SharedObject`] offset.
    pub fn bucket_of_key(key: FutexQueueKey) -> Option<usize> {
        let (mm, uaddr, dev, ino) = key.into_entry_words()?;
        Some(mix_entry_words(mm, uaddr, dev, ino))
    }
    pub fn record(&self, id: RecordId) -> &ZoneRecord<C> {
        &self.records[id.index()]
    }

    pub fn slot(&self, slot: SlotId) -> &ZoneSlot {
        &self.slots[slot.index()]
    }

    /// Publish the carrier's installed CPU policy before guest entry.
    /// Scheduler CPU IDs are contiguous and the shared mask holds at most 64.
    pub fn publish_carrier_cpu_count(&self, count: usize) {
        let count = count.clamp(1, 64);
        let mask = u64::MAX >> (64 - count);
        self.online_cpus.store(mask, Ordering::Release);
    }

    /// Publish the online CPU mask from the once-only carrier stamp.
    pub fn publish_stamped_carrier_topology(&self) -> Option<usize> {
        let count = usize::from(self.carrier_capabilities()?.cpu_count().get().get());
        self.publish_carrier_cpu_count(count);
        Some(count)
    }

    /// Online carrier CPUs, regardless of whether an executor is busy or idle.
    /// Unpublished topology is unavailable, including on a single-CPU carrier.
    pub fn carrier_affinity_mask(&self) -> Option<u64> {
        let mask = self.online_cpus.load(Ordering::Acquire);
        (mask != 0).then_some(mask)
    }

    pub fn carrier_cpu_count(&self) -> Option<usize> {
        self.carrier_affinity_mask()
            .map(|mask| 64 - mask.leading_zeros() as usize)
    }

    /// A record reference for its current incarnation.
    pub fn record_ref(&self, id: RecordId) -> RecordRef {
        RecordRef {
            id,
            incarnation: self.record(id).incarnation(),
        }
    }

    /// The record currently running on `slot`, if any.
    #[inline]
    pub fn current_record_ref(&self, slot: SlotId) -> Option<RecordRef> {
        self.slot(slot).current().map(|id| self.record_ref(id))
    }

    #[inline]
    pub fn publish_counter_frequency(&self, frequency: carrick_guest_arch::CounterFrequency) {
        self.cpu_ledger.publish_frequency(frequency);
    }

    #[inline]
    pub fn counter_frequency(&self) -> Option<carrick_guest_arch::CounterFrequency> {
        self.cpu_ledger.frequency()
    }

    /// Publish the carrier's realtime calibration. The ring reads only this
    /// word, never a user mapping, for the syscall `CLOCK_REALTIME`.
    #[inline]
    pub fn publish_realtime_offset(&self, offset_ns: u64) {
        self.realtime_offset_ns.store(offset_ns, Ordering::Release);
    }

    /// Publish the carrier's load-time realtime word unless the container's
    /// clock owner already published one: a reload (exec) must not replace a
    /// word that carries a guest clock change.
    #[inline]
    pub fn publish_initial_realtime_offset(&self, offset_ns: u64) {
        let _ = self.realtime_offset_ns.compare_exchange(
            0,
            offset_ns,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }

    /// The published realtime calibration, or `None` before the carrier
    /// calibrated one (a Unix-epoch nanosecond delta is never zero).
    #[inline]
    pub fn realtime_offset(&self) -> Option<u64> {
        Some(self.realtime_offset_ns.load(Ordering::Acquire)).filter(|offset| *offset != 0)
    }

    #[inline]
    pub fn latest_cpu_tick(&self) -> CounterTick {
        self.cpu_ledger.latest_tick()
    }

    #[inline]
    pub fn cpu_enter_ring(&self, slot: SlotId, record: Option<RecordRef>, tick: CounterTick) {
        self.cpu_ledger.enter_ring(slot, record, tick);
    }

    #[inline]
    pub fn cpu_enter_user(&self, slot: SlotId, record: Option<RecordRef>, tick: CounterTick) {
        self.cpu_ledger.enter_user(slot, record, tick);
    }

    #[inline]
    pub fn cpu_bind_record(&self, slot: SlotId, record: RecordRef, tick: CounterTick) {
        self.cpu_ledger.bind_record(slot, record, tick);
    }

    #[inline]
    pub fn cpu_adopt_unadmitted(&self, slot: SlotId, record: RecordRef) {
        self.cpu_ledger.adopt_unadmitted(slot, record);
    }

    #[inline]
    pub fn cpu_leave_slot(&self, slot: SlotId, tick: CounterTick) {
        self.cpu_ledger.leave_slot(slot, tick);
    }

    #[inline]
    pub fn cpu_cross_to_host(&self, slot: SlotId, tick: CounterTick) {
        self.cpu_ledger.cross_to_host(slot, tick);
    }

    #[inline]
    pub fn sample_record_cpu_ticks(
        &self,
        record: RecordRef,
        now: Option<CounterTick>,
    ) -> CpuTickPair {
        self.cpu_ledger.sample_record(record, now)
    }

    #[inline]
    pub fn ratchet_record_cpu_ns(&self, record: RecordRef, nanos: u64) -> u64 {
        self.cpu_ledger.ratchet_record_nanos(record, nanos)
    }

    /// The record `r` names, if that incarnation is still live.
    pub fn live(&self, r: RecordRef) -> Option<&ZoneRecord<C>> {
        let record = self.record(r.id);
        (record.incarnation() == r.incarnation && record.claim() != Claim::Free).then_some(record)
    }

    /// Mint a [`spaces::ForkIntent`] for a live zone record. This is the only
    /// public constructor for `ForkIntent`: a dead or free record returns
    /// `None` so no stale intent can be minted.
    pub fn live_fork_intent(&self, record: RecordRef) -> Option<spaces::ForkIntent> {
        let _live = self.live(record)?;
        Some(spaces::ForkIntent::new(
            record.id,
            spaces::IntentSerial::from_incarnation(record.incarnation),
        ))
    }

    /// Exact-incarnation host readiness. A retired record has no remaining
    /// execution dependency; a live exception owner must finish natively.
    pub fn host_resume_readiness(&self, record: RecordRef) -> Option<bool> {
        self.live(record).map(ZoneRecord::host_resume_ready)
    }

    /// Whether this exact incarnation still requires its native checkpoint.
    pub fn requires_native_entry(&self, record: RecordRef) -> bool {
        self.live(record)
            .is_some_and(ZoneRecord::requires_native_entry)
    }

    /// Take the lock of `bucket`, waiting per `wait`.
    pub fn lock(&self, bucket: usize, wait: &impl LockWait<C>) -> Option<BucketGuard<'_, C>> {
        let lock = &self.buckets[bucket % ZONE_BUCKETS].lock;
        let mut attempt: u32 = 0;
        loop {
            if lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                lock_order::bucket_acquired();
                return Some(BucketGuard {
                    zone: self,
                    bucket: bucket % ZONE_BUCKETS,
                });
            }
            attempt = attempt.saturating_add(1);
            if attempt == 1 {
                self.counters
                    .bucket_contentions
                    .fetch_add(1, Ordering::Relaxed);
            }
            if !wait.wait(attempt) {
                return None;
            }
        }
    }

    /// The one acquisition of a futex word's bucket, for every futex wait
    /// and wake venue on both ISAs (#3191). Every section under it is short
    /// and never switches, crosses or blocks, so a held bucket means "wait
    /// for the holder": contention can never decline a futex call into a
    /// forward, an errno or a run failure.
    pub fn futex_bucket(&self, mm: u64, uaddr: u64) -> BucketGuard<'_, C> {
        self.short_lock(Self::bucket_of_with_context(mm, uaddr), &ShortLockSpin)
    }

    /// Acquire the short bucket lock for `key` (MM-scoped or shared object).
    pub fn futex_bucket_for(&self, key: FutexQueueKey) -> Option<BucketGuard<'_, C>> {
        Some(self.short_lock(Self::bucket_of_key(key)?, &ShortLockSpin))
    }

    /// Acquire a short bucket lock with no contention failure state.
    pub fn short_lock(&self, bucket: usize, wait: &impl ShortLockWait) -> BucketGuard<'_, C> {
        let bucket = bucket % ZONE_BUCKETS;
        let lock = &self.buckets[bucket].lock;
        let mut attempt = 0u32;
        loop {
            if lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                lock_order::bucket_acquired();
                return BucketGuard { zone: self, bucket };
            }
            attempt = attempt.saturating_add(1);
            if attempt == 1 {
                self.counters
                    .bucket_contentions
                    .fetch_add(1, Ordering::Relaxed);
            }
            wait.wait_short(attempt);
        }
    }

    fn alloc_bit(map: &[AtomicU64], limit: usize) -> Option<u32> {
        for (word_index, word) in map.iter().enumerate() {
            let mut current = word.load(Ordering::Relaxed);
            loop {
                // Index 0 is reserved.
                let reserved = if word_index == 0 { 1 } else { 0 };
                let free = !(current | reserved);
                if free == 0 {
                    break;
                }
                let bit = free.trailing_zeros();
                let index = word_index * 64 + bit as usize;
                if index >= limit {
                    break;
                }
                match word.compare_exchange_weak(
                    current,
                    current | (1 << bit),
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return u32::try_from(index).ok(),
                    Err(observed) => current = observed,
                }
            }
        }
        None
    }

    fn free_bit(map: &[AtomicU64], index: u32) {
        let word = index as usize / 64;
        if let Some(word) = map.get(word) {
            word.fetch_and(!(1 << (index % 64)), Ordering::AcqRel);
        }
    }

    /// Allocate a record for `identity`. It starts [`Claim::Free`] with a
    /// fresh incarnation; the allocator owns it until it publishes a park.
    pub fn alloc_record(&self, identity: ThreadIdentity) -> Result<RecordId, Exhausted> {
        let Some(id) = Self::alloc_bit(&self.record_map, ZONE_RECORDS).and_then(RecordId::from_raw)
        else {
            self.counters.exhausted.fetch_add(1, Ordering::Relaxed);
            return Err(Exhausted);
        };
        let record = self.record(id);
        if !record.advance_incarnation() {
            // Never release an exhausted index for another incarnation.
            self.counters.exhausted.fetch_add(1, Ordering::Relaxed);
            return Err(Exhausted);
        }
        record.set_identity(identity);
        // SAFETY: alloc_bit and advance_incarnation give this allocator
        // exclusive custody of the unpublished record before Claim::Free.
        unsafe {
            *record.ctx.get() = C::new_zeroed();
        }
        record.object.reset_completion_flags();
        record.reset_owner_wake_for_alloc();
        record.first_entry.store(NIL, Ordering::Relaxed);
        record.entry_count.store(0, Ordering::Relaxed);
        record.cancelled.clear();
        record.home.store(0, Ordering::Relaxed);
        record.last_slot.store(0, Ordering::Relaxed);
        record.next.store(NIL, Ordering::Relaxed);
        record.host_wanted.clear();
        record.host_continuation.clear();
        record.native_owned.store(0, Ordering::Relaxed);
        self.cpu_ledger.reset_record(id, record.incarnation());
        record.claim.store(Claim::Free.encode(), Ordering::Release);
        Ok(id)
    }

    /// Publish the execution owner before making a freshly allocated record
    /// runnable, or while its running slot adopts an already switched-in root.
    /// An unadopted birth is refused: a native-owned birth is issued by
    /// [`Self::issue_native_birth`], never left at generation 0 (#1100).
    pub fn mark_native_owned(&self, id: RecordId) -> bool {
        let record = self.record(id);
        if record.is_unadopted_birth() {
            return false;
        }
        match record.claim() {
            Claim::Free => {}
            Claim::OnCpu { slot, .. } | Claim::OnCpuRequested { slot, .. }
                if self.slot(slot).current() == Some(id) => {}
            _ => return false,
        }
        record.native_owned.store(1, Ordering::Release);
        true
    }

    /// Commit a native process's thread birth to the ring: issue its first
    /// execution generation and publish its native execution owner together,
    /// before the record is ever runnable. The native process runtime is the
    /// birth's only issuer (#1100): a native birth has no host thread to adopt
    /// it, so it never exists native-owned at generation 0. Refused unless
    /// the record is a freshly allocated, unpublished ([`Claim::Free`])
    /// unadopted birth.
    pub fn issue_native_birth(&self, id: RecordId) -> bool {
        let record = self.record(id);
        if !matches!(record.claim(), Claim::Free) || !record.is_unadopted_birth() {
            return false;
        }
        record
            .generation
            .store(FIRST_EXECUTION_GENERATION, Ordering::Relaxed);
        record.native_owned.store(1, Ordering::Release);
        true
    }

    /// Allocate a record for a thread the host made runnable on its side
    /// ([`Handback::Service`]), host-owned, for [`Self::place_from_host`].
    pub fn alloc_host_runnable(&self, identity: ThreadIdentity) -> Result<RecordId, Exhausted> {
        let id = self.alloc_record(identity)?;
        let seq = self.next_seq(id);
        let rec = self.record(id);
        rec.last_seq.store(seq, Ordering::Relaxed);
        let _ = rec.store_owner_wake(Handback::Service, None);
        rec.claim
            .store(rec.ready_host_claim(seq).encode(), Ordering::Release);
        Ok(id)
    }

    /// The executor of `slot`, stopped at an exit, takes the thread that
    /// needs it from the head of its run queue (host-owned from here): a
    /// service thread, or a thread ready at EL0 in another address space.
    pub fn take_service_head(&self, slot: SlotId, passes: &OwedPasses) -> Option<RecordRef> {
        let guard = self.slot_lock(slot, &SpinForever, passes)?;
        let record = self.runnable_head(slot)?;
        let rec = self.record(record);
        let Claim::Queued { slot: owner, seq } = rec.claim() else {
            return None;
        };
        if owner != slot || !self.needs_executor(slot, rec) {
            return None;
        }
        let identity = self.record_ref(record);
        let transfer = self.begin_host_transfer(identity, Claim::Queued { slot, seq })?;
        self.remove_locked(&guard, record);
        if rec.is_cancelled() && rec.has_adapter_operation() {
            let _ = rec.store_owner_wake(Handback::Cancelled, None);
        }
        drop(guard);
        if rec.handback() == Some(Handback::Service) {
            self.counters
                .service_adoptions
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters
                .foreign_adoptions
                .fetch_add(1, Ordering::Relaxed);
        }
        transfer.publish()
    }

    /// Take the executor's service head. An unadopted birth is published with
    /// its exact incarnation, then acquired as activation custody. Concurrent
    /// current executors may win that custody; stale executors cannot take it.
    pub fn take_service_head_for_executor(
        &self,
        slot: SlotId,
        passes: &OwedPasses,
    ) -> Option<ServiceHead> {
        let guard = self.slot_lock(slot, &SpinForever, passes)?;
        let record = self.runnable_head(slot)?;
        let rec = self.record(record);
        let Claim::Queued { slot: owner, seq } = rec.claim() else {
            return None;
        };
        if owner != slot || !self.needs_executor(slot, rec) {
            return None;
        };
        let identity = self.record_ref(record);
        let transfer = self.begin_host_transfer(identity, Claim::Queued { slot, seq })?;
        self.remove_locked(&guard, record);
        let first_entry = rec.needs_host_first_entry();
        if !first_entry && rec.is_cancelled() && rec.has_adapter_operation() {
            let _ = rec.store_owner_wake(Handback::Cancelled, None);
        }
        drop(guard);
        if first_entry {
            let published = transfer.publish()?;
            self.claim_current_first_entry_activation(published)
                .map(ServiceHead::FirstEntry)
        } else {
            let published = transfer.publish()?;
            if rec.handback() == Some(Handback::Service) {
                self.counters
                    .service_adoptions
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.counters
                    .foreign_adoptions
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(ServiceHead::Record(published))
        }
    }

    /// Relinquish activation custody without retiring the record.
    pub fn release_first_entry_activation(&self, custody: FirstEntryActivation) -> bool {
        let record = custody.record;
        self.live(record).is_some_and(|rec| {
            let current = rec.claim();
            first_entry_transition(current, FirstEntryOperation::Release)
                .is_some_and(|next| rec.cas(current, next))
        })
    }

    /// Authenticate executor-local custody of a current record that did not
    /// come through a service queue. If a concurrent publisher linked it,
    /// custody is refused and the record remains deliverable from that queue.
    pub fn claim_current_first_entry_activation(
        &self,
        record: RecordRef,
    ) -> Option<FirstEntryActivation> {
        self.acquire_first_entry(record, FirstEntryOperation::MintActivation)?;
        Some(FirstEntryActivation { record })
    }

    fn acquire_first_entry(
        &self,
        record: RecordRef,
        operation: FirstEntryOperation,
    ) -> Option<Claim> {
        let rec = self.record(record.id);
        let current = Claim::FirstEntryHost {
            incarnation: record.incarnation,
        };
        if rec.claim() != current {
            return None;
        }
        let owned = first_entry_transition(current, operation)?;
        #[cfg(all(test, not(feature = "loom")))]
        if operation == FirstEntryOperation::MintActivation {
            tests::pause_activation_mint(self as *const Self as usize, record);
        }
        // The expected word contains the exact epoch. A stale caller cannot
        // transiently acquire a replacement or consume its service delivery.
        if !rec.cas(current, owned) {
            return None;
        }
        if operation == FirstEntryOperation::AdmitPlacement && rec.is_cancelled() {
            let _ = rec.release_first_entry_claim(owned);
            return None;
        }
        rec.apply_first_entry_request(record.incarnation);
        Some(owned)
    }

    /// Retire an exclusively owned first-entry record. Refuse if any run
    /// queue still links it; freeing linked storage would corrupt the queue.
    pub fn free_first_entry_activation(&self, custody: FirstEntryActivation) -> bool {
        let record = custody.record;
        let Some(rec) = self.live(record) else {
            return false;
        };
        let current = rec.claim();
        let Some(Claim::Retiring { incarnation }) =
            first_entry_transition(current, FirstEntryOperation::Retire)
        else {
            return false;
        };
        if !rec.cas(current, Claim::Retiring { incarnation }) {
            return false;
        }
        self.finish_retiring_record(record);
        true
    }

    pub fn claim_first_entry_placement(&self, record: RecordRef) -> Option<FirstEntryPlacement> {
        self.acquire_first_entry(record, FirstEntryOperation::AdmitPlacement)?;
        Some(FirstEntryPlacement { record })
    }

    pub fn place_first_entry(
        &self,
        custody: FirstEntryPlacement,
        passes: &OwedPasses,
    ) -> Result<HostPlacement, FirstEntryPlacement> {
        let from = Claim::Placing {
            incarnation: custody.record.incarnation,
            host_requested: false,
        };
        self.record(custody.record.id)
            .apply_first_entry_request(custody.record.incarnation);
        if let Some(placement) = self.place_from_claim(custody.record.id, from, passes) {
            return Ok(placement);
        }
        // A requested placement still belongs to this producer. Preserve
        // that custody through fallback publication, including the wakeup
        // debt, instead of exposing Host between release and requeue.
        let rec = self.record(custody.record.id);
        if let Some(slot) = rec.last_slot() {
            rec.apply_first_entry_request(custody.record.incarnation);
            let requested = Claim::Placing {
                incarnation: custody.record.incarnation,
                host_requested: true,
            };
            if let Some(placement) = self
                .requeue_from_claim(slot, custody.record.id, from, passes)
                .or_else(|| self.requeue_from_claim(slot, custody.record.id, requested, passes))
            {
                return Ok(placement);
            }
        }
        Err(custody)
    }

    pub fn release_first_entry_placement(&self, custody: FirstEntryPlacement) -> bool {
        self.live(custody.record).is_some_and(|rec| {
            rec.release_first_entry_claim(Claim::Placing {
                incarnation: custody.record.incarnation,
                host_requested: false,
            })
        })
    }

    /// Whether `record`'s affinity allows the guest CPU `slot` is bound to.
    pub fn record_allows_slot(&self, record: RecordId, slot: SlotId) -> bool {
        self.record(record)
            .allows_cpu(self.slot(slot).cpu.load(Ordering::Relaxed))
    }

    /// Queue the host-owned `record` back on `slot`, whether or not the slot
    /// is live: a service thread no other slot will take waits for this
    /// slot's driver, which is away on the host or about to drive it.
    /// Deliver the returned reschedule receipt when its vCPU is in the guest.
    pub fn requeue_on(
        &self,
        slot: SlotId,
        record: RecordId,
        passes: &OwedPasses,
    ) -> Option<HostPlacement> {
        let from = self.record(record).claim();
        if !matches!(from, Claim::Host { .. } | Claim::FirstEntryHost { .. }) {
            return None;
        }
        self.requeue_from_claim(slot, record, from, passes)
    }

    fn requeue_from_claim(
        &self,
        slot: SlotId,
        record: RecordId,
        from: Claim,
        passes: &OwedPasses,
    ) -> Option<HostPlacement> {
        let Placement::Placed(placement) =
            self.requeue_claimed(slot, record, from, &SpinForever, || true, |_| {}, passes)
        else {
            return None;
        };
        if placement.resched {
            self.owe_resched(slot);
            self.counters
                .host_resched_kicks
                .fetch_add(1, Ordering::Relaxed);
        }
        Some(placement)
    }

    /// Queue `record`, moved from claim `from`, on `slot` whether or not the
    /// slot is in the guest, waiting for its lock by `wait`. `admits` decides
    /// under that lock, which every drive change holds ([`ZoneSlot::drive`]),
    /// whether the slot still takes it ([`Placement::NoSlot`] if not).
    /// `claimed` runs after the claim swap, before the record is visible on
    /// the queue. [`HostPlacement::resched`]: the slot runs a thread or
    /// sleeps in WFI and owes a reschedule; the caller delivers it in its own
    /// venue.
    #[allow(clippy::too_many_arguments)]
    fn requeue_claimed(
        &self,
        slot: SlotId,
        record: RecordId,
        from: Claim,
        wait: &impl LockWait<C>,
        admits: impl FnOnce() -> bool,
        claimed: impl FnOnce(&ZoneRecord<C>),
        passes: &OwedPasses,
    ) -> Placement {
        let Some(guard) = self.slot_lock(slot, wait, passes) else {
            return Placement::NoSlot;
        };
        if !admits() {
            return Placement::NoSlot;
        }
        let rec = self.record(record);
        if !rec.cas(
            from,
            Claim::Queued {
                slot,
                seq: rec.parked_sequence(from),
            },
        ) {
            return Placement::Lost;
        }
        claimed(rec);
        self.push_locked(&guard, record, None);
        // WFI admission takes this same lock and refuses a nonempty queue.
        // Queue publication and its wake debt therefore cannot miss sleep.
        let resched = matches!(
            self.slot(slot).state(),
            SlotState::Running | SlotState::IdleWfi
        );
        Placement::Placed(HostPlacement { slot, resched })
    }

    /// Executor `driver` (never 0, never with [`SLOT_AWAY`]) drives `slot`
    /// from now on: it loaded a thread there, or waits in the guest on it,
    /// and comes back to the slot at every exit. This is the only way a slot
    /// becomes live; another executor that drove it before has lost it.
    pub fn drive(&self, slot: SlotId, driver: u64, passes: &OwedPasses) {
        debug_assert!(driver != 0 && driver & SLOT_AWAY == 0);
        if let Some(_guard) = self.slot_lock(slot, &SpinForever, passes) {
            self.slot(slot).drive.store(driver, Ordering::Release);
        }
    }

    /// Executor `driver` is about to wait on the host with `slot`'s vCPU
    /// stopped and its guest CPU lent (a blocking host wait): until
    /// [`Self::step_back`] no placement chooses the slot, and every thread
    /// queued there leaves as for [`Self::leave_slot`]. The slot stays
    /// `driver`'s: a service thread no live slot takes may wait here for it
    /// ([`Self::requeue_on`]). False (nothing done) if `driver` does not
    /// drive the slot.
    pub fn step_away(
        &self,
        slot: SlotId,
        driver: u64,
        take: &mut impl FnMut(RecordRef),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) -> bool {
        let s = self.slot(slot);
        {
            let Some(_guard) = self.slot_lock(slot, &SpinForever, passes) else {
                return false;
            };
            if s.driver() != Some(driver) {
                return false;
            }
            s.drive.store(driver | SLOT_AWAY, Ordering::Release);
        }
        self.vacate(slot, take, placed, passes);
        true
    }

    /// Run `body` holding `slot`'s timer tree lock, as a guest CPU inside a
    /// timer read (`first_timer`) holds it. A fixture for a stop inside that
    /// critical section (#4197).
    #[cfg(feature = "test-support")]
    pub fn fixture_with_slot_timers_held<R>(&self, slot: SlotId, body: impl FnOnce() -> R) -> R {
        self.timers
            .with_tree_held(timer_index::Serving::SlotTimer(slot), body)
    }

    /// The vCPU of `slot` leaves the guest for the host run queue with no
    /// guest idle entry of its own (the x86 boot CPU while its executor
    /// waits on the host, #3563), so nothing serves the slot's timer until
    /// it comes back. Its timed parks move to the carrier deadline heap,
    /// where a CPU in the guest adopts each one its thread may run on
    /// ([`Self::adopt_carrier_deadlines`]). The slot's own host record's
    /// park stays: its host continuation owns that wait. A park no other CPU
    /// may adopt waits there for this slot's own next timer check, which
    /// comes no later than the hardware deadline the slot armed for its
    /// earliest park. Returns the parks moved, for the caller to resched the
    /// CPUs that may adopt them.
    pub fn lend_slot_timers(&self, slot: SlotId) -> usize {
        let serving = timer_index::Serving::SlotTimer(slot);
        if self.timers.heap_len(serving) == 0 {
            return 0;
        }
        let home = self.slot(slot).host_record();
        let lent = self.timers.lend(
            serving,
            timer_index::Serving::CarrierDeadline,
            |ticket| self.timer_ticket_live(ticket),
            |ticket| Some(ticket.record.id) != home,
        );
        // Pairs with the fence in [`Self::affinity_change_effects`]: either
        // an affinity change sees these parks pending and prompts the CPUs
        // it now allows, or the adopters this lend prompts read its mask.
        core::sync::atomic::fence(Ordering::SeqCst);
        lent
    }

    /// Whether the carrier deadline heap holds a park no guest timer serves.
    pub fn carrier_deadlines_pending(&self) -> bool {
        self.timers.heap_len(timer_index::Serving::CarrierDeadline) != 0
    }

    /// The guest CPU of `slot`, at its timer check, takes over every park in
    /// the carrier deadline heap whose thread may run on it: its own timer
    /// serves them from now on. Only a carrier with no host deadline server
    /// (x86 CPL0) calls this; there, only a slot whose CPU left the guest
    /// ([`Self::lend_slot_timers`]) fills that heap. Runs in the guest venue,
    /// where every thread's affinity is readable. Returns the parks adopted.
    pub fn adopt_carrier_deadlines(&self, slot: SlotId) -> usize {
        if !self.carrier_deadlines_pending() {
            return 0;
        }
        self.timers.lend(
            timer_index::Serving::CarrierDeadline,
            timer_index::Serving::SlotTimer(slot),
            |ticket| self.timer_ticket_live(ticket),
            // The rule a wake's placement uses: an affinity this venue cannot
            // read excludes no CPU.
            |ticket| {
                !self
                    .record(ticket.record.id)
                    .excludes_cpu(self.slot(slot).cpu.load(Ordering::Relaxed))
            },
        )
    }

    /// Executor `driver` is back from the host wait [`Self::step_away`]
    /// began, with its guest CPU: placements may choose `slot` again, if it
    /// still drives it.
    pub fn step_back(&self, slot: SlotId, driver: u64, passes: &OwedPasses) {
        let s = self.slot(slot);
        if let Some(_guard) = self.slot_lock(slot, &SpinForever, passes)
            && s.driver() == Some(driver)
        {
            s.drive.store(driver, Ordering::Release);
        }
    }

    /// Executor `driver` stops driving `slot`: its vCPU's mailbox lease moved
    /// on, or it parks with no guest CPU (a spare) and will not come back to
    /// the vCPU. If it still drives the slot (nobody took it over since) and
    /// the vCPU is stopped, the slot stops taking threads and every thread
    /// queued there leaves: threads ready at EL0 straight to other slots
    /// (their reschedules to `placed`), the rest host-owned, passed to `take`
    /// for the caller to place or hand back. False if another executor
    /// drives it now, the vCPU is running, or a switched record still needs
    /// this driver. A current record and its driver are one state-machine
    /// state: callers must retain the lease when this transition is refused.
    #[must_use]
    pub fn leave_slot(
        &self,
        slot: SlotId,
        driver: u64,
        take: &mut impl FnMut(RecordRef),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) -> bool {
        let s = self.slot(slot);
        {
            let Some(_guard) = self.slot_lock(slot, &SpinForever, passes) else {
                return false;
            };
            if s.driver() != Some(driver) || s.state().in_guest() || s.current().is_some() {
                return false;
            }
            s.drive.store(0, Ordering::Release);
        }
        self.vacate(slot, take, placed, passes);
        true
    }

    fn vacate(
        &self,
        slot: SlotId,
        take: &mut impl FnMut(RecordRef),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) {
        // Threads ready at EL0 move straight to other slots; what stays needs
        // an executor (a service thread, or one the host asked for).
        let _ = self.relocate(
            slot,
            None,
            &mut |record, discard| {
                if discard {
                    self.free_record(record.id);
                } else {
                    take(record);
                }
            },
            placed,
            passes,
        );
        let _ = self.drain_slot(
            slot,
            &mut |record, discard| {
                if discard {
                    self.free_record(record.id);
                } else {
                    take(record);
                }
            },
            passes,
        );
    }

    /// The executor of `slot`, stopped at an exit, takes back every queued
    /// thread the host asked for while EL1 held it (its claim was refused
    /// and the slot kicked): host-owned, passed to `take` for the caller to
    /// hand to its thread's host continuation, where the host acts on it.
    pub fn take_host_wanted(
        &self,
        slot: SlotId,
        take: &mut impl FnMut(RecordRef),
        passes: &OwedPasses,
    ) -> usize {
        let Some(guard) = self.slot_lock(slot, &SpinForever, passes) else {
            return 0;
        };
        let mut taken = 0;
        let mut cursor = self.slot(slot).head.load(Ordering::Acquire);
        while cursor != NIL {
            let record = RecordId(cursor);
            let rec = self.record(record);
            cursor = rec.next.load(Ordering::Relaxed);
            if !rec.owes_host_drain() {
                continue;
            }
            let Claim::Queued { slot: owner, seq } = rec.claim() else {
                continue;
            };
            let identity = self.record_ref(record);
            if owner == slot
                && let Some(transfer) =
                    self.begin_host_transfer(identity, Claim::Queued { slot, seq })
            {
                self.remove_locked(&guard, record);
                if rec.is_cancelled() {
                    let _ = rec.store_owner_wake(Handback::Cancelled, None);
                } else if !matches!(rec.handback(), Some(Handback::Resumed | Handback::Service)) {
                    // A pending native service goes to its host continuation
                    // with its owner's handback as it is: `store_owner_wake`
                    // returns `ServiceParked` without storing.
                    let _ = rec.store_owner_wake(Handback::Woken, None);
                }
                taken += 1;
                if let Some(ready) = transfer.publish() {
                    take(ready);
                }
            }
        }
        taken
    }

    /// The executor of `slot`, stopped at an exit, frees the records on its
    /// run queue whose threads the host retired while EL1 held them.
    pub fn sweep_cancelled(&self, slot: SlotId, passes: &OwedPasses) -> usize {
        let Some(guard) = self.slot_lock(slot, &SpinForever, passes) else {
            return 0;
        };
        let mut freed = 0;
        let mut cursor = self.slot(slot).head.load(Ordering::Acquire);
        while cursor != NIL {
            let record = RecordId(cursor);
            let rec = self.record(record);
            cursor = rec.next.load(Ordering::Relaxed);
            if !rec.is_cancelled() || rec.needs_native_checkpoint() {
                continue;
            }
            let Claim::Queued { slot: owner, seq } = rec.claim() else {
                continue;
            };
            if owner == slot
                && let Some(transfer) =
                    self.begin_host_transfer(self.record_ref(record), Claim::Queued { slot, seq })
            {
                self.remove_locked(&guard, record);
                rec.retire_terminal_metadata_operation();
                let _ = rec.store_owner_wake(Handback::Cancelled, None);
                transfer.retire();
                freed += 1;
            }
        }
        freed
    }

    /// Free a record its owner is done with (the host after loading it, or a
    /// party that allocated it and never published a park).
    pub fn free_record(&self, id: RecordId) {
        let record = self.record(id);
        record.retire_terminal_metadata_operation();
        record.retire_cancelled_anonymous_operation();
        // A pending operation owns an external endpoint pin. Keep this
        // record reachable until its adapter consumes/cancels that token;
        // recycling it would lose the only completion authority. A service
        // park owns its record until its resume.
        if record.holds_custody() {
            return;
        }
        self.timers.cancel_record(id);
        record.claim.store(Claim::Free.encode(), Ordering::Release);
        if record.advance_incarnation() {
            Self::free_bit(&self.record_map, id.raw());
        }
    }

    fn finish_retiring_record(&self, identity: RecordRef) {
        let id = identity.id;
        let record = self.record(id);
        record.retire_terminal_metadata_operation();
        if record.holds_custody() {
            return;
        }
        self.timers.cancel_record(id);
        let current = Claim::Retiring {
            incarnation: identity.incarnation,
        };
        let Some(next) = first_entry_transition(current, FirstEntryOperation::FinishRetire) else {
            return;
        };
        if !record.cas(current, next) {
            return;
        }
        if record.advance_incarnation() {
            Self::free_bit(&self.record_map, id.raw());
        }
    }

    fn entry(&self, id: u32) -> &ZoneEntry {
        &self.entries[id as usize]
    }

    fn link_tail(&self, guard: &BucketGuard<'_, C>, entry_id: u32) {
        let bucket = &self.buckets[guard.bucket];
        let entry = self.entry(entry_id);
        let tail = bucket.tail.load(Ordering::Relaxed);
        entry.prev.store(tail, Ordering::Relaxed);
        entry.next.store(NIL, Ordering::Relaxed);
        entry.bucket.store(guard.bucket as u32, Ordering::Relaxed);
        if tail == NIL {
            bucket.head.store(entry_id, Ordering::Relaxed);
        } else {
            self.entry(tail).next.store(entry_id, Ordering::Relaxed);
        }
        bucket.tail.store(entry_id, Ordering::Relaxed);
        bucket.len.fetch_add(1, Ordering::Relaxed);
    }

    fn unlink(&self, guard: &BucketGuard<'_, C>, entry_id: u32) {
        let bucket = &self.buckets[guard.bucket];
        let entry = self.entry(entry_id);
        let prev = entry.prev.load(Ordering::Relaxed);
        let next = entry.next.load(Ordering::Relaxed);
        if prev == NIL {
            bucket.head.store(next, Ordering::Relaxed);
        } else {
            self.entry(prev).next.store(next, Ordering::Relaxed);
        }
        if next == NIL {
            bucket.tail.store(prev, Ordering::Relaxed);
        } else {
            self.entry(next).prev.store(prev, Ordering::Relaxed);
        }
        entry.prev.store(NIL, Ordering::Relaxed);
        entry.next.store(NIL, Ordering::Relaxed);
        bucket.len.fetch_sub(1, Ordering::Relaxed);
    }

    /// Queue `record` on `(mm, uaddr)` in the bucket `guard` holds (which
    /// must be `bucket_of(mm, uaddr)`), as entry `index` of the park `seq`.
    /// The caller publishes the park ([`Self::publish_park`]) after every
    /// entry is queued, still holding the lock(s).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        guard: &BucketGuard<'_, C>,
        record: RecordId,
        seq: u32,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        index: u32,
    ) -> Result<(), Exhausted> {
        self.enqueue_observed(guard, record, seq, mm, uaddr, bitset, index, None)
    }

    /// Link an entry with the compare evidence its caller already holds.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_observed(
        &self,
        guard: &BucketGuard<'_, C>,
        record: RecordId,
        seq: u32,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        index: u32,
        enrollment: Option<FutexEnrollment>,
    ) -> Result<(), Exhausted> {
        self.enqueue_observed_for(
            guard,
            record,
            seq,
            FutexQueueKey::Mm { mm, uaddr },
            bitset,
            index,
            enrollment,
        )
    }

    /// Link an entry for `key` (MM-scoped or object-scoped `MAP_SHARED`).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_observed_for(
        &self,
        guard: &BucketGuard<'_, C>,
        record: RecordId,
        seq: u32,
        key: FutexQueueKey,
        bitset: u32,
        index: u32,
        enrollment: Option<FutexEnrollment>,
    ) -> Result<(), Exhausted> {
        let Some((mm, uaddr, object_dev, object_ino)) = key.into_entry_words() else {
            return Err(Exhausted);
        };
        let Some(entry_id) = Self::alloc_bit(&self.entry_map, ZONE_ENTRIES) else {
            self.counters.exhausted.fetch_add(1, Ordering::Relaxed);
            return Err(Exhausted);
        };
        let entry = self.entry(entry_id);
        entry.record.store(record.raw(), Ordering::Relaxed);
        entry.seq.store(seq, Ordering::Relaxed);
        entry.mm.store(mm, Ordering::Relaxed);
        entry.uaddr.store(uaddr, Ordering::Relaxed);
        entry.object_dev.store(object_dev, Ordering::Relaxed);
        entry.object_ino.store(object_ino, Ordering::Relaxed);
        entry.bitset.store(bitset, Ordering::Relaxed);
        entry.index.store(index, Ordering::Relaxed);
        let rec = self.record(record);
        entry
            .sibling
            .store(rec.first_entry.load(Ordering::Relaxed), Ordering::Relaxed);
        rec.first_entry.store(entry_id, Ordering::Relaxed);
        rec.entry_count.fetch_add(1, Ordering::Relaxed);
        self.futex_enrollments[entry_id as usize].store(enrollment);
        self.link_tail(guard, entry_id);
        Ok(())
    }

    /// The sequence number of `record`'s next park.
    pub fn next_seq(&self, record: RecordId) -> u32 {
        let seq = self
            .record(record)
            .last_seq
            .load(Ordering::Relaxed)
            .wrapping_add(1);
        if seq == 0 { 1 } else { seq }
    }

    /// Publish a privately allocated `record` as parked under `seq`. The
    /// caller wrote the context and queued every entry, and still holds the
    /// lock of every bucket it queued on. A switched-in running record must
    /// use [`Self::publish_guest_park`] to arbitrate with host requests.
    pub fn publish_park(&self, record: RecordId, seq: u32) {
        let rec = self.record(record);
        if rec.service_parked() {
            return;
        }
        let timer = rec.deadline().and_then(|deadline| {
            self.timers
                .admission(self.record_ref(record), seq, deadline)
        });
        // This allocation has not been exposed to a host requester.
        rec.host_wanted.clear();
        rec.last_seq.store(seq, Ordering::Relaxed);
        let _ = rec.clear_owner_handback_for_park();
        rec.claim
            .store(Claim::Parked { seq }.encode(), Ordering::Release);
        if let Some(timer) = timer {
            self.timers.activate(timer);
        }
    }

    /// Publish an object-queue park from the exact claim its enrollment
    /// observed. A host request may move a running record OnCpu ->
    /// OnCpuRequested without the queue lock; that request closes park
    /// admission, so a lost CAS publishes nothing and the caller withdraws.
    #[must_use]
    pub(crate) fn publish_object_park(&self, record: RecordId, seq: u32, from: Claim) -> bool {
        let rec = self.record(record);
        if !matches!(from, Claim::Free | Claim::OnCpu { .. }) {
            return false;
        }
        let timer = rec.deadline().and_then(|deadline| {
            self.timers
                .admission(self.record_ref(record), seq, deadline)
        });
        let Some(previous_handback) = rec.clear_owner_handback_for_park() else {
            return false;
        };
        let previous_seq = rec.last_seq.load(Ordering::Relaxed);
        rec.last_seq.store(seq, Ordering::Relaxed);
        if !rec.cas(from, Claim::Parked { seq }) {
            // The requester published its intent before its CAS; keep it for
            // the running owner's exit, exactly as `publish_guest_park` does.
            rec.last_seq.store(previous_seq, Ordering::Relaxed);
            rec.restore_owner_handback_after_failed_park(previous_handback);
            return false;
        }
        // A request satisfied before this park is consumed by it. A host
        // claiming the new Parked state stores its own handback reason.
        rec.host_wanted.clear();
        if let Some(timer) = timer {
            self.timers.activate(timer);
        }
        true
    }

    /// [`Self::publish_object_park`] for a retained deferral
    /// ([`object_wait::ObjectWaitGuard::park_retained_rechecked`]): the
    /// record keeps its handback and deadline, and no timer is armed (its
    /// wait already ended; only the queue's release ends this park).
    /// The deferral undoes the switch-in that found its install refused, so
    /// the wake that switch-in consumed (`consumed`) goes back on the record
    /// before the park publishes, and its next switch-in delivers it (#3519).
    pub(crate) fn publish_retained_park(
        &self,
        record: RecordId,
        seq: u32,
        from: Claim,
        consumed: &ConsumedWake,
    ) -> bool {
        if !matches!(from, Claim::OnCpu { .. }) {
            return false;
        }
        let rec = self.record(record);
        let returned = rec.return_consumed_wake(consumed);
        if self.publish_link_park(record, seq, from, None) {
            return true;
        }
        if returned {
            rec.retake_consumed_wake();
        }
        false
    }

    /// [`Self::publish_retained_park`] for a record that is running, not one
    /// a switch-in is still admitting (#3694,
    /// [`object_wait::ObjectWaitGuard::park_running_retained_rechecked`]).
    /// It leaves its CPU as a preempted thread does, so its handback gets
    /// what [`Self::requeue_preempted`] stores: `Resumed`, unless a live
    /// `Signal` or `Timeout` still belongs to the operation it holds. There
    /// is no consumed wake to return: its switch-in committed long ago.
    pub(crate) fn publish_running_retained_park(
        &self,
        record: RecordId,
        seq: u32,
        from: Claim,
    ) -> bool {
        if !matches!(from, Claim::OnCpu { .. }) {
            return false;
        }
        let rec = self.record(record);
        let keep_owner_handback = rec.has_object_operation()
            && matches!(
                Handback::from_raw(rec.raw_handback()),
                Some(Handback::Signal | Handback::Timeout)
            );
        let previous_handback = rec.raw_handback();
        if !keep_owner_handback {
            let _ = rec.store_owner_wake(Handback::Resumed, None);
        }
        if self.publish_link_park(record, seq, from, None) {
            return true;
        }
        // A host request won `OnCpu`: the record goes back to its running
        // owner exactly as it was, as the sibling parks return it.
        rec.restore_owner_handback_after_failed_park(previous_handback);
        false
    }

    /// [`Self::publish_object_park`] for a native service's link-only park
    /// ([`object_wait::ObjectWaitGuard::park_service_rechecked`]): the
    /// record keeps its owner's handback and deadline; a timed service arms
    /// its own timer ticket with `deadline`, never `rec.deadline`.
    pub(crate) fn publish_service_park(
        &self,
        record: RecordId,
        seq: u32,
        from: Claim,
        deadline: Option<u64>,
    ) -> bool {
        if !matches!(from, Claim::Free | Claim::OnCpu { .. }) {
            return false;
        }
        self.publish_link_park(record, seq, from, deadline)
    }

    fn publish_link_park(
        &self,
        record: RecordId,
        seq: u32,
        from: Claim,
        deadline: Option<u64>,
    ) -> bool {
        let rec = self.record(record);
        let timer = deadline.and_then(|deadline| {
            self.timers
                .admission(self.record_ref(record), seq, deadline)
        });
        let previous_seq = rec.last_seq.load(Ordering::Relaxed);
        rec.last_seq.store(seq, Ordering::Relaxed);
        if !rec.cas(from, Claim::Parked { seq }) {
            rec.last_seq.store(previous_seq, Ordering::Relaxed);
            return false;
        }
        rec.host_wanted.clear();
        if let Some(timer) = timer {
            self.timers.activate(timer);
        }
        true
    }

    /// Publish a single-entry guest park, or undo its enrollment when a
    /// host request won OnCpu first. The caller owns the running context
    /// and the entry's bucket lock. No record access follows a successful CAS.
    #[must_use]
    pub fn publish_guest_park(
        &self,
        guard: &BucketGuard<'_, C>,
        slot: SlotId,
        record: RecordId,
        seq: u32,
    ) -> bool {
        let rec = self.record(record);
        let timer = rec
            .deadline()
            .and_then(|deadline| {
                self.timers
                    .admission(self.record_ref(record), seq, deadline)
            })
            .filter(|ticket| ticket.slot == timer_index::Serving::SlotTimer(slot));
        let from = rec.claim();
        let Some(previous_handback) = rec.clear_owner_handback_for_park() else {
            self.withdraw_guest_park(guard, record);
            return false;
        };
        let previous_seq = rec.last_seq.load(Ordering::Relaxed);
        rec.last_seq.store(seq, Ordering::Relaxed);
        if matches!(from, Claim::Free | Claim::OnCpu { .. }) && rec.cas(from, Claim::Parked { seq })
        {
            if let Some(timer) = timer {
                self.timers.activate(timer);
            }
            return true;
        }
        // Only the running owner can leave OnCpuRequested. The host waits
        // for this slot's exit; it cannot consume this unpublished entry.
        self.withdraw_guest_park(guard, record);
        rec.last_seq.store(previous_seq, Ordering::Relaxed);
        rec.restore_owner_handback_after_failed_park(previous_handback);
        false
    }

    /// Undo a single-entry guest enrollment while its running owner still
    /// holds the entry's bucket. No park or runnable record is published.
    /// The same owner withdraws on a pending interruption or a refused claim.
    pub fn withdraw_guest_park(&self, guard: &BucketGuard<'_, C>, record: RecordId) {
        let rec = self.record(record);
        let entry = rec.first_entry.load(Ordering::Relaxed);
        if entry != NIL {
            self.unlink(guard, entry);
            self.drop_entry(rec, entry);
        }
        let _ = rec.set_owner_deadline(0);
        self.timers.cancel_record(record);
    }

    /// Set the CNTVCT deadline of `record`'s next park (0: untimed). The
    /// parker calls this before [`Self::publish_park`].
    pub fn set_deadline(&self, record: RecordId, deadline: u64) {
        let _ = self.record(record).set_owner_deadline(deadline);
    }

    /// The host's futex wake: up to `count` waiters on `(mm, uaddr)` whose
    /// bitset intersects `bitset`, in queue order, under the lock `guard`
    /// holds, and at most `woken.len()` (the caller loops). It takes each
    /// woken record's transfer, `futex_waitv` parks included, and writes it
    /// to `woken`; the caller finishes each ([`WakeRecord::take_ready`])
    /// after releasing `guard`. Returns the number woken. EL1 wakes through
    /// [`Self::wake_placed`], which never places a thread under the bucket.
    pub fn wake<'a>(
        &'a self,
        guard: &BucketGuard<'_, C>,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        count: u32,
        woken: &mut [WakeRecord<'a, C>],
    ) -> u32 {
        self.wake_for(guard, FutexQueueKey::Mm { mm, uaddr }, bitset, count, woken)
    }

    pub fn wake_for<'a>(
        &'a self,
        guard: &BucketGuard<'_, C>,
        key: FutexQueueKey,
        bitset: u32,
        count: u32,
        woken: &mut [WakeRecord<'a, C>],
    ) -> u32 {
        let Some(key_words) = key.into_entry_words() else {
            return 0;
        };
        let bucket = &self.buckets[guard.bucket];
        let limit = (count as usize).min(woken.len());
        // A record the host claimed meanwhile (a signal or a timeout needs no
        // bucket lock) is skipped, not counted; nothing can become eligible,
        // since parking needs the bucket lock.
        let mut done = 0usize;
        let mut cursor = bucket.head.load(Ordering::Relaxed);
        while cursor != NIL && done < limit {
            let entry = self.entry(cursor);
            let next = entry.next.load(Ordering::Relaxed);
            if let Some(record) = self.eligible_words(entry, key_words, bitset) {
                let seq = entry.seq.load(Ordering::Relaxed);
                let index = u64::from(entry.index.load(Ordering::Relaxed));
                let identity = self.record_ref(record);
                // Its timer is cancelled when the caller finishes the
                // transfer, after the bucket is released (#3191).
                if let Some(transfer) = self.take_host_transfer(identity, Claim::Parked { seq }) {
                    let rec = self.record(record);
                    let _ = rec.store_owner_wake(Handback::Woken, Some(index));
                    self.counters.host_wakes.fetch_add(1, Ordering::Relaxed);
                    self.unlink(guard, cursor);
                    let _ = self.free_sibling_entry(rec, cursor);
                    if let Some(slot) = woken.get_mut(done) {
                        *slot = WakeRecord::Host(transfer);
                    }
                    done += 1;
                }
            }
            cursor = next;
        }
        done as u32
    }

    /// Collect, under `guard`, up to `limit` EL1 wakes of waiters on
    /// `(mm, uaddr)` whose bitset intersects `bitset`, in queue order, all
    /// in this one bucket hold. Each collected record moves from its park
    /// to exclusive `Transferring` custody and leaves the bucket queue; a
    /// host claimant that comes meanwhile records its request on that
    /// custody, which delivery honours. Nothing here takes another lock:
    /// placement happens only in [`ReleasedWakes::deliver`], which the list
    /// reaches only by consuming this bucket's guard ([`WakeList::release`]).
    pub fn collect_wakes(
        &self,
        guard: &BucketGuard<'_, C>,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        limit: u32,
        waker: SlotId,
    ) -> WakeList<'_, C> {
        self.collect_wakes_for(guard, FutexQueueKey::Mm { mm, uaddr }, bitset, limit, waker)
    }

    /// Collect up to `limit` eligible parks matching `key` (MM-scoped or
    /// object-scoped `MAP_SHARED`) under `guard`.
    pub fn collect_wakes_for(
        &self,
        guard: &BucketGuard<'_, C>,
        key: FutexQueueKey,
        bitset: u32,
        limit: u32,
        waker: SlotId,
    ) -> WakeList<'_, C> {
        WakeList {
            zone: self,
            bucket: guard.bucket,
            waker,
            chain: match key.into_entry_words() {
                Some(words) => self.collect_chain_words(guard, words, bitset, limit),
                None => WakeChain::default(),
            },
        }
    }

    /// The collection [`Self::collect_wakes_for`] and [`Self::wake_host_for`] share:
    /// under `guard`, move up to `limit` eligible parks to `Transferring`
    /// custody, off the bucket queue, onto one chain through their records
    /// ([`WakeLink`]). The whole wake is collected in this one hold, so a
    /// racing waker can't split its count (#3191). It takes no other lock.
    fn collect_chain_words(
        &self,
        guard: &BucketGuard<'_, C>,
        key_words: (u64, u64, u64, u64),
        bitset: u32,
        limit: u32,
    ) -> WakeChain {
        let mut chain = WakeChain::default();
        let bucket = &self.buckets[guard.bucket];
        let mut cursor = bucket.head.load(Ordering::Relaxed);
        while cursor != NIL && chain.len < limit {
            let entry = self.entry(cursor);
            let next = entry.next.load(Ordering::Relaxed);
            if let Some(record) = self.eligible_words(entry, key_words, bitset) {
                let seq = entry.seq.load(Ordering::Relaxed);
                let index = entry.index.load(Ordering::Relaxed);
                let rec = self.record(record);
                if rec.cas(Claim::Parked { seq }, Claim::transfer(seq)) {
                    let waitv = rec.entry_count() != 1;
                    self.unlink(guard, cursor);
                    // Its timer is cancelled at delivery, after the bucket
                    // is released: the `Transferring` custody keeps the
                    // thread from running (and re-arming) until then.
                    let _ = self.free_sibling_entry(rec, cursor);
                    self.chain_wake(&mut chain, record, seq, index, waitv);
                }
            }
            cursor = next;
        }
        chain
    }

    /// Append `record`, just collected into `Transferring { seq }` custody,
    /// to `chain`.
    fn chain_wake(
        &self,
        chain: &mut WakeChain,
        record: RecordId,
        seq: u32,
        index: u32,
        waitv: bool,
    ) {
        let rec = self.record(record);
        rec.wake.seq.store(seq, Ordering::Relaxed);
        rec.wake.index.store(index, Ordering::Relaxed);
        rec.wake.waitv.store(u32::from(waitv), Ordering::Relaxed);
        rec.wake.next.store(0, Ordering::Relaxed);
        let key = WakeChain::key(record, rec.incarnation());
        match chain.tail {
            Some(tail) => self.record(tail).wake.next.store(key, Ordering::Relaxed),
            None => chain.head = key,
        }
        chain.tail = Some(record);
        chain.len += 1;
    }

    /// Take the first wake off `chain`, before delivering it: once
    /// delivered, its thread may run, park again and be collected by
    /// another wake, which rewrites its link.
    fn unchain(&self, chain: &mut WakeChain) -> Option<CollectedWake> {
        let (record, incarnation) = WakeChain::decode(chain.head)?;
        let rec = self.record(record);
        let seq = rec.wake.seq.load(Ordering::Relaxed);
        // The chain names one use of a record in this wake's own custody;
        // anything else is a broken ownership invariant.
        assert!(
            rec.incarnation() as u32 == incarnation
                && matches!(rec.claim(), Claim::Transferring { seq: held, .. } if held == seq),
            "a futex wake chain names a record outside its custody"
        );
        let index = rec.wake.index.load(Ordering::Relaxed);
        let waitv = rec.wake.waitv.load(Ordering::Relaxed) != 0;
        chain.head = rec.wake.next.swap(0, Ordering::Relaxed);
        if chain.head == 0 {
            chain.tail = None;
        }
        chain.len -= 1;
        Some(CollectedWake {
            record,
            seq,
            index: u64::from(index),
            waitv,
        })
    }

    /// An EL1 futex wake: up to `count` waiters on `(mm, uaddr)` whose
    /// bitset intersects `bitset`, in queue order. It consumes the bucket's
    /// `guard`: the whole wake is collected under that one hold
    /// ([`Self::collect_wakes`]), so a racing waker can't split its count,
    /// and placed only after the guard is dropped, so no run-queue, timer or
    /// completion lock is ever taken while the bucket is held (#3191).
    /// Returns the number woken; `effects` reports what the waker owes.
    ///
    /// EL1 places each woken thread ([`Self::placement`]): a home record on
    /// its home slot, any other on the slot it last ran on if that slot is
    /// idle, else on another idle slot, else on the waker's own slot, else
    /// on a busy slot its affinity allows (with a reschedule SGI). It claims
    /// a thread for another slot under that slot's lock, only while the slot
    /// is in the guest. When no slot in the guest may take it now, or the
    /// slot it planned changed meanwhile, a thread the waker may run goes on
    /// the waker's own run queue (which is unbounded); any other goes on the
    /// slot that owns it (home, last or an
    /// eligible slot an executor drives, busy, contended or stopped at a
    /// host exit, re-checked under that slot's lock), whose driver runs it
    /// when that slot is in the guest again. A thread no other slot owns
    /// stays on the waker's queue, reported [`WakeEffects::misplaced`], only
    /// when the waker's executor may serve it (its CPU is one the thread's
    /// affinity allows); otherwise it goes to the carrier's completion
    /// chain, as a `futex_waitv` waiter (only the host parks one) does
    /// ([`WakeEffects::handed_to_host`]).
    ///
    /// An EL1 wake is never refused (#1941): a refused wake used to forward,
    /// and a ring-owned fork child has no host task to serve a forward, so
    /// its wake answered ENOSYS and the waiter slept forever.
    #[allow(clippy::too_many_arguments)]
    pub fn wake_placed(
        &self,
        guard: BucketGuard<'_, C>,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        count: u32,
        waker: SlotId,
        effects: &mut WakeEffects,
    ) -> u32 {
        self.wake_placed_for(
            guard,
            FutexQueueKey::Mm { mm, uaddr },
            bitset,
            count,
            waker,
            effects,
        )
    }

    /// [`Self::wake_placed`] for `key` (MM-scoped or object-scoped `MAP_SHARED`).
    #[allow(clippy::too_many_arguments)]
    pub fn wake_placed_for(
        &self,
        guard: BucketGuard<'_, C>,
        key: FutexQueueKey,
        bitset: u32,
        count: u32,
        waker: SlotId,
        effects: &mut WakeEffects,
    ) -> u32 {
        let list = self.collect_wakes_for(&guard, key, bitset, count, waker);
        let woken = list.chain.len;
        list.release(guard).deliver(effects);
        woken
    }

    /// Place one wake [`Self::collect_wakes`] collected, after its bucket
    /// was released. A single-entry park goes through the EL1 claim from
    /// its `Transferring` custody; a `futex_waitv` park, one whose transfer
    /// a host claimant flagged meanwhile, or one no slot or CPU may run
    /// goes to its host continuation through the completion chain, which
    /// the host boundary the waker then owes settles
    /// ([`WakeEffects::handed_to_host`]).
    fn deliver_collected(&self, woken: CollectedWake, waker: SlotId, effects: &mut WakeEffects) {
        let passes = OwedPasses::new();
        self.deliver_collected_owing(woken, waker, effects, &passes);
        passes.fold_into(effects);
    }

    /// [`Self::deliver_collected`], owing the passes its run-queue locks'
    /// releases owe into the caller's `passes`.
    fn deliver_collected_owing(
        &self,
        woken: CollectedWake,
        waker: SlotId,
        effects: &mut WakeEffects,
        passes: &OwedPasses,
    ) {
        // The wake's own timer goes before the thread can run: placed, it
        // may park again at once on a new timer this must not cancel.
        self.timers.cancel_record(woken.record);
        let from = Claim::transfer(woken.seq);
        if !woken.waitv
            && self.claim_for_el1_owing(
                (woken.record, from, woken.index),
                waker,
                effects,
                || {},
                false,
                passes,
            )
        {
            return;
        }
        // Still this wake's exclusive custody, flagged or not: no claimant
        // moves a `Transferring` record, it only records its request.
        self.mark_woken(self.record(woken.record), woken.index);
        self.defer_completion_handback(HostTransfer {
            zone: self,
            record: self.record_ref(woken.record),
            seq: woken.seq,
        });
        effects.handed_to_host = true;
        self.counters.el1_wakes.fetch_add(1, Ordering::Relaxed);
    }

    /// EL1 wakes the parked `record` (custody `from`, waitv `index`) to its
    /// thread's host continuation: it takes the record's transfer, runs
    /// `unlink_wait` (removing the woken wait entry) and queues the record on
    /// the carrier's completion chain, which the host boundary the waker
    /// then owes ([`WakeEffects::handed_to_host`]) settles
    /// ([`Self::take_completion_handbacks`]). False: another claimant took
    /// the park first, or flagged the transfer `from` names.
    fn hand_parked_to_host(
        &self,
        record: RecordId,
        from: Claim,
        index: u64,
        effects: &mut WakeEffects,
        unlink_wait: impl FnOnce(),
    ) -> bool {
        let Some(transfer) = self.begin_host_transfer(self.record_ref(record), from) else {
            return false;
        };
        self.mark_woken(self.record(record), index);
        unlink_wait();
        self.defer_completion_handback(transfer);
        effects.handed_to_host = true;
        self.counters.el1_wakes.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Where EL1 on `waker` may queue `record` now: `Some(waker)` for its own
    /// run queue, `Some(other)` for another slot, `None` if no slot in the
    /// guest may run it (lock-free hint; the claim re-checks under the
    /// slot's lock and otherwise queues it on the slot that owns it, the
    /// waker's misplaced, or the host).
    pub fn placement(&self, record: RecordId, waker: SlotId) -> Option<SlotId> {
        let rec = self.record(record);
        if let Some(home) = rec.home() {
            return (home == waker || self.slot(home).state().in_guest()).then_some(home);
        }
        if let Some(last) = rec.last_slot()
            && last != waker
            && self.accepts(last, rec, false)
        {
            return Some(last);
        }
        if let Some(idle) = self.find_idle(rec, waker) {
            return Some(idle);
        }
        if self.runs_mm_of(waker, rec)
            && rec.allows_cpu(self.slot(waker).cpu.load(Ordering::Relaxed))
        {
            return Some(waker);
        }
        // Every slot the thread may run on is busy: queue it on the least
        // loaded one in the guest, which the reschedule SGI tells to switch.
        // The host's own placement (`place_in_guest`) makes the same choice.
        self.least_loaded_except(rec, true, Some(waker))
    }

    /// After an EL1 wake queued the unhomed `rec` on `owner`, a slot whose
    /// driver is away: kick every live slot its affinity allows, which may
    /// have become live on that CPU since the choice (a driver stepped back,
    /// or drives another slot there), so its idle loop steals the thread
    /// sooner than the away driver returns. The kick
    /// `route_native_handback` gives a native handback queued on a slot
    /// that is not live (#1892/#1902). A slot in the guest gets the SGI; a
    /// stopped one raises its owed reschedule on re-entry.
    fn kick_peers_of_away_owner(
        &self,
        rec: &ZoneRecord<C>,
        owner: SlotId,
        effects: &mut WakeEffects,
    ) {
        if rec.home().is_some() || self.slot(owner).is_live() {
            return;
        }
        for index in 0..ZONE_SLOTS {
            let Some(slot) = SlotId::from_index(index) else {
                continue;
            };
            let s = self.slot(slot);
            if slot == owner || !s.is_live() || !rec.allows_cpu(s.cpu.load(Ordering::Relaxed)) {
                continue;
            }
            self.owe_resched(slot);
            if matches!(s.state(), SlotState::Running | SlotState::IdleWfi) {
                effects.push_sgi(slot);
            }
        }
    }

    /// Stable, distinct owner hints: home only for a homed record; otherwise
    /// last slot followed by slot-id order. Admission is checked under each
    /// slot lock, so losing the first driver does not hide an eligible peer.
    fn owner_candidates<'a>(
        &'a self,
        rec: &'a ZoneRecord<C>,
        waker: SlotId,
    ) -> impl Iterator<Item = (SlotId, OwnerCustody)> + 'a {
        let home = rec.home();
        let preferred = home.or(rec.last_slot()).filter(|slot| *slot != waker);
        preferred
            .into_iter()
            .chain(
                (0..ZONE_SLOTS)
                    .filter_map(SlotId::from_index)
                    .filter(move |slot| {
                        home.is_none() && *slot != waker && Some(*slot) != preferred
                    }),
            )
            .map(move |slot| {
                (
                    slot,
                    if home.is_some() {
                        OwnerCustody::Home
                    } else {
                        OwnerCustody::Driven
                    },
                )
            })
            .filter(move |(slot, custody)| custody.holds(self, *slot, rec))
    }

    /// Whether `slot` may run `rec` at EL0 by the address space installed on
    /// it: a thread that needs its executor runs through the host on any
    /// slot; any other on a slot running its address space, or on a slot
    /// whose executor has a task loaded when EL1 may install the thread's
    /// address space there (a hint: [`Self::install_space`] decides). A vCPU
    /// in the idle entry may run a record with a published native owner;
    /// host-owned threads still require their executor.
    fn runs_mm_of(&self, slot: SlotId, rec: &ZoneRecord<C>) -> bool {
        let mm = rec.mm.load(Ordering::Relaxed);
        // Installing a native record's MM does not attach a host task to
        // an idle executor. A host-owned successor still needs that task's
        // exception/forwarding boundary, even when its MM is already here.
        rec.needs_host()
            || ((self.executor_has_task(slot) || rec.has_native_execution_owner())
                && (self.installed_space(slot) == mm
                    || self.may_switch_to(slot, mm)
                    || (rec.has_native_execution_owner() && self.spaces.is_open(mm))))
    }

    /// Whether EL1 on `slot` may install address space `mm` itself: the
    /// slot's executor has a task loaded (`publish_slot` with its MM) and
    /// `mm` is published with its gate open (a hint; the install re-reads
    /// the gate after publishing the slot).
    fn may_switch_to(&self, slot: SlotId, mm: u64) -> bool {
        self.slot(slot).mm() != 0 && self.spaces.is_open(mm)
    }

    /// Whether EL1 on `slot` runs for an executor with a task loaded (not
    /// the idle entry), so it may switch the vCPU between address spaces.
    pub fn executor_has_task(&self, slot: SlotId) -> bool {
        self.slot(slot).mm() != 0
    }

    /// Whether slot `slot` may take `rec` now: in the guest (idle, unless
    /// `home`), able to run it ([`Self::runs_mm_of`]), and on a CPU the
    /// thread's affinity allows.
    fn accepts(&self, slot: SlotId, rec: &ZoneRecord<C>, home: bool) -> bool {
        let s = self.slot(slot);
        let state = s.state();
        state.in_guest()
            && (home || state.is_idle())
            && (home
                || self.runs_mm_of(slot, rec)
                || (rec.needs_host_first_entry() && !self.executor_has_task(slot)))
            && (home || rec.allows_cpu(s.cpu.load(Ordering::Relaxed)))
    }

    /// An idle slot other than `waker` that may take `rec`.
    fn find_idle(&self, rec: &ZoneRecord<C>, waker: SlotId) -> Option<SlotId> {
        self.find_idle_except(rec, Some(waker))
    }

    /// An idle slot other than `except` that may take `rec`.
    fn find_idle_except(&self, rec: &ZoneRecord<C>, except: Option<SlotId>) -> Option<SlotId> {
        for (word_index, word) in self.idle_map.iter().enumerate() {
            let mut bits = word.load(Ordering::Acquire);
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let Some(slot) = SlotId::from_index(word_index * 64 + bit) else {
                    continue;
                };
                if Some(slot) != except && self.accepts(slot, rec, false) {
                    return Some(slot);
                }
            }
        }
        None
    }

    /// EL1 claims the parked `record` (park `seq`, waitv `index`) for the
    /// slot [`Self::placement`] chooses, falling back to the waker's own run
    /// queue. The caller holds the record's bucket lock. `unlink_wait`
    /// removes the old wait entry after winning ownership and before the
    /// target's queue lock is released; no consumer may run it earlier.
    /// The caller applies `effects` on every outcome, a lost claim (false)
    /// included: the claim's release of the target's queue lock can owe idle
    /// scans a pass either way, and it is folded into `effects`. A caller
    /// that drops `effects` on a lost claim uses [`Self::claim_for_el1_owing`]
    /// with its own [`OwedPasses`] instead.
    fn claim_for_el1(
        &self,
        record: RecordId,
        seq: u32,
        index: u64,
        waker: SlotId,
        effects: &mut WakeEffects,
        unlink_wait: impl FnOnce(),
    ) -> bool {
        self.claim_for_el1_with_wait(
            (record, Claim::Parked { seq }, index),
            waker,
            effects,
            unlink_wait,
            false,
        )
    }
    /// `claim.1` is the custody the claim moves the record from: its park
    /// (`Parked`), or the exclusive `Transferring` custody a futex wake
    /// collected under its bucket ([`WakeList`]).
    fn claim_for_el1_with_wait(
        &self,
        claim: (RecordId, Claim, u64),
        waker: SlotId,
        effects: &mut WakeEffects,
        unlink_wait: impl FnOnce(),
        nonblocking: bool,
    ) -> bool {
        let passes = OwedPasses::new();
        let claimed =
            self.claim_for_el1_owing(claim, waker, effects, unlink_wait, nonblocking, &passes);
        passes.fold_into(effects);
        claimed
    }

    fn claim_for_el1_owing(
        &self,
        claim: (RecordId, Claim, u64),
        waker: SlotId,
        effects: &mut WakeEffects,
        unlink_wait: impl FnOnce(),
        nonblocking: bool,
        passes: &OwedPasses,
    ) -> bool {
        let (record, from, index) = claim;
        let seq = from.seq();
        let rec = self.record(record);
        let home = rec.home();
        let mut unlink_wait = Some(unlink_wait);
        let mut unlink_wait = move || {
            if let Some(unlink) = unlink_wait.take() {
                unlink();
            }
        };
        let waker_cpu = self.slot(waker).cpu.load(Ordering::Relaxed);
        let waker_cpu_allowed = rec.allows_cpu(waker_cpu);
        let runs_on_waker = home.is_none_or(|home| home == waker)
            && self.runs_mm_of(waker, rec)
            && waker_cpu_allowed;
        let target = self
            .placement(record, waker)
            .filter(|target| *target != waker);
        if let Some(target) = target
            && let Some(slot_guard) = if nonblocking {
                self.slot_lock(target, &BoundedSpin(0), passes)
            } else if runs_on_waker {
                self.slot_lock(target, &BoundedSpin(EL1_SLOT_LOCK_SPINS), passes)
            } else {
                self.slot_lock(target, &SpinForever, passes)
            }
        {
            // This is the target's only attempt. Apply its full owner
            // admission here, including an allowed driver stopped at a host
            // boundary, rather than trying it again with broader custody.
            let custody = if home == Some(target) {
                OwnerCustody::Home
            } else {
                OwnerCustody::Driven
            };
            let state = self.slot(target).state();
            let guest_takes = if home == Some(target) {
                state.in_guest()
            } else {
                self.accepts(target, rec, false)
                    || (state.in_guest() && self.accepts_running(target, rec))
            };
            let takes = custody.holds(self, target, rec) && (guest_takes || !runs_on_waker);
            if takes {
                if !rec.cas(from, Claim::Queued { slot: target, seq }) {
                    return false;
                }
                self.mark_woken(rec, index);
                unlink_wait();
                let state = self.slot(target).state();
                self.push_locked(&slot_guard, record, None);
                drop(slot_guard);
                if matches!(state, SlotState::Running | SlotState::IdleWfi) {
                    effects.push_sgi(target);
                }
                self.kick_peers_of_away_owner(rec, target, effects);
                self.counters.el1_wakes.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .el1_cross_wakes
                    .fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        if !runs_on_waker && home != Some(waker) {
            // The waker may not run it, and no slot in the guest took it
            // now: queue it on the slot that owns it, busy, contended or
            // stopped at a host exit, never on the waker's queue, which no
            // host boundary relocates and whose CPU may be one its affinity
            // excludes (#1961 review). This is the custody
            // `place_native_handback` gives a native handback (#1892/#1902).
            // Each candidate's custody is re-checked under its slot lock,
            // which every drive change holds, so a slot its driver left
            // meanwhile is never chosen; each is tried once, never retried.
            // The waker holds the bucket lock and takes the slot lock without
            // a bound, the order `wake_host` uses: no slot-lock holder takes
            // a bucket lock.
            for (owner, custody) in self.owner_candidates(rec, waker) {
                if Some(owner) == target {
                    continue;
                }
                let admits = || custody.holds(self, owner, rec);
                let claimed = |rec: &ZoneRecord<C>| {
                    self.mark_woken(rec, index);
                    unlink_wait();
                };
                let placed = if nonblocking {
                    self.requeue_claimed(
                        owner,
                        record,
                        from,
                        &BoundedSpin(0),
                        admits,
                        claimed,
                        passes,
                    )
                } else {
                    self.requeue_claimed(owner, record, from, &SpinForever, admits, claimed, passes)
                };
                match placed {
                    Placement::Placed(placement) => {
                        if placement.resched {
                            effects.push_sgi(placement.slot);
                        }
                        self.kick_peers_of_away_owner(rec, owner, effects);
                        self.counters.el1_wakes.fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .el1_cross_wakes
                            .fetch_add(1, Ordering::Relaxed);
                        return true;
                    }
                    Placement::Lost => return false,
                    Placement::NoSlot => {}
                }
            }
            if home.is_some() || rec.excludes_cpu(waker_cpu) {
                if nonblocking {
                    // The caller hands it to its host continuation itself.
                    return false;
                }
                // No slot an executor drives may run it, and the waker's
                // CPU may not either (its affinity excludes it, or its home
                // slot has no driver): its thread resumes through the host,
                // as a `futex_waitv` waiter does, never queued where no
                // driver or allowed CPU would run it (#1961 review).
                return self.hand_parked_to_host(record, from, index, effects, unlink_wait);
            }
        }
        // The waker's own run queue: the placement chose it, or the chosen
        // slot changed since the plan and the waker may run it, or no other
        // slot owns it and the waker's executor may serve it on this CPU.
        let slot_guard = if nonblocking {
            self.slot_lock(waker, &BoundedSpin(0), passes)
        } else {
            self.slot_lock(waker, &SpinForever, passes)
        };
        let Some(slot_guard) = slot_guard else {
            return false;
        };
        if nonblocking && !self.slot(waker).state().in_guest() {
            return false;
        }
        if !rec.cas(from, Claim::Queued { slot: waker, seq }) {
            return false;
        }
        self.mark_woken(rec, index);
        unlink_wait();
        self.push_locked(&slot_guard, record, None);
        drop(slot_guard);
        effects.queued_own = true;
        if !runs_on_waker {
            effects.misplaced = true;
            self.counters.el1_misplaced.fetch_add(1, Ordering::Relaxed);
        }
        // The queueing half of the idle scan's pair (#3653): a slot that may
        // run it went idle after the placement looked, or its scan held its
        // lock, and that scan may have read the run queues before this push.
        // The waker may not reschedule soon (a held settlement doorbell, a
        // long crossing), so kick it to scan again and steal the thread.
        self.kick_idle_thieves(waker, rec, effects);
        self.counters.el1_wakes.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn mark_woken(&self, rec: &ZoneRecord<C>, result: u64) {
        // A retained deferral resumes with what its own wake settled, and a
        // service park's wake leaves its owner's wake state alone (the
        // model's `WakeWritesOwnerHandback`): the service reads its own
        // completion from its row. `RETAINED_WAIT` ends first.
        if rec.end_retained_wait() {
            return;
        }
        // Readiness schedules the saved operation entry, never a synthetic
        // syscall result. The operation's exact endpoint remains pinned by
        // its token until the adapter resumes or cancels it.
        let kind = if rec.has_object_operation() {
            Handback::Resumed
        } else {
            Handback::Woken
        };
        let _ = rec.store_owner_wake(kind, Some(result));
    }

    /// Interrupt an exact single-entry futex park (`UserReturn`) with `result`
    /// (`-EINTR`) and queue the record on an eligible guest slot.
    ///
    /// `retain` gets the wait's saved context while the claim still holds the
    /// thread off every CPU. Nothing else hands that context out, so what the
    /// thread's own checkpoint must find is written before the thread can run
    /// (#4350). It runs with no scheduler lock held, and only if the claim won.
    ///
    /// The claim takes the target slot's queue lock, and releasing it can owe
    /// idle scans enrolled on that lock a pass (#3083) whether or not the
    /// claim wins: those go into `passes`, which the caller delivers on every
    /// outcome, never into `effects`, which a lost claim's caller drops.
    #[allow(clippy::too_many_arguments)]
    pub fn interrupt_parked_futex(
        &self,
        record: RecordRef,
        waker: SlotId,
        result: u64,
        wait: &impl ShortLockWait,
        effects: &mut WakeEffects,
        passes: &OwedPasses,
        retain: impl FnOnce(InterruptedPark<C>),
    ) -> bool {
        loop {
            let Some(rec) = self.live(record) else {
                return false;
            };
            if rec.resume_disposition() != object_wait::ResumeDisposition::UserReturn
                || rec.entry_count() != 1
            {
                return false;
            }
            let entry_id = rec.first_entry.load(Ordering::Acquire);
            if entry_id == NIL {
                return false;
            }
            let bucket = self.entry(entry_id).bucket.load(Ordering::Relaxed) as usize;
            let guard = self.short_lock(bucket, wait);
            if self.live(record).is_none()
                || rec.resume_disposition() != object_wait::ResumeDisposition::UserReturn
                || rec.entry_count() != 1
                || rec.first_entry.load(Ordering::Acquire) != entry_id
            {
                return false;
            }
            let entry = self.entry(entry_id);
            if entry.bucket.load(Ordering::Relaxed) as usize != guard.bucket {
                continue;
            }
            // Enrollment owns this bucket through park publication. A sender
            // seeing OnCpu before that publication must wait for its verdict.
            let Claim::Parked { seq } = rec.claim() else {
                return false;
            };
            if entry.record.load(Ordering::Relaxed) != record.id.raw()
                || entry.seq.load(Ordering::Relaxed) != seq
            {
                return false;
            }
            if !rec.cas(Claim::Parked { seq }, Claim::transfer(seq)) {
                return false;
            }
            let park = InterruptedPark {
                // SAFETY: this call owns exclusive `Transferring` custody before
                // `deliver_collected_owing` publishes the record to any CPU.
                context: unsafe { *rec.ctx.get() },
                deadline: rec.deadline(),
                object_operation: rec.has_object_operation(),
            };
            self.unlink(&guard, entry_id);
            let _ = self.free_sibling_entry(rec, entry_id);
            drop(guard);
            retain(park);
            // Placed only after the bucket is released (#3191); the
            // `Transferring` custody keeps the thread from running until then.
            self.deliver_collected_owing(
                CollectedWake {
                    record: record.id,
                    seq,
                    index: result,
                    waitv: false,
                },
                waker,
                effects,
                passes,
            );
            if let Some(counter) = self.counters.host_claims.get(Handback::Signal as usize) {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
    }

    /// The record `entry` wakes for `key_words` and `bitset`, if it is a live
    /// park.
    fn eligible_words(
        &self,
        entry: &ZoneEntry,
        (mm, uaddr, object_dev, object_ino): (u64, u64, u64, u64),
        bitset: u32,
    ) -> Option<RecordId> {
        if entry.mm.load(Ordering::Relaxed) != mm
            || entry.uaddr.load(Ordering::Relaxed) != uaddr
            || entry.object_dev.load(Ordering::Relaxed) != object_dev
            || entry.object_ino.load(Ordering::Relaxed) != object_ino
            || entry.bitset.load(Ordering::Relaxed) & bitset == 0
        {
            return None;
        }
        let record = RecordId::from_raw(entry.record.load(Ordering::Relaxed))?;
        match self.record(record).claim() {
            Claim::Parked { seq } if seq == entry.seq.load(Ordering::Relaxed) => Some(record),
            _ => None,
        }
    }

    /// Remove `entry_id` from `rec`'s sibling chain and free it, then cancel
    /// the record's timer if that was its last entry. The entry is already
    /// unlinked from its bucket.
    fn drop_entry(&self, rec: &ZoneRecord<C>, entry_id: u32) {
        if let Some(record) = self.free_sibling_entry(rec, entry_id) {
            self.timers.cancel_record(record);
        }
    }

    /// [`Self::drop_entry`] without the timer: returns the record whose last
    /// entry this was, whose timer the caller owes a cancel. A futex wake
    /// owes it at delivery, with no bucket held ([`Self::collect_wakes`]).
    #[must_use = "a record's last entry owes its timer a cancel"]
    fn free_sibling_entry(&self, rec: &ZoneRecord<C>, entry_id: u32) -> Option<RecordId> {
        let mut last = None;
        let mut link = &rec.first_entry;
        loop {
            let current = link.load(Ordering::Relaxed);
            if current == NIL {
                break;
            }
            if current == entry_id {
                link.store(
                    self.entry(entry_id).sibling.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                if rec.entry_count.fetch_sub(1, Ordering::Relaxed) == 1 {
                    last = RecordId::from_raw(self.entry(entry_id).record.load(Ordering::Relaxed));
                }
                break;
            }
            link = &self.entry(current).sibling;
        }
        self.entry(entry_id).record.store(NIL, Ordering::Relaxed);
        Self::free_bit(&self.entry_map, entry_id);
        last
    }

    /// Unlink and free every queue entry of `record`, taking each entry's
    /// bucket lock in turn (with no other bucket lock held). Only the
    /// record's owner calls this: the host after a claim, or a parker undoing
    /// a park it never published.
    pub fn unlink_all(
        &self,
        record: RecordId,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
    ) {
        self.unlink_object(record, wait, completion);
        self.unlink_entries(record, wait);
    }

    /// Unlink and free every futex queue entry of `record` (the futex half
    /// of [`Self::unlink_all`]), with the same ownership rule.
    fn unlink_entries(&self, record: RecordId, wait: &impl LockWait<C>) {
        let rec = self.record(record);
        loop {
            let entry_id = rec.first_entry.load(Ordering::Acquire);
            if entry_id == NIL {
                return;
            }
            let bucket = self.entry(entry_id).bucket.load(Ordering::Relaxed) as usize;
            let Some(guard) = self.lock(bucket, wait) else {
                continue;
            };
            // Requeue may have moved it between reading and locking.
            if self.entry(entry_id).bucket.load(Ordering::Relaxed) as usize == guard.bucket {
                self.unlink(&guard, entry_id);
                let last = self.free_sibling_entry(rec, entry_id);
                // The last entry's timer goes after its bucket is released:
                // the timer index is never taken under a bucket (#3191).
                drop(guard);
                if let Some(record) = last {
                    self.timers.cancel_record(record);
                }
            }
        }
    }

    /// Move up to `count` live waiters of `(mm, from)` to `(mm, to)`, under
    /// both buckets' locks (the same guard twice when they share a bucket).
    /// Returns the number moved. Host only (EL1 forwards requeue).
    pub fn requeue(
        &self,
        from_guard: &BucketGuard<'_, C>,
        to_guard: &BucketGuard<'_, C>,
        mm: u64,
        from: u64,
        to: u64,
        count: u32,
    ) -> u32 {
        self.requeue_for(
            from_guard,
            to_guard,
            FutexQueueKey::Mm { mm, uaddr: from },
            FutexQueueKey::Mm { mm, uaddr: to },
            count,
        )
    }

    /// Move up to `count` live waiters of `from` to `to`, under both buckets'
    /// locks (the same guard twice when they share a bucket).
    pub fn requeue_for(
        &self,
        from_guard: &BucketGuard<'_, C>,
        to_guard: &BucketGuard<'_, C>,
        from: FutexQueueKey,
        to: FutexQueueKey,
        count: u32,
    ) -> u32 {
        let (Some(from_words), Some((to_mm, to_uaddr, to_dev, to_ino))) =
            (from.into_entry_words(), to.into_entry_words())
        else {
            return 0;
        };
        let bucket = &self.buckets[from_guard.bucket];
        let mut moved = 0;
        let mut cursor = bucket.head.load(Ordering::Relaxed);
        while cursor != NIL && moved < count {
            let entry = self.entry(cursor);
            let next = entry.next.load(Ordering::Relaxed);
            if self.eligible_words(entry, from_words, u32::MAX).is_some() {
                self.unlink(from_guard, cursor);
                entry.mm.store(to_mm, Ordering::Relaxed);
                entry.uaddr.store(to_uaddr, Ordering::Relaxed);
                entry.object_dev.store(to_dev, Ordering::Relaxed);
                entry.object_ino.store(to_ino, Ordering::Relaxed);
                self.link_tail(to_guard, cursor);
                moved += 1;
            }
            cursor = next;
        }
        moved
    }

    /// Take `slot`'s run-queue lock, waiting per `wait`.
    pub fn slot_lock<'a>(
        &'a self,
        slot: SlotId,
        wait: &impl LockWait<C>,
        passes: &'a OwedPasses,
    ) -> Option<SlotGuard<'a, C>> {
        #[cfg(all(test, not(feature = "loom")))]
        tests::observe_slot_lock(slot);
        lock_order::slot_lock_taken();
        let lock = &self.slot(slot).lock;
        let mut attempt: u32 = 0;
        loop {
            if lock
                .compare_exchange(0, SLOT_LOCK_HELD, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Some(SlotGuard {
                    zone: self,
                    slot,
                    passes,
                });
            }
            attempt = attempt.saturating_add(1);
            if !wait.wait(attempt) {
                return None;
            }
        }
    }

    /// The record at the head of the run queue `guard` holds, with the claim
    /// it is queued under (`Claim::Queued { slot, seq }`): the exact queued
    /// thread, by identity, that a witness waits to see leave that queue
    /// (#3117). `None` when the queue is empty.
    pub fn queued_head(&self, guard: &SlotGuard<'_, C>) -> Option<(RecordId, Claim)> {
        let head = self.slot(guard.slot).head.load(Ordering::Acquire);
        (head != NIL).then(|| {
            let record = RecordId(head);
            (record, self.record(record).claim())
        })
    }

    /// Whether an idle scan is enrolled on `slot`'s held run-queue lock
    /// (`SLOT_LOCK_SCAN_OWED`), so its release owes idle slots a pass. A
    /// witness reads it to prove the contended scan happened (#3117).
    pub fn scan_enrolled(&self, slot: SlotId) -> bool {
        self.slot(slot).lock.load(Ordering::Acquire) & SLOT_LOCK_SCAN_OWED != 0
    }

    /// An idle scan's acquisition of another slot's lock: take it if free,
    /// else enrol on the holder's release ([`SLOT_LOCK_SCAN_OWED`]) and probe
    /// the lock once, with no spin. Returns the guard if the lock was free at
    /// the enrolment or the probe;
    /// `None` is "not now": the holder's release owes this scan (whose idle
    /// bit is published) another pass ([`Self::owe_scan_passes`]), never an
    /// empty queue.
    fn slot_lock_or_enrol_scan<'a>(
        &'a self,
        slot: SlotId,
        passes: &'a OwedPasses,
    ) -> Option<SlotGuard<'a, C>> {
        let lock = &self.slot(slot).lock;
        let mut word = lock.load(Ordering::Relaxed);
        loop {
            let next = if word & SLOT_LOCK_HELD == 0 {
                SLOT_LOCK_HELD
            } else {
                word | SLOT_LOCK_SCAN_OWED
            };
            // Release on the enrolment: the releaser's swap reads it, and so
            // the idle bit this scan published before it.
            match lock.compare_exchange_weak(word, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) if next == SLOT_LOCK_HELD => {
                    return Some(SlotGuard {
                        zone: self,
                        slot,
                        passes,
                    });
                }
                Ok(_) => break,
                Err(current) => word = current,
            }
        }
        // The probe: the holder may have released between the load and the
        // enrolment (its release then owed a pass already).
        lock.compare_exchange(0, SLOT_LOCK_HELD, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| SlotGuard {
                zone: self,
                slot,
                passes,
            })
    }

    /// Append `record` to the run queue `guard` holds. The first thread
    /// queued on an empty queue starts the slice clock at `now` (`None`: the
    /// caller restarts it itself).
    fn push_locked(&self, guard: &SlotGuard<'_, C>, record: RecordId, now: Option<u64>) {
        let s = self.slot(guard.slot);
        self.record(record).next.store(NIL, Ordering::Relaxed);
        let tail = s.tail.load(Ordering::Relaxed);
        if tail == NIL {
            s.head.store(record.raw(), Ordering::Release);
            // A thread queued from another vCPU carries no time of its own;
            // the slot's EL1 restarts the slice when it sees it.
            s.queued_since.store(now.unwrap_or(0), Ordering::Release);
        } else {
            self.records[tail as usize]
                .next
                .store(record.raw(), Ordering::Release);
        }
        s.tail.store(record.raw(), Ordering::Release);
        s.len.fetch_add(1, Ordering::AcqRel);
        self.queued_map[guard.slot.index() / 64]
            .fetch_or(1 << (guard.slot.index() % 64), Ordering::AcqRel);
    }

    /// Unlink `record` from the run queue `guard` holds, wherever it is.
    /// Returns false if it is not on that queue.
    fn remove_locked(&self, guard: &SlotGuard<'_, C>, record: RecordId) -> bool {
        let s = self.slot(guard.slot);
        let mut prev = NIL;
        let mut cursor = s.head.load(Ordering::Relaxed);
        while cursor != NIL {
            let next = self.records[cursor as usize].next.load(Ordering::Relaxed);
            if cursor == record.raw() {
                if prev == NIL {
                    s.head.store(next, Ordering::Release);
                } else {
                    self.records[prev as usize]
                        .next
                        .store(next, Ordering::Release);
                }
                if s.tail.load(Ordering::Relaxed) == cursor {
                    s.tail.store(prev, Ordering::Release);
                }
                self.record(record).next.store(NIL, Ordering::Relaxed);
                if s.len.fetch_sub(1, Ordering::AcqRel) == 1 {
                    self.queued_map[guard.slot.index() / 64]
                        .fetch_and(!(1 << (guard.slot.index() % 64)), Ordering::AcqRel);
                }
                return true;
            }
            prev = cursor;
            cursor = next;
        }
        false
    }

    /// Record the CNTVCT at which `slot`'s run queue became non-empty (EL1
    /// calls this after a wake that queued threads on an empty queue).
    pub fn note_queued_since(&self, slot: SlotId, cntvct: u64) {
        self.slot(slot)
            .queued_since
            .store(cntvct, Ordering::Release);
    }

    /// Read-only signed-test inspection while an activation owner prevents reuse.
    /// A busy slot or a malformed/cyclic queue is incomplete evidence.
    #[cfg(any(test, feature = "host-test"))]
    pub fn first_entry_links_clear_for_test(
        &self,
        record: RecordRef,
        wait: &impl LockWait<C>,
        passes: &OwedPasses,
    ) -> Option<bool> {
        if self.live(record)?.entry_count() != 0 {
            return Some(false);
        }
        for raw in 0..ZONE_SLOTS {
            let slot = SlotId::new(raw as u8);
            let _guard = self.slot_lock(slot, wait, passes)?;
            let state = self.slot(slot);
            if state.tail.load(Ordering::Acquire) == record.id.raw() {
                return Some(false);
            }
            let mut cursor = state.head.load(Ordering::Acquire);
            let mut remaining = ZONE_RECORDS;
            while cursor != NIL {
                if cursor == record.id.raw() {
                    return Some(false);
                }
                if cursor as usize >= ZONE_RECORDS || remaining == 0 {
                    return None;
                }
                remaining -= 1;
                cursor = self.record(RecordId(cursor)).next.load(Ordering::Acquire);
            }
        }
        Some(true)
    }

    /// The oldest record on `slot`'s run queue, if it is still queued there
    /// and not cancelled (only that slot removes its head, so it stays
    /// switchable until the slot's next [`Self::switch_in`]; a thief takes
    /// only other entries or under the lock).
    pub fn runnable_head(&self, slot: SlotId) -> Option<RecordId> {
        match self.queue_head(slot) {
            QueueHead::Runnable(record) => Some(record),
            QueueHead::Empty | QueueHead::Cancelled(_) | QueueHead::Gated => None,
        }
    }

    /// Walk `slot`'s run queue to the first thread that may run. A cancelled
    /// record stays queued until the slot's executor sweeps it at an exit
    /// ([`Self::sweep_cancelled`]), and a ring-owned record stays queued while
    /// its address space's gate is raised or closed: neither holds back the
    /// threads behind it, such as the editor that lowers the gate.
    fn queue_head(&self, slot: SlotId) -> QueueHead {
        let mut cursor = self.slot(slot).head.load(Ordering::Acquire);
        let mut waiting = QueueHead::Empty;
        while cursor != NIL {
            let record = RecordId(cursor);
            let rec = self.record(record);
            if rec.is_cancelled() && !rec.needs_native_checkpoint() {
                waiting = QueueHead::Cancelled(record);
            } else if self.gate_blocks(slot, rec) {
                if matches!(waiting, QueueHead::Empty) {
                    waiting = QueueHead::Gated;
                }
            } else {
                return match rec.claim() {
                    Claim::Queued { slot: owner, .. } if owner == slot => {
                        QueueHead::Runnable(record)
                    }
                    _ => QueueHead::Empty,
                };
            }
            cursor = rec.next.load(Ordering::Acquire);
        }
        waiting
    }

    /// Whether only its address space's gate keeps the ring's own `rec` from
    /// running on `slot`. Its executor could not run it either: loading it
    /// would only make the record the host's.
    fn gate_blocks(&self, slot: SlotId, rec: &ZoneRecord<C>) -> bool {
        rec.has_native_execution_owner() && !rec.needs_host() && !self.runs_mm_of(slot, rec)
    }

    /// What the head of `slot`'s run queue needs before EL1 can run it there.
    pub fn head_demand(&self, slot: SlotId) -> HeadDemand {
        match self.queue_head(slot) {
            QueueHead::Empty => HeadDemand::Ring,
            QueueHead::Gated => HeadDemand::Gate,
            QueueHead::Cancelled(record) => HeadDemand::Drain(self.record_ref(record)),
            QueueHead::Runnable(record) => self.runnable_demand(slot, record),
        }
    }

    /// [`Self::head_demand`] of the runnable head `record`.
    fn runnable_demand(&self, slot: SlotId, record: RecordId) -> HeadDemand {
        let rec = self.record(record);
        if rec.needs_host() && (rec.owes_host_drain() || rec.has_native_execution_owner()) {
            HeadDemand::Drain(self.record_ref(record))
        } else if self.needs_executor(slot, rec) {
            HeadDemand::Load(self.record_ref(record))
        } else {
            HeadDemand::Ring
        }
    }

    /// Whether a resident seat keeps `slot` after its drain: the head runs
    /// in ring or waits for a gate. `drained` is the head the drain was run
    /// for, if any: finding it again means the drain could not settle it.
    /// `Ok(Some(record))` asks for a drain of a new head
    /// ([`Self::note_resident_drain`] counts it). Every refusal is counted
    /// ([`ResidentHeadRefusal`]).
    pub fn resident_head(
        &self,
        slot: SlotId,
        drained: Option<RecordRef>,
    ) -> Result<Option<RecordRef>, ResidentHeadRefusal> {
        let refusal = match self.head_demand(slot) {
            HeadDemand::Ring | HeadDemand::Gate => return Ok(None),
            HeadDemand::Drain(record) if drained != Some(record) => return Ok(Some(record)),
            HeadDemand::Drain(record) => ResidentHeadRefusal::Undrained(record),
            HeadDemand::Load(record) => ResidentHeadRefusal::HostHead(record),
        };
        Err(self.count_resident_refusal(refusal))
    }

    /// `current`, which EL1 switched onto a resident seat's slot, stopped at
    /// the host. The seat never returns to the executor pool, so nothing
    /// there could adopt a host thread: only the ring's own may stop.
    pub fn resident_switched(&self, current: RecordRef) -> Result<(), ResidentHeadRefusal> {
        if self.record(current.id).is_native_owned() {
            return Ok(());
        }
        Err(self.count_resident_refusal(ResidentHeadRefusal::HostSwitched(current)))
    }

    fn count_resident_refusal(&self, refusal: ResidentHeadRefusal) -> ResidentHeadRefusal {
        self.counters
            .resident_head_refusals
            .fetch_add(1, Ordering::Relaxed);
        refusal
    }

    /// The stopped executor of `slot` is about to drain its run queue: count
    /// a resident seat's [`HeadDemand::Drain`] head, which leaves in place
    /// instead of costing the root its seat.
    pub fn note_resident_drain(&self, slot: SlotId) {
        if matches!(self.slot(slot).retained_home(), RetainedHome::Record(_))
            && matches!(self.head_demand(slot), HeadDemand::Drain(_))
        {
            self.counters
                .resident_head_drains
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// What a guest `sched_yield` on `slot` owes its caller ([`YieldTurn`]).
    pub fn yield_turn(&self, slot: SlotId) -> YieldTurn {
        if self.runnable_head(slot).is_some() {
            YieldTurn::Rotate
        } else {
            YieldTurn::Keep
        }
    }

    /// Whether the live thread at the head of `slot`'s run queue needs its
    /// executor: EL1 then leaves the vCPU for the host instead of switching
    /// to it. A cancelled record alone never takes the vCPU from a running
    /// thread; an idle slot leaves for its sweep ([`Self::head_demand`]).
    pub fn head_needs_host(&self, slot: SlotId) -> bool {
        self.runnable_head(slot)
            .is_some_and(|record| self.runnable_demand(slot, record).needs_host())
    }

    /// Whether `slot` can run `rec` only through its executor: it needs host
    /// service, or it is ready at EL0 in an address space other than the one
    /// installed on the slot that EL1 may not install now (unpublished, a
    /// pause of it is raised, or it is retiring), which its executor loads.
    fn needs_executor(&self, slot: SlotId, rec: &ZoneRecord<C>) -> bool {
        rec.needs_host() || rec.needs_host_first_entry() || !self.runs_mm_of(slot, rec)
    }

    /// The address space installed on `slot`'s vCPU, by the occupancy
    /// authority (0: none; the vCPU runs the carrier's maintenance root).
    pub fn installed_space(&self, slot: SlotId) -> u64 {
        self.occupancy.running_raw(ExecutionSlot::zone(slot))
    }

    /// EL1 on `slot`, running no thread: make `to` the address space
    /// installed on the vCPU, the way every installer does (publish the
    /// slot's occupancy word, then read the space's gate, both `SeqCst`; the
    /// vCPU is in guest). The caller has already switched the vCPU to the
    /// maintenance root, so the word never names a space other than the one
    /// its translation root runs. `None`: the space is unpublished, paused or
    /// retiring; the slot then holds no address space. On success the caller
    /// installs the grant's roots before any EL0 of `to` runs.
    pub fn install_space(&self, slot: SlotId, to: u64) -> Option<SpaceGrant> {
        let index = self.spaces.find(to)?;
        let here = ExecutionSlot::zone(slot);
        let from = self.occupancy.running_raw(here);
        if !self.occupancy.replace(here, from, to) {
            return None;
        }
        let Some(grant) = self.spaces.grant(index, to) else {
            self.occupancy.replace(here, to, 0);
            self.counters
                .el1_space_refusals
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        self.counters
            .el1_space_switches
            .fetch_add(1, Ordering::Relaxed);
        Some(grant)
    }

    /// The host, with `slot`'s vCPU out of the guest after the in-ring owner
    /// crossed `space`'s root exit there. That crossing abandons EL1's stack
    /// on the vCPU, so EL1 never runs its own [`Self::release_space`]: the
    /// word it published names `space` with no installer behind it, and the
    /// next host install on the slot (the process's terminal owner loading)
    /// would be refused. Exact: only `space` is retired; an empty word means
    /// EL1 already left; any other space is a broken invariant.
    pub fn retire_exited_space(
        &self,
        slot: SlotId,
        space: AddressSpaceKey,
    ) -> Result<(), ForeignInstalledSpace> {
        let here = ExecutionSlot::zone(slot);
        if self.occupancy.vacate(here, space) {
            return Ok(());
        }
        match self.occupancy.running_raw(here) {
            0 => Ok(()),
            running => Err(ForeignInstalledSpace { running }),
        }
    }

    /// EL1 on `slot`, after switching the vCPU to the maintenance root:
    /// no address space is installed on it any more. The answer says
    /// whether the space that left can ever be installed again: a
    /// [`VacatedSpace::Retiring`] space's retained custody (a retired fork
    /// child's quarantined tables) waits for exactly this absence, so the
    /// caller tells that custody's owner (#3030).
    pub fn release_space(&self, slot: SlotId) -> VacatedSpace {
        let here = ExecutionSlot::zone(slot);
        let from = self.occupancy.running_raw(here);
        if from == 0 || !self.occupancy.replace(here, from, 0) {
            return VacatedSpace::Nothing;
        }
        // Read the gate after the vacate (both SeqCst). Whoever closes a
        // space does so while installed on a slot and vacates after: the
        // last slot to leave a closed space therefore always reads it
        // closed (or its entry already retired), and its owner's absence
        // scan after this answer sees every slot empty.
        match self.spaces.find(from) {
            Some(index) if self.spaces.gate(index) & spaces::GATE_CLOSED == 0 => VacatedSpace::Open,
            _ => VacatedSpace::Retiring,
        }
    }

    /// Revalidate the slot's current running owner before a plain unswitch.
    pub fn running_record(&self, slot: SlotId, record: RecordId) -> Option<RunningRecord<'_, C>> {
        let rec = self.record(record);
        let (Claim::OnCpu { slot: owner, seq } | Claim::OnCpuRequested { slot: owner, seq }) =
            rec.claim()
        else {
            return None;
        };
        (owner == slot && !self.has_switched_wake(slot, record)).then(|| RunningRecord {
            zone: self,
            record: self.record_ref(record),
            slot,
            seq,
        })
    }

    /// Mint a [`SelfYieldProof`] for the record currently running on `slot`,
    /// authenticated against `record` (id + incarnation) and execution
    /// `generation`. Must only be called by the seat executing `slot` (#4283).
    pub fn self_yield_proof(
        &self,
        slot: SlotId,
        record: RecordRef,
        generation: u64,
    ) -> Option<SelfYieldProof<'_, C>> {
        if record.incarnation == 0 || self.slot(slot).current() != Some(record.id) {
            return None;
        }
        let rec = self.record(record.id);
        if rec.incarnation() != record.incarnation || rec.identity().generation != generation {
            return None;
        }
        let running = self.running_record(slot, record.id)?;
        if running.record != record {
            return None;
        }
        Some(SelfYieldProof {
            running,
            generation,
        })
    }

    /// Mark the seat's own `OnCpu` record as yielding to its host owner with
    /// [`Handback::Control`]. Requires a [`SelfYieldProof`] for this zone;
    /// external callers remain refused by `claim_for_host(Control)` (#4283).
    pub fn claim_self_yield(&self, proof: &SelfYieldProof<'_, C>) -> HostClaim {
        if !core::ptr::eq(proof.running.zone, self) {
            return HostClaim::Stale;
        }
        let r = proof.running.record;
        let slot = proof.running.slot;
        let rec = self.record(r.id);
        loop {
            let claim = rec.claim();
            if rec.incarnation() != r.incarnation
                || rec.identity().generation != proof.generation
                || self.slot(slot).current() != Some(r.id)
                || self.has_switched_wake(slot, r.id)
            {
                return HostClaim::Stale;
            }
            match claim {
                Claim::OnCpu { slot: owner, seq } | Claim::OnCpuRequested { slot: owner, seq }
                    if owner == slot && seq == proof.running.seq =>
                {
                    rec.host_wanted.publish(r.incarnation, Handback::Control);
                    if !rec.cas(claim, Claim::OnCpuRequested { slot, seq }) {
                        continue;
                    }
                    self.counters
                        .el1_held_refusals
                        .fetch_add(1, Ordering::Relaxed);
                    return HostClaim::El1Held { slot };
                }
                _ => return HostClaim::Stale,
            }
        }
    }

    /// Mint a [`HostZonePark`] proof and publish the record's
    /// incarnation-tagged `host_continuation` word (§2.1 rule 1).
    ///
    /// Refused, and counted in [`ZoneCounters::resident_host_parks`], for a
    /// slot's registered home: the ring keeps the seat of a resident thread's
    /// wait, and a host continuation would give the thread a second owner.
    pub fn mint_host_zone_park(&self, record: RecordRef) -> Option<HostZonePark> {
        let rec = self.live(record)?;
        if let Some(slot) = rec.home()
            && self.is_resident_home(slot, record.id)
        {
            self.counters
                .resident_host_parks
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        rec.host_continuation.publish(record.incarnation);
        if rec.incarnation() != record.incarnation {
            rec.host_continuation.clear_if(record.incarnation);
            return None;
        }
        Some(HostZonePark { record })
    }

    /// Clear `host_continuation` when the host zone wait for `record` is
    /// consumed or dropped. Uses CAS so a stale wait cannot clear a newer
    /// incarnation.
    pub fn clear_host_continuation(&self, record: RecordRef) -> bool {
        self.record(record.id)
            .host_continuation
            .clear_if(record.incarnation)
    }

    fn has_switched_wake(&self, slot: SlotId, record: RecordId) -> bool {
        self.slot(slot).current.load(Ordering::Acquire) == (record.raw() | SWITCHED_WAKE)
    }

    /// Commit an admitted switch-in and release its result to the loader.
    /// Call this before entering code that can publish a new park or yield.
    pub fn commit_switch_in(&self, slot: SlotId, mut switched: SwitchedIn) -> Option<u64> {
        assert!(
            switched.belongs_to(self, slot),
            "switch-in belongs to another slot"
        );
        if switched.consumed.raw().is_some() {
            let committed = self.slot(slot).current.compare_exchange(
                switched.current_word(),
                switched.record.raw(),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            switched.consumed.settle();
            assert!(committed.is_ok(), "switch-in no longer owns its slot");
        }
        switched.result()
    }

    /// EL1: undo the switch-in `switched` that cannot run
    /// (its address space refused the install, or the slot's affinity
    /// excludes it): the switch-in is undone, so the wake it consumed goes
    /// back on the record with it, and its next switch-in delivers the same
    /// result (#3519). Returns whether this call published the queued record.
    pub fn unswitch_refused(
        &self,
        slot: SlotId,
        mut switched: SwitchedIn,
        passes: &OwedPasses,
    ) -> bool {
        if !switched.belongs_to(self, slot) {
            return false;
        }
        let rec = self.record(switched.record);
        let current = switched.current_word();
        self.unswitch_with(
            slot,
            switched.record,
            &SpinForever,
            |_| self.slot(slot).current.load(Ordering::Acquire) == current,
            || {
                let _ = rec.return_consumed_wake(&switched.consumed);
                switched.consumed.settle();
            },
            passes,
        )
    }

    /// Requeue at the head, waiting for the slot lock as `wait` says. False:
    /// `record` was not switched in on `slot` (or the lock was not taken),
    /// and nothing changed.
    fn unswitch_with(
        &self,
        slot: SlotId,
        record: RecordId,
        wait: &impl LockWait<C>,
        eligible: impl FnOnce(Claim) -> bool,
        rollback: impl FnOnce(),
        passes: &OwedPasses,
    ) -> bool {
        let rec = self.record(record);
        let from = rec.claim();
        let (Claim::OnCpu { slot: owner, seq } | Claim::OnCpuRequested { slot: owner, seq }) = from
        else {
            return false;
        };
        if owner != slot {
            return false;
        }
        let Some(guard) = self.slot_lock(slot, wait, passes) else {
            return false;
        };
        if !eligible(from) {
            return false;
        }
        if !rec.cas(from, Claim::Queued { slot, seq })
            && !rec.cas(
                Claim::OnCpuRequested { slot, seq },
                Claim::Queued { slot, seq },
            )
        {
            return false;
        }
        // The CAS, not the earlier requeue decision, owns rollback. A lock
        // refusal or losing CAS still falls through to terminal commit.
        rollback();
        let s = self.slot(slot);
        if s.current() == Some(record) {
            s.current.store(NIL, Ordering::Release);
        }
        self.push_front_locked(&guard, record);
        true
    }

    /// Put `record` at the head of the run queue `guard` holds.
    fn push_front_locked(&self, guard: &SlotGuard<'_, C>, record: RecordId) {
        let s = self.slot(guard.slot);
        let head = s.head.load(Ordering::Relaxed);
        self.record(record).next.store(head, Ordering::Release);
        s.head.store(record.raw(), Ordering::Release);
        if head == NIL {
            s.tail.store(record.raw(), Ordering::Release);
            s.queued_since.store(0, Ordering::Release);
        }
        s.len.fetch_add(1, Ordering::AcqRel);
        self.queued_map[guard.slot.index() / 64]
            .fetch_or(1 << (guard.slot.index() % 64), Ordering::AcqRel);
    }

    /// Remove and return the head of `slot`'s run queue.
    fn pop_head(&self, slot: SlotId, passes: &OwedPasses) -> Option<RecordId> {
        let guard = self.slot_lock(slot, &SpinForever, passes)?;
        let record = RecordId::from_raw(self.slot(slot).head.load(Ordering::Relaxed))?;
        self.remove_locked(&guard, record).then_some(record)
    }

    /// Select and commit a record for callers that only need its identity.
    /// Loaders use [`Self::switch_in_full`] to carry the result through
    /// admission and handle an install refusal.
    pub fn switch_in(&self, slot: SlotId, passes: &OwedPasses) -> Option<RecordId> {
        self.switch_in_full(slot, passes).map(|switched| {
            let record = switched.record();
            let _ = self.commit_switch_in(slot, switched);
            record
        })
    }

    /// Take the oldest eligible thread off the queue and make it current.
    /// The loader commits the selection after admission or returns it
    /// through a refused switch-in. Cancelled records are left for the executor.
    pub fn switch_in_full(&self, slot: SlotId, passes: &OwedPasses) -> Option<SwitchedIn> {
        let s = self.slot(slot);
        if s.has_pending_switch_in() {
            return None;
        }
        let head = self.runnable_head(slot)?;
        if self.record(head).needs_host() {
            // EL1 never runs it at EL0: the caller leaves for the host.
            return None;
        }
        if !self.runs_mm_of(slot, self.record(head)) {
            // Queued for the address space the slot ran before the host
            // loaded another; the executor moves it ([`Self::relocate`]).
            return None;
        }
        let record = {
            let guard = self.slot_lock(slot, &SpinForever, passes)?;
            if !self.remove_locked(&guard, head) {
                return None;
            }
            head
        };
        let rec = self.record(record);
        let Claim::Queued { slot: owner, seq } = rec.claim() else {
            return None;
        };
        if owner != slot || !rec.cas(Claim::Queued { slot, seq }, Claim::OnCpu { slot, seq }) {
            return None;
        }
        s.terminal[0].store(0, Ordering::Release);
        rec.last_slot.store(slot.plus_one(), Ordering::Relaxed);
        self.counters.el1_switches.fetch_add(1, Ordering::Relaxed);
        let switched = self.publish_switch_in(
            slot,
            record,
            s.host_record.load(Ordering::Acquire) == record.raw(),
        );
        Some(switched)
    }

    fn publish_switch_in(&self, slot: SlotId, record: RecordId, home: bool) -> SwitchedIn {
        let (result, consumed) = self.record(record).take_switch_in_result();
        let switched = SwitchedIn {
            result: result.unwrap_or_default(),
            zone: core::ptr::from_ref(self).addr(),
            record,
            slot,
            has_result: result.is_some(),
            home,
            consumed,
        };
        self.slot(slot)
            .current
            .store(switched.current_word(), Ordering::Release);
        switched
    }

    /// EL1: the record the running thread parks into (or is preempted into).
    /// The host-loaded thread (no record switched in) gets a new home record
    /// for `identity`; a switched-in thread uses its own.
    pub fn current_or_new(
        &self,
        slot: SlotId,
        identity: ThreadIdentity,
    ) -> Result<RecordId, Exhausted> {
        self.slot(slot).terminal[0].store(0, Ordering::Release);
        match self.slot(slot).current() {
            Some(record) => Ok(record),
            None => {
                let record = self.alloc_record(identity)?;
                self.record(record)
                    .home
                    .store(slot.plus_one(), Ordering::Release);
                self.slot(slot)
                    .host_record
                    .store(record.raw(), Ordering::Release);
                Ok(record)
            }
        }
    }

    /// Retain the identity authenticated before the successful terminal
    /// record release. The slot owner publishes before crossing to the host.
    pub fn publish_terminal(&self, slot: SlotId, identity: ThreadIdentity) {
        let words = &self.slot(slot).terminal;
        words[1].store(identity.generation, Ordering::Relaxed);
        words[2].store(identity.mm, Ordering::Relaxed);
        words[3].store(identity.serial, Ordering::Relaxed);
        words[0].store(identity.tid, Ordering::Release);
    }

    /// Identity retained after record release. The host holds this slot
    /// stopped and consumes its owed work before reset or another entry can
    /// replace the publication. This is notification only; retained member
    /// and record custody still authenticate terminal settlement.
    pub fn terminal_identity(&self, slot: SlotId) -> Option<ThreadIdentity> {
        let words = &self.slot(slot).terminal;
        let tid = words[0].load(Ordering::Acquire) & !(1 << 63);
        (tid != 0).then(|| ThreadIdentity {
            tid,
            generation: words[1].load(Ordering::Relaxed),
            mm: words[2].load(Ordering::Relaxed),
            serial: words[3].load(Ordering::Relaxed),
            ..ThreadIdentity::default()
        })
    }

    /// Authenticate a released execution, including after record reuse. A
    /// retired marker licenses only completion of that child's owed wake.
    pub fn terminal_matches(
        &self,
        slot: SlotId,
        identity: ThreadIdentity,
        phase: TerminalPhase,
    ) -> bool {
        let lane = self.slot(slot);
        let state = identity.tid
            | if phase == TerminalPhase::Retired {
                1 << 63
            } else {
                0
            };
        identity.tid != 0
            && identity.tid < (1 << 63)
            && identity.generation != 0
            && identity.mm != 0
            && lane.current().is_none()
            && (phase == TerminalPhase::PendingRetirement || self.installed_space(slot) == 0)
            && lane.terminal[0].load(Ordering::Acquire) == state
            && lane.terminal[1].load(Ordering::Relaxed) == identity.generation
            && lane.terminal[2].load(Ordering::Relaxed) == identity.mm
            && lane.terminal[3].load(Ordering::Relaxed) == identity.serial
    }

    /// Accept retirement once. Caller holds this CPU stopped, so slot entry
    /// and its identity cannot change between authentication and publication.
    pub fn accept_terminal(&self, slot: SlotId, identity: ThreadIdentity) -> bool {
        self.terminal_matches(slot, identity, TerminalPhase::PendingRetirement)
            && self.slot(slot).terminal[0]
                .compare_exchange(
                    identity.tid,
                    identity.tid | (1 << 63),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    /// EL1: undo [`Self::current_or_new`] for a new home record that was
    /// never published (a park or preemption that could not complete).
    pub fn discard_unpublished(&self, slot: SlotId, record: RecordId) {
        let s = self.slot(slot);
        let exact = self.record_ref(record);
        if s.host_record.load(Ordering::Acquire) == record.raw() {
            s.host_record.store(NIL, Ordering::Release);
        }
        s.clear_retained_home_if_record(exact);
        self.record(record).home.store(0, Ordering::Release);
        self.free_record(record);
    }

    /// Retire the exact unpublished record retained for this running host lane.
    /// Published or switched records must use their existing current owner.
    pub fn release_host_home(&self, slot: SlotId, record: RecordId) -> bool {
        self.release_host_home_with(slot, record, || true)
    }

    /// Commit terminal ownership after every refusal check, before release.
    pub fn release_host_home_with(
        &self,
        slot: SlotId,
        record: RecordId,
        mut finish: impl RecordRelease,
    ) -> bool {
        let lane = self.slot(slot);
        let owned = self.record(record);
        if lane.current().is_some()
            || lane.host_record() != Some(record)
            || owned.claim() != Claim::Free
            || owned.home.load(Ordering::Acquire) != slot.plus_one()
        {
            return false;
        }
        // Terminal, like `release_current_with`: the host lane's thread never
        // replays an unlinked anonymous-edit call (#3653) or metadata receipt
        // (#3759) it still holds.
        let replay = owned.take_terminal_replay_operation();
        if owned.holds_custody() || !finish.commit() {
            if let Some(index) = replay {
                owned.restore_terminal_replay_operation(index);
            }
            return false;
        }
        self.discard_unpublished(slot, record);
        true
    }

    /// EL1: the running thread on `slot` parked (its record is published);
    /// nothing is switched in until [`Self::switch_in`].
    pub fn clear_current(&self, slot: SlotId) {
        let current = &self.slot(slot).current;
        let old = current.load(Ordering::Acquire);
        if old & SWITCHED_WAKE == 0 {
            let _ = current.compare_exchange(old, NIL, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    fn clear_retained_switch_in(&self, slot: SlotId, current: u32) {
        let cleared = self.slot(slot).current.compare_exchange(
            current,
            NIL,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        assert!(cleared.is_ok(), "retained park lost its current slot");
    }

    /// Inspect the currently switched record's own authority rather than the
    /// host-loaded source. No scan or queue demand is needed for exclusion.
    pub fn current_affinity_excludes_cpu(&self, slot: SlotId) -> bool {
        let lane = self.slot(slot);
        lane.current().is_some_and(|record| {
            !self
                .record(record)
                .allows_cpu(lane.cpu.load(Ordering::Acquire))
        })
    }

    /// After publishing a mask, prompt an exact EL1-owned running record.
    /// Pair with the post-OnCpu fence in the loader: either this reader sees
    /// the running claim, or admission sees the new mask before loading it.
    ///
    /// `mask` is the mask the thread's control just published. A record
    /// whose affinity source is bound reads that control itself; an unbound
    /// one (a thread born in a venue that never mapped its control's
    /// authority, as on x86 CPL0) keeps its own word, which takes `mask`
    /// here, so every placement, in either venue, reads the live affinity.
    ///
    /// A thread parked in the carrier deadline heap, lent there by a slot
    /// whose CPU left the guest ([`Self::lend_slot_timers`]), waits for a
    /// CPU its affinity allows to adopt the park. Each live CPU the new
    /// affinity allows is prompted to look again, so a change that moves the
    /// thread off every CPU that refused it never strands its timer.
    pub fn affinity_change_effects(
        &self,
        reference: RecordRef,
        mask: u64,
        effects: &mut WakeEffects,
    ) {
        if let Some(record) = self.live(reference) {
            record.set_affinity(mask);
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        let Some(record) = self.live(reference) else {
            return;
        };
        let claim = record.claim();
        if matches!(claim, Claim::Parked { .. }) && self.carrier_deadlines_pending() {
            for index in 0..ZONE_SLOTS {
                if let Some(peer) = SlotId::from_index(index)
                    && self.slot(peer).is_live()
                    && record.allows_cpu(self.slot(peer).cpu.load(Ordering::Acquire))
                {
                    effects.request_reschedule(peer);
                }
            }
            return;
        }
        let (Claim::OnCpu { slot, .. } | Claim::OnCpuRequested { slot, .. }) = claim else {
            return;
        };
        if !record.allows_cpu(self.slot(slot).cpu.load(Ordering::Acquire))
            && record.incarnation() == reference.incarnation
        {
            effects.request_reschedule(slot);
        }
    }

    /// EL1 preempts the running thread of `slot` into `record` (from
    /// [`Self::current_or_new`], its context already saved): it becomes
    /// runnable at the tail of the slot's run queue, to resume with its
    /// registers as they were. Room was made by the switch that follows (the
    /// caller switched the head in first).
    ///
    /// **Handback preservation (#3390):** `requeue_resumed` preserves an
    /// unconsumed `Signal` or `Timeout` wake handback while either
    /// `rec.service_parked()` or `rec.has_object_operation()` holds (so an
    /// IRQ preemption before syscall replay never loses `-EINTR` /
    /// `-ETIMEDOUT`), and stores [`Handback::Resumed`] otherwise (clearing
    /// stale `Woken` or non-object-operation handbacks).
    pub fn requeue_preempted(
        &self,
        slot: SlotId,
        record: RecordId,
        passes: &OwedPasses,
    ) -> Requeue {
        self.requeue_resumed(slot, record, false, true, passes)
    }

    /// Requeue a checkpointed native owner record back onto the head of `slot`'s
    /// run queue with [`Handback::Resumed`] so its next selection immediately
    /// resumes its published context and `OwnerContinuation` without re-applying
    /// an earlier wait's wake handback.
    pub fn requeue_checkpoint_head(
        &self,
        slot: SlotId,
        record: RecordId,
        passes: &OwedPasses,
    ) -> Requeue {
        self.requeue_resumed(slot, record, true, false, passes)
    }

    /// Requeue a checkpointed native owner record back onto the tail of `slot`'s
    /// run queue with [`Handback::Resumed`], without counting an EL1 preemption
    /// (#4118): a ring-owned member returning from a host forward resumes after
    /// any peer already waiting on the slot instead of cutting ahead of it.
    pub fn requeue_checkpoint_tail(
        &self,
        slot: SlotId,
        record: RecordId,
        passes: &OwedPasses,
    ) -> Requeue {
        self.requeue_resumed(slot, record, false, false, passes)
    }

    fn requeue_resumed(
        &self,
        slot: SlotId,
        record: RecordId,
        push_front: bool,
        count_preemption: bool,
        passes: &OwedPasses,
    ) -> Requeue {
        // The claim and queue membership become visible together to a host
        // requester. It must not observe Queued before push.
        let rec = self.record(record);
        let Some(guard) = self.slot_lock(slot, &SpinForever, passes) else {
            return Requeue::Refused(rec.claim());
        };
        let observed = rec.claim();
        if self.has_switched_wake(slot, record) {
            return Requeue::Refused(observed);
        }
        let queued = match observed {
            from @ (Claim::OnCpu { slot: owner, seq }
            | Claim::OnCpuRequested { slot: owner, seq })
                if owner == slot =>
            {
                rec.cas(from, Claim::Queued { slot, seq })
                    || rec.cas(
                        Claim::OnCpuRequested { slot, seq },
                        Claim::Queued { slot, seq },
                    )
            }
            Claim::Free => {
                // A new home record: it was never parked, so it goes straight
                // to the run queue under a fresh park number.
                let seq = self.next_seq(record);
                rec.last_seq.store(seq, Ordering::Relaxed);
                rec.claim
                    .store(Claim::Queued { slot, seq }.encode(), Ordering::Release);
                true
            }
            _ => false,
        };
        if !queued {
            return Requeue::Refused(observed);
        }
        // A yield resumes its own saved continuation, so a consumed wake's
        // stale handback (`Woken` from an earlier wait) must not overwrite
        // the saved syscall return: store `Resumed`. A service-parked
        // record's handback is its owner's, not the yielding service's: a
        // live `Signal` or `Timeout` must survive for the owner's rerun (the
        // model's `YieldWritesOwnerHandback`), and the service's own resume
        // reads no handback (`switch_in_full` hands it `None`).
        // Also preserve a live `Signal` or `Timeout` handback while an object
        // wait operation is still installed: an ordinary IRQ preemption (x86
        // `signal_irq_return`, ARM `enforce_affinity`/tick) can land after
        // `switch_in_full` and before the replayed syscall consumes that
        // operation (#3390, matching `settle_vacated_handback`).
        let keep_owner_handback = rec.service_parked()
            || (rec.has_object_operation()
                && matches!(
                    Handback::from_raw(rec.raw_handback()),
                    Some(Handback::Signal | Handback::Timeout)
                ));
        if !keep_owner_handback {
            let _ = rec.store_owner_wake(Handback::Resumed, None);
        }
        rec.last_slot.store(slot.plus_one(), Ordering::Relaxed);
        let s = self.slot(slot);
        if s.current.load(Ordering::Acquire) == record.raw() {
            s.current.store(NIL, Ordering::Release);
        }
        if push_front {
            self.push_front_locked(&guard, record);
        } else {
            self.push_locked(&guard, record, None);
            if count_preemption {
                self.counters
                    .el1_preemptions
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        Requeue::Queued
    }

    /// EL1: move queued threads that are not homed on `slot` to idle slots
    /// that may take them (at a tick, before preempting). Returns how many
    /// moved; their SGIs go to `effects`.
    pub fn migrate_queued(&self, slot: SlotId, effects: &mut WakeEffects) -> usize {
        let passes = OwedPasses::new();
        let moved = self.migrate_queued_owing(slot, effects, &passes);
        passes.fold_into(effects);
        moved
    }

    fn migrate_queued_owing(
        &self,
        slot: SlotId,
        effects: &mut WakeEffects,
        passes: &OwedPasses,
    ) -> usize {
        // The queueing half of the idle scan's pair ([`Self::take_idle_work`]):
        // the threads queued here are visible before the idle map is read.
        fence(Ordering::SeqCst);
        let mut moved = 0;
        let len = self.slot(slot).queued();
        for _ in 0..len {
            let Some(record) = self.pop_head(slot, passes) else {
                break;
            };
            let rec = self.record(record);
            let target = if rec.home().is_none() && !rec.is_cancelled() && !rec.host_wanted() {
                self.find_idle(rec, slot)
            } else {
                None
            };
            let placed = target.is_some_and(|target| {
                let Some(guard) = self.slot_lock(target, &BoundedSpin(EL1_SLOT_LOCK_SPINS), passes)
                else {
                    return false;
                };
                if !self.accepts(target, rec, false) {
                    return false;
                }
                let Claim::Queued { slot: owner, seq } = rec.claim() else {
                    return false;
                };
                if owner != slot
                    || !rec.cas(
                        Claim::Queued { slot, seq },
                        Claim::Queued { slot: target, seq },
                    )
                {
                    return false;
                }
                let state = self.slot(target).state();
                self.push_locked(&guard, record, None);
                drop(guard);
                if state == SlotState::IdleWfi {
                    effects.push_sgi(target);
                }
                true
            });
            if placed {
                moved += 1;
                self.counters.el1_migrations.fetch_add(1, Ordering::Relaxed);
            } else if let Some(guard) = self.slot_lock(slot, &SpinForever, passes) {
                // Back at the tail: the order of the rest is kept.
                self.push_locked(&guard, record, None);
                drop(guard);
                #[cfg(all(test, feature = "loom"))]
                if carrick_model::mutant::is(Mutant::PutBackNoKick) {
                    continue;
                }
                self.kick_idle_thieves(slot, rec, effects);
            }
        }
        moved
    }

    /// The queueing half of the idle scan's pair ([`Self::take_idle_work`])
    /// for a thread `slot` put back on its own run queue after it was on no
    /// run queue while it was being placed ([`Self::migrate_queued`]). An
    /// idle scan that published its idle bit meanwhile read the run queues
    /// without it and may sleep: with the thread queued again, read
    /// `idle_map` and kick every idle slot that may take it, so its scan
    /// runs again and steals it (#3053). Either this read sees the scan's
    /// idle bit, or the scan's queue read sees the thread. A slot that may
    /// take it and is idle now was not when the placement looked (or its
    /// lock was busy), so these kicks come only from that window.
    fn kick_idle_thieves(&self, slot: SlotId, rec: &ZoneRecord<C>, effects: &mut WakeEffects) {
        if rec.home().is_some() || rec.is_cancelled() {
            // No scan steals it ([`Self::steal_from`]).
            return;
        }
        fence(Ordering::SeqCst);
        for (word_index, word) in self.idle_map.iter().enumerate() {
            let mut bits = word.load(Ordering::Acquire);
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let Some(idle) = SlotId::from_index(word_index * 64 + bit) else {
                    continue;
                };
                if idle != slot && self.accepts(idle, rec, false) {
                    // Idle, so its queue is empty: an `IdleSpin` slot's
                    // pending SGI ends its next WFI as an `IdleWfi` one's
                    // ends this one.
                    effects.push_sgi(idle);
                }
            }
        }
    }

    /// The release of `released`'s run-queue lock that an idle scan enrolled
    /// on ([`Self::slot_lock_or_enrol_scan`]): owe every idle slot but
    /// `released` another scan. The enrolled scan published its idle bit
    /// before it enrolled, so this read sees it. Each is owed a reschedule
    /// (the durable half its pre-WFI recheck reads, [`Self::take_resched`])
    /// and an SGI (for one already in WFI), into `passes` for the releaser's
    /// caller to send. A slot that left idle meanwhile takes one spurious
    /// pass.
    fn owe_scan_passes(&self, released: SlotId, passes: &OwedPasses) {
        fence(Ordering::SeqCst);
        for (word_index, word) in self.idle_map.iter().enumerate() {
            let mut bits = word.load(Ordering::Acquire);
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let Some(idle) = SlotId::from_index(word_index * 64 + bit) else {
                    continue;
                };
                if idle == released {
                    continue;
                }
                self.owe_resched(idle);
                passes.owe(idle);
            }
        }
    }

    fn timer_ticket_live(&self, ticket: timer_index::Ticket) -> bool {
        self.live(ticket.record).is_some_and(|record| {
            record.claim() == Claim::Parked { seq: ticket.seq }
                && record.deadline() == Some(ticket.deadline)
        })
    }

    fn first_timer(&self, serving: timer_index::Serving) -> Option<timer_index::Ticket> {
        self.timers
            .minimum(serving, |ticket| self.timer_ticket_live(ticket))
    }

    /// The host server and a guest CPU (including one that adopted a lent
    /// park) agree on the first tick at which a live ticket can expire.
    fn due_timer(
        &self,
        serving: timer_index::Serving,
        now: CounterTick,
    ) -> Option<timer_index::Ticket> {
        self.first_timer(serving)
            .filter(|ticket| ticket.deadline <= now.raw())
    }

    /// The earliest authenticated timed park served by this slot.
    pub fn timer_owner(&self, slot: SlotId) -> Option<TimerOwner> {
        let ticket = self.first_timer(timer_index::Serving::SlotTimer(slot))?;
        Some(TimerOwner {
            record: ticket.record,
            seq: ticket.seq,
        })
    }

    /// Reserve an exact record's timer admission before park publication.
    /// Publication activates it in the slot's shared deadline heap. One node
    /// per record bounds capacity independently of executor population.
    pub fn arm_timer(&self, slot: SlotId, record: RecordId, seq: u32) -> Result<(), TimerBusy> {
        self.arm_timer_result(slot, record, seq, NativeReturnWord(0))
    }

    /// The personality supplies the scalar timeout answer at admission, before
    /// the operation relinquishes its native syscall continuation.
    pub fn arm_timer_result(
        &self,
        slot: SlotId,
        record: RecordId,
        seq: u32,
        result: NativeReturnWord,
    ) -> Result<(), TimerBusy> {
        self.timers
            .reserve(timer_index::Ticket {
                slot: timer_index::Serving::SlotTimer(slot),
                result: result.0,
                record: self.record_ref(record),
                seq,
                deadline: 0,
            })
            .then_some(())
            .ok_or(TimerBusy)
    }

    /// Roll back an unpublished exact timer reservation after enrollment fails.
    pub fn cancel_timer_admission(&self, record: RecordRef) {
        self.timers.cancel_admission(record);
    }

    /// Timer nodes held by active parks or unpublished admissions.
    pub fn timer_node_count(&self) -> usize {
        self.timers.allocated_nodes()
    }

    /// Each admitted record has capacity for one timer lease. Other records'
    /// deadlines never prevent admission on the same serving slot.
    pub fn timer_admission_available(&self, _slot: SlotId) -> bool {
        true
    }

    /// Take one foreign deadline when an executor leaves the guest. The
    /// carrier drains these receipts before settling the home record.
    pub fn take_foreign_timer(&self, slot: SlotId) -> Option<ForeignTimer> {
        let (ticket, native) = self.timers.take_foreign(
            timer_index::Serving::SlotTimer(slot),
            self.slot(slot).host_record(),
            |ticket| self.timer_ticket_live(ticket),
            |ticket| {
                self.live(ticket.record)
                    .is_some_and(ZoneRecord::has_native_execution_owner)
            },
        )?;
        Some(ForeignTimer {
            record: ticket.record,
            seq: ticket.seq,
            native,
        })
    }

    /// Minimum of the carrier heap, independent of every slot's lifetime.
    pub fn native_timed_park(&self) -> Option<NativeTimedPark> {
        self.native_park(self.first_timer(timer_index::Serving::CarrierDeadline)?)
    }

    /// Whether the carrier has more work at this reading, even if a
    /// concurrent wake won the previous ticket.
    pub fn native_timer_due(&self, now: CounterTick) -> bool {
        self.due_timer(timer_index::Serving::CarrierDeadline, now)
            .is_some()
    }

    fn native_park(&self, ticket: timer_index::Ticket) -> Option<NativeTimedPark> {
        let rec = self.live(ticket.record)?;
        Some(NativeTimedPark {
            record: ticket.record,
            seq: ticket.seq,
            deadline: CounterTick::new(ticket.deadline),
            completion: if rec.holds_custody() {
                NativeTimerCompletion::Object
            } else {
                NativeTimerCompletion::Scalar(NativeReturnWord(ticket.result))
            },
        })
    }

    /// Expiry and wake arbitrate on the same Parked sequence. The owned
    /// transfer keeps cancellation/reuse out while unlinking and publishing
    /// the scalar answer or retained object timeout. No host syscall is run.
    pub fn expire_native_timer(
        &self,
        now: CounterTick,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
    ) -> Option<RecordRef> {
        let ticket = self.due_timer(timer_index::Serving::CarrierDeadline, now)?;
        let park = self.native_park(ticket)?;
        let rec = self.live(park.record)?;
        let transfer = self.begin_host_transfer(park.record, Claim::Parked { seq: park.seq })?;
        match park.completion {
            NativeTimerCompletion::Scalar(result) => self.mark_woken(rec, result.0),
            NativeTimerCompletion::Object => {
                rec.mark_object_timeout();
                self.mark_woken(rec, 0);
            }
        }
        self.unlink_all(park.record.id, wait, completion);
        self.counters.el1_timeouts.fetch_add(1, Ordering::Relaxed);
        transfer.publish()
    }

    /// Whether a neutral host `Scheduler` owns fairness preemption on `slot`.
    ///
    /// ```compile_fail,E0599
    /// fn assert_without_a_driver(zone: &carrick_sched_core::ZoneTables) {
    ///     zone.set_host_fairness_owner(true);
    /// }
    /// ```
    pub fn slot_host_fairness_owner(&self, slot: SlotId) -> bool {
        self.slot(slot).resched_owed.load(Ordering::Acquire) & HOST_FAIRNESS_OWNER_BIT != 0
    }

    /// Record that EL1 completed a caught-signal delivery or `rt_sigreturn`
    /// transition on host-loaded `slot` and owes a fresh EL0 fairness slice
    /// if a mid-EL1 host fairness kick bounced the boundary before EL0 ran (#4142).
    pub fn owe_host_slice_refresh(&self, slot: SlotId) {
        self.slot(slot)
            .resched_owed
            .fetch_or(HOST_SLICE_REFRESH_BIT, Ordering::Release);
    }

    /// Consume any owed host fairness-slice refresh on `slot`.
    pub fn take_host_slice_refresh(&self, slot: SlotId) -> bool {
        self.slot(slot)
            .resched_owed
            .fetch_and(!HOST_SLICE_REFRESH_BIT, Ordering::AcqRel)
            & HOST_SLICE_REFRESH_BIT
            != 0
    }

    /// Whether `slot` is currently running a host-loaded thread on a CPU bound
    /// to an attached neutral host scheduler (`host_fairness_owner`,
    /// `current == None`, `installed_space != 0`, `driver != None`,
    /// `bound_cpu != None`).
    ///
    /// For such a slot, the neutral scheduler's preemption driver is the single
    /// owner of fairness preemption against zone-queued members (#4141): neither
    /// the ring's `PREEMPT_SLICE_NS` timer nor ARM's `GIC_RESCHED_INTID` entry
    /// check runs a competing slice clock. Ring-owned / switched-in threads
    /// (`current.is_some()`), idle slots (`installed_space == 0`), unbound
    /// slots (`bound_cpu.is_none()`), and zones without an attached host
    /// fairness scheduler keep the ring's own slice clock.
    pub fn slot_host_loaded_on_scheduler(&self, slot: SlotId) -> bool {
        let s = self.slot(slot);
        self.slot_host_fairness_owner(slot)
            && s.current().is_none()
            && self.installed_space(slot) != 0
            && s.driver().is_some()
            && s.bound_cpu().is_some()
    }

    /// Whether a host-side placement onto `slot` owes a `resched_slot` kick.
    ///
    /// A `Running` host-loaded scheduler-bound slot (`current == None`,
    /// `bound_cpu == Some(...)`) does not: the caller notifies the neutral
    /// scheduler directly, whereas a bare resched kick cancels a running soft
    /// vCPU and turns into a spurious `GIC_KICK_INTID` exit on every timer
    /// wake (#4142). `IdleWfi`, switched-in ring threads, and unbound slots
    /// still owe their kick.
    pub fn slot_owes_host_placement_resched(&self, slot: SlotId) -> bool {
        !(self.slot(slot).state() == SlotState::Running && self.slot_host_loaded_on_scheduler(slot))
    }

    /// The end of the running thread's slice on `slot` while a thread waits
    /// on its run queue, in the caller's counter ticks; `None` with nothing
    /// queued or when the neutral scheduler owns fairness for a host-loaded
    /// slot (#4141). A wait not yet stamped (queued from another vCPU) starts
    /// at `now`. The one slice policy every ISA's timer programs
    /// ([`PREEMPT_SLICE_NS`] converted to `slice_ticks`): a thread queued
    /// behind a running one that never parks (a syscall poller) gets its
    /// turn when the slice ends, never only when some other interrupt
    /// arrives (#2360, #2306).
    pub fn slice_end(&self, slot: SlotId, now: u64, slice_ticks: u64) -> Option<u64> {
        let s = self.slot(slot);
        if s.queued() == 0 || self.slot_host_loaded_on_scheduler(slot) {
            return None;
        }
        let mut since = s.queued_since();
        if since == 0 {
            since = now;
            s.restart_slice(now);
        }
        Some(since.saturating_add(slice_ticks))
    }

    /// Earliest live deadline, pruning cancelled or completed park leases.
    pub fn timer_deadline(&self, slot: SlotId) -> Option<u64> {
        self.first_timer(timer_index::Serving::SlotTimer(slot))
            .map(|ticket| ticket.deadline)
    }

    /// The deadline a vCPU's hardware timer is armed for: the earliest of
    /// `slot`'s timed parks and the carrier's earliest process alarm
    /// (#3821). Every ISA arms its timer from this one value, so a process
    /// alarm preempts a running member and wakes an idle vCPU alike.
    pub fn hardware_deadline(&self, slot: SlotId) -> Option<u64> {
        match (self.timer_deadline(slot), self.process_alarm.due()) {
            (Some(park), Some(alarm)) => Some(park.min(alarm)),
            (park, alarm) => park.or(alarm),
        }
    }

    /// Publish a process alarm's due point; the published word only ever
    /// moves earlier until an expiry claims it (#3821).
    pub fn publish_process_alarm(&self, due: u64) {
        self.process_alarm.publish(due);
    }

    /// Whether a CPU owes the shared signal ingress a drain: a host signal
    /// waits in the queue (`ingress_empty` false), or a claimed process
    /// alarm (#3821), which is raised with the ingress, is pending. The one
    /// rule for every drain point on either ISA: a return boundary, and an
    /// idle CPU a host publication woke (#3862).
    pub fn signal_ingress_owed(&self, ingress_empty: bool) -> bool {
        !ingress_empty || self.process_alarm_pending()
    }

    /// A claimed process alarm waits for a signal-ingress drain.
    pub fn process_alarm_pending(&self) -> bool {
        self.process_alarm.pending()
    }

    /// Take a claimed process alarm: the caller raises every due timer and
    /// republishes the ones still armed.
    pub fn take_process_alarm(&self) -> bool {
        self.process_alarm.take()
    }

    /// Expire an owned timer and choose the next hardware deadline. A busy
    /// wake bucket retains its ticket and retries without terminating a task.
    #[allow(clippy::too_many_arguments)]
    pub fn expire_timer_and_rearm(
        &self,
        slot: SlotId,
        now: u64,
        result: u64,
        retry_ticks: u64,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
        passes: &OwedPasses,
        effects: &mut WakeEffects,
    ) -> Option<u64> {
        match self.expire_timer(slot, now, result, completion, passes, effects) {
            Ok(_) => self.hardware_deadline(slot),
            Err(()) => Some(now.saturating_add(retry_ticks.max(1))),
        }
    }

    /// EL1 at `now`: end `slot`'s timed park if its deadline passed. The
    /// thread is claimed onto the slot's run queue with `result`, unless a
    /// waker won it first. `Err(())`: a bucket lock was busy; the caller
    /// retries at its next timer check.
    ///
    /// A futex park leaves its bucket in `Transferring` custody, and its
    /// timer and the slot's run queue are taken only after the bucket is
    /// released (#3191). A host claimant (a signal) that comes in between
    /// only records its request; the thread then goes to the host through
    /// the completion chain, and `effects` reports the host boundary the
    /// caller owes ([`WakeEffects::handed_to_host`]), which it applies.
    #[allow(clippy::result_unit_err)]
    pub fn expire_timer(
        &self,
        slot: SlotId,
        now: u64,
        result: u64,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
        passes: &OwedPasses,
        effects: &mut WakeEffects,
    ) -> Result<bool, ()> {
        // A due process alarm leaves the hardware deadline here, on every
        // ISA's expiry path, and waits for this vCPU's next ingress drain.
        self.process_alarm.claim(now);
        let Some(ticket) =
            self.due_timer(timer_index::Serving::SlotTimer(slot), CounterTick::new(now))
        else {
            return Ok(false);
        };
        let record = ticket.record.id;
        let seq = ticket.seq;
        let Some(rec) = self.live(ticket.record) else {
            self.timers.remove(ticket);
            return Ok(false);
        };
        let entry_id = rec.first_entry.load(Ordering::Acquire);
        if entry_id == NIL {
            // A timed object park (an epoll wait): its queue, not a bucket.
            let expired = self.expire_object_park(slot, ticket.record, seq, completion, passes)?;
            self.timers.remove(ticket);
            if expired {
                self.counters.el1_timeouts.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(expired);
        }
        let bucket = self.entry(entry_id).bucket.load(Ordering::Relaxed) as usize;
        let Some(guard) = self.lock(bucket, &BoundedSpin(EL1_SLOT_LOCK_SPINS)) else {
            return Err(());
        };
        if self.entry(entry_id).bucket.load(Ordering::Relaxed) as usize != guard.bucket
            || self.live(ticket.record).is_none()
            || !rec.cas(Claim::Parked { seq }, Claim::transfer(seq))
        {
            drop(guard);
            self.timers.remove(ticket);
            return Ok(false);
        }
        self.unlink(&guard, entry_id);
        let _ = self.free_sibling_entry(rec, entry_id);
        drop(guard);
        // The timer goes before the thread can run: queued, it may park
        // again at once on a new timer this must not cancel.
        self.timers.remove(ticket);
        self.timers.cancel_record(record);
        self.counters.el1_timeouts.fetch_add(1, Ordering::Relaxed);
        if let Some(slot_guard) = self.slot_lock(slot, &SpinForever, passes)
            && rec.cas(Claim::transfer(seq), Claim::Queued { slot, seq })
        {
            self.mark_woken(rec, result);
            self.push_locked(&slot_guard, record, None);
            return Ok(true);
        }
        // A host claimant flagged the transfer meanwhile: this expiry still
        // owns it, and hands it to the host with its result.
        self.mark_woken(rec, result);
        self.defer_completion_handback(HostTransfer {
            zone: self,
            record: self.record_ref(record),
            seq,
        });
        effects.handed_to_host = true;
        Ok(true)
    }

    /// EL1: `slot` has nothing to run and polls (`wfi` false) or parks in
    /// WFI. Parking in WFI is decided under the slot's lock, so a waker that
    /// queues a thread either sees `IdleWfi` (and sends the SGI) or its
    /// thread is seen here (and the slot does not park): returns whether the
    /// slot may execute WFI now.
    pub fn enter_idle(&self, slot: SlotId, wfi: bool, passes: &OwedPasses) -> bool {
        let s = self.slot(slot);
        let word = &self.idle_map[slot.index() / 64];
        if !wfi {
            s.state.store(SlotState::IdleSpin as u32, Ordering::Release);
            word.fetch_or(1 << (slot.index() % 64), Ordering::AcqRel);
            return false;
        }
        let Some(_guard) = self.slot_lock(slot, &SpinForever, passes) else {
            return false;
        };
        if s.len.load(Ordering::Acquire) != 0 {
            // Publish the sleep, then read the gate (both SeqCst): a release
            // that lowers it either is seen here or sees this slot asleep
            // ([`Self::take_gate_sleepers`]).
            let gated = &self.gate_sleep_map[slot.index() / 64];
            gated.fetch_or(1 << (slot.index() % 64), Ordering::SeqCst);
            fence(Ordering::SeqCst);
            if !matches!(self.queue_head(slot), QueueHead::Gated) {
                gated.fetch_and(!(1 << (slot.index() % 64)), Ordering::SeqCst);
                return false;
            }
        }
        s.state.store(SlotState::IdleWfi as u32, Ordering::Release);
        word.fetch_or(1 << (slot.index() % 64), Ordering::AcqRel);
        true
    }

    /// A gate was just released: the slots asleep over a queue it may have
    /// made runnable, each owed a reschedule kick. A slot whose space is still
    /// paused looks again and goes back to sleep.
    pub(crate) fn take_gate_sleepers(&self) -> WakeEffects {
        let mut effects = WakeEffects::default();
        fence(Ordering::SeqCst);
        for (word, sleepers) in effects.sgi.iter_mut().zip(&self.gate_sleep_map) {
            if sleepers.load(Ordering::SeqCst) != 0 {
                *word = sleepers.swap(0, Ordering::SeqCst);
            }
        }
        effects
    }

    /// EL1: `slot` stops idling (it runs a thread, or leaves for the host).
    pub fn leave_idle(&self, slot: SlotId) {
        self.idle_map[slot.index() / 64].fetch_and(!(1 << (slot.index() % 64)), Ordering::AcqRel);
        let gated = &self.gate_sleep_map[slot.index() / 64];
        if gated.load(Ordering::Relaxed) & (1 << (slot.index() % 64)) != 0 {
            gated.fetch_and(!(1 << (slot.index() % 64)), Ordering::SeqCst);
        }
        self.slot(slot)
            .state
            .store(SlotState::Running as u32, Ordering::Release);
    }

    /// The executor is about to run `slot`'s vCPU: other vCPUs may queue on
    /// it again. (Whether the host may queue work that needs an executor here
    /// is the slot's drive, not its state: [`Self::drive`].)
    pub fn enter_guest(&self, slot: SlotId) {
        let s = self.slot(slot);
        s.state.store(SlotState::Running as u32, Ordering::Release);
    }

    /// The executor holds `slot`'s stopped vCPU: under the slot's lock, stop
    /// every other vCPU from queueing on it, so the drain that follows takes
    /// everything queued there.
    pub fn leave_guest(&self, slot: SlotId, wait: &impl LockWait<C>, passes: &OwedPasses) {
        let guard = self.slot_lock(slot, wait, passes);
        self.slot(slot)
            .state
            .store(SlotState::Host as u32, Ordering::Release);
        self.idle_map[slot.index() / 64].fetch_and(!(1 << (slot.index() % 64)), Ordering::AcqRel);
        drop(guard);
    }

    /// The executor of `slot`, at an exit (vCPU stopped): take every record
    /// still queued on the slot. Each becomes host-owned: a woken one with
    /// [`Handback::Woken`], a preempted one with [`Handback::Resumed`], a
    /// host-runnable one keeps [`Handback::Service`], an object park the
    /// ring placed after interrupting it keeps [`Handback::Signal`] or
    /// [`Handback::Timeout`] (all passed to `take` with `false`), or, if the host retired its thread meanwhile,
    /// [`Handback::Cancelled`] (passed with `true`, for the caller to free).
    /// Each callback receives the incarnation captured before host ownership
    /// was published, so cancellation/reuse cannot retarget its delivery.
    /// The switched-in record, if any, is left for the caller.
    pub fn drain_slot(
        &self,
        slot: SlotId,
        take: &mut impl FnMut(RecordRef, bool),
        passes: &OwedPasses,
    ) -> SlotDrain {
        let guard = self.slot_lock(slot, &SpinForever, passes);
        let s = self.slot(slot);
        let mut drain = SlotDrain {
            woken: 0,
            discarded: 0,
            current: s.current(),
            host_record: s.host_record(),
        };
        let mut cursor = s.head.load(Ordering::Acquire);
        while cursor != NIL {
            let next = self.records[cursor as usize].next.load(Ordering::Relaxed);
            self.records[cursor as usize]
                .next
                .store(NIL, Ordering::Relaxed);
            let record = RecordId(cursor);
            cursor = next;
            let rec = self.record(record);
            let Claim::Queued { slot: owner, seq } = rec.claim() else {
                continue;
            };
            let identity = self.record_ref(record);
            if owner != slot {
                continue;
            }
            let Some(transfer) = self.begin_host_transfer(identity, Claim::Queued { slot, seq })
            else {
                continue;
            };
            if rec.is_cancelled() {
                rec.retire_terminal_metadata_operation();
                let _ = rec.store_owner_wake(Handback::Cancelled, None);
                let discard = !rec.holds_custody();
                if discard {
                    drain.discarded += 1;
                } else {
                    drain.woken += 1;
                }
                if let Some(ready) = transfer.publish() {
                    take(ready, discard);
                }
                continue;
            }
            rec.settle_vacated_handback();
            self.counters
                .reconcile_woken
                .fetch_add(1, Ordering::Relaxed);
            drain.woken += 1;
            if let Some(ready) = transfer.publish() {
                take(ready, false);
            }
        }
        s.head.store(NIL, Ordering::Release);
        s.tail.store(NIL, Ordering::Release);
        s.len.store(0, Ordering::Release);
        self.queued_map[slot.index() / 64].fetch_and(!(1 << (slot.index() % 64)), Ordering::AcqRel);
        drop(guard);
        drain
    }

    /// Hand the switched-in record of `slot` back to the host after the
    /// caller captured its live context into it.
    pub fn handback_current(&self, slot: SlotId, record: RecordId) -> CurrentHandback {
        let rec = self.record(record);
        let s = self.slot(slot);
        if s.has_pending_switch_in() {
            return CurrentHandback::Lost;
        }
        s.current.store(NIL, Ordering::Release);
        let from = rec.claim();
        let (Claim::OnCpu { slot: owner, seq } | Claim::OnCpuRequested { slot: owner, seq }) = from
        else {
            return CurrentHandback::Lost;
        };
        if owner != slot {
            return CurrentHandback::Lost;
        }
        let Some(transfer) = self
            .begin_host_transfer(self.record_ref(record), from)
            .or_else(|| {
                self.begin_host_transfer(
                    self.record_ref(record),
                    Claim::OnCpuRequested { slot, seq },
                )
            })
        else {
            return CurrentHandback::Lost;
        };
        if rec.is_cancelled() {
            rec.retire_terminal_metadata_operation();
            let _ = rec.store_owner_wake(Handback::Cancelled, None);
            if !rec.holds_custody() {
                transfer.retire();
                return CurrentHandback::Retired;
            }
            return if transfer.publish().is_some() {
                CurrentHandback::HandedBack
            } else {
                CurrentHandback::Retired
            };
        }
        // A service-parked record's handback is its owner's (the model's
        // `YieldWritesOwnerHandback`, as in `requeue_resumed`).
        let _ = rec.store_owner_wake(Handback::Resumed, None);
        self.counters
            .reconcile_resumed
            .fetch_add(1, Ordering::Relaxed);
        if transfer.publish().is_some() {
            CurrentHandback::HandedBack
        } else {
            CurrentHandback::Retired
        }
    }

    /// The switched-in record of `slot` is the thread the executor loaded,
    /// back on the vCPU at a host boundary: nothing may stay switched in on
    /// the slot past this boundary (its next load would find it there).
    ///
    /// A record EL1 switched back in at the SVC of a pending object
    /// operation, which its adapter never took (the vCPU left for the host
    /// before that SVC re-executed: a kick, owed host work after the switch,
    /// a descriptor drain that could not run), has not resumed: its context
    /// is still exactly the thread's at that SVC. It goes back to the head of
    /// the run queue, operation and all ([`CurrentRelease::Requeued`]); the
    /// caller settles the thread into its zone wait on it, as for a thread
    /// EL1 parked or preempted, and the operation resumes from there. Any
    /// other record is retired ([`CurrentRelease::Released`]).
    pub fn release_current(
        &self,
        slot: SlotId,
        record: RecordId,
        wait: &impl LockWait<C>,
        passes: &OwedPasses,
    ) -> CurrentRelease {
        self.release_current_as(
            slot,
            record,
            wait,
            || true,
            passes,
            ReleaseEnd::HostBoundary,
        )
        .unwrap_or(CurrentRelease::Requeued)
    }

    /// A terminal owner commits only after the requeue alternative is excluded.
    /// A refused commit retains the current record and its membership.
    ///
    /// The thread never returns to user mode, so this release is the last
    /// owner of an unlinked replay receipt its record still holds, an
    /// anonymous-edit token (#3653) or a metadata receipt such as the x86
    /// contended-fault park's (#3759): it retires that receipt with the commit instead of
    /// requeueing the record as a pending operation. Every terminal path
    /// (process close, fatal signal, raw exit, a losing close member, a run
    /// failure) releases through here or [`Self::release_host_home_with`];
    /// only the host boundary ([`Self::release_current`]) keeps the token for
    /// the call's replay.
    pub fn release_current_with(
        &self,
        slot: SlotId,
        record: RecordId,
        wait: &impl LockWait<C>,
        finish: impl RecordRelease,
        passes: &OwedPasses,
    ) -> Option<CurrentRelease> {
        self.release_current_as(slot, record, wait, finish, passes, ReleaseEnd::Terminal)
    }

    fn release_current_as(
        &self,
        slot: SlotId,
        record: RecordId,
        wait: &impl LockWait<C>,
        mut finish: impl RecordRelease,
        passes: &OwedPasses,
        end: ReleaseEnd,
    ) -> Option<CurrentRelease> {
        if self.has_switched_wake(slot, record) {
            return None;
        }
        let s = self.slot(slot);
        let rec = self.record(record);
        let owned = matches!(rec.claim(), Claim::OnCpu { slot: owner, .. } | Claim::OnCpuRequested { slot: owner, .. } if owner == slot);
        if owned {
            rec.retire_terminal_metadata_operation();
        }
        let replay = match end {
            ReleaseEnd::Terminal if owned => rec.take_terminal_replay_operation(),
            ReleaseEnd::Terminal | ReleaseEnd::HostBoundary => None,
        };
        if owned
            && rec.holds_custody()
            && self.unswitch_with(slot, record, wait, |_| true, || finish.rollback(), passes)
        {
            return Some(CurrentRelease::Requeued);
        }
        if owned && !finish.commit() {
            if let Some(index) = replay {
                rec.restore_terminal_replay_operation(index);
            }
            return None;
        }
        let exact = self.record_ref(record);
        s.current.store(NIL, Ordering::Release);
        if s.host_record.load(Ordering::Acquire) == record.raw() {
            s.host_record.store(NIL, Ordering::Release);
        }
        s.clear_retained_home_if_record(exact);
        if owned {
            self.free_record(record);
        }
        Some(CurrentRelease::Released)
    }

    /// The host publishes the affinity of the thread it runs on `slot`
    /// (before each entry: the thread may have changed it).
    pub fn set_slot_affinity(&self, slot: SlotId, affinity: u64) {
        if !self.slot(slot).affinity_source().is_bound() {
            self.slot(slot).affinity.store(affinity, Ordering::Relaxed);
        }
    }

    /// The executor settles `slot`'s parked home record into a host zone
    /// wait: it stops being homed (it may now run on any slot its thread's
    /// `affinity` allows), and the slot's timer for it, if any, is returned
    /// as `(seq, deadline)` for the host to take over.
    pub fn unhome(&self, slot: SlotId, record: RecordId, affinity: u64) -> Option<(u32, u64)> {
        let s = self.slot(slot);
        let rec = self.record(record);
        rec.set_affinity(affinity);
        let exact = self.record_ref(record);
        let owned = self.timers.owned(exact);
        let timer = owned
            .filter(|ticket| {
                matches!(ticket.slot, timer_index::Serving::SlotTimer(_))
                    && self.timer_ticket_live(*ticket)
            })
            .map(|ticket| (ticket.seq, ticket.deadline));
        if !owned.is_some_and(|ticket| ticket.slot == timer_index::Serving::CarrierDeadline) {
            self.timers.cancel_record(record);
        }
        // Only clear `slot`'s host home if it still names `record`; unhoming or
        // updating affinity for a distinct record on `slot` must not clobber a
        // home record owned by `slot` (which would break authentication when
        // that home thread resumes or parks on `slot`).
        let _ =
            s.host_record
                .compare_exchange(record.raw(), NIL, Ordering::AcqRel, Ordering::Acquire);
        // A retained home leaves with its record; the next load retains it again.
        s.clear_retained_home_if_record(exact);
        rec.home.store(0, Ordering::Release);
        timer
    }

    /// Apply `retention` to `slot` right after [`Self::reset_slot`], for a host
    /// load of the thread `load` (#4225, #4258). A registered record is
    /// switched in: from here the ring owns the thread on this slot, exactly
    /// as it owns one EL1 switched in, and `load`'s execution generation is
    /// the record's. Refused, changing nothing, when a terminal is published
    /// (counted in [`ZoneCounters::retained_home_terminals`]), or unless
    /// `Registered(record)` names that exact incarnation of `load`'s own
    /// thread, native-owned, at rest, and not ahead of `load`'s generation
    /// (counted in [`ZoneCounters::retained_home_refusals`]).
    pub fn retain_home(
        &self,
        slot: SlotId,
        retention: HomeRetention,
        load: RetainedLoad,
        terminal: RetainedHomeTerminal,
    ) -> Result<(), RetainedHomeRefusal> {
        let result = self.try_retain_home(slot, retention, load, terminal);
        if let Err(refusal) = result {
            self.count_home_refusal(refusal);
        }
        result
    }

    fn count_home_refusal(&self, refusal: RetainedHomeRefusal) {
        let count = match refusal {
            RetainedHomeRefusal::Terminal => &self.counters.retained_home_terminals,
            RetainedHomeRefusal::Stale
            | RetainedHomeRefusal::NotNativeOwned
            | RetainedHomeRefusal::Claimed
            | RetainedHomeRefusal::Homed
            | RetainedHomeRefusal::IdentityMismatch
            | RetainedHomeRefusal::GenerationRegressed
            | RetainedHomeRefusal::NoRingStock
            | RetainedHomeRefusal::Unswitched => &self.counters.retained_home_refusals,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    fn try_retain_home(
        &self,
        slot: SlotId,
        retention: HomeRetention,
        load: RetainedLoad,
        terminal: RetainedHomeTerminal,
    ) -> Result<(), RetainedHomeRefusal> {
        if terminal == RetainedHomeTerminal::Published {
            return Err(RetainedHomeRefusal::Terminal);
        }
        let s = self.slot(slot);
        if s.current.load(Ordering::Acquire) != NIL || s.host_record.load(Ordering::Acquire) != NIL
        {
            return Err(RetainedHomeRefusal::Homed);
        }
        let record = match retention {
            HomeRetention::FirstRegistration => {
                s.set_retained_home(RetainedHome::AwaitingRegistration);
                return Ok(());
            }
            HomeRetention::Registered(record) => record,
        };
        let rec = self.record(record.id);
        if rec.incarnation() != record.incarnation {
            return Err(RetainedHomeRefusal::Stale);
        }
        if !rec.is_native_owned() {
            return Err(RetainedHomeRefusal::NotNativeOwned);
        }
        if rec.claim() != Claim::Free {
            return Err(RetainedHomeRefusal::Claimed);
        }
        if rec.home().is_some() {
            return Err(RetainedHomeRefusal::Homed);
        }
        let registered = rec.identity();
        if (load.tid, load.serial, load.mm) != (registered.tid, registered.serial, registered.mm) {
            return Err(RetainedHomeRefusal::IdentityMismatch);
        }
        if load.generation < registered.generation {
            return Err(RetainedHomeRefusal::GenerationRegressed);
        }
        if !self.seat_home(slot, record) {
            return Err(RetainedHomeRefusal::Claimed);
        }
        rec.generation.store(load.generation, Ordering::Relaxed);
        rec.file_table.store(load.file_table, Ordering::Relaxed);
        Ok(())
    }

    /// Switch the unclaimed registered `record` in on `slot` as its retained
    /// home. The caller owns the slot, and the record's thread is what its
    /// vCPU runs. False: the record is claimed, and nothing changed.
    fn seat_home(&self, slot: SlotId, record: RecordRef) -> bool {
        let rec = self.record(record.id);
        let seq = self.next_seq(record.id);
        if !rec.cas(Claim::Free, Claim::OnCpu { slot, seq }) {
            return false;
        }
        rec.last_seq.store(seq, Ordering::Relaxed);
        rec.last_slot.store(slot.plus_one(), Ordering::Relaxed);
        rec.home.store(slot.plus_one(), Ordering::Release);
        let s = self.slot(slot);
        s.host_record.store(record.id.raw(), Ordering::Release);
        s.set_retained_home(RetainedHome::Record(record));
        s.current.store(record.id.raw(), Ordering::Release);
        true
    }

    /// EL1, in the entry that registered the loaded root's `record` on `slot`
    /// and committed its ring stock (#4258 §2.1, `Unborn` to
    /// `Resident::Running`): a slot awaiting that registration takes the
    /// record as its home, switched in. The rest of that entry runs on it like
    /// every later one, so a wait in it parks the registered record. False:
    /// the slot awaits no registration. Refused, and counted, changing
    /// nothing, unless `record` is the slot's own native-owned home at rest.
    pub fn seat_first_registration(
        &self,
        slot: SlotId,
        record: RecordRef,
    ) -> Result<bool, RetainedHomeRefusal> {
        let s = self.slot(slot);
        if s.retained_home() != RetainedHome::AwaitingRegistration {
            return Ok(false);
        }
        let rec = self.record(record.id);
        let refusal = if rec.incarnation() != record.incarnation {
            RetainedHomeRefusal::Stale
        } else if !rec.is_native_owned() {
            RetainedHomeRefusal::NotNativeOwned
        } else if s.current().is_some() || s.host_record() != Some(record.id) {
            RetainedHomeRefusal::Homed
        } else if self.seat_home(slot, record) {
            return Ok(true);
        } else {
            RetainedHomeRefusal::Claimed
        };
        self.count_home_refusal(refusal);
        Err(refusal)
    }

    /// EL1, admitting the first registration on `slot` without a ring thread
    /// stock (#4258, `NoRingStock`): the root's births stay the host's, so the
    /// host goes on scheduling the root and nothing is retained. Counted.
    pub fn withdraw_first_registration(&self, slot: SlotId) {
        if self.slot(slot).retained_home() == RetainedHome::AwaitingRegistration {
            self.slot(slot).set_retained_home(RetainedHome::None);
            self.count_home_refusal(RetainedHomeRefusal::NoRingStock);
        }
    }

    /// The registered home of `slot` when an entry or a fault found it not
    /// switched in, which a load never leaves (#4258, M4). Counted: the
    /// caller refuses to serve it.
    pub fn unswitched_home(&self, slot: SlotId) -> Option<RetainedHomeRefusal> {
        let s = self.slot(slot);
        (s.current().is_none() && matches!(s.retained_home(), RetainedHome::Record(_))).then(|| {
            self.count_home_refusal(RetainedHomeRefusal::Unswitched);
            RetainedHomeRefusal::Unswitched
        })
    }

    /// Whether `record` is `slot`'s registered home, whose thread the ring
    /// owns: a resident record never enters a host zone wait (#4258 §2.1).
    pub fn is_resident_home(&self, slot: SlotId, record: RecordId) -> bool {
        self.slot(slot).retained_home() == RetainedHome::Record(self.record_ref(record))
    }

    /// The stopped executor unloads its thread from `slot`: what the slot
    /// retains leaves with it (#4258). A switched-in home comes to rest, so a
    /// host wait holds no ring claim. A home the ring still schedules keeps
    /// its claim and only loses the slot.
    pub fn rest_home(&self, slot: SlotId) -> HomeRest {
        let s = self.slot(slot);
        let RetainedHome::Record(record) = s.retained_home() else {
            s.set_retained_home(RetainedHome::None);
            return HomeRest::None;
        };
        let rec = self.record(record.id);
        let seated = s.current() == Some(record.id);
        s.set_retained_home(RetainedHome::None);
        let _ = s.host_record.compare_exchange(
            record.id.raw(),
            NIL,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if rec.incarnation() != record.incarnation {
            return HomeRest::None;
        }
        rec.home.store(0, Ordering::Release);
        if !seated {
            return HomeRest::Detached(record);
        }
        s.current.store(NIL, Ordering::Release);
        // A host request for the running thread is answered by its unload:
        // the thread is the host's at this boundary.
        rec.host_wanted.clear();
        rec.claim.store(Claim::Free.encode(), Ordering::Release);
        HomeRest::Rested(record)
    }

    /// Reset `slot` when the host loads a thread on it (nothing switched in);
    /// the run queue stays as it is. A switched-in record left over is a
    /// protocol violation the caller reports.
    pub fn reset_slot(&self, slot: SlotId) -> bool {
        let s = self.slot(slot);
        // The run queue is not the loaded thread's: what EL1 queued here
        // stays queued, and EL1 runs it after this thread or steals it.
        let clean = s.current.load(Ordering::Acquire) == NIL && self.timer_deadline(slot).is_none();
        if !clean {
            return false;
        }
        s.terminal[0].store(0, Ordering::Release);
        s.current.store(NIL, Ordering::Release);
        s.host_record.store(NIL, Ordering::Release);
        s.set_retained_home(RetainedHome::None);

        // The slot may name another vCPU now (a new mailbox lease): what EL1
        // armed on the old one says nothing about this one's timer.
        s.timer_cval.store(0, Ordering::Relaxed);
        // The loaded thread starts a fresh slice (EL1 restarts it at its next
        // look): a slice left over from what the slot ran before would
        // preempt it at the first tick, and a slot whose threads all need
        // their executor would then turn over without progress.
        s.queued_since.store(0, Ordering::Release);
        true
    }

    /// Publish what the host loaded on `slot`: the zone key of its address
    /// space (0: not a zone process), the guest CPU its executor is bound to
    /// (`None`: any) and the loaded thread's affinity mask (0: any).
    pub fn publish_slot(
        &self,
        slot: SlotId,
        mm: u64,
        cpu: Option<u32>,
        affinity: u64,
        passes: &OwedPasses,
    ) {
        self.publish_slot_with_affinity(slot, mm, cpu, AffinitySource::UNBOUND, passes);
        self.slot(slot).affinity.store(affinity, Ordering::Release);
    }

    /// Publish driver and CPU together, then pay held-placement debt.
    pub fn drive_and_publish(
        &self,
        slot: SlotId,
        driver: u64,
        mm: u64,
        cpu: Option<u32>,
        source: AffinitySource,
        passes: &OwedPasses,
    ) {
        debug_assert!(driver != 0 && driver & SLOT_AWAY == 0);
        self.publish_slot_owner(slot, mm, cpu, source, Some(driver), passes);
    }

    /// Bind a live control authority before guest entry. The execution lane
    /// retains its backing until this slot is rebound or cleared while stopped.
    pub fn publish_slot_with_affinity(
        &self,
        slot: SlotId,
        mm: u64,
        cpu: Option<u32>,
        source: AffinitySource,
        passes: &OwedPasses,
    ) {
        self.publish_slot_owner(slot, mm, cpu, source, None, passes);
    }

    fn publish_slot_owner(
        &self,
        slot: SlotId,
        mm: u64,
        cpu: Option<u32>,
        source: AffinitySource,
        driver: Option<u64>,
        passes: &OwedPasses,
    ) {
        let guard = self.slot_lock(slot, &SpinForever, passes);
        let s = self.slot(slot);
        s.terminal[0].store(0, Ordering::Release);
        s.mm.store(mm, Ordering::Release);
        s.cpu.store(
            cpu.map_or(0, |cpu| cpu.saturating_add(1)),
            Ordering::Release,
        );
        self.bind_slot_affinity(slot, source);
        if let Some(driver) = driver {
            s.drive.store(driver, Ordering::Release);
        }
        drop(guard);
        fence(Ordering::SeqCst);
        // CPU is now published. Only this returning driver is targeted, so
        // its entry consumes resched debt without a remote host kick.
        self.probe_held_inner(Some(slot), &mut |_, _| {}, passes);
    }

    /// Refresh only the retained affinity source on re-entry. Terminal
    /// custody, address-space identity and CPU binding belong to the load owner.
    pub fn bind_slot_affinity(&self, slot: SlotId, source: AffinitySource) {
        let s = self.slot(slot);
        s.affinity.store(source.raw_host(), Ordering::Relaxed);
        s.affinity_source
            .store(source.encoded_guest(), Ordering::Release);
    }

    /// An idle vCPU's scan for work, the one every ISA's idle scheduler
    /// runs before it sleeps: publish `slot` idle, then take the head of its
    /// own run queue or steal another slot's queued thread.
    ///
    /// Publishing first closes the lost wake with a migrating or waking
    /// peer (#2306): the peer queues a thread, then reads `idle_map`
    /// ([`Self::migrate_queued`], `find_idle`; a migration that puts a
    /// thread back reads it again, `kick_idle_thieves`); this scan sets the slot's
    /// idle bit, then reads the run queues. One side sees the other: either
    /// the peer placed the thread on this slot (whose [`Self::enter_idle`]
    /// then refuses to sleep), or this scan steals it. A slot that scanned
    /// only its own queue slept past a thread a peer's migration left
    /// queued behind a thread that would not yield its CPU.
    pub fn take_idle_work(&self, slot: SlotId, passes: &OwedPasses) -> Option<SwitchedIn> {
        if self.slot(slot).has_pending_switch_in() {
            return None;
        }
        self.enter_idle(slot, false, passes);
        fence(Ordering::SeqCst);
        self.switch_in_full(slot, passes)
            .or_else(|| self.steal(slot, passes))
    }

    /// The threads waiting on the zone run queues of the slots bound to guest
    /// CPU `cpu` (#4125). The zone queue is the authoritative run queue of a
    /// thread the guest schedules, so the host's fairness decision for the
    /// thread a host executor runs on `cpu` reads that contention here;
    /// nothing mirrors it host side. Scans only the non-empty queues.
    ///
    /// A slot whose loaded thread is ring-resident counts none: that thread
    /// and its queue are both the ring's, whose slice clock shares the vCPU
    /// between them (#4258).
    pub fn queued_on_cpu(&self, cpu: u32) -> usize {
        let mut queued = 0;
        for (word_index, word) in self.queued_map.iter().enumerate() {
            let mut bits = word.load(Ordering::Acquire);
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let Some(slot) = SlotId::from_index(word_index * 64 + bit) else {
                    continue;
                };
                let slot = self.slot(slot);
                if slot.bound_cpu() == Some(cpu)
                    && !matches!(slot.retained_home(), RetainedHome::Record(_))
                {
                    queued += slot.queued();
                }
            }
        }
        queued
    }

    /// Whether any slot's zone run queue holds a runnable thread (#4141).
    pub fn has_queued(&self) -> bool {
        self.queued_map
            .iter()
            .any(|word| word.load(Ordering::Acquire) != 0)
    }

    /// EL1 on idle `thief`: take a queued thread it may run from another
    /// slot's run queue (never a home record, which must run on its home) and
    /// switch it in. Takes the victim's lock only (never two slot locks).
    ///
    /// Never inlined: the idle loop's frame stays live beneath every resumed
    /// thread, and this search returns before the selected thread runs.
    #[inline(never)]
    pub fn steal(&self, thief: SlotId, passes: &OwedPasses) -> Option<SwitchedIn> {
        if self.slot(thief).has_pending_switch_in() {
            return None;
        }
        for (word_index, word) in self.queued_map.iter().enumerate() {
            let mut bits = word.load(Ordering::Acquire);
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let Some(victim) = SlotId::from_index(word_index * 64 + bit) else {
                    continue;
                };
                if victim == thief {
                    continue;
                }
                if let Some(switched) = self.steal_from(thief, victim, passes) {
                    return Some(switched);
                }
            }
        }
        None
    }

    fn steal_from(&self, thief: SlotId, victim: SlotId, passes: &OwedPasses) -> Option<SwitchedIn> {
        // A busy victim is "not now": the scan enrols on the holder's
        // release, which owes it another pass, and probes once (#3083). It
        // never spins on the lock first: the release is the event.
        let guard = self.slot_lock_or_enrol_scan(victim, passes)?;
        let s = self.slot(victim);
        let cpu = self.slot(thief).cpu.load(Ordering::Relaxed);
        // A victim in the guest reaches its own run queue (it polls it, or
        // owes a reschedule), so work only its executor can serve stays
        // there. A stopped victim's driver comes back to it, but only when
        // its host work ends (a long host call, a host wait it stepped away
        // for): an idle vCPU takes what waits there sooner.
        let victim_stopped = !s.state().in_guest();
        let mut cursor = s.head.load(Ordering::Acquire);
        while cursor != NIL {
            let record = RecordId(cursor);
            let rec = self.record(record);
            cursor = rec.next.load(Ordering::Relaxed);
            let Claim::Queued { slot: owner, seq } = rec.claim() else {
                continue;
            };
            if owner != victim
                || rec.home().is_some()
                || rec.is_cancelled()
                // Keep work with a victim in the guest if the thief would
                // need its executor, whether for service or a foreign
                // address space: moving it would only create a host exit.
                || (!victim_stopped
                    && self.needs_executor(thief, rec)
                    && (!rec.needs_host_first_entry() || self.executor_has_task(thief)))
                || !rec.allows_cpu(cpu)
            {
                continue;
            }
            // Only `victim` (under this lock) and its executor move a
            // queued record, so the claim cannot change under us.
            if rec
                .claim
                .compare_exchange(
                    Claim::Queued { slot: victim, seq }.encode(),
                    Claim::Queued { slot: thief, seq }.encode(),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_err()
            {
                continue;
            }
            self.remove_locked(&guard, record);
            drop(guard);
            self.counters.el1_steals.fetch_add(1, Ordering::Relaxed);
            // Rescued from a stopped slot, it needs the thief's executor:
            // queue it on the thief, whose idle loop then leaves for the
            // host with it at its head.
            if self.needs_executor(thief, rec) {
                if let Some(own) = self.slot_lock(thief, &SpinForever, passes) {
                    self.push_locked(&own, record, None);
                }
                return None;
            }
            if !rec.cas(
                Claim::Queued { slot: thief, seq },
                Claim::OnCpu { slot: thief, seq },
            ) {
                return None;
            }
            let t = self.slot(thief);
            t.terminal[0].store(0, Ordering::Release);
            rec.last_slot.store(thief.plus_one(), Ordering::Relaxed);
            self.counters.el1_switches.fetch_add(1, Ordering::Relaxed);
            return Some(self.publish_switch_in(thief, record, false));
        }
        None
    }

    /// The host queues `record`, which it owns ([`Claim::Host`]), in the
    /// guest: a thread ready to run at EL0 (woken, preempted) goes to a slot
    /// running its address space, preferring an idle one. A thread that needs
    /// its executor ([`Handback::Service`]), or a native-owned thread with no
    /// host continuation, may also go to a stopped live slot; its driver enters
    /// the guest and installs the native address space. `None`: an
    /// EL0-ready thread no slot can run now; the caller hands it to its
    /// thread's host continuation instead.
    ///
    /// A slot running a thread, or parked in WFI, owes a reschedule SGI the
    /// host cannot send: [`HostPlacement::resched`] tells the caller to force
    /// that vCPU out, and its run loop delivers the SGI
    /// ([`Self::take_resched`]).
    pub fn place_from_host(&self, record: RecordId, passes: &OwedPasses) -> Option<HostPlacement> {
        let rec = self.record(record);
        let from = rec.claim();
        if !matches!(from, Claim::Host { .. } | Claim::FirstEntryHost { .. }) {
            return None;
        }
        self.place_from_claim(record, from, passes)
    }

    /// Retain a native readiness/exception completion when every driver
    /// is outside the guest. Queue custody survives a driver stepping away;
    /// an eligible returning or idle driver can take/steal it. This does not
    /// grant execution on the queue's CPU or bypass MM/affinity admission.
    pub fn place_native_handback(
        &self,
        record: RecordRef,
        passes: &OwedPasses,
    ) -> Option<NativePlacement> {
        let rec = self.live(record)?;
        if !rec.needs_native_handback() {
            return None;
        }
        let from = rec.claim();
        if !matches!(from, Claim::Host { .. }) {
            return None;
        }
        if let Some(placement) = self.place_from_claim(record.id, from, passes) {
            return Some(NativePlacement::Placed(placement));
        }
        let held = Claim::Held { seq: from.seq() };
        if !rec.cas(from, held) {
            return None;
        }
        self.held_map[record.id.index() / 64]
            .fetch_or(1 << (record.id.index() % 64), Ordering::SeqCst);
        fence(Ordering::SeqCst);
        // Post before probing: a concurrent driver either observes our bit,
        // or this probe observes its published CPU and driver.
        self.probe_held_record(record.id, None, passes)
            .or(Some(NativePlacement::Held))
    }

    fn probe_held_record(
        &self,
        id: RecordId,
        target: Option<SlotId>,
        passes: &OwedPasses,
    ) -> Option<NativePlacement> {
        let bit = 1 << (id.index() % 64);
        let word = &self.held_map[id.index() / 64];
        if word.fetch_and(!bit, Ordering::SeqCst) & bit == 0 {
            return None;
        }
        let from = self.record(id).claim();
        if !matches!(from, Claim::Held { .. }) {
            return None;
        }
        if let Some(placement) = self.place_held_claim(id, from, target, passes) {
            return Some(NativePlacement::Placed(placement));
        }
        word.fetch_or(bit, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        // One post-publication probe closes the race with a trigger that
        // took the bit before a new driver/affinity was published.
        if let Some(placement) = self.place_held_claim(id, from, target, passes) {
            // Leave any stale hint: clearing it could erase a new hold.
            return Some(NativePlacement::Placed(placement));
        }
        Some(NativePlacement::Held)
    }

    fn place_held_claim(
        &self,
        id: RecordId,
        from: Claim,
        target: Option<SlotId>,
        passes: &OwedPasses,
    ) -> Option<HostPlacement> {
        let Some(slot) = target else {
            return self.place_from_claim(id, from, passes);
        };
        let rec = self.record(id);
        if rec.home().is_some_and(|home| home != slot) {
            return None;
        }
        let guard = self.slot_lock(slot, &SpinForever, passes)?;
        if !OwnerCustody::Driven.holds(self, slot, rec)
            || !rec.cas(
                from,
                Claim::Queued {
                    slot,
                    seq: from.seq(),
                },
            )
        {
            return None;
        }
        self.push_locked(&guard, id, None);
        let resched = matches!(
            self.slot(slot).state(),
            SlotState::Running | SlotState::IdleWfi
        );
        if resched {
            self.owe_resched(slot);
        }
        Some(HostPlacement { slot, resched })
    }

    fn probe_held_inner(
        &self,
        target: Option<SlotId>,
        placed: &mut impl FnMut(RecordId, HostPlacement),
        passes: &OwedPasses,
    ) {
        for (index, word) in self.held_map.iter().enumerate() {
            let mut bits = word.load(Ordering::SeqCst);
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if let Some(NativePlacement::Placed(p)) =
                    self.probe_held_record(RecordId((index * 64 + bit) as u32), target, passes)
                {
                    placed(RecordId((index * 64 + bit) as u32), p);
                }
            }
        }
    }

    /// Pay affinity probe debt only after releasing the process graph lock.
    /// Each held record is taken by clearing its hint; claim CAS is authority.
    /// Returns how many held records were placed onto a slot's run queue.
    pub fn probe_held(&self, effects: &mut WakeEffects) -> usize {
        fence(Ordering::SeqCst);
        let passes = OwedPasses::new();
        let mut placed = 0;
        self.probe_held_inner(
            None,
            &mut |id, placement| {
                placed += 1;
                if placement.resched {
                    effects.request_reschedule(placement.slot);
                }
                self.kick_peers_of_away_owner(self.record(id), placement.slot, effects);
            },
            &passes,
        );
        passes.fold_into(effects);
        placed
    }

    /// Native handbacks never borrow an unchecked default slot. Host-backed
    /// continuations keep their existing owner-queue policy.
    pub fn place_host_handback(
        &self,
        record: RecordRef,
        passes: &OwedPasses,
    ) -> Option<HostHandback> {
        let rec = self.live(record)?;
        let placement = if rec.has_native_execution_owner() {
            self.place_native_handback(record, passes)?
        } else {
            let owner = rec.home().or(rec.last_slot()).unwrap_or(SlotId::new(0));
            NativePlacement::Placed(self.requeue_on(owner, record.id, passes)?)
        };
        Some(HostHandback {
            placement,
            homeless: rec.home().is_none(),
        })
    }

    /// A record a carrier's host wake handed back (no guest slot could take
    /// it: every eligible CPU was stopped, e.g. the one serving the exit
    /// whose release woke it). A native thread has no host continuation, so
    /// it is retained on its owner's queue ([`Self::place_host_handback`]),
    /// and `resched` reaches the slots that must see it: the placed slot,
    /// and, for a homeless record placed on a slot that is not live, every
    /// live slot it may run on. A record that retired, or that another
    /// owner (its exit, a signal) settled meanwhile, needs nothing. Every
    /// host venue of a carrier zone delivers its handbacks here (#2031,
    /// #2783); none completes or drops one.
    pub fn hand_back_to_owner(
        &self,
        record: RecordRef,
        resched: &mut impl FnMut(SlotId),
        passes: &OwedPasses,
    ) {
        let Some(handback) = self.place_host_handback(record, passes) else {
            return;
        };
        let NativePlacement::Placed(placement) = handback.placement else {
            return;
        };
        if placement.resched {
            resched(placement.slot);
        }
        if !self.slot(placement.slot).is_live() && handback.homeless {
            for index in 0..ZONE_SLOTS {
                let slot = SlotId::new(index as u8);
                if self.slot(slot).is_live() && self.record_allows_slot(record.id, slot) {
                    self.owe_resched(slot);
                    resched(slot);
                }
            }
        }
    }

    fn place_from_claim(
        &self,
        record: RecordId,
        from: Claim,
        passes: &OwedPasses,
    ) -> Option<HostPlacement> {
        let rec = self.record(record);
        let seq = rec.parked_sequence(from);
        let service = rec.needs_host() || rec.needs_host_first_entry();
        let native = rec.has_native_execution_owner();
        let driven = service || native;
        if let Some(home) = rec.home() {
            // The host believes its thread runs on its home slot: only that
            // slot may run it, and only while it is in the guest.
            let guard = self.slot_lock(home, &SpinForever, passes)?;
            let state = self.slot(home).state();
            if !(if native {
                OwnerCustody::Driven.holds(self, home, rec)
            } else {
                state.in_guest() || (rec.requires_native_entry() && self.slot(home).is_live())
            }) || !rec.cas(from, Claim::Queued { slot: home, seq })
            {
                return None;
            }
            self.push_locked(&guard, record, None);
            drop(guard);
            let resched = matches!(state, SlotState::Running | SlotState::IdleWfi);
            if resched {
                self.owe_resched(home);
            }
            self.counters
                .host_ready_placements
                .fetch_add(1, Ordering::Relaxed);
            return Some(HostPlacement {
                slot: home,
                resched,
            });
        }
        let candidates = [
            rec.last_slot()
                .filter(|slot| self.accepts(*slot, rec, false)),
            self.find_idle_except(rec, None),
            self.least_loaded(rec, true),
            if driven {
                self.least_loaded(rec, false)
            } else {
                None
            },
        ];
        for slot in candidates.into_iter().flatten().chain(
            (0..ZONE_SLOTS)
                .filter_map(SlotId::from_index)
                .filter(|slot| {
                    native
                        && !candidates.contains(&Some(*slot))
                        && OwnerCustody::Driven.holds(self, *slot, rec)
                }),
        ) {
            let Some(guard) = self.slot_lock(slot, &SpinForever, passes) else {
                continue;
            };
            let state = self.slot(slot).state();
            let fits = if driven {
                // Only a slot whose driver comes back to it takes a thread
                // that needs an executor or has no host continuation: checked
                // under the lock every drive change holds.
                OwnerCustody::Driven.holds(self, slot, rec) && (native || self.slot(slot).is_live())
            } else {
                state.in_guest() && self.accepts_running(slot, rec)
            };
            if !fits {
                continue;
            }
            if !rec.cas(from, Claim::Queued { slot, seq }) {
                return None;
            }
            self.push_locked(&guard, record, None);
            drop(guard);
            let resched = matches!(state, SlotState::Running | SlotState::IdleWfi);
            if resched {
                self.owe_resched(slot);
                self.counters
                    .host_resched_kicks
                    .fetch_add(1, Ordering::Relaxed);
            }
            if service {
                self.counters
                    .host_service_placements
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.counters
                    .host_ready_placements
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Some(HostPlacement { slot, resched });
        }
        None
    }

    /// Queue `record`, which the host moves from claim `from` (a park it
    /// woke, or a run queue it takes it off), on a slot in the guest that may
    /// run it at EL0 now, other than `except`: its home slot, the slot it
    /// last ran on, an idle slot, or the shortest run queue. The move is one
    /// compare-and-swap from `from` to `Queued` under the target's lock, so
    /// the record is never host-owned on the way: a host claimant never takes
    /// it for runnable while EL1 may run it. `claimed` runs after the swap,
    /// before the record is visible on the run queue.
    fn place_in_guest(
        &self,
        record: RecordId,
        from: Claim,
        except: Option<SlotId>,
        wait: &impl LockWait<C>,
        claimed: impl FnOnce(&ZoneRecord<C>),
        passes: &OwedPasses,
    ) -> Placement {
        let rec = self.record(record);
        let seq = match from {
            Claim::Parked { seq }
            | Claim::Queued { seq, .. }
            | Claim::Host { seq }
            | Claim::Transferring {
                seq,
                cancelled: false,
                host_requested: false,
            } => seq,
            Claim::FirstEntryHost { .. }
            | Claim::Activating { .. }
            | Claim::Placing {
                host_requested: false,
                ..
            } => rec.parked_sequence(from),
            _ => return Placement::Lost,
        };
        let home = rec.home();
        let candidates = match home {
            Some(home) => [Some(home).filter(|slot| Some(*slot) != except), None, None],
            None => [
                rec.last_slot()
                    .filter(|slot| Some(*slot) != except && self.accepts(*slot, rec, false)),
                self.find_idle_except(rec, except),
                self.least_loaded_except(rec, true, except),
            ],
        };
        for (index, candidate) in candidates.iter().enumerate() {
            let Some(slot) = *candidate else { continue };
            if candidates[..index].contains(candidate) {
                continue;
            }
            let Some(guard) = self.slot_lock(slot, wait, passes) else {
                continue;
            };
            let state = self.slot(slot).state();
            if !state.in_guest() || (home != Some(slot) && !self.accepts_running(slot, rec)) {
                continue;
            }
            if !rec.cas(from, Claim::Queued { slot, seq }) {
                return Placement::Lost;
            }
            claimed(rec);
            self.push_locked(&guard, record, None);
            drop(guard);
            let resched = matches!(state, SlotState::Running | SlotState::IdleWfi);
            if resched {
                self.owe_resched(slot);
                self.counters
                    .host_resched_kicks
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.counters
                .host_ready_placements
                .fetch_add(1, Ordering::Relaxed);
            return Placement::Placed(HostPlacement { slot, resched });
        }
        Placement::NoSlot
    }

    /// The executor of `slot`, stopped, moves the threads queued there ready
    /// at EL0 to other slots in the guest: every such thread (`mm: None`), or
    /// those of another address space than `mm`. Each goes straight from this
    /// run queue to another (`place_in_guest`); one no slot may run
    /// now becomes host-owned and goes to `handed` (`true`: its thread was
    /// retired, free it). Threads that need the executor stay. Returns the
    /// placements, for the caller to deliver their reschedules.
    pub fn relocate(
        &self,
        slot: SlotId,
        mm: Option<u64>,
        handed: &mut impl FnMut(RecordRef, bool),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) -> usize {
        let mut moved = 0;
        loop {
            // Off the run queue under its lock, in bounded batches. The
            // transfer owns each detached record until placement/handback;
            // a host claimant records its request without polling.
            let mut batch = [const { None }; 32];
            let mut taken = 0;
            {
                let Some(guard) = self.slot_lock(slot, &SpinForever, passes) else {
                    return moved;
                };
                let mut cursor = self.slot(slot).head.load(Ordering::Acquire);
                while cursor != NIL && taken < batch.len() {
                    let record = RecordId(cursor);
                    let rec = self.record(record);
                    cursor = rec.next.load(Ordering::Relaxed);
                    if rec.needs_host() || mm.is_some_and(|mm| rec.mm.load(Ordering::Relaxed) == mm)
                    {
                        continue;
                    }
                    let Claim::Queued { slot: owner, seq } = rec.claim() else {
                        continue;
                    };
                    if owner == slot
                        && let Some(transfer) = self.begin_host_transfer(
                            self.record_ref(record),
                            Claim::Queued { slot, seq },
                        )
                    {
                        self.remove_locked(&guard, record);
                        batch[taken] = Some(transfer);
                        taken += 1;
                    }
                }
            }
            for pending in batch.iter_mut().take(taken) {
                let Some(transfer) = pending.take() else {
                    continue;
                };
                let rec = self.record(transfer.record.id);
                let transfer = if rec.is_cancelled() {
                    transfer
                } else {
                    match transfer.place_in_guest(slot, passes) {
                        Ok(placement) => {
                            placed(placement);
                            moved += 1;
                            continue;
                        }
                        Err(transfer) => transfer,
                    }
                };
                let discard = rec.is_cancelled();
                if discard {
                    rec.retire_terminal_metadata_operation();
                    let _ = rec.store_owner_wake(Handback::Cancelled, None);
                } else {
                    rec.settle_vacated_handback();
                }
                moved += 1;
                if let Some(ready) = transfer.publish() {
                    handed(ready, discard);
                }
            }
            if taken < batch.len() {
                return moved;
            }
        }
    }

    /// A host futex wake of up to `count` waiters of `(mm, uaddr)` matching
    /// `bitset`. It consumes the bucket's `guard`: the whole wake is
    /// collected under that one hold into `Transferring` custody
    /// (`collect_chain`), so a racing waker can't split its count,
    /// and delivered only after the guard is dropped, so no run-queue, timer
    /// or completion lock, and none of the callbacks, runs while the bucket
    /// is held (#3191).
    ///
    /// With `place`, each woken thread that waits on this one futex is
    /// queued in the guest where a vCPU of its address space runs it
    /// (`place_in_guest`) and its reschedule goes to `placed`; every other
    /// woken thread, or one a host claimant flagged meanwhile, gets
    /// [`Handback::Woken`] and its transfer goes to `handed`, which the
    /// consumer finishes ([`HostTransfer::finish`]) to publish readiness.
    /// Returns the number woken.
    #[allow(clippy::too_many_arguments)]
    pub fn wake_host<'a>(
        &'a self,
        guard: BucketGuard<'_, C>,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        count: u32,
        place: bool,
        handed: &mut impl FnMut(HostTransfer<'a, C>),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) -> u32 {
        self.wake_host_for(
            guard,
            FutexQueueKey::Mm { mm, uaddr },
            bitset,
            count,
            place,
            handed,
            placed,
            passes,
        )
    }

    /// [`Self::wake_host`] for `key` (MM-scoped or object-scoped `MAP_SHARED`).
    #[allow(clippy::too_many_arguments)]
    pub fn wake_host_for<'a>(
        &'a self,
        guard: BucketGuard<'_, C>,
        key: FutexQueueKey,
        bitset: u32,
        count: u32,
        place: bool,
        handed: &mut impl FnMut(HostTransfer<'a, C>),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) -> u32 {
        let Some(key_words) = key.into_entry_words() else {
            return 0;
        };
        let mut chain = self.collect_chain_words(&guard, key_words, bitset, count);
        drop(guard);
        let woken = chain.len;
        while let Some(collected) = self.unchain(&mut chain) {
            self.deliver_host_wake(collected, place, handed, placed, passes);
        }
        woken
    }

    /// Deliver one wake [`Self::wake_host`] collected, after its bucket was
    /// released: place it in the guest, or hand its transfer to the host.
    fn deliver_host_wake<'a>(
        &'a self,
        woken: CollectedWake,
        place: bool,
        handed: &mut impl FnMut(HostTransfer<'a, C>),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) {
        // The wake's own timer goes before the thread can run: placed, it
        // may park again at once on a new timer this must not cancel.
        self.timers.cancel_record(woken.record);
        if place && !woken.waitv {
            match self.place_in_guest(
                woken.record,
                Claim::transfer(woken.seq),
                None,
                &SpinForever,
                |rec| self.mark_woken(rec, woken.index),
                passes,
            ) {
                Placement::Placed(placement) => {
                    placed(placement);
                    return;
                }
                // No slot takes it now, or a host claimant flagged the
                // transfer: this wake still owns it, and hands it over.
                Placement::NoSlot | Placement::Lost => {}
            }
        }
        self.mark_woken(self.record(woken.record), woken.index);
        self.counters.host_wakes.fetch_add(1, Ordering::Relaxed);
        handed(HostTransfer {
            zone: self,
            record: self.record_ref(woken.record),
            seq: woken.seq,
        });
    }

    /// Whether a slot in the guest may run `rec` (idle or not).
    fn accepts_running(&self, slot: SlotId, rec: &ZoneRecord<C>) -> bool {
        self.runs_mm_of(slot, rec) && rec.allows_cpu(self.slot(slot).cpu.load(Ordering::Relaxed))
    }

    /// The slot with the shortest run queue that may run `rec`: among slots
    /// in the guest (`in_guest`), or among all slots an executor drives,
    /// for a thread that needs its executor.
    fn least_loaded(&self, rec: &ZoneRecord<C>, in_guest: bool) -> Option<SlotId> {
        self.least_loaded_except(rec, in_guest, None)
    }

    fn least_loaded_except(
        &self,
        rec: &ZoneRecord<C>,
        in_guest: bool,
        except: Option<SlotId>,
    ) -> Option<SlotId> {
        let mut best: Option<(SlotId, u32)> = None;
        for index in 0..ZONE_SLOTS {
            let Some(slot) = SlotId::from_index(index) else {
                continue;
            };
            if Some(slot) == except {
                continue;
            }
            let s = self.slot(slot);
            if !s.is_live() {
                continue;
            }
            if in_guest && !s.state().in_guest() {
                continue;
            }
            if !self.accepts_running(slot, rec) {
                continue;
            }
            let len = s.len.load(Ordering::Relaxed);
            if best.is_none_or(|(_, shortest)| len < shortest) {
                best = Some((slot, len));
            }
        }
        best.map(|(slot, _)| slot)
    }

    /// The run loop of `slot`'s vCPU takes the reschedule SGI a host
    /// placement owes it.
    /// Record the interrupt a host completion venue must deliver on re-entry.
    pub fn owe_resched(&self, slot: SlotId) {
        self.slot(slot)
            .resched_owed
            .fetch_or(RESCHED_OWED_BIT, Ordering::Release);
    }

    pub fn take_resched(&self, slot: SlotId) -> bool {
        self.slot(slot)
            .resched_owed
            .fetch_and(!RESCHED_OWED_BIT, Ordering::AcqRel)
            & RESCHED_OWED_BIT
            != 0
    }

    /// Whether `slot`'s vCPU owes the in-guest scheduler a reschedule SGI,
    /// without consuming it: an owed reschedule ([`Self::take_resched`]), or
    /// threads queued there with no slice timer armed. This is exactly what
    /// the backend run loop raises as the reschedule SGI before it runs the
    /// vCPU again.
    pub fn reschedule_owed(&self, slot: SlotId) -> bool {
        let s = self.slot(slot);
        (s.resched_owed.load(Ordering::Acquire) & RESCHED_OWED_BIT != 0)
            || (s.queued() != 0 && s.timer_cval() == 0)
    }

    fn begin_host_transfer(&self, record: RecordRef, from: Claim) -> Option<HostTransfer<'_, C>> {
        let transfer = self.take_host_transfer(record, from)?;
        // Held was published only after the original host transfer removed
        // its wait entries and timer. Claiming it needs no queue/index lock.
        if !matches!(from, Claim::Held { .. }) {
            self.timers.cancel_record(record.id);
        }
        Some(transfer)
    }

    /// [`Self::begin_host_transfer`] that leaves the record's timer armed,
    /// for a claimant holding a futex bucket, which takes no other lock
    /// (#3191): [`HostTransfer::finish`] cancels it, after the bucket is
    /// released.
    fn take_host_transfer(&self, record: RecordRef, from: Claim) -> Option<HostTransfer<'_, C>> {
        let rec = self.record(record.id);
        if rec.incarnation() != record.incarnation
            || !rec.cas(
                from,
                Claim::Transferring {
                    seq: from.seq(),
                    cancelled: false,
                    host_requested: false,
                },
            )
        {
            return None;
        }
        Some(HostTransfer {
            zone: self,
            record,
            seq: from.seq(),
        })
    }

    /// The host takes `r` for `kind` (a signal, a timeout, a control wake or
    /// a cancellation). With `seq`, only that park may be claimed (a timeout
    /// belongs to the park that armed it). On success every queue entry is
    /// unlinked before this returns.
    pub fn claim_for_host(
        &self,
        r: RecordRef,
        seq: Option<u32>,
        kind: Handback,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
        passes: &OwedPasses,
    ) -> HostClaim {
        let rec = self.record(r.id);
        if rec.incarnation() != r.incarnation {
            return HostClaim::Stale;
        }
        if matches!(kind, Handback::GroupStop | Handback::Control)
            && rec.is_native_owned()
            && !rec.has_host_continuation(r.incarnation)
        {
            self.counters
                .native_host_claim_refusals
                .fetch_add(1, Ordering::Relaxed);
            return HostClaim::Deferred;
        }
        if kind == Handback::GroupStop {
            rec.host_wanted.publish(r.incarnation, kind);
        }
        if kind == Handback::Cancelled {
            // Publish intent before observing ownership: a handback that
            // wins immediately after El1Held must already see cancellation.
            // This tagged write is harmless even if r was retired/reused.
            rec.request_cancel(r.incarnation);
        }
        self.claim_for_host_inner(r, rec, seq, kind, wait, completion, passes)
    }

    #[allow(clippy::too_many_arguments)]
    fn claim_for_host_inner(
        &self,
        r: RecordRef,
        rec: &ZoneRecord<C>,
        seq: Option<u32>,
        kind: Handback,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
        passes: &OwedPasses,
    ) -> HostClaim {
        loop {
            let claim = rec.claim();
            if rec.incarnation() != r.incarnation {
                return HostClaim::Stale;
            }
            if matches!(kind, Handback::GroupStop | Handback::Control)
                && rec.is_native_owned()
                && !rec.has_host_continuation(r.incarnation)
            {
                self.counters
                    .native_host_claim_refusals
                    .fetch_add(1, Ordering::Relaxed);
                return HostClaim::Deferred;
            }
            match claim {
                Claim::Held { seq: current } => {
                    if seq.is_some_and(|wanted| wanted != current) {
                        return HostClaim::Stale;
                    }
                    // A pending native service held for a driver: as when
                    // parked, the request waits for its owner's checkpoint
                    // and no host value lands in the owner's wake state (the
                    // model's `HostClaim`). Only `Cancelled` transfers it.
                    if rec.service_parked() && kind != Handback::Cancelled {
                        rec.host_wanted.publish(r.incarnation, kind);
                        if rec.claim() != claim {
                            continue;
                        }
                        self.counters
                            .el1_held_refusals
                            .fetch_add(1, Ordering::Relaxed);
                        return HostClaim::Deferred;
                    }
                    if let Some(transfer) = self.begin_host_transfer(r, claim) {
                        rec.settle_claimed_handback(kind);
                        if let Some(counter) = self.counters.host_claims.get(kind as usize) {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                        return if transfer.publish().is_some() {
                            HostClaim::Claimed
                        } else {
                            HostClaim::Stale
                        };
                    }
                }
                Claim::Parked { seq: current } => {
                    if seq.is_some_and(|wanted| wanted != current) {
                        return HostClaim::Stale;
                    }
                    // A native service's link-only park: the host request
                    // waits for its owner's checkpoint after the service
                    // resumes, and no host value lands in the owner's wake
                    // state (the model's `HostClaim`). Only the group's
                    // `Cancelled` transfers it (`HostCancel`).
                    if rec.service_parked() && kind != Handback::Cancelled {
                        rec.host_wanted.publish(r.incarnation, kind);
                        if rec.claim() != claim {
                            continue;
                        }
                        self.counters
                            .el1_held_refusals
                            .fetch_add(1, Ordering::Relaxed);
                        return HostClaim::Deferred;
                    }
                    if let Some(transfer) = self.begin_host_transfer(r, claim) {
                        if rec.object.retained_wait() {
                            // Its wait already ended: as for a queued thread,
                            // the claimant's action follows its resume.
                            rec.settle_claimed_handback(kind);
                        } else {
                            let _ = rec.store_owner_wake(kind, None);
                        }
                        self.unlink_all(r.id, wait, completion);
                        if let Some(counter) = self.counters.host_claims.get(kind as usize) {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                        return if transfer.publish().is_some() {
                            HostClaim::Claimed
                        } else {
                            HostClaim::Stale
                        };
                    }
                }
                Claim::Queued { slot, seq: current } => {
                    // Queued, not running: the host takes it off its run queue
                    // under the queue's lock, where EL1 switching to it or
                    // stealing it removes it too, so exactly one side wins.
                    // Waiting for its slot to hand it back instead would wait
                    // on an executor that may be serving a long host exit.
                    if seq.is_some_and(|wanted| wanted != current) {
                        return HostClaim::Stale;
                    }
                    // A woken native service still owns its record until its
                    // resume (`SERVICE_PARK`): the ring runs it, and the
                    // request waits for the owner's checkpoint, as for a
                    // running thread. Nothing is taken off the queue.
                    if rec.service_parked() {
                        rec.host_wanted.publish(r.incarnation, kind);
                        if rec.claim() != claim {
                            continue;
                        }
                        self.counters
                            .el1_held_refusals
                            .fetch_add(1, Ordering::Relaxed);
                        return HostClaim::El1Held { slot };
                    }
                    let Some(guard) = self.slot_lock(slot, &SpinForever, passes) else {
                        return HostClaim::Stale;
                    };
                    if rec.claim() != claim || !self.remove_locked(&guard, r.id) {
                        // Moved meanwhile (run, stolen, or off the queue while
                        // its slot's executor places it elsewhere): look again.
                        drop(guard);
                        core::hint::spin_loop();
                        continue;
                    }
                    let Some(transfer) = self.begin_host_transfer(r, claim) else {
                        // Only a holder of this lock moves a record queued
                        // here, and it is off the queue: unreachable.
                        self.push_locked(&guard, r.id, None);
                        continue;
                    };
                    drop(guard);
                    // A thread woken or preempted keeps what it resumes with
                    // (its wake's result, or its registers); the claimant's
                    // action (a signal, a control request) follows its resume.
                    // Service is custody of an exact held scheduler row,
                    // not a return reason. GroupStop already published its
                    // incarnation-tagged request; compose it with custody.
                    rec.settle_claimed_handback(kind);
                    if let Some(counter) = self.counters.host_claims.get(kind as usize) {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    self.counters
                        .host_queue_takes
                        .fetch_add(1, Ordering::Relaxed);
                    return if transfer.publish().is_some() {
                        HostClaim::Claimed
                    } else {
                        HostClaim::Stale
                    };
                }
                Claim::OnCpu { slot, seq } | Claim::OnCpuRequested { slot, seq } => {
                    rec.host_wanted.publish(r.incarnation, kind);
                    if !rec.cas(claim, Claim::OnCpuRequested { slot, seq }) {
                        continue;
                    }
                    self.counters
                        .el1_held_refusals
                        .fetch_add(1, Ordering::Relaxed);
                    return HostClaim::El1Held { slot };
                }
                Claim::Transferring {
                    seq: current,
                    cancelled,
                    host_requested,
                } => {
                    if seq.is_some_and(|wanted| wanted != current) {
                        return HostClaim::Stale;
                    }
                    let requested = Claim::Transferring {
                        seq: current,
                        cancelled: cancelled || kind == Handback::Cancelled,
                        host_requested: !cancelled && kind != Handback::Cancelled,
                    };
                    if !cancelled
                        && (!host_requested || kind == Handback::Cancelled)
                        && !rec.cas(claim, requested)
                    {
                        continue;
                    }
                    return HostClaim::Deferred;
                }
                Claim::Host { .. } => return HostClaim::AlreadyHost,
                Claim::FirstEntryHost { incarnation } => {
                    return if incarnation == r.incarnation {
                        HostClaim::AlreadyHost
                    } else {
                        HostClaim::Stale
                    };
                }
                Claim::Placing {
                    incarnation,
                    host_requested,
                } => {
                    if incarnation != r.incarnation
                        || seq.is_some_and(|wanted| wanted != rec.last_seq.load(Ordering::Acquire))
                    {
                        return HostClaim::Stale;
                    }
                    rec.host_wanted.publish(r.incarnation, kind);
                    if !host_requested
                        && !rec.cas(
                            claim,
                            Claim::Placing {
                                incarnation,
                                host_requested: true,
                            },
                        )
                    {
                        continue;
                    }
                    return HostClaim::Deferred;
                }
                Claim::Activating { .. } | Claim::Retiring { .. } => {
                    return HostClaim::Deferred;
                }
                Claim::Free => return HostClaim::Stale,
            }
            if rec.incarnation() != r.incarnation {
                return HostClaim::Stale;
            }
        }
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> ZoneTables<C> {
    /// The EL1 save area of the thread named by `(mm, tid, serial)`, if EL1
    /// currently holds it `Parked` (queued on a futex wait queue or a vCPU
    /// run queue, not itself running and not host-claimed).
    ///
    /// This is a POST-MORTEM reader, not a claim-protocol party: it does not
    /// take ownership of the record and never mutates it. It exists for a
    /// crash-capture-shaped caller that already knows, by a mechanism outside
    /// this crate, that nothing can be concurrently mutating this exact
    /// record right now.
    ///
    /// # Safety
    ///
    /// The caller must have authenticated, before calling this, that no vCPU
    /// of address space `mm` can be executing guest code (every one of its
    /// vCPUs has force-exited to the host and its execution-lease set is
    /// drained) — e.g. the crash-capture quiesce barrier immediately before
    /// it polls its register-file quorum. Under that authentication, the
    /// context this call reads cannot be written concurrently: EL1 writes a
    /// `Parked` record of `mm` only while running one of `mm`'s own vCPUs
    /// (stopped for the whole call), and the host writes a live record only
    /// by first winning its claim (also stalled for `mm`, whose every thread
    /// is either at the barrier already or is the exact thread this call is
    /// reading). Calling this without that authentication is a data race:
    /// [`ZoneRecord::ctx_mut`] is otherwise exclusive to the claim owner.
    pub unsafe fn read_parked_context(
        &self,
        mm: u64,
        tid: u64,
        serial: u64,
    ) -> ParkedContextRead<C> {
        for raw in 1..ZONE_RECORDS as u32 {
            let Some(id) = RecordId::from_raw(raw) else {
                continue;
            };
            let record = self.record(id);
            if !matches!(record.claim(), Claim::Parked { .. }) {
                continue;
            }
            let identity = record.identity();
            if identity.tid != tid || identity.serial != serial || identity.mm != mm {
                continue;
            }
            // SAFETY: forwarded by the caller (see the doc comment above).
            let ctx = unsafe { *record.ctx_mut() };
            // Re-validate after the read: a change here means this exact
            // record was freed and reused between the identity check and the
            // read (impossible for a genuinely quiesced `mm`, since only that
            // `mm`'s own EL1/host could do it) -- refuse rather than
            // attribute a foreign register file to this thread.
            let identity_after = record.identity();
            let still_matches = identity_after.tid == tid
                && identity_after.serial == serial
                && identity_after.mm == mm
                && matches!(record.claim(), Claim::Parked { .. });
            return if still_matches {
                ParkedContextRead::Found(ctx)
            } else {
                ParkedContextRead::Unauthenticated
            };
        }
        ParkedContextRead::NotParked
    }

    /// Read the first futex entry and its saved registers without claiming or
    /// waking the record. A busy bucket or changed record is unavailable.
    pub fn parked_futex_snapshot(&self, reference: RecordRef) -> Option<ParkedFutexSnapshot>
    where
        C: CensusContext,
    {
        self.parked_futex_snapshot_with_wait(reference, &BoundedSpin(1))
            .ok()
            .flatten()
    }

    /// Read the first futex entry and its saved registers under its bucket
    /// lock, returning [`ParkedSnapshotBusy`] when the bucket lock is
    /// contended so callers can re-probe instead of reporting absence.
    pub fn parked_futex_snapshot_with_wait(
        &self,
        reference: RecordRef,
        wait: &impl LockWait<C>,
    ) -> Result<Option<ParkedFutexSnapshot>, ParkedSnapshotBusy>
    where
        C: CensusContext,
    {
        let Some(record) = self.records.get(reference.id.raw() as usize) else {
            return Ok(None);
        };
        let entry_id = record.first_entry.load(Ordering::Acquire);
        if entry_id == NIL || entry_id as usize >= ZONE_ENTRIES {
            return Ok(None);
        }
        let entry = self.entry(entry_id);
        let bucket = entry.bucket.load(Ordering::Acquire) as usize;
        if bucket >= ZONE_BUCKETS {
            return Ok(None);
        }
        let Some(_guard) = self.lock(bucket, wait) else {
            return Err(ParkedSnapshotBusy);
        };
        let Claim::Parked { seq } = record.claim() else {
            return Ok(None);
        };
        if record.incarnation() != reference.incarnation
            || record.first_entry.load(Ordering::Acquire) != entry_id
            || entry.record.load(Ordering::Relaxed) != reference.id.raw()
            || entry.seq.load(Ordering::Relaxed) != seq
            || entry.bucket.load(Ordering::Relaxed) as usize != bucket
        {
            return Ok(None);
        }
        // SAFETY: the matching first entry remains linked under its bucket
        // lock. Guest wake/requeue needs that lock; a host transfer must unlink
        // ALL entries before publishing Host or retiring/reusing the record.
        // Thus even a concurrent Parked -> Transferring CAS cannot permit a
        // context writer until this guard drops. Copy only diagnostic
        // registers, without putting an ISA save area on the EL1 stack.
        let registers = unsafe { (&*record.ctx.get()).syscall_registers() };
        Ok(Some(ParkedFutexSnapshot {
            sequence: seq,
            mm: entry.mm.load(Ordering::Relaxed),
            scheduler_address: entry.uaddr.load(Ordering::Relaxed),
            bitset: entry.bitset.load(Ordering::Relaxed),
            deadline_ticks: record.deadline(),
            enrollment: self.futex_enrollments[entry_id as usize].load(),
            registers,
        }))
    }

    /// Observe one authenticated zone record's syscall/execution state without
    /// claiming or waking it. Returns [`ParkedSnapshotBusy`] when the
    /// record is in a transient state or its wait-queue lock is contended.
    pub fn record_syscall_observation(
        &self,
        reference: RecordRef,
        expected_tid: u64,
        expected_serial: Option<u64>,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
    ) -> Result<ZoneSyscallObservation, ParkedSnapshotBusy>
    where
        C: CensusContext,
    {
        let Some(rec) = self.records.get(reference.id.raw() as usize) else {
            return Ok(ZoneSyscallObservation::NotFound);
        };
        let claim = rec.claim();
        if claim == Claim::Free || rec.incarnation() != reference.incarnation {
            return Ok(ZoneSyscallObservation::NotFound);
        }
        let identity = rec.identity();
        if identity.tid != expected_tid
            || identity.serial == 0
            || expected_serial.is_some_and(|serial| identity.serial != serial)
        {
            return Ok(ZoneSyscallObservation::NotFound);
        }
        if rec.incarnation() != reference.incarnation {
            return Ok(ZoneSyscallObservation::NotFound);
        }
        match claim {
            Claim::Free | Claim::Retiring { .. } => Ok(ZoneSyscallObservation::NotFound),
            Claim::Parked { .. } => {
                if let Some(futex) = self.parked_futex_snapshot_with_wait(reference, wait)? {
                    return Ok(ZoneSyscallObservation::Parked(futex.registers));
                }
                if let Some(regs) =
                    self.parked_object_snapshot_with_wait(reference, wait, completion)?
                {
                    return Ok(ZoneSyscallObservation::Parked(regs));
                }
                if rec.incarnation() != reference.incarnation
                    || !matches!(rec.claim(), Claim::Parked { .. })
                {
                    return Err(ParkedSnapshotBusy);
                }
                Ok(ZoneSyscallObservation::ParkedUnavailable)
            }
            Claim::Queued { .. }
            | Claim::OnCpu { .. }
            | Claim::OnCpuRequested { .. }
            | Claim::Held { .. } => Ok(ZoneSyscallObservation::Running),
            Claim::Host { .. } | Claim::FirstEntryHost { .. } => {
                Ok(ZoneSyscallObservation::HostOwned {
                    serial: identity.serial,
                })
            }
            Claim::Transferring { .. } | Claim::Placing { .. } | Claim::Activating { .. } => {
                Err(ParkedSnapshotBusy)
            }
        }
    }

    /// Resolve the authenticated live identity and namespace IDs of
    /// `reference`, revalidating claim, incarnation, serial, and control slot
    /// after reading the supervisor metadata. When `required_namespace` is
    /// supplied, records belonging to any other PID namespace are hidden.
    pub fn record_namespace_match(
        &self,
        reference: RecordRef,
        required_namespace: Option<process::identity_allocator::VisibleNamespace>,
        namespace_ids: impl Fn(u64, u64) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy>,
    ) -> Result<Option<ZoneNamespaceMatch>, ParkedSnapshotBusy> {
        let Some(rec) = self.records.get(reference.id.raw() as usize) else {
            return Ok(None);
        };
        let claim = rec.claim();
        if claim == Claim::Free
            || matches!(claim, Claim::Retiring { .. })
            || rec.incarnation() != reference.incarnation
        {
            return Ok(None);
        }
        let identity = rec.identity();
        if identity.serial == 0 || identity.control_slot == 0 {
            return Ok(None);
        }
        let Some(ids) = namespace_ids(identity.control_slot, identity.lifecycle_page)? else {
            return Ok(None);
        };
        let post_claim = rec.claim();
        if post_claim == Claim::Free
            || matches!(post_claim, Claim::Retiring { .. })
            || rec.incarnation() != reference.incarnation
            || rec.identity().serial != identity.serial
            || rec.identity().control_slot != identity.control_slot
        {
            return Ok(None);
        }
        if required_namespace.is_some_and(|ns| ids.namespace != ns) {
            return Ok(None);
        }
        Ok(Some(ZoneNamespaceMatch {
            reference,
            namespace: ids.namespace,
            tid: identity.tid,
            serial: identity.serial,
            mm: identity.mm,
            member: ids.member,
            group: ids.group,
            credentials: ids.credentials,
        }))
    }

    /// Scan live zone records in `caller_namespace` for namespace `member`
    /// (optionally constrained to `required_mm`), authenticating each record
    /// across the supervisor read. When `prefer_leader` is true, a record
    /// whose `member == group` wins if multiple candidates existed.
    pub fn find_record_by_namespace_member(
        &self,
        caller_namespace: process::identity_allocator::VisibleNamespace,
        member: u32,
        required_mm: Option<u64>,
        prefer_leader: bool,
        namespace_ids: impl Fn(u64, u64) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy>,
    ) -> Result<Option<ZoneNamespaceMatch>, ParkedSnapshotBusy> {
        if member == 0 {
            return Ok(None);
        }
        let mut fallback = None;
        for raw in 1..ZONE_RECORDS as u32 {
            let Some(id) = RecordId::from_raw(raw) else {
                continue;
            };
            let rec = self.record(id);
            let claim = rec.claim();
            if claim == Claim::Free || matches!(claim, Claim::Retiring { .. }) {
                continue;
            }
            let identity = rec.identity();
            if identity.serial == 0
                || identity.control_slot == 0
                || required_mm.is_some_and(|mm| identity.mm != mm)
            {
                continue;
            }
            let reference = self.record_ref(id);
            let Some(matched) =
                self.record_namespace_match(reference, Some(caller_namespace), &namespace_ids)?
            else {
                continue;
            };
            if matched.member.get() != member {
                continue;
            }
            if !prefer_leader || matched.group == Some(matched.member) {
                return Ok(Some(matched));
            }
            if fallback.is_none() {
                fallback = Some(matched);
            }
        }
        Ok(fallback)
    }

    /// Call `visit` for every live zone record in `caller_namespace` sharing
    /// `mm` whose supervisor control slot yields namespace IDs.
    pub fn for_each_mm_namespace_id(
        &self,
        caller_namespace: process::identity_allocator::VisibleNamespace,
        mm: u64,
        namespace_ids: impl Fn(u64, u64) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy>,
        mut visit: impl FnMut(ZoneNamespaceMatch),
    ) -> Result<(), ParkedSnapshotBusy> {
        if mm == 0 {
            return Ok(());
        }
        for raw in 1..ZONE_RECORDS as u32 {
            let Some(id) = RecordId::from_raw(raw) else {
                continue;
            };
            let rec = self.record(id);
            let claim = rec.claim();
            if claim == Claim::Free || matches!(claim, Claim::Retiring { .. }) {
                continue;
            }
            let identity = rec.identity();
            if identity.serial == 0 || identity.mm != mm || identity.control_slot == 0 {
                continue;
            }
            let reference = self.record_ref(id);
            if let Some(matched) =
                self.record_namespace_match(reference, Some(caller_namespace), &namespace_ids)?
            {
                visit(matched);
            }
        }
        Ok(())
    }

    /// Scan live zone records for `tid` (and optional `expected_serial`) and
    /// return its point-in-time syscall/execution state.
    pub fn thread_syscall_by_tid(
        &self,
        tid: u64,
        expected_serial: Option<u64>,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(object_wait::OwnedObjectWakeEffects<'_, C>),
    ) -> Result<ZoneSyscallObservation, ParkedSnapshotBusy>
    where
        C: CensusContext,
    {
        for raw in 1..ZONE_RECORDS as u32 {
            let Some(id) = RecordId::from_raw(raw) else {
                continue;
            };
            let rec = self.record(id);
            let claim = rec.claim();
            if claim == Claim::Free || matches!(claim, Claim::Retiring { .. }) {
                continue;
            }
            let identity = rec.identity();
            if identity.tid != tid
                || identity.serial == 0
                || expected_serial.is_some_and(|serial| identity.serial != serial)
            {
                continue;
            }
            let reference = self.record_ref(id);
            let observed =
                self.record_syscall_observation(reference, tid, expected_serial, wait, completion)?;
            if observed != ZoneSyscallObservation::NotFound {
                return Ok(observed);
            }
        }
        Ok(ZoneSyscallObservation::NotFound)
    }

    /// A census of every live slot and every record in use, for a
    /// wedge post-mortem (a watchdog, a debug endpoint, `carrick debug
    /// zonedump`): what each vCPU slot runs and queues, the idle and queued
    /// slot maps, every nonempty futex bucket and object wait queue (head,
    /// tail, epoch), and who owns each parked thread with its saved syscall
    /// number and arguments. Values may be torn
    /// across fields. Parked context observations use a bounded bucket lock;
    /// unavailable observations are explicit, never guessed from live memory.
    pub fn write_census(&self, out: &mut impl core::fmt::Write) -> core::fmt::Result
    where
        C: CensusContext,
    {
        for index in 0..ZONE_SLOTS {
            let s = &self.slots[index];
            let drive = s.drive.load(Ordering::Relaxed);
            if drive == 0 && s.len.load(Ordering::Relaxed) == 0 {
                continue;
            }
            let mut queue = [0u32; 16];
            let mut shown = 0;
            let mut cursor = s.head.load(Ordering::Acquire);
            while cursor != NIL && shown < queue.len() {
                queue[shown] = cursor;
                shown += 1;
                cursor = self.records[cursor as usize].next.load(Ordering::Relaxed);
            }
            writeln!(
                out,
                "zone slot {index}: state={:?} driver={} away={} mm={} installed={} cpu+1={} current={} host_record={} len={} head={} tail={} queue={:?} resched={} timer_cval={}",
                s.state(),
                drive & !SLOT_AWAY,
                drive & SLOT_AWAY != 0,
                s.mm(),
                self.occupancy
                    .running_raw(ExecutionSlot::zone(SlotId::new(index as u8))),
                s.cpu.load(Ordering::Relaxed),
                s.current.load(Ordering::Relaxed),
                s.host_record.load(Ordering::Relaxed),
                s.len.load(Ordering::Relaxed),
                s.head.load(Ordering::Relaxed),
                s.tail.load(Ordering::Relaxed),
                &queue[..shown],
                s.resched_owed.load(Ordering::Relaxed),
                s.timer_cval(),
            )?;
        }
        for index in 0..ZONE_SLOTS {
            let serving = timer_index::Serving::SlotTimer(SlotId::new(index as u8));
            let len = self.timers.heap_len(serving);
            if len != 0 {
                write!(out, "zone slot {index} timers: len={len}")?;
                write_census_minimum(out, self.timers.root_census(serving))?;
            }
        }
        let carrier = self.timers.heap_len(timer_index::Serving::CarrierDeadline);
        if carrier != 0 {
            write!(out, "zone carrier timers: len={carrier}")?;
            write_census_minimum(
                out,
                self.timers
                    .root_census(timer_index::Serving::CarrierDeadline),
            )?;
        }
        write!(out, "zone maps: idle_slots=[")?;
        write_set_bits(out, &self.idle_map)?;
        write!(out, "] queued_slots=[")?;
        write_set_bits(out, &self.queued_map)?;
        write!(out, "] held_records=[")?;
        write_set_bits(out, &self.held_map)?;
        write!(out, "] gate_sleepers=[")?;
        write_set_bits(out, &self.gate_sleep_map)?;
        writeln!(out, "]")?;
        for (index, bucket) in self.buckets.iter().enumerate() {
            let len = bucket.len.load(Ordering::Relaxed);
            let head = bucket.head.load(Ordering::Relaxed);
            if len == 0 && head == NIL {
                continue;
            }
            let tail = bucket.tail.load(Ordering::Relaxed);
            let locked = bucket.lock.load(Ordering::Relaxed) != 0;
            writeln!(
                out,
                "zone futex bucket {index}: head={head} tail={tail} len={len} locked={locked}",
            )?;
        }
        let c = &self.counters;
        writeln!(
            out,
            "zone counters: el1_wakes={} host_wakes={} el1_parks={} host_parks={} switches={} steals={} service_exits={} host_service_placements={} host_ready_placements={} resched_kicks={} service_adoptions={} exit_adoptions={} host_handbacks={} lost_adoptions={} stale_services={} held_refusals={} host_queue_claims={} host_executor_parks={} host_queue_takes={} foreign_adoptions={} native_host_claim_refusals={}",
            c.el1_wakes.load(Ordering::Relaxed),
            c.host_wakes.load(Ordering::Relaxed),
            c.el1_parks.load(Ordering::Relaxed),
            c.host_parks.load(Ordering::Relaxed),
            c.el1_switches.load(Ordering::Relaxed),
            c.el1_steals.load(Ordering::Relaxed),
            c.el1_service_exits.load(Ordering::Relaxed),
            c.host_service_placements.load(Ordering::Relaxed),
            c.host_ready_placements.load(Ordering::Relaxed),
            c.host_resched_kicks.load(Ordering::Relaxed),
            c.service_adoptions.load(Ordering::Relaxed),
            c.exit_adoptions.load(Ordering::Relaxed),
            c.host_handbacks.load(Ordering::Relaxed),
            c.lost_adoptions.load(Ordering::Relaxed),
            c.stale_services.load(Ordering::Relaxed),
            c.el1_held_refusals.load(Ordering::Relaxed),
            c.host_queue_claims.load(Ordering::Relaxed),
            c.host_executor_parks.load(Ordering::Relaxed),
            c.host_queue_takes.load(Ordering::Relaxed),
            c.foreign_adoptions.load(Ordering::Relaxed),
            c.native_host_claim_refusals.load(Ordering::Relaxed),
        )?;
        writeln!(
            out,
            "zone spaces: idle_ttbr={:#x} el1_space_switches={} el1_space_refusals={} el1_cow_invalidations={}",
            self.spaces.idle_ttbr(),
            c.el1_space_switches.load(Ordering::Relaxed),
            c.el1_space_refusals.load(Ordering::Relaxed),
            c.el1_cow_invalidations.load(Ordering::Relaxed),
        )?;
        for index in 0..ADDRESS_SPACES {
            let Some(space) = SpaceIndex::from_index(index) else {
                continue;
            };
            let key = self.spaces.key(space);
            if key == 0 || key == u64::MAX {
                continue;
            }
            writeln!(
                out,
                "zone space {index}: mm={key} gate={:#x}",
                self.spaces.gate(space)
            )?;
        }
        for (index, record) in self.records.iter().enumerate().skip(1) {
            let reference = self.record_ref(RecordId(index as u32));
            let claim = record.claim();
            if claim == Claim::Free {
                continue;
            }
            let identity = record.identity();
            writeln!(
                out,
                "zone record {index}: claim={claim:?} handback={:?} tid={} serial={} mm={} gen={} home={:?} last_slot={:?} wanted={} cancelled={} entries={} deadline={:?} affinity={}",
                record.handback(),
                identity.tid,
                identity.serial,
                identity.mm,
                identity.generation,
                record.home(),
                record.last_slot(),
                record.host_wanted(),
                record.is_cancelled(),
                record.entry_count(),
                record.deadline(),
                CensusAffinity(record.affinity_source(), record.affinity()),
            )?;
            if let Some((serving, active, ticket)) =
                self.timers.lease_census(RecordId(index as u32))
            {
                writeln!(
                    out,
                    "zone record {index} timer: serving={serving:?} active={active} seq={} deadline={} live={}",
                    ticket.seq,
                    ticket.deadline,
                    self.timer_ticket_live(ticket),
                )?;
            }
            writeln!(
                out,
                "zone record {index} owner: incarnation={} resume={:?} lifecycle_page={:#x} control_slot={:#x}",
                reference.incarnation,
                record.resume_disposition(),
                identity.lifecycle_page,
                identity.control_slot
            )?;
            if matches!(claim, Claim::Parked { .. }) {
                match self.parked_futex_snapshot(reference) {
                    Some(wait) => {
                        let ParkedFutexSnapshot {
                            mm,
                            scheduler_address: address,
                            registers:
                                SavedSyscallRegisters {
                                    number: nr,
                                    args,
                                    pc,
                                    ..
                                },
                            ..
                        } = wait;
                        writeln!(
                            out,
                            "zone record {index} parked: first_wait_mm={mm} first_wait_address={address:#x} resume={:?} saved_pc={pc:#x} saved_nr={nr} saved_args={args:x?}",
                            record.resume_disposition(),
                        )?
                    }
                    None => writeln!(
                        out,
                        "zone record {index} parked: wait_key_and_pc=unavailable-busy-or-changed-or-unlinked"
                    )?,
                }
            }
            if let Some(wait) = record.object_wait_census() {
                writeln!(
                    out,
                    "zone record {index} object wait: queue={} generation={} operation={}:{}",
                    wait.queue, wait.generation, wait.operation, wait.operation_generation,
                )?;
            }
        }
        // Each queue a record is linked on, once.
        let mut seen = [0u64; object_wait::OBJECT_WAIT_QUEUES.div_ceil(64)];
        for record in self.records.iter().skip(1) {
            if record.claim() == Claim::Free {
                continue;
            }
            let Some(wait) = record.object_wait_census() else {
                continue;
            };
            let q = wait.queue as usize;
            if q == 0 || q >= object_wait::OBJECT_WAIT_QUEUES || seen[q / 64] & (1 << (q % 64)) != 0
            {
                continue;
            }
            seen[q / 64] |= 1 << (q % 64);
            if let Some(queue) = self.object_queue_census(wait.queue) {
                writeln!(
                    out,
                    "zone object queue {q}: generation={} epoch={} head={} tail={} waiters={} locked={}",
                    queue.generation,
                    queue.epoch,
                    queue.head,
                    queue.tail,
                    queue.waiters,
                    queue.locked,
                )?;
            }
        }
        Ok(())
    }
}

/// A record's affinity as this venue reads it: the mask, `unbound:<mask>`
/// for the record's own word, or `unreadable` when the bound authority has
/// no alias in this venue (which then excludes no CPU).
struct CensusAffinity(AffinitySource, u64);
impl core::fmt::Display for CensusAffinity {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if !self.0.is_bound() {
            return write!(out, "unbound:{:#x}", self.1);
        }
        match self.0.load() {
            Some(mask) => write!(out, "{mask:#x}"),
            None => write!(out, "unreadable"),
        }
    }
}

/// End a census timer-heap line with its earliest ticket: the deadline a
/// wedge post-mortem compares against the serving counter.
fn write_census_minimum(
    out: &mut impl core::fmt::Write,
    root: Option<timer_index::Ticket>,
) -> core::fmt::Result {
    match root {
        Some(ticket) => writeln!(
            out,
            " min_deadline={} min_record={} min_seq={}",
            ticket.deadline,
            ticket.record.id.raw(),
            ticket.seq
        ),
        None => writeln!(out, " min_deadline=none"),
    }
}

/// The indices of the set bits of a hint bitmap, comma separated.
fn write_set_bits(out: &mut impl core::fmt::Write, words: &[AtomicU64]) -> core::fmt::Result {
    let mut first = true;
    for (word_index, word) in words.iter().enumerate() {
        let mut bits = word.load(Ordering::Relaxed);
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if !first {
                write!(out, ",")?;
            }
            first = false;
            write!(out, "{}", word_index * 64 + bit)?;
        }
    }
    Ok(())
}

/// Slot-lock spins EL1 allows itself before it gives up on another slot.
/// An idle scan's steal never spins: it enrols on the release (#3083).
const EL1_SLOT_LOCK_SPINS: u32 = 1024;

/// Spin until the lock is free: for a slot's own run queue, whose lock is
/// only ever held for a few instructions by a party that is running.
struct SpinForever;

impl<C: Copy + Send + Sync + zerocopy::FromZeros> LockWait<C> for SpinForever {
    fn wait(&self, _attempt: u32) -> bool {
        #[cfg(all(test, feature = "loom"))]
        loom::thread::yield_now();
        core::hint::spin_loop();
        true
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for IncarnationRequest {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |v: &Self| {
            let Self(_) = v;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(|v: &Self| &v.0, base_offset, sink);
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for HostRequest {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |v: &Self| {
            let Self(_) = v;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(|v: &Self| &v.0, base_offset, sink);
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for WakeLink {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                next: _,
                seq: _,
                index: _,
                waitv: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.next,
            base_offset + ::core::mem::offset_of!(Self, next) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.seq,
            base_offset + ::core::mem::offset_of!(Self, seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.index,
            base_offset + ::core::mem::offset_of!(Self, index) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.waitv,
            base_offset + ::core::mem::offset_of!(Self, waitv) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for FutexEnrollmentWords {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                address: _,
                compared: _,
                frame_id: _,
                generation: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.address,
            base_offset + ::core::mem::offset_of!(Self, address) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.compared,
            base_offset + ::core::mem::offset_of!(Self, compared) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.frame_id,
            base_offset + ::core::mem::offset_of!(Self, frame_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ZoneEntry {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                next: _,
                prev: _,
                record: _,
                sibling: _,
                bucket: _,
                seq: _,
                bitset: _,
                index: _,
                mm: _,
                uaddr: _,
                object_dev: _,
                object_ino: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.next,
            base_offset + ::core::mem::offset_of!(Self, next) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.prev,
            base_offset + ::core::mem::offset_of!(Self, prev) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.record,
            base_offset + ::core::mem::offset_of!(Self, record) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.sibling,
            base_offset + ::core::mem::offset_of!(Self, sibling) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.bucket,
            base_offset + ::core::mem::offset_of!(Self, bucket) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.seq,
            base_offset + ::core::mem::offset_of!(Self, seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.bitset,
            base_offset + ::core::mem::offset_of!(Self, bitset) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.index,
            base_offset + ::core::mem::offset_of!(Self, index) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm,
            base_offset + ::core::mem::offset_of!(Self, mm) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.uaddr,
            base_offset + ::core::mem::offset_of!(Self, uaddr) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.object_dev,
            base_offset + ::core::mem::offset_of!(Self, object_dev) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.object_ino,
            base_offset + ::core::mem::offset_of!(Self, object_ino) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ZoneBucket {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                lock: _,
                head: _,
                tail: _,
                len: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lock,
            base_offset + ::core::mem::offset_of!(Self, lock) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.head,
            base_offset + ::core::mem::offset_of!(Self, head) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.tail,
            base_offset + ::core::mem::offset_of!(Self, tail) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.len,
            base_offset + ::core::mem::offset_of!(Self, len) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ZoneSlot {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                current: _,
                len: _,
                head: _,
                tail: _,
                host_record: _,
                lock: _,
                queued_since: _,
                state: _,
                cpu: _,
                affinity_source: _,
                sgi_target: _,
                mm: _,
                affinity: _,
                timer_cval: _,
                resched_owed: _,
                drive: _,
                terminal: _,
                retained_home_seq: _,
                retained_home_id: _,
                retained_home_incarnation: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.current,
            base_offset + ::core::mem::offset_of!(Self, current) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.len,
            base_offset + ::core::mem::offset_of!(Self, len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.head,
            base_offset + ::core::mem::offset_of!(Self, head) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.tail,
            base_offset + ::core::mem::offset_of!(Self, tail) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_record,
            base_offset + ::core::mem::offset_of!(Self, host_record) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lock,
            base_offset + ::core::mem::offset_of!(Self, lock) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.queued_since,
            base_offset + ::core::mem::offset_of!(Self, queued_since) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.cpu,
            base_offset + ::core::mem::offset_of!(Self, cpu) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.affinity_source,
            base_offset + ::core::mem::offset_of!(Self, affinity_source) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.sgi_target,
            base_offset + ::core::mem::offset_of!(Self, sgi_target) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm,
            base_offset + ::core::mem::offset_of!(Self, mm) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.affinity,
            base_offset + ::core::mem::offset_of!(Self, affinity) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.timer_cval,
            base_offset + ::core::mem::offset_of!(Self, timer_cval) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.resched_owed,
            base_offset + ::core::mem::offset_of!(Self, resched_owed) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.drive,
            base_offset + ::core::mem::offset_of!(Self, drive) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.terminal,
            base_offset + ::core::mem::offset_of!(Self, terminal) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retained_home_seq,
            base_offset + ::core::mem::offset_of!(Self, retained_home_seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retained_home_id,
            base_offset + ::core::mem::offset_of!(Self, retained_home_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retained_home_incarnation,
            base_offset + ::core::mem::offset_of!(Self, retained_home_incarnation) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ZoneCounters {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                contention_tickets_dropped: _,
                contention_tickets_cancelled: _,
                el1_parks: _,
                host_parks: _,
                el1_switches: _,
                el1_wakes: _,
                host_wakes: _,
                host_claims: _,
                reconcile_resumed: _,
                reconcile_woken: _,
                el1_held_refusals: _,
                exhausted: _,
                el1_cross_wakes: _,
                el1_sgis: _,
                el1_preemptions: _,
                el1_migrations: _,
                el1_timeouts: _,
                el1_idle_entries: _,
                el1_wfi_entries: _,
                el1_idle_exits: _,
                el1_misplaced: _,
                el1_steals: _,
                el1_service_exits: _,
                host_service_placements: _,
                host_ready_placements: _,
                host_resched_kicks: _,
                service_adoptions: _,
                exit_adoptions: _,
                host_handbacks: _,
                lost_adoptions: _,
                stale_services: _,
                foreign_adoptions: _,
                host_queue_takes: _,
                host_queue_claims: _,
                host_executor_parks: _,
                el1_space_switches: _,
                el1_space_refusals: _,
                el1_cow_invalidations: _,
                bucket_contentions: _,
                native_member_forward_refusals: _,
                native_host_claim_refusals: _,
                retained_home_refusals: _,
                retained_home_terminals: _,
                leader_rehomes: _,
                resident_host_parks: _,
                resident_unmanaged_births: _,
                resident_head_drains: _,
                resident_head_refusals: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.contention_tickets_dropped,
            base_offset + ::core::mem::offset_of!(Self, contention_tickets_dropped) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.contention_tickets_cancelled,
            base_offset + ::core::mem::offset_of!(Self, contention_tickets_cancelled) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_parks,
            base_offset + ::core::mem::offset_of!(Self, el1_parks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_parks,
            base_offset + ::core::mem::offset_of!(Self, host_parks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_switches,
            base_offset + ::core::mem::offset_of!(Self, el1_switches) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_wakes,
            base_offset + ::core::mem::offset_of!(Self, el1_wakes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_wakes,
            base_offset + ::core::mem::offset_of!(Self, host_wakes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_claims,
            base_offset + ::core::mem::offset_of!(Self, host_claims) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.reconcile_resumed,
            base_offset + ::core::mem::offset_of!(Self, reconcile_resumed) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.reconcile_woken,
            base_offset + ::core::mem::offset_of!(Self, reconcile_woken) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_held_refusals,
            base_offset + ::core::mem::offset_of!(Self, el1_held_refusals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exhausted,
            base_offset + ::core::mem::offset_of!(Self, exhausted) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_cross_wakes,
            base_offset + ::core::mem::offset_of!(Self, el1_cross_wakes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_sgis,
            base_offset + ::core::mem::offset_of!(Self, el1_sgis) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_preemptions,
            base_offset + ::core::mem::offset_of!(Self, el1_preemptions) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_migrations,
            base_offset + ::core::mem::offset_of!(Self, el1_migrations) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_timeouts,
            base_offset + ::core::mem::offset_of!(Self, el1_timeouts) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_idle_entries,
            base_offset + ::core::mem::offset_of!(Self, el1_idle_entries) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_wfi_entries,
            base_offset + ::core::mem::offset_of!(Self, el1_wfi_entries) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_idle_exits,
            base_offset + ::core::mem::offset_of!(Self, el1_idle_exits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_misplaced,
            base_offset + ::core::mem::offset_of!(Self, el1_misplaced) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_steals,
            base_offset + ::core::mem::offset_of!(Self, el1_steals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_service_exits,
            base_offset + ::core::mem::offset_of!(Self, el1_service_exits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_service_placements,
            base_offset + ::core::mem::offset_of!(Self, host_service_placements) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_ready_placements,
            base_offset + ::core::mem::offset_of!(Self, host_ready_placements) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_resched_kicks,
            base_offset + ::core::mem::offset_of!(Self, host_resched_kicks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.service_adoptions,
            base_offset + ::core::mem::offset_of!(Self, service_adoptions) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exit_adoptions,
            base_offset + ::core::mem::offset_of!(Self, exit_adoptions) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_handbacks,
            base_offset + ::core::mem::offset_of!(Self, host_handbacks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lost_adoptions,
            base_offset + ::core::mem::offset_of!(Self, lost_adoptions) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.stale_services,
            base_offset + ::core::mem::offset_of!(Self, stale_services) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.foreign_adoptions,
            base_offset + ::core::mem::offset_of!(Self, foreign_adoptions) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_queue_takes,
            base_offset + ::core::mem::offset_of!(Self, host_queue_takes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_queue_claims,
            base_offset + ::core::mem::offset_of!(Self, host_queue_claims) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_executor_parks,
            base_offset + ::core::mem::offset_of!(Self, host_executor_parks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_space_switches,
            base_offset + ::core::mem::offset_of!(Self, el1_space_switches) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_space_refusals,
            base_offset + ::core::mem::offset_of!(Self, el1_space_refusals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.el1_cow_invalidations,
            base_offset + ::core::mem::offset_of!(Self, el1_cow_invalidations) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.bucket_contentions,
            base_offset + ::core::mem::offset_of!(Self, bucket_contentions) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.native_member_forward_refusals,
            base_offset + ::core::mem::offset_of!(Self, native_member_forward_refusals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.native_host_claim_refusals,
            base_offset + ::core::mem::offset_of!(Self, native_host_claim_refusals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retained_home_refusals,
            base_offset + ::core::mem::offset_of!(Self, retained_home_refusals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retained_home_terminals,
            base_offset + ::core::mem::offset_of!(Self, retained_home_terminals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.leader_rehomes,
            base_offset + ::core::mem::offset_of!(Self, leader_rehomes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.resident_host_parks,
            base_offset + ::core::mem::offset_of!(Self, resident_host_parks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.resident_unmanaged_births,
            base_offset + ::core::mem::offset_of!(Self, resident_unmanaged_births) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.resident_head_drains,
            base_offset + ::core::mem::offset_of!(Self, resident_head_drains) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.resident_head_refusals,
            base_offset + ::core::mem::offset_of!(Self, resident_head_refusals) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for CarrierCapabilitiesSlot {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                facts: _,
                frequency: _,
                policies: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.facts,
            base_offset + ::core::mem::offset_of!(Self, facts) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.frequency,
            base_offset + ::core::mem::offset_of!(Self, frequency) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.policies,
            base_offset + ::core::mem::offset_of!(Self, policies) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl<C: Copy + Send + Sync + zerocopy::FromZeros>
    carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ZoneTables<C>
{
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                buckets: _,
                slots: _,
                record_map: _,
                entry_map: _,
                idle_map: _,
                queued_map: _,
                counters: _,
                entries: _,
                records: _,
                occupancy: _,
                spaces: _,
                object_waits: _,
                completion_handbacks: _,
                completion_consumer: _,
                space_cause_waits: _,
                delegated_file_waits: _,
                native_service_waits: _,
                member_release_waits: _,
                ipc_lock_release_waits: _,
                native_host_ready_waits: _,
                object_admission_handbacks: _,
                delegated_host_pending: _,
                timers: _,
                serial_issuer: _,
                mm_issuer: _,
                online_cpus: _,
                namespace: _,
                held_map: _,
                futex_enrollments: _,
                cpu_ledger: _,
                realtime_offset_ns: _,
                carrier_capabilities: _,
                process_alarm: _,
                gate_sleep_map: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.buckets,
            base_offset + ::core::mem::offset_of!(Self, buckets) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.slots,
            base_offset + ::core::mem::offset_of!(Self, slots) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.record_map,
            base_offset + ::core::mem::offset_of!(Self, record_map) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entry_map,
            base_offset + ::core::mem::offset_of!(Self, entry_map) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.idle_map,
            base_offset + ::core::mem::offset_of!(Self, idle_map) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.queued_map,
            base_offset + ::core::mem::offset_of!(Self, queued_map) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.counters,
            base_offset + ::core::mem::offset_of!(Self, counters) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entries,
            base_offset + ::core::mem::offset_of!(Self, entries) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.records,
            base_offset + ::core::mem::offset_of!(Self, records) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.occupancy,
            base_offset + ::core::mem::offset_of!(Self, occupancy) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.spaces,
            base_offset + ::core::mem::offset_of!(Self, spaces) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.object_waits,
            base_offset + ::core::mem::offset_of!(Self, object_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.completion_handbacks,
            base_offset + ::core::mem::offset_of!(Self, completion_handbacks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.completion_consumer,
            base_offset + ::core::mem::offset_of!(Self, completion_consumer) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.space_cause_waits,
            base_offset + ::core::mem::offset_of!(Self, space_cause_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.delegated_file_waits,
            base_offset + ::core::mem::offset_of!(Self, delegated_file_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.native_service_waits,
            base_offset + ::core::mem::offset_of!(Self, native_service_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.member_release_waits,
            base_offset + ::core::mem::offset_of!(Self, member_release_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ipc_lock_release_waits,
            base_offset + ::core::mem::offset_of!(Self, ipc_lock_release_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.native_host_ready_waits,
            base_offset + ::core::mem::offset_of!(Self, native_host_ready_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.object_admission_handbacks,
            base_offset + ::core::mem::offset_of!(Self, object_admission_handbacks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.delegated_host_pending,
            base_offset + ::core::mem::offset_of!(Self, delegated_host_pending) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.timers,
            base_offset + ::core::mem::offset_of!(Self, timers) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.serial_issuer,
            base_offset + ::core::mem::offset_of!(Self, serial_issuer) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm_issuer,
            base_offset + ::core::mem::offset_of!(Self, mm_issuer) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.online_cpus,
            base_offset + ::core::mem::offset_of!(Self, online_cpus) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.namespace,
            base_offset + ::core::mem::offset_of!(Self, namespace) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.held_map,
            base_offset + ::core::mem::offset_of!(Self, held_map) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.futex_enrollments,
            base_offset + ::core::mem::offset_of!(Self, futex_enrollments) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.cpu_ledger,
            base_offset + ::core::mem::offset_of!(Self, cpu_ledger) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.realtime_offset_ns,
            base_offset + ::core::mem::offset_of!(Self, realtime_offset_ns) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.carrier_capabilities,
            base_offset + ::core::mem::offset_of!(Self, carrier_capabilities) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.process_alarm,
            base_offset + ::core::mem::offset_of!(Self, process_alarm) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.gate_sleep_map,
            base_offset + ::core::mem::offset_of!(Self, gate_sleep_map) as u64,
            sink,
        );
    }
}

#[cfg(all(test, feature = "loom"))]
mod loom_models;

/// This crate's seeded mutants (#3061): each restores a fixed bug at its
/// fix site, in loom test builds only, so its model proves it would have
/// found it.
#[cfg(all(test, feature = "loom"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mutant {
    /// S1 (#3053, #3086): `migrate_queued`'s put-back skips
    /// `kick_idle_thieves`.
    PutBackNoKick,
}
#[cfg(all(test, feature = "loom"))]
carrick_model::mutants!(Mutant { PutBackNoKick });
#[cfg(all(test, not(feature = "loom")))]
mod tests;

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(all(test, not(feature = "loom")))]
mod layout_manifest {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    macro_rules! field {
        ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
            // Type-check the manifest's field type without constructing a record.
            let _ = |record: &$record| {
                let _: &$ty = &record.$field;
            };
            assert_eq!(
                (
                    offset_of!($record, $field),
                    size_of::<$ty>(),
                    align_of::<$ty>()
                ),
                ($offset, $size, $align),
                concat!(stringify!($record), "::", stringify!($field))
            );
        };
    }

    #[test]
    fn thread_ctx() {
        assert_eq!((size_of::<ThreadCtx>(), align_of::<ThreadCtx>()), (832, 16));
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |ThreadCtx {
                     x: _,
                     pc: _,
                     pstate: _,
                     sp_el0: _,
                     tpidr_el0: _,
                     tpidrro_el0: _,
                     contextidr_el1: _,
                     _pad: _,
                     v: _,
                     fpsr: _,
                     fpcr: _,
                 }: ThreadCtx| {};
        field!(ThreadCtx, x, [u64; 31], 0, 248, 8);
        field!(ThreadCtx, pc, u64, 248, 8, 8);
        field!(ThreadCtx, pstate, u64, 256, 8, 8);
        field!(ThreadCtx, sp_el0, u64, 264, 8, 8);
        field!(ThreadCtx, tpidr_el0, u64, 272, 8, 8);
        field!(ThreadCtx, tpidrro_el0, u64, 280, 8, 8);
        field!(ThreadCtx, contextidr_el1, u64, 288, 8, 8);
        field!(ThreadCtx, _pad, u64, 296, 8, 8);
        field!(ThreadCtx, v, [u128; 32], 304, 512, 16);
        field!(ThreadCtx, fpsr, u64, 816, 8, 8);
        field!(ThreadCtx, fpcr, u64, 824, 8, 8);
    }

    #[test]
    fn affinity_alias_preserves_slot_layout() {
        // Offsets 0..128 are unchanged; retained_home (seqlock + RecordRef)
        // appends at 128..144, growing ZoneSlot by one 64-byte line.
        assert_eq!((size_of::<ZoneSlot>(), align_of::<ZoneSlot>()), (192, 64));
        field!(ZoneSlot, affinity_source, AtomicU64, 40, 8, 8);
        field!(ZoneSlot, affinity, AtomicU64, 64, 8, 8);
        field!(ZoneSlot, retained_home_seq, AtomicU32, 128, 4, 4);
        field!(ZoneSlot, retained_home_id, AtomicU32, 132, 4, 4);
        field!(ZoneSlot, retained_home_incarnation, AtomicU64, 136, 8, 8);
    }

    #[test]
    fn zone_record() {
        record::assert_zone_record_abi_layout();
    }

    #[test]
    fn process_alarm_word() {
        use process_alarm::{PROCESS_ALARM_WORD_LAYOUT_FACTS, ProcessAlarmWord};
        assert_eq!(
            (
                size_of::<ProcessAlarmWord>(),
                align_of::<ProcessAlarmWord>()
            ),
            (16, 8)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |ProcessAlarmWord { due: _, pending: _ }: ProcessAlarmWord| {};
        field!(ProcessAlarmWord, due, AtomicU64, 0, 8, 8);
        field!(ProcessAlarmWord, pending, AtomicU64, 8, 8, 8);
        assert_eq!(PROCESS_ALARM_WORD_LAYOUT_FACTS, [16, 8, 0, 8]);
        assert_eq!(
            ZoneTables::<ThreadCtx>::process_alarm_offset(),
            ZoneTables::<ThreadCtx>::carrier_capabilities_offset() + 32
        );
        assert_eq!(
            ZoneTables::<ParkedContextWords>::process_alarm_offset(),
            ZoneTables::<ParkedContextWords>::carrier_capabilities_offset() + 32
        );
    }

    #[test]
    fn carrier_capabilities_slot() {
        assert_eq!(
            (
                size_of::<CarrierCapabilitiesSlot>(),
                align_of::<CarrierCapabilitiesSlot>()
            ),
            (32, 8)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |CarrierCapabilitiesSlot {
                     state: _,
                     facts: _,
                     frequency: _,
                     policies: _,
                 }: CarrierCapabilitiesSlot| {};
        field!(CarrierCapabilitiesSlot, state, AtomicU32, 0, 4, 4);
        field!(CarrierCapabilitiesSlot, facts, AtomicU64, 8, 8, 8);
        field!(CarrierCapabilitiesSlot, frequency, AtomicU64, 16, 8, 8);
        field!(CarrierCapabilitiesSlot, policies, AtomicU64, 24, 8, 8);
        assert_eq!(
            CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS,
            [2, 32, 8, 0, 8, 16, 24]
        );
    }
}
