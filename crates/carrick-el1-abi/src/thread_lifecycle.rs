//! Born-in-zone thread lifecycle ABI (stage L2 of
//! `docs/superpowers/plans/2026-09-30-el1-thread-lifecycle.md`).
//!
//! This module only defines the shared records; the kernel, runtime and EL1
//! personality consume it in later stages.
//!
//! * [`ThreadLifecyclePage`]: one per process, kernel-only (EL1-RW, no EL0
//!   mapping). A gate word, the live-thread count, the shared pending-signal
//!   summary and a fixed pool of [`PoolEntry`] identities with a typed atomic
//!   state machine. Placement is per process, so it is allocated by the
//!   owner of the process's EL1 metadata, not at a fixed region offset.
//! * [`ThreadControlSlot`]: one per thread, reached from the zone record. The
//!   blocked mask, the `sigaltstack` record and the robust-list head.
//!
//! # State machine
//!
//! ```text
//! Vacant/Reaped/Revoked --stock--> Reserved --claim--> Claimed --record_born--> Born
//! Reserved --revoke--> Revoked          Born --publish--> Published
//! Born|Published --begin_exit--> ExitingBorn|ExitingPublished
//! ExitingBorn|ExitingPublished --commit--> ExitedInZone --reap--> Reaped
//! ExitingBorn --publish--> ExitingPublished (drop rolls back either exit state)
//! ```
//!
//! Every transition is a compare-and-swap of the whole state word, which
//! packs a 56-bit generation above the 8-bit state. `stock` bumps the
//! generation, so a stale [`EntryRef`] (ABA) fails every transition. Payload
//! fields are relaxed atomics published by the release CAS that follows their
//! store and observed after the acquire CAS that precedes their load.
//!
//! # Dekker pairs (memory ordering)
//!
//! Four store-then-load pairs need a total order, because acquire/release
//! alone permits both sides to miss each other's store:
//!
//! 1. Signal delivery vs `rt_sigprocmask`: the sender does
//!    `pending |= bit; read blocked`, the masker does
//!    `blocked = new; read pending`. With all four operations `SeqCst`,
//!    either the sender sees the new mask (so it is unblocked and the sender
//!    delivers) or the masker sees the pending bit (so it serves with work).
//!    Both cannot miss. The API is [`PendingSummary::post_then_read_blocked`]
//!    and [`ThreadControlSlot::store_blocked_then_read_pending`]: the store
//!    and the load are one method, so a caller cannot reorder or weaken them.
//! 2. Clone claim vs fork gate: the claimer CASes `Reserved -> Claimed` then
//!    reads the gate; a forker stores `ForkClosing` then scans for `Claimed`.
//!    All `SeqCst`. A claimer that sees a closed gate backs out inside
//!    [`ThreadLifecyclePage::claim`], so the forker only ever waits on a
//!    window that cannot block.
//! 3. Native signal vs host wait (#4350): the ring stores a member's
//!    `native_pending` then reads `host_waits`; the host adds its wait to
//!    `host_waits` then reads `native_pending`. All `SeqCst`. Either the ring
//!    sees the wait and rings the owner-wait doorbell, or the host's probe
//!    sees the signal. The API is
//!    [`NativePendingCustody::replace_from_locked_queue`] and
//!    [`ThreadControlSlot::enrol_host_wait`].
//! 4. Choosing a signal's thread vs that thread's mask (#4350): the queue
//!    stores the member's `native_given` then reads `blocked`; the member
//!    stores `blocked` then reads `native_given`. All `SeqCst`. Either the
//!    queue sees the new mask and chooses again, or the member sees that it
//!    was given a signal it blocks and hands it on. The API is
//!    [`NativePendingCustody::replace_given`],
//!    [`NativePendingCustody::blocked_after_publication`] and
//!    [`ThreadControlSlot::owes_signal_hand_on`].

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

/// Protocol revision, folded into the image ABI layout hash.
pub const THREAD_LIFECYCLE_PROTOCOL_VERSION: u64 = 27;

pub use carrick_core::lifecycle::{ClaimedEntry, ExitAdmission, Lifecycle, MemberControlCustody};
pub use carrick_core_abi::lifecycle::*;

/// Pool entries in the lifecycle page itself. A process whose live threads
/// outgrow them links [`ThreadLifecycleSegment`]s to the page (#2734), so
/// this is the first segment's size, never a limit on live threads.
pub const THREAD_POOL_ENTRIES: usize = 8;

/// Pool entries, and their thread controls, in one extension segment.
pub const THREAD_POOL_SEGMENT_ENTRIES: usize = 16;

/// Byte stride between lifecycle slots; each slot holds the 4 KiB lifecycle
/// page and, [`LIFECYCLE_CONTROLS_OFFSET`] above it, the thread controls.
pub const LIFECYCLE_SLOT_STRIDE: u64 = 0x4000;
/// Offset of a slot's thread control array from its lifecycle page.
pub const LIFECYCLE_CONTROLS_OFFSET: u64 = 0x1000;

/// Why a lifecycle service leaves its unchanged syscall to the host, or
/// (`CloneNoExecutor`) refuses it in ring.
#[repr(usize)]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum LifecycleDecline {
    ExitDisabled,
    ExitGate,
    ExitNoEntry,
    ExitEntryState,
    ExitPending,
    ExitNoCurrent,
    ExitNoMm,
    ExitHome,
    ExitClaim,
    ExitHostWork,
    ExitCancelled,
    ExitObjectOperation,
    ExitIdentity,
    ExitAdmission,
    ExitLast,
    ExitClearTidCopyout,
    ExitClearTidWake,
    ExitVenue,
    ExitScheduler,
    ExitDispatchHostWork,
    CloneDispatchHostWork,
    ClonePoolEmpty,
    ExitHostAdopted,
    /// Not a decline: a valid thread `clone` refused in ring with `EAGAIN`
    /// because the carrier has no executor for the thread
    /// ([`ThreadExecutors::RootOnly`], #3352).
    CloneNoExecutor,
}

impl LifecycleDecline {
    pub const COUNT: usize = Self::CloneNoExecutor as usize + 1;
    pub const ALL: [Self; Self::COUNT] = [
        Self::ExitDisabled,
        Self::ExitGate,
        Self::ExitNoEntry,
        Self::ExitEntryState,
        Self::ExitPending,
        Self::ExitNoCurrent,
        Self::ExitNoMm,
        Self::ExitHome,
        Self::ExitClaim,
        Self::ExitHostWork,
        Self::ExitCancelled,
        Self::ExitObjectOperation,
        Self::ExitIdentity,
        Self::ExitAdmission,
        Self::ExitLast,
        Self::ExitClearTidCopyout,
        Self::ExitClearTidWake,
        Self::ExitVenue,
        Self::ExitScheduler,
        Self::ExitDispatchHostWork,
        Self::CloneDispatchHostWork,
        Self::ClonePoolEmpty,
        Self::ExitHostAdopted,
        Self::CloneNoExecutor,
    ];
}

/// Bytes of one lifecycle page.
pub const THREAD_LIFECYCLE_PAGE_SIZE: usize = 4096;

/// The identity the kernel issues into an entry.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct EntryIdentity {
    /// Reserved namespace-independent tid.
    pub tid: u32,
    /// The visible (namespace) tid.
    pub visible_tid: u32,
    /// `ThreadKey` serial the child will carry.
    pub thread_serial: u64,
    /// Process incarnation this exact pool identity is born into.
    pub birth: carrick_core_abi::entry::BirthSerial,
    /// RLIMIT_NPROC credit held for the owning uid.
    pub uid_credit: u64,
}

/// Written by the claimant between claim and `Born`. Creds, blocked mask and
/// affinity bind at claim (director ruling 2), so the mask is captured here.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct BornRecord {
    /// Caller's `TaskKey` (task id word).
    pub caller_task: u64,
    /// Caller's `ThreadKey` serial.
    pub caller_serial: u64,
    pub clone_flags: u64,
    /// `clear_child_tid` address (0 = none).
    pub clear_child_tid: u64,
    /// Blocked mask captured at claim.
    pub blocked: BlockedMask,
}

/// Signal blocked mask (bit `n-1` is signal `n`).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(transparent)]
pub struct BlockedMask(pub u64);
/// Set of pending signals (bit `n-1` is signal `n`).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(transparent)]
pub struct PendingSignals(pub u64);

/// A realtime signal cannot use the coalescing in-zone standard-signal seam.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct RealtimeInZoneSignal;

/// Exact-thread standard signals completed by an in-zone host service.
///
/// Publication is admission: the fixed bitset cannot fill, and Linux standard
/// signals merge by signum.  The native checkpoint moves the bits into its
/// shared pending owner before the syscall return can reach EL0.
#[repr(transparent)]
#[derive(::core::fmt::Debug)]
struct InZoneStandardPending(AtomicU32);

impl InZoneStandardPending {
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    fn post(
        &self,
        signal: carrick_signal_core::policy::Signal,
    ) -> Result<(), RealtimeInZoneSignal> {
        if signal.is_realtime() {
            return Err(RealtimeInZoneSignal);
        }
        self.0
            .fetch_or(1_u32 << (signal.number() - 1), Ordering::Release);
        Ok(())
    }

    fn take(&self) -> carrick_signal_core::SignalSet {
        carrick_signal_core::SignalSet::from_bits(u64::from(self.0.swap(0, Ordering::AcqRel)))
    }

    fn is_empty(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }

    fn reset(&self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

/// A pool entry: state word plus payload.
#[repr(C, align(16))]
#[derive(::core::fmt::Debug)]
pub struct PoolEntry {
    state: AtomicEntry,
    tid: AtomicU32,
    visible_tid: AtomicU32,
    thread_serial: AtomicU64,
    uid_credit: AtomicU64,
    caller_task: AtomicU64,
    caller_serial: AtomicU64,
    clone_flags: AtomicU64,
    clear_child_tid: AtomicU64,
    blocked: AtomicU64,
    birth: carrick_core_abi::entry::AtomicBirthSerial,
}

impl PoolEntry {
    const fn new() -> Self {
        Self {
            state: AtomicEntry::new(pack(0, EntryState::Vacant)),
            tid: AtomicU32::new(0),
            visible_tid: AtomicU32::new(0),
            thread_serial: AtomicU64::new(0),
            uid_credit: AtomicU64::new(0),
            caller_task: AtomicU64::new(0),
            caller_serial: AtomicU64::new(0),
            clone_flags: AtomicU64::new(0),
            clear_child_tid: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            birth: carrick_core_abi::entry::AtomicBirthSerial::new(),
        }
    }

    /// Become [`Self::new`]'s vacant entry, each word stored at its own
    /// width. The vacant state word is the constructor's, never restated.
    fn reset_unpublished(&self) {
        let vacant = Self::new();
        self.state
            .store(vacant.state.load(Ordering::Relaxed), Ordering::Relaxed);
        self.tid.store(0, Ordering::Relaxed);
        self.visible_tid.store(0, Ordering::Relaxed);
        self.thread_serial.store(0, Ordering::Relaxed);
        self.uid_credit.store(0, Ordering::Relaxed);
        self.caller_task.store(0, Ordering::Relaxed);
        self.caller_serial.store(0, Ordering::Relaxed);
        self.clone_flags.store(0, Ordering::Relaxed);
        self.clear_child_tid.store(0, Ordering::Relaxed);
        self.blocked.store(0, Ordering::Relaxed);
        self.birth.clear(Ordering::Relaxed);
    }
}

/// The shared pending-signal summary of the process.
#[repr(transparent)]
#[derive(::core::fmt::Debug)]
pub struct PendingSummary(AtomicU64);

impl PendingSummary {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    /// Sender half of the Dekker pair: publish `bits`, then read the target's
    /// blocked mask. Returns the mask; a signal not in it must be delivered
    /// by the sender. Both operations are `SeqCst`.
    #[must_use]
    pub fn post_then_read_blocked(
        &self,
        bits: PendingSignals,
        target: &ThreadControlSlot,
    ) -> BlockedMask {
        self.0.fetch_or(bits.0, Ordering::SeqCst);
        BlockedMask(target.blocked.load(Ordering::SeqCst))
    }
    /// Publish the exact summary while the queue's owner holds its mutation lock.
    pub fn replace_from_locked_queue(&self, pending: PendingSignals) {
        self.0.store(pending.0, Ordering::SeqCst);
    }
    /// Consume `bits` (delivery). Monotone clear, `SeqCst`.
    pub fn clear(&self, bits: PendingSignals) {
        self.0.fetch_and(!bits.0, Ordering::SeqCst);
    }
    /// Observe the summary. Not the second half of a Dekker pair; use only
    /// where no mask store precedes it.
    pub fn load(&self) -> PendingSignals {
        PendingSignals(self.0.load(Ordering::SeqCst))
    }
}
impl Default for PendingSummary {
    fn default() -> Self {
        Self::new()
    }
}

/// Read-only pending state, derived from the independently locked queues.
/// A reader cannot acquire either queue's publication authority through this view.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
pub struct PendingRead<'a> {
    carrier: &'a PendingSummary,
    native: Option<&'a PendingSummary>,
}
impl PendingRead<'_> {
    pub fn load(&self) -> PendingSignals {
        PendingSignals(self.carrier.load().0 | self.native.map_or(0, |pending| pending.load().0))
    }
}
impl<'a> From<&'a PendingSummary> for PendingRead<'a> {
    fn from(carrier: &'a PendingSummary) -> Self {
        Self {
            carrier,
            native: None,
        }
    }
}

/// Native signal custody alone can publish the native queue's projection.
/// The retained exact incarnation excludes slot reset until this writer drops.
/// Admission is exclusive even across independently retained controls.
///
/// Moving the writer transfers custody; it cannot duplicate custody.
/// ```compile_fail,E0382
/// use carrick_el1_abi::thread_lifecycle::NativePendingCustody;
/// fn duplicate(writer: NativePendingCustody<'_>) {
///     let first = writer;
///     let second = writer;
///     drop((first, second));
/// }
/// ```
/// Nor can a writer be cloned.
/// ```compile_fail,E0599
/// use carrick_el1_abi::thread_lifecycle::NativePendingCustody;
/// fn duplicate(writer: NativePendingCustody<'_>) {
///     let second = writer.clone();
/// }
/// ```
/// State encoded in the low 2 bits of [`JobStopWord`] on [`ThreadControlSlot::job_stop`].
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(u8)]
pub enum JobStopState {
    Clear = 0,
    Wanted = 1,
    Owed = 2,
}

/// Published per-thread ring job-control participation word on [`ThreadControlSlot`].
/// Packs `{ epoch: u62 (bits 2..64), state: u2 (bits 0..2) }`. Written only under
/// the owning process's signal leaf through [`NativePendingCustody`]; read lock-free.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(transparent)]
pub struct JobStopWord(u64);

impl JobStopWord {
    pub const CLEAR: Self = Self(0);

    pub const fn wanted() -> Self {
        Self(JobStopState::Wanted as u64)
    }

    pub const fn owed(epoch: u64) -> Self {
        Self((epoch << 2) | (JobStopState::Owed as u64))
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn state(self) -> JobStopState {
        match self.0 & 0b11 {
            1 => JobStopState::Wanted,
            2 => JobStopState::Owed,
            _ => JobStopState::Clear,
        }
    }

    pub const fn epoch(self) -> u64 {
        self.0 >> 2
    }

    pub const fn wants_checkpoint(self) -> bool {
        matches!(self.state(), JobStopState::Wanted | JobStopState::Owed)
    }

    pub const fn is_owed(self) -> bool {
        matches!(self.state(), JobStopState::Owed)
    }

    pub const fn is_owed_epoch(self, epoch: u64) -> bool {
        self.is_owed() && self.epoch() == epoch
    }
}

pub struct NativePendingCustody<'a> {
    control: ::alloc::sync::Arc<MemberControlCustody<'a, ThreadControlSlot>>,
}
#[derive(::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub struct NativePendingAlreadyAdmitted;

impl<'a> NativePendingCustody<'a> {
    pub fn try_admit(
        control: ::alloc::sync::Arc<MemberControlCustody<'a, ThreadControlSlot>>,
    ) -> Result<Self, NativePendingAlreadyAdmitted> {
        control
            .control()
            .native_pending_writer
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| NativePendingAlreadyAdmitted)?;
        Ok(Self { control })
    }
    /// Publish the member's pending set, then report whether the host holds a
    /// wait of this thread. The ring owes that wait a doorbell when the store
    /// added a signal: the host reads the set itself, against its wait's mask.
    pub fn replace_from_locked_queue(&self, pending: PendingSignals) -> bool {
        let control = self.control.control();
        control.native_pending.replace_from_locked_queue(pending);
        control.host_waits.load(Ordering::SeqCst) != 0
    }
    /// Publish the process-directed signals the queue gave this member. The
    /// queue lock's holder is the only writer, so an unchanged word is skipped.
    pub fn replace_given(&self, given: PendingSignals) {
        let slot = &self.control.control().native_given;
        if slot.load().0 != given.0 {
            slot.replace_from_locked_queue(given);
        }
    }
    /// The queue's second half of its pair with this member's mask, read after
    /// [`Self::replace_given`].
    pub fn blocked_after_publication(&self) -> BlockedMask {
        self.control.control().blocked_after_pending_publication()
    }
    /// Publish this member's ring job-control participation word (`SeqCst`,
    /// ordered after `native_pending` when setting `Wanted`). Skip the store
    /// when clearing an already-zero word so no-stop paths pay no fence.
    pub fn replace_job_stop(&self, word: JobStopWord) {
        let slot = &self.control.control().job_stop;
        if word.raw() == 0 && slot.load(Ordering::Acquire) == 0 {
            return;
        }
        slot.store(word.raw(), Ordering::SeqCst);
    }
    pub fn blocked(&self) -> BlockedMask {
        self.control.control().blocked()
    }
    /// The scheduler record this member runs on now, if it has published one.
    pub fn zone_record(&self) -> Option<carrick_sched_core::RecordRef> {
        self.control.control().zone_record()
    }
    /// Whether the host holds a wait of this member.
    pub fn has_host_wait(&self) -> bool {
        self.control.control().host_waits.load(Ordering::SeqCst) != 0
    }
}
impl Drop for NativePendingCustody<'_> {
    fn drop(&mut self) {
        let control = self.control.control();
        if control.job_stop.load(Ordering::Acquire) != 0 {
            control
                .job_stop
                .store(JobStopWord::CLEAR.raw(), Ordering::SeqCst);
        }
        control
            .native_pending
            .replace_from_locked_queue(PendingSignals(0));
        control
            .native_given
            .replace_from_locked_queue(PendingSignals(0));
        control.native_pending_writer.store(0, Ordering::Release);
    }
}

/// Snapshot of a thread's `sigaltstack`. Size 0 is the disabled stack
/// (zeroed storage, and what `SS_DISABLE` stores): an enabled one is at least
/// `MINSIGSTKSZ` bytes.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct AltStack {
    pub sp: u64,
    pub size: u64,
    pub flags: u32,
}
impl AltStack {
    /// No alternate stack.
    pub const DISABLED: Self = Self {
        sp: 0,
        size: 0,
        flags: 0,
    };
    pub const fn is_disabled(&self) -> bool {
        self.size == 0
    }
}

/// The protocol states of the shared `ThreadControlSlot::clear_child_tid`
/// word (#685). EL1 and the host read and write the word only through
/// [`ClearChildTidState::encode`] and [`ClearChildTidState::decode`].
///
/// Encoding: `0` is [`Self::None`]; a user address `a` is
/// [`Self::Pending`]; `a | CLEARED_IN_ZONE` is [`Self::ClearedInZone`]: an
/// in-zone exit already cleared and woke `a`, then declined the rest of the
/// exit, so no lane may clear or wake it again.
///
/// The tag is bit 63. No address a guest thread can clear has it: user
/// addresses lie below [`Self::USER_ADDRESS_LIMIT`] (2^48 covers the
/// AArch64 48-bit TTBR0 range carrick configures and the x86_64 4-level
/// lower half, 2^47; the hosts' `UserVaCeiling`s are checked against it in
/// carrick-kernel). An address at or above the limit is not a user address:
/// Linux's exit-time clear of it faults and wakes nobody, and carrick has no
/// tagged-address ABI (`PR_SET_TAGGED_ADDR_CTRL`), so it is stored as
/// [`Self::None`].
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum ClearChildTidState {
    None,
    Pending(carrick_guest_arch::UserVa),
    ClearedInZone(carrick_guest_arch::UserVa),
}

// No user address can carry the `ClearedInZone` tag.
const _: () = assert!(
    ClearChildTidState::USER_ADDRESS_LIMIT <= ClearChildTidState::CLEARED_IN_ZONE
        && ClearChildTidState::USER_ADDRESS_LIMIT.is_power_of_two()
);

impl ClearChildTidState {
    /// Exclusive bound of any user address either guest ISA can name.
    pub const USER_ADDRESS_LIMIT: u64 = 1 << 48;
    const CLEARED_IN_ZONE: u64 = 1 << 63;

    /// The state `set_tid_address(address)` (or `CLONE_CHILD_CLEARTID`)
    /// leaves.
    pub const fn for_user_address(address: u64) -> Self {
        if address == 0 || address >= Self::USER_ADDRESS_LIMIT {
            Self::None
        } else {
            Self::Pending(carrick_guest_arch::UserVa::new(address))
        }
    }

    pub const fn encode(self) -> u64 {
        match self {
            Self::None => 0,
            Self::Pending(address) => address.raw(),
            Self::ClearedInZone(address) => address.raw() | Self::CLEARED_IN_ZONE,
        }
    }

    pub const fn decode(word: u64) -> Self {
        let address = word & !Self::CLEARED_IN_ZONE;
        if address == 0 || address >= Self::USER_ADDRESS_LIMIT {
            Self::None
        } else if word & Self::CLEARED_IN_ZONE != 0 {
            Self::ClearedInZone(carrick_guest_arch::UserVa::new(address))
        } else {
            Self::Pending(carrick_guest_arch::UserVa::new(address))
        }
    }

    /// The address an exit must still clear and wake.
    pub const fn pending(self) -> Option<carrick_guest_arch::UserVa> {
        match self {
            Self::Pending(address) => Some(address),
            Self::None | Self::ClearedInZone(_) => None,
        }
    }
}

/// Per-thread control state served at EL1. Single writer per field: the
/// owning thread writes `blocked` (`store_blocked_then_read_pending`) and the
/// altstack/robust record; other threads and the host only read (senders read
/// `blocked` through [`PendingSummary::post_then_read_blocked`]).
#[repr(C, align(64))]
#[derive(::core::fmt::Debug)]
pub struct ThreadControlSlot {
    /// Namespace-visible identity, published before this incarnation is runnable.
    visible_tid: AtomicU32,
    /// Waits the host holds for this thread that a native signal may end. The
    /// host's wait service is the only writer; the ring reads it.
    host_waits: AtomicU32,
    fault_address: AtomicU64,
    fault_code: AtomicU32,
    /// 0 = empty, signal number = awaiting owner, high bit = default verdict.
    fault_signal: AtomicU32,

    blocked: AtomicU64,
    /// A forwarded temporary wait mask is restored by the native checkpoint.
    forwarded_saved_mask: AtomicU64,
    forwarded_mask_armed: AtomicU32,
    /// Even = stable, odd = write in progress.
    alt_seq: AtomicU64,
    alt_sp: AtomicU64,
    alt_size: AtomicU64,
    alt_flags: AtomicU32,
    robust_len: AtomicU32,
    robust_head: AtomicU64,
    /// `clear_child_tid` (`CLONE_CHILD_CLEARTID`, `set_tid_address`); 0 = none.
    clear_child_tid: AtomicU64,
    /// The pool entry this thread was born into ([`EntryRef::pack`]); 0 for
    /// a thread that holds none (the leader).
    entry: AtomicU64,
    pending: PendingSummary,
    /// Owner-published exact zone record. Readers make one bounded attempt;
    /// an in-flight publication is absent, never a mixed incarnation.
    zone_seq: AtomicU64,
    zone_incarnation: AtomicU64,
    zone_id: AtomicU32,
    /// Exit request/receipt bits plus the core-owned exact member exit kind.
    /// The slot's `entry` is the generation key until exclusive reset.
    host_exit_requested: carrick_core::lifecycle::MemberControlAuthority,
    /// Host retirement's receipt, distinct from the birth identity below:
    /// task/birth first, thread last. A Closing owner only credits a
    /// complete receipt that acknowledges the identity it requested.
    retired_task: AtomicU64,
    retired_birth: carrick_core_abi::entry::AtomicBirthSerial,
    retired_thread: AtomicU64,
    /// The thread's exact birth identity, written once before the thread can
    /// run (task/birth first, thread last). Retirement never writes it.
    birth_task: AtomicU64,
    birth_serial: carrick_core_abi::entry::AtomicBirthSerial,
    birth_thread: AtomicU64,
    /// Signals whose current action (`SIG_IGN` or default-ignore) cannot
    /// interrupt a blocking wait on this thread.
    non_interrupting: AtomicU64,
    native_pending: PendingSummary,
    native_pending_writer: AtomicU32,
    in_zone_standard_pending: InZoneStandardPending,
    /// The exact thread's sole affinity authority, shared by ring and host.
    affinity: carrick_core::affinity::AffinityAuthority,
    // Allocation aliases survive reset; the carrier pins both mappings before
    // publishing this control to EL1. Never dereference the other venue's VA.
    affinity_host_alias: AtomicU64,
    affinity_guest_alias: AtomicU64,
    release_waiter: carrick_core::lifecycle::MemberReleaseWaiter,
    /// Per-thread real, effective, saved, and filesystem uid/gid tuple,
    /// dumpable mode, and effective capability flags published via a lock-free
    /// seqlock in the padding before `service` (`272..320`).
    credentials: PublishedCredentials,
    /// Exact native service custody survives execution-slot reuse.
    pub service: carrick_core_abi::service::ServiceCell,
    /// Published ring job-control participation word (`JobStopWord`). Placed
    /// after `service` (offset 448) so `272..320` remains free for #4274's
    /// `PublishedCredentials` while `LifecycleSlot` stays within `0x4000`.
    job_stop: AtomicU64,
    /// The process-directed signals the ring's queue gave this thread to take
    /// (#4350), a subset of `native_pending`.
    native_given: PendingSummary,
}

/// Seqlock snapshot of a thread's credentials, dumpable attribute, and
/// relevant effective capability flags (`0` = unpublished, odd = write in
/// progress, even > `0` = stable).
///
/// Several writers publish one slot: the host credential authority of the
/// thread's task (setres*id, capset, `PR_SET_DUMPABLE`, user-namespace
/// unshare) and the EL1 graph owner. The sequence word is therefore also the
/// writers' lock, and the only publication API takes the snapshot as a
/// closure that runs inside the claimed write section:
///
/// | state | owner | transition |
/// |---|---|---|
/// | even (`0` or stable) | nobody | a writer CASes it to the next odd value |
/// | odd | exactly one writer | the writer reads its snapshot, stores it, then stores the next even value (or `0` to clear) |
///
/// Readers are lock-free and never block a writer: an odd or changed
/// sequence is `Busy`. Because sections are mutually exclusive, no reader can
/// accept a mix of two publications; because each snapshot is read only after
/// the previous section ended, a later publication can never carry an older
/// snapshot than an earlier one, so the last publication reflects every change
/// that completed before it began.
#[repr(C)]
#[derive(::core::fmt::Debug)]
pub struct PublishedCredentials {
    seq: AtomicU64,
    ruid: AtomicU32,
    euid: AtomicU32,
    suid: AtomicU32,
    fsuid: AtomicU32,
    rgid: AtomicU32,
    egid: AtomicU32,
    sgid: AtomicU32,
    fsgid: AtomicU32,
    dumpable: AtomicU32,
    cap_flags: AtomicU32,
}

impl PublishedCredentials {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            ruid: AtomicU32::new(0),
            euid: AtomicU32::new(0),
            suid: AtomicU32::new(0),
            fsuid: AtomicU32::new(0),
            rgid: AtomicU32::new(0),
            egid: AtomicU32::new(0),
            sgid: AtomicU32::new(0),
            fsgid: AtomicU32::new(0),
            dumpable: AtomicU32::new(0),
            cap_flags: AtomicU32::new(0),
        }
    }

    /// Claim the write section: move the sequence from even to the next odd
    /// value. Another writer's section is a short, non-blocking run of stores,
    /// so contention waits for it to end rather than refusing.
    fn claim_write<W: carrick_sched_core::ShortLockWait>(&self, wait: &W) -> u64 {
        let mut attempt = 0u32;
        loop {
            let seq = self.seq.load(Ordering::Relaxed);
            if seq & 1 == 0
                && self
                    .seq
                    .compare_exchange_weak(seq, seq | 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                // Order the odd sequence before every field store a reader
                // could observe.
                fence(Ordering::Release);
                return seq | 1;
            }
            wait.wait_short(attempt);
            attempt = attempt.wrapping_add(1);
        }
    }

    /// Publish one snapshot. `snapshot` runs inside this slot's exclusive
    /// write section, after every earlier section ended: a writer reads its
    /// source of truth there, so it can neither interleave with nor overwrite
    /// a newer publication. `snapshot` must not block.
    pub fn publish_with<W: carrick_sched_core::ShortLockWait>(
        &self,
        wait: &W,
        snapshot: impl FnOnce() -> carrick_sched_core::ZoneCredentials,
    ) {
        let odd = self.claim_write(wait);
        let creds = snapshot();
        self.ruid.store(creds.ruid, Ordering::Relaxed);
        self.euid.store(creds.euid, Ordering::Relaxed);
        self.suid.store(creds.suid, Ordering::Relaxed);
        self.fsuid.store(creds.fsuid, Ordering::Relaxed);
        self.rgid.store(creds.rgid, Ordering::Relaxed);
        self.egid.store(creds.egid, Ordering::Relaxed);
        self.sgid.store(creds.sgid, Ordering::Relaxed);
        self.fsgid.store(creds.fsgid, Ordering::Relaxed);
        self.dumpable.store(creds.dumpable, Ordering::Relaxed);
        self.cap_flags.store(creds.cap_flags, Ordering::Relaxed);
        let next_even = odd.wrapping_add(1);
        self.seq.store(
            if next_even == 0 { 2 } else { next_even },
            Ordering::Release,
        );
    }

    pub fn try_read(
        &self,
    ) -> Result<Option<carrick_sched_core::ZoneCredentials>, carrick_sched_core::ParkedSnapshotBusy>
    {
        let seq1 = self.seq.load(Ordering::Acquire);
        if seq1 == 0 {
            return Ok(None);
        }
        if seq1 & 1 != 0 {
            return Err(carrick_sched_core::ParkedSnapshotBusy);
        }
        let creds = carrick_sched_core::ZoneCredentials {
            ruid: self.ruid.load(Ordering::Relaxed),
            euid: self.euid.load(Ordering::Relaxed),
            suid: self.suid.load(Ordering::Relaxed),
            fsuid: self.fsuid.load(Ordering::Relaxed),
            rgid: self.rgid.load(Ordering::Relaxed),
            egid: self.egid.load(Ordering::Relaxed),
            sgid: self.sgid.load(Ordering::Relaxed),
            fsgid: self.fsgid.load(Ordering::Relaxed),
            dumpable: self.dumpable.load(Ordering::Relaxed),
            cap_flags: self.cap_flags.load(Ordering::Relaxed),
        };
        fence(Ordering::Acquire);
        let seq2 = self.seq.load(Ordering::Relaxed);
        if seq1 != seq2 {
            return Err(carrick_sched_core::ParkedSnapshotBusy);
        }
        Ok(Some(creds))
    }

    /// Withdraw the publication. Clearing takes the write section too, so it
    /// can neither be overwritten by an in-flight writer's release nor let a
    /// second writer start beside one.
    pub fn clear(&self) {
        self.claim_write(&carrick_sched_core::ShortLockSpin);
        self.seq.store(0, Ordering::Release);
    }
}

impl Default for PublishedCredentials {
    fn default() -> Self {
        Self::new()
    }
}

/// Quiescent initialization was attempted on a live execution authority.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct AffinitySeedRefused;

impl ThreadControlSlot {
    /// The stopped execution owner publishes once; migration retains this exact
    /// member allocation. No asynchronous sender can overwrite this payload.
    pub fn publish_synchronous_fault(
        &self,
        signal: carrick_signal_core::policy::Signal,
        code: i32,
        address: u64,
    ) {
        self.fault_address.store(address, Ordering::Relaxed);
        self.fault_code.store(code as u32, Ordering::Relaxed);
        self.fault_signal
            .store(signal.number() as u32, Ordering::Release);
    }
    pub fn synchronous_fault(
        &self,
    ) -> Option<(carrick_signal_core::policy::Signal, i32, u64, bool)> {
        let word = self.fault_signal.load(Ordering::Acquire);
        let signal = carrick_signal_core::policy::Signal::from_number((word & 0x7fff_ffff) as i32)?;
        Some((
            signal,
            self.fault_code.load(Ordering::Relaxed) as i32,
            self.fault_address.load(Ordering::Relaxed),
            word >> 31 != 0,
        ))
    }
    /// Publish a terminal verdict after native action selection, or preserve
    /// signal termination when the native venue/admission is unavailable. The
    /// stopped host consumes this verdict and clears the exact-thread payload.
    pub fn synchronous_fault_default(&self) {
        self.fault_signal.fetch_or(1 << 31, Ordering::Release);
    }
    pub fn clear_synchronous_fault(&self) {
        self.fault_signal.store(0, Ordering::Release);
    }

    pub fn affinity(&self) -> carrick_core::affinity::CpuAffinity {
        carrick_core::affinity::CpuAffinity::from_words(&[self.affinity.load()])
    }
    /// Seed exclusively retained pre-birth storage; live writes must use
    /// change_affinity so residency notification cannot be omitted.
    pub fn set_affinity(
        &self,
        mask: carrick_core::affinity::CpuAffinity,
    ) -> Result<(), AffinitySeedRefused> {
        self.affinity
            .initialize_quiescent(mask.words()[0])
            .then_some(())
            .ok_or(AffinitySeedRefused)
    }
    pub fn change_affinity(
        &self,
        mask: carrick_core::affinity::CpuAffinity,
        notifier: &mut impl carrick_core::affinity::AffinityNotifier,
    ) {
        self.affinity.change(mask.words()[0], notifier);
    }
    pub fn affinity_authority(&self) -> &carrick_core::affinity::AffinityAuthority {
        &self.affinity
    }
    pub fn initialize_affinity(&self, mask: carrick_core::affinity::CpuAffinity) {
        self.affinity.initialize(mask.words()[0]);
    }
    /// The carrier has mapped this host control allocation into EL1.
    /// # Safety
    /// `guest_control` must alias this retained control for the complete
    /// lifetime of every scheduler source published from it.
    pub unsafe fn publish_affinity_aliases(&self, guest_control: carrick_guest_arch::GuestVa) {
        let host = core::ptr::from_ref(&self.affinity).expose_provenance() as u64;
        let guest = guest_control.raw() + core::mem::offset_of!(Self, affinity) as u64;
        self.affinity_host_alias.store(host, Ordering::Relaxed);
        self.affinity_guest_alias.store(guest, Ordering::Release);
    }
    pub fn affinity_source(&self) -> carrick_sched_core::affinity_source::AffinitySource {
        let guest = self.affinity_guest_alias.load(Ordering::Acquire);
        let host = self.affinity_host_alias.load(Ordering::Relaxed);
        #[cfg(not(target_os = "none"))]
        let host = if host == 0 {
            core::ptr::from_ref(&self.affinity).expose_provenance() as u64
        } else {
            host
        };
        // SAFETY: every scheduler publication retains this exact control's
        // allocation until its record/slot is retired. The host-only form
        // cannot be offered to guest scheduling before mapping publication.
        unsafe { carrick_sched_core::affinity_source::AffinitySource::from_aliases(host, guest) }
    }

    pub fn recorded_exit_kind(
        &self,
        entry: Option<EntryRef>,
    ) -> carrick_core::lifecycle::MemberExitKind {
        carrick_core::lifecycle::recorded_member_exit_kind(self, entry)
    }

    pub const fn new() -> Self {
        Self {
            affinity: carrick_core::affinity::AffinityAuthority::new(),
            affinity_host_alias: AtomicU64::new(0),
            affinity_guest_alias: AtomicU64::new(0),
            release_waiter: carrick_core::lifecycle::MemberReleaseWaiter::new(),
            credentials: PublishedCredentials::new(),
            visible_tid: AtomicU32::new(0),
            host_waits: AtomicU32::new(0),
            fault_address: AtomicU64::new(0),
            fault_code: AtomicU32::new(0),
            fault_signal: AtomicU32::new(0),

            blocked: AtomicU64::new(0),
            forwarded_saved_mask: AtomicU64::new(0),
            forwarded_mask_armed: AtomicU32::new(0),
            alt_seq: AtomicU64::new(0),
            alt_sp: AtomicU64::new(0),
            alt_size: AtomicU64::new(0),
            alt_flags: AtomicU32::new(0),
            robust_len: AtomicU32::new(0),
            robust_head: AtomicU64::new(0),
            clear_child_tid: AtomicU64::new(0),
            entry: AtomicU64::new(0),
            pending: PendingSummary::new(),
            zone_seq: AtomicU64::new(0),
            zone_incarnation: AtomicU64::new(0),
            zone_id: AtomicU32::new(0),
            host_exit_requested: carrick_core::lifecycle::MemberControlAuthority::new(),
            retired_task: AtomicU64::new(0),
            retired_birth: carrick_core_abi::entry::AtomicBirthSerial::new(),
            retired_thread: AtomicU64::new(0),
            birth_task: AtomicU64::new(0),
            birth_serial: carrick_core_abi::entry::AtomicBirthSerial::new(),
            birth_thread: AtomicU64::new(0),
            non_interrupting: AtomicU64::new(0),
            native_pending: PendingSummary::new(),
            native_pending_writer: AtomicU32::new(0),
            in_zone_standard_pending: InZoneStandardPending::new(),
            service: carrick_core_abi::service::ServiceCell::new(),
            job_stop: AtomicU64::new(JobStopWord::CLEAR.raw()),
            native_given: PendingSummary::new(),
        }
    }

    /// Initialise the slot of a thread about to be born into `entry`, before
    /// it is visible (nothing else reads the slot of a thread not yet Born):
    /// the mask captured at claim, no alternate stack and no robust list
    /// (`clone(2)` with `CLONE_VM` clears both), its `clear_child_tid`.
    pub fn reset_for_birth(
        &self,
        blocked: BlockedMask,
        clear_child_tid: u64,
        entry: EntryRef,
    ) -> Result<(), TransitionError> {
        self.reset(blocked, clear_child_tid, Some(entry))
    }

    /// Initialise an exclusively retained host-born slot before publication.
    pub fn reset_for_host_birth(&self, blocked: BlockedMask) -> Result<(), TransitionError> {
        self.reset(blocked, 0, None)
    }
    /// Exclude graph retains while a returned lifecycle record is scrubbed.
    pub fn reserve_reset_for_reclaim(
        &self,
    ) -> Result<carrick_core::lifecycle::MemberReset<'_>, TransitionError> {
        self.host_exit_requested.reserve_reset()
    }
    #[cfg(feature = "host-test")]
    pub fn reserve_reset_for_test(
        &self,
    ) -> Result<carrick_core::lifecycle::MemberReset<'_>, TransitionError> {
        self.host_exit_requested.reserve_reset()
    }
    pub fn graph_referenced(&self) -> bool {
        self.host_exit_requested.custody().referenced()
    }
    pub fn native_signal_owner(&self) -> bool {
        self.host_exit_requested.custody().native_signal_owner()
    }
    pub fn graph_unregister_receipt(&self) -> bool {
        self.host_exit_requested.custody().unregister_receipt()
    }

    /// The host enrolled a wait of this thread. The caller reads the thread's
    /// native pending signals after this, once: a signal posted before it
    /// could not see the wait.
    pub fn enrol_host_wait(&self) {
        self.host_waits.fetch_add(1, Ordering::SeqCst);
    }

    /// The wait [`enrol_host_wait`](Self::enrol_host_wait) added is over.
    pub fn leave_host_wait(&self) {
        let left = self
            .host_waits
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |waits| {
                waits.checked_sub(1)
            });
        debug_assert!(left.is_ok(), "a host wait left a slot it never joined");
    }

    /// Publish once for this exclusively reserved slot incarnation. Repeated
    /// publication of the same identity is harmless; replacement is rejected.
    pub fn publish_visible_tid(&self, tid: u32) -> bool {
        tid != 0
            && self
                .visible_tid
                .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                .map_or_else(|current| current == tid, |_| true)
    }

    /// Retire this predecessor incarnation after a committed exec. Its
    /// shared owner cannot authenticate the replacement control slot.
    pub fn retire_identity(&self) {
        self.credentials.clear();
        self.visible_tid.store(0, Ordering::Release);
    }

    /// Publish this thread's credential projection. `snapshot` reads the
    /// writer's source of truth inside the slot's exclusive write section
    /// (see [`PublishedCredentials`]); callers hold the lock that orders their
    /// own source mutations (the host task's credential authority, or the EL1
    /// `graph.lock()`), so each snapshot is one state of that graph.
    pub fn publish_credentials(
        &self,
        snapshot: impl FnOnce() -> carrick_sched_core::ZoneCredentials,
    ) {
        self.credentials
            .publish_with(&carrick_sched_core::ShortLockSpin, snapshot);
    }

    /// Read this thread's published credentials without blocking. Returns
    /// `Err(ParkedSnapshotBusy)` when a concurrent update is in flight.
    pub fn credentials(
        &self,
    ) -> Result<Option<carrick_sched_core::ZoneCredentials>, carrick_sched_core::ParkedSnapshotBusy>
    {
        self.credentials.try_read()
    }

    /// Promote the sole surviving exec caller to its thread-group leader's
    /// visible tid. Exact predecessor comparison prevents a stale drain from
    /// renaming a replacement member.
    pub fn promote_exec_identity(&self, predecessor: u32, leader: u32) -> bool {
        predecessor != 0
            && leader != 0
            && self
                .visible_tid
                .compare_exchange(predecessor, leader, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    /// Publish the leader identity after the exec owner validated this exact
    /// predecessor under the closed thread-group transaction.
    ///
    /// # Safety
    ///
    /// The caller must own the sole surviving member, must have observed a
    /// nonzero predecessor identity for this slot, and must keep thread births
    /// and retirement closed until the successor publication completes.
    pub unsafe fn promote_exec_identity_owned(&self, leader: u32) {
        self.visible_tid.store(leader, Ordering::Release);
    }

    pub fn visible_tid(&self) -> Option<u32> {
        let tid = self.visible_tid.load(Ordering::Acquire);
        (tid != 0).then_some(tid)
    }

    pub fn pending(&self) -> PendingRead<'_> {
        PendingRead {
            carrier: &self.pending,
            native: Some(&self.native_pending),
        }
    }

    /// Carrier queue mutation never grants access to the native projection.
    pub fn carrier_pending(&self) -> &PendingSummary {
        &self.pending
    }

    /// Admit one standard signal owed by an in-zone host completion.
    pub fn post_in_zone_standard_signal(
        &self,
        signal: carrick_signal_core::policy::Signal,
    ) -> Result<(), RealtimeInZoneSignal> {
        self.in_zone_standard_pending.post(signal)
    }

    /// Whether the native return checkpoint must import an in-zone signal.
    pub fn has_in_zone_standard_signal(&self) -> bool {
        !self.in_zone_standard_pending.is_empty()
    }

    /// Move all admitted standard signals to the native pending owner.
    pub fn take_in_zone_standard_signals(&self) -> carrick_signal_core::SignalSet {
        self.in_zone_standard_pending.take()
    }

    fn reset(
        &self,
        blocked: BlockedMask,
        clear_child_tid: u64,
        entry: Option<EntryRef>,
    ) -> Result<(), TransitionError> {
        let _reset = self.host_exit_requested.reserve_reset()?;
        self.service
            .reset_unpublished()
            .map_err(|_| TransitionError::GateClosed(GateState::Closed))?;
        if entry.is_none() {
            self.visible_tid.store(0, Ordering::Relaxed);
        }
        self.credentials.clear();
        self.fault_signal.store(0, Ordering::Relaxed);
        self.zone_id.store(0, Ordering::Relaxed);
        self.host_waits.store(0, Ordering::Relaxed);
        self.retired_thread.store(0, Ordering::Relaxed);
        self.retired_task.store(0, Ordering::Relaxed);
        self.retired_birth.clear(Ordering::Relaxed);
        self.zone_incarnation.store(0, Ordering::Relaxed);
        self.zone_seq.store(0, Ordering::Relaxed);
        self.affinity.reset_exclusive();
        self.pending.clear(PendingSignals(u64::MAX));
        self.blocked.store(blocked.0, Ordering::Relaxed);
        self.birth_thread.store(0, Ordering::Relaxed);
        self.birth_task.store(0, Ordering::Relaxed);
        self.birth_serial.clear(Ordering::Relaxed);
        self.non_interrupting.store(0, Ordering::Relaxed);
        self.job_stop
            .store(JobStopWord::CLEAR.raw(), Ordering::Relaxed);
        self.in_zone_standard_pending.reset();
        self.forwarded_saved_mask.store(0, Ordering::Relaxed);
        self.forwarded_mask_armed.store(0, Ordering::Relaxed);
        // Keep the sequence even: a stale odd value would wedge readers.
        let seq = self.alt_seq.load(Ordering::Relaxed);
        self.alt_seq
            .store(seq.wrapping_add(seq & 1), Ordering::Relaxed);
        self.alt_sp.store(0, Ordering::Relaxed);
        self.alt_size.store(0, Ordering::Relaxed);
        self.alt_flags.store(0, Ordering::Relaxed);
        self.robust_head.store(0, Ordering::Relaxed);
        self.robust_len.store(0, Ordering::Relaxed);
        self.clear_child_tid.store(
            ClearChildTidState::for_user_address(clear_child_tid).encode(),
            Ordering::Relaxed,
        );
        self.entry
            .store(entry.map_or(0, EntryRef::pack), Ordering::Release);
        Ok(())
    }

    /// The pool entry the thread holds, if any.
    pub fn entry(&self) -> Option<EntryRef> {
        EntryRef::unpack(self.entry.load(Ordering::Acquire))
    }

    /// The executing thread owns publication; host reset is exclusive before
    /// birth. This is a reference, not record custody: reuse is authenticated
    /// against the zone's live incarnation and exact thread identity.
    pub fn bind_zone_record(&self, record: carrick_sched_core::RecordRef) {
        if self.zone_record() == Some(record) {
            return;
        }
        self.zone_seq.fetch_add(1, Ordering::SeqCst);
        self.zone_incarnation
            .store(record.incarnation, Ordering::SeqCst);
        self.zone_id.store(record.id.raw(), Ordering::SeqCst);
        self.zone_seq.fetch_add(1, Ordering::SeqCst);
    }

    /// Hold the `zone_record` seqlock in its odd (in-flight write) state for
    /// the duration of `f`, then finish the seqlock increment back to even.
    /// Used by host witnesses that deterministically force the mid-`bind_zone_record`
    /// odd-seqlock window (#3380).
    #[cfg(feature = "host-test")]
    pub fn with_zone_record_seqlock_odd_for_test<R>(&self, f: impl FnOnce() -> R) -> R {
        struct OddGuard<'a>(&'a ThreadControlSlot);
        impl Drop for OddGuard<'_> {
            fn drop(&mut self) {
                self.0.zone_seq.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.zone_seq.fetch_add(1, Ordering::SeqCst);
        let _guard = OddGuard(self);
        f()
    }

    /// O(1), with no retry or population scan. A concurrent publication gives
    /// no projection; the kernel must still validate the returned reference.
    pub fn zone_record(&self) -> Option<carrick_sched_core::RecordRef> {
        let before = self.zone_seq.load(Ordering::SeqCst);
        if before & 1 != 0 {
            return None;
        }
        let id = self.zone_id.load(Ordering::SeqCst);
        let incarnation = self.zone_incarnation.load(Ordering::SeqCst);
        let after = self.zone_seq.load(Ordering::SeqCst);
        (before == after && incarnation != 0).then_some(carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(id)?,
            incarnation,
        })
    }

    /// The protocol state of the `clear_child_tid` word.
    pub fn clear_child_tid_state(&self) -> ClearChildTidState {
        ClearChildTidState::decode(self.clear_child_tid.load(Ordering::Acquire))
    }

    /// The thread's pending `clear_child_tid` address (0 = none, including
    /// a word an in-zone exit already cleared and woke).
    pub fn clear_child_tid(&self) -> u64 {
        self.clear_child_tid_state()
            .pending()
            .map_or(0, carrick_guest_arch::UserVa::raw)
    }

    /// Owner-written `clear_child_tid` (`set_tid_address(2)`).
    pub fn set_clear_child_tid(&self, address: u64) {
        self.clear_child_tid.store(
            ClearChildTidState::for_user_address(address).encode(),
            Ordering::Release,
        );
    }

    /// An in-zone exit cleared `address` and woke its joiner, then declined
    /// the rest of the exit to the host (#685): move the word from
    /// `Pending(address)` to `ClearedInZone(address)`, so neither a
    /// re-served exit nor the host lane clears and wakes it a second time.
    /// Only the owner writes this word while it runs, so a failed exchange
    /// means a newer `set_tid_address` replaced it: that address is still
    /// pending.
    pub fn mark_child_tid_cleared_in_zone(&self, address: u64) {
        let ClearChildTidState::Pending(pending) = ClearChildTidState::for_user_address(address)
        else {
            return;
        };
        let _ = self.clear_child_tid.compare_exchange(
            ClearChildTidState::Pending(pending).encode(),
            ClearChildTidState::ClearedInZone(pending).encode(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Whether an in-zone exit already cleared and woke `address`.
    pub fn child_tid_cleared_in_zone_at(&self, address: u64) -> bool {
        matches!(
            self.clear_child_tid_state(),
            ClearChildTidState::ClearedInZone(cleared) if cleared.raw() == address
        )
    }

    /// Masker half of the Dekker pair: install `new`, then read the shared
    /// pending summary. Returns `(old mask, pending)`. If any pending bit is
    /// not in `new`, the caller must serve with work. `SeqCst` on both.
    #[must_use]
    pub fn store_blocked_then_read_pending<'a>(
        &self,
        new: BlockedMask,
        pending: impl Into<PendingRead<'a>>,
    ) -> (BlockedMask, PendingSignals) {
        let old = self.blocked.swap(new.0, Ordering::SeqCst);
        (BlockedMask(old), pending.into().load())
    }

    /// Plain read of the mask (no ordering pair): the owner's own view, or
    /// diagnostics.
    pub fn blocked(&self) -> BlockedMask {
        BlockedMask(self.blocked.load(Ordering::Relaxed))
    }

    /// Recipient selection after process-pending publication: the sender's
    /// second half of the mask/pending ordering pair.
    pub fn blocked_after_pending_publication(&self) -> BlockedMask {
        BlockedMask(self.blocked.load(Ordering::SeqCst))
    }

    /// Seed the mask before the thread is visible, or restore a saved one at
    /// a checkpoint. `SeqCst`: the owner reads
    /// [`Self::owes_signal_hand_on`] after it.
    pub fn init_blocked(&self, mask: BlockedMask) {
        self.blocked.store(mask.0, Ordering::SeqCst);
    }

    /// Signals whose current sighand disposition cannot interrupt a blocking wait.
    pub fn non_interrupting(&self) -> BlockedMask {
        BlockedMask(self.non_interrupting.load(Ordering::Acquire))
    }

    /// Publish the sighand's current non-interrupting signal mask on this slot.
    pub fn set_non_interrupting(&self, mask: BlockedMask) {
        self.non_interrupting.store(mask.0, Ordering::Release);
    }

    /// The owning host continuation enters a temporary-mask wait. Publish
    /// the persistent mask before the temporary mask becomes visible to EL1.
    pub fn arm_forwarded_wait_mask(&self, temporary: BlockedMask, original: BlockedMask) {
        self.forwarded_saved_mask
            .store(original.0, Ordering::Relaxed);
        self.forwarded_mask_armed.store(1, Ordering::Release);
        let _ = self.store_blocked_then_read_pending(temporary, &self.pending);
    }

    pub fn forwarded_wait_mask_armed(&self) -> bool {
        self.forwarded_mask_armed.load(Ordering::Acquire) != 0
    }

    /// Read the saved mask without consuming it, so a `JobStopPark` keeps the
    /// temporary wait mask installed across stop and continue (#4261 P0-1).
    pub fn peek_forwarded_wait_mask(&self) -> Option<BlockedMask> {
        (self.forwarded_mask_armed.load(Ordering::Acquire) != 0)
            .then(|| BlockedMask(self.forwarded_saved_mask.load(Ordering::Acquire)))
    }

    /// The native signal owner consumes the saved mask once, in the same
    /// selection path as an in-ring sigsuspend mask.
    pub fn take_forwarded_wait_mask(&self) -> Option<BlockedMask> {
        (self.forwarded_mask_armed.swap(0, Ordering::AcqRel) != 0)
            .then(|| BlockedMask(self.forwarded_saved_mask.load(Ordering::Acquire)))
    }

    /// Seqlock write. Only the owning thread may call this; concurrent
    /// writers would corrupt the sequence.
    pub fn write_altstack(&self, value: AltStack) {
        let seq = self.alt_seq.load(Ordering::Relaxed);
        debug_assert!(seq & 1 == 0, "single writer: sequence must be even");
        self.alt_seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.alt_sp.store(value.sp, Ordering::Relaxed);
        self.alt_size.store(value.size, Ordering::Relaxed);
        self.alt_flags.store(value.flags, Ordering::Relaxed);
        self.alt_seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// Seqlock read: retries while a write is in flight or tore the read.
    pub fn read_altstack(&self) -> AltStack {
        loop {
            let before = self.alt_seq.load(Ordering::Acquire);
            if before & 1 == 1 {
                core::hint::spin_loop();
                continue;
            }
            let value = AltStack {
                sp: self.alt_sp.load(Ordering::Relaxed),
                size: self.alt_size.load(Ordering::Relaxed),
                flags: self.alt_flags.load(Ordering::Relaxed),
            };
            fence(Ordering::Acquire);
            if self.alt_seq.load(Ordering::Relaxed) == before {
                return value;
            }
            core::hint::spin_loop();
        }
    }

    /// Owner-written robust list registration `(head, len)`.
    pub fn set_robust_list(&self, head: u64, len: u32) {
        self.robust_head.store(head, Ordering::Relaxed);
        self.robust_len.store(len, Ordering::Release);
    }
    /// `(head, len)`; read by the owner or by the exit walker after the
    /// owner has stopped.
    pub fn robust_list(&self) -> (u64, u32) {
        let len = self.robust_len.load(Ordering::Acquire);
        (self.robust_head.load(Ordering::Relaxed), len)
    }

    /// Record the exact birth identity of the host thread this slot serves:
    /// tid, owning process incarnation and thread serial. The host publishes
    /// it when it allocates the slot, before the thread can run, so every
    /// entry-less member owes a receipt for this identity.
    pub fn publish_host_birth_identity(
        &self,
        identity: carrick_core::terminal::ThreadBirthIdentity,
    ) {
        self.birth_task
            .store(identity.task().raw(), Ordering::Relaxed);
        self.birth_serial.store(identity.birth(), Ordering::Relaxed);
        self.birth_thread
            .store(identity.thread().raw(), Ordering::Release);
    }

    /// A closing group has requested this exact member's terminal exit: its
    /// published host-exit request or, for an unregistered host birth, the
    /// page's cancellation of that birth.
    pub fn terminal_requested(&self, page: &ThreadLifecyclePage) -> bool {
        self.host_exit_requested()
            || self
                .host_birth_identity()
                .is_some_and(|birth| page.host_birth_requested(birth))
    }

    pub fn host_birth_identity(&self) -> Option<carrick_core::terminal::ThreadBirthIdentity> {
        let thread = self.birth_thread.load(Ordering::Acquire);
        carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::entry::EntryTaskKey::from_raw(
                self.birth_task.load(Ordering::Relaxed),
            ),
            self.birth_serial.load(Ordering::Relaxed)?,
            carrick_core_abi::entry::EntryThreadGeneration::from_raw(thread),
        )
    }

    /// Publish only after the host has retired the exact kernel thread and
    /// withdrawn its runtime membership. The control lease stays pinned.
    pub fn publish_host_retirement(
        &self,
        receipt: carrick_core::terminal::HostThreadRetirementReceipt,
    ) {
        let retired = receipt.retired();
        self.retired_task
            .store(retired.task().raw(), Ordering::Relaxed);
        self.retired_birth.store(retired.birth(), Ordering::Relaxed);
        self.retired_thread
            .store(retired.thread().raw(), Ordering::Release);
        self.host_exit_requested.publish_host_receipt();
    }

    pub fn host_retirement(&self) -> Option<carrick_core::terminal::HostThreadRetirementReceipt> {
        if !self.host_exit_requested.custody().host_receipt_published() {
            return None;
        }
        let thread = self.retired_thread.load(Ordering::Acquire);
        carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::entry::EntryTaskKey::from_raw(
                self.retired_task.load(Ordering::Relaxed),
            ),
            self.retired_birth.load(Ordering::Relaxed)?,
            carrick_core_abi::entry::EntryThreadGeneration::from_raw(thread),
        )
        .map(carrick_core::terminal::ThreadBirthIdentity::retirement)
    }

    /// The ring routed a declined raw exit to this exact host-owned slot.
    pub fn request_host_exit(&self) {
        self.host_exit_requested.request_host_exit();
    }

    pub fn host_exit_requested(&self) -> bool {
        self.host_exit_requested.custody().host_exit_requested()
    }

    /// Lock-free read of this member's ring job-control participation word.
    pub fn job_stop(&self) -> JobStopWord {
        JobStopWord::from_raw(self.job_stop.load(Ordering::SeqCst))
    }

    /// The process-directed signals the ring's queue gave this thread.
    pub fn given_signals(&self) -> PendingSignals {
        self.native_given.load()
    }

    /// Whether the ring's queue gave this thread a signal it now blocks. The
    /// thread hands it on before it returns to user mode or waits again.
    pub fn owes_signal_hand_on(&self) -> bool {
        self.given_signals().0 & self.blocked().0 != 0
    }
}
impl carrick_core::lifecycle::MemberControl for ThreadControlSlot {
    fn member_entry(&self) -> Option<EntryRef> {
        self.entry()
    }

    fn exit_custody(&self) -> &carrick_core::lifecycle::MemberExitCustody {
        self.host_exit_requested.custody()
    }

    fn host_retirement(&self) -> Option<carrick_core::terminal::HostThreadRetirementReceipt> {
        ThreadControlSlot::host_retirement(self)
    }

    fn host_birth_identity(&self) -> Option<carrick_core::terminal::ThreadBirthIdentity> {
        ThreadControlSlot::host_birth_identity(self)
    }

    fn release_waiter(&self) -> Option<&carrick_core::lifecycle::MemberReleaseWaiter> {
        Some(&self.release_waiter)
    }
}
impl Default for ThreadControlSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// A host-birth claim Closing could observe in `claimed_count` was put back.
/// The closing owner may have parked on that claim, and the rollback can make
/// its readiness true: the host venue owes its exit-channel wake and delivers
/// it after releasing its own locks. Only a rollback can mint one.
#[must_use = "a rolled-back host-birth claim owes the closing owner its exit wake"]
#[derive(::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub struct OwedExitWake(());

/// Why [`ThreadLifecyclePage::reserve_host_birth`] refused.
#[derive(::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub enum HostBirthRefusal {
    /// Every host-birth slot is in use; no claim was ever visible.
    Full,
    /// A slot was claimed, then the gate was found closed and the claim put
    /// back: the closing owner's exit wake is owed.
    Closed(OwedExitWake),
}

const CLOSING_VERDICT_WORDS: usize = 10;

/// Single-writer seqlock holding the Closing owner's last not-ready verdict.
#[repr(C)]
#[derive(::core::fmt::Debug)]
struct ClosingVerdictRecord {
    /// 0: never written; odd: a write is in progress.
    seq: AtomicU64,
    words: [AtomicU64; CLOSING_VERDICT_WORDS],
}

impl ClosingVerdictRecord {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; CLOSING_VERDICT_WORDS],
        }
    }

    fn reset_unpublished(&self) {
        self.seq.store(0, Ordering::Relaxed);
        for word in &self.words {
            word.store(0, Ordering::Relaxed);
        }
    }

    fn write(&self, verdict: &ClosingVerdict) {
        let start = self.seq.load(Ordering::Relaxed).wrapping_add(1) | 1;
        self.seq.store(start, Ordering::Relaxed);
        fence(Ordering::Release);
        for (word, value) in self.words.iter().zip(verdict.words) {
            word.store(value, Ordering::Relaxed);
        }
        self.seq.store(start.wrapping_add(1), Ordering::Release);
    }

    fn read(&self) -> ClosingVerdictRead {
        // Bounded: a census never waits on the owner.
        for _ in 0..4 {
            let before = self.seq.load(Ordering::Acquire);
            if before == 0 {
                return ClosingVerdictRead::Never;
            }
            if before & 1 != 0 {
                continue;
            }
            let mut words = [0; CLOSING_VERDICT_WORDS];
            for (value, word) in words.iter_mut().zip(&self.words) {
                *value = word.load(Ordering::Relaxed);
            }
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == before {
                return ClosingVerdictRead::Verdict(ClosingVerdict { words });
            }
        }
        ClosingVerdictRead::Torn
    }
}

/// A consistent copy of the owner's last verdict.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct ClosingVerdict {
    words: [u64; CLOSING_VERDICT_WORDS],
}

const VERDICT_SETTLE_BLOCKED: u64 = 0;
const VERDICT_POOL: u64 = 1;
const VERDICT_ADOPTED: u64 = 2;
const VERDICT_HOST_BORN: u64 = 3;
const VERDICT_MEMBER_SET: u64 = 4;

impl ClosingVerdict {
    fn encode(
        live: u32,
        claimed: usize,
        failure: Option<carrick_core::terminal::ReadinessFailure>,
    ) -> Self {
        use carrick_core::lifecycle::MemberExitKind;
        use carrick_core::terminal::ReadinessFailure;
        let kind_code = |kind: MemberExitKind| match kind {
            MemberExitKind::Active => 1,
            MemberExitKind::InZone => 2,
            MemberExitKind::HostRetiring => 3,
            MemberExitKind::Stale => 4,
        };
        let receipt = |receipt: Option<carrick_core::terminal::ThreadBirthIdentity>| {
            receipt.map_or([0; 3], |receipt| {
                [
                    receipt.task().raw(),
                    receipt.birth().raw(),
                    receipt.thread().raw(),
                ]
            })
        };
        let mut words = [0; CLOSING_VERDICT_WORDS];
        words[0] = u64::from(live) | (u64::try_from(claimed).unwrap_or(u64::MAX) << 32);
        let (code, member_kind, index, observed, expected, extra) = match failure {
            None => (VERDICT_SETTLE_BLOCKED, 0, 0, None, None, 0),
            Some(ReadinessFailure::Pool {
                entry,
                kind,
                observed,
                expected,
            }) => (
                VERDICT_POOL,
                kind_code(kind),
                u64::from(entry.index() as u32),
                observed,
                Some(expected),
                entry.generation(),
            ),
            Some(ReadinessFailure::Adopted {
                position,
                kind,
                observed,
                expected,
            }) => (
                VERDICT_ADOPTED,
                kind_code(kind),
                position as u64,
                observed,
                Some(expected),
                0,
            ),
            Some(ReadinessFailure::HostBorn { index, expected }) => {
                (VERDICT_HOST_BORN, 0, index as u64, None, Some(expected), 0)
            }
            Some(ReadinessFailure::MemberSet {
                observed_pool,
                observed_host,
                expected_pool,
                expected_host,
            }) => {
                let pack = |value: usize| (value as u64) & 0xffff;
                (
                    VERDICT_MEMBER_SET,
                    0,
                    0,
                    None,
                    None,
                    pack(observed_pool)
                        | (pack(observed_host) << 16)
                        | (pack(expected_pool) << 32)
                        | (pack(expected_host) << 48),
                )
            }
        };
        words[1] = code
            | (member_kind << 8)
            | ((index & 0xffff_ffff) << 16)
            | (u64::from(observed.is_some()) << 48);
        words[2..5].copy_from_slice(&receipt(observed.map(|receipt| receipt.retired())));
        words[5..8].copy_from_slice(&receipt(expected));
        words[8] = extra;
        Self { words }
    }
}

impl ::core::fmt::Display for ClosingVerdict {
    fn fmt(&self, out: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        let w = &self.words;
        let receipt = |base: usize| (w[base], w[base + 1], w[base + 2]);
        let kind = match (w[1] >> 8) & 0xff {
            1 => "Active",
            2 => "InZone",
            3 => "HostRetiring",
            4 => "Stale",
            _ => "-",
        };
        let index = (w[1] >> 16) & 0xffff_ffff;
        let observed = if (w[1] >> 48) & 1 != 0 {
            let (task, execution, thread) = receipt(2);
            ::alloc::format!("({task},{execution},{thread})")
        } else {
            ::alloc::string::String::from("None")
        };
        let (task, execution, thread) = receipt(5);
        ::core::write!(
            out,
            "owner_verdict live={} claimed={} ",
            w[0] & 0xffff_ffff,
            w[0] >> 32
        )?;
        match w[1] & 0xff {
            VERDICT_POOL => ::core::write!(
                out,
                "first=Pool index={index} generation={} exit_kind={kind} observed={observed} \
                 expected=({task},{execution},{thread})",
                w[8]
            ),
            VERDICT_ADOPTED => ::core::write!(
                out,
                "first=Adopted position={index} exit_kind={kind} observed={observed} \
                 expected=({task},{execution},{thread})"
            ),
            VERDICT_HOST_BORN => ::core::write!(
                out,
                "first=HostBorn index={index} expected=({task},{execution},{thread})"
            ),
            VERDICT_MEMBER_SET => ::core::write!(
                out,
                "first=MemberSet observed_pool={} observed_host={} expected_pool={} \
                 expected_host={}",
                w[8] & 0xffff,
                (w[8] >> 16) & 0xffff,
                (w[8] >> 32) & 0xffff,
                w[8] >> 48
            ),
            _ => ::core::write!(out, "receipts=complete can_settle=false"),
        }
    }
}

/// What a census read of the owner's verdict found.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub enum ClosingVerdictRead {
    Never,
    /// The owner rewrote it during every bounded attempt.
    Torn,
    Verdict(ClosingVerdict),
}

impl ::core::fmt::Display for ClosingVerdictRead {
    fn fmt(&self, out: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        match self {
            Self::Never => out.write_str("owner_verdict=none"),
            Self::Torn => out.write_str("owner_verdict=torn"),
            Self::Verdict(verdict) => verdict.fmt(out),
        }
    }
}

/// Census view of a Closing owner's readiness inputs
/// ([`ThreadLifecyclePage::closing_readiness`]).
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct ClosingReadiness {
    pub live: u32,
    pub claimed: usize,
    /// Host-birth claims and in-flight mutations within `claimed`.
    pub host_claimed: usize,
    /// Pool entries Claimed or Exiting within `claimed`.
    pub exiting: usize,
    /// The first member observation that is not a returned receipt.
    pub first: Option<ReadinessBlocker>,
}

impl ClosingReadiness {
    /// `TerminalCustody::can_settle`'s page inputs.
    pub fn can_settle(&self) -> bool {
        self.live == 0 && self.claimed == 0
    }
}

impl ::core::fmt::Display for ClosingReadiness {
    fn fmt(&self, out: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        ::core::write!(
            out,
            "readiness can_settle={} live={} claimed={} (host={} exiting={} fork={}) members=",
            self.can_settle(),
            self.live,
            self.claimed,
            self.host_claimed,
            self.exiting,
            self.claimed
                .saturating_sub(self.host_claimed)
                .saturating_sub(self.exiting),
        )?;
        match self.first {
            None => ::core::write!(out, "complete"),
            Some(ReadinessBlocker::Pool(blocker)) => ::core::write!(
                out,
                "blocked first=Pool index={} generation={} state={:?} exit_kind={:?} \
                 host_retirement={:?} expected_host={:?}",
                blocker.index,
                blocker.generation,
                blocker.state,
                blocker.kind,
                blocker.host_retirement,
                blocker.expected_host,
            ),
            Some(ReadinessBlocker::HostBorn {
                index,
                state,
                identity,
                returned_exact,
            }) => ::core::write!(
                out,
                "blocked first=HostBorn index={index} state={state} identity={identity:?} \
                 returned_exact={returned_exact}"
            ),
        }
    }
}

/// The first unreturned member receipt a Closing owner would wait for.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub enum ReadinessBlocker {
    /// A pool entry (`carrick_core::lifecycle::pool_readiness_census`).
    Pool(carrick_core::lifecycle::PoolReadinessBlocker),
    /// A host-born slot: 1 claimed, 2 live, 3 cancel requested.
    HostBorn {
        index: usize,
        state: u32,
        identity: Option<carrick_core::terminal::ThreadBirthIdentity>,
        returned_exact: bool,
    },
}

/// One per process; kernel-only.
#[repr(C, align(4096))]
#[derive(::core::fmt::Debug)]
pub struct ThreadLifecyclePage {
    gate: AtomicU32,
    live: AtomicU64,
    pending: PendingSummary,
    entries: [PoolEntry; THREAD_POOL_ENTRIES],
    /// [`LifecycleHatches`] bits, fixed when the page is built.
    serving: AtomicU32,
    /// Process lifetime record. Zero means no root identity was issued yet.
    root_identity: AtomicU64,
    ledger_host: AtomicU64,
    ledger_guest: AtomicU64,
    controls: [AtomicU64; THREAD_POOL_ENTRIES],
    exit_wait_mm: AtomicU64,
    exit_wait_address: AtomicU64,
    host_born: [HostBornMember; THREAD_POOL_ENTRIES],
    host_birth_mutations: AtomicU32,
    terminal: carrick_core::terminal::ProcessExitCustody,
    /// The Closing owner's last not-ready readiness verdict (census only).
    closing_verdict: ClosingVerdictRecord,
    /// First extension segment, one alias per venue (as `ledger_*`). A venue
    /// whose alias is zero sees only this page's entries.
    extension_host: AtomicU64,
    extension_guest: AtomicU64,
    /// Linked segments, published after the link that reaches the newest.
    extension_segments: AtomicU32,
    exit_reservation_wait_mm: AtomicU64,
    exit_reservation_wait_address: AtomicU64,
    /// Packed [`carrick_sched_core::process::identity_allocator::VisibleNamespace`]
    /// owning this process's PID namespace (`0` = unpublished; fails closed).
    visible_namespace: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<ThreadLifecyclePage>() == THREAD_LIFECYCLE_PAGE_SIZE);

/// One process's lifecycle page and, [`LIFECYCLE_CONTROLS_OFFSET`] above it,
/// the thread controls of the page's own pool entries: the one slot shape
/// every carrier lays a process page in (#4114). The ring's native stock
/// owner finds the controls through [`ThreadLifecyclePage::slot_controls`].
///
/// The page is reachable only by reference, so it never leaves its slot:
///
/// ```compile_fail,E0616
/// let slot = carrick_el1_abi::LifecycleSlot::with_hatches(
///     carrick_el1_abi::LifecycleHatches::ON,
/// );
/// let page = slot.page;
/// ```
#[repr(C, align(4096))]
#[derive(::core::fmt::Debug)]
pub struct LifecycleSlot {
    page: ThreadLifecyclePage,
    controls: [ThreadControlSlot; THREAD_POOL_ENTRIES + 1],
}

const _: () = {
    assert!(core::mem::offset_of!(LifecycleSlot, page) == 0);
    assert!(core::mem::offset_of!(LifecycleSlot, controls) as u64 == LIFECYCLE_CONTROLS_OFFSET);
    assert!(core::mem::size_of::<LifecycleSlot>() == 0x3000);
    assert!(core::mem::align_of::<LifecycleSlot>() == 0x1000);
    assert!(core::mem::size_of::<LifecycleSlot>() as u64 <= LIFECYCLE_SLOT_STRIDE);
    assert!(LIFECYCLE_CONTROLS_OFFSET == 0x1000 && LIFECYCLE_SLOT_STRIDE == 0x4000);
    assert!(core::mem::size_of::<ThreadLifecyclePage>() as u64 <= LIFECYCLE_CONTROLS_OFFSET);
};

impl LifecycleSlot {
    /// A fresh page with the services `hatches` allows, and vacant controls.
    pub const fn with_hatches(hatches: LifecycleHatches) -> Self {
        Self {
            page: ThreadLifecyclePage::with_serving(hatches.bits() | SERVING_LIFECYCLE_SLOT),
            controls: [const { ThreadControlSlot::new() }; THREAD_POOL_ENTRIES + 1],
        }
    }

    pub fn page(&self) -> &ThreadLifecyclePage {
        &self.page
    }
}

/// Growth of a process's pool beyond its lifecycle page: more entries, each
/// with its control binding and its thread control, linked from the page and
/// never unlinked while a record names the page. The stock owner supplies the
/// storage; entry indices continue after the page's and never move.
#[repr(C, align(64))]
#[derive(::core::fmt::Debug)]
pub struct ThreadLifecycleSegment {
    next_host: AtomicU64,
    next_guest: AtomicU64,
    entries: [PoolEntry; THREAD_POOL_SEGMENT_ENTRIES],
    control_addresses: [AtomicU64; THREAD_POOL_SEGMENT_ENTRIES],
    controls: [ThreadControlSlot; THREAD_POOL_SEGMENT_ENTRIES],
}

/// This venue's alias of a dual-alias link.
fn venue_link<'a>(host: &'a AtomicU64, guest: &'a AtomicU64) -> &'a AtomicU64 {
    #[cfg(target_os = "none")]
    let word = {
        let _ = host;
        guest
    };
    #[cfg(not(target_os = "none"))]
    let word = {
        let _ = guest;
        host
    };
    word
}

impl ThreadLifecycleSegment {
    /// Initialize exclusively owned storage in place, one entry and one
    /// control at a time: a segment is never built on a ring stack.
    ///
    /// # Safety
    ///
    /// `storage` must be aligned and writable for one segment, with no
    /// observer of its previous contents.
    #[inline(never)]
    pub unsafe fn initialize_at(storage: *mut Self) {
        // SAFETY: the caller owns the whole extent; each write stays inside
        // the field it names.
        unsafe {
            (&raw mut (*storage).next_host).write(AtomicU64::new(0));
            (&raw mut (*storage).next_guest).write(AtomicU64::new(0));
            let entries = (&raw mut (*storage).entries).cast::<PoolEntry>();
            let addresses = (&raw mut (*storage).control_addresses).cast::<AtomicU64>();
            let controls = (&raw mut (*storage).controls).cast::<ThreadControlSlot>();
            for index in 0..THREAD_POOL_SEGMENT_ENTRIES {
                entries.add(index).write(PoolEntry::new());
                addresses.add(index).write(AtomicU64::new(0));
                controls.add(index).write(ThreadControlSlot::new());
            }
        }
    }

    fn next(&self) -> Option<&Self> {
        let address = venue_link(&self.next_host, &self.next_guest).load(Ordering::Acquire);
        // SAFETY: a published link names a retained, initialized segment.
        (address != 0).then(|| unsafe { &*(address as *const Self) })
    }
}

/// Shared-page identity for a member born on the host before EL1 can map its
/// control slab. States: vacant, publication claim, live, cancel requested,
/// and exact host receipt. EL1 never dereferences a host virtual address.
#[repr(C)]
#[derive(::core::fmt::Debug)]
struct HostBornMember {
    task: AtomicU64,
    birth: carrick_core_abi::entry::AtomicBirthSerial,
    thread: AtomicU64,
    state: AtomicU32,
}

impl HostBornMember {
    const fn new() -> Self {
        Self {
            task: AtomicU64::new(0),
            birth: carrick_core_abi::entry::AtomicBirthSerial::new(),
            thread: AtomicU64::new(0),
            state: AtomicU32::new(0),
        }
    }

    fn reset_unpublished(&self) {
        self.task.store(0, Ordering::Relaxed);
        self.birth.clear(Ordering::Relaxed);
        self.thread.store(0, Ordering::Relaxed);
        self.state.store(0, Ordering::Relaxed);
    }

    fn identity(&self) -> Option<carrick_core::terminal::ThreadBirthIdentity> {
        if self.state.load(Ordering::Acquire) < 2 {
            return None;
        }
        carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::entry::EntryTaskKey::from_raw(self.task.load(Ordering::Relaxed)),
            self.birth.load(Ordering::Relaxed)?,
            carrick_core_abi::entry::EntryThreadGeneration::from_raw(
                self.thread.load(Ordering::Relaxed),
            ),
        )
    }
}

const _: () = assert!(core::mem::size_of::<HostBornMember>() == 32);

/// Environment names of the EL1 lifecycle opt-out hatches.
pub const EL1_THREADS_HATCH_ENV: &str = "CARRICK_EL1_THREADS";
pub const EL1_SIGMASK_HATCH_ENV: &str = "CARRICK_EL1_SIGMASK";

/// Which EL1 lifecycle services a page allows. Both are on by default;
/// `CARRICK_EL1_THREADS=0` stops EL1 serving clone and exit,
/// `CARRICK_EL1_SIGMASK=0` stops it serving `rt_sigprocmask`,
/// `sigaltstack` and `set_robust_list`. The host reads each variable once
/// ([`Self::from_lookup`]) and builds every page with the result, so EL1 and
/// the host decide from the same bits.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct LifecycleHatches {
    pub threads: bool,
    pub sigmask: bool,
}

const SERVING_THREADS: u32 = 1;
const SERVING_SIGMASK: u32 = 2;
/// A carrier must explicitly select an execution lane. An absent, conflicting,
/// or unknown stamp refuses clone before any birth is claimed.
const SERVING_EXECUTOR_STAMPED: u32 = 4;
const SERVING_EXECUTOR_SIBLINGS: u32 = 8;
const SERVING_EXECUTOR_RING_SCHEDULED: u32 = 16;
const SERVING_EXECUTOR_SIBLINGS_STAMP: u32 = SERVING_EXECUTOR_STAMPED | SERVING_EXECUTOR_SIBLINGS;
const SERVING_EXECUTOR_RING_STAMP: u32 = SERVING_EXECUTOR_STAMPED | SERVING_EXECUTOR_RING_SCHEDULED;
const SERVING_EXECUTOR_MASK: u32 =
    SERVING_EXECUTOR_STAMPED | SERVING_EXECUTOR_SIBLINGS | SERVING_EXECUTOR_RING_SCHEDULED;
/// The page is the head of a [`LifecycleSlot`], so its own entries' thread
/// controls follow it. Only [`LifecycleSlot::with_hatches`] builds a page
/// with this bit, and nothing ever clears it.
const SERVING_LIFECYCLE_SLOT: u32 = 32;
/// The ring's native stock owner admitted this page's entries (#4114); the
/// host ledger never stocks them after that.
const SERVING_RING_STOCK: u32 = 64;
/// The host ledger stocked at least one entry on this page; ring stock
/// admission refuses to take ownership away from the host ledger.
const SERVING_HOST_STOCK: u32 = 128;
/// Ring stock admission is in flight (transient until committed or rolled back
/// when [`RingStockClaim`] drops). Host replenishment refuses while set, and a
/// rolled-back claim clears this bit leaving `serving` byte-identical.
const SERVING_RING_STOCK_CLAIMING: u32 = 256;
/// The ring schedules this process's leader, which has no host thread
/// (#4258). Nothing clears it: the ring that owns the leader also retires it.
const SERVING_RING_LEADER: u32 = 512;
const SERVING_STOCK_OWNER_MASK: u32 =
    SERVING_RING_STOCK | SERVING_HOST_STOCK | SERVING_RING_STOCK_CLAIMING;

/// Non-forgeable authority proving the caller is installing the ring's
/// exclusive native thread-stock owner for a [`ThreadLifecyclePage`] (#4114).
///
/// Safe external code cannot mint this token:
/// ```compile_fail,E0133
/// use carrick_el1_abi::thread_lifecycle::RingStockOwnerProof;
/// let _proof = RingStockOwnerProof::new_for_installed_owner();
/// ```
/// Nor can it construct the token via a struct literal:
/// ```compile_fail,E0451
/// use carrick_el1_abi::thread_lifecycle::RingStockOwnerProof;
/// let _proof = RingStockOwnerProof { _sealed: () };
/// ```
/// Nor can it duplicate or clone a token:
/// ```compile_fail,E0382
/// use carrick_el1_abi::thread_lifecycle::RingStockOwnerProof;
/// fn duplicate(proof: RingStockOwnerProof) {
///     let first = proof;
///     let second = proof;
///     drop((first, second));
/// }
/// ```
/// ```compile_fail,E0599
/// use carrick_el1_abi::thread_lifecycle::RingStockOwnerProof;
/// fn clone_proof(proof: RingStockOwnerProof) {
///     let _second = proof.clone();
/// }
/// ```
#[derive(::core::fmt::Debug)]
pub struct RingStockOwnerProof {
    _sealed: (),
}

impl RingStockOwnerProof {
    /// Mint proof that the caller is installing the ring's exclusive native
    /// thread-stock owner (`NativeThreadStock`).
    ///
    /// # Safety
    /// Only the ring's native thread-stock admission path (or a test
    /// explicitly modelling an installed ring stock owner) may call this, and
    /// it must call [`RingStockClaim::commit`] if and only if that owner is
    /// installed on the page's process, dropping the claim uncommitted on
    /// every failure path.
    pub unsafe fn new_for_installed_owner() -> Self {
        Self { _sealed: () }
    }
}

/// Permanent refusal returned by [`ThreadLifecyclePage::begin_ring_stock_admission`]
/// when the page already has a committed stock owner.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum RingStockRefusal {
    /// Host `ThreadLedger` already owns stocking on this page.
    HostStocked,
    /// A ring stock owner already owns this page.
    AlreadyRingStocked,
}

/// Exclusive in-flight claim for handing a [`ThreadLifecyclePage`]'s stock
/// ownership over to the ring's native stock owner (#4114).
///
/// While live, `SERVING_RING_STOCK_CLAIMING` is set so host replenishment
/// refuses to stock the page and a concurrent ring admission gets `Ok(None)`,
/// while [`ThreadLifecyclePage::ring_stocked`] remains `false`. Calling [`Self::commit`] atomically transitions
/// `Claiming -> RingStocked` once installation is infallible; dropping an
/// uncommitted claim atomically clears `SERVING_RING_STOCK_CLAIMING`, leaving
/// the page byte-identical.
///
/// Claims are single-use and cannot be duplicated or cloned:
/// ```compile_fail,E0382
/// use carrick_el1_abi::thread_lifecycle::RingStockClaim;
/// fn duplicate(claim: RingStockClaim<'_>) {
///     let first = claim;
///     let second = claim;
///     drop((first, second));
/// }
/// ```
/// ```compile_fail,E0599
/// use carrick_el1_abi::thread_lifecycle::RingStockClaim;
/// fn clone_claim(claim: RingStockClaim<'_>) {
///     let _second = claim.clone();
/// }
/// ```
#[must_use = "commit a RingStockClaim once NativeThreadStock is installed, or drop it to roll back"]
#[derive(::core::fmt::Debug)]
pub struct RingStockClaim<'a> {
    page: &'a ThreadLifecyclePage,
    committed: bool,
}

/// Linear ownership capability returned by [`RingStockClaim::commit`] proving
/// the caller is the sole committed ring stock owner of one exact
/// [`ThreadLifecyclePage`] (#4114, #4118).
///
/// The lifetime `'a` pins the target page so a dropped stack page can never be
/// aliased by a fresh page at the same address. External code cannot construct,
/// copy, or clone this capability:
/// ```compile_fail,E0451
/// use carrick_el1_abi::thread_lifecycle::{RingStockOwner, ThreadLifecyclePage};
/// let page = ThreadLifecyclePage::new();
/// let _owner = RingStockOwner { page: &page };
/// ```
/// ```compile_fail,E0382
/// use carrick_el1_abi::thread_lifecycle::RingStockOwner;
/// fn duplicate(owner: RingStockOwner<'_>) {
///     let first = owner;
///     let second = owner;
///     drop((first, second));
/// }
/// ```
/// ```compile_fail,E0599
/// use carrick_el1_abi::thread_lifecycle::RingStockOwner;
/// fn clone_owner(owner: RingStockOwner<'_>) {
///     let _second = owner.clone();
/// }
/// ```
#[must_use = "retain RingStockOwner to stock ring entries on its page"]
#[derive(::core::fmt::Debug)]
pub struct RingStockOwner<'a> {
    page: &'a ThreadLifecyclePage,
}

impl RingStockOwner<'_> {
    /// Whether this capability authorizes ring stocking on `page`.
    pub fn is_for(&self, page: &ThreadLifecyclePage) -> bool {
        core::ptr::eq(self.page, page)
    }
}

impl<'a> RingStockClaim<'a> {
    /// Whether this in-flight claim belongs to `page`.
    pub fn is_for(&self, page: &ThreadLifecyclePage) -> bool {
        core::ptr::eq(self.page, page)
    }

    /// Atomically publish ring-stock ownership (`Claiming -> RingStocked`)
    /// after every fallible admission and registration step has succeeded,
    /// returning the linear [`RingStockOwner`] capability required by
    /// [`ThreadLifecyclePage::stock_ring_entry`].
    pub fn commit(mut self) -> RingStockOwner<'a> {
        let updated = self
            .page
            .serving
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                ((bits & SERVING_STOCK_OWNER_MASK) == SERVING_RING_STOCK_CLAIMING)
                    .then_some((bits & !SERVING_RING_STOCK_CLAIMING) | SERVING_RING_STOCK)
            });
        debug_assert!(
            updated.is_ok(),
            "RingStockClaim lost exclusive SERVING_RING_STOCK_CLAIMING state before commit"
        );
        self.committed = true;
        RingStockOwner { page: self.page }
    }
}

impl Drop for RingStockClaim<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self
                .page
                .serving
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                    ((bits & SERVING_STOCK_OWNER_MASK) == SERVING_RING_STOCK_CLAIMING)
                        .then_some(bits & !SERVING_RING_STOCK_CLAIMING)
                });
        }
    }
}

/// Whether the carrier that runs a process can execute a second thread of it.
///
/// A carrier publishes this on every lifecycle page it maps
/// ([`ThreadLifecyclePage::publish_thread_executors`]). EL1 serves
/// `clone(CLONE_THREAD)` in ring only on a page whose carrier has sibling
/// executors; on a root-only carrier the clone is a counted `EAGAIN`
/// ([`LifecycleDecline::CloneNoExecutor`]), never a born thread that nothing
/// runs (#3352). A page no carrier has stamped reads `RootOnly`.
pub use carrick_core_abi::carrier_capabilities::ThreadExecutors;

impl LifecycleHatches {
    pub const ON: Self = Self {
        threads: true,
        sigmask: true,
    };

    /// Consult `lookup` once per hatch variable; exactly `0`
    /// disables that service, anything else (or unset) leaves it on.
    pub fn from_lookup<S: AsRef<str>>(mut lookup: impl FnMut(&str) -> Option<S>) -> Self {
        let mut on = |name: &str| lookup(name).is_none_or(|value| value.as_ref() != "0");
        Self {
            threads: on(EL1_THREADS_HATCH_ENV),
            sigmask: on(EL1_SIGMASK_HATCH_ENV),
        }
    }

    const fn bits(self) -> u32 {
        (if self.threads { SERVING_THREADS } else { 0 })
            | (if self.sigmask { SERVING_SIGMASK } else { 0 })
    }
}
// 448, not 384: the synchronous-fault fields (`fault_address`, `fault_code`,
// `fault_signal`) and the member `release_waiter` took the last padding before
// the 64-aligned `ServiceCell`, which therefore moved from 256 to 320 (#1100).
// Shared in place by a CPL0 host and image (#3680): every field offset joins
// the CPL0 image's admitted layout identity.
carrick_core_abi::shared_layout!(ThreadControlSlot {
    visible_tid,
    host_waits,
    fault_address,
    fault_code,
    fault_signal,
    blocked,
    forwarded_saved_mask,
    forwarded_mask_armed,
    alt_seq,
    alt_sp,
    alt_size,
    alt_flags,
    robust_len,
    robust_head,
    clear_child_tid,
    entry,
    pending,
    zone_seq,
    zone_incarnation,
    zone_id,
    host_exit_requested,
    retired_task,
    retired_birth,
    retired_thread,
    birth_task,
    birth_serial,
    birth_thread,
    non_interrupting,
    native_pending,
    native_pending_writer,
    in_zone_standard_pending,
    affinity,
    affinity_host_alias,
    affinity_guest_alias,
    release_waiter,
    credentials,
    service,
    job_stop,
    native_given,
});
impl carrick_core_abi::SharedLayout for ThreadLifecyclePage {
    /// The page's existing layout facts, every field offset among them.
    const LAYOUT_HASH: u64 = carrick_core_abi::fold_layout(
        carrick_core_abi::LAYOUT_SEED,
        &THREAD_LIFECYCLE_LAYOUT_FACTS,
    );
}

// Loan sizes and `EL1_ABI_LAYOUT_HASH` derive from this layout.
const _: () = assert!(core::mem::size_of::<ThreadControlSlot>() == 512);
const _: () = assert!(core::mem::align_of::<carrick_core_abi::service::ServiceCell>() == 64);
const _: () = assert!(core::mem::offset_of!(ThreadControlSlot, service) == 320);
const _: () = assert!(core::mem::size_of::<PoolEntry>() == 80);

/// Linux keeps the last thread's exit with the terminal runtime owner.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct LastThread;

impl ThreadLifecyclePage {
    pub fn try_exit(&self) -> Result<u32, LastThread> {
        self.release_live(1).map_err(|_| LastThread)
    }

    /// A page with an open gate, one live thread (the leader), an empty
    /// pool and every service on.
    pub const fn new() -> Self {
        Self::with_hatches(LifecycleHatches::ON)
    }

    /// Initialize an exclusively owned page without a page-sized temporary.
    ///
    /// # Safety
    ///
    /// `storage` must be aligned and writable for one complete page, with no
    /// observers or live custody referring to its previous contents.
    #[inline(never)]
    pub unsafe fn initialize_at(storage: *mut Self) {
        // The entire page consists of atomic fields and padding. Every bit
        // pattern is valid before initialization, and the caller owns this
        // unpublished page exclusively. A page-sized memcpy would write
        // across the 32-bit gate at its front with a 64-bit store, which the
        // soft carrier must refuse for retained host-shared memory.
        let page = unsafe { &mut *storage };
        page.gate.store(GateState::Open as u32, Ordering::Relaxed);
        page.live.store(1, Ordering::Relaxed);
        page.pending.0.store(0, Ordering::Relaxed);
        for entry in &page.entries {
            entry.reset_unpublished();
        }
        page.serving
            .store(LifecycleHatches::ON.bits(), Ordering::Relaxed);
        page.root_identity.store(0, Ordering::Relaxed);
        page.ledger_host.store(0, Ordering::Relaxed);
        page.ledger_guest.store(0, Ordering::Relaxed);
        for control in &page.controls {
            control.store(0, Ordering::Relaxed);
        }
        page.exit_wait_mm.store(0, Ordering::Relaxed);
        page.exit_wait_address.store(0, Ordering::Relaxed);
        for member in &page.host_born {
            member.reset_unpublished();
        }
        page.host_birth_mutations.store(0, Ordering::Relaxed);
        unsafe { page.terminal.reset_unpublished() };
        page.closing_verdict.reset_unpublished();
        page.extension_host.store(0, Ordering::Relaxed);
        page.extension_guest.store(0, Ordering::Relaxed);
        page.extension_segments.store(0, Ordering::Relaxed);
        page.exit_reservation_wait_mm.store(0, Ordering::Relaxed);
        page.exit_reservation_wait_address
            .store(0, Ordering::Relaxed);
        page.visible_namespace.store(0, Ordering::Relaxed);
    }

    /// Initialize a fork child's own page and carry only the parent's
    /// carrier-wide execution lane. Process identity is issued afresh when
    /// the child is admitted; it is never copied from the parent.
    ///
    /// # Safety
    /// `storage` is exclusive, aligned storage for a page distinct from
    /// `parent`, and no guest can observe it before this call returns.
    #[inline(never)]
    pub unsafe fn initialize_fork_child_at(storage: *mut Self, parent: &Self) {
        // SAFETY: the caller holds the exclusive unpublished child storage.
        unsafe { Self::initialize_at(storage) };
        // SAFETY: initialization completed above, and publication happens
        // before any child task can read the page.
        unsafe { &*storage }.publish_thread_executors(parent.thread_executors());
    }

    /// [`Self::new`] with the services `hatches` allows.
    pub const fn with_hatches(hatches: LifecycleHatches) -> Self {
        Self::with_serving(hatches.bits())
    }

    const fn with_serving(serving: u32) -> Self {
        Self {
            gate: AtomicU32::new(GateState::Open as u32),
            live: AtomicU64::new(1),
            pending: PendingSummary::new(),
            entries: [const { PoolEntry::new() }; THREAD_POOL_ENTRIES],
            serving: AtomicU32::new(serving),
            root_identity: AtomicU64::new(0),
            ledger_host: AtomicU64::new(0),
            ledger_guest: AtomicU64::new(0),
            controls: [const { AtomicU64::new(0) }; THREAD_POOL_ENTRIES],
            exit_wait_mm: AtomicU64::new(0),
            exit_wait_address: AtomicU64::new(0),
            host_born: [const { HostBornMember::new() }; THREAD_POOL_ENTRIES],
            host_birth_mutations: AtomicU32::new(0),
            terminal: carrick_core::terminal::ProcessExitCustody::new(),
            closing_verdict: ClosingVerdictRecord::new(),
            extension_host: AtomicU64::new(0),
            extension_guest: AtomicU64::new(0),
            extension_segments: AtomicU32::new(0),
            exit_reservation_wait_mm: AtomicU64::new(0),
            exit_reservation_wait_address: AtomicU64::new(0),
            visible_namespace: AtomicU64::new(0),
        }
    }

    /// Segments this venue can reach: zero when the chain was linked through
    /// the other venue's alias.
    fn segments(&self) -> usize {
        if venue_link(&self.extension_host, &self.extension_guest).load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.extension_segments.load(Ordering::Acquire) as usize
    }

    fn segment(&self, number: usize) -> Option<&ThreadLifecycleSegment> {
        if number >= self.segments() {
            return None;
        }
        let address =
            venue_link(&self.extension_host, &self.extension_guest).load(Ordering::Acquire);
        // SAFETY: a published link names a retained, initialized segment.
        let mut segment = unsafe { &*(address as *const ThreadLifecycleSegment) };
        for _ in 0..number {
            segment = segment.next()?;
        }
        Some(segment)
    }

    /// The segment and the index within it of an entry past the page's own.
    fn extension_slot(&self, index: usize) -> Option<(&ThreadLifecycleSegment, usize)> {
        let index = index.checked_sub(THREAD_POOL_ENTRIES)?;
        let segment = self.segment(index / THREAD_POOL_SEGMENT_ENTRIES)?;
        Some((segment, index % THREAD_POOL_SEGMENT_ENTRIES))
    }

    fn control_word(&self, index: usize) -> Option<&AtomicU64> {
        match self.controls.get(index) {
            Some(word) => Some(word),
            None => {
                let (segment, index) = self.extension_slot(index)?;
                Some(&segment.control_addresses[index])
            }
        }
    }

    /// The thread control of pool entry `index`: `head[index + 1]` for the
    /// page's own entries (slot zero is the leader's), the segment's own
    /// control for an extension entry.
    pub fn pool_control<'a>(
        &'a self,
        head: &'a [ThreadControlSlot],
        index: usize,
    ) -> Option<&'a ThreadControlSlot> {
        if index < THREAD_POOL_ENTRIES {
            return head.get(index + 1);
        }
        self.extension_control(index)
    }

    /// The thread control a linked segment holds for extension entry `index`;
    /// `None` for the page's own entries, whose controls the page's owner
    /// keeps in its own slab.
    pub fn extension_control(&self, index: usize) -> Option<&ThreadControlSlot> {
        let (segment, index) = self.extension_slot(index)?;
        Some(&segment.controls[index])
    }

    /// Link one more initialized segment after the last, then publish its
    /// entries. The link is stored before the count that makes it reachable.
    ///
    /// # Safety
    ///
    /// `segment` was initialized by [`ThreadLifecycleSegment::initialize_at`]
    /// and stays allocated at this address until [`Self::detach_extension`]
    /// returns it. The caller is the page's one stock owner and serializes
    /// its own growth; it links through this venue's alias only.
    pub unsafe fn publish_extension(&self, segment: core::ptr::NonNull<ThreadLifecycleSegment>) {
        let address = segment.as_ptr() as u64;
        let count = self.extension_segments.load(Ordering::Acquire) as usize;
        let head = venue_link(&self.extension_host, &self.extension_guest);
        if count == 0 {
            head.store(address, Ordering::Release);
        } else {
            // SAFETY: the count names this many linked, retained segments.
            let mut last =
                unsafe { &*(head.load(Ordering::Acquire) as *const ThreadLifecycleSegment) };
            while let Some(next) = last.next() {
                last = next;
            }
            venue_link(&last.next_host, &last.next_guest).store(address, Ordering::Release);
        }
        self.extension_segments
            .store(count as u32 + 1, Ordering::Release);
    }

    /// Unlink the whole chain and hand each segment back to its supplier.
    ///
    /// # Safety
    ///
    /// No record, control pin or reader can still name the page's extension
    /// entries: the stock owner calls this only as it releases the page.
    pub unsafe fn detach_extension(
        &self,
        mut release: impl FnMut(core::ptr::NonNull<ThreadLifecycleSegment>),
    ) {
        let head = venue_link(&self.extension_host, &self.extension_guest);
        let mut address = head.swap(0, Ordering::AcqRel);
        self.extension_segments.store(0, Ordering::Release);
        while let Some(segment) = core::ptr::NonNull::new(address as *mut ThreadLifecycleSegment) {
            // SAFETY: the chain was linked by `publish_extension`.
            address = unsafe {
                let segment = segment.as_ref();
                venue_link(&segment.next_host, &segment.next_guest).load(Ordering::Acquire)
            };
            release(segment);
        }
    }

    /// Reserve one host-born member before its irreversible task publication.
    /// State one is an unpublished claim. Closing waits for every claim, so a
    /// claim backed out after the gate check is owed to the closing owner's
    /// exit channel ([`HostBirthRefusal::Closed`]).
    pub fn reserve_host_birth(&self) -> Result<usize, HostBirthRefusal> {
        for (index, slot) in self.host_born.iter().enumerate() {
            if slot
                .state
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                if self.gate() == GateState::Open {
                    return Ok(index);
                }
                slot.state.store(0, Ordering::SeqCst);
                return Err(HostBirthRefusal::Closed(OwedExitWake(())));
            }
        }
        Err(HostBirthRefusal::Full)
    }

    pub fn publish_host_birth(
        &self,
        index: usize,
        identity: carrick_core::terminal::ThreadBirthIdentity,
    ) -> bool {
        let Some(slot) = self.host_born.get(index) else {
            return false;
        };
        if slot.state.load(Ordering::SeqCst) != 1 {
            return false;
        }
        slot.task.store(identity.task().raw(), Ordering::Relaxed);
        slot.birth.store(identity.birth(), Ordering::Relaxed);
        slot.thread
            .store(identity.thread().raw(), Ordering::Relaxed);
        slot.state
            .compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Back out an unpublished host-birth claim. Closing may have parked on
    /// it, so a successful rollback returns the exit wake it owes.
    pub fn cancel_host_birth_claim(&self, index: usize) -> Option<OwedExitWake> {
        self.host_born
            .get(index)
            .is_some_and(|slot| {
                slot.state
                    .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            })
            .then_some(OwedExitWake(()))
    }

    pub fn host_birth_identity(
        &self,
        index: usize,
    ) -> Option<carrick_core::terminal::ThreadBirthIdentity> {
        self.host_born.get(index)?.identity()
    }

    pub fn host_birth_requested(
        &self,
        identity: carrick_core::terminal::ThreadBirthIdentity,
    ) -> bool {
        self.host_born.iter().any(|slot| {
            slot.identity() == Some(identity) && slot.state.load(Ordering::Acquire) == 3
        })
    }

    pub fn request_host_birth_cancel(&self, index: usize) -> bool {
        self.host_born.get(index).is_some_and(|slot| {
            slot.identity().is_some()
                && (slot
                    .state
                    .compare_exchange(2, 3, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                    || slot.state.load(Ordering::Acquire) == 3)
        })
    }

    pub fn publish_host_birth_receipt(
        &self,
        identity: carrick_core::terminal::ThreadBirthIdentity,
    ) -> bool {
        self.host_born.iter().any(|slot| {
            if slot.identity() != Some(identity) {
                return false;
            }
            let state = slot.state.load(Ordering::SeqCst);
            matches!(state, 2 | 3)
                && slot
                    .state
                    .compare_exchange(state, 4, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
        })
    }

    /// Publish one exact host retirement to the control slot and retained
    /// host-birth slot. The runtime calls this only after graph retirement.
    pub fn publish_exact_host_retirement(
        &self,
        control: &ThreadControlSlot,
        receipt: carrick_core::terminal::HostThreadRetirementReceipt,
    ) {
        control.publish_host_retirement(receipt);
        self.publish_host_birth_receipt(receipt.retired());
        self.release_completed_host_birth(receipt.retired());
    }

    /// Exercise the two publication boundaries through the production
    /// retirement sequence without changing its ordering.
    #[cfg(feature = "host-test")]
    pub fn publish_exact_host_retirement_with_hooks(
        &self,
        control: &ThreadControlSlot,
        receipt: carrick_core::terminal::HostThreadRetirementReceipt,
        after_receipt: impl FnOnce(),
        after_release_claim: impl FnOnce(),
    ) {
        control.publish_host_retirement(receipt);
        self.publish_host_birth_receipt(receipt.retired());
        after_receipt();
        self.release_host_birth_with_hook(receipt.retired(), 4, after_release_claim);
    }

    /// Retire the exact published entry and consume its reserved membership.
    pub fn retire_published_host_member(
        &self,
        entry: EntryRef,
        control: &ThreadControlSlot,
        membership: carrick_core::lifecycle::NonfinalExitMembership<'_>,
        registry: &carrick_core::lifecycle::RegistryWriteHeld<'_>,
    ) -> Result<(), TransitionError> {
        carrick_core::lifecycle::retire_host_member(self, entry, control, membership, registry)
    }

    /// What a Closing owner's readiness check would see, from page state and
    /// the member control slots the caller can reach (`pool`). Independent
    /// atomic observations for a census, not a coherent settlement proof:
    /// the owner's own outstanding set lives in its ring graph. Bounded by
    /// the pool and host-birth capacities; it never waits or mutates.
    pub fn closing_readiness(&self, pool: &[(EntryRef, &ThreadControlSlot)]) -> ClosingReadiness {
        let census = carrick_core::lifecycle::census(self);
        let host_claimed = self.host_birth_claimed_count();
        let (exiting, pool_blocker) = carrick_core::lifecycle::pool_readiness_census(
            self,
            |entry| {
                pool.iter()
                    .find(|(candidate, _)| *candidate == entry)
                    .map(|(_, control)| *control as &dyn carrick_core::lifecycle::MemberControl)
            },
            |entry| {
                self.identity(entry).and_then(|identity| {
                    carrick_core::terminal::ThreadBirthIdentity::from_parts(
                        carrick_core_abi::entry::EntryTaskKey::from_raw(u64::from(identity.tid)),
                        identity.birth,
                        carrick_core_abi::entry::EntryThreadGeneration::from_raw(
                            identity.thread_serial,
                        ),
                    )
                })
            },
        );
        let mut first = pool_blocker.map(ReadinessBlocker::Pool);
        if first.is_none() {
            for (index, slot) in self.host_born.iter().enumerate() {
                let state = slot.state.load(Ordering::Acquire);
                if matches!(state, 0 | 4) {
                    continue;
                }
                let identity = slot.identity();
                first = Some(ReadinessBlocker::HostBorn {
                    index,
                    state,
                    identity,
                    returned_exact: identity.is_some_and(|identity| {
                        self.host_birth_receipt_returned_exact(index, identity)
                    }),
                });
                break;
            }
        }
        ClosingReadiness {
            live: census.live,
            claimed: census.claimed,
            host_claimed,
            exiting,
            first,
        }
    }

    /// Record why the Closing owner is about to park instead of settling:
    /// the page inputs it saw and its first unreturned member observation
    /// (`None`: every receipt returned but `can_settle` was false). Written
    /// only on the owner's park path, under its process graph lock (the
    /// single writer), as a seqlock the census reads without waiting.
    pub fn record_closing_verdict(
        &self,
        failure: Option<carrick_core::terminal::ReadinessFailure>,
    ) {
        let census = carrick_core::lifecycle::census(self);
        self.closing_verdict.write(&ClosingVerdict::encode(
            census.live,
            census.claimed,
            failure,
        ));
    }

    /// The owner's last recorded verdict, if a consistent one is readable.
    pub fn closing_verdict(&self) -> ClosingVerdictRead {
        self.closing_verdict.read()
    }

    pub fn host_birth_receipt_returned(&self, index: usize) -> bool {
        self.host_born
            .get(index)
            .is_some_and(|slot| slot.state.load(Ordering::Acquire) == 4)
    }

    pub fn host_birth_claimed_count(&self) -> usize {
        self.host_birth_mutations.load(Ordering::SeqCst) as usize
            + self
                .host_born
                .iter()
                .filter(|slot| slot.state.load(Ordering::SeqCst) == 1)
                .count()
    }

    fn release_host_birth(
        &self,
        identity: carrick_core::terminal::ThreadBirthIdentity,
        expected: u32,
    ) -> bool {
        self.release_host_birth_with_hook(identity, expected, || {})
    }

    fn release_host_birth_with_hook(
        &self,
        identity: carrick_core::terminal::ThreadBirthIdentity,
        expected: u32,
        after_claim: impl FnOnce(),
    ) -> bool {
        self.host_birth_mutations.fetch_add(1, Ordering::SeqCst);
        after_claim();
        let released = self.host_born.iter().any(|slot| {
            if slot.identity() != Some(identity)
                || slot
                    .state
                    .compare_exchange(expected, 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
            {
                return false;
            }
            if self.gate().is_terminal() {
                slot.state.store(expected, Ordering::SeqCst);
                return false;
            }
            // The non-Closed read is the release linearization point. Closing
            // sees the mutation claim until this vacancy is published.
            slot.state.store(0, Ordering::SeqCst);
            true
        });
        self.host_birth_mutations.fetch_sub(1, Ordering::SeqCst);
        released
    }

    /// Adoption and normal host completion consume their exact slot until
    /// Closed. Fork/exec gates block new births, not already-born adoption.
    /// Closing retains every slot until settlement.
    pub fn release_adopted_host_birth(
        &self,
        identity: carrick_core::terminal::ThreadBirthIdentity,
    ) -> bool {
        self.release_host_birth(identity, 2)
    }

    pub fn release_completed_host_birth(
        &self,
        identity: carrick_core::terminal::ThreadBirthIdentity,
    ) -> bool {
        self.release_host_birth(identity, 4)
    }

    /// Whether EL1 may serve clone and exit (`CARRICK_EL1_THREADS`).
    pub fn serves_threads(&self) -> bool {
        self.serving.load(Ordering::Relaxed) & SERVING_THREADS != 0
    }

    /// Whether EL1 may serve the per-thread setup calls
    /// (`CARRICK_EL1_SIGMASK`).
    pub fn serves_sigmask(&self) -> bool {
        self.serving.load(Ordering::Relaxed) & SERVING_SIGMASK != 0
    }

    /// Stamp the executors of the carrier that maps this page. The carrier
    /// stamps before it publishes the page to EL1 (whose acquire of the page
    /// address orders this store), and a fork child inherits its parent's.
    pub fn publish_thread_executors(&self, executors: ThreadExecutors) {
        let stamp = match executors {
            ThreadExecutors::RootOnly => SERVING_EXECUTOR_STAMPED,
            ThreadExecutors::Siblings => SERVING_EXECUTOR_SIBLINGS_STAMP,
            ThreadExecutors::RingScheduled => SERVING_EXECUTOR_RING_STAMP,
        };
        let _ = self
            .serving
            .fetch_update(Ordering::Release, Ordering::Relaxed, |bits| {
                Some((bits & !SERVING_EXECUTOR_MASK) | stamp)
            });
    }

    /// The thread controls of the page's own pool entries, when the page is
    /// the head of a [`LifecycleSlot`]: the leader's spare first, then one
    /// per entry, as [`Self::pool_control`] reads them. `None` for a page
    /// built alone, whose owner keeps its controls elsewhere.
    pub fn slot_controls(&self) -> Option<&[ThreadControlSlot]> {
        if self.serving.load(Ordering::Acquire) & SERVING_LIFECYCLE_SLOT == 0 {
            return None;
        }
        // SAFETY: only `LifecycleSlot::with_hatches` builds a page with this
        // bit, and a slot hands its page out only by reference, so `self` is
        // the `page` field at offset 0 of a live `LifecycleSlot` that this
        // borrow keeps alive. A carrier maps the whole slot with its page.
        let slot = unsafe { &*core::ptr::from_ref(self).cast::<LifecycleSlot>() };
        Some(&slot.controls)
    }

    /// Begin an atomic owner handoff of this page's pool entries to the ring's
    /// native stock owner (#4114).
    ///
    /// Transitions `serving`'s stock-owner bits atomically from `Unclaimed` to
    /// `RingClaiming`:
    /// - `Ok(Some(claim))`: acquired exclusive `RingClaiming` claim. While
    ///   `claim` is live, host stocking refuses without mutating the page and
    ///   [`Self::ring_stocked`] stays `false`. Call [`RingStockClaim::commit`]
    ///   only after every fallible installation step has succeeded; dropping
    ///   the claim rolls `serving` back to `Unclaimed` byte-identically.
    /// - `Ok(None)`: another ring stock admission is currently in flight ("not
    ///   now", never an error); page left untouched.
    /// - `Err(RingStockRefusal)`: the page already has a committed stock owner;
    ///   page left untouched.
    pub fn begin_ring_stock_admission(
        &self,
        _proof: RingStockOwnerProof,
    ) -> Result<Option<RingStockClaim<'_>>, RingStockRefusal> {
        let result = self
            .serving
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                ((bits & SERVING_STOCK_OWNER_MASK) == 0)
                    .then_some(bits | SERVING_RING_STOCK_CLAIMING)
            });
        match result {
            Ok(_) => Ok(Some(RingStockClaim {
                page: self,
                committed: false,
            })),
            Err(bits) => {
                if bits & SERVING_HOST_STOCK != 0 {
                    Err(RingStockRefusal::HostStocked)
                } else if bits & SERVING_RING_STOCK != 0 {
                    Err(RingStockRefusal::AlreadyRingStocked)
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Whether the ring's native stock owner has committed ownership of this
    /// page's entries.
    pub fn ring_stocked(&self) -> bool {
        self.serving.load(Ordering::Acquire) & SERVING_RING_STOCK != 0
    }

    /// The ring took this process's leader for good: its admission switched
    /// the leader's record in on a resident seat (#4258).
    pub fn publish_ring_leader(&self) {
        self.serving
            .fetch_or(SERVING_RING_LEADER, Ordering::Release);
    }

    /// Whether the ring schedules this process's leader, so that no host
    /// thread retires it and no host ledger stocks its births.
    pub fn leader_is_ring_owned(&self) -> bool {
        self.serving.load(Ordering::Acquire) & SERVING_RING_LEADER != 0
    }

    /// Whether the host ledger has claimed stock ownership of this page.
    pub fn host_stocked(&self) -> bool {
        self.serving.load(Ordering::Acquire) & SERVING_HOST_STOCK != 0
    }

    /// Whether the host ledger may stock this page (neither ring-claimed nor
    /// ring-stocked).
    pub fn allows_host_stock(&self) -> bool {
        self.serving.load(Ordering::Acquire) & (SERVING_RING_STOCK | SERVING_RING_STOCK_CLAIMING)
            == 0
    }

    fn try_claim_host_stock(&self) -> bool {
        self.serving
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                if bits & (SERVING_RING_STOCK | SERVING_RING_STOCK_CLAIMING) != 0 {
                    return None;
                }
                Some(bits | SERVING_HOST_STOCK)
            })
            .is_ok()
    }

    /// The executors the mapping carrier published; unknown means refusal.
    pub fn thread_executors(&self) -> ThreadExecutors {
        match self.serving.load(Ordering::Acquire) & SERVING_EXECUTOR_MASK {
            SERVING_EXECUTOR_SIBLINGS_STAMP => ThreadExecutors::Siblings,
            SERVING_EXECUTOR_RING_STAMP => ThreadExecutors::RingScheduled,
            _ => ThreadExecutors::RootOnly,
        }
    }

    /// Publish the kernel-issued process leader before making this page visible.
    /// A fork child starts unstamped and receives its own namespace identity.
    pub fn publish_root_identity(
        &self,
        identity: carrick_core_abi::carrier_capabilities::RootIdentity,
    ) -> bool {
        let packed =
            (u64::from(identity.tid().get()) << 32) | u64::from(identity.namespace_pid().get());
        self.root_identity
            .compare_exchange(0, packed, Ordering::Release, Ordering::Relaxed)
            .is_ok()
    }

    pub fn root_identity(&self) -> Option<carrick_core_abi::carrier_capabilities::RootIdentity> {
        let packed = self.root_identity.load(Ordering::Acquire);
        carrick_core_abi::carrier_capabilities::RootIdentity::of_namespace(
            Some(packed as u32),
            Some((packed >> 32) as u32),
        )
    }

    /// Publish this process's owning PID namespace once (idempotent for the
    /// same namespace, refuses replacement).
    pub fn publish_visible_namespace(
        &self,
        namespace: carrick_sched_core::process::identity_allocator::VisibleNamespace,
    ) -> bool {
        let raw = namespace.raw().get();
        self.visible_namespace
            .compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire)
            .map_or_else(|current| current == raw, |_| true)
    }

    /// Read this process's owning PID namespace (`None` if unpublished).
    pub fn visible_namespace(
        &self,
    ) -> Option<carrick_sched_core::process::identity_allocator::VisibleNamespace> {
        core::num::NonZeroU64::new(self.visible_namespace.load(Ordering::Acquire))
            .and_then(carrick_sched_core::process::identity_allocator::VisibleNamespace::from_raw)
    }

    pub fn pending(&self) -> &PendingSummary {
        &self.pending
    }

    /// Bind the immutable host-side notification authority before publication.
    /// # Safety
    /// The page owner must retain this exact activity allocation for every
    /// access to the page, including accesses through carrier mappings.
    pub unsafe fn bind_host_activity(&self, activity: *const ThreadLedgerActivity) {
        self.ledger_host
            .store(activity.addr() as u64, Ordering::Release);
    }
    /// Bind a retained EL1-only mapping of the same activity authority.
    /// # Safety
    /// `address` must name the retained mapping of the host-bound activity
    /// and remain accessible in EL1 while any record names this page.
    pub unsafe fn bind_guest_activity(&self, address: u64) {
        self.ledger_guest.store(address, Ordering::Release);
    }
    pub fn guest_activity_address(&self) -> u64 {
        self.ledger_guest.load(Ordering::Acquire)
    }

    /// Publish the already-owned WaitChannel key before cancellation starts.
    /// The key publication and lookup join the live-count SeqCst order:
    /// the enrolling owner must observe settlement, or the settling member
    /// must observe this key. Acquire/release alone permits both to miss.
    /// The address is stored last so readers never observe a partial key.
    pub fn publish_exit_wait(&self, mm: carrick_core_abi::entry::EntryMmKey, address: u64) {
        self.exit_wait_mm.store(mm.raw(), Ordering::Relaxed);
        self.exit_wait_address.store(address, Ordering::SeqCst);
    }

    pub fn exit_wait(&self) -> Option<(carrick_core_abi::entry::EntryMmKey, u64)> {
        let address = self.exit_wait_address.load(Ordering::SeqCst);
        (address != 0).then(|| {
            (
                carrick_core_abi::entry::EntryMmKey::from_raw(
                    self.exit_wait_mm.load(Ordering::Relaxed),
                ),
                address,
            )
        })
    }

    pub fn clear_exit_wait(&self) {
        self.exit_wait_address.store(0, Ordering::SeqCst);
    }

    pub fn publish_exit_reservation_wait(
        &self,
        mm: carrick_core_abi::entry::EntryMmKey,
        address: u64,
    ) {
        self.exit_reservation_wait_mm
            .store(mm.raw(), Ordering::Relaxed);
        self.exit_reservation_wait_address
            .store(address, Ordering::SeqCst);
    }

    pub fn exit_reservation_wait(&self) -> Option<(carrick_core_abi::entry::EntryMmKey, u64)> {
        let address = self.exit_reservation_wait_address.load(Ordering::SeqCst);
        (address != 0).then(|| {
            (
                carrick_core_abi::entry::EntryMmKey::from_raw(
                    self.exit_reservation_wait_mm.load(Ordering::Relaxed),
                ),
                address,
            )
        })
    }

    pub fn clear_exit_reservation_wait(&self) {
        self.exit_reservation_wait_address
            .store(0, Ordering::SeqCst);
    }
    fn activity(&self) -> Option<&ThreadLedgerActivity> {
        // The host ledger settles only the entries it stocked; it stocks
        // none on a ring-stocked page, whose births and exits the ring's own
        // owner settles. Announcing them would leave the ledger's pending
        // count raised for good, and every registry read settling (#4114).
        if self.ring_stocked() {
            return None;
        }
        #[cfg(target_os = "none")]
        let address = self.ledger_guest.load(Ordering::Acquire);
        #[cfg(not(target_os = "none"))]
        let address = self.ledger_host.load(Ordering::Acquire);
        if address == 0 {
            return None;
        }
        // SAFETY: the immutable owner binding pins this exact allocation;
        // each execution lane uses its own address domain.
        Some(unsafe { &*(address as *const ThreadLedgerActivity) })
    }

    /// Publish a host-stocked entry's control binding while owning its
    /// `Reserved -> Stocking` CAS. Refuses without mutating the page if a ring
    /// stock claim is in flight or committed (#4118).
    pub fn bind_control_address(
        &self,
        entry: EntryRef,
        address: u64,
    ) -> Result<(), TransitionError> {
        if !self.allows_host_stock() {
            return Err(TransitionError::GateClosed(GateState::HostOnly));
        }
        let word = self
            .control_word(entry.index())
            .ok_or(TransitionError::NoSuchEntry)?;
        self.transition(
            entry,
            &[EntryState::Reserved],
            EntryState::Stocking,
            Ordering::AcqRel,
        )?;
        word.store(address, Ordering::Relaxed);
        self.transition(
            entry,
            &[EntryState::Stocking],
            EntryState::Reserved,
            Ordering::Release,
        )
    }
    pub fn control_address(&self, entry: EntryRef) -> Option<u64> {
        self.identity(entry)?;
        Some(self.control_word(entry.index())?.load(Ordering::Acquire))
    }

    fn entry(&self, index: usize) -> Result<&PoolEntry, TransitionError> {
        match self.entries.get(index) {
            Some(entry) => Ok(entry),
            None => {
                let (segment, index) = self
                    .extension_slot(index)
                    .ok_or(TransitionError::NoSuchEntry)?;
                Ok(&segment.entries[index])
            }
        }
    }

    /// Shared state-machine transition for host `stock`, ring `stock_ring_entry`,
    /// and `Lifecycle::reserve_stock`: validates index and stockable entry state,
    /// wins the `Stocking` CAS, then claims host stock (when `claim_host`,
    /// restoring the entry exactly if a ring owner refuses it), and (when
    /// `payload` is `Some`) publishes the entry's identity/control and moves
    /// `Stocking -> Reserved` (#4118).
    ///
    /// Host `stock` / `reserve_stock` intentionally do not check the gate: under
    /// Carrick's Dekker lifecycle protocol, host replenishment may race a closing
    /// gate and EL1 `claim` backs out on a closed gate. `stock_ring_entry` checks
    /// `GateState::Open` before calling here.
    fn stock_or_reserve(
        &self,
        index: usize,
        claim_host: bool,
        payload: Option<(EntryIdentity, u64)>,
    ) -> Result<EntryRef, TransitionError> {
        let e = self.entry(index)?;
        let control_word = if payload.is_some() {
            Some(
                self.control_word(index)
                    .ok_or(TransitionError::NoSuchEntry)?,
            )
        } else {
            None
        };
        let cur = e.state.load(Ordering::Acquire);
        let (generation, state) = unpack(cur);
        if !matches!(
            state,
            EntryState::Vacant | EntryState::Reaped | EntryState::Revoked
        ) {
            return Err(TransitionError::WrongState(state));
        }
        let next = generation + 1;
        // A competing stock writer may run here, between the state read and
        // the CAS; the witness injects one at exactly this point.
        #[cfg(test)]
        stock_interleave::before_entry_cas(self, index);
        // The entry CAS is the last validation, and it mutates nothing when it
        // loses: only a won `Stocking` custody may claim host stock ownership,
        // so a lost CAS can never leave the page host-claimed with nothing
        // stocked (validate, then mutate).
        e.state
            .compare_exchange(
                cur,
                pack(next, EntryState::Stocking),
                Ordering::Acquire,
                Ordering::Acquire,
            )
            .map_err(|now| TransitionError::WrongState(unpack(now).1))?;
        if claim_host && !self.try_claim_host_stock() {
            // A ring stock admission owns or is claiming the page. This call
            // holds the entry's exclusive `Stocking` custody and issued no
            // reference to `next`: give the entry back byte-identical.
            let restored = e.state.compare_exchange(
                pack(next, EntryState::Stocking),
                cur,
                Ordering::Release,
                Ordering::Relaxed,
            );
            debug_assert!(restored.is_ok(), "Stocking custody is exclusive");
            return Err(TransitionError::GateClosed(GateState::HostOnly));
        }
        let reference = EntryRef::new(index as u32, next);
        if let Some((identity, control_va)) = payload {
            e.tid.store(identity.tid, Ordering::Relaxed);
            if let Some(word) = control_word {
                word.store(control_va, Ordering::Relaxed);
            }
            e.visible_tid.store(identity.visible_tid, Ordering::Relaxed);
            e.thread_serial
                .store(identity.thread_serial, Ordering::Relaxed);
            e.uid_credit.store(identity.uid_credit, Ordering::Relaxed);
            e.birth.store(identity.birth, Ordering::Relaxed);
            e.state
                .store(pack(next, EntryState::Reserved), Ordering::Release);
        }
        Ok(reference)
    }

    /// Kernel: issue `identity` into a `Vacant`, `Reaped` or `Revoked` entry,
    /// bumping the generation. Returns the reference to the new incarnation.
    ///
    /// Synchronizes atomically against ring-stock admission: refuses without
    /// mutating the page if the slot is not stockable or a ring stock claim is
    /// in flight or committed, and claims host-stock ownership
    /// (`SERVING_HOST_STOCK`) before publishing.
    pub fn stock(
        &self,
        index: usize,
        identity: EntryIdentity,
    ) -> Result<EntryRef, TransitionError> {
        self.stock_or_reserve(index, true, Some((identity, 0)))
    }

    /// Ring stock owner: publish `identity` and its retained `control` address
    /// as one stock entry on this exact ring-stocked page (#4114, #4118).
    ///
    /// Requires the committed [`RingStockOwner`] capability returned by
    /// [`RingStockClaim::commit`] for this exact page; refuses without mutating
    /// the page if `owner` belongs to another page, the page is not committed
    /// as ring-stocked, or the gate is not `Open`.
    ///
    /// The old unauthenticated `stock_with_control` bypass no longer exists,
    /// and safe external code cannot supply a forged `RingStockOwner`:
    /// ```compile_fail,E0599
    /// use carrick_el1_abi::thread_lifecycle::{EntryIdentity, ThreadLifecyclePage};
    /// fn bypass(page: &ThreadLifecyclePage, identity: EntryIdentity) {
    ///     let _ = page.stock_with_control(0, identity, None);
    /// }
    /// ```
    /// ```compile_fail,E0308
    /// use carrick_el1_abi::thread_lifecycle::{EntryIdentity, ThreadLifecyclePage};
    /// fn forged(page: &ThreadLifecyclePage, identity: EntryIdentity) {
    ///     let _ = page.stock_ring_entry(&(), 0, identity, carrick_guest_arch::KernelVa::new(0x1000));
    /// }
    /// ```
    pub fn stock_ring_entry(
        &self,
        owner: &RingStockOwner<'_>,
        index: usize,
        identity: EntryIdentity,
        control: carrick_guest_arch::KernelVa,
    ) -> Result<EntryRef, TransitionError> {
        if !owner.is_for(self)
            || (self.serving.load(Ordering::Acquire) & SERVING_STOCK_OWNER_MASK)
                != SERVING_RING_STOCK
        {
            return Err(TransitionError::GateClosed(GateState::HostOnly));
        }
        let gate = self.gate();
        if gate != GateState::Open {
            return Err(TransitionError::GateClosed(gate));
        }
        self.stock_or_reserve(index, false, Some((identity, control.raw())))
    }

    /// EL1 clone: record the Born payload and move `Claimed -> Born`.
    pub fn record_born(
        &self,
        claim: ClaimedEntry,
        record: BornRecord,
    ) -> Result<EntryRef, carrick_core::lifecycle::BirthRefusal> {
        let r = claim.entry();
        let e = match self.entry(r.index()) {
            Ok(entry) => entry,
            Err(error) => return Err(carrick_core::lifecycle::BirthRefusal::new(error, claim)),
        };
        e.caller_task.store(record.caller_task, Ordering::Relaxed);
        e.caller_serial
            .store(record.caller_serial, Ordering::Relaxed);
        e.clone_flags.store(record.clone_flags, Ordering::Relaxed);
        e.clear_child_tid
            .store(record.clear_child_tid, Ordering::Relaxed);
        e.blocked.store(record.blocked.0, Ordering::Relaxed);
        self.complete_birth(claim)
    }

    /// Identity of a reference, read after an acquire of its state. `None` if
    /// the reference is stale or the entry is not past `Stocking`.
    pub fn identity(&self, r: EntryRef) -> Option<EntryIdentity> {
        let e = self.entry(r.index()).ok()?;
        let (generation, state) = unpack(e.state.load(Ordering::Acquire));
        if generation != r.generation()
            || matches!(state, EntryState::Vacant | EntryState::Stocking)
        {
            return None;
        }
        Some(EntryIdentity {
            tid: e.tid.load(Ordering::Relaxed),
            visible_tid: e.visible_tid.load(Ordering::Relaxed),
            thread_serial: e.thread_serial.load(Ordering::Relaxed),
            uid_credit: e.uid_credit.load(Ordering::Relaxed),
            birth: e.birth.load(Ordering::Relaxed)?,
        })
    }

    #[inline(never)]
    pub fn entry_ref_for_visible_tid(&self, visible_tid: u32) -> Option<EntryRef> {
        if visible_tid == 0 {
            return None;
        }
        for index in 0..Lifecycle::entry_count(self) {
            let entry = self.entry(index).ok()?;
            let (generation, state) = unpack(entry.state.load(Ordering::Acquire));
            if matches!(state, EntryState::Vacant | EntryState::Stocking) {
                continue;
            }
            if entry.visible_tid.load(Ordering::Relaxed) == visible_tid {
                return Some(EntryRef::new(index as u32, generation));
            }
        }
        None
    }

    /// Born record of a `Born`, `Published`, `ExitedInZone` or `Reaped`
    /// incarnation. `None` for any other state or a stale reference.
    pub fn born_record(&self, r: EntryRef) -> Option<BornRecord> {
        let e = self.entry(r.index()).ok()?;
        let (generation, state) = unpack(e.state.load(Ordering::Acquire));
        if generation != r.generation()
            || !matches!(
                state,
                EntryState::Born
                    | EntryState::ExitingBorn
                    | EntryState::ExitingPublished
                    | EntryState::Published
                    | EntryState::ExitedInZone
                    | EntryState::Reaped
            )
        {
            return None;
        }
        Some(BornRecord {
            caller_task: e.caller_task.load(Ordering::Relaxed),
            caller_serial: e.caller_serial.load(Ordering::Relaxed),
            clone_flags: e.clone_flags.load(Ordering::Relaxed),
            clear_child_tid: e.clear_child_tid.load(Ordering::Relaxed),
            blocked: BlockedMask(e.blocked.load(Ordering::Relaxed)),
        })
    }
}
impl Lifecycle for ThreadLifecyclePage {
    fn stock_order(&self, entry: EntryRef) -> Option<u64> {
        // Both stock owners issue thread serials in order.
        self.identity(entry).map(|identity| identity.thread_serial)
    }
    fn terminal_notification(&self) -> Option<carrick_core::terminal::TerminalNotification> {
        let (mm, address) = self.exit_wait()?;
        Some(carrick_core::terminal::TerminalNotification {
            mm,
            address: core::num::NonZeroU64::new(address)?,
        })
    }
    fn exit_reservation_notification(
        &self,
    ) -> Option<carrick_core::terminal::TerminalNotification> {
        let (mm, address) = self.exit_reservation_wait()?;
        Some(carrick_core::terminal::TerminalNotification {
            mm,
            address: core::num::NonZeroU64::new(address)?,
        })
    }
    fn process_exit_custody(&self) -> &carrick_core::terminal::ProcessExitCustody {
        &self.terminal
    }
    fn host_birth_receipt_returned_exact(
        &self,
        index: usize,
        identity: carrick_core::terminal::ThreadBirthIdentity,
    ) -> bool {
        self.host_birth_identity(index) == Some(identity) && self.host_birth_receipt_returned(index)
    }
    fn host_claimed_count(&self) -> usize {
        self.host_birth_claimed_count()
    }
    fn gate_word(&self) -> &AtomicU32 {
        &self.gate
    }
    fn live_word(&self) -> &AtomicU64 {
        &self.live
    }
    fn entry_count(&self) -> usize {
        THREAD_POOL_ENTRIES + THREAD_POOL_SEGMENT_ENTRIES * self.segments()
    }
    fn entry_word(&self, index: usize) -> Option<&AtomicEntry> {
        self.entry(index).ok().map(|entry| &entry.state)
    }
    fn reserve_stock(&self, index: usize) -> Result<EntryRef, TransitionError> {
        self.stock_or_reserve(index, true, None)
    }
    fn activity(&self) -> Option<&ThreadLedgerActivity> {
        self.activity()
    }
}
impl Default for ThreadLifecyclePage {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic interleaving for the stock CAS-order witness: runs one
/// competing writer, on the calling thread, after `stock_or_reserve` read its
/// entry's state and immediately before its entry CAS (#4118).
#[cfg(test)]
pub(crate) mod stock_interleave {
    extern crate std;
    use core::cell::RefCell;
    use std::boxed::Box;

    type Writer = Box<dyn FnOnce(&super::ThreadLifecyclePage, usize)>;

    std::thread_local! {
        static BEFORE_ENTRY_CAS: RefCell<Option<Writer>> = const { RefCell::new(None) };
    }

    /// Arm `writer` for the next stock on this thread. It is taken before it
    /// runs, so a stock it performs itself is not interleaved again.
    pub(crate) fn arm(writer: impl FnOnce(&super::ThreadLifecyclePage, usize) + 'static) {
        BEFORE_ENTRY_CAS.with(|hook| *hook.borrow_mut() = Some(Box::new(writer)));
    }

    pub(super) fn before_entry_cas(page: &super::ThreadLifecyclePage, index: usize) {
        let writer = BEFORE_ENTRY_CAS.with(|hook| hook.borrow_mut().take());
        if let Some(writer) = writer {
            writer(page, index);
        }
    }
}

/// Layout facts folded into the image ABI layout hash.
pub const THREAD_LIFECYCLE_LAYOUT_FACTS: [u64; 61] = [
    THREAD_LIFECYCLE_PROTOCOL_VERSION,
    core::mem::offset_of!(PoolEntry, birth) as u64,
    core::mem::offset_of!(ThreadLifecyclePage, terminal) as u64,
    core::mem::size_of::<ThreadLedgerActivity>() as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, ledger_host) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, ledger_guest) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, controls) as u64,
    THREAD_POOL_ENTRIES as u64,
    core::mem::size_of::<ThreadLifecyclePage>() as u64,
    core::mem::align_of::<ThreadLifecyclePage>() as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, gate) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, live) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, pending) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, entries) as u64,
    core::mem::size_of::<PoolEntry>() as u64,
    core::mem::size_of::<ThreadControlSlot>() as u64,
    ::core::mem::offset_of!(ThreadControlSlot, visible_tid) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, host_waits) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, alt_seq) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, robust_head) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, clear_child_tid) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, entry) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, pending) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, native_pending) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, native_pending_writer) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, in_zone_standard_pending) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, zone_seq) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, zone_incarnation) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, zone_id) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, serving) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, root_identity) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, retired_task) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, retired_birth) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, retired_thread) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, birth_task) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, birth_serial) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, birth_thread) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, exit_wait_mm) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, exit_wait_address) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, host_exit_requested) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, host_born) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, host_birth_mutations) as u64,
    ::core::mem::size_of::<HostBornMember>() as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, closing_verdict) as u64,
    ::core::mem::size_of::<ClosingVerdictRecord>() as u64,
    ::core::mem::offset_of!(ThreadControlSlot, affinity) as u64,
    ::core::mem::size_of::<carrick_core::affinity::AffinityAuthority>() as u64,
    ::core::mem::offset_of!(ThreadControlSlot, affinity_host_alias) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, affinity_guest_alias) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, extension_host) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, extension_guest) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, extension_segments) as u64,
    THREAD_POOL_SEGMENT_ENTRIES as u64,
    ::core::mem::size_of::<ThreadLifecycleSegment>() as u64,
    ::core::mem::offset_of!(ThreadLifecycleSegment, controls) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, exit_reservation_wait_mm) as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, exit_reservation_wait_address) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, credentials) as u64,
    core::mem::size_of::<PublishedCredentials>() as u64,
    ::core::mem::offset_of!(ThreadLifecyclePage, visible_namespace) as u64,
    ::core::mem::offset_of!(ThreadControlSlot, native_given) as u64,
];

const _: () = {
    // Literal wire layout pinned for both AArch64 EL1 and x86 CPL0 images.
    assert!(core::mem::size_of::<LifecycleDecline>() == 8);
    assert!(core::mem::align_of::<LifecycleDecline>() == 8);

    assert!(core::mem::size_of::<BlockedMask>() == 8);
    assert!(core::mem::align_of::<BlockedMask>() == 8);
    assert!(core::mem::offset_of!(BlockedMask, 0) == 0);

    assert!(core::mem::size_of::<PendingSignals>() == 8);
    assert!(core::mem::align_of::<PendingSignals>() == 8);
    assert!(core::mem::offset_of!(PendingSignals, 0) == 0);

    assert!(core::mem::size_of::<InZoneStandardPending>() == 4);
    assert!(core::mem::align_of::<InZoneStandardPending>() == 4);
    assert!(core::mem::offset_of!(InZoneStandardPending, 0) == 0);

    assert!(core::mem::size_of::<PendingSummary>() == 8);
    assert!(core::mem::align_of::<PendingSummary>() == 8);
    assert!(core::mem::offset_of!(PendingSummary, 0) == 0);

    assert!(core::mem::size_of::<PoolEntry>() == 80);
    assert!(core::mem::align_of::<PoolEntry>() == 16);
    assert!(core::mem::offset_of!(PoolEntry, state) == 0);
    assert!(core::mem::offset_of!(PoolEntry, tid) == 8);
    assert!(core::mem::offset_of!(PoolEntry, visible_tid) == 12);
    assert!(core::mem::offset_of!(PoolEntry, thread_serial) == 16);
    assert!(core::mem::offset_of!(PoolEntry, uid_credit) == 24);
    assert!(core::mem::offset_of!(PoolEntry, caller_task) == 32);
    assert!(core::mem::offset_of!(PoolEntry, caller_serial) == 40);
    assert!(core::mem::offset_of!(PoolEntry, clone_flags) == 48);
    assert!(core::mem::offset_of!(PoolEntry, clear_child_tid) == 56);
    assert!(core::mem::offset_of!(PoolEntry, blocked) == 64);
    assert!(core::mem::offset_of!(PoolEntry, birth) == 72);

    assert!(core::mem::size_of::<ThreadControlSlot>() == 512);
    assert!(core::mem::align_of::<ThreadControlSlot>() == 64);
    assert!(core::mem::offset_of!(ThreadControlSlot, visible_tid) == 0);
    assert!(core::mem::offset_of!(ThreadControlSlot, host_waits) == 4);
    assert!(core::mem::offset_of!(ThreadControlSlot, fault_address) == 8);
    assert!(core::mem::offset_of!(ThreadControlSlot, fault_code) == 16);
    assert!(core::mem::offset_of!(ThreadControlSlot, fault_signal) == 20);
    assert!(core::mem::offset_of!(ThreadControlSlot, blocked) == 24);
    assert!(core::mem::offset_of!(ThreadControlSlot, forwarded_saved_mask) == 32);
    assert!(core::mem::offset_of!(ThreadControlSlot, forwarded_mask_armed) == 40);
    assert!(core::mem::offset_of!(ThreadControlSlot, alt_seq) == 48);
    assert!(core::mem::offset_of!(ThreadControlSlot, alt_sp) == 56);
    assert!(core::mem::offset_of!(ThreadControlSlot, alt_size) == 64);
    assert!(core::mem::offset_of!(ThreadControlSlot, alt_flags) == 72);
    assert!(core::mem::offset_of!(ThreadControlSlot, robust_len) == 76);
    assert!(core::mem::offset_of!(ThreadControlSlot, robust_head) == 80);
    assert!(core::mem::offset_of!(ThreadControlSlot, clear_child_tid) == 88);
    assert!(core::mem::offset_of!(ThreadControlSlot, entry) == 96);
    assert!(core::mem::offset_of!(ThreadControlSlot, pending) == 104);
    assert!(core::mem::offset_of!(ThreadControlSlot, zone_seq) == 112);
    assert!(core::mem::offset_of!(ThreadControlSlot, zone_incarnation) == 120);
    assert!(core::mem::offset_of!(ThreadControlSlot, zone_id) == 128);
    assert!(core::mem::offset_of!(ThreadControlSlot, host_exit_requested) == 132);
    assert!(core::mem::offset_of!(ThreadControlSlot, retired_task) == 136);
    assert!(core::mem::offset_of!(ThreadControlSlot, retired_birth) == 144);
    assert!(core::mem::offset_of!(ThreadControlSlot, retired_thread) == 152);
    assert!(core::mem::offset_of!(ThreadControlSlot, birth_task) == 160);
    assert!(core::mem::offset_of!(ThreadControlSlot, birth_serial) == 168);
    assert!(core::mem::offset_of!(ThreadControlSlot, birth_thread) == 176);
    assert!(core::mem::offset_of!(ThreadControlSlot, non_interrupting) == 184);
    assert!(core::mem::offset_of!(ThreadControlSlot, native_pending) == 192);
    assert!(core::mem::offset_of!(ThreadControlSlot, native_pending_writer) == 200);
    assert!(core::mem::offset_of!(ThreadControlSlot, in_zone_standard_pending) == 204);
    assert!(core::mem::offset_of!(ThreadControlSlot, affinity) == 208);
    assert!(core::mem::offset_of!(ThreadControlSlot, affinity_host_alias) == 240);
    assert!(core::mem::offset_of!(ThreadControlSlot, affinity_guest_alias) == 248);
    assert!(core::mem::offset_of!(ThreadControlSlot, release_waiter) == 256);
    assert!(core::mem::offset_of!(ThreadControlSlot, service) == 320);
    assert!(core::mem::offset_of!(ThreadControlSlot, job_stop) == 448);
    assert!(core::mem::offset_of!(ThreadControlSlot, native_given) == 456);

    assert!(core::mem::size_of::<ClosingVerdictRecord>() == 88);
    assert!(core::mem::align_of::<ClosingVerdictRecord>() == 8);
    assert!(core::mem::offset_of!(ClosingVerdictRecord, seq) == 0);
    assert!(core::mem::offset_of!(ClosingVerdictRecord, words) == 8);

    assert!(core::mem::size_of::<HostBornMember>() == 32);
    assert!(core::mem::align_of::<HostBornMember>() == 8);
    assert!(core::mem::offset_of!(HostBornMember, task) == 0);
    assert!(core::mem::offset_of!(HostBornMember, birth) == 8);
    assert!(core::mem::offset_of!(HostBornMember, thread) == 16);
    assert!(core::mem::offset_of!(HostBornMember, state) == 24);

    const PAGE_LIVE_OFFSET: usize = ::core::mem::offset_of!(ThreadLifecyclePage, live);
    assert!(core::mem::size_of::<ThreadLifecyclePage>() == 4096);
    assert!(core::mem::align_of::<ThreadLifecyclePage>() == 4096);
    assert!(::core::mem::offset_of!(ThreadLifecyclePage, gate) == 0);
    assert!(PAGE_LIVE_OFFSET == 8);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, pending) == 16);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, entries) == 32);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, serving) == 672);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, root_identity) == 680);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, ledger_host) == 688);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, ledger_guest) == 696);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, controls) == 704);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, exit_wait_mm) == 768);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, exit_wait_address) == 776);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, host_born) == 784);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, host_birth_mutations) == 1040);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, terminal) == 1044);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, closing_verdict) == 1056);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, extension_host) == 1144);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, extension_guest) == 1152);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, extension_segments) == 1160);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, exit_reservation_wait_mm) == 1168);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, exit_reservation_wait_address) == 1176);
    assert!(core::mem::offset_of!(ThreadControlSlot, credentials) == 272);
    assert!(core::mem::size_of::<PublishedCredentials>() == 48);
    assert!(core::mem::align_of::<PublishedCredentials>() == 8);
    assert!(core::mem::offset_of!(ThreadLifecyclePage, visible_namespace) == 1184);

    assert!(core::mem::size_of::<ThreadLifecycleSegment>() == 9664);
    assert!(core::mem::align_of::<ThreadLifecycleSegment>() == 64);
    assert!(core::mem::offset_of!(ThreadLifecycleSegment, next_host) == 0);
    assert!(core::mem::offset_of!(ThreadLifecycleSegment, next_guest) == 8);
    assert!(core::mem::offset_of!(ThreadLifecycleSegment, entries) == 16);
    assert!(core::mem::offset_of!(ThreadLifecycleSegment, control_addresses) == 1296);
    assert!(core::mem::offset_of!(ThreadLifecycleSegment, controls) == 1472);
};

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for InZoneStandardPending {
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
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for PendingSummary {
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
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for PoolEntry {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                tid: _,
                visible_tid: _,
                thread_serial: _,
                uid_credit: _,
                caller_task: _,
                caller_serial: _,
                clone_flags: _,
                clear_child_tid: _,
                blocked: _,
                birth: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.tid,
            base_offset + ::core::mem::offset_of!(Self, tid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.visible_tid,
            base_offset + ::core::mem::offset_of!(Self, visible_tid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.thread_serial,
            base_offset + ::core::mem::offset_of!(Self, thread_serial) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.uid_credit,
            base_offset + ::core::mem::offset_of!(Self, uid_credit) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.caller_task,
            base_offset + ::core::mem::offset_of!(Self, caller_task) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.caller_serial,
            base_offset + ::core::mem::offset_of!(Self, caller_serial) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.clone_flags,
            base_offset + ::core::mem::offset_of!(Self, clone_flags) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.clear_child_tid,
            base_offset + ::core::mem::offset_of!(Self, clear_child_tid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.blocked,
            base_offset + ::core::mem::offset_of!(Self, blocked) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.birth,
            base_offset + ::core::mem::offset_of!(Self, birth) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ClosingVerdictRecord {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self { seq: _, words: _ } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.seq,
            base_offset + ::core::mem::offset_of!(Self, seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.words,
            base_offset + ::core::mem::offset_of!(Self, words) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for HostBornMember {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                task: _,
                birth: _,
                thread: _,
                state: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.task,
            base_offset + ::core::mem::offset_of!(Self, task) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.birth,
            base_offset + ::core::mem::offset_of!(Self, birth) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.thread,
            base_offset + ::core::mem::offset_of!(Self, thread) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ThreadControlSlot {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                visible_tid: _,
                host_waits: _,
                fault_address: _,
                fault_code: _,
                fault_signal: _,
                blocked: _,
                forwarded_saved_mask: _,
                forwarded_mask_armed: _,
                alt_seq: _,
                alt_sp: _,
                alt_size: _,
                alt_flags: _,
                robust_len: _,
                robust_head: _,
                clear_child_tid: _,
                entry: _,
                pending: _,
                zone_seq: _,
                zone_incarnation: _,
                zone_id: _,
                host_exit_requested: _,
                retired_task: _,
                retired_birth: _,
                retired_thread: _,
                birth_task: _,
                birth_serial: _,
                birth_thread: _,
                non_interrupting: _,
                native_pending: _,
                native_pending_writer: _,
                in_zone_standard_pending: _,
                affinity: _,
                affinity_host_alias: _,
                affinity_guest_alias: _,
                release_waiter: _,
                credentials: _,
                service: _,
                job_stop: _,
                native_given: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.visible_tid,
            base_offset + ::core::mem::offset_of!(Self, visible_tid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_waits,
            base_offset + ::core::mem::offset_of!(Self, host_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_address,
            base_offset + ::core::mem::offset_of!(Self, fault_address) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_code,
            base_offset + ::core::mem::offset_of!(Self, fault_code) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_signal,
            base_offset + ::core::mem::offset_of!(Self, fault_signal) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.blocked,
            base_offset + ::core::mem::offset_of!(Self, blocked) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.forwarded_saved_mask,
            base_offset + ::core::mem::offset_of!(Self, forwarded_saved_mask) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.forwarded_mask_armed,
            base_offset + ::core::mem::offset_of!(Self, forwarded_mask_armed) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.alt_seq,
            base_offset + ::core::mem::offset_of!(Self, alt_seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.alt_sp,
            base_offset + ::core::mem::offset_of!(Self, alt_sp) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.alt_size,
            base_offset + ::core::mem::offset_of!(Self, alt_size) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.alt_flags,
            base_offset + ::core::mem::offset_of!(Self, alt_flags) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.robust_len,
            base_offset + ::core::mem::offset_of!(Self, robust_len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.robust_head,
            base_offset + ::core::mem::offset_of!(Self, robust_head) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.clear_child_tid,
            base_offset + ::core::mem::offset_of!(Self, clear_child_tid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entry,
            base_offset + ::core::mem::offset_of!(Self, entry) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.pending,
            base_offset + ::core::mem::offset_of!(Self, pending) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.zone_seq,
            base_offset + ::core::mem::offset_of!(Self, zone_seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.zone_incarnation,
            base_offset + ::core::mem::offset_of!(Self, zone_incarnation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.zone_id,
            base_offset + ::core::mem::offset_of!(Self, zone_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_exit_requested,
            base_offset + ::core::mem::offset_of!(Self, host_exit_requested) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retired_task,
            base_offset + ::core::mem::offset_of!(Self, retired_task) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retired_birth,
            base_offset + ::core::mem::offset_of!(Self, retired_birth) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retired_thread,
            base_offset + ::core::mem::offset_of!(Self, retired_thread) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.birth_task,
            base_offset + ::core::mem::offset_of!(Self, birth_task) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.birth_serial,
            base_offset + ::core::mem::offset_of!(Self, birth_serial) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.birth_thread,
            base_offset + ::core::mem::offset_of!(Self, birth_thread) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.non_interrupting,
            base_offset + ::core::mem::offset_of!(Self, non_interrupting) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.native_pending,
            base_offset + ::core::mem::offset_of!(Self, native_pending) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.native_pending_writer,
            base_offset + ::core::mem::offset_of!(Self, native_pending_writer) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.in_zone_standard_pending,
            base_offset + ::core::mem::offset_of!(Self, in_zone_standard_pending) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.affinity,
            base_offset + ::core::mem::offset_of!(Self, affinity) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.affinity_host_alias,
            base_offset + ::core::mem::offset_of!(Self, affinity_host_alias) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.affinity_guest_alias,
            base_offset + ::core::mem::offset_of!(Self, affinity_guest_alias) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.release_waiter,
            base_offset + ::core::mem::offset_of!(Self, release_waiter) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.credentials,
            base_offset + ::core::mem::offset_of!(Self, credentials) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.service,
            base_offset + ::core::mem::offset_of!(Self, service) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.job_stop,
            base_offset + ::core::mem::offset_of!(Self, job_stop) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.native_given,
            base_offset + ::core::mem::offset_of!(Self, native_given) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for PublishedCredentials {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _ = |value: &Self| {
            let Self {
                seq: _,
                ruid: _,
                euid: _,
                suid: _,
                fsuid: _,
                rgid: _,
                egid: _,
                sgid: _,
                fsgid: _,
                dumpable: _,
                cap_flags: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.seq,
            base_offset + ::core::mem::offset_of!(Self, seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ruid,
            base_offset + ::core::mem::offset_of!(Self, ruid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.euid,
            base_offset + ::core::mem::offset_of!(Self, euid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.suid,
            base_offset + ::core::mem::offset_of!(Self, suid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fsuid,
            base_offset + ::core::mem::offset_of!(Self, fsuid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.rgid,
            base_offset + ::core::mem::offset_of!(Self, rgid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.egid,
            base_offset + ::core::mem::offset_of!(Self, egid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.sgid,
            base_offset + ::core::mem::offset_of!(Self, sgid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fsgid,
            base_offset + ::core::mem::offset_of!(Self, fsgid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.dumpable,
            base_offset + ::core::mem::offset_of!(Self, dumpable) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.cap_flags,
            base_offset + ::core::mem::offset_of!(Self, cap_flags) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ThreadLifecyclePage {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                gate: _,
                live: _,
                pending: _,
                entries: _,
                serving: _,
                root_identity: _,
                ledger_host: _,
                ledger_guest: _,
                controls: _,
                exit_wait_mm: _,
                exit_wait_address: _,
                host_born: _,
                host_birth_mutations: _,
                terminal: _,
                closing_verdict: _,
                extension_host: _,
                extension_guest: _,
                extension_segments: _,
                exit_reservation_wait_mm: _,
                exit_reservation_wait_address: _,
                visible_namespace: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.gate,
            base_offset + ::core::mem::offset_of!(Self, gate) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.live,
            base_offset + ::core::mem::offset_of!(Self, live) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.pending,
            base_offset + ::core::mem::offset_of!(Self, pending) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entries,
            base_offset + ::core::mem::offset_of!(Self, entries) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.serving,
            base_offset + ::core::mem::offset_of!(Self, serving) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.root_identity,
            base_offset + ::core::mem::offset_of!(Self, root_identity) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ledger_host,
            base_offset + ::core::mem::offset_of!(Self, ledger_host) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ledger_guest,
            base_offset + ::core::mem::offset_of!(Self, ledger_guest) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.controls,
            base_offset + ::core::mem::offset_of!(Self, controls) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exit_wait_mm,
            base_offset + ::core::mem::offset_of!(Self, exit_wait_mm) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exit_wait_address,
            base_offset + ::core::mem::offset_of!(Self, exit_wait_address) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_born,
            base_offset + ::core::mem::offset_of!(Self, host_born) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_birth_mutations,
            base_offset + ::core::mem::offset_of!(Self, host_birth_mutations) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.terminal,
            base_offset + ::core::mem::offset_of!(Self, terminal) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.closing_verdict,
            base_offset + ::core::mem::offset_of!(Self, closing_verdict) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.extension_host,
            base_offset + ::core::mem::offset_of!(Self, extension_host) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.extension_guest,
            base_offset + ::core::mem::offset_of!(Self, extension_guest) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.extension_segments,
            base_offset + ::core::mem::offset_of!(Self, extension_segments) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exit_reservation_wait_mm,
            base_offset + ::core::mem::offset_of!(Self, exit_reservation_wait_mm) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exit_reservation_wait_address,
            base_offset + ::core::mem::offset_of!(Self, exit_reservation_wait_address) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.visible_namespace,
            base_offset + ::core::mem::offset_of!(Self, visible_namespace) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ThreadLifecycleSegment {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                next_host: _,
                next_guest: _,
                entries: _,
                control_addresses: _,
                controls: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.next_host,
            base_offset + ::core::mem::offset_of!(Self, next_host) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.next_guest,
            base_offset + ::core::mem::offset_of!(Self, next_guest) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entries,
            base_offset + ::core::mem::offset_of!(Self, entries) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.control_addresses,
            base_offset + ::core::mem::offset_of!(Self, control_addresses) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.controls,
            base_offset + ::core::mem::offset_of!(Self, controls) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    #[test]
    fn closing_verdict_renders_the_owners_last_not_ready_observation() {
        use carrick_core::lifecycle::MemberExitKind;
        use carrick_core::terminal::{ReadinessFailure, ThreadBirthIdentity};
        use carrick_core_abi::entry::{EntryTaskKey, EntryThreadGeneration};
        use std::string::ToString;
        let page = super::ThreadLifecyclePage::new();
        assert_eq!(page.closing_verdict().to_string(), "owner_verdict=none");
        let receipt = |execution| {
            ThreadBirthIdentity::from_parts(
                EntryTaskKey::from_raw(2),
                carrick_core_abi::entry::BirthSerial::of_task(
                    carrick_sched_core::process::TaskSerial::from_raw_u64(execution).unwrap(),
                ),
                EntryThreadGeneration::from_raw(43),
            )
            .unwrap()
        };
        page.record_closing_verdict(Some(ReadinessFailure::Adopted {
            position: 0,
            kind: MemberExitKind::HostRetiring,
            observed: Some(receipt(5).retirement()),
            expected: receipt(4263),
        }));
        assert_eq!(
            page.closing_verdict().to_string(),
            "owner_verdict live=1 claimed=0 first=Adopted position=0 exit_kind=HostRetiring \
             observed=(2,5,43) expected=(2,4263,43)"
        );
        assert!(page.release_live(0).is_ok());
        page.record_closing_verdict(Some(ReadinessFailure::MemberSet {
            observed_pool: 0,
            observed_host: 2,
            expected_pool: 0,
            expected_host: 1,
        }));
        assert_eq!(
            page.closing_verdict().to_string(),
            "owner_verdict live=0 claimed=0 first=MemberSet observed_pool=0 observed_host=2 \
             expected_pool=0 expected_host=1"
        );
        page.record_closing_verdict(None);
        assert_eq!(
            page.closing_verdict().to_string(),
            "owner_verdict live=0 claimed=0 receipts=complete can_settle=false"
        );
    }

    #[test]
    fn in_place_lifecycle_page_initializes_poisoned_aligned_storage() {
        use super::{EntryIdentity, Lifecycle, ThreadLifecyclePage};
        let mut storage = std::boxed::Box::<ThreadLifecyclePage>::new_uninit();
        // SAFETY: typed allocation preserves the page alignment, and no page
        // reference exists before the initializer has written its fields.
        let page = unsafe {
            storage
                .as_mut_ptr()
                .cast::<u8>()
                .write_bytes(0xa5, core::mem::size_of::<ThreadLifecyclePage>());
            ThreadLifecyclePage::initialize_at(storage.as_mut_ptr());
            storage.assume_init()
        };
        assert_eq!(
            std::format!("{page:?}"),
            std::format!("{:?}", ThreadLifecyclePage::new())
        );
        assert_eq!(page.live(), 1);
        assert!(page.serves_threads() && page.serves_sigmask());
        let entry = page
            .stock(
                0,
                EntryIdentity {
                    tid: 42,
                    visible_tid: 42,
                    thread_serial: 2,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 0,
                },
            )
            .unwrap();
        let claim = page.claim(entry).unwrap();
        assert_eq!(page.claimed_count(), 1);
        page.unclaim(claim).unwrap();
        assert_eq!(page.claimed_count(), 0);
    }

    #[test]
    fn revoked_unpublished_control_publishes_its_release_receipt() {
        let page = super::ThreadLifecyclePage::new();
        let control = super::ThreadControlSlot::new();
        let entry = page
            .stock(
                0,
                super::EntryIdentity {
                    tid: 42,
                    visible_tid: 42,
                    thread_serial: 2,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 0,
                },
            )
            .unwrap();
        assert!(!control.graph_unregister_receipt());
        carrick_core::lifecycle::revoke_unborn_control(&page, entry, &control).unwrap();
        assert!(control.graph_unregister_receipt());
    }

    #[test]
    fn rejected_recycled_control_retain_does_not_publish_unregister() {
        let slot = super::ThreadControlSlot::new();
        let old = super::EntryRef::new(0, 1);
        let replacement = super::EntryRef::new(0, 2);
        slot.reset_for_birth(super::BlockedMask(0), 0, old).unwrap();
        // The scan observed old before the host recycled this allocation.
        slot.reset_for_host_birth(super::BlockedMask(0)).unwrap();
        slot.reset_for_birth(super::BlockedMask(0), 0, replacement)
            .unwrap();
        let retained = carrick_core::lifecycle::MemberControlCustody::retain(&slot).unwrap();
        assert_ne!(retained.entry(), Some(old));
        drop(retained);
        assert!(
            !slot.graph_unregister_receipt(),
            "a rejected retain must not release the replacement host lease"
        );
    }

    #[test]
    fn graph_owned_control_rejects_reset_until_unregister() {
        let slot = super::ThreadControlSlot::new();
        let entry = super::EntryRef::new(0, 1);
        slot.reset_for_birth(super::BlockedMask(0), 0, entry)
            .unwrap();
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(&slot).unwrap();
        custody.commit_registration();
        assert!(slot.reset_for_host_birth(super::BlockedMask(0)).is_err());
        assert!(
            slot.reset_for_birth(super::BlockedMask(0), 0, super::EntryRef::new(1, 2))
                .is_err()
        );
        assert_eq!(slot.entry(), Some(entry));
        assert!(!slot.graph_unregister_receipt());
        drop(custody);
        assert!(slot.graph_unregister_receipt());
        slot.reset_for_host_birth(super::BlockedMask(0)).unwrap();
        assert_eq!(slot.entry(), None);
        assert!(!slot.graph_unregister_receipt());
    }

    #[test]
    fn host_birth_capacity_refuses_without_leaking_a_claim() {
        let page = super::ThreadLifecyclePage::new();
        let mut slots = [0usize; super::THREAD_POOL_ENTRIES];
        for slot in &mut slots {
            *slot = page.reserve_host_birth().expect("capacity available");
        }
        assert_eq!(
            page.reserve_host_birth(),
            Err(super::HostBirthRefusal::Full)
        );
        assert_eq!(page.host_birth_claimed_count(), super::THREAD_POOL_ENTRIES);
        assert!(page.cancel_host_birth_claim(slots[0]).is_some());
        assert_eq!(page.reserve_host_birth(), Ok(slots[0]));
        assert_eq!(page.host_birth_claimed_count(), super::THREAD_POOL_ENTRIES);
    }

    #[test]
    fn host_birth_adoption_and_closing_have_one_slot_winner() {
        use super::Lifecycle;
        let first = carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::entry::EntryTaskKey::from_raw(41),
            carrick_core_abi::entry::BirthSerial::of_task(
                carrick_sched_core::process::TaskSerial::from_raw_u64(11).unwrap(),
            ),
            carrick_core_abi::entry::EntryThreadGeneration::from_raw(101),
        )
        .unwrap();
        let second = carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::entry::EntryTaskKey::from_raw(42),
            carrick_core_abi::entry::BirthSerial::of_task(
                carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
            ),
            carrick_core_abi::entry::EntryThreadGeneration::from_raw(102),
        )
        .unwrap();
        let adopted = super::ThreadLifecyclePage::new();
        let slot = adopted.reserve_host_birth().unwrap();
        assert!(adopted.publish_host_birth(slot, first));
        assert!(adopted.release_adopted_host_birth(first));
        assert!(!adopted.release_adopted_host_birth(first));
        adopted.close();
        assert_eq!(adopted.host_birth_identity(slot), None);

        let cancelled = super::ThreadLifecyclePage::new();
        let slot = cancelled.reserve_host_birth().unwrap();
        assert!(cancelled.publish_host_birth(slot, second));
        cancelled.close();
        assert!(!cancelled.release_adopted_host_birth(second));
        assert_eq!(cancelled.host_birth_identity(slot), Some(second));
        assert!(cancelled.request_host_birth_cancel(slot));
        assert!(cancelled.host_birth_requested(second));
        assert!(!cancelled.publish_host_birth_receipt(first));
        assert!(!cancelled.host_birth_receipt_returned(slot));
        assert!(cancelled.publish_host_birth_receipt(second));
        assert!(cancelled.host_birth_receipt_returned(slot));
        assert_eq!(cancelled.host_birth_claimed_count(), 0);
    }

    #[test]
    fn host_retirement_publication_keeps_exact_control_and_slot_receipt() {
        use super::Lifecycle;
        let page = super::ThreadLifecyclePage::new();
        let control = super::ThreadControlSlot::new();
        let receipt = carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::entry::EntryTaskKey::from_raw(42),
            carrick_core_abi::entry::BirthSerial::of_task(
                carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
            ),
            carrick_core_abi::entry::EntryThreadGeneration::from_raw(102),
        )
        .unwrap();
        let slot = page.reserve_host_birth().unwrap();
        assert!(page.publish_host_birth(slot, receipt));
        page.close();
        page.publish_exact_host_retirement(&control, receipt.retirement());
        assert_eq!(control.host_retirement(), Some(receipt.retirement()));
        assert!(page.host_birth_receipt_returned(slot));
        assert_eq!(page.host_birth_identity(slot), Some(receipt));
    }

    #[test]
    fn zone_record_binding_is_bounded_and_reset_with_its_control_incarnation() {
        let slot = super::ThreadControlSlot::new();
        let record = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(19).unwrap(),
            incarnation: 33,
        };
        assert_eq!(slot.zone_record(), None);
        slot.bind_zone_record(record);
        assert_eq!(slot.zone_record(), Some(record));
        slot.zone_seq.fetch_add(1, super::Ordering::SeqCst);
        assert_eq!(slot.zone_record(), None, "no retry on an in-flight writer");
        slot.reset_for_host_birth(super::BlockedMask(0)).unwrap();
        assert_eq!(
            slot.zone_record(),
            None,
            "reused control slot drops the old reference"
        );
    }

    /// #3380: `enter_registered` re-binds the current thread's zone record on
    /// every ring-served syscall on both ARM EL1 and x86 CPL0. Rewriting an
    /// unchanged record opens an odd-seqlock window (`zone_seq & 1 != 0`) that
    /// hides `zone_record()` from a host signal kick landing mid-write.
    #[test]
    fn rebinding_same_zone_record_does_not_open_an_odd_seqlock_window() {
        let slot = super::ThreadControlSlot::new();
        let record = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(19).unwrap(),
            incarnation: 0x8000_0000_0000_0021,
        };
        slot.bind_zone_record(record);
        assert_eq!(slot.zone_record(), Some(record));
        let seq_after_first = slot.zone_seq.load(super::Ordering::SeqCst);
        assert_eq!(seq_after_first & 1, 0, "published seqlock must be even");

        // Re-binding the exact same record must not touch `zone_seq`.
        slot.bind_zone_record(record);
        assert_eq!(
            slot.zone_seq.load(super::Ordering::SeqCst),
            seq_after_first,
            "unchanged zone record must not open an odd-seqlock window"
        );
        assert_eq!(slot.zone_record(), Some(record));

        // Binding a different incarnation or id must still publish through the seqlock.
        let replacement = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(20).unwrap(),
            incarnation: 0x8000_0000_0000_0022,
        };
        slot.bind_zone_record(replacement);
        assert_eq!(
            slot.zone_seq.load(super::Ordering::SeqCst),
            seq_after_first + 2,
            "changed zone record must advance the seqlock"
        );
        assert_eq!(slot.zone_record(), Some(replacement));

        // Negative witness: an odd seqlock still refuses projection.
        slot.zone_seq.fetch_add(1, super::Ordering::SeqCst);
        assert_eq!(
            slot.zone_record(),
            None,
            "in-flight seqlock writer must not project a torn record"
        );
    }

    /// Negative witness (#3380 review P1): varying either `incarnation` or `id`
    /// alone must never be masked as idempotent by `bind_zone_record`.
    #[test]
    fn rebinding_a_different_record_is_never_masked_as_idempotent() {
        let slot = super::ThreadControlSlot::new();
        let a = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(19).unwrap(),
            incarnation: 0x8000_0000_0000_0021,
        };
        slot.bind_zone_record(a);
        let seq = slot.zone_seq.load(super::Ordering::SeqCst);

        let same_id_new_incarnation = carrick_sched_core::RecordRef {
            id: a.id,
            incarnation: 0x0000_0001_0000_0021,
        };
        slot.bind_zone_record(same_id_new_incarnation);
        assert_eq!(slot.zone_record(), Some(same_id_new_incarnation));
        assert_eq!(
            slot.zone_seq.load(super::Ordering::SeqCst),
            seq + 2,
            "changing incarnation alone must advance the seqlock"
        );

        let new_id_same_incarnation = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(23).unwrap(),
            incarnation: same_id_new_incarnation.incarnation,
        };
        slot.bind_zone_record(new_id_same_incarnation);
        assert_eq!(slot.zone_record(), Some(new_id_same_incarnation));
        assert_eq!(
            slot.zone_seq.load(super::Ordering::SeqCst),
            seq + 4,
            "changing record id alone must advance the seqlock"
        );
    }
    #[test]
    fn carrier_queue_cleanup_cannot_clear_native_pending_custody() {
        let control = ThreadControlSlot::new();
        let custody = Arc::new(MemberControlCustody::retain(&control).unwrap());
        let native = NativePendingCustody::try_admit(custody.clone()).unwrap();
        native.replace_from_locked_queue(PendingSignals(0x100));
        let _ = control
            .carrier_pending()
            .post_then_read_blocked(PendingSignals(0x400), &control);
        assert_eq!(control.pending().load(), PendingSignals(0x500));
        control.carrier_pending().clear(PendingSignals(u64::MAX));
        assert_eq!(control.pending().load(), PendingSignals(0x100));
        native.replace_from_locked_queue(PendingSignals(0));
        assert_eq!(control.pending().load(), PendingSignals(0));
        drop(native);
        drop(custody);
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        assert_eq!(control.pending().load(), PendingSignals(0));
    }

    /// #4350: the store reads the host's waits after it publishes, so it
    /// reports exactly the waits a signal still owes a doorbell.
    #[test]
    fn a_native_pending_store_reports_the_hosts_wait_until_it_ends() {
        let control = ThreadControlSlot::new();
        let custody = Arc::new(MemberControlCustody::retain(&control).unwrap());
        let native = NativePendingCustody::try_admit(custody.clone()).unwrap();
        assert!(!native.replace_from_locked_queue(PendingSignals(0x100)));
        control.enrol_host_wait();
        control.enrol_host_wait();
        assert!(native.replace_from_locked_queue(PendingSignals(0x100)));
        control.leave_host_wait();
        assert!(
            native.replace_from_locked_queue(PendingSignals(0x100)),
            "one of two waits is still enrolled"
        );
        control.leave_host_wait();
        assert!(!native.replace_from_locked_queue(PendingSignals(0x100)));

        // The next thread of this slot inherits no wait.
        control.enrol_host_wait();
        drop(native);
        drop(custody);
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        let next_birth = NativePendingCustody::try_admit(Arc::new(
            MemberControlCustody::retain(&control).unwrap(),
        ))
        .unwrap();
        assert!(!next_birth.replace_from_locked_queue(PendingSignals(0x100)));
    }

    #[test]
    fn native_pending_writer_admission_is_exclusive_until_drop() {
        let control = ThreadControlSlot::new();
        let custody = Arc::new(MemberControlCustody::retain(&control).unwrap());
        let writer = NativePendingCustody::try_admit(custody.clone()).unwrap();
        writer.replace_from_locked_queue(PendingSignals(0x100));
        // A different retain must encounter the same slot's admission claim.
        let independent = Arc::new(MemberControlCustody::retain(&control).unwrap());
        assert_eq!(
            NativePendingCustody::try_admit(independent).err(),
            Some(NativePendingAlreadyAdmitted)
        );
        assert_eq!(control.pending().load(), PendingSignals(0x100));
        assert!(control.reset_for_host_birth(BlockedMask(0)).is_err());
        drop(writer);
        assert_eq!(control.pending().load(), PendingSignals(0));
        let successor = NativePendingCustody::try_admit(custody.clone()).unwrap();
        successor.replace_from_locked_queue(PendingSignals(0x400));
        assert_eq!(control.pending().load(), PendingSignals(0x400));
        drop(successor);
        drop(custody);
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        let next_birth = NativePendingCustody::try_admit(Arc::new(
            MemberControlCustody::retain(&control).unwrap(),
        ))
        .unwrap();
        assert_eq!(control.pending().load(), PendingSignals(0));
        drop(next_birth);
    }

    #[test]
    fn in_zone_standard_signals_merge_and_reset_with_exact_thread_control() {
        use carrick_signal_core::policy::Signal;

        let control = ThreadControlSlot::new();
        control.post_in_zone_standard_signal(Signal::PIPE).unwrap();
        control.post_in_zone_standard_signal(Signal::PIPE).unwrap();
        assert!(control.has_in_zone_standard_signal());
        assert_eq!(
            control.take_in_zone_standard_signals(),
            carrick_signal_core::SignalSet::EMPTY.with(Signal::PIPE)
        );
        assert!(!control.has_in_zone_standard_signal());
        assert_eq!(
            control.post_in_zone_standard_signal(Signal::RTMIN),
            Err(RealtimeInZoneSignal)
        );

        control.post_in_zone_standard_signal(Signal::PIPE).unwrap();
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        assert!(!control.has_in_zone_standard_signal());
    }

    #[test]
    fn control_pending_is_owned_by_the_exact_thread_slot() {
        let first = ThreadControlSlot::new();
        let second = ThreadControlSlot::new();
        first.init_blocked(BlockedMask(0x400));
        let _ = first
            .carrier_pending()
            .post_then_read_blocked(PendingSignals(0x400), &first);
        assert_eq!(first.pending().load(), PendingSignals(0x400));
        assert_eq!(second.pending().load(), PendingSignals(0));
        assert_eq!(
            first
                .store_blocked_then_read_pending(BlockedMask(0), first.pending())
                .1,
            PendingSignals(0x400)
        );
        first.reset_for_host_birth(BlockedMask(0)).unwrap();
        assert_eq!(first.pending().load(), PendingSignals(0));
    }
    extern crate std;
    use super::*;
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::thread;
    use std::vec::Vec;

    fn ident(n: u32) -> EntryIdentity {
        EntryIdentity {
            tid: n,
            visible_tid: n + 100,
            thread_serial: n as u64 + 1000,
            birth: carrick_core_abi::entry::BirthSerial::of_task(
                carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
            ),
            uid_credit: 1,
        }
    }
    fn born(mask: u64) -> BornRecord {
        BornRecord {
            caller_task: 7,
            caller_serial: 9,
            clone_flags: 0x3d0f00,
            clear_child_tid: 0x1000,
            blocked: BlockedMask(mask),
        }
    }
    fn st(p: &ThreadLifecyclePage, i: usize) -> EntryState {
        p.state(i).unwrap().1
    }

    #[test]
    fn legal_path_and_payload() {
        let p = ThreadLifecyclePage::new();
        assert_eq!(st(&p, 0), EntryState::Vacant);
        let r = p.stock(0, ident(5)).unwrap();
        assert_eq!(st(&p, 0), EntryState::Reserved);
        assert_eq!(p.identity(r), Some(ident(5)));
        assert!(p.born_record(r).is_none());
        let c = p.claim(r).unwrap();
        assert_eq!(st(&p, 0), EntryState::Claimed);
        assert_eq!(p.claimed_count(), 1);
        let r = p.record_born(c, born(0xff)).unwrap();
        assert_eq!(st(&p, 0), EntryState::Born);
        assert_eq!(p.born_record(r), Some(born(0xff)));
        p.publish(r).unwrap();
        p.begin_exit(r).and_then(ExitAdmission::commit).unwrap();
        p.reap(r).unwrap();
        assert_eq!(st(&p, 0), EntryState::Reaped);
        // Restock bumps the generation; the old reference is dead.
        let r2 = p.stock(0, ident(6)).unwrap();
        assert_eq!(r2.generation(), r.generation() + 1);
        assert_eq!(p.claim(r), Err(TransitionError::StaleGeneration));
        assert!(p.identity(r).is_none());
    }

    #[test]
    fn born_may_exit_before_settle() {
        let p = ThreadLifecyclePage::new();
        let r = p.stock(1, ident(1)).unwrap();
        let r = p.record_born(p.claim(r).unwrap(), born(0)).unwrap();
        p.begin_exit(r).and_then(ExitAdmission::commit).unwrap();
        p.reap(r).unwrap();
    }

    #[test]
    fn closed_admission_refuses_exit_without_closing_a_peer() {
        let p = ThreadLifecyclePage::new();
        let peer = ThreadLifecyclePage::new();
        let r = p.stock(0, ident(1)).unwrap();
        let r = p.record_born(p.claim(r).unwrap(), born(0)).unwrap();
        p.close_for_fork().unwrap();
        assert_eq!(
            p.begin_exit(r).and_then(ExitAdmission::commit),
            Err(TransitionError::GateClosed(GateState::ForkClosing)),
            "closed admission let an exit cross conflicting host authority"
        );
        assert_eq!(st(&p, 0), EntryState::Born);
        assert_eq!(peer.gate(), GateState::Open);
    }

    #[test]
    fn exit_admission_drains_and_rolls_back_across_birth_publication() {
        let p = ThreadLifecyclePage::new();
        let peer = ThreadLifecyclePage::new();
        let r = p.stock(0, ident(1)).unwrap();
        let r = p.record_born(p.claim(r).unwrap(), born(0)).unwrap();
        let admission = p.begin_exit(r).unwrap();
        p.close_for_fork().unwrap();
        assert_eq!(p.claimed_count(), 1, "fork did not see the exit window");
        assert_eq!(peer.claimed_count(), 0);
        p.publish(r).unwrap();
        drop(admission);
        assert_eq!(p.claimed_count(), 0);
        assert_eq!(st(&p, 0), EntryState::Published);
        p.reopen_after_fork().unwrap();
        let admission = p.begin_exit(r).unwrap();
        p.close_for_fork().unwrap();
        admission.commit().unwrap();
        assert_eq!(p.claimed_count(), 0);
        assert_eq!(st(&p, 0), EntryState::ExitedInZone);
        assert_eq!(peer.gate(), GateState::Open);
    }

    #[test]
    fn illegal_transitions_are_refused() {
        let p = ThreadLifecyclePage::new();
        let r = p.stock(0, ident(1)).unwrap();
        // From Reserved: only claim and revoke are legal.
        assert_eq!(
            p.publish(r),
            Err(TransitionError::WrongState(EntryState::Reserved))
        );
        assert_eq!(
            p.begin_exit(r).and_then(ExitAdmission::commit),
            Err(TransitionError::WrongState(EntryState::Reserved))
        );
        assert_eq!(
            p.reap(r),
            Err(TransitionError::WrongState(EntryState::Reserved))
        );
        assert_eq!(
            p.stock(0, ident(2)),
            Err(TransitionError::WrongState(EntryState::Reserved))
        );
        let c = p.claim(r).unwrap();
        // Claimed: no second claim, no revoke, no publish.
        assert_eq!(
            p.claim(r),
            Err(TransitionError::WrongState(EntryState::Claimed))
        );
        assert_eq!(
            p.revoke(r),
            Err(TransitionError::WrongState(EntryState::Claimed))
        );
        assert_eq!(
            p.publish(r),
            Err(TransitionError::WrongState(EntryState::Claimed))
        );
        let r = p.record_born(c, born(0)).unwrap();
        // Born: cannot claim, revoke, reap.
        assert_eq!(
            p.claim(r),
            Err(TransitionError::WrongState(EntryState::Born))
        );
        assert_eq!(
            p.revoke(r),
            Err(TransitionError::WrongState(EntryState::Born))
        );
        assert_eq!(
            p.reap(r),
            Err(TransitionError::WrongState(EntryState::Born))
        );
        p.publish(r).unwrap();
        assert_eq!(
            p.publish(r),
            Err(TransitionError::WrongState(EntryState::Published))
        );
        assert_eq!(
            p.reap(r),
            Err(TransitionError::WrongState(EntryState::Published))
        );
        p.begin_exit(r).and_then(ExitAdmission::commit).unwrap();
        assert_eq!(
            p.begin_exit(r).and_then(ExitAdmission::commit),
            Err(TransitionError::WrongState(EntryState::ExitedInZone))
        );
        assert_eq!(
            p.publish(r),
            Err(TransitionError::WrongState(EntryState::ExitedInZone))
        );
        p.reap(r).unwrap();
        assert_eq!(
            p.reap(r),
            Err(TransitionError::WrongState(EntryState::Reaped))
        );
        // Revoked is terminal until restocked.
        let r = p.stock(0, ident(3)).unwrap();
        p.revoke(r).unwrap();
        assert_eq!(
            p.claim(r),
            Err(TransitionError::WrongState(EntryState::Revoked))
        );
        assert_eq!(
            p.revoke(r),
            Err(TransitionError::WrongState(EntryState::Revoked))
        );
        assert!(p.stock(0, ident(4)).is_ok());
        assert_eq!(
            p.claim(EntryRef::new(99, 1)),
            Err(TransitionError::NoSuchEntry)
        );
    }

    #[test]
    fn gate_backs_out_claims() {
        let p = ThreadLifecyclePage::new();
        let r = p.stock(0, ident(1)).unwrap();
        p.close_for_fork().unwrap();
        assert_eq!(p.close_for_fork(), Err(GateState::ForkClosing));
        assert_eq!(
            p.claim(r),
            Err(TransitionError::GateClosed(GateState::ForkClosing))
        );
        assert_eq!(st(&p, 0), EntryState::Reserved);
        assert_eq!(p.claimed_count(), 0);
        p.reopen_after_fork().unwrap();
        let c = p.claim(r).unwrap();
        p.close();
        assert_eq!(p.gate(), GateState::Closed);
        assert_eq!(p.reopen_after_fork(), Err(GateState::Closed));
        p.record_born(c, born(0)).unwrap();
    }

    #[test]
    fn claim_vs_revoke_has_one_winner() {
        for _ in 0..2000 {
            let p = Arc::new(ThreadLifecyclePage::new());
            let r = p.stock(0, ident(1)).unwrap();
            let gate = Arc::new(Barrier::new(2));
            let (p1, g1) = (p.clone(), gate.clone());
            let claimer = thread::spawn(move || {
                g1.wait();
                p1.claim(r).is_ok()
            });
            let (p2, g2) = (p.clone(), gate);
            let revoker = thread::spawn(move || {
                g2.wait();
                p2.revoke(r).is_ok()
            });
            let (c, v) = (claimer.join().unwrap(), revoker.join().unwrap());
            assert!(
                c ^ v,
                "exactly one of claim/revoke wins (claim={c}, revoke={v})"
            );
            assert_eq!(
                st(&p, 0),
                if c {
                    EntryState::Claimed
                } else {
                    EntryState::Revoked
                }
            );
        }
    }

    #[test]
    fn many_claimers_one_winner() {
        let p = Arc::new(ThreadLifecyclePage::new());
        let r = p.stock(0, ident(1)).unwrap();
        let gate = Arc::new(Barrier::new(8));
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let (p, g) = (p.clone(), gate.clone());
                thread::spawn(move || {
                    g.wait();
                    p.claim(r).is_ok()
                })
            })
            .collect();
        let winners = hs.into_iter().filter(|_| true).map(|h| h.join().unwrap());
        assert_eq!(winners.filter(|won| *won).count(), 1);
    }

    #[test]
    fn try_exit_refuses_at_one() {
        let p = ThreadLifecyclePage::new();
        assert_eq!(p.live(), 1);
        assert_eq!(p.try_exit(), Err(LastThread));
        assert_eq!(p.thread_born(), Some(2));
        assert_eq!(p.thread_born(), Some(3));
        assert_eq!(p.try_exit(), Ok(2));
        assert_eq!(p.try_exit(), Ok(1));
        assert_eq!(p.try_exit(), Err(LastThread));
        assert_eq!(p.live(), 1);
    }

    #[test]
    fn try_exit_concurrent_never_reaches_zero() {
        let p = Arc::new(ThreadLifecyclePage::new());
        for _ in 0..15 {
            p.thread_born().unwrap();
        }
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                thread::spawn(move || (0..10).filter(|_| p.try_exit().is_ok()).count())
            })
            .collect();
        let ok: usize = hs.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(ok, 15);
        assert_eq!(p.live(), 1);
    }

    #[test]
    fn altstack_seqlock_never_tears() {
        let s = Arc::new(ThreadControlSlot::new());
        let stop = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let (s, stop) = (s.clone(), stop.clone());
                thread::spawn(move || {
                    let mut n = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let v = s.read_altstack();
                        assert_eq!(v.sp, v.size, "torn read");
                        assert_eq!(v.flags as u64, v.sp & 0xffff_ffff, "torn read");
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        for i in 1..=200_000u64 {
            s.write_altstack(AltStack {
                sp: i,
                size: i,
                flags: i as u32,
            });
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(s.read_altstack().sp, 200_000);
    }

    #[test]
    fn clear_child_tid_codec_round_trips_and_never_tags_a_user_address() {
        use carrick_guest_arch::UserVa;
        let limit = ClearChildTidState::USER_ADDRESS_LIMIT;
        for address in [4, 0x1004, 0x7fff_ffff_f000, limit - 4] {
            let pending = ClearChildTidState::for_user_address(address);
            assert_eq!(pending, ClearChildTidState::Pending(UserVa::new(address)));
            assert_eq!(pending.encode(), address, "a pending word is the address");
            assert_eq!(ClearChildTidState::decode(pending.encode()), pending);
            let cleared = ClearChildTidState::ClearedInZone(UserVa::new(address));
            assert_ne!(cleared.encode(), address);
            assert_eq!(ClearChildTidState::decode(cleared.encode()), cleared);
            assert_eq!(cleared.pending(), None);
        }
        for not_user in [0, limit, 1 << 63, u64::MAX] {
            assert_eq!(
                ClearChildTidState::for_user_address(not_user),
                ClearChildTidState::None
            );
        }
        assert_eq!(ClearChildTidState::decode(0), ClearChildTidState::None);
        assert_eq!(
            ClearChildTidState::decode(1 << 63),
            ClearChildTidState::None
        );

        let s = ThreadControlSlot::new();
        s.set_clear_child_tid(0x1004);
        assert_eq!(s.clear_child_tid(), 0x1004);
        s.mark_child_tid_cleared_in_zone(0x2000);
        assert!(
            !s.child_tid_cleared_in_zone_at(0x1004),
            "only the pending address"
        );
        s.mark_child_tid_cleared_in_zone(0x1004);
        assert_eq!(s.clear_child_tid(), 0);
        assert!(s.child_tid_cleared_in_zone_at(0x1004));
        s.set_clear_child_tid(1 << 63);
        assert_eq!(s.clear_child_tid_state(), ClearChildTidState::None);
    }

    #[test]
    fn claim_any_takes_a_reserved_entry_and_unclaim_returns_it() {
        let p = ThreadLifecyclePage::new();
        assert_eq!(p.claim_any(), Err(TransitionError::PoolEmpty));
        let r0 = p.stock(0, ident(1)).unwrap();
        let r3 = p.stock(3, ident(4)).unwrap();
        let c = p.claim_any().unwrap();
        assert_eq!(c.entry(), r0);
        let c2 = p.claim_any().unwrap();
        assert_eq!(c2.entry(), r3);
        assert_eq!(p.claim_any(), Err(TransitionError::PoolEmpty));
        // Backing out keeps the identity issued, same incarnation.
        assert_eq!(p.unclaim(c), Ok(r0));
        assert_eq!(st(&p, 0), EntryState::Reserved);
        assert_eq!(p.identity(r0), Some(ident(1)));
        assert_eq!(p.claim_any().map(|c| c.entry()), Ok(r0));
        // A closed gate refuses without consuming anything.
        p.record_born(c2, born(0)).unwrap();
        let r5 = p.stock(5, ident(6)).unwrap();
        p.close_for_fork().unwrap();
        assert_eq!(
            p.claim_any(),
            Err(TransitionError::GateClosed(GateState::ForkClosing))
        );
        assert_eq!(p.state(5).unwrap().1, EntryState::Reserved);
        p.reopen_after_fork().unwrap();
        assert_eq!(p.claim_any().map(|c| c.entry()), Ok(r5));
    }

    #[test]
    fn published_credentials_seqlock_and_visible_namespace_idempotency() {
        use carrick_sched_core::process::identity_allocator::VisibleNamespace;
        use carrick_sched_core::{ParkedSnapshotBusy, ZoneCredentials};

        let creds = PublishedCredentials::new();
        assert_eq!(creds.try_read(), Ok(None));
        let first = ZoneCredentials {
            ruid: 1000,
            euid: 1000,
            suid: 0,
            fsuid: 1003,
            rgid: 1001,
            egid: 1002,
            sgid: 0,
            fsgid: 1004,
            dumpable: 0,
            cap_flags: carrick_sched_core::ZONE_CRED_CAP_DAC_OVERRIDE,
        };
        creds.publish_with(&carrick_sched_core::ShortLockSpin, || first);
        assert_eq!(creds.try_read(), Ok(Some(first)));
        // Odd sequence means a writer is in flight -> Busy, never torn credentials.
        creds.seq.fetch_or(1, Ordering::Relaxed);
        assert_eq!(creds.try_read(), Err(ParkedSnapshotBusy));
        // The simulated writer ends its section; clearing claims it next.
        creds.seq.fetch_add(1, Ordering::Release);
        assert_eq!(creds.try_read(), Ok(Some(first)));
        creds.clear();
        assert_eq!(creds.try_read(), Ok(None));

        let page = ThreadLifecyclePage::new();
        assert_eq!(page.visible_namespace(), None);
        let ns1 = VisibleNamespace::from_raw(core::num::NonZeroU64::new(0x0001_0000_0001).unwrap())
            .expect("valid namespace 1");
        let ns2 = VisibleNamespace::from_raw(core::num::NonZeroU64::new(0x0002_0000_0001).unwrap())
            .expect("valid namespace 2");
        assert!(page.publish_visible_namespace(ns1));
        assert!(page.publish_visible_namespace(ns1));
        assert!(!page.publish_visible_namespace(ns2));
        assert_eq!(page.visible_namespace(), Some(ns1));
    }

    /// The credential projection a test source holds at version `v`: every
    /// field derives from `v`, so a mix of two publications is detectable.
    fn versioned_credentials(v: u32) -> carrick_sched_core::ZoneCredentials {
        carrick_sched_core::ZoneCredentials {
            ruid: v,
            euid: v,
            suid: v,
            fsuid: v,
            rgid: v ^ 0x5a5a,
            egid: v ^ 0x5a5a,
            sgid: v ^ 0x5a5a,
            fsgid: v ^ 0x5a5a,
            dumpable: v & 1,
            cap_flags: (v >> 1) & 7,
        }
    }

    /// #4274 round 5: several writers with no common lock (a host writer and
    /// an EL1 writer, or two host paths) publish one slot. Each writer first
    /// advances the source, then publishes its projection. A reader may accept
    /// only a whole publication, never one older than a publication it already
    /// accepted, and the last publication must equal the source.
    #[test]
    fn published_credentials_concurrent_writers_never_tear_or_go_stale() {
        use core::sync::atomic::{AtomicBool, AtomicU32};

        const WRITERS: usize = 3;
        const READERS: usize = 2;
        const PUBLICATIONS: u32 = 20_000;
        let slot = ThreadControlSlot::new();
        let source = AtomicU32::new(0);
        let done = AtomicBool::new(false);
        let start = Barrier::new(WRITERS + READERS);
        let violations = std::sync::Mutex::new(std::vec::Vec::new());
        thread::scope(|scope| {
            let writers: std::vec::Vec<_> = (0..WRITERS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        for _ in 0..PUBLICATIONS {
                            source.fetch_add(1, Ordering::SeqCst);
                            slot.publish_credentials(|| {
                                versioned_credentials(source.load(Ordering::SeqCst))
                            });
                        }
                    })
                })
                .collect();
            for _ in 0..READERS {
                scope.spawn(|| {
                    start.wait();
                    let mut newest = 0;
                    while !done.load(Ordering::Acquire) {
                        let Ok(Some(c)) = slot.credentials() else {
                            continue;
                        };
                        if c != versioned_credentials(c.ruid) {
                            violations
                                .lock()
                                .unwrap()
                                .push(std::format!("torn publication accepted: {c:?}"));
                            return;
                        }
                        if c.ruid < newest {
                            violations.lock().unwrap().push(std::format!(
                                "stale publication accepted: {} after {newest}",
                                c.ruid
                            ));
                            return;
                        }
                        newest = c.ruid;
                    }
                });
            }
            for writer in writers {
                writer.join().unwrap();
            }
            done.store(true, Ordering::Release);
        });
        let last = source.load(Ordering::SeqCst);
        assert_eq!(last, WRITERS as u32 * PUBLICATIONS);
        let violations = violations.into_inner().unwrap();
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(
            slot.credentials(),
            Ok(Some(versioned_credentials(last))),
            "the last publication must equal the source"
        );
    }

    #[test]
    fn visible_tid_belongs_to_each_live_slot_and_survives_birth() {
        let first = ThreadControlSlot::new();
        let second = ThreadControlSlot::new();
        assert_eq!(first.visible_tid(), None);
        assert!(!first.publish_visible_tid(0));
        assert!(first.publish_visible_tid(41));
        assert!(second.publish_visible_tid(73));
        assert!(first.publish_visible_tid(41));
        assert!(!first.publish_visible_tid(73));
        let page = ThreadLifecyclePage::new();
        let entry = page.stock(0, ident(1)).unwrap();
        first.reset_for_birth(BlockedMask(0), 0, entry).unwrap();
        assert_eq!(first.visible_tid(), Some(41));
        assert_eq!(second.visible_tid(), Some(73));
        first.reset_for_host_birth(BlockedMask(0)).unwrap();
        assert_eq!(first.visible_tid(), None);
        assert_eq!(second.visible_tid(), Some(73));
        assert!(first.publish_visible_tid(91));
    }

    #[test]
    fn exec_promotion_requires_the_exact_predecessor_tid() {
        let slot = ThreadControlSlot::new();
        assert!(slot.publish_visible_tid(41));
        assert!(!slot.promote_exec_identity(40, 7));
        assert!(slot.promote_exec_identity(41, 7));
        assert_eq!(slot.visible_tid(), Some(7));
        assert!(!slot.promote_exec_identity(41, 9));
    }

    #[test]
    fn birth_resets_the_slot_and_names_the_entry() {
        let p = ThreadLifecyclePage::new();
        let r = p.stock(2, ident(3)).unwrap();
        let s = ThreadControlSlot::new();
        assert_eq!(s.entry(), None);
        s.set_robust_list(0x5000, 24);
        s.write_altstack(AltStack {
            sp: 0x9000,
            size: 0x4000,
            flags: 0,
        });
        s.init_blocked(BlockedMask(0xff));
        s.reset_for_birth(BlockedMask(0x10), 0x7000, r).unwrap();
        assert_eq!(s.entry(), Some(r));
        assert_eq!(s.blocked(), BlockedMask(0x10));
        assert_eq!(s.robust_list(), (0, 0));
        assert!(s.read_altstack().is_disabled());
        assert_eq!(s.clear_child_tid(), 0x7000);
        s.set_clear_child_tid(0);
        assert_eq!(s.clear_child_tid(), 0);
        s.reset_for_host_birth(BlockedMask(0x20)).unwrap();
        assert_eq!(s.entry(), None);
        assert_eq!(s.blocked(), BlockedMask(0x20));
        assert_eq!(s.robust_list(), (0, 0));
        assert!(s.read_altstack().is_disabled());
        assert_eq!(s.clear_child_tid(), 0);
    }

    #[test]
    fn hatches_read_each_variable_once_and_only_zero_disables() {
        let mut seen = Vec::new();
        let h = LifecycleHatches::from_lookup(|name: &str| {
            seen.push(std::string::String::from(name));
            (name == EL1_SIGMASK_HATCH_ENV).then_some("0")
        });
        assert_eq!(
            h,
            LifecycleHatches {
                threads: true,
                sigmask: false
            }
        );
        assert_eq!(seen, [EL1_THREADS_HATCH_ENV, EL1_SIGMASK_HATCH_ENV]);
        let h = LifecycleHatches::from_lookup(|name: &str| {
            (name == EL1_THREADS_HATCH_ENV).then_some("1")
        });
        assert_eq!(h, LifecycleHatches::ON);
        let p = ThreadLifecyclePage::with_hatches(LifecycleHatches {
            threads: false,
            sigmask: true,
        });
        assert!(!p.serves_threads());
        assert!(p.serves_sigmask());
        assert!(ThreadLifecyclePage::new().serves_threads());
    }

    #[test]
    fn lifecycle_hatches_require_an_exact_zero() {
        for value in ["", "1", "false", "00", " 0", "0 ", "\t0\n"] {
            assert_eq!(
                LifecycleHatches::from_lookup(|_| Some(value)),
                LifecycleHatches::ON,
                "only the exact string 0 disables lifecycle serving: {value:?}"
            );
        }
        assert_eq!(
            LifecycleHatches::from_lookup(|_| Some("0")),
            LifecycleHatches {
                threads: false,
                sigmask: false
            }
        );
    }

    #[test]
    fn robust_list_roundtrip() {
        let s = ThreadControlSlot::new();
        assert_eq!(s.robust_list(), (0, 0));
        s.set_robust_list(0xdead_0000, 24);
        assert_eq!(s.robust_list(), (0xdead_0000, 24));
    }

    #[test]
    fn dekker_pair_loses_no_pending_observation() {
        const ROUNDS: usize = 50_000;
        const SIG: u64 = 1 << 9;
        let page = Arc::new(ThreadLifecyclePage::new());
        let slot = Arc::new(ThreadControlSlot::new());
        slot.init_blocked(BlockedMask(SIG));
        let start = Arc::new(Barrier::new(2));
        let end = Arc::new(Barrier::new(2));
        // Sender: post SIG, read the mask. Between rounds only the sender
        // resets state, while the masker waits at `start`.
        let sender = {
            let (page, slot, start, end) = (page.clone(), slot.clone(), start.clone(), end.clone());
            thread::spawn(move || {
                let mut saw_blocked = Vec::with_capacity(ROUNDS);
                for _ in 0..ROUNDS {
                    start.wait();
                    let blocked = page
                        .pending()
                        .post_then_read_blocked(PendingSignals(SIG), &slot);
                    saw_blocked.push(blocked.0 & SIG != 0);
                    end.wait();
                    page.pending().clear(PendingSignals(SIG));
                    slot.init_blocked(BlockedMask(SIG));
                }
                saw_blocked
            })
        };
        // Masker: unblock SIG, read pending.
        let masker = {
            let (page, slot, start, end) = (page.clone(), slot.clone(), start.clone(), end.clone());
            thread::spawn(move || {
                let mut saw_pending = Vec::with_capacity(ROUNDS);
                for _ in 0..ROUNDS {
                    start.wait();
                    let (_old, pend) =
                        slot.store_blocked_then_read_pending(BlockedMask(0), page.pending());
                    saw_pending.push(pend.0 & SIG != 0);
                    end.wait();
                }
                saw_pending
            })
        };
        let (sender, masker) = (sender.join().unwrap(), masker.join().unwrap());
        // A lost wakeup is: the sender saw SIG still blocked (so it leaves
        // the signal pending) AND the masker did not see it pending (so it
        // does not deliver). SeqCst on both sides forbids that.
        let lost = sender
            .iter()
            .zip(&masker)
            .filter(|(sender_saw_blocked, masker_saw_pending)| {
                **sender_saw_blocked && !**masker_saw_pending
            })
            .count();
        assert_eq!(lost, 0, "lost pending observations in {ROUNDS} rounds");
    }
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(test)]
mod layout_manifest {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
    fn pool_entry() {
        assert_eq!((size_of::<PoolEntry>(), align_of::<PoolEntry>()), (80, 16));
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |PoolEntry {
                     state: _,
                     tid: _,
                     visible_tid: _,
                     thread_serial: _,
                     uid_credit: _,
                     caller_task: _,
                     caller_serial: _,
                     clone_flags: _,
                     clear_child_tid: _,
                     blocked: _,
                     birth: _,
                 }: PoolEntry| {};
        field!(PoolEntry, state, AtomicEntry, 0, 8, 8);
        field!(PoolEntry, tid, AtomicU32, 8, 4, 4);
        field!(PoolEntry, visible_tid, AtomicU32, 12, 4, 4);
        field!(PoolEntry, thread_serial, AtomicU64, 16, 8, 8);
        field!(PoolEntry, uid_credit, AtomicU64, 24, 8, 8);
        field!(PoolEntry, caller_task, AtomicU64, 32, 8, 8);
        field!(PoolEntry, caller_serial, AtomicU64, 40, 8, 8);
        field!(PoolEntry, clone_flags, AtomicU64, 48, 8, 8);
        field!(PoolEntry, clear_child_tid, AtomicU64, 56, 8, 8);
        field!(PoolEntry, blocked, AtomicU64, 64, 8, 8);
        field!(
            PoolEntry,
            birth,
            carrick_core_abi::entry::AtomicBirthSerial,
            72,
            8,
            8
        );
    }

    #[test]
    fn thread_control_slot() {
        assert_eq!(
            (
                size_of::<ThreadControlSlot>(),
                align_of::<ThreadControlSlot>()
            ),
            (512, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |ThreadControlSlot {
                     visible_tid: _,
                     host_waits: _,
                     fault_address: _,
                     fault_code: _,
                     fault_signal: _,
                     blocked: _,
                     forwarded_saved_mask: _,
                     forwarded_mask_armed: _,
                     alt_seq: _,
                     alt_sp: _,
                     alt_size: _,
                     alt_flags: _,
                     robust_len: _,
                     robust_head: _,
                     clear_child_tid: _,
                     entry: _,
                     pending: _,
                     zone_seq: _,
                     zone_incarnation: _,
                     zone_id: _,
                     host_exit_requested: _,
                     retired_task: _,
                     retired_birth: _,
                     retired_thread: _,
                     birth_task: _,
                     birth_serial: _,
                     birth_thread: _,
                     non_interrupting: _,
                     native_pending: _,
                     native_pending_writer: _,
                     in_zone_standard_pending: _,
                     affinity: _,
                     affinity_host_alias: _,
                     affinity_guest_alias: _,
                     release_waiter: _,
                     credentials: _,
                     service: _,
                     job_stop: _,
                     native_given: _,
                 }: ThreadControlSlot| {};
        field!(ThreadControlSlot, visible_tid, AtomicU32, 0, 4, 4);
        field!(ThreadControlSlot, host_waits, AtomicU32, 4, 4, 4);
        field!(ThreadControlSlot, fault_address, AtomicU64, 8, 8, 8);
        field!(ThreadControlSlot, fault_code, AtomicU32, 16, 4, 4);
        field!(ThreadControlSlot, fault_signal, AtomicU32, 20, 4, 4);
        field!(ThreadControlSlot, blocked, AtomicU64, 24, 8, 8);
        field!(ThreadControlSlot, forwarded_saved_mask, AtomicU64, 32, 8, 8);
        field!(ThreadControlSlot, forwarded_mask_armed, AtomicU32, 40, 4, 4);
        field!(ThreadControlSlot, alt_seq, AtomicU64, 48, 8, 8);
        field!(ThreadControlSlot, alt_sp, AtomicU64, 56, 8, 8);
        field!(ThreadControlSlot, alt_size, AtomicU64, 64, 8, 8);
        field!(ThreadControlSlot, alt_flags, AtomicU32, 72, 4, 4);
        field!(ThreadControlSlot, robust_len, AtomicU32, 76, 4, 4);
        field!(ThreadControlSlot, robust_head, AtomicU64, 80, 8, 8);
        field!(ThreadControlSlot, clear_child_tid, AtomicU64, 88, 8, 8);
        field!(ThreadControlSlot, entry, AtomicU64, 96, 8, 8);
        field!(ThreadControlSlot, pending, PendingSummary, 104, 8, 8);
        field!(ThreadControlSlot, zone_seq, AtomicU64, 112, 8, 8);
        field!(ThreadControlSlot, zone_incarnation, AtomicU64, 120, 8, 8);
        field!(ThreadControlSlot, zone_id, AtomicU32, 128, 4, 4);
        field!(
            ThreadControlSlot,
            host_exit_requested,
            carrick_core::lifecycle::MemberControlAuthority,
            132,
            4,
            4
        );
        field!(ThreadControlSlot, retired_task, AtomicU64, 136, 8, 8);
        field!(
            ThreadControlSlot,
            retired_birth,
            carrick_core_abi::entry::AtomicBirthSerial,
            144,
            8,
            8
        );
        field!(ThreadControlSlot, retired_thread, AtomicU64, 152, 8, 8);
        field!(ThreadControlSlot, birth_task, AtomicU64, 160, 8, 8);
        field!(
            ThreadControlSlot,
            birth_serial,
            carrick_core_abi::entry::AtomicBirthSerial,
            168,
            8,
            8
        );
        field!(ThreadControlSlot, birth_thread, AtomicU64, 176, 8, 8);
        field!(ThreadControlSlot, non_interrupting, AtomicU64, 184, 8, 8);
        field!(ThreadControlSlot, native_pending, PendingSummary, 192, 8, 8);
        field!(
            ThreadControlSlot,
            native_pending_writer,
            AtomicU32,
            200,
            4,
            4
        );
        field!(
            ThreadControlSlot,
            in_zone_standard_pending,
            InZoneStandardPending,
            204,
            4,
            4
        );
        field!(
            ThreadControlSlot,
            affinity,
            carrick_core::affinity::AffinityAuthority,
            208,
            32,
            8
        );
        field!(ThreadControlSlot, affinity_host_alias, AtomicU64, 240, 8, 8);
        field!(
            ThreadControlSlot,
            affinity_guest_alias,
            AtomicU64,
            248,
            8,
            8
        );
        field!(
            ThreadControlSlot,
            release_waiter,
            carrick_core::lifecycle::MemberReleaseWaiter,
            256,
            16,
            8
        );
        field!(
            ThreadControlSlot,
            credentials,
            PublishedCredentials,
            272,
            48,
            8
        );
        field!(
            ThreadControlSlot,
            service,
            carrick_core_abi::service::ServiceCell,
            320,
            128,
            64
        );
        field!(ThreadControlSlot, job_stop, AtomicU64, 448, 8, 8);
        field!(ThreadControlSlot, native_given, PendingSummary, 456, 8, 8);
    }

    #[test]
    fn native_signal_owner_requires_explicit_graph_admission() {
        let control = ThreadControlSlot::new();
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(&control).unwrap();
        custody.commit_registration();
        assert!(!control.native_signal_owner());
        custody.commit_native_signal_owner();
        assert!(control.native_signal_owner());
        drop(custody);
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        assert!(!control.native_signal_owner());
    }

    #[test]
    fn thread_lifecycle_page() {
        assert_eq!(
            (
                size_of::<ThreadLifecyclePage>(),
                align_of::<ThreadLifecyclePage>()
            ),
            (4096, 4096)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |ThreadLifecyclePage {
                     gate: _,
                     live: _,
                     pending: _,
                     entries: _,
                     serving: _,
                     ledger_host: _,
                     ledger_guest: _,
                     controls: _,
                     exit_wait_mm: _,
                     exit_wait_address: _,
                     host_born: _,
                     host_birth_mutations: _,
                     terminal: _,
                     closing_verdict: _,
                     extension_host: _,
                     extension_guest: _,
                     extension_segments: _,
                     exit_reservation_wait_mm: _,
                     exit_reservation_wait_address: _,
                     visible_namespace: _,
                     root_identity: _,
                 }: ThreadLifecyclePage| {};
        field!(ThreadLifecyclePage, gate, AtomicU32, 0, 4, 4);
        field!(ThreadLifecyclePage, live, AtomicU64, 8, 8, 8);
        field!(ThreadLifecyclePage, pending, PendingSummary, 16, 8, 8);
        field!(
            ThreadLifecyclePage,
            entries,
            [PoolEntry; THREAD_POOL_ENTRIES],
            32,
            640,
            16
        );
        field!(ThreadLifecyclePage, serving, AtomicU32, 672, 4, 4);
        field!(ThreadLifecyclePage, root_identity, AtomicU64, 680, 8, 8);
        field!(ThreadLifecyclePage, ledger_host, AtomicU64, 688, 8, 8);
        field!(ThreadLifecyclePage, ledger_guest, AtomicU64, 696, 8, 8);
        field!(
            ThreadLifecyclePage,
            controls,
            [AtomicU64; THREAD_POOL_ENTRIES],
            704,
            64,
            8
        );
        field!(ThreadLifecyclePage, exit_wait_mm, AtomicU64, 768, 8, 8);
        field!(ThreadLifecyclePage, exit_wait_address, AtomicU64, 776, 8, 8);
        field!(
            ThreadLifecyclePage,
            host_born,
            [HostBornMember; THREAD_POOL_ENTRIES],
            784,
            256,
            8
        );
        field!(
            ThreadLifecyclePage,
            host_birth_mutations,
            AtomicU32,
            1040,
            4,
            4
        );
        field!(
            ThreadLifecyclePage,
            terminal,
            carrick_core::terminal::ProcessExitCustody,
            1044,
            12,
            4
        );
        field!(
            ThreadLifecyclePage,
            closing_verdict,
            ClosingVerdictRecord,
            1056,
            88,
            8
        );
        field!(ThreadLifecyclePage, extension_host, AtomicU64, 1144, 8, 8);
        field!(ThreadLifecyclePage, extension_guest, AtomicU64, 1152, 8, 8);
        field!(
            ThreadLifecyclePage,
            extension_segments,
            AtomicU32,
            1160,
            4,
            4
        );
        field!(
            ThreadLifecyclePage,
            exit_reservation_wait_mm,
            AtomicU64,
            1168,
            8,
            8
        );
        field!(
            ThreadLifecyclePage,
            exit_reservation_wait_address,
            AtomicU64,
            1176,
            8,
            8
        );
        field!(
            ThreadLifecyclePage,
            visible_namespace,
            AtomicU64,
            1184,
            8,
            8
        );
    }

    #[test]
    fn thread_lifecycle_segment_and_nested_records() {
        assert_eq!(
            (
                size_of::<LifecycleDecline>(),
                align_of::<LifecycleDecline>()
            ),
            (8, 8)
        );
        assert_eq!(
            (size_of::<BlockedMask>(), align_of::<BlockedMask>()),
            (8, 8)
        );
        assert_eq!(
            (size_of::<PendingSignals>(), align_of::<PendingSignals>()),
            (8, 8)
        );
        assert_eq!(
            (
                size_of::<InZoneStandardPending>(),
                align_of::<InZoneStandardPending>()
            ),
            (4, 4)
        );
        assert_eq!(
            (size_of::<PendingSummary>(), align_of::<PendingSummary>()),
            (8, 8)
        );

        assert_eq!(
            (
                size_of::<ClosingVerdictRecord>(),
                align_of::<ClosingVerdictRecord>()
            ),
            (88, 8)
        );
        let _ = |ClosingVerdictRecord { seq: _, words: _ }: ClosingVerdictRecord| {};
        field!(ClosingVerdictRecord, seq, AtomicU64, 0, 8, 8);
        field!(
            ClosingVerdictRecord,
            words,
            [AtomicU64; CLOSING_VERDICT_WORDS],
            8,
            80,
            8
        );

        assert_eq!(
            (size_of::<HostBornMember>(), align_of::<HostBornMember>()),
            (32, 8)
        );
        let _ = |HostBornMember {
                     task: _,
                     birth: _,
                     thread: _,
                     state: _,
                 }: HostBornMember| {};
        field!(HostBornMember, task, AtomicU64, 0, 8, 8);
        field!(
            HostBornMember,
            birth,
            carrick_core_abi::entry::AtomicBirthSerial,
            8,
            8,
            8
        );
        field!(HostBornMember, thread, AtomicU64, 16, 8, 8);
        field!(HostBornMember, state, AtomicU32, 24, 4, 4);

        assert_eq!(
            (
                size_of::<ThreadLifecycleSegment>(),
                align_of::<ThreadLifecycleSegment>()
            ),
            (9664, 64)
        );
        let _ = |ThreadLifecycleSegment {
                     next_host: _,
                     next_guest: _,
                     entries: _,
                     control_addresses: _,
                     controls: _,
                 }: ThreadLifecycleSegment| {};
        field!(ThreadLifecycleSegment, next_host, AtomicU64, 0, 8, 8);
        field!(ThreadLifecycleSegment, next_guest, AtomicU64, 8, 8, 8);
        field!(
            ThreadLifecycleSegment,
            entries,
            [PoolEntry; THREAD_POOL_SEGMENT_ENTRIES],
            16,
            1280,
            16
        );
        field!(
            ThreadLifecycleSegment,
            control_addresses,
            [AtomicU64; THREAD_POOL_SEGMENT_ENTRIES],
            1296,
            128,
            8
        );
        field!(
            ThreadLifecycleSegment,
            controls,
            [ThreadControlSlot; THREAD_POOL_SEGMENT_ENTRIES],
            1472,
            8192,
            64
        );
    }
}

#[cfg(test)]
mod affinity_seed_tests {
    #![allow(clippy::unwrap_used)]
    extern crate std;
    #[test]
    fn quiescent_affinity_seed_refuses_live_residency_without_panicking() {
        let slot = super::ThreadControlSlot::new();
        slot.initialize_affinity(carrick_core::affinity::CpuAffinity::all(2));
        struct Quiet;
        impl carrick_core::affinity::AffinityNotifier for Quiet {
            fn notify(&mut self, _: carrick_core::affinity::AffinityNotification) {}
        }
        let token = slot.affinity_authority().bind(0, &mut Quiet).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            slot.set_affinity(carrick_core::affinity::CpuAffinity::single(1))
        }));
        assert!(
            result.is_ok(),
            "live storage misuse must return a typed refusal"
        );
        assert_eq!(result.unwrap(), Err(super::AffinitySeedRefused));
        assert_eq!(slot.affinity().words(), &[3]);
        assert!(slot.affinity_authority().unbind(token));
    }

    /// A ring stock owner that admits, commits and stocks the entry after a
    /// host stock read it `Vacant` but before the host's entry CAS wins the
    /// race outright: the host stock loses its CAS and must leave the page
    /// without `SERVING_HOST_STOCK`, so ring admission was possible in the
    /// window and the ring's entry stands. The old order (host claim before
    /// the CAS) sets the sticky host bit first, refuses the ring admission as
    /// `HostStocked` and then wins the CAS (#4118). Both host entry points,
    /// `stock` and `Lifecycle::reserve_stock`, take the same CAS.
    #[test]
    fn host_stock_losing_its_entry_cas_to_a_ring_writer_leaves_the_page_ring_admissible() {
        extern crate std;
        use super::{
            EntryIdentity, EntryRef, EntryState, Lifecycle, LifecycleHatches, LifecycleSlot,
            RingStockOwnerProof, RingStockRefusal, ThreadLifecyclePage, TransitionError,
        };
        use std::{cell::Cell, rc::Rc};
        let identity = |tid: u32| EntryIdentity {
            tid,
            visible_tid: tid,
            thread_serial: u64::from(tid) + 100,
            birth: carrick_core_abi::entry::BirthSerial::of_task(
                carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
            ),
            uid_credit: 0,
        };
        type Outcome = Option<Result<EntryRef, Option<RingStockRefusal>>>;
        let control_va = carrick_guest_arch::KernelVa::new(0xFFFF_0000_0055_0A40);
        let arm_ring_writer = |tid: u32| {
            let outcome: Rc<Cell<Outcome>> = Rc::new(Cell::new(None));
            let seen = Rc::clone(&outcome);
            super::stock_interleave::arm(move |page: &ThreadLifecyclePage, index| {
                // SAFETY: the witness is the ring stock owner racing the host.
                let proof = unsafe { RingStockOwnerProof::new_for_installed_owner() };
                let result = match page.begin_ring_stock_admission(proof) {
                    Ok(Some(claim)) => {
                        let owner = claim.commit();
                        page.stock_ring_entry(&owner, index, identity(tid), control_va)
                            .map_err(|_| None)
                    }
                    Ok(None) => Err(None),
                    Err(refusal) => Err(Some(refusal)),
                };
                seen.set(Some(result));
            });
            outcome
        };
        let assert_ring_won = |page: &ThreadLifecyclePage, outcome: Outcome, tid: u32| {
            let ring = outcome
                .expect("the competing writer ran between the state read and the CAS")
                .expect("ring admission must be possible while the host has stocked nothing");
            assert!(
                !page.host_stocked(),
                "a host stock that lost its entry CAS must not leave the page host-claimed"
            );
            assert!(page.ring_stocked());
            assert_eq!(
                page.state(0),
                Some((ring.generation(), EntryState::Reserved))
            );
            assert_eq!(ring.generation(), 1);
            assert_eq!(page.identity(ring).map(|id| id.tid), Some(tid));
            assert_eq!(page.control_address(ring), Some(control_va.raw()));
        };

        // `stock`: the host loses its CAS to the ring's stocked entry.
        let slot = LifecycleSlot::with_hatches(LifecycleHatches::ON);
        let page = slot.page();
        let outcome = arm_ring_writer(0x5A21);
        let host = page.stock(0, identity(0x0A17));
        assert_ring_won(page, outcome.take(), 0x5A21);
        assert_eq!(
            host,
            Err(TransitionError::WrongState(EntryState::Reserved)),
            "the host stock must lose its entry CAS to the ring writer"
        );

        // `Lifecycle::reserve_stock`: the same CAS, without a payload.
        let sibling = LifecycleSlot::with_hatches(LifecycleHatches::ON);
        let sibling_page = sibling.page();
        let outcome = arm_ring_writer(0x5A33);
        let host = Lifecycle::reserve_stock(sibling_page, 0);
        assert_ring_won(sibling_page, outcome.take(), 0x5A33);
        assert_eq!(
            host,
            Err(TransitionError::WrongState(EntryState::Reserved)),
            "reserve_stock must lose its entry CAS to the ring writer"
        );
    }

    #[test]
    fn ring_stock_handoff_is_atomic_rolls_back_on_drop_and_excludes_host_stock() {
        use super::{
            EntryIdentity, EntryState, Lifecycle, LifecycleHatches, LifecycleSlot,
            RingStockOwnerProof, RingStockRefusal,
        };
        let identity = |tid: u32| EntryIdentity {
            tid,
            visible_tid: tid,
            thread_serial: u64::from(tid) + 100,
            birth: carrick_core_abi::entry::BirthSerial::of_task(
                carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
            ),
            uid_credit: 0,
        };

        // 1. Uncommitted claim excludes concurrent ring/host claims and rolls
        //    back cleanly on drop, leaving `serving` and entries byte-identical.
        let slot = LifecycleSlot::with_hatches(LifecycleHatches::ON);
        let page = slot.page();
        assert!(!page.ring_stocked());
        assert!(!page.host_stocked());
        assert!(page.allows_host_stock());
        // SAFETY: test exercises the atomic claim/rollback/commit state machine.
        let claim = page
            .begin_ring_stock_admission(unsafe { RingStockOwnerProof::new_for_installed_owner() })
            .expect("fresh page has no committed owner")
            .expect("fresh page admits ring claim");
        assert!(
            !page.ring_stocked(),
            "ring_stocked must stay false until commit"
        );
        assert!(
            !page.allows_host_stock(),
            "in-flight ring claim must exclude host stocking"
        );
        assert!(
            page.begin_ring_stock_admission(unsafe {
                RingStockOwnerProof::new_for_installed_owner()
            })
            .expect("in-flight claim is not a committed owner refusal")
            .is_none(),
            "in-flight ring claim must yield Ok(None) (not now)"
        );
        assert!(
            page.stock(0, identity(7)).is_err(),
            "host stock must refuse while ring claim is in flight"
        );
        assert!(
            Lifecycle::reserve_stock(page, 0).is_err(),
            "Lifecycle::reserve_stock sibling must refuse while ring claim is in flight"
        );
        assert_eq!(page.state(0), Some((0, EntryState::Vacant)));
        assert!(!page.host_stocked());
        drop(claim);
        assert!(!page.ring_stocked());
        assert!(!page.host_stocked());
        assert!(page.allows_host_stock());

        // 2. Host stock wins cleanly after rollback; subsequent ring claim sees
        //    HostStocked and leaves page entries and bits untouched.
        let stocked = page
            .stock(0, identity(9))
            .expect("host stock after rollback");
        assert!(page.host_stocked());
        assert!(!page.ring_stocked());
        assert_eq!(
            page.begin_ring_stock_admission(unsafe {
                RingStockOwnerProof::new_for_installed_owner()
            })
            .unwrap_err(),
            RingStockRefusal::HostStocked
        );
        assert!(page.host_stocked());
        assert!(!page.ring_stocked());
        assert_eq!(
            page.state(stocked.index()),
            Some((stocked.generation(), EntryState::Reserved))
        );

        // 3. Committed claim publishes ring_stocked permanently, returns the
        //    linear RingStockOwner for this exact page, refuses host stock /
        //    Lifecycle::reserve_stock / bind_control_address / second ring
        //    claim, and refuses cross-page RingStockOwner use byte-identically.
        let fresh = LifecycleSlot::with_hatches(LifecycleHatches::ON);
        let fresh_page = fresh.page();
        let claim = fresh_page
            .begin_ring_stock_admission(unsafe { RingStockOwnerProof::new_for_installed_owner() })
            .expect("fresh page has no committed owner")
            .expect("fresh page admits ring claim");
        let owner = claim.commit();
        assert!(owner.is_for(fresh_page));
        assert!(!owner.is_for(page));
        assert!(fresh_page.ring_stocked());
        assert!(!fresh_page.allows_host_stock());
        assert_eq!(
            fresh_page
                .begin_ring_stock_admission(unsafe {
                    RingStockOwnerProof::new_for_installed_owner()
                })
                .unwrap_err(),
            RingStockRefusal::AlreadyRingStocked
        );
        assert!(fresh_page.stock(0, identity(11)).is_err());
        assert!(Lifecycle::reserve_stock(fresh_page, 0).is_err());
        assert_eq!(fresh_page.state(0), Some((0, EntryState::Vacant)));

        // Cross-page refusal: `owner` belongs to `fresh_page`, not `other_page`
        // (unclaimed) or `second_ring_page` (separately ring-stocked).
        let other = LifecycleSlot::with_hatches(LifecycleHatches::ON);
        let other_page = other.page();
        let control_va = carrick_guest_arch::KernelVa::new(0xFFFF_0000_0055_0100);
        assert!(
            other_page
                .stock_ring_entry(&owner, 0, identity(12), control_va)
                .is_err(),
            "cross-page RingStockOwner must refuse on an unclaimed page"
        );
        assert_eq!(other_page.state(0), Some((0, EntryState::Vacant)));
        assert!(other_page.allows_host_stock());
        assert!(!other_page.ring_stocked());

        let second_ring = LifecycleSlot::with_hatches(LifecycleHatches::ON);
        let second_ring_page = second_ring.page();
        let _second_owner = second_ring_page
            .begin_ring_stock_admission(unsafe { RingStockOwnerProof::new_for_installed_owner() })
            .unwrap()
            .unwrap()
            .commit();
        assert!(
            second_ring_page
                .stock_ring_entry(&owner, 0, identity(13), control_va)
                .is_err(),
            "cross-page RingStockOwner must refuse even when target page is ring-stocked"
        );
        assert_eq!(second_ring_page.state(0), Some((0, EntryState::Vacant)));

        // Positive control: exact owner stocks `fresh_page` and publishes control_va.
        let ring_entry = fresh_page
            .stock_ring_entry(&owner, 0, identity(14), control_va)
            .expect("matching committed RingStockOwner stocks its exact page");
        assert_eq!(
            fresh_page.state(ring_entry.index()),
            Some((ring_entry.generation(), EntryState::Reserved))
        );
        assert_eq!(
            fresh_page.control_address(ring_entry),
            Some(control_va.raw())
        );
        // Sibling bind_control_address must refuse on a ring-stocked page
        // without altering the published control address or entry state.
        assert!(
            fresh_page
                .bind_control_address(ring_entry, 0xDEAD_BEEF)
                .is_err(),
            "bind_control_address must refuse on a ring-stocked page"
        );
        assert_eq!(
            fresh_page.control_address(ring_entry),
            Some(control_va.raw())
        );
        assert_eq!(
            fresh_page.state(ring_entry.index()),
            Some((ring_entry.generation(), EntryState::Reserved))
        );
        // Closed gate also refuses stock_ring_entry without mutating the slot.
        fresh_page.close();
        assert!(
            fresh_page
                .stock_ring_entry(&owner, 1, identity(15), control_va)
                .is_err()
        );
        assert_eq!(fresh_page.state(1), Some((0, EntryState::Vacant)));
        // Host stock keeps the Dekker protocol on a non-ring-stocked closed page
        // (claim backs out on the closed gate), while still refusing on a
        // ring-stocked closed page.
        assert!(fresh_page.stock(1, identity(16)).is_err());
        assert_eq!(fresh_page.state(1), Some((0, EntryState::Vacant)));
        page.close();
        let closed_host = page
            .stock(1, identity(17))
            .expect("host stock still obeys Dekker protocol on a closed host-stocked page");
        assert_eq!(
            page.state(closed_host.index()),
            Some((closed_host.generation(), EntryState::Reserved))
        );
    }
}
