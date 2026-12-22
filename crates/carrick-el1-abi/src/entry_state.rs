//! Linux task, entry diagnostics and host-completion state.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const SERVED_WAKES_OWED: u32 = 1;
pub const SERVED_COMMIT_OWED: u32 = 2;
pub const SERVED_FORWARD_WORK: u32 = 3;
/// The call was declined before completing and already rewound onto its
/// syscall instruction with its original first argument restored; resume
/// without restart eligibility or a published syscall return.
pub const SERVED_RERUN_WORK: u32 = 4;

/// The doorbell retains the terminal publisher's slot until host settlement.
/// One LinuxTaskState belongs to one slot, so concurrent publications OR the
/// same source, while ordinary work preserves it. No per-task ABI field moves.
pub const HOST_WORK_PROTOCOL: u64 = 2;
const PENDING_HOST_WORK_BIT: u32 = 1;
const PENDING_NATIVE_SIGNAL_WORK_BIT: u32 = 2;
/// Asynchronous host boundary kick (preemption slice, control poke, or owed EL1
/// kick via `OwedKick::absorb`). Leaves the doorbell word nonzero so the EL1
/// vector return check (`ldar`/`cbz`) and `dispatch_irq` still bounce to the
/// host before EL0 runs (`has_pending_host_work() == true`), without claiming
/// unsettled EL1 return work (`has_owed_return_work() == false`), so a short
/// preemption slice cannot defer `signal_delivery_before_work` into a livelock
/// (#4142).
const PENDING_HOST_KICK_BIT: u32 = 4;
const TERMINAL_WORK_SLOT_SHIFT: u32 = 8;
const TERMINAL_WORK_SLOT_MASK: u32 = 0x1ff << TERMINAL_WORK_SLOT_SHIFT;

#[repr(C, align(8))]
#[derive(Debug)]
pub struct LinuxTaskState {
    pub file_table: AtomicU64,
    pub fixup_pc: AtomicU64,
    pub orig_arg0: AtomicU64,
    /// The pending-host-work doorbell. Private: only
    /// [`Self::take_host_work_doorbell`] clears it, and its token must reach
    /// the host boundary that settles the owed work the doorbell announces.
    pending_host_work: AtomicU32,
    /// The served-syscall boundary. Private: only
    /// [`Self::take_served_boundary`] consumes it for its boundary, and
    /// rebinding retires it into the host-work doorbell
    /// ([`Self::retire_served_boundary`]) instead of erasing owed work.
    served_with_work: AtomicU32,
}

/// Consumed pending-host-work doorbell. EL1 rings the doorbell for owed work
/// that lives elsewhere (owed IPC wakes, deferred zone completions): taking
/// it is the one way to clear it, and this token is the one input of the
/// host step that settles that work. Nothing else can clear the doorbell.
#[must_use = "a consumed host-work doorbell must reach the boundary that settles its work"]
#[derive(Debug, Eq, PartialEq)]
pub struct HostWorkDoorbell(u32);

impl HostWorkDoorbell {
    pub fn native_terminal_slot(&self) -> Option<carrick_sched_core::SlotId> {
        let source = (self.0 & TERMINAL_WORK_SLOT_MASK) >> TERMINAL_WORK_SLOT_SHIFT;
        source
            .checked_sub(1)
            .and_then(|slot| carrick_sched_core::SlotId::from_index(slot as usize))
    }
    pub fn native_signal_wake(&self) -> bool {
        self.0 & PENDING_NATIVE_SIGNAL_WORK_BIT != 0
    }
    /// The settling boundary has delivered the owed work.
    pub fn settled(self) {}
}
impl LinuxTaskState {
    pub const fn new() -> Self {
        Self {
            file_table: AtomicU64::new(0),
            fixup_pc: AtomicU64::new(0),
            orig_arg0: AtomicU64::new(0),
            pending_host_work: AtomicU32::new(0),
            served_with_work: AtomicU32::new(0),
        }
    }
    /// Byte offset of the doorbell word, for ABI layout checks and the EL1
    /// image's direct store.
    pub const PENDING_HOST_WORK_OFFSET: usize =
        core::mem::offset_of!(LinuxTaskState, pending_host_work);

    /// Consume the doorbell. The token must be passed to the boundary that
    /// settles what it announces.
    pub fn take_host_work_doorbell(&self) -> Option<HostWorkDoorbell> {
        let work = self.pending_host_work.swap(0, Ordering::AcqRel);
        (work != 0).then_some(HostWorkDoorbell(work))
    }

    /// Byte offset of the served-boundary word, for ABI layout checks and
    /// the EL1 image's direct store.
    pub const SERVED_WITH_WORK_OFFSET: usize =
        core::mem::offset_of!(LinuxTaskState, served_with_work);

    /// The raw served-boundary word, for a census or an assertion only.
    pub fn served_word(&self) -> u32 {
        self.served_with_work.load(Ordering::Acquire)
    }

    /// Whether a served boundary is owed, without consuming it.
    pub fn served_boundary_pending(&self) -> bool {
        self.served_word() != 0
    }

    /// The task bound here is changing before its boundary was consumed. Its
    /// syscall replay belongs to that task and is dropped, but the work the
    /// boundary announced (owed wakes, a deferred completion) is not this
    /// task's: it moves to the host-work doorbell, whose only consumer
    /// settles it (#641).
    pub fn retire_served_boundary(&self) {
        if self.served_with_work.swap(0, Ordering::AcqRel) != 0 {
            self.mark_pending_host_work();
        }
    }

    pub fn has_pending_host_work(&self) -> bool {
        self.pending_host_work.load(Ordering::Acquire) != 0
    }
    /// Whether unsettled EL1/host return work (completion wakes, native signal
    /// wake, or native terminal slot) is owed, distinct from an asynchronous
    /// host boundary kick (`PENDING_HOST_KICK_BIT`).
    pub fn has_owed_return_work(&self) -> bool {
        (self.pending_host_work.load(Ordering::Acquire) & !PENDING_HOST_KICK_BIT) != 0
    }
    pub fn mark_pending_host_work(&self) {
        self.pending_host_work
            .fetch_or(PENDING_HOST_WORK_BIT, Ordering::Release);
    }
    /// Mark an asynchronous host boundary kick without claiming unsettled
    /// return work. Preserves any real work bits set concurrently.
    pub fn mark_pending_host_kick(&self) {
        self.pending_host_work
            .fetch_or(PENDING_HOST_KICK_BIT, Ordering::Release);
    }
    /// Native SIGKILL publication owes a wake to host owner continuations.
    /// Preserve this cause when ordinary host work is published concurrently.
    pub fn mark_native_signal_work(&self) {
        self.pending_host_work
            .fetch_or(PENDING_NATIVE_SIGNAL_WORK_BIT, Ordering::Release);
    }
    /// A native terminal release owes the enrolled host record owner a recheck.
    /// Its stopped slot retains the exact terminal identity through Free;
    /// the host consumes this cause before admitting another task on the slot.
    pub fn mark_native_terminal_work(&self, slot: carrick_sched_core::SlotId) {
        let source = (u32::from(slot.raw()) + 1) << TERMINAL_WORK_SLOT_SHIFT;
        self.pending_host_work.fetch_or(source, Ordering::Release);
    }
    pub fn take_served_boundary(&self) -> Option<ServedBoundary> {
        match self.served_with_work.swap(0, Ordering::AcqRel) {
            0 => None,
            SERVED_FORWARD_WORK => Some(ServedBoundary::ForwardOriginal {
                x0: self.orig_arg0.load(Ordering::Relaxed),
            }),
            SERVED_COMMIT_OWED => Some(ServedBoundary::ReplayOriginal {
                x0: self.orig_arg0.load(Ordering::Relaxed),
            }),
            SERVED_RERUN_WORK => Some(ServedBoundary::RerunAfterWork {
                x0: self.orig_arg0.load(Ordering::Relaxed),
            }),
            _ => Some(ServedBoundary::Completed),
        }
    }
    /// A wake cannot downgrade a previously owed metadata commit or rerun.
    pub fn record_completed_with_work(&self) {
        self.served_with_work
            .fetch_max(SERVED_WAKES_OWED, Ordering::AcqRel);
    }
    /// No family made an effect; carrier work must settle before retrying.
    pub fn record_forward_work(&self, original_argument0: u64) {
        self.orig_arg0.store(original_argument0, Ordering::Relaxed);
        self.served_with_work
            .store(SERVED_FORWARD_WORK, Ordering::Release);
    }
    /// The call was rewound onto its syscall instruction with `original_argument0`
    /// restored so the guest reruns it after carrier work settles.
    pub fn record_rerun_work(&self, original_argument0: u64) {
        self.orig_arg0.store(original_argument0, Ordering::Relaxed);
        self.served_with_work
            .store(SERVED_RERUN_WORK, Ordering::Release);
    }
    /// A family made an effect and still owes its metadata commit.
    pub fn record_commit_owed(&self, orig_arg0: u64) {
        self.orig_arg0.store(orig_arg0, Ordering::Relaxed);
        self.served_with_work
            .store(SERVED_COMMIT_OWED, Ordering::Release);
    }
}
impl Default for LinuxTaskState {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C, align(8))]
#[derive(Debug)]
pub struct LinuxTaskMetadata {
    pub lifecycle_page: AtomicU64,
    pub control_slot: AtomicU64,
    /// Namespace-visible process leader, published by the task owner.
    pub visible_pid: AtomicU32,
    /// Nonzero while the exact loaded task is owned by a ptrace tracer.
    pub ptrace_traced: AtomicU32,
}
impl LinuxTaskMetadata {
    pub const fn new() -> Self {
        Self {
            lifecycle_page: AtomicU64::new(0),
            control_slot: AtomicU64::new(0),
            visible_pid: AtomicU32::new(0),
            ptrace_traced: AtomicU32::new(0),
        }
    }
}
impl Default for LinuxTaskMetadata {
    fn default() -> Self {
        Self::new()
    }
}
const _: () = {
    // Literal wire layout pinned for both AArch64 EL1 and x86 CPL0 images.
    assert!(core::mem::size_of::<LinuxTaskState>() == 32);
    assert!(core::mem::align_of::<LinuxTaskState>() == 8);
    assert!(core::mem::offset_of!(LinuxTaskState, file_table) == 0);
    assert!(core::mem::offset_of!(LinuxTaskState, fixup_pc) == 8);
    assert!(core::mem::offset_of!(LinuxTaskState, orig_arg0) == 16);
    assert!(core::mem::offset_of!(LinuxTaskState, pending_host_work) == 24);
    assert!(core::mem::offset_of!(LinuxTaskState, served_with_work) == 28);
    assert!(core::mem::size_of::<LinuxTaskMetadata>() == 24);
    assert!(core::mem::align_of::<LinuxTaskMetadata>() == 8);
    assert!(core::mem::offset_of!(LinuxTaskMetadata, lifecycle_page) == 0);
    assert!(core::mem::offset_of!(LinuxTaskMetadata, control_slot) == 8);
    assert!(core::mem::offset_of!(LinuxTaskMetadata, visible_pid) == 16);
    assert!(core::mem::offset_of!(LinuxTaskMetadata, ptrace_traced) == 20);
};

/// What a thread owes the host after EL1 served its syscall with work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServedBoundary {
    /// The call is complete; only owed wakes are delivered. The guest
    /// resumes after the syscall instruction.
    Completed,
    /// EL1 edited the guest tables but the host must still commit the call's
    /// metadata. The host runs the call again, and it must see the ORIGINAL
    /// arguments: EL1 overwrote x0 with the result, so `x0` here is the
    /// argument 0 EL1 preserved. Never re-read x0 from the mutated frame.
    ReplayOriginal { x0: u64 },
    /// No family made an effect. Retry the original instruction after carrier
    /// work settles; unlike ReplayOriginal, no metadata commit is owed.
    ForwardOriginal { x0: u64 },
    /// No family made an effect, and the frame is already rewound onto its
    /// syscall instruction with `x0` restored. Settle carrier work and resume
    /// there without restart eligibility or publishing a syscall return.
    RerunAfterWork { x0: u64 },
}

/// Ordinal in the Linux personality's AArch64-shaped dispatch namespace.
pub type CanonicalOrdinal = carrick_syscall_abi::CanonicalNr;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanonicalCall {
    pub isa: carrick_guest_arch::GuestIsa,
    pub canonical: CanonicalOrdinal,
    pub native: carrick_guest_arch::NativeOrdinal,
    /// Register arguments stay raw until the common personality interprets them.
    pub args: [u64; 6],
    pub stack: carrick_guest_arch::UserVa,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallResult(i64);
impl SyscallResult {
    pub const fn from_errno(errno: carrick_syscall_abi::LinuxErrno) -> Self {
        Self(errno.guest_retval())
    }
    pub const fn new(result: i64) -> Self {
        Self(result)
    }
    pub const fn raw(self) -> i64 {
        self.0
    }
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for LinuxTaskState {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                file_table: _,
                fixup_pc: _,
                orig_arg0: _,
                pending_host_work: _,
                served_with_work: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.file_table,
            base_offset + ::core::mem::offset_of!(Self, file_table) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fixup_pc,
            base_offset + ::core::mem::offset_of!(Self, fixup_pc) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.orig_arg0,
            base_offset + ::core::mem::offset_of!(Self, orig_arg0) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.pending_host_work,
            base_offset + ::core::mem::offset_of!(Self, pending_host_work) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.served_with_work,
            base_offset + ::core::mem::offset_of!(Self, served_with_work) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for LinuxTaskMetadata {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                lifecycle_page: _,
                control_slot: _,
                visible_pid: _,
                ptrace_traced: _,
            } = value;
        };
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
            |value: &Self| &value.visible_pid,
            base_offset + ::core::mem::offset_of!(Self, visible_pid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ptrace_traced,
            base_offset + ::core::mem::offset_of!(Self, ptrace_traced) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod host_work_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    #[test]
    fn terminal_source_survives_signal_and_ordinary_work_until_consumed() {
        for slot in [
            carrick_sched_core::SlotId::new(0),
            carrick_sched_core::SlotId::new(255),
        ] {
            let state = LinuxTaskState::new();
            state.mark_native_terminal_work(slot);
            state.mark_native_signal_work();
            state.mark_pending_host_work();
            state.mark_native_terminal_work(slot);
            let work = state.take_host_work_doorbell().unwrap();
            assert_eq!(work.native_terminal_slot(), Some(slot));
            assert!(work.native_signal_wake());
            work.settled();
            assert!(!state.has_pending_host_work());
            state.mark_pending_host_work();
            let work = state.take_host_work_doorbell().unwrap();
            assert_eq!(work.native_terminal_slot(), None);
            work.settled();
        }
    }

    #[test]
    fn native_signal_wake_cause_survives_ordinary_publication() {
        let state = LinuxTaskState::new();
        state.mark_native_signal_work();
        state.mark_pending_host_work();
        let doorbell = state.take_host_work_doorbell().unwrap();
        assert!(doorbell.native_signal_wake());
        assert_eq!(state.take_served_boundary(), None);
        doorbell.settled();
        assert!(!state.has_pending_host_work());
    }

    #[test]
    fn host_kick_bounces_boundary_without_claiming_owed_return_work() {
        let state = LinuxTaskState::new();
        state.mark_pending_host_kick();
        assert!(state.has_pending_host_work());
        assert!(!state.has_owed_return_work());
        // Concurrent real return work is preserved and immediately flips
        // `has_owed_return_work()`.
        state.mark_native_signal_work();
        assert!(state.has_owed_return_work());
        let doorbell = state.take_host_work_doorbell().unwrap();
        assert!(doorbell.native_signal_wake());
        assert_eq!(doorbell.native_terminal_slot(), None);
        doorbell.settled();
        assert!(!state.has_pending_host_work());
        assert!(!state.has_owed_return_work());
    }

    #[test]
    fn rerun_boundary_survives_a_later_wake_without_becoming_completed() {
        let state = LinuxTaskState::new();
        let arg0 = (-4_i64) as u64;
        state.record_rerun_work(arg0);
        state.record_completed_with_work();
        assert_eq!(
            state.take_served_boundary(),
            Some(ServedBoundary::RerunAfterWork { x0: arg0 })
        );
        assert_eq!(state.take_served_boundary(), None);
    }
}

#[cfg(test)]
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
    fn linux_task_state() {
        assert_eq!(
            (size_of::<LinuxTaskState>(), align_of::<LinuxTaskState>()),
            (32, 8)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |LinuxTaskState {
                     file_table: _,
                     fixup_pc: _,
                     orig_arg0: _,
                     pending_host_work: _,
                     served_with_work: _,
                 }: LinuxTaskState| {};
        field!(LinuxTaskState, file_table, AtomicU64, 0, 8, 8);
        field!(LinuxTaskState, fixup_pc, AtomicU64, 8, 8, 8);
        field!(LinuxTaskState, orig_arg0, AtomicU64, 16, 8, 8);
        field!(LinuxTaskState, pending_host_work, AtomicU32, 24, 4, 4);
        field!(LinuxTaskState, served_with_work, AtomicU32, 28, 4, 4);
    }

    #[test]
    fn linux_task_metadata() {
        assert_eq!(
            (
                size_of::<LinuxTaskMetadata>(),
                align_of::<LinuxTaskMetadata>()
            ),
            (24, 8)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |LinuxTaskMetadata {
                     lifecycle_page: _,
                     control_slot: _,
                     visible_pid: _,
                     ptrace_traced: _,
                 }: LinuxTaskMetadata| {};
        field!(LinuxTaskMetadata, lifecycle_page, AtomicU64, 0, 8, 8);
        field!(LinuxTaskMetadata, control_slot, AtomicU64, 8, 8, 8);
        field!(LinuxTaskMetadata, visible_pid, AtomicU32, 16, 4, 4);
        field!(LinuxTaskMetadata, ptrace_traced, AtomicU32, 20, 4, 4);
    }
}
