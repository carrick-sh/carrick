//! The carrier's earliest process alarm (#2876, #3821): the due point of the
//! soonest in-ring `ITIMER_REAL`, as one zone word that every ISA's hardware
//! timer arm already reads through [`crate::ZoneTables::hardware_deadline`].
//!
//! The personality owns each process's timer; this word only carries the
//! earliest due point to the scheduler's one timer, and the claim of an
//! expiry back to the personality. Timer expiry on any vCPU claims a due
//! alarm ([`crate::ZoneTables::expire_timer`]) and leaves it pending; the next
//! signal-ingress drain on that vCPU (idle, interrupt return, syscall
//! return, resume) takes it and raises the signal. No second timer exists:
//! the due point rides the slot timer every vCPU already arms.
use super::{AtomicU64, Ordering};

/// Zero is "no alarm" in both words, so an all-zero zone has none.
#[repr(C)]
pub struct ProcessAlarmWord {
    /// The earliest published due counter tick, or 0.
    pub(super) due: AtomicU64,
    /// 1 while a claimed expiry waits for a drain to raise it.
    pub(super) pending: AtomicU64,
}

/// Literal wire layout, the same on both image ABIs (ARM EL1, x86 CPL0).
pub const PROCESS_ALARM_WORD_LAYOUT_FACTS: [u64; 4] = [16, 8, 0, 8];

#[cfg(not(feature = "loom"))]
const _: () = {
    assert!(core::mem::size_of::<ProcessAlarmWord>() == 16);
    assert!(core::mem::align_of::<ProcessAlarmWord>() == 8);
    assert!(core::mem::offset_of!(ProcessAlarmWord, due) == 0);
    assert!(core::mem::offset_of!(ProcessAlarmWord, pending) == 8);
};

impl ProcessAlarmWord {
    /// Lower the published due point to `due` (never raise it). A later due
    /// than the one published is kept by the earlier one's expiry: the drain
    /// that serves it republishes every timer still armed. Tick 0 is never a
    /// due point, so it is published as tick 1.
    pub(super) fn publish(&self, due: u64) {
        let due = due.max(1);
        let _ = self
            .due
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current == 0 || due < current).then_some(due)
            });
    }

    pub(super) fn due(&self) -> Option<u64> {
        match self.due.load(Ordering::Acquire) {
            0 => None,
            due => Some(due),
        }
    }

    /// Claim a due point at or before `now`: it leaves the hardware deadline
    /// and becomes pending, exactly once however many vCPUs expire it.
    pub(super) fn claim(&self, now: u64) -> bool {
        let due = self.due.load(Ordering::Acquire);
        if due == 0 || due > now {
            return false;
        }
        if self
            .due
            .compare_exchange(due, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Another vCPU claimed it, or an earlier one was published; the
            // latter is claimed at its own (already passed) expiry.
            return false;
        }
        self.pending.store(1, Ordering::Release);
        true
    }

    pub(super) fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire) != 0
    }

    pub(super) fn take(&self) -> bool {
        self.pending.swap(0, Ordering::AcqRel) != 0
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ProcessAlarmWord {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self { due: _, pending: _ } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.due,
            base_offset + ::core::mem::offset_of!(Self, due) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.pending,
            base_offset + ::core::mem::offset_of!(Self, pending) as u64,
            sink,
        );
    }
}
