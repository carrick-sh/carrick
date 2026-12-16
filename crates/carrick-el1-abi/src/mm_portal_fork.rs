//! Fork names production roots and physically retained table capacity only.
use crate::{
    El1MmHandle, PortalOperation, PortalOwnerWait, PortalWaitCause, ReservationGeneration,
    ReservationMm,
};

pub const MM_PORTAL_FORK_ESR: u64 = 0x4352_4d4d_464b_0004;
pub const MM_PORTAL_FORK_FINISH_ESR: u64 = 0x4352_4d4d_4646_0004;

pub use carrick_core_abi::{
    PortalForkCompletion, PortalForkCustody, PortalForkRequest, PortalForkTableArena,
};

use core::sync::atomic::{AtomicU64, Ordering};
const IDLE: u64 = 0;
const WRITING: u64 = 1;
const REQUESTED: u64 = 2;
const SERVICING: u64 = 3;
const CUSTODY: u64 = 4;
const ACKED: u64 = 5;
const PUBLISHED: u64 = 6;
const FINISH: u64 = 7;
const COMPLETED: u64 = 8;
const READING: u64 = 9;
pub(super) const FORK_WAIT_COMPLETED: u64 = 10;
const REQUEST_WORDS: usize = 11;
trait ForkRequestWire: Sized {
    fn encode(self) -> [u64; REQUEST_WORDS];
    fn decode(words: [u64; REQUEST_WORDS], parent_len: u64) -> Option<Self>;
}
impl ForkRequestWire for PortalForkRequest {
    fn encode(self) -> [u64; REQUEST_WORDS] {
        [
            crate::MM_PORTAL_PROTOCOL,
            self.operation.carrier.get(),
            self.operation.mm.raw(),
            self.operation.incarnation.get(),
            self.operation.sequence.get(),
            self.parent_generation.raw(),
            self.child_mm.raw(),
            self.child_tables.base,
            self.child_tables.len,
            self.parent_tables.base,
            self.kernel_control_ipa,
        ]
    }
    fn decode(words: [u64; REQUEST_WORDS], parent_len: u64) -> Option<Self> {
        if words[0] != crate::MM_PORTAL_PROTOCOL {
            return None;
        }
        let request = Self {
            operation: PortalOperation {
                carrier: core::num::NonZeroU64::new(words[1])?,
                mm: ReservationMm::new(words[2])?,
                incarnation: core::num::NonZeroU64::new(words[3])?,
                sequence: core::num::NonZeroU64::new(words[4])?,
            },
            parent_generation: ReservationGeneration::new(words[5])?,
            child_mm: ReservationMm::new(words[6])?,
            child_tables: PortalForkTableArena::new(words[7], words[8])?,
            parent_tables: PortalForkTableArena::new(words[9], parent_len)?,
            kernel_control_ipa: words[10],
        };
        request.valid().then_some(request)
    }
}

#[repr(C, align(64))]
pub struct PortalForkSlot {
    state: AtomicU64,
    request: [AtomicU64; REQUEST_WORDS],
    parent_len: AtomicU64,
    custody_index: AtomicU64,
    custody: [AtomicU64; 4],
    acknowledgment: AtomicU64,
    completion: [AtomicU64; 4],
    errno: AtomicU64,
}
impl Default for PortalForkSlot {
    fn default() -> Self {
        Self::new()
    }
}
impl PortalForkSlot {
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            request: [const { AtomicU64::new(0) }; REQUEST_WORDS],
            parent_len: AtomicU64::new(0),
            custody_index: AtomicU64::new(0),
            custody: [const { AtomicU64::new(0) }; 4],
            acknowledgment: AtomicU64::new(0),
            completion: [const { AtomicU64::new(0) }; 4],
            errno: AtomicU64::new(0),
        }
    }
    fn load_request(&self) -> Option<PortalForkRequest> {
        PortalForkRequest::decode(
            core::array::from_fn(|index| self.request[index].load(Ordering::Relaxed)),
            self.parent_len.load(Ordering::Relaxed),
        )
    }
    pub fn submit(&self, request: PortalForkRequest) -> Option<PortalForkTicket<'_>> {
        if !request.valid() {
            return None;
        }
        self.state
            .compare_exchange(IDLE, WRITING, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        for (slot, word) in self.request.iter().zip(request.encode()) {
            slot.store(word, Ordering::Relaxed);
        }
        self.parent_len
            .store(request.parent_tables.len, Ordering::Relaxed);
        self.errno.store(0, Ordering::Relaxed);
        self.acknowledgment.store(0, Ordering::Relaxed);
        self.state.store(REQUESTED, Ordering::Release);
        Some(PortalForkTicket {
            slot: self,
            request,
            settled: false,
        })
    }
    pub fn claim(&self) -> Option<PortalForkService<'_>> {
        self.state
            .compare_exchange(REQUESTED, SERVICING, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let request = self.load_request()?;
        Some(PortalForkService {
            slot: self,
            request,
        })
    }
    pub fn request_custody(&self) -> Option<(PortalForkRequest, u64, PortalForkCustody)> {
        if self.state.load(Ordering::Acquire) != CUSTODY {
            return None;
        }
        let words: [u64; 4] =
            core::array::from_fn(|index| self.custody[index].load(Ordering::Relaxed));
        let custody = PortalForkCustody::decode(words)?;
        Some((
            self.load_request()?,
            self.custody_index.load(Ordering::Relaxed),
            custody,
        ))
    }
    pub fn ack_custody(&self, operation: PortalOperation, index: u64, accepted: bool) -> bool {
        if self.state.load(Ordering::Acquire) != CUSTODY
            || self
                .load_request()
                .is_none_or(|request| request.operation != operation)
            || self.custody_index.load(Ordering::Relaxed) != index
        {
            return false;
        }
        self.acknowledgment
            .store(if accepted { 1 } else { 2 }, Ordering::Relaxed);
        self.state
            .compare_exchange(CUSTODY, ACKED, Ordering::Release, Ordering::Relaxed)
            .is_ok()
    }
    pub fn published(&self) -> Option<PortalForkCompletion> {
        if self.state.load(Ordering::Acquire) != PUBLISHED {
            return None;
        }
        self.load_completion()
    }
    fn load_completion(&self) -> Option<PortalForkCompletion> {
        let request = self.load_request()?;
        let words: [u64; 4] =
            core::array::from_fn(|index| self.completion[index].load(Ordering::Relaxed));
        if words[2] > request.child_tables.len || words[3] > request.parent_tables.len {
            return None;
        }
        Some(PortalForkCompletion {
            request,
            child: unsafe {
                El1MmHandle::from_admitted_owner(
                    request.operation.carrier,
                    request.child_mm,
                    core::num::NonZeroU64::new(words[0])?,
                )
            },
            parent_generation: ReservationGeneration::new(words[1])?,
            child_tables_used: words[2],
            parent_tables_used: words[3],
        })
    }
    pub fn finish_request(&self) -> Option<(PortalForkRequest, bool)> {
        if self.state.load(Ordering::Acquire) != FINISH {
            return None;
        }
        Some((
            self.load_request()?,
            self.acknowledgment.load(Ordering::Relaxed) == 1,
        ))
    }
    pub fn complete_finish_receipt(&self, completion: PortalForkCompletion) -> bool {
        if self.state.load(Ordering::Acquire) != FINISH
            || self.load_request() != Some(completion.request)
            || completion.child_tables_used > completion.request.child_tables.len
            || completion.parent_tables_used > completion.request.parent_tables.len
        {
            return false;
        }
        if completion.child.mm() != completion.request.child_mm
            || completion.child.carrier() != completion.request.operation.carrier
            || completion.child.incarnation().get() != self.completion[0].load(Ordering::Relaxed)
        {
            return false;
        }
        for (target, value) in self.completion.iter().zip([
            completion.child.incarnation().get(),
            completion.parent_generation.raw(),
            completion.child_tables_used,
            completion.parent_tables_used,
        ]) {
            target.store(value, Ordering::Relaxed);
        }
        self.complete_finish(0)
    }
    pub fn complete_finish(&self, errno: u32) -> bool {
        if errno > 4095 || self.state.load(Ordering::Acquire) != FINISH {
            return false;
        }
        self.errno.store(u64::from(errno), Ordering::Relaxed);
        self.state.store(COMPLETED, Ordering::Release);
        true
    }
    pub fn finish(&self, operation: PortalOperation, commit: bool) -> bool {
        if self.state.load(Ordering::Acquire) != PUBLISHED
            || self
                .load_request()
                .is_none_or(|request| request.operation != operation)
        {
            return false;
        }
        self.acknowledgment
            .store(if commit { 1 } else { 2 }, Ordering::Relaxed);
        self.state
            .compare_exchange(PUBLISHED, FINISH, Ordering::Release, Ordering::Relaxed)
            .is_ok()
    }
}
pub struct PortalForkTicket<'a> {
    slot: &'a PortalForkSlot,
    request: PortalForkRequest,
    settled: bool,
}
impl PortalForkTicket<'_> {
    /// Consume the owner's wait receipt for this exact fork request.
    pub fn take_owner_wait(&mut self) -> Option<PortalOwnerWait> {
        if self.settled
            || self.slot.state.load(Ordering::Acquire) != FORK_WAIT_COMPLETED
            || self.slot.load_request()? != self.request
        {
            return None;
        }
        let operation = self.request.operation;
        // SAFETY: the servicing owner validated this wait against the exact
        // parent operation before publishing its cause and observed revision.
        let wait = unsafe {
            decode_owner_wait_receipt(
                El1MmHandle::from_admitted_owner(
                    operation.carrier,
                    operation.mm,
                    operation.incarnation,
                ),
                self.slot.completion[0].load(Ordering::Relaxed),
                self.slot.completion[1].load(Ordering::Relaxed),
            )
        }?;
        self.slot
            .state
            .compare_exchange(
                FORK_WAIT_COMPLETED,
                READING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .ok()?;
        self.settled = true;
        self.slot.state.store(IDLE, Ordering::Release);
        Some(wait)
    }

    pub fn take_completion(&mut self) -> Option<Result<PortalForkCompletion, u32>> {
        if self.settled
            || self.slot.state.load(Ordering::Acquire) != COMPLETED
            || self.slot.load_request()? != self.request
        {
            return None;
        }
        let errno = self.slot.errno.load(Ordering::Relaxed);
        if errno > 4095 {
            return None;
        }
        let result = if errno == 0 {
            Ok(self.slot.load_completion()?)
        } else {
            Err(errno as u32)
        };
        self.slot
            .state
            .compare_exchange(COMPLETED, READING, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        self.settled = true;
        self.slot.state.store(IDLE, Ordering::Release);
        Some(result)
    }
}
pub struct PortalForkService<'a> {
    slot: &'a PortalForkSlot,
    request: PortalForkRequest,
}
impl PortalForkService<'_> {
    pub fn request(&self) -> PortalForkRequest {
        self.request
    }
    pub fn retain(&self, index: u64, custody: PortalForkCustody, cross: impl FnOnce()) -> bool {
        if self.slot.state.load(Ordering::Acquire) != SERVICING {
            return false;
        }
        let words = custody.words();
        for (slot, word) in self.slot.custody.iter().zip(words) {
            slot.store(word, Ordering::Relaxed);
        }
        self.slot.custody_index.store(index, Ordering::Relaxed);
        self.slot.acknowledgment.store(0, Ordering::Relaxed);
        self.slot.state.store(CUSTODY, Ordering::Release);
        cross();
        if self.slot.state.load(Ordering::Acquire) != ACKED {
            return false;
        }
        let accepted = self.slot.acknowledgment.load(Ordering::Relaxed) == 1;
        self.slot.state.store(SERVICING, Ordering::Release);
        accepted
    }
    pub fn publish_detached(&self, completion: PortalForkCompletion) -> Option<()> {
        if completion.request != self.request
            || self.slot.state.load(Ordering::Acquire) != SERVICING
        {
            return None;
        }
        let words = [
            completion.child.incarnation().get(),
            completion.parent_generation.raw(),
            completion.child_tables_used,
            completion.parent_tables_used,
        ];
        for (slot, word) in self.slot.completion.iter().zip(words) {
            slot.store(word, Ordering::Relaxed);
        }
        self.slot.state.store(PUBLISHED, Ordering::Release);
        Some(())
    }
    /// A wait is a pre-publication outcome. Its handle is the request's
    /// exact parent, so only cause and revision need space in the receipt.
    pub fn complete_wait(&self, wait: PortalOwnerWait) -> bool {
        let handle = wait.handle();
        let operation = self.request.operation;
        if self.slot.state.load(Ordering::Acquire) != SERVICING
            || handle.carrier() != operation.carrier
            || handle.mm() != operation.mm
            || handle.incarnation() != operation.incarnation
        {
            return false;
        }
        self.slot.completion[0].store(wait.cause().encode(), Ordering::Relaxed);
        self.slot.completion[1].store(wait.revision(), Ordering::Relaxed);
        self.slot
            .state
            .store(FORK_WAIT_COMPLETED, Ordering::Release);
        true
    }

    pub fn complete(self, errno: u32) -> bool {
        if errno > 4095 {
            return false;
        }
        self.slot.errno.store(u64::from(errno), Ordering::Relaxed);
        self.slot.state.store(COMPLETED, Ordering::Release);
        true
    }
}

/// Decode the cause and observed revision of an authenticated owner receipt.
/// The caller supplies the handle established by its portal exchange.
///
/// # Safety
/// The caller must authenticate the receipt against `handle`. Its words must
/// come from that owner's exact cause source, sampled before the failed probe.
pub unsafe fn decode_owner_wait_receipt(
    handle: El1MmHandle,
    cause: u64,
    revision: u64,
) -> Option<PortalOwnerWait> {
    let cause = PortalWaitCause::decode(cause)?;
    Some(unsafe { PortalOwnerWait::from_owner(handle, cause, revision) })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(sequence: u64) -> PortalForkRequest {
        let nz = |v| core::num::NonZeroU64::new(v).unwrap();
        PortalForkRequest {
            operation: PortalOperation {
                carrier: nz(1),
                mm: ReservationMm::new(71).unwrap(),
                incarnation: nz(4),
                sequence: nz(sequence),
            },
            parent_generation: ReservationGeneration::new(7).unwrap(),
            child_mm: ReservationMm::new(72).unwrap(),
            child_tables: PortalForkTableArena::new(0x800000, 0x200000).unwrap(),
            parent_tables: PortalForkTableArena::new(0xa00000, 0x200000).unwrap(),
            kernel_control_ipa: 0xc00000,
        }
    }
    fn completion(request: PortalForkRequest) -> PortalForkCompletion {
        PortalForkCompletion {
            request,
            child: unsafe {
                El1MmHandle::from_admitted_owner(
                    request.operation.carrier,
                    request.child_mm,
                    core::num::NonZeroU64::new(3).unwrap(),
                )
            },
            parent_generation: ReservationGeneration::new(8).unwrap(),
            child_tables_used: 0x4000,
            parent_tables_used: 0,
        }
    }
    #[test]
    fn fork_slot_custody_and_finish_are_exact_generation() {
        let slot = PortalForkSlot::new();
        let request = request(1);
        let mut ticket = slot.submit(request).unwrap();
        let service = slot.claim().unwrap();
        assert!(slot.submit(request).is_none());
        assert!(service.retain(
            0,
            PortalForkCustody::Frame {
                va: 0x40000000,
                ipa: 0x90000000,
                len: 4096,
                shared: false,
            },
            || {
                let (observed, index, _) = slot.request_custody().unwrap();
                assert_eq!(observed, request);
                assert_eq!(index, 0);
                let mut stale = request.operation;
                stale.sequence = core::num::NonZeroU64::new(2).unwrap();
                assert!(!slot.ack_custody(stale, index, true));
                assert!(!slot.ack_custody(observed.operation, index + 1, true));
                assert!(slot.ack_custody(observed.operation, index, true));
                assert!(!slot.ack_custody(observed.operation, index, true));
            }
        ));
        service.publish_detached(completion(request)).unwrap();
        assert_eq!(slot.published(), Some(completion(request)));
        assert!(ticket.take_completion().is_none());
        let mut stale = request.operation;
        stale.incarnation = core::num::NonZeroU64::new(5).unwrap();
        assert!(!slot.finish(stale, true));
        assert!(slot.finish(request.operation, false));
        assert_eq!(slot.finish_request(), Some((request, false)));
        assert!(!slot.finish(request.operation, true));
        assert!(slot.complete_finish(125));
        assert_eq!(ticket.take_completion(), Some(Err(125)));
        assert!(ticket.take_completion().is_none());
        let newer = self::request(2);
        let mut new_ticket = slot.submit(newer).unwrap();
        assert!(!slot.finish(request.operation, true));
        assert!(slot.claim().unwrap().complete(12));
        assert_eq!(new_ticket.take_completion(), Some(Err(12)));
    }
    #[test]
    fn fork_arena_refuses_overlap_and_overflow() {
        assert!(PortalForkTableArena::new(u64::MAX - 4095, 4096).is_none());
        let mut request = request(1);
        request.parent_tables = request.child_tables;
        assert!(!request.valid());
        request = self::request(1);
        request.child_mm = request.operation.mm;
        assert!(!request.valid());
    }
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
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
    fn portal_fork_slot() {
        assert_eq!(
            (size_of::<PortalForkSlot>(), align_of::<PortalForkSlot>()),
            (192, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |PortalForkSlot {
                     state: _,
                     request: _,
                     parent_len: _,
                     custody_index: _,
                     custody: _,
                     acknowledgment: _,
                     completion: _,
                     errno: _,
                 }: PortalForkSlot| {};
        field!(PortalForkSlot, state, AtomicU64, 0, 8, 8);
        field!(
            PortalForkSlot,
            request,
            [AtomicU64; REQUEST_WORDS],
            8,
            88,
            8
        );
        field!(PortalForkSlot, parent_len, AtomicU64, 96, 8, 8);
        field!(PortalForkSlot, custody_index, AtomicU64, 104, 8, 8);
        field!(PortalForkSlot, custody, [AtomicU64; 4], 112, 32, 8);
        field!(PortalForkSlot, acknowledgment, AtomicU64, 144, 8, 8);
        field!(PortalForkSlot, completion, [AtomicU64; 4], 152, 32, 8);
        field!(PortalForkSlot, errno, AtomicU64, 184, 8, 8);
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for PortalForkSlot {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                request: _,
                parent_len: _,
                custody_index: _,
                custody: _,
                acknowledgment: _,
                completion: _,
                errno: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.request,
            base_offset + ::core::mem::offset_of!(Self, request) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.parent_len,
            base_offset + ::core::mem::offset_of!(Self, parent_len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.custody_index,
            base_offset + ::core::mem::offset_of!(Self, custody_index) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.custody,
            base_offset + ::core::mem::offset_of!(Self, custody) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.acknowledgment,
            base_offset + ::core::mem::offset_of!(Self, acknowledgment) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.completion,
            base_offset + ::core::mem::offset_of!(Self, completion) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.errno,
            base_offset + ::core::mem::offset_of!(Self, errno) as u64,
            sink,
        );
    }
}
