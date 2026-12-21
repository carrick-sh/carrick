//! Owned host bytes and exact retained-data handshake for the production EL1
//! service. Selection and copy borrow the current executor on its maintenance
//! root; neither installs target user translations or needs a spare CPU.
mod prepared;
mod staging;
use crate::{Aarch64EngineCore, Aarch64Vmm};
use carrick_el1_abi::{
    MmPortalSlots, PortalByteRange, PortalOperation, PortalRetainedData, PortalSelectedData,
    PortalTransferIntent, PortalTransferRequest, ReservationMm, TrapFrame,
};
use carrick_hal::TrapError;
use core::num::NonZeroU64;
pub use staging::prepare_write;

pub enum SupplyProgress {
    Physical(carrick_guest_mem::OwnedMemoryWait),
    Ready,
    Declined,
    OwnerWait(carrick_el1_abi::PortalOwnerWait),
}

/// Fulfil one exact owner-issued physical request before retrying the same
/// transfer. The request carries the MM and exact mapping incarnations;
/// the guest validates both again while applying the descriptor transaction.
pub fn supply<V: Aarch64Vmm, C: TransferCustody + ?Sized>(
    engine: &Aarch64EngineCore<V>,
    custody: &C,
    slots: &MmPortalSlots,
    target: TransferTarget,
    request: carrick_guest_mem::MemorySupplyRequest,
) -> Result<SupplyProgress, TrapError> {
    use carrick_guest_mem::MemorySupplyRequest;
    let window = match request {
        MemorySupplyRequest::Grant(window) => window,
        MemorySupplyRequest::Cow(window) => {
            return custody.refill_cow(target, window).map(|ready| {
                if ready {
                    SupplyProgress::Ready
                } else {
                    SupplyProgress::Declined
                }
            });
        }
        MemorySupplyRequest::Metadata { .. } => return Ok(SupplyProgress::Declined),
    };
    if window.operation.carrier != target.handle.carrier()
        || window.operation.mm != target.handle.mm()
        || window.operation.incarnation != target.handle.incarnation()
    {
        return Err(TrapError::Hypervisor(
            "owner grant request differs from selected root".into(),
        ));
    }
    let grant = match custody.prepare(target, window)? {
        TransferPreparation::Grant(grant) => grant,
        TransferPreparation::Pending(wait) => return Ok(SupplyProgress::Physical(wait)),
        // A peer installed the exact fault page while this physical request
        // was in flight. No host bytes were delivered; select again under
        // the owner's current root and source authority.
        TransferPreparation::PeerResident => return Ok(SupplyProgress::Ready),
        TransferPreparation::Declined => {
            trace_grant_refusal(window, 1);
            return Ok(SupplyProgress::Declined);
        }
    };
    let mut service = engine.transfer_service_loan()?;
    let slot = slots
        .grant(service.slot()?)
        .ok_or_else(|| TrapError::Hypervisor("owner grant slot absent".into()))?;
    let _notify_transfer = NotifyTransferOnDrop::for_slots(slots);
    if !slot.submit_with_trace(
        window,
        grant.transaction(),
        carrick_hal::diagnostic_capture::trace_grant_refusals(),
    ) {
        return Err(TrapError::Hypervisor(
            "owner grant slot occupied by another request".into(),
        ));
    }
    let result = run_selected_service(
        &mut service,
        TrapFrame {
            esr: carrick_el1_abi::MM_PORTAL_GRANT_ESR,
            ..TrapFrame::default()
        },
        target,
        None,
        &mut || false,
    );
    drop(service);
    finish_supply(grant, slot, window, target, result)
}

pub(crate) struct NotifyTransferOnDrop<'a>(Option<&'a carrick_el1_abi::ZoneTables>);
impl<'a> NotifyTransferOnDrop<'a> {
    pub(crate) fn for_slots(slots: &MmPortalSlots) -> Self {
        let region = carrick_el1_abi::get_el1_region_host_ptr();
        let zone = (region != 0
            && slots as *const MmPortalSlots as usize
                == region + carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
            .then(|| unsafe {
                &*((region + carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                    as *const carrick_el1_abi::ZoneTables)
            });
        Self(zone)
    }
    pub(crate) fn for_slot_ptr(slot: *const carrick_el1_abi::PortalTransferSlot) -> Self {
        let region = carrick_el1_abi::get_el1_region_host_ptr();
        let portal_base = region + carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize;
        let portal_end = portal_base + core::mem::size_of::<MmPortalSlots>();
        let ptr = slot as usize;
        let zone = (region != 0 && ptr >= portal_base && ptr < portal_end).then(|| unsafe {
            &*((region + carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                as *const carrick_el1_abi::ZoneTables)
        });
        Self(zone)
    }
}
impl Drop for NotifyTransferOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(zone) = self.0 {
            zone.notify_transfer_waiters(
                None,
                carrick_sched_core::spaces::notification::SpaceReleaseVenue {
                    zone,
                    waker: carrick_sched_core::Waker::Host,
                    deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                        &|_, _, owned| {
                            let _ = owned.defer_handbacks();
                        },
                    ),
                },
            );
        }
    }
}

fn finish_supply(
    mut grant: Box<dyn TransferGrant>,
    slot: &carrick_el1_abi::PortalGrantSlot,
    window: carrick_el1_abi::PortalGrantWindow,
    target: TransferTarget,
    result: Result<TrapFrame, TrapError>,
) -> Result<SupplyProgress, TrapError> {
    if let Some((receipt, trace)) = slot.take_receipt_with_trace(window, grant.transaction()) {
        let settled = grant.settle(&receipt, trace)?;
        result?;
        Ok(if settled {
            SupplyProgress::Ready
        } else {
            SupplyProgress::Declined
        })
    } else if slot.withdraw(window, grant.transaction()) {
        trace_grant_refusal(window, 2);
        let frame = result?;
        carrick_observability::probes::el1_grant_refusal(
            24,
            frame.x[0],
            frame.slot,
            frame.x[16],
            frame.x[17],
        );
        // Withdrawal proves no descriptor was claimed. Release the speculative
        // physical grant before handing a generation-exact wait to the caller.
        drop(grant);
        if let Some(wait) = authenticated_owner_wait(target, &frame)? {
            Ok(SupplyProgress::OwnerWait(wait))
        } else {
            Ok(SupplyProgress::Declined)
        }
    } else {
        carrick_fatal::carrick_fatal!(
            "aarch64::user_transfer",
            "unsettled owner grant retains physical custody"
        );
    }
}

pub(crate) fn authenticated_owner_wait(
    target: TransferTarget,
    frame: &TrapFrame,
) -> Result<Option<carrick_el1_abi::PortalOwnerWait>, TrapError> {
    if frame.x[0] != 11 || frame.x[14] != 3 {
        return Ok(None);
    }
    let cause = carrick_el1_abi::PortalWaitCause::decode(frame.x[16])
        .ok_or_else(|| TrapError::Hypervisor("grant returned invalid owner wait".into()))?;
    // SAFETY: the exact carrier service authenticated this target's
    // notification source before testing its admission condition.
    Ok(Some(unsafe {
        carrick_el1_abi::PortalOwnerWait::from_owner(target.handle, cause, frame.x[17])
    }))
}

/// Capture only the refused immutable selection, never a host policy answer.
fn trace_grant_refusal(window: carrick_el1_abi::PortalGrantWindow, reason: u32) {
    use carrick_observability::probes::el1_grant_refusal;
    el1_grant_refusal(
        reason * 10 + 1,
        window.operation.carrier.get(),
        window.operation.mm.raw(),
        window.operation.incarnation.get(),
        window.mapping_incarnation.raw(),
    );
    el1_grant_refusal(
        reason * 10 + 2,
        window.range.start(),
        window.range.len(),
        window.protection.bits(),
        window.fault_page,
    );
    el1_grant_refusal(
        reason * 10 + 3,
        window.host_backing.map_or(0, |s| s.handle().get()),
        window.host_backing.map_or(0, |s| s.generation().get()),
        window.host_backing.map_or(0, |s| s.offset()),
        window.operation.sequence.get(),
    );
}

/// Host physical custody, with no permission or VA-translation authority.
pub trait TransferPin {
    fn pending(&self) -> Option<carrick_guest_mem::OwnedMemoryWait> {
        None
    }
    fn identity(&self) -> PortalRetainedData;
    /// Bounded memcpy only. All potentially blocking content revocation must
    /// finish during retention, before EL1 takes the copy editor.
    fn copy(&mut self, request: carrick_el1_abi::PortalCopyRequest<'_>, bytes: &mut [u8]) -> bool;
    fn copy_out(&mut self, request: carrick_el1_abi::PortalCopyRequest<'_>, bytes: &[u8]) -> bool;
    fn atomic_compare_exchange_u32(
        &mut self,
        _request: carrick_el1_abi::PortalCopyRequest<'_>,
        _expected: u32,
        _desired: u32,
    ) -> Option<u32> {
        None
    }
}
impl TransferPin for Box<dyn TransferPin> {
    fn pending(&self) -> Option<carrick_guest_mem::OwnedMemoryWait> {
        (**self).pending()
    }
    fn identity(&self) -> PortalRetainedData {
        (**self).identity()
    }
    fn copy(&mut self, request: carrick_el1_abi::PortalCopyRequest<'_>, bytes: &mut [u8]) -> bool {
        (**self).copy(request, bytes)
    }
    fn copy_out(&mut self, request: carrick_el1_abi::PortalCopyRequest<'_>, bytes: &[u8]) -> bool {
        (**self).copy_out(request, bytes)
    }
    fn atomic_compare_exchange_u32(
        &mut self,
        request: carrick_el1_abi::PortalCopyRequest<'_>,
        expected: u32,
        desired: u32,
    ) -> Option<u32> {
        (**self).atomic_compare_exchange_u32(request, expected, desired)
    }
}
/// The byte half every retained physical transfer pin shares: the exact
/// request check, the bounded copy, and the aligned compare-exchange over
/// the host bytes the pin retains. A backend's pin keeps the backing alive
/// and adds only what a completed write must publish (code dirtiness,
/// executable publication), so these rules exist once for every carrier.
pub struct RetainedCopy {
    carrier: NonZeroU64,
    identity: PortalRetainedData,
    selected: PortalSelectedData,
    intent: PortalTransferIntent,
    pointer: *mut u8,
    len: usize,
}

/// Which way a [`RetainedCopy`] moves bytes.
pub enum TransferBytes<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

impl TransferBytes<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Read(bytes) => bytes.len(),
            Self::Write(bytes) => bytes.len(),
        }
    }
}

impl RetainedCopy {
    /// # Safety
    ///
    /// `pointer` must address `len` bytes of host memory that stay mapped and
    /// owned by the caller's pin for this value's whole life, and that no
    /// other Rust reference aliases while a copy runs.
    pub unsafe fn new(
        carrier: NonZeroU64,
        identity: PortalRetainedData,
        selected: PortalSelectedData,
        intent: PortalTransferIntent,
        pointer: *mut u8,
        len: usize,
    ) -> Self {
        Self {
            carrier,
            identity,
            selected,
            intent,
            pointer,
            len,
        }
    }

    pub fn identity(&self) -> PortalRetainedData {
        self.identity
    }

    pub fn selected(&self) -> PortalSelectedData {
        self.selected
    }

    pub fn intent(&self) -> PortalTransferIntent {
        self.intent
    }

    pub fn pointer(&self) -> *mut u8 {
        self.pointer
    }

    /// Whether `request` names exactly this retention.
    fn names(&self, request: &carrick_core_abi::PortalTransferRequest) -> bool {
        request.operation.carrier == self.carrier
            && request.retained == self.identity
            && request.selected == self.selected
            && request.intent == self.intent
    }

    /// Copy `bytes` in the direction they name, if the request is exactly
    /// this retention's and fits it. A write needs a write intent. Returns
    /// whether the bytes moved; the caller then publishes a completed write.
    pub fn copy(
        &mut self,
        authorization: carrick_el1_abi::PortalCopyRequest<'_>,
        bytes: TransferBytes<'_>,
    ) -> bool {
        let len = bytes.len();
        let request = authorization.request();
        if !self.names(&request)
            || request.range.len() > self.len as u64
            || request.range.len() != len as u64
            || (matches!(bytes, TransferBytes::Write(_)) && !self.intent.is_write())
        {
            return false;
        }
        // SAFETY: exact authorization, and the caller's pin retains this
        // bounded interval (`new`). The typed buffer chooses the direction.
        unsafe {
            match bytes {
                TransferBytes::Read(bytes) => {
                    if len == core::mem::size_of::<u32>()
                        && (self.pointer as usize).is_multiple_of(4)
                    {
                        let word = core::sync::atomic::AtomicU32::from_ptr(self.pointer.cast())
                            .load(core::sync::atomic::Ordering::Acquire);
                        bytes.copy_from_slice(&word.to_ne_bytes());
                    } else {
                        core::ptr::copy_nonoverlapping(self.pointer, bytes.as_mut_ptr(), len);
                    }
                }
                TransferBytes::Write(bytes) => {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.pointer, len);
                }
            }
        }
        true
    }

    /// Compare-exchange the aligned word this write retention holds. Returns
    /// the observed value, or `None` when the request isn't exactly this
    /// retention's. The caller publishes the write when observed == expected.
    pub fn compare_exchange_u32(
        &mut self,
        authorization: carrick_el1_abi::PortalCopyRequest<'_>,
        expected: u32,
        desired: u32,
    ) -> Option<u32> {
        let request = authorization.request();
        if !self.names(&request)
            || !self.intent.is_write()
            || request.range.len() != 4
            || self.len < 4
            || !(self.pointer as usize).is_multiple_of(4)
        {
            return None;
        }
        // SAFETY: exact authorization, and the caller's write pin retains
        // this aligned word for the whole compare-exchange.
        let word = unsafe { core::sync::atomic::AtomicU32::from_ptr(self.pointer.cast()) };
        Some(
            match word.compare_exchange(
                expected,
                desired,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            ) {
                Ok(value) | Err(value) => value,
            },
        )
    }
}

/// Retained physical ownership may move from synchronous preparation into
/// a service ledger. Exclusion guards and executor loans stay at preparation.
pub trait TransferGrant: Send {
    /// Release retained ownership only after authenticating that its exact VM
    /// generation was destroyed. A live or unknown generation must refuse.
    fn release_destroyed_vm(&mut self) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "grant has no destroyed-VM proof".into(),
        ))
    }
    fn transaction(&self) -> &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn;
    /// Return true only when exact receipt settlement permits a fresh owner
    /// selection: either the grant applied or EL1 refused a stale root before
    /// publication. Physical custody is released before the caller retries.
    fn settle(
        &mut self,
        receipt: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorReceipt,
        trace: Option<carrick_mmu_core::live_descriptor_words::GrantRefusalTrace>,
    ) -> Result<bool, TrapError>;
}
pub enum TransferPreparation {
    Pending(carrick_guest_mem::OwnedMemoryWait),
    Grant(Box<dyn TransferGrant>),
    PeerResident,
    Declined,
}
pub trait TransferCustody {
    type Pin: TransferPin;
    fn carrier(&self) -> NonZeroU64;
    fn prepare(
        &self,
        target: TransferTarget,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<TransferPreparation, TrapError>;
    fn publish_executable(
        &self,
        target: TransferTarget,
        request: carrick_core_abi::PortalExecutablePublication,
    ) -> bool;
    fn refill_cow(
        &self,
        target: TransferTarget,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<bool, TrapError>;
    fn finish_maintenance(
        &self,
        _target: TransferTarget,
        _request: carrick_el1_abi::PortalBackingMaintenance,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "owner maintenance settlement unavailable".into(),
        ))
    }
    fn refill_maintenance(
        &self,
        _target: TransferTarget,
        _request: carrick_el1_abi::PortalBackingMaintenance,
    ) -> Result<bool, TrapError> {
        Ok(false)
    }
    fn retain(
        &self,
        selected: PortalSelectedData,
        len: usize,
        intent: PortalTransferIntent,
    ) -> Result<Option<Self::Pin>, TrapError>;
}

pub type ErasedPhysicalCustody = dyn TransferCustody<Pin = Box<dyn TransferPin>>;

/// EL1's portal refused a BIND, with the errno it answered. A refusal is
/// EL1's verdict on the binding, never a transport failure: the BIND ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindRefused(pub carrick_abi::LinuxErrno);

/// The target binding comes from the admitted production MM and ASID owner.
#[derive(Clone, Copy)]
pub struct TransferTarget {
    handle: carrick_el1_abi::El1MmHandle,
    ttbr0: u64,
}

impl TransferTarget {
    pub fn from_handle(handle: carrick_el1_abi::El1MmHandle, ttbr0: u64) -> Self {
        Self { handle, ttbr0 }
    }
    pub fn handle(self) -> carrick_el1_abi::El1MmHandle {
        self.handle
    }
    pub fn ttbr0(self) -> u64 {
        self.ttbr0
    }
    pub fn bind<V: Aarch64Vmm, C: TransferCustody + ?Sized>(
        engine: &Aarch64EngineCore<V>,
        mm: ReservationMm,
        ttbr0: u64,
        custody: &C,
        slots: &MmPortalSlots,
    ) -> Result<Result<Self, BindRefused>, TrapError> {
        Self::bind_with(engine, mm, ttbr0, custody, slots, None)
    }
    pub fn bind_closed<V: Aarch64Vmm, C: TransferCustody + ?Sized>(
        engine: &Aarch64EngineCore<V>,
        token: carrick_el1_abi::PortalClosedRootBind,
        custody: &C,
        slots: &MmPortalSlots,
    ) -> Result<Result<Self, BindRefused>, TrapError> {
        if token.carrier() != custody.carrier() {
            return Err(TrapError::Hypervisor(
                "closed BIND carrier differs from the transfer custodian".into(),
            ));
        }
        Self::bind_with(
            engine,
            token.mm(),
            token.ttbr0(),
            custody,
            slots,
            Some(token),
        )
    }
    fn bind_with<V: Aarch64Vmm, C: TransferCustody + ?Sized>(
        engine: &Aarch64EngineCore<V>,
        mm: ReservationMm,
        ttbr0: u64,
        custody: &C,
        slots: &MmPortalSlots,
        closed: Option<carrick_el1_abi::PortalClosedRootBind>,
    ) -> Result<Result<Self, BindRefused>, TrapError> {
        let mut service = engine.transfer_service_loan()?;
        let region = carrick_el1_abi::get_el1_region_host_ptr();
        if region == 0
            || slots as *const MmPortalSlots as usize
                != region + carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize
            || !slots.bind_carrier(custody.carrier())
        {
            return Err(TrapError::Hypervisor(
                "UserTransfer carrier binding mismatch".into(),
            ));
        }
        let mut frame = TrapFrame {
            esr: carrick_el1_abi::MM_PORTAL_BIND_ESR,
            ..TrapFrame::default()
        };
        frame.x[1] = custody.carrier().get();
        frame.x[2] = mm.raw();
        if let Some(token) = closed {
            frame.x[6] = 1;
            frame.x[7] = token.ttbr0();
        }
        let receipt = service.run_user(frame, &mut || false)?;
        carrick_observability::probes::hvpatch_el1_owner_bind_result(receipt.x[0]);
        if receipt.x[0] != 0 {
            let errno = i32::try_from(receipt.x[0]).map_err(|_| {
                TrapError::Hypervisor(format!("EL1 BIND answered errno {:#x}", receipt.x[0]))
            })?;
            return Ok(Err(BindRefused(carrick_abi::LinuxErrno::new(errno))));
        }
        let incarnation = NonZeroU64::new(receipt.x[3])
            .ok_or_else(|| TrapError::Hypervisor("EL1 bind returned zero incarnation".into()))?;
        // SAFETY: exact carrier service authenticated the admitted MM root
        // while executing on the carrier maintenance root.
        let handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(custody.carrier(), mm, incarnation)
        };
        Ok(Ok(Self { handle, ttbr0 }))
    }
}

pub enum UserTransfer {
    CopyIn {
        address: u64,
        len: usize,
        intent: PortalTransferIntent,
    },
    CopyOut {
        address: u64,
        bytes: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferProgress {
    Retired(carrick_el1_abi::El1MmHandle),
    Physical(carrick_guest_mem::OwnedMemoryWait),
    Complete,
    Advanced,
    Suspended,
    OwnerWait(carrick_el1_abi::PortalOwnerWait),
    Supply(carrick_guest_mem::MemorySupplyRequest),
    Refused(carrick_abi::LinuxErrno),
}

/// A suspension owns its host byte buffer and completed prefix. It carries no
/// root lock, editor or frame pin while scheduler waits. Synchronous grant
/// preparation owns its physical pins until
/// its exact guest receipt settles.
pub struct OwnedUserTransfer {
    target: TransferTarget,
    address: u64,
    intent: PortalTransferIntent,
    bytes: Vec<u8>,
    offset: usize,
    fork_sequence: Option<NonZeroU64>,
    allow_short_prefix: bool,
}
impl OwnedUserTransfer {
    pub fn new(target: TransferTarget, request: UserTransfer) -> Option<Self> {
        let (address, intent, bytes) = match request {
            UserTransfer::CopyOut { address, bytes } => {
                (address, PortalTransferIntent::UserWrite, bytes)
            }
            UserTransfer::CopyIn {
                address,
                len,
                intent,
            } => {
                if intent.is_write() {
                    return None;
                }
                (address, intent, vec![0; len])
            }
        };
        address.checked_add(bytes.len() as u64)?;
        Some(Self {
            target,
            address,
            intent,
            bytes,
            offset: 0,
            fork_sequence: None,
            allow_short_prefix: false,
        })
    }
    /// Allow a `CopyIn` transfer to return its already-copied prefix when a
    /// later page is refused with `EFAULT`, preserving Linux short counts
    /// across suspensions.
    pub fn with_short_prefix(mut self) -> Self {
        if !self.intent.is_write() {
            self.allow_short_prefix = true;
        }
        self
    }
    pub(crate) fn allows_short_prefix(&self) -> bool {
        self.allow_short_prefix
    }
    pub(crate) fn truncate_to_offset(&mut self) {
        self.bytes.truncate(self.offset);
    }
    /// Scope only the fork task-commit copyout to the exact retained parent
    /// operation. Generic transfers remain excluded while Fork is pending.
    pub fn authorize_fork_parent_write(&mut self, operation: PortalOperation) -> bool {
        if operation.carrier != self.target.handle.carrier()
            || operation.mm != self.target.handle.mm()
            || operation.incarnation != self.target.handle.incarnation()
            || !matches!(
                self.intent,
                PortalTransferIntent::UserRead | PortalTransferIntent::UserWrite
            )
        {
            return false;
        }
        self.fork_sequence = Some(operation.sequence);
        true
    }
    pub(crate) fn target_handle(&self) -> carrick_el1_abi::El1MmHandle {
        self.target.handle
    }
    pub(crate) fn address(&self) -> u64 {
        self.address
    }
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn offset(&self) -> usize {
        self.offset
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// One page per admission; never keeps the editor across the next chunk,
    /// a grant/refill, a scheduler suspension, or host I/O.
    pub fn advance<V: Aarch64Vmm, C: TransferCustody + ?Sized>(
        &mut self,
        engine: &Aarch64EngineCore<V>,
        custody: &C,
        slots: &MmPortalSlots,
        observed_frame: Option<&mut Option<carrick_guest_mem::UserWordFrame>>,
    ) -> Result<TransferProgress, TrapError> {
        let error = |message: &str| TrapError::Hypervisor(format!("UserTransfer: {message}"));
        if self.offset == self.bytes.len() {
            return Ok(TransferProgress::Complete);
        }
        let va = self.address + self.offset as u64;
        let len = (self.bytes.len() - self.offset)
            .min(carrick_el1_abi::MM_PORTAL_MAX_BYTES as usize - (va as usize & 4095));
        let page = match staging::stage_page(
            engine,
            custody,
            slots,
            self.target,
            va,
            len,
            0,
            self.offset,
            self.intent,
            self.fork_sequence,
        )? {
            Ok(page) => page,
            Err(carrick_guest_mem::MemoryPrepareError::OwnerWait(wait)) => {
                return Ok(TransferProgress::OwnerWait(wait));
            }
            Err(carrick_guest_mem::MemoryPrepareError::Supply(supply)) => {
                return Ok(TransferProgress::Supply(supply));
            }
            Err(carrick_guest_mem::MemoryPrepareError::Physical(wait)) => {
                return Ok(TransferProgress::Physical(wait));
            }
            Err(carrick_guest_mem::MemoryPrepareError::Limit(limit)) => {
                return Err(TrapError::Hypervisor(format!(
                    "transfer exceeds prepared stream bound: {limit:?}"
                )));
            }
            Err(carrick_guest_mem::MemoryPrepareError::Fault(
                carrick_guest_mem::MemoryError::OwnerRetired(handle),
            )) => {
                return Ok(TransferProgress::Retired(handle));
            }
            Err(carrick_guest_mem::MemoryPrepareError::Fault(
                carrick_guest_mem::MemoryError::OutOfBounds { .. },
            )) => {
                return Ok(TransferProgress::Refused(carrick_abi::LinuxErrno::new(14)));
            }
            Err(carrick_guest_mem::MemoryPrepareError::Fault(error)) => {
                return Err(TrapError::Hypervisor(error.to_string()));
            }
        };
        let mut pin = page.pin;
        let request = page.request;
        let operation = request.operation;
        let mut service = engine.transfer_service_loan()?;
        let slot = slots
            .slot(service.slot()?)
            .ok_or_else(|| error("invalid caller slot"))?;
        let _notify_transfer = NotifyTransferOnDrop::for_slots(slots);
        let Some(mut ticket) = slot.submit(request) else {
            return Ok(TransferProgress::Suspended);
        };
        let frame = TrapFrame {
            esr: carrick_el1_abi::MM_PORTAL_SERVICE_ESR,
            ..TrapFrame::default()
        };
        if let Err(failure) = run_selected_service(
            &mut service,
            frame,
            self.target,
            self.fork_sequence,
            &mut || {
                let handled = ticket.copy_requested(|exact| {
                    pin.copy(exact, &mut self.bytes[self.offset..self.offset + len])
                });
                if !handled && slot.copy_pending() {
                    carrick_fatal::carrick_fatal!(
                        "aarch64::user_transfer",
                        "copy effect identity mismatch; cannot abandon editor"
                    );
                }
                handled
            },
        ) {
            if !ticket.cancel_unclaimed() && ticket.take_completion().is_none() {
                carrick_fatal::carrick_fatal!(
                    "aarch64::user_transfer",
                    "unsettled service retains physical custody: {failure}"
                );
            }
            return Err(failure);
        }
        if let Some(suspension) = ticket.take_prepare_suspension() {
            return Ok(match suspension {
                carrick_el1_abi::PortalPrepareSuspension::Owner(wait) => {
                    TransferProgress::OwnerWait(wait)
                }
                carrick_el1_abi::PortalPrepareSuspension::SelectionChanged
                | carrick_el1_abi::PortalPrepareSuspension::ReservationMetadata => {
                    TransferProgress::Suspended
                }
            });
        }
        let completion = ticket.take_completion().unwrap_or_else(|| {
            carrick_fatal::carrick_fatal!(
                "aarch64::user_transfer",
                "service returned without exact completion; cannot release physical custody"
            )
        });
        if completion.operation != operation || completion.retained != pin.identity() {
            return Err(error("completion identity mismatch"));
        }
        if completion.errno == 0
            && completion.completed as usize == self.bytes.len()
            && self.offset == 0
            && let Some(frame) = observed_frame
        {
            *frame = completion.retained.owner.map(|(id, generation)| {
                carrick_guest_mem::UserWordFrame {
                    id,
                    generation,
                    source: carrick_guest_mem::UserWordFrameSource::RetainedCopy,
                }
            });
        }
        self.offset += completion.completed as usize;
        match completion.errno {
            0 => Ok(if self.offset == self.bytes.len() {
                TransferProgress::Complete
            } else {
                TransferProgress::Advanced
            }),
            3 => Ok(TransferProgress::Retired(self.target.handle)),
            11 => Ok(TransferProgress::Suspended),
            errno if (1..=4095).contains(&errno) => Ok(TransferProgress::Refused(
                carrick_abi::LinuxErrno::new(errno as i32),
            )),
            _ => Err(error("invalid completion errno")),
        }
    }
}

fn run_selected_service<V: Aarch64Vmm>(
    service: &mut crate::engine::TransferServiceLoan<'_, V>,
    frame: TrapFrame,
    target: TransferTarget,
    fork_sequence: Option<NonZeroU64>,
    effect: &mut dyn FnMut() -> bool,
) -> Result<TrapFrame, TrapError> {
    if let Some(sequence) = fork_sequence {
        service.run_parent(frame, target, sequence, effect)
    } else {
        service.run_user(frame, effect)
    }
}

/// Retain the exact retirement cursor across physical supply. No root/editor
/// or driving-vCPU loan survives the host allocation. Each page either completes
/// immediately or consumes one newly supplied grant; this is not wait polling.
pub fn scrub_pending_backing<V: Aarch64Vmm>(
    engine: &Aarch64EngineCore<V>,
    handle: carrick_el1_abi::El1MmHandle,
    pending: carrick_el1_abi::ReservationRequest,
) -> Result<(), TrapError> {
    let failure = || TrapError::Hypervisor("owner backing maintenance refused".into());
    let custody = engine
        .backend()
        .owner_transfer_custody()
        .ok_or_else(failure)?;
    let ttbr0 = engine.transfer_service_loan()?.target_ttbr0()?;
    let target = TransferTarget::from_handle(handle, ttbr0);
    let mut page = pending.range.start();
    while page < pending.range.end() {
        let request = carrick_el1_abi::PortalBackingMaintenance::new(handle, pending, page)
            .ok_or_else(failure)?;
        let serve = || {
            let mut frame = TrapFrame {
                esr: carrick_el1_abi::MM_PORTAL_MAINTENANCE_ESR,
                ..TrapFrame::default()
            };
            frame.x[1..9].copy_from_slice(&request.words());
            engine
                .transfer_service_loan()?
                .run_user(frame, &mut || false)
        };
        let mut reply = serve()?;
        if reply.x[0] == 11 {
            if !custody.refill_maintenance(target, request)? {
                return Err(failure());
            }
            reply = serve()?;
        }
        if reply.x[0] != 0 {
            return Err(TrapError::Hypervisor(format!(
                "owner backing maintenance errno={} page=0x{page:x}",
                reply.x[0]
            )));
        }
        custody.finish_maintenance(target, request)?;
        let next = reply.x[9];
        if next <= page || next > pending.range.end() || !next.is_multiple_of(4096) {
            return Err(failure());
        }
        page = next;
    }
    Ok(())
}

/// Erase only the retained physical pin type for a backend-owned byte venue.
pub struct ErasedTransferCustody<C>(pub C);
impl<C: TransferCustody> TransferCustody for ErasedTransferCustody<C>
where
    C::Pin: 'static,
{
    type Pin = Box<dyn TransferPin>;
    fn carrier(&self) -> NonZeroU64 {
        self.0.carrier()
    }
    fn prepare(
        &self,
        target: TransferTarget,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<TransferPreparation, TrapError> {
        self.0.prepare(target, window)
    }
    fn publish_executable(
        &self,
        target: TransferTarget,
        request: carrick_core_abi::PortalExecutablePublication,
    ) -> bool {
        self.0.publish_executable(target, request)
    }
    fn refill_cow(
        &self,
        target: TransferTarget,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<bool, TrapError> {
        self.0.refill_cow(target, window)
    }
    fn finish_maintenance(
        &self,
        target: TransferTarget,
        request: carrick_el1_abi::PortalBackingMaintenance,
    ) -> Result<(), TrapError> {
        self.0.finish_maintenance(target, request)
    }
    fn refill_maintenance(
        &self,
        target: TransferTarget,
        request: carrick_el1_abi::PortalBackingMaintenance,
    ) -> Result<bool, TrapError> {
        self.0.refill_maintenance(target, request)
    }
    fn retain(
        &self,
        selected: PortalSelectedData,
        len: usize,
        intent: PortalTransferIntent,
    ) -> Result<Option<Self::Pin>, TrapError> {
        self.0
            .retain(selected, len, intent)
            .map(|pin| pin.map(|pin| Box::new(pin) as Box<dyn TransferPin>))
    }
}

#[cfg(test)]
mod fork_parent_tests {
    use super::*;
    #[test]
    fn fresh_parent_copyout_after_finish_has_no_stale_fork_scope() {
        let carrier = NonZeroU64::new(1).unwrap();
        let mm = ReservationMm::new(2).unwrap();
        let incarnation = NonZeroU64::new(3).unwrap();
        // SAFETY: isolated capability fixture, never submitted to production.
        let handle =
            unsafe { carrick_el1_abi::El1MmHandle::from_admitted_owner(carrier, mm, incarnation) };
        let target = TransferTarget::from_handle(handle, 0x4000);
        let output = || UserTransfer::CopyOut {
            address: 0x7000,
            bytes: vec![1],
        };
        let operation = PortalOperation {
            carrier,
            mm,
            incarnation,
            sequence: NonZeroU64::new(4).unwrap(),
        };
        let mut pending = OwnedUserTransfer::new(target, output()).unwrap();
        assert!(pending.authorize_fork_parent_write(operation));
        assert_eq!(pending.fork_sequence, Some(operation.sequence));
        drop(pending);
        let rollback = OwnedUserTransfer::new(target, output()).unwrap();
        assert_eq!(rollback.fork_sequence, None);
        let input = || UserTransfer::CopyIn {
            address: 0x7000,
            len: 4,
            intent: PortalTransferIntent::UserRead,
        };
        let preflight = OwnedUserTransfer::new(target, input()).unwrap();
        assert_eq!(preflight.fork_sequence, None);
        let mut pending_input = OwnedUserTransfer::new(target, input()).unwrap();
        assert!(pending_input.authorize_fork_parent_write(operation));
        assert_eq!(pending_input.fork_sequence, Some(operation.sequence));
    }
}

#[cfg(test)]
mod grant_wait_tests {
    use super::*;
    use carrick_el1_abi::{PortalGrantSlot, PortalGrantWindow, PortalWaitCause};
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOp, DescriptorReceipt, DescriptorTxn, DescriptorTxnId, PageSpan, TableGrants,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct PhysicalGrant {
        txn: DescriptorTxn,
        retained: Arc<AtomicBool>,
    }
    impl Drop for PhysicalGrant {
        fn drop(&mut self) {
            self.retained.store(false, Ordering::Release);
        }
    }
    impl TransferGrant for PhysicalGrant {
        fn transaction(&self) -> &DescriptorTxn {
            &self.txn
        }
        fn settle(
            &mut self,
            _: &DescriptorReceipt,
            _: Option<carrick_mmu_core::live_descriptor_words::GrantRefusalTrace>,
        ) -> Result<bool, TrapError> {
            panic!("an admission wait must not invent a descriptor receipt");
        }
    }

    #[test]
    fn authenticated_owner_wait_requires_exact_service_tags() {
        let nz = |n| NonZeroU64::new(n).unwrap();
        let handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                nz(1),
                ReservationMm::new(2).unwrap(),
                nz(3),
            )
        };
        let target = TransferTarget::from_handle(handle, 0x4000);
        let mut frame = TrapFrame::default();
        frame.x[16] = PortalWaitCause::Editor.encode();
        frame.x[17] = 19;
        assert_eq!(authenticated_owner_wait(target, &frame).unwrap(), None);
        frame.x[0] = 11;
        assert_eq!(authenticated_owner_wait(target, &frame).unwrap(), None);
        frame.x[14] = 3;
        let wait = authenticated_owner_wait(target, &frame)
            .unwrap()
            .expect("exact wait tags authenticate the receipt");
        assert_eq!(wait.handle(), handle);
        assert_eq!(wait.cause(), PortalWaitCause::Editor);
        assert_eq!(wait.revision(), 19);
        frame.x[16] = u64::MAX;
        assert!(authenticated_owner_wait(target, &frame).is_err());
    }

    #[test]
    fn unclaimed_owner_wait_releases_physical_custody_before_parking() {
        let nz = |n| NonZeroU64::new(n).unwrap();
        let operation = PortalOperation {
            carrier: nz(1),
            mm: ReservationMm::new(2).unwrap(),
            incarnation: nz(3),
            sequence: nz(4),
        };
        // SAFETY: isolated test authority, never handed to a running carrier.
        let handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                operation.carrier,
                operation.mm,
                operation.incarnation,
            )
        };
        let window = PortalGrantWindow {
            operation,
            mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(5).unwrap(),
            range: carrick_el1_abi::ReservationRange::new(0x6000, 0x7000).unwrap(),
            protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
            fault_page: 0x6000,
            host_backing: None,
            fork_sequence: None,
        };
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(2),
                generation: nz(1),
            },
            root: carrick_mmu_core::aarch64::SubstrateGpa(0x4000),
            op: DescriptorOp::Retire(PageSpan::new(0x6000, 4096)),
            tables: TableGrants::NONE,
        };
        let slot = PortalGrantSlot::new();
        for cause in [PortalWaitCause::Gate, PortalWaitCause::Editor] {
            assert!(slot.submit(window, &txn));
            let retained = Arc::new(AtomicBool::new(true));
            let grant = Box::new(PhysicalGrant {
                txn,
                retained: retained.clone(),
            });
            let mut frame = TrapFrame::default();
            frame.x[0] = 11;
            frame.x[14] = 3;
            frame.x[16] = cause.encode();
            frame.x[17] = 19;
            let result = finish_supply(
                grant,
                &slot,
                window,
                TransferTarget::from_handle(handle, 0x4000),
                Ok(frame),
            )
            .unwrap();
            let SupplyProgress::OwnerWait(wait) = result else {
                panic!("lost typed wait");
            };
            assert_eq!(wait.handle(), handle);
            assert_eq!(wait.cause(), cause);
            assert_eq!(wait.revision(), 19);
            assert!(
                !retained.load(Ordering::Acquire),
                "no speculative physical custody may cross park"
            );
            assert!(!slot.has_outstanding_for(operation.mm.raw()));
            assert!(!slot.withdraw(window, &txn), "withdrawal is one-shot");
        }
    }
}
