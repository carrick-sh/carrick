#![cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

//! THREAD concern of the vCPU run loop.
//!
//! Split out of `vcpu_loop/mod.rs` (Task A2). Pure relocation — no logic
//! changes; only `mod`/`use`/visibility wiring differs.

use super::*;

pub(crate) struct PendingChildTidClear {
    clear: carrick_thread::thread::ChildTidClear,
    context: carrick_kernel::kernel::KernelContext,
    mm: carrick_kernel::kernel::MmId,
}

impl PendingChildTidClear {
    fn new(
        clear: carrick_thread::thread::ChildTidClear,
        context: &carrick_kernel::kernel::KernelContext,
    ) -> Result<Self, RuntimeError> {
        // Exec may promote a nonleader to the Linux leader TID while its
        // runtime registry identity survives. The Kernel owns this mapping.
        if clear.tid() != context.thread().registry_id() {
            return Err(RuntimeError::Configuration(
                "clear-child-tid claim differs from its captured thread".to_owned(),
            ));
        }
        Ok(Self {
            clear,
            context: context.retain_exact(),
            mm: context.shared().mm().id(),
        })
    }

    /// Retire the thread through the host lane, clearing and waking its
    /// `clear_child_tid` word unless an in-zone exit already did (#685): EL1
    /// marks the control slot when a host claim requeues its exit after the
    /// wake, and the exit then re-runs here. A second clear could land on a
    /// stack the woken joiner already released, and a second wake would wake
    /// a second joiner.
    fn retire_and_wake<M, R, D>(
        &self,
        memory: &mut M,
        retire: impl FnOnce() -> Result<R, D>,
        wake: impl FnOnce(),
    ) -> Result<Result<R, D>, carrick_guest_mem::MemoryPrepareError>
    where
        M: carrick_guest_mem::CurrentMmMemory,
    {
        if self
            .context
            .thread()
            .control_slot()
            .child_tid_cleared_in_zone_at(self.clear.address().raw())
        {
            return Ok(retire());
        }
        retire_with_child_tid_clear(memory, &self.clear, retire, wake)
    }

    fn validate(
        &self,
        current: &carrick_kernel::kernel::KernelContext,
    ) -> Result<(), RuntimeError> {
        if self.context.task().key() != current.task().key()
            || self.mm != current.shared().mm().id()
            || !Arc::ptr_eq(self.context.kernel(), current.kernel())
        {
            return Err(RuntimeError::Configuration(
                "clear-child-tid crossed its retained task or MM incarnation".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A clear's physical authority is local to one retirement attempt. Dropping
/// this value on a graph reservation refusal cancels every owner permit.
enum PreparedChildTidClear<'a, M> {
    Owner(Box<dyn carrick_guest_mem::PreparedGuestWrite + 'a>),
    Legacy { memory: &'a mut M, address: u64 },
    Invalid,
}

impl<'a, M: carrick_guest_mem::CurrentMmMemory> PreparedChildTidClear<'a, M> {
    fn prepare(
        memory: &'a mut M,
        address: carrick_guest_mem::GuestVa,
    ) -> Result<Self, carrick_guest_mem::MemoryPrepareError> {
        use carrick_guest_mem::{GuestWriteRange, MemoryPrepareError, UserMemoryVenue};
        if memory.user_memory_venue() == UserMemoryVenue::Legacy {
            return Ok(Self::Legacy {
                memory,
                address: address.raw(),
            });
        }
        let Some(range) = GuestWriteRange::new(address, 4) else {
            return Ok(Self::Invalid);
        };
        match memory.prepare_write(&[range]) {
            Ok(write) => Ok(Self::Owner(write)),
            Err(MemoryPrepareError::Fault(carrick_guest_mem::MemoryError::OutOfBounds {
                ..
            })) => Ok(Self::Invalid),
            Err(error) => Err(error),
        }
    }

    fn commit(self) {
        match self {
            Self::Owner(write) => {
                write.commit(&[&carrick_personality_linux::thread::CHILD_TID_CLEAR])
            }
            Self::Legacy { memory, address } => {
                // Legacy backends have no owner suspension protocol. Preserve
                // their invalid-address exit disposition.
                let _ = memory
                    .write_bytes(address, &carrick_personality_linux::thread::CHILD_TID_CLEAR);
            }
            Self::Invalid => {}
        }
    }
}

/// Prepare while the exact thread is still signal-visible; only a successful
/// graph retirement permits clear and wake. No permit survives a refusal.
pub(super) fn retire_with_child_tid_clear<M, R, D>(
    memory: &mut M,
    clear: &carrick_thread::thread::ChildTidClear,
    retire: impl FnOnce() -> Result<R, D>,
    wake: impl FnOnce(),
) -> Result<Result<R, D>, carrick_guest_mem::MemoryPrepareError>
where
    M: carrick_guest_mem::CurrentMmMemory,
{
    let prepared = PreparedChildTidClear::prepare(memory, clear.address())?;
    match retire() {
        Ok(retired) => {
            prepared.commit();
            wake();
            Ok(Ok(retired))
        }
        Err(deferred) => {
            drop(prepared);
            Ok(Err(deferred))
        }
    }
}

/// The host lane's `CLONE_CHILD_CLEARTID` wake. The joiner parks in the
/// queue of the address space the cleared word lives in, which is the
/// retiring thread's own (`mm`, captured with the clear and validated
/// against the retiring context), resolved from that mm (#685). Never this
/// job's cached zone key: a job that retires a thread before its first poll
/// refresh (a host-born member cancelled at the loop top) has none, and its
/// wake would land in the host table while the joiner parks in the zone.
fn wake_persistent_child_tid(
    kernel: &Kernel,
    futex: &FutexTable,
    address: u64,
    mm: carrick_kernel::kernel::MmId,
) {
    let woken =
        carrick_kernel::el1_zone::FutexQueueAuthority::of_mm(mm).wake_child_tid(futex, address);
    zone::publish_zone_handbacks(kernel, &woken.handed);
}

pub(super) enum CloneThreadSpawn {
    Started {
        internal: carrick_kernel::kernel::LinuxTid,
        visible: i32,
    },
    Errno(crate::linux_abi::LinuxErrno),
}

pub(super) struct CloneTidOutputTransaction {
    parent_address: u64,
    parent_preimage: Option<Vec<u8>>,
    child_address: u64,
    child_preimage: Option<Vec<u8>>,
}

pub(super) trait CloneTidMemory {
    /// Owner venues secure the complete pair before publishing either word.
    /// Legacy test/engine memories keep the transactional direct-write path.
    fn write_prepared_clone_tid_pair(
        &mut self,
        _outputs: &[(u64, &[u8])],
    ) -> Option<Result<(), carrick_guest_mem::MemoryPrepareError>> {
        None
    }

    fn read_clone_tid_bytes(
        &self,
        address: u64,
        len: usize,
    ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError>;
    fn write_clone_tid_bytes(
        &mut self,
        address: u64,
        bytes: &[u8],
    ) -> Result<(), carrick_guest_mem::MemoryError>;
}

impl<E: ThreadedEngine> CloneTidMemory for E {
    fn write_prepared_clone_tid_pair(
        &mut self,
        outputs: &[(u64, &[u8])],
    ) -> Option<Result<(), carrick_guest_mem::MemoryPrepareError>> {
        use carrick_guest_mem::{
            GuestVa, GuestWriteRange, MemoryError, MemoryPrepareError, UserMemoryVenue,
        };
        if self.user_memory_venue() != UserMemoryVenue::Owner {
            return None;
        }
        let ranges = outputs
            .iter()
            .map(|(address, bytes)| {
                GuestWriteRange::new(GuestVa::new(*address), bytes.len()).ok_or(
                    MemoryPrepareError::Fault(MemoryError::OutOfBounds {
                        address: *address,
                        length: bytes.len(),
                    }),
                )
            })
            .collect::<Result<Vec<_>, _>>();
        Some((|| {
            let ranges = ranges?;
            if ranges.is_empty() {
                return Ok(());
            }
            let permit = self.prepare_write(&ranges)?;
            let bytes = outputs.iter().map(|(_, bytes)| *bytes).collect::<Vec<_>>();
            permit.commit(&bytes);
            Ok(())
        })())
    }

    fn read_clone_tid_bytes(
        &self,
        address: u64,
        len: usize,
    ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
        self.read_bytes(address, len)
    }

    fn write_clone_tid_bytes(
        &mut self,
        address: u64,
        bytes: &[u8],
    ) -> Result<(), carrick_guest_mem::MemoryError> {
        self.write_bytes(address, bytes)
    }
}

pub(super) enum CloneTidCaptureError {
    Errno(crate::linux_abi::LinuxErrno),
    Owner(Box<carrick_kernel::dispatch::OwnerMemoryAction>),
}

impl std::fmt::Debug for CloneTidCaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Errno(errno) => f.debug_tuple("Errno").field(errno).finish(),
            Self::Owner(action) => f.debug_tuple("Owner").field(action).finish(),
        }
    }
}

pub(super) enum CloneTidPublishOutcome {
    Published,
    Fault,
    Owner(Box<carrick_kernel::dispatch::OwnerMemoryAction>),
}

impl CloneTidOutputTransaction {
    pub(super) fn capture<E: CloneTidMemory>(
        engine: &E,
        parent_address: u64,
        child_address: u64,
    ) -> Result<Self, CloneTidCaptureError> {
        let read = |address: u64| {
            if address == 0 {
                Ok(None)
            } else {
                engine
                    .read_clone_tid_bytes(address, std::mem::size_of::<i32>())
                    .map(Some)
                    .map_err(|error| {
                        carrick_kernel::dispatch::OwnerMemoryAction::from_memory_error(error)
                            .map_or(
                                CloneTidCaptureError::Errno(crate::linux_abi::LINUX_EFAULT),
                                |action| CloneTidCaptureError::Owner(Box::new(action)),
                            )
                    })
            }
        };
        Ok(Self {
            parent_address,
            parent_preimage: read(parent_address)?,
            child_address,
            child_preimage: read(child_address)?,
        })
    }

    #[cfg(test)]
    pub(super) fn publish<E: CloneTidMemory>(
        &self,
        engine: &mut E,
        visible_tid: i32,
        backend_tid: ThreadId,
    ) -> bool {
        let bytes = visible_tid.to_le_bytes();
        matches!(
            self.publish_one(
                engine,
                backend_tid,
                carrick_observability::probes::HvpatchCloneTidOutput::Parent,
                self.parent_address,
                &bytes,
            ),
            CloneTidPublishOutcome::Published
        ) && matches!(
            self.publish_one(
                engine,
                backend_tid,
                carrick_observability::probes::HvpatchCloneTidOutput::Child,
                self.child_address,
                &bytes,
            ),
            CloneTidPublishOutcome::Published
        )
    }

    #[cfg_attr(
        not(all(target_os = "macos", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub(super) fn publish_outcome<E: CloneTidMemory>(
        &mut self,
        engine: &mut E,
        visible_tid: i32,
        backend_tid: ThreadId,
    ) -> CloneTidPublishOutcome {
        let bytes = visible_tid.to_le_bytes();
        let outputs: Vec<_> = [self.parent_address, self.child_address]
            .into_iter()
            .filter(|address| *address != 0)
            .map(|address| (address, bytes.as_slice()))
            .collect();
        if let Some(result) = engine.write_prepared_clone_tid_pair(&outputs) {
            let outcome = match result {
                Ok(()) => CloneTidPublishOutcome::Published,
                Err(error) => {
                    // A refused preparation wrote neither output. Restoring
                    // either preimage would touch the same closed gate and
                    // turn an owned wait into a fatal rollback error.
                    self.parent_preimage = None;
                    self.child_preimage = None;
                    match carrick_kernel::dispatch::OwnerMemoryAction::from_prepare_error(error) {
                        Some(action) => CloneTidPublishOutcome::Owner(Box::new(action)),
                        None => CloneTidPublishOutcome::Fault,
                    }
                }
            };
            let result_kind = match &outcome {
                CloneTidPublishOutcome::Published => {
                    carrick_observability::probes::HvpatchCloneTidWriteResult::Success
                }
                CloneTidPublishOutcome::Owner(_) => {
                    carrick_observability::probes::HvpatchCloneTidWriteResult::Suspended
                }
                CloneTidPublishOutcome::Fault => {
                    carrick_observability::probes::HvpatchCloneTidWriteResult::OutOfBounds
                }
            };
            for (address, output) in [
                (
                    self.parent_address,
                    carrick_observability::probes::HvpatchCloneTidOutput::Parent,
                ),
                (
                    self.child_address,
                    carrick_observability::probes::HvpatchCloneTidOutput::Child,
                ),
            ] {
                if address != 0 {
                    crate::probes::mn_clone_tid_output(
                        backend_tid.raw(),
                        output,
                        address,
                        result_kind,
                    );
                }
            }
            return outcome;
        }
        match self.publish_one(
            engine,
            backend_tid,
            carrick_observability::probes::HvpatchCloneTidOutput::Parent,
            self.parent_address,
            &bytes,
        ) {
            CloneTidPublishOutcome::Published => {}
            outcome => {
                if matches!(outcome, CloneTidPublishOutcome::Owner(_)) {
                    self.parent_preimage = None;
                    self.child_preimage = None;
                }
                return outcome;
            }
        }
        match self.publish_one(
            engine,
            backend_tid,
            carrick_observability::probes::HvpatchCloneTidOutput::Child,
            self.child_address,
            &bytes,
        ) {
            CloneTidPublishOutcome::Published => CloneTidPublishOutcome::Published,
            outcome => {
                if matches!(outcome, CloneTidPublishOutcome::Owner(_)) {
                    self.child_preimage = None;
                }
                outcome
            }
        }
    }

    fn publish_one<E: CloneTidMemory>(
        &self,
        engine: &mut E,
        backend_tid: ThreadId,
        output: carrick_observability::probes::HvpatchCloneTidOutput,
        address: u64,
        bytes: &[u8],
    ) -> CloneTidPublishOutcome {
        if address == 0 {
            return CloneTidPublishOutcome::Published;
        }
        let result = engine.write_clone_tid_bytes(address, bytes);
        let result_kind = match &result {
            Ok(()) => carrick_observability::probes::HvpatchCloneTidWriteResult::Success,
            Err(carrick_guest_mem::MemoryError::OutOfBounds { .. }) => {
                carrick_observability::probes::HvpatchCloneTidWriteResult::OutOfBounds
            }
            Err(carrick_guest_mem::MemoryError::Unsupported) => {
                carrick_observability::probes::HvpatchCloneTidWriteResult::Unsupported
            }
            Err(carrick_guest_mem::MemoryError::MetadataAllocation) => {
                carrick_observability::probes::HvpatchCloneTidWriteResult::MetadataAllocation
            }
            Err(carrick_guest_mem::MemoryError::HostMap(detail))
                if detail.starts_with("HVPatch sparse mmap backing:") =>
            {
                carrick_observability::probes::HvpatchCloneTidWriteResult::SparseBacking
            }
            Err(carrick_guest_mem::MemoryError::HostMap(detail))
                if detail.starts_with("HVPatch frame COW:") =>
            {
                carrick_observability::probes::HvpatchCloneTidWriteResult::FrameCow
            }
            Err(carrick_guest_mem::MemoryError::HostMap(_)) => {
                carrick_observability::probes::HvpatchCloneTidWriteResult::HostMap
            }
            Err(
                carrick_guest_mem::MemoryError::ReadSuspended(_)
                | carrick_guest_mem::MemoryError::Physical(_)
                | carrick_guest_mem::MemoryError::OwnerWait(_)
                | carrick_guest_mem::MemoryError::Supply(_),
            ) => carrick_observability::probes::HvpatchCloneTidWriteResult::Suspended,
            Err(carrick_guest_mem::MemoryError::OwnerRetired(_)) => {
                carrick_observability::probes::HvpatchCloneTidWriteResult::OwnerRetired
            }
        };
        crate::probes::mn_clone_tid_output(backend_tid.raw(), output, address, result_kind);
        match result {
            Ok(()) => CloneTidPublishOutcome::Published,
            Err(error) => carrick_kernel::dispatch::OwnerMemoryAction::from_memory_error(error)
                .map_or(CloneTidPublishOutcome::Fault, |action| {
                    CloneTidPublishOutcome::Owner(Box::new(action))
                }),
        }
    }

    pub(super) fn rollback<E: CloneTidMemory>(
        &self,
        engine: &mut E,
    ) -> Result<(), carrick_guest_mem::MemoryError> {
        let mut failure = None;
        if let Some(bytes) = self.parent_preimage.as_ref() {
            if let Err(error) = engine.write_clone_tid_bytes(self.parent_address, bytes) {
                failure = Some(error);
            }
        }
        if let Some(bytes) = self.child_preimage.as_ref() {
            if let Err(error) = engine.write_clone_tid_bytes(self.child_address, bytes)
                && failure.is_none()
            {
                failure = Some(error);
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// A guest thread's handle in the process-private thread list. The retired
/// `Job` variant carried a transitional-runner task receipt, which nothing on
/// the persistent path ever produced.
pub(crate) enum VcpuThreadHandle {
    Persistent {
        terminal_settlement: HvpatchExternalTerminalSettlement,
    },
}

impl VcpuThreadHandle {
    pub(crate) fn completion(&self) -> continuation::LogicalJobCompletion {
        match self {
            Self::Persistent {
                terminal_settlement,
            } => terminal_settlement.completion(),
        }
    }

    /// Settle a drained member externally. Returns whether THIS call
    /// published the member's `ThreadDone` (false for the current job and
    /// for a member that already finished its own job).
    pub(crate) fn finish_completed(
        self,
        current: continuation::JobId,
    ) -> Result<bool, RuntimeError> {
        match self {
            Self::Persistent {
                terminal_settlement,
            } if terminal_settlement.completion().id() == current => Ok(false),
            Self::Persistent {
                terminal_settlement,
            } => {
                let published =
                    terminal_settlement.publish_member(Ok(VcpuLoopOutcome::ThreadDone))?;
                if !terminal_settlement.is_published()
                    || !terminal_settlement.completion().is_finished()
                {
                    return Err(RuntimeError::Configuration(
                        "external persistent terminal settlement violated result-before-completion"
                            .to_owned(),
                    ));
                }
                Ok(published)
            }
        }
    }
}

pub(crate) fn enroll_persistent_process_member(
    threads: &VcpuThreadRegistry,
    terminal_settlement: &HvpatchExternalTerminalSettlement,
) {
    if !threads.register(terminal_settlement) {
        carrick_fatal!(
            "vcpu_loop::process_membership",
            "Duplicate terminal settlement registration in persistent process handle list"
        );
    }
}

pub(crate) fn remove_persistent_process_member(
    threads: &VcpuThreadRegistry,
    completion: continuation::JobId,
) {
    let _ = threads.take_by_id(completion);
}

/// Settle every enrolled member externally; returns how many member
/// `ThreadDone` results this drain published (members that never finished
/// their own job).
///
/// The CURRENT job's own handle is put back: it is the survivor of an exec
/// (or the owner of an exit) and must stay a member so the process's NEXT
/// drain waits for it. Draining it too (2026-09-12) left every process that
/// had exec'd once with no leader entry — an exec from a non-leader thread
/// then found an empty drain, proceeded at once, and the still-running
/// leader became the stale `Runnable` kernel thread behind the
/// `execfromthread`/`forkexecstorm`/go-net_http aborts and hangs.
pub(crate) fn finish_persistent_process_handles(
    threads: &VcpuThreadRegistry,
    current: &continuation::LogicalJobCompletion,
) -> Result<(usize, Vec<continuation::LogicalJobCompletion>), RuntimeError> {
    let handles = threads.drain();
    let mut completions = handles
        .iter()
        .map(VcpuThreadHandle::completion)
        .collect::<Vec<_>>();
    if !completions
        .iter()
        .any(|completion| completion.id() == current.id())
    {
        completions.push(current.clone());
    }
    let mut published = 0;
    for handle in handles {
        if handle.completion().id() == current.id() {
            threads.register_handle(handle);
            continue;
        }
        if handle.finish_completed(current.id())? {
            published += 1;
        }
    }
    Ok((published, completions))
}

pub(crate) fn publish_unexpected_executor_failure_retirement(
    kernel: &Kernel,
    threads: &VcpuThreadRegistry,
    current: &continuation::LogicalJobCompletion,
    detail: String,
) -> Result<(), RuntimeError> {
    kernel
        .process_physical_retirement
        .publish_failure_if_absent(|| {
            let (_published, completions) = finish_persistent_process_handles(threads, current)?;
            Ok(completions)
        })?;
    kernel.publish_process_terminal(Err(detail));
    Ok(())
}

pub(crate) struct PersistentProcessMemberPublication {
    threads: VcpuThreadRegistry,
    completion: continuation::JobId,
    armed: bool,
}

impl PersistentProcessMemberPublication {
    pub(crate) fn new(
        threads: VcpuThreadRegistry,
        terminal_settlement: &HvpatchExternalTerminalSettlement,
    ) -> Self {
        enroll_persistent_process_member(&threads, terminal_settlement);
        Self {
            threads,
            completion: terminal_settlement.completion().id(),
            armed: true,
        }
    }

    pub(crate) fn commit(mut self) {
        self.armed = false;
    }
}

impl Drop for PersistentProcessMemberPublication {
    fn drop(&mut self) {
        if self.armed {
            remove_persistent_process_member(&self.threads, self.completion);
        }
    }
}

#[derive(::core::default::Default)]
struct ChildTidDrainCustody {
    pending: Vec<PendingChildTidClear>,
    births: std::collections::BTreeSet<carrick_kernel::kernel::ThreadKey>,
}

/// Encapsulates the collection of active persistent vCPU thread handles for a process.
#[derive(::core::clone::Clone, ::core::default::Default)]
pub(crate) struct VcpuThreadRegistry(
    Arc<parking_lot::Mutex<Vec<VcpuThreadHandle>>>,
    Arc<parking_lot::Mutex<ChildTidDrainCustody>>,
);

impl VcpuThreadRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn retain_clear(&self, clear: PendingChildTidClear) {
        self.1.lock().pending.push(clear);
    }

    pub(super) fn take_drained_clears(&self) -> Vec<PendingChildTidClear> {
        std::mem::take(&mut self.1.lock().pending)
    }

    pub(crate) fn register(&self, terminal_settlement: &HvpatchExternalTerminalSettlement) -> bool {
        self.register_handle(VcpuThreadHandle::Persistent {
            terminal_settlement: terminal_settlement.clone(),
        })
    }

    pub(crate) fn register_handle(&self, handle: VcpuThreadHandle) -> bool {
        let mut handles = self.0.lock();
        if handles
            .iter()
            .any(|h| h.completion().id() == handle.completion().id())
        {
            return false;
        }
        handles.push(handle);
        true
    }

    pub(crate) fn take_by_id(&self, completion: continuation::JobId) -> Option<VcpuThreadHandle> {
        let mut handles = self.0.lock();
        let index = handles
            .iter()
            .position(|handle| handle.completion().id() == completion)?;
        Some(handles.remove(index))
    }

    pub(crate) fn drain(&self) -> Vec<VcpuThreadHandle> {
        let mut handles = self.0.lock();
        std::mem::take(&mut *handles)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.lock().is_empty()
    }

    pub(crate) fn completions(&self) -> Vec<continuation::LogicalJobCompletion> {
        self.0
            .lock()
            .iter()
            .map(VcpuThreadHandle::completion)
            .collect()
    }
}

impl From<Arc<parking_lot::Mutex<Vec<VcpuThreadHandle>>>> for VcpuThreadRegistry {
    fn from(handles: Arc<parking_lot::Mutex<Vec<VcpuThreadHandle>>>) -> Self {
        Self(handles, Arc::default())
    }
}

impl From<VcpuThreadRegistry> for Arc<parking_lot::Mutex<Vec<VcpuThreadHandle>>> {
    fn from(registry: VcpuThreadRegistry) -> Self {
        registry.0
    }
}

#[cfg(test)]
mod clone_tid_output_tests {
    use super::*;

    #[derive(::core::default::Default)]
    struct Memory {
        bytes: std::collections::BTreeMap<u64, Vec<u8>>,
        fail_write: Option<u64>,
        refuse_metadata: bool,
    }

    impl CloneTidMemory for Memory {
        fn read_clone_tid_bytes(
            &self,
            address: u64,
            _len: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            self.bytes
                .get(&address)
                .cloned()
                .ok_or(carrick_guest_mem::MemoryError::OutOfBounds { address, length: 4 })
        }

        fn write_clone_tid_bytes(
            &mut self,
            address: u64,
            bytes: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            if self.fail_write == Some(address) {
                if self.refuse_metadata {
                    return Err(carrick_guest_mem::MemoryError::MetadataAllocation);
                }
                return Err(carrick_guest_mem::MemoryError::HostMap(
                    "injected clone TID copyout failure".to_owned(),
                ));
            }
            self.bytes.insert(address, bytes.to_vec());
            Ok(())
        }
    }

    #[test]
    fn second_tid_copyout_failure_restores_both_exact_preimages() {
        let parent = 0x1000;
        let child = 0x2000;
        let mut memory = Memory::default();
        memory.bytes.insert(parent, 11_i32.to_le_bytes().to_vec());
        memory.bytes.insert(child, 22_i32.to_le_bytes().to_vec());
        let transaction = CloneTidOutputTransaction::capture(&memory, parent, child).unwrap();
        memory.fail_write = Some(child);
        assert!(!transaction.publish(&mut memory, 7, ThreadId::synthetic_for_tests(77),));
        memory.fail_write = None;
        transaction.rollback(&mut memory).unwrap();
        assert_eq!(memory.bytes[&parent], 11_i32.to_le_bytes());
        assert_eq!(memory.bytes[&child], 22_i32.to_le_bytes());
    }

    #[test]
    fn metadata_refusal_during_tid_copyout_retains_rollback_preimages() {
        let parent = 0x1000;
        let child = 0x2000;
        let mut memory = Memory::default();
        memory.bytes.insert(parent, 11_i32.to_le_bytes().to_vec());
        memory.bytes.insert(child, 22_i32.to_le_bytes().to_vec());
        let transaction = CloneTidOutputTransaction::capture(&memory, parent, child).unwrap();
        memory.fail_write = Some(child);
        memory.refuse_metadata = true;
        assert!(!transaction.publish(&mut memory, 7, ThreadId::synthetic_for_tests(77)));
        assert_eq!(memory.bytes[&parent], 7_i32.to_le_bytes());
        assert_eq!(memory.bytes[&child], 22_i32.to_le_bytes());
        memory.fail_write = None;
        transaction.rollback(&mut memory).unwrap();
        assert_eq!(memory.bytes[&parent], 11_i32.to_le_bytes());
        assert_eq!(memory.bytes[&child], 22_i32.to_le_bytes());
    }

    #[test]
    fn rollback_write_failure_is_reported_after_attempting_every_preimage() {
        let parent = 0x3000;
        let child = 0x4000;
        let mut memory = Memory::default();
        memory.bytes.insert(parent, 31_i32.to_le_bytes().to_vec());
        memory.bytes.insert(child, 41_i32.to_le_bytes().to_vec());
        let transaction = CloneTidOutputTransaction::capture(&memory, parent, child).unwrap();
        memory.bytes.insert(parent, 99_i32.to_le_bytes().to_vec());
        memory.bytes.insert(child, 99_i32.to_le_bytes().to_vec());
        memory.fail_write = Some(parent);

        assert!(transaction.rollback(&mut memory).is_err());
        assert_eq!(memory.bytes[&parent], 99_i32.to_le_bytes());
        assert_eq!(memory.bytes[&child], 41_i32.to_le_bytes());
    }

    #[test]
    fn owner_suspension_in_tid_capture_or_publish_preserves_wait_outcome_without_efault() {
        use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
        use carrick_guest_mem::MemoryError;
        use std::num::NonZeroU64;

        struct SuspendingMemory {
            bytes: std::collections::BTreeMap<u64, Vec<u8>>,
            suspend_read: Option<(u64, PortalOwnerWait)>,
            suspend_write: Option<(u64, PortalOwnerWait)>,
            writes: Vec<u64>,
        }

        impl CloneTidMemory for SuspendingMemory {
            fn read_clone_tid_bytes(
                &self,
                address: u64,
                _len: usize,
            ) -> Result<Vec<u8>, MemoryError> {
                if let Some((target, wait)) = self.suspend_read
                    && target == address
                {
                    return Err(MemoryError::OwnerWait(wait));
                }
                self.bytes
                    .get(&address)
                    .cloned()
                    .ok_or(MemoryError::OutOfBounds { address, length: 4 })
            }

            fn write_clone_tid_bytes(
                &mut self,
                address: u64,
                bytes: &[u8],
            ) -> Result<(), MemoryError> {
                if let Some((target, wait)) = self.suspend_write
                    && target == address
                {
                    return Err(MemoryError::OwnerWait(wait));
                }
                self.writes.push(address);
                self.bytes.insert(address, bytes.to_vec());
                Ok(())
            }
        }

        let wait = unsafe {
            PortalOwnerWait::from_owner(
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).unwrap(),
                    ReservationMm::new(7).unwrap(),
                    NonZeroU64::new(3).unwrap(),
                ),
                PortalWaitCause::Reservations,
                19,
            )
        };
        let parent = 0x6000_40b0_00;
        let child = 0x6000_40b0_04;
        let mut memory = SuspendingMemory {
            bytes: std::collections::BTreeMap::from([
                (parent, 11_i32.to_le_bytes().to_vec()),
                (child, 22_i32.to_le_bytes().to_vec()),
            ]),
            suspend_read: Some((parent, wait)),
            suspend_write: None,
            writes: Vec::new(),
        };

        let Err(CloneTidCaptureError::Owner(action)) =
            CloneTidOutputTransaction::capture(&memory, parent, child)
        else {
            panic!("expected owner memory wait from suspended TID capture");
        };
        assert_eq!(
            *action,
            carrick_kernel::dispatch::OwnerMemoryAction::Wait { wait, committed: 0 },
        );

        memory.suspend_read = None;
        let Ok(mut transaction) = CloneTidOutputTransaction::capture(&memory, parent, child) else {
            panic!("uncontended TID capture must succeed");
        };
        memory.suspend_write = Some((child, wait));
        let CloneTidPublishOutcome::Owner(action) =
            transaction.publish_outcome(&mut memory, 9, ThreadId::synthetic_for_tests(99))
        else {
            panic!("expected owner memory wait from suspended TID publish");
        };
        assert_eq!(
            *action,
            carrick_kernel::dispatch::OwnerMemoryAction::Wait { wait, committed: 0 },
        );
        assert_eq!(memory.bytes[&parent], 9_i32.to_le_bytes());
        assert_eq!(memory.bytes[&child], 22_i32.to_le_bytes());

        // Rolling back a child suspension restores the written parent preimage
        // without attempting a write to the suspended child address.
        transaction.rollback(&mut memory).unwrap();
        assert_eq!(memory.bytes[&parent], 11_i32.to_le_bytes());
        assert_eq!(memory.bytes[&child], 22_i32.to_le_bytes());
        assert_eq!(memory.writes, vec![parent, parent]);
    }

    #[test]
    fn clone_tid_publish_prepared_pair_distinguishes_owner_action_from_fault() {
        struct PreparedPairMemory {
            prepared: Option<Result<(), carrick_guest_mem::MemoryPrepareError>>,
        }

        impl CloneTidMemory for PreparedPairMemory {
            fn read_clone_tid_bytes(
                &self,
                _address: u64,
                length: usize,
            ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
                Ok(vec![0; length])
            }

            fn write_clone_tid_bytes(
                &mut self,
                _address: u64,
                _bytes: &[u8],
            ) -> Result<(), carrick_guest_mem::MemoryError> {
                panic!("prepared pair path must not fall back to raw writes")
            }

            fn write_prepared_clone_tid_pair(
                &mut self,
                _outputs: &[(u64, &[u8])],
            ) -> Option<Result<(), carrick_guest_mem::MemoryPrepareError>> {
                self.prepared.take()
            }
        }

        let wait = unsafe {
            carrick_el1_abi::PortalOwnerWait::from_owner(
                carrick_el1_abi::El1MmHandle::from_admitted_owner(
                    std::num::NonZeroU64::new(1).expect("non-zero"),
                    carrick_el1_abi::ReservationMm::new(2).expect("non-zero"),
                    std::num::NonZeroU64::new(3).expect("non-zero"),
                ),
                carrick_el1_abi::PortalWaitCause::Gate,
                17,
            )
        };
        let grant_window = carrick_el1_abi::PortalGrantWindow::decode([
            1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0,
        ])
        .expect("valid grant window");
        let grant = carrick_guest_mem::MemorySupplyRequest::Grant(grant_window);
        let metadata = carrick_guest_mem::MemorySupplyRequest::Metadata {
            operation: grant_window.operation,
            observed: wait,
        };
        #[derive(Debug)]
        struct TestPhysicalWait;
        impl carrick_guest_mem::PhysicalMemoryWait for TestPhysicalWait {
            fn is_ready(&self) -> bool {
                false
            }
            fn enroll(
                &self,
                _wake: std::sync::Arc<dyn Fn() + Send + Sync>,
            ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
                (Box::new(()), false)
            }
        }
        let physical = carrick_guest_mem::OwnedMemoryWait(std::sync::Arc::new(TestPhysicalWait));
        let parent = 0x5000_u64;
        let child = 0x6000_u64;

        for (prepare_err, expected) in [
            (
                carrick_guest_mem::MemoryPrepareError::OwnerWait(wait),
                carrick_kernel::dispatch::OwnerMemoryAction::Wait { wait, committed: 0 },
            ),
            (
                carrick_guest_mem::MemoryPrepareError::Supply(grant),
                carrick_kernel::dispatch::OwnerMemoryAction::Supply {
                    request: grant,
                    committed: 0,
                },
            ),
            (
                carrick_guest_mem::MemoryPrepareError::Supply(metadata),
                carrick_kernel::dispatch::OwnerMemoryAction::Wait { wait, committed: 0 },
            ),
            (
                carrick_guest_mem::MemoryPrepareError::Physical(physical.clone()),
                carrick_kernel::dispatch::OwnerMemoryAction::PhysicalWait {
                    wait: physical,
                    committed: 0,
                },
            ),
        ] {
            let mut memory = PreparedPairMemory {
                prepared: Some(Err(prepare_err)),
            };
            let mut tx = CloneTidOutputTransaction::capture(&memory, parent, child)
                .expect("capture must succeed");
            let CloneTidPublishOutcome::Owner(action) =
                tx.publish_outcome(&mut memory, 41, ThreadId::synthetic_for_tests(101))
            else {
                panic!("retryable prepare refusal must return Owner(OwnerMemoryAction)");
            };
            assert_eq!(*action, expected);
        }

        let mut memory = PreparedPairMemory {
            prepared: Some(Err(carrick_guest_mem::MemoryPrepareError::Fault(
                carrick_guest_mem::MemoryError::OutOfBounds {
                    address: child,
                    length: 4,
                },
            ))),
        };
        let mut tx = CloneTidOutputTransaction::capture(&memory, parent, child)
            .expect("capture must succeed");
        assert!(
            matches!(
                tx.publish_outcome(&mut memory, 41, ThreadId::synthetic_for_tests(102)),
                CloneTidPublishOutcome::Fault
            ),
            "Fault prepare refusal must lower to CloneTidPublishOutcome::Fault"
        );
    }

    /// The exec-from-thread teardown class (execfromthread, forkexecstorm,
    /// Go `os/exec` in net_http; 2026-09-12): the sibling drain drains the
    /// WHOLE member registry, including the surviving job's own handle, and
    /// nothing re-enrolls the survivor. A process that has exec'd once
    /// therefore has no leader entry in its next drain: an exec from a
    /// non-leader thread then finds an empty drain, proceeds at once, and
    /// the still-running leader is the stale `Runnable` kernel thread every
    /// post-mortem showed. The survivor must remain a member.
    #[test]
    fn sibling_drain_keeps_the_surviving_job_enrolled() {
        let registry = VcpuThreadRegistry::new();
        let survivor = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            continuation::LogicalJobCompletion::pending(),
        );
        let sibling = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            continuation::LogicalJobCompletion::pending(),
        );
        assert!(registry.register(&survivor));
        assert!(registry.register(&sibling));

        let (published, completions) =
            finish_persistent_process_handles(&registry, &survivor.completion())
                .expect("drain settles the sibling");
        assert_eq!(published, 1, "the sibling is settled externally");
        assert_eq!(completions.len(), 2);
        assert!(sibling.is_published());
        assert!(
            !survivor.is_published(),
            "the survivor keeps its own settlement"
        );

        let remaining: Vec<_> = registry
            .completions()
            .into_iter()
            .map(|completion| completion.id())
            .collect();
        assert_eq!(
            remaining,
            vec![survivor.completion().id()],
            "the surviving job must stay enrolled so the NEXT exec/exit drain waits for it"
        );
    }

    #[test]
    fn vcpu_thread_registry_encapsulates_lifecycle_operations() {
        let registry = VcpuThreadRegistry::new();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);

        let settlement1 = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            continuation::LogicalJobCompletion::pending(),
        );
        let id1 = settlement1.completion().id();

        let settlement2 = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            continuation::LogicalJobCompletion::pending(),
        );
        let id2 = settlement2.completion().id();

        assert!(registry.register(&settlement1));
        assert_eq!(registry.len(), 1);
        assert!(!registry.is_empty());

        // Duplicate registration must fail.
        assert!(!registry.register(&settlement1));
        assert_eq!(registry.len(), 1);

        assert!(registry.register(&settlement2));
        assert_eq!(registry.len(), 2);

        // Take by id removes the matching handle.
        let taken = registry.take_by_id(id1);
        assert!(taken.is_some());
        assert_eq!(taken.unwrap().completion().id(), id1);
        assert_eq!(registry.len(), 1);
        assert!(registry.take_by_id(id1).is_none());

        // Drain takes remaining handles and leaves registry empty.
        let drained = registry.drain();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].completion().id(), id2);
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
    }
}

impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E>
where
    E::SiblingSpec: 'static,
{
    pub(super) fn persistent_sibling_stop_authority(
        &self,
    ) -> Result<PersistentSiblingStopAuthority, RuntimeError> {
        let context = self.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "persistent sibling stop lost exact Kernel context".to_owned(),
            )
        })?;
        Ok(PersistentSiblingStopAuthority {
            threads: self.threads.clone(),
            registry: Arc::clone(&self.registry),
            keeper: self.this_tid,
            kicker: Arc::clone(&self.kicker),
            futex: Arc::clone(&self.futex),
            platform_futex: Arc::clone(&self.platform_futex),
            context: context.retain_exact(),
        })
    }

    /// Attempt to publish this thread's live vCPU into the kicker: the fresh
    /// kick handle AND the thread's lifetime in-guest flag, in one entry.
    ///
    /// This is the ONLY production caller of
    /// [`carrick_hal::VcpuRegistry::subscribe_register`]. Every rebind path
    /// (blocking-wait reclaim, fork park, post-fork rebuild) funnels through
    /// here, so a re-registration cannot restore one facet and silently drop
    /// the other or publish through a sibling lease freeze.
    pub(super) fn subscribe_register_vcpu(
        &self,
        engine: &E,
        callback: Arc<dyn Fn() + Send + Sync + 'static>,
    ) -> carrick_hal::VcpuRegistrationEnrollment {
        let handle: Box<dyn carrick_hal::VcpuKickDyn> = Box::new(engine.kick_handle());
        let enrollment =
            self.kicker
                .subscribe_register(self.this_tid, handle, &self.in_guest, callback);
        if matches!(
            enrollment,
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ) {
            self.registry
                .record_thread_port(self.this_tid, crate::host_proc::current_thread_port());
        }
        enrollment
    }

    pub(super) fn prepare_persistent_sibling_drain(
        &self,
        kernel: &Kernel,
        current: continuation::JobId,
    ) -> Result<continuation::ProcessDrain, RuntimeError> {
        let directory = kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "HVPatch persistent sibling drain has no shared scheduler".to_owned(),
            )
        })?;
        let context = self.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "HVPatch persistent sibling drain lost exact Kernel context".to_owned(),
            )
        })?;
        let (scheduler, _service) = directory.continuation_services(context.kernel());
        let thread = self.kernel_thread.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "HVPatch persistent sibling drain lost exact Kernel thread".to_owned(),
            )
        })?;
        let completions = self.threads.completions();
        let members = completions.len();
        let drain = continuation::ProcessDrain::for_scheduler(
            thread.key(),
            &scheduler,
            current,
            completions,
        );
        tracing::debug!(
            tid = self.this_tid.raw(),
            members,
            pending = drain.remaining(),
            "HVPatch persistent sibling drain prepared"
        );
        Ok(drain)
    }

    pub(super) fn publish_persistent_sibling_stop(
        &self,
        kernel: &Kernel,
    ) -> Result<(), RuntimeError> {
        self.persistent_sibling_stop_authority()?.publish(kernel)
    }
}

pub(super) struct PersistentSiblingStopAuthority {
    threads: VcpuThreadRegistry,
    registry: Arc<ThreadRegistry>,
    keeper: ThreadId,
    kicker: Arc<dyn VcpuRegistry>,
    futex: Arc<FutexTable>,
    platform_futex: Arc<dyn PlatformFutex>,
    context: carrick_kernel::kernel::KernelContext,
}

impl PersistentSiblingStopAuthority {
    pub(super) fn publish(&self, kernel: &Kernel) -> Result<(), RuntimeError> {
        let Self {
            threads,
            registry,
            keeper,
            kicker,
            futex,
            platform_futex,
            context,
        } = self;
        let keeper = *keeper;
        // Clone/adoption admission is already closed and drained by the caller.
        // Bind before removing numeric membership; retained contexts pin exact
        // thread claims across a concurrent retirement and subsequent TID reuse.
        let witnesses = context.task_binding().capture_threads().map_err(|error| {
            RuntimeError::Configuration(format!("capture sibling clear custody: {error}"))
        })?;
        for witness in witnesses {
            if witness.thread().registry_id() == keeper {
                continue;
            }
            let tid = witness.thread().registry_id();
            if let Some(clear) = registry.claim_clear_child_tid(tid) {
                threads.retain_clear(PendingChildTidClear::new(clear, &witness)?);
            } else if witness.thread().execution_state().generation().is_none()
                && !witness.thread().child_tid_cleared_in_zone()
                && threads.1.lock().births.insert(witness.thread().key())
                && let Some(clear) = registry.claim_detached_child_tid(
                    tid,
                    witness.thread().control_slot().clear_child_tid(),
                )
            {
                threads.retain_clear(PendingChildTidClear::new(clear, &witness)?);
            }
        }
        let removed = registry.remove_all_except(keeper);
        kicker.kick_all_except(keeper);
        futex.notify_signal_pending();
        platform_futex.notify_signal_pending();
        kernel.signal_arrival.wake_all_waiters();
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "persistent sibling stop has no shared scheduler".to_owned(),
                )
            })?
            .continuation_services(context.kernel())
            .0;
        wake_removed_persistent_sibling_threads(context, &scheduler, &removed)
    }
}

impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E>
where
    E::SiblingSpec: 'static,
{
    pub(super) fn begin_persistent_exec_sibling_drain(
        &self,
        kernel: &Kernel,
        current: continuation::JobId,
    ) -> Result<continuation::ProcessDrain, RuntimeError> {
        self.publish_persistent_sibling_stop(kernel)?;
        self.prepare_persistent_sibling_drain(kernel, current)
    }

    pub(super) fn begin_persistent_exit_sibling_drain(
        &self,
        kernel: &Kernel,
        current: continuation::JobId,
    ) -> Result<continuation::ProcessDrain, RuntimeError> {
        kernel.begin_process_exit();
        self.publish_persistent_sibling_stop(kernel)?;
        self.prepare_persistent_sibling_drain(kernel, current)
    }

    pub(super) fn finish_persistent_sibling_drain(
        &self,
        current: &continuation::LogicalJobCompletion,
    ) -> Result<Vec<continuation::LogicalJobCompletion>, RuntimeError> {
        let (published, completions) = finish_persistent_process_handles(&self.threads, current)?;
        if published > 0 {
            self.trace_hvpatch_thread_terminal(
                carrick_observability::probes::HvpatchThreadTerminalReason::MembersDrainedByOwner,
                i32::try_from(published).unwrap_or(i32::MAX),
            );
        }
        Ok(completions)
    }

    /// Withdraw the logical runtime member without borrowing a physical
    /// engine. Kernel execution settlement and vCPU detach remain owned by
    /// the persistent executor, including a refused terminal DirectLoad.
    pub(super) fn withdraw_persistent_terminal_owner_runtime(&mut self, kernel: &Kernel) -> bool {
        let _cleanup_gate = crate::fork_quiesce::begin_exit_cleanup();
        trace_hvpatch_thread_teardown(kernel, self.this_tid, 1);
        // Terminal custody pre-empts any retained synchronous fault. This
        // member cannot re-enter its signal owner after withdrawal, including
        // when loop-top exit_group cancellation bypasses signal delivery.
        if let Some(thread) = self.kernel_thread.as_ref() {
            thread.control_slot().clear_synchronous_fault();
        }
        let last = self.registry.exit(self.this_tid);
        trace_hvpatch_thread_teardown(kernel, self.this_tid, 2);
        carrick_kernel::run_state::clear_guest_tid(self.this_tid.raw());
        self.kicker.unregister(self.this_tid);
        self.kicker.retire_kernel_wake_debt(self.this_tid);
        trace_hvpatch_thread_teardown(kernel, self.this_tid, 3);
        carrick_signal_linux::forget_thread(self.this_tid.raw());
        trace_hvpatch_thread_teardown(kernel, self.this_tid, 4);
        trace_hvpatch_thread_teardown(kernel, self.this_tid, 5);
        last
    }

    pub(super) fn commit_terminal_child_tid<R, D>(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        retire: impl FnOnce() -> Result<R, D>,
    ) -> Result<Result<R, D>, carrick_guest_mem::MemoryPrepareError> {
        let Some(clear) = self.child_tid_clear.as_ref() else {
            return Ok(retire());
        };
        let result = clear.retire_and_wake(engine, retire, || {
            wake_persistent_child_tid(kernel, &self.futex, clear.clear.address().raw(), clear.mm);
        })?;
        if result.is_ok()
            && let Some(clear) = self.child_tid_clear.take()
        {
            clear.clear.settle();
        }
        Ok(result)
    }

    pub(super) fn drain_child_tid_clears(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
    ) -> Result<(), PersistentThreadExitDisposition> {
        let pending = self
            .drained_child_tid_clears
            .get_or_insert_with(|| self.threads.take_drained_clears());
        let context = self.service_kernel_context.as_ref().ok_or_else(|| {
            PersistentThreadExitDisposition::Failed(RuntimeError::Configuration(
                "clear drain lost live owner context".to_owned(),
            ))
        })?;
        let process = kernel.hvpatch_process.as_ref().ok_or_else(|| {
            PersistentThreadExitDisposition::Failed(RuntimeError::Configuration(
                "clear drain lost carrier process".to_owned(),
            ))
        })?;
        while let Some(clear) = pending.pop() {
            // settled() may have folded an EL1 exit since the census. Its
            // exact-incarnation receipt survives ABI EntryRef reuse: never
            // clear a stack the completed in-zone wake already released.
            if clear.context.thread().child_tid_cleared_in_zone() {
                clear.clear.settle();
                continue;
            }
            if let Err(error) = clear.validate(context) {
                pending.push(clear);
                return Err(PersistentThreadExitDisposition::Failed(error));
            }
            let result = clear.retire_and_wake(
                engine,
                || {
                    let retired = process.exit_exact_thread(&clear.context);
                    if clear.context.thread().child_tid_cleared_in_zone() {
                        return Err(retired);
                    }
                    match retired {
                        retired @ Ok(
                            carrick_kernel::kernel::ProcessThreadExit::Retired(_)
                            | carrick_kernel::kernel::ProcessThreadExit::AlreadyRetired,
                        ) => Ok(retired),
                        deferred => Err(deferred),
                    }
                },
                || {
                    wake_persistent_child_tid(
                        kernel,
                        &self.futex,
                        clear.clear.address().raw(),
                        clear.mm,
                    )
                },
            );
            match result {
                Ok(Ok(Ok(retired))) => {
                    clear.clear.settle();
                    if let carrick_kernel::kernel::ProcessThreadExit::Retired(retired) = retired {
                        kernel.dispatcher.close_draining_file_table(
                            process.kernel_graph(),
                            &retired.files(),
                            Some(retired.owner()),
                            None,
                        );
                    }
                }
                Ok(Err(Ok(carrick_kernel::kernel::ProcessThreadExit::LastThread))) => {
                    // Keep the final member signal-visible until the terminal
                    // owner retires the task. Its clear must commit with that
                    // retirement, not a failed nonfinal thread exit. The old
                    // owner's clear (if any) now belongs to an already retired
                    // member and can finish through this same drain.
                    if let Some(owner_clear) = self.child_tid_clear.replace(clear) {
                        pending.push(owner_clear);
                    }
                }
                Ok(Err(Ok(carrick_kernel::kernel::ProcessThreadExit::AlreadyRetired)))
                    if clear.context.thread().child_tid_cleared_in_zone() =>
                {
                    clear.clear.settle();
                }
                result => {
                    pending.push(clear);
                    return Err(match result {
                        Err(error) => PersistentThreadExitDisposition::Memory(error),
                        Ok(Err(Ok(carrick_kernel::kernel::ProcessThreadExit::Busy {
                            observed_epoch,
                        }))) => PersistentThreadExitDisposition::Busy { observed_epoch },
                        other => {
                            PersistentThreadExitDisposition::Failed(RuntimeError::Configuration(
                                format!("clear drain could not retire exact sibling: {other:?}"),
                            ))
                        }
                    });
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish_child_tid_drain(&mut self) {
        self.drained_child_tid_clears = None;
        self.threads.1.lock().births.clear();
    }

    pub(super) fn capture_child_tid_clear(&mut self) -> Result<(), RuntimeError> {
        if self.child_tid_clear.is_none()
            && let Some(clear) = self.registry.claim_clear_child_tid(self.this_tid)
        {
            let context = self.service_kernel_context.as_ref().ok_or_else(|| {
                RuntimeError::Configuration("clear-child-tid lost exact context".to_owned())
            })?;
            self.child_tid_clear = Some(PendingChildTidClear::new(clear, context)?);
        }
        Ok(())
    }

    pub(super) fn handoff_child_tid_clear(&mut self) {
        if let Some(clear) = self.child_tid_clear.take() {
            self.threads.retain_clear(clear);
        }
    }

    pub(super) fn handle_persistent_thread_exit(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        code: i32,
        traps: usize,
    ) -> PersistentThreadExitDisposition {
        // Thread retirement is a terminal vCPU boundary, including when EL1
        // served the thread's preceding write and handed its exit directly to
        // the host.  Consume that slot's completion and owed-work doorbell
        // before graph retirement can withdraw the producer or its shared
        // file-table view.  Ordinary forwarded exits already settled on host
        // syscall entry; taking the boundary again is deliberately idempotent.
        if let Some(slot) = engine.mailbox_slot() {
            let _ =
                carrick_kernel::el1_delegation::settle_el1_boundary_for(slot, &kernel.dispatcher);
        }
        if !self.thread_exit_withdrawn {
            let _ = self.stash_parked_registers(engine);
            if self.publish_crash_registers_if_requested(engine).is_err() {
                self.withdraw_from_crash_capture();
            }
        }
        if let Err(error) = self.capture_child_tid_clear() {
            return PersistentThreadExitDisposition::Failed(error);
        }
        let mut last = false;
        if let Some(process) = kernel.hvpatch_process.as_ref() {
            let Some(context) = self.service_kernel_context.as_ref() else {
                return PersistentThreadExitDisposition::Failed(RuntimeError::Configuration(
                    "thread exit lost its exact Kernel context".to_owned(),
                ));
            };
            let retire = || {
                let context = self
                    .child_tid_clear
                    .as_ref()
                    .map_or(context, |clear| &clear.context);
                match process.exit_exact_thread(context) {
                    retired @ Ok(
                        carrick_kernel::kernel::ProcessThreadExit::Retired(_)
                        | carrick_kernel::kernel::ProcessThreadExit::AlreadyRetired,
                    ) => Ok(retired),
                    deferred => Err(deferred),
                }
            };
            let retirement = if let Some(clear) = self.child_tid_clear.as_ref() {
                if let Err(error) = clear.validate(context) {
                    return PersistentThreadExitDisposition::Failed(error);
                }
                match clear.retire_and_wake(engine, retire, || {
                    wake_persistent_child_tid(
                        kernel,
                        &self.futex,
                        clear.clear.address().raw(),
                        clear.mm,
                    );
                }) {
                    Ok(Ok(retired)) => {
                        if let Some(clear) = self.child_tid_clear.take() {
                            clear.clear.settle();
                        }
                        retired
                    }
                    Ok(Err(deferred)) => deferred,
                    Err(wait) => return PersistentThreadExitDisposition::Memory(wait),
                }
            } else {
                match retire() {
                    Ok(result) | Err(result) => result,
                }
            };
            match retirement {
                Ok(carrick_kernel::kernel::ProcessThreadExit::Retired(retired)) => {
                    // No physical permit or execution loan survives the clear
                    // and wake above into these potentially blocking closes.
                    kernel.dispatcher.close_draining_file_table(
                        process.kernel_graph(),
                        &retired.files(),
                        Some(retired.owner()),
                        None,
                    );
                }
                Ok(carrick_kernel::kernel::ProcessThreadExit::AlreadyRetired) => {}
                Ok(carrick_kernel::kernel::ProcessThreadExit::Busy { observed_epoch }) => {
                    return PersistentThreadExitDisposition::Busy { observed_epoch };
                }
                Ok(carrick_kernel::kernel::ProcessThreadExit::LastThread) => last = true,
                Err(error) => {
                    return PersistentThreadExitDisposition::Failed(RuntimeError::Configuration(
                        format!("retire exact clear-child-tid thread: {error}"),
                    ));
                }
            }
        }
        // Runtime withdrawal (registry exit, kick unregister, host-signal
        // forget) runs EXACTLY ONCE after the thread is retired (or across
        // Busy retries): it is not re-entrant, and the registry census it
        // returns is only meaningful on the first pass.
        if !self.thread_exit_withdrawn {
            self.trace_hvpatch_thread_terminal(
                carrick_observability::probes::HvpatchThreadTerminalReason::GuestThreadExit,
                code,
            );
            let registry_last = self.withdraw_persistent_terminal_owner_runtime(kernel);
            self.thread_exit_withdrawn = true;
            if kernel.hvpatch_process.is_none() {
                last = registry_last;
            }
        }
        PersistentThreadExitDisposition::Done(if last {
            VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
                kernel, code, None, traps, false,
            )))
        } else {
            VcpuLoopOutcome::ThreadDone
        })
    }
}

/// What became of a persistent guest thread's logical exit.
pub(super) enum PersistentThreadExitDisposition {
    /// The exit completed; the job finishes with this outcome.
    Done(VcpuLoopOutcome),
    Memory(carrick_guest_mem::MemoryPrepareError),
    Failed(RuntimeError),
    /// The kernel graph holds a task reservation (a sibling exec/fork/exit
    /// transaction). The job parks as a scheduler-visible retry subscribed
    /// to the reservation-change epoch — blocking the executor here
    /// deadlocks against a holder that needs this executor's
    /// command-service point (the execfromthread ABBA wedge).
    Busy {
        observed_epoch: u64,
    },
}

pub(super) fn wake_removed_persistent_sibling_threads(
    context: &carrick_kernel::kernel::KernelContext,
    scheduler: &Arc<carrick_kernel::kernel::Scheduler>,
    removed: &[ThreadId],
) -> Result<(), RuntimeError> {
    for thread in context.task().threads() {
        if !removed.iter().any(|tid| *tid == thread.registry_id()) {
            continue;
        }
        if let Err(error) = scheduler.wake_control(thread.key())
            && !matches!(error, carrick_kernel::kernel::SchedulerError::UnknownThread)
            && !matches!(
                thread.execution_state(),
                carrick_kernel::kernel::objects::ThreadExecutionState::Exited { .. }
                    | carrick_kernel::kernel::objects::ThreadExecutionState::Failed { .. }
            )
        {
            return Err(RuntimeError::Configuration(format!(
                "wake exact persistent sibling for terminal transition: {error}"
            )));
        }
    }
    Ok(())
}

/// A native exception's saved PC is not a host re-entry instruction. Its
/// service cancellation retains the operation and queues the native terminal
/// checkpoint; a host control quantum would instead try to load that PC.
fn native_exception_owns_terminal_wake(thread: &carrick_kernel::kernel::Thread) -> bool {
    let Some((zone, record)) =
        carrick_kernel::el1_zone::zone().zip(thread.control_slot().zone_record())
    else {
        return false;
    };
    carrick_core::terminal::native_exception_retains_terminal_wake(
        zone,
        record,
        thread.control_slot(),
        carrick_core_abi::EntryTaskKey::from_raw(
            carrick_el1_abi::El1TaskId::from_linux_tid(thread.key().tid.raw()).raw(),
        ),
        carrick_core_abi::EntryThreadGeneration::from_raw(thread.key().serial.raw()),
    )
}

impl KernelState {
    /// Apply the native owner's exact cancellation requests at the first host
    /// boundary of Closing. A control wake reaches both a loaded EL0 spinner
    /// and a parked continuation without inventing a Linux signal.
    pub(super) fn wake_native_terminal_members(
        &self,
        context: &carrick_kernel::kernel::KernelContext,
    ) -> Result<usize, RuntimeError> {
        let directory = self.hvpatch_runtime.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("native terminal wake lost its scheduler".into())
        })?;
        let scheduler = directory.continuation_services(context.kernel()).0;
        wake_native_terminal_members(context, &scheduler)
    }
}

/// Apply the native owner's exact cancellation requests at the first host
/// boundary of Closing (`page.exit_wait().is_some()`). Shared across HVF
/// (`KernelState::wake_native_terminal_members`), Soft A64
/// (`SoftA64ExitService`), and idle-seat exits (`executor::next_runnable`)
/// through one per-task `TaskShared::claim_native_closing_wakes` latch (#4118).
pub(crate) fn wake_native_terminal_members(
    context: &carrick_kernel::kernel::KernelContext,
    scheduler: &carrick_kernel::kernel::Scheduler,
) -> Result<usize, RuntimeError> {
    wake_native_terminal_members_for_task(
        context.kernel(),
        context.task(),
        scheduler,
        Some(context),
    )
}

/// Wake host-blocked members of every live task whose lifecycle page has
/// entered `Closing` (`exit_wait().is_some()`), called after an idle-seat
/// `wait_in_guest` returns across any backend (Soft A64, HVF, x86 CPL0, #4118).
pub(crate) fn wake_closing_tasks_on_idle_exit(
    scheduler: &carrick_kernel::kernel::Scheduler,
) -> Result<usize, RuntimeError> {
    let kernel = scheduler.kernel();
    let mut woken = 0;
    for task in kernel.live_closing_tasks() {
        woken += wake_native_terminal_members_for_task(kernel, &task, scheduler, None)?;
    }
    Ok(woken)
}

fn wake_native_terminal_members_for_task(
    kernel: &std::sync::Arc<carrick_kernel::kernel::Kernel>,
    task: &carrick_kernel::kernel::TaskRef,
    scheduler: &carrick_kernel::kernel::Scheduler,
    #[allow(unused_variables)] closing_context: Option<&carrick_kernel::kernel::KernelContext>,
) -> Result<usize, RuntimeError> {
    let Some(page) = task.shared().claim_native_closing_wakes() else {
        return Ok(0);
    };
    // An EL1 birth already committed before Closing may still owe its
    // host graph publication. Resolve those exact members before waking.
    kernel.settle_thread_ledger();
    #[cfg(any(test, feature = "test-support"))]
    if let Some(context) = closing_context {
        carrick_kernel::el1_zone::first_entry_test_control::closing_entered(
            context,
            super::executor::backend::driven_zone_slot().map(|(slot, _)| slot),
        );
    }
    let mut woken = 0;
    for thread in task.threads() {
        let control = thread.control_slot();
        if !control.terminal_requested(&page) {
            continue;
        }
        if thread.execution_state().generation().is_none() {
            // A ledger-published EL1 birth has no host continuation yet.
            // Preserve its exact record and offer it to the existing
            // first-entry activation route. A vCPU/producer owns any
            // deferred handback; retiring the record would lose that wake.
            let Some(record) = control.zone_record().filter(|record| {
                carrick_kernel::el1_zone::thread_key_of(*record) == Some(thread.key())
            }) else {
                continue;
            };
            let claim =
                carrick_kernel::el1_zone::claim(record, None, carrick_el1_abi::Handback::Control);
            #[cfg(any(test, feature = "test-support"))]
            carrick_kernel::el1_zone::first_entry_test_control::emit(
                carrick_kernel::el1_zone::first_entry_test_control::Event::ClosingClaim(
                    record, claim,
                ),
            );
            match claim {
                carrick_el1_abi::HostClaim::Claimed => {
                    carrick_kernel::el1_zone::hand_back(&[record]);
                }
                carrick_el1_abi::HostClaim::AlreadyHost => {
                    carrick_kernel::el1_zone::hand_back(&[record]);
                }
                carrick_el1_abi::HostClaim::Deferred
                | carrick_el1_abi::HostClaim::El1Held { .. }
                | carrick_el1_abi::HostClaim::Stale => {}
            }
            woken += 1;
            continue;
        }
        if native_exception_owns_terminal_wake(&thread) {
            // begin_closing publishes exit_wait only after cancel_service
            // has queued these exact retained owners. Leave their native
            // checkpoint responsible for both service and member retirement.
            continue;
        }
        if let Err(error) = scheduler.wake_control(thread.key())
            && !matches!(error, carrick_kernel::kernel::SchedulerError::UnknownThread)
            && !matches!(
                thread.execution_state(),
                carrick_kernel::kernel::objects::ThreadExecutionState::Exited { .. }
                    | carrick_kernel::kernel::objects::ThreadExecutionState::Failed { .. }
            )
        {
            return Err(RuntimeError::Configuration(format!(
                "wake native terminal member: {error}"
            )));
        }
        woken += 1;
    }
    #[cfg(any(test, feature = "test-support"))]
    carrick_kernel::el1_zone::first_entry_test_control::emit(
        carrick_kernel::el1_zone::first_entry_test_control::Event::ClosingFinished,
    );
    Ok(woken)
}

/// Publish the host-owned thread retirement receipt on the process's
/// `ThreadLifecyclePage` and wake any in-ring `exit_group` waiting on
/// `page.exit_wait()`. Shared between HVF (`binding.rs`) and Soft A64
/// (`soft_a64.rs`).
pub(crate) fn publish_host_thread_retirement(context: &carrick_kernel::kernel::KernelContext) {
    let Some(receipt) =
        carrick_kernel::kernel::host_birth_identity(context.task().key(), context.thread().key())
    else {
        tracing::error!("retired thread lost exact identity");
        return;
    };
    let page = context.lifecycle_page();
    page.publish_exact_host_retirement(context.thread().control_slot(), receipt.retirement());
    // An Open process can reuse a completed host-birth slot. Closing retains
    // the address until Settled, so a concurrent ring reader never observes
    // freed control storage.
    if let Some((mm, address)) = page.exit_wait()
        && let Some(address) = std::num::NonZeroU64::new(address)
    {
        let _ = carrick_kernel::el1_zone::wake_exit_wait_channel(mm, address);
    }
}

/// Subscribe a Busy thread exit to the kernel reservation-change epoch so the
/// scheduler wakes `context.thread()` when the holding reservation releases.
/// Shared between HVF (`binding.rs:park_thread_exit_retry`) and Soft A64
/// (`soft_a64.rs:settle_thread_exit`).
///
/// A `None` return means the epoch already moved and the callback (wake)
/// already fired — parking is still sound because the pending wake resumes the
/// retry immediately.
pub(crate) fn subscribe_thread_exit_retry(
    context: &carrick_kernel::kernel::KernelContext,
    scheduler: Arc<carrick_kernel::kernel::Scheduler>,
    observed_epoch: u64,
) -> Option<carrick_kernel::kernel::ReservationChangeSubscription> {
    let thread = context.thread().key();
    let callback: Arc<dyn Fn() + Send + Sync + 'static> = Arc::new(move || {
        let woke = scheduler.wake(thread);
        tracing::info!(?thread, ?woke, "thread-exit retry wake");
    });
    context
        .kernel()
        .subscribe_reservation_change(observed_epoch, callback)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod child_tid_owner_tests {
    use super::*;
    use carrick_el1_linux::mm_portal::{
        GuestVa as OwnerVa, MmError, MmPortal, TransferIntent,
        test_support::{IPA, NoPin, ROOT, Region, Tables, VA, admit_notified, nodes, residency},
    };
    use carrick_guest_mem::{GuestMemory, MemoryError, UserMemoryVenue};
    use carrick_mmu_core::aarch64::descriptor_txn::CallerInvalidatesAsid;
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct OwnerClearMemory<'a> {
        portal: &'a MmPortal<'a, NoPin>,
        handle: carrick_el1_abi::El1MmHandle,
        tables: &'a Tables,
        bytes: [u8; 4],
        waits: usize,
    }
    impl GuestMemory for OwnerClearMemory<'_> {
        fn user_memory_venue(&self) -> UserMemoryVenue {
            UserMemoryVenue::Owner
        }
        fn prepare_write(
            &mut self,
            ranges: &[carrick_guest_mem::GuestWriteRange],
        ) -> Result<
            Box<dyn carrick_guest_mem::PreparedGuestWrite + '_>,
            carrick_guest_mem::MemoryPrepareError,
        > {
            assert_eq!(ranges.len(), 1);
            match self.write_bytes_raw(
                ranges[0].address().raw(),
                &carrick_personality_linux::thread::CHILD_TID_CLEAR,
            ) {
                Err(MemoryError::OwnerWait(wait)) => {
                    Err(carrick_guest_mem::MemoryPrepareError::OwnerWait(wait))
                }
                other => panic!("closed real owner gate unexpectedly prepared: {other:?}"),
            }
        }
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            assert_eq!((address, length), (VA, 4));
            Ok(self.bytes.to_vec())
        }
        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            assert_eq!((address, bytes.len()), (VA, 4));
            let transfer = self
                .portal
                .begin(
                    self.handle,
                    OwnerVa::new(address),
                    4,
                    TransferIntent::UserWrite,
                    0,
                )
                .unwrap();
            let result = self.portal.select(
                &transfer,
                &self.tables.live(&CallerInvalidatesAsid),
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut carrick_el1::fault::NoopPreparedResolver,
                    cow: &mut carrick_el1::fault::NoopCowResolver,
                    residency: &residency(),
                    slot: 0,
                },
            );
            match result {
                Err(MmError::Wait(wait)) => {
                    assert_eq!(wait.handle(), self.handle);
                    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Gate);
                    self.waits += 1;
                    Err(MemoryError::OwnerWait(wait))
                }
                other => panic!("closed owner gate must refuse before copying: {other:?}"),
            }
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for OwnerClearMemory<'_> {}

    #[test]
    fn owner_clear_child_tid_wait_must_not_wake_joiner_before_clear() {
        let region = Region::new();
        let zone = region.zone();
        let mm = admit_notified(&region, 77, ROOT, 1, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(
            NonZeroU64::new(1).unwrap(),
            region.table(),
            &zone.spaces,
            &view,
        )
        .with_zone(zone)
        .unwrap();
        let handle = portal.admitted_handle(mm, 0).unwrap();
        let tables = Tables::new(ROOT, IPA, 1);
        let owner = ThreadId::synthetic_for_tests(70_303);
        let registry = ThreadRegistry::new(owner);
        registry.set_clear_child_tid(owner, VA);
        let futex = FutexTable::new();
        let wait = futex.prepare_wait(VA);
        let wakes = Arc::new(AtomicUsize::new(0));
        let observer = Arc::clone(&wakes);
        let enrollment = futex.subscribe_generation(
            wait,
            Arc::new(move |_| {
                observer.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let mut memory = OwnerClearMemory {
            portal: &portal,
            handle,
            tables: &tables,
            bytes: owner.raw().to_le_bytes(),
            waits: 0,
        };
        let access = carrick_el1::substrate::sched::object_wait::space_access(
            zone,
            carrick_sched_core::SlotId::new(1),
        );
        let index = zone.spaces.find(mm.raw()).unwrap();
        access.raise(index);
        let clear = registry.claim_clear_child_tid(owner).unwrap();
        let result = retire_with_child_tid_clear(
            &mut memory,
            &clear,
            || -> Result<(), ()> { panic!("owner wait retired the signal-visible thread") },
            || {
                futex.wake(VA, 1);
            },
        );
        assert!(matches!(
            result,
            Err(carrick_guest_mem::MemoryPrepareError::OwnerWait(_))
        ));
        access.lower(index);
        assert_eq!(memory.waits, 1, "must exercise the production owner's gate");
        assert_eq!(memory.bytes, owner.raw().to_le_bytes());
        assert_eq!(
            wakes.load(Ordering::SeqCst),
            0,
            "owner wait must retain clear_child_tid before waking or retiring the thread"
        );
        drop(enrollment);
    }

    #[derive(::core::fmt::Debug, ::core::default::Default)]
    struct ClearDependency(std::sync::atomic::AtomicBool);
    impl carrick_guest_mem::PhysicalMemoryWait for ClearDependency {
        fn is_ready(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
        fn enroll(
            &self,
            _wake: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), self.is_ready())
        }
    }

    fn clear_state(
        kernel: &Kernel,
        context: &carrick_kernel::kernel::KernelContext,
        registry: Arc<ThreadRegistry>,
        threads: VcpuThreadRegistry,
    ) -> ThreadRuntimeState<super::super::tests::CrashCaptureTestEngine> {
        use super::super::tests::{CrashCaptureTestEngine, NoopPlatformFutex};
        let tid = context.thread().registry_id();
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            registry,
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(context.thread())),
            Some(context.task().key().id.raw()),
            context.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            threads,
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(context.retain_exact());
        state
    }

    fn clear_kernel(pid: i32) -> (Kernel, carrick_kernel::kernel::KernelContext) {
        use super::super::tests::{EndpointTestSignalArrival, EndpointTestSignalPump};
        let (process, root) = crate::hvpatch::process_context_for_tests(pid);
        let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
        dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
        (
            Arc::new(KernelState::new(
                dispatcher,
                Arc::new(EndpointTestSignalPump),
                Arc::new(EndpointTestSignalArrival),
                Some(process),
                None,
            )),
            root,
        )
    }

    fn clear_sibling(
        root: &carrick_kernel::kernel::KernelContext,
    ) -> carrick_kernel::kernel::KernelContext {
        root.kernel()
            .reserve_thread_clone(
                root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(
                root.thread().key().tid.raw() + 1,
            ))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context()
    }

    fn clear_engine(
        context: &carrick_kernel::kernel::KernelContext,
        dependency: &Arc<ClearDependency>,
    ) -> super::super::tests::CrashCaptureTestEngine {
        let mut engine = super::super::tests::CrashCaptureTestEngine {
            prepare_dependency: Some(carrick_guest_mem::OwnedMemoryWait(dependency.clone())),
            prepared_write_context: Some(context.retain_exact()),
            ..Default::default()
        };
        engine
            .guest_memory
            .insert(VA, context.thread().key().tid.raw().to_le_bytes().to_vec());
        engine
    }

    fn clear_wakes(futex: &FutexTable) -> (Arc<AtomicUsize>, impl Sized + use<>) {
        let wakes = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&wakes);
        let subscription = futex.subscribe_generation(
            futex.prepare_wait(VA),
            Arc::new(move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
            }),
        );
        (wakes, subscription)
    }

    /// A nonfinal thread can leave immediately after EL1 publishes its last
    /// pipe byte.  The host-blocked peer is a live process effect: retirement
    /// must settle the exiting vCPU's owed wake before withdrawing the thread.
    #[test]
    fn serial_host_nonfinal_thread_exit_settles_last_el1_pipe_write() {
        const SLOT: usize = 3;

        let region_bytes = carrick_test_support::TestEl1Region::zeroed();
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region_bytes.as_ptr());
        let task = |slot: usize| {
            let at = region_bytes.as_ptr() as usize
                + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                + slot * std::mem::size_of::<carrick_el1_abi::CurrentTask>();
            // SAFETY: `TestEl1Region` owns aligned storage for the complete
            // EL1 ABI region and remains alive for the test.
            unsafe { &*(at as *const carrick_el1_abi::CurrentTask) }
        };

        let (kernel, root) = clear_kernel(72_515);
        let sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM
                        | carrick_abi::LinuxCloneFlags::FILES,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(
                root.thread().key().tid.raw() + 1,
            ))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        assert_eq!(
            root.resources().files().id(),
            sibling.resources().files().id(),
            "the retiring partner and reader must share one Linux fd table"
        );

        let owner = root.kernel().ipc().unwrap();
        let object = owner.create_pipe(65_536).unwrap();
        let queue = owner.test_wait_queue(object);
        let wakes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&wakes);
        let live_at_wake = Arc::new(AtomicBool::new(false));
        let observed_live = Arc::clone(&live_at_wake);
        let sibling_at_wake = sibling.retain_exact();
        let reader = queue.enroll_callback(move |_| {
            observed_live.store(sibling_at_wake.exact_thread_is_live(), Ordering::SeqCst);
            seen.fetch_add(1, Ordering::SeqCst);
        });
        {
            let region = owner.region();
            let mut pipe = region
                .lock(
                    object,
                    &carrick_kernel::kernel::continuation::ipc::HostIpcWait,
                )
                .unwrap();
            assert!(pipe.provide_ring_from_stock().unwrap());
            let written = pipe.pipe().unwrap().try_write(b"x");
            assert_eq!(written.result, Ok(1), "partner must publish its byte");
            assert!(pipe.publish(written.wake).host_owed);
        }
        task(SLOT).linux.mark_pending_host_work();
        task(SLOT).linux.record_completed_with_work();

        let tid = ThreadId::from_kernel_thread_identity(sibling.thread().key().tid.raw());
        let registry = Arc::new(ThreadRegistry::new(tid));
        let mut state = clear_state(&kernel, &sibling, registry, VcpuThreadRegistry::new());
        let dependency = Arc::new(ClearDependency::default());
        dependency.0.store(true, Ordering::Release);
        let mut engine = clear_engine(&sibling, &dependency);
        engine.mailbox_slot = Some(SLOT);

        assert!(matches!(
            state.handle_persistent_thread_exit(&kernel, &mut engine, 0, 0),
            PersistentThreadExitDisposition::Done(VcpuLoopOutcome::ThreadDone)
        ));
        assert!(root.exact_thread_is_live(), "the reader remains live");
        assert!(!sibling.exact_thread_is_live(), "only the partner retires");
        assert_eq!(
            wakes.load(Ordering::SeqCst),
            1,
            "the exiting partner must wake the host-blocked reader"
        );
        assert!(
            live_at_wake.load(Ordering::SeqCst),
            "the pipe effect must publish before graph retirement"
        );
        assert!(!task(SLOT).linux.has_pending_host_work());
        let mut byte = [0_u8; 1];
        let read = owner
            .region()
            .lock(
                object,
                &carrick_kernel::kernel::continuation::ipc::HostIpcWait,
            )
            .unwrap()
            .pipe()
            .unwrap()
            .try_read(&mut byte);
        assert_eq!(read.result, Ok(1));
        assert_eq!(byte, *b"x", "retirement must preserve the published byte");
        drop(reader);
    }

    #[test]
    fn serial_host_child_tid_clear_survives_nonleader_exec_identity_change() {
        let (kernel, root) = clear_kernel(72_520);
        let sibling = clear_sibling(&root);
        let registry_tid = sibling.thread().registry_id();
        let prepared = root.kernel().prepare_exec(&sibling, None).unwrap();
        let committed = root.kernel().commit_exec(prepared, None).unwrap();
        assert_eq!(committed.thread().registry_id(), registry_tid);
        assert_ne!(registry_tid.raw(), committed.thread().key().tid.raw());
        let registry = Arc::new(ThreadRegistry::new(registry_tid));
        // A new image installs its own clear address on the surviving runner.
        registry.set_clear_child_tid(registry_tid, VA);
        let mut state = clear_state(
            &kernel,
            &committed,
            registry.clone(),
            VcpuThreadRegistry::new(),
        );
        state.this_tid = registry_tid;
        state
            .capture_child_tid_clear()
            .expect("the retained registry identity must bind to its promoted Linux thread");
        let pending = state.child_tid_clear.as_ref().unwrap();
        assert_eq!(pending.context.thread().key(), committed.thread().key());
        assert_eq!(pending.mm, committed.shared().mm().id());
        pending.validate(&committed).unwrap();
        assert!(
            pending.validate(&root).is_err(),
            "old MM cannot finish the new image clear"
        );
        let wrong = ThreadRegistry::new(root.thread().registry_id());
        wrong.set_clear_child_tid(root.thread().registry_id(), VA);
        assert!(
            PendingChildTidClear::new(
                wrong
                    .claim_clear_child_tid(root.thread().registry_id())
                    .unwrap(),
                &committed,
            )
            .is_err(),
            "another registry runner cannot claim this exact thread"
        );
        let dependency = Arc::new(ClearDependency::default());
        dependency.0.store(true, Ordering::Release);
        let mut engine = clear_engine(&committed, &dependency);
        let (wakes, _subscription) = clear_wakes(&state.futex);
        let exit = committed
            .kernel()
            .prepare_task_exit_key(
                committed.task().key(),
                carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        let publication = state
            .commit_terminal_child_tid(&kernel, &mut engine, || exit.retire_notifying(|_| {}))
            .unwrap()
            .unwrap();
        assert_eq!(engine.guest_memory[&VA], [0; 4]);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert!(!registry.is_clear_child_tid_addr(VA));
        publication.publish().unwrap();
    }

    #[test]
    fn serial_host_normal_child_tid_exit_completes_under_graph_reservation() {
        let (kernel, root) = clear_kernel(72_510);
        let sibling = clear_sibling(&root);
        let tid = ThreadId::from_kernel_thread_identity(sibling.thread().key().tid.raw());
        let registry = Arc::new(ThreadRegistry::new(tid));
        registry.set_clear_child_tid(tid, VA);
        let mut state = clear_state(
            &kernel,
            &sibling,
            registry.clone(),
            VcpuThreadRegistry::new(),
        );
        let dependency = Arc::new(ClearDependency::default());
        let mut engine = clear_engine(&sibling, &dependency);
        let (wakes, _subscription) = clear_wakes(&state.futex);
        assert!(matches!(
            state.handle_persistent_thread_exit(&kernel, &mut engine, 0, 0),
            PersistentThreadExitDisposition::Memory(
                carrick_guest_mem::MemoryPrepareError::Physical(_)
            )
        ));
        assert!(sibling.exact_thread_is_live());
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        dependency.0.store(true, Ordering::Release);
        let reservation = root
            .kernel()
            .prepare_task_exit_key(
                root.task().key(),
                carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        assert!(matches!(
            state.handle_persistent_thread_exit(&kernel, &mut engine, 0, 0),
            PersistentThreadExitDisposition::Done(VcpuLoopOutcome::ThreadDone)
        ));
        assert_eq!((engine.prepared_cancels, engine.prepared_commits), (0, 1));
        assert!(!sibling.exact_thread_is_live());
        assert_eq!(engine.guest_memory[&VA], [0; 4]);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert!(!registry.is_clear_child_tid_addr(VA));
        reservation
            .commit()
            .expect("thread membership must not invalidate prepared task exit");
    }

    #[test]
    fn serial_host_terminal_owner_child_tid_wait_keeps_graph_live_until_commit() {
        let (kernel, root) = clear_kernel(72_520);
        let tid = ThreadId::from_kernel_thread_identity(root.thread().key().tid.raw());
        let registry = Arc::new(ThreadRegistry::new(tid));
        registry.set_clear_child_tid(tid, VA);
        let mut state = clear_state(&kernel, &root, registry.clone(), VcpuThreadRegistry::new());
        state.capture_child_tid_clear().unwrap();
        let dependency = Arc::new(ClearDependency::default());
        let mut engine = clear_engine(&root, &dependency);
        let (wakes, _subscription) = clear_wakes(&state.futex);
        state.withdraw_persistent_terminal_owner_runtime(&kernel);
        let prepare = || {
            root.kernel()
                .prepare_task_exit_key(
                    root.task().key(),
                    carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
                    None,
                )
                .unwrap()
        };
        let graph_exit = prepare();
        assert!(matches!(
            state.commit_terminal_child_tid(&kernel, &mut engine, || graph_exit
                .retire_notifying(|_| {})),
            Err(carrick_guest_mem::MemoryPrepareError::Physical(_))
        ));
        assert!(root.exact_thread_is_live());
        assert!(root.kernel().task_key_is_live(root.task().key()));
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        assert!(registry.is_clear_child_tid_addr(VA));
        dependency.0.store(true, Ordering::Release);
        let graph_exit = prepare();
        let publication = state
            .commit_terminal_child_tid(&kernel, &mut engine, || graph_exit.retire_notifying(|_| {}))
            .unwrap()
            .unwrap();
        assert_eq!(engine.guest_memory[&VA], [0; 4]);
        assert_eq!(engine.prepared_commits, 1);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert!(!registry.is_clear_child_tid_addr(VA));
        publication.publish().unwrap();
    }

    #[test]
    fn serial_host_last_sibling_clear_drain_leaves_retirement_to_terminal_owner() {
        last_sibling_clear_drain(false);
    }

    #[test]
    fn serial_host_last_sibling_clear_drain_preserves_displaced_owner_clear() {
        last_sibling_clear_drain(true);
    }

    fn last_sibling_clear_drain(owner_has_clear: bool) {
        use carrick_kernel::kernel::{LinuxWaitStatus, TaskExitSubscriber};

        #[derive(Default)]
        struct ExitStatus(parking_lot::Mutex<Vec<LinuxWaitStatus>>);
        impl TaskExitSubscriber for ExitStatus {
            fn publish_exit(&self, status: LinuxWaitStatus) {
                self.0.lock().push(status);
            }
        }

        let (kernel, root) = clear_kernel(72_550);
        let sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM
                        | carrick_abi::LinuxCloneFlags::CHILD_CLEARTID,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(72_551))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        sibling.thread().control_slot().set_clear_child_tid(VA);
        assert!(root.exact_thread_is_live());
        assert!(sibling.exact_thread_is_live());
        let registry = Arc::new(ThreadRegistry::new(root.thread().registry_id()));
        let threads = VcpuThreadRegistry::new();
        let mut owner = clear_state(&kernel, &root, registry.clone(), threads);
        if owner_has_clear {
            registry.set_clear_child_tid(root.thread().registry_id(), VA + 4);
            owner.capture_child_tid_clear().unwrap();
        }
        let status = Arc::new(ExitStatus::default());
        root.kernel()
            .register_task_exit_subscriber(root.task().key().id, &status)
            .unwrap();
        let claim = kernel
            .try_claim_persistent_process_exit(root.thread().registry_id())
            .unwrap();
        assert_eq!(claim.claim, super::terminal::ProcessExitClaim::Owner);
        kernel.begin_process_exit();
        owner.publish_persistent_sibling_stop(&kernel).unwrap();
        // Force the failing interleaving: after the owner's census captures
        // the sibling clear, the owner thread exits first. The retained
        // sibling is now the final graph member, but not the terminal owner.
        root.kernel().exit_thread(&root, None).unwrap();
        assert!(!root.exact_thread_is_live());
        assert!(sibling.exact_thread_is_live());
        let dependency = Arc::new(ClearDependency::default());
        let mut engine = clear_engine(&root, &dependency);
        engine.guest_memory.insert(VA + 4, vec![1; 4]);
        let owner_wakes = Arc::new(AtomicUsize::new(0));
        let observed = owner_wakes.clone();
        let _owner_subscription = owner.futex.subscribe_generation(
            owner.futex.prepare_wait(VA + 4),
            Arc::new(move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let (wakes, _subscription) = clear_wakes(&owner.futex);
        assert!(matches!(
            owner.drain_child_tid_clears(&kernel, &mut engine),
            Err(PersistentThreadExitDisposition::Memory(
                carrick_guest_mem::MemoryPrepareError::Physical(_)
            ))
        ));
        assert!(registry.is_clear_child_tid_addr(VA));
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        dependency.0.store(true, Ordering::Release);
        assert!(owner.drain_child_tid_clears(&kernel, &mut engine).is_ok());
        assert!(owner.drain_child_tid_clears(&kernel, &mut engine).is_ok());
        assert_ne!(engine.guest_memory[&VA], [0; 4]);
        assert_eq!(engine.prepared_commits, usize::from(owner_has_clear));
        assert_eq!(
            owner_wakes.load(Ordering::SeqCst),
            usize::from(owner_has_clear)
        );
        assert_eq!(
            engine.guest_memory[&(VA + 4)],
            if owner_has_clear { [0; 4] } else { [1; 4] }
        );
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        assert!(registry.is_clear_child_tid_addr(VA));
        assert!(sibling.exact_thread_is_live());
        assert!(status.0.lock().is_empty());
        engine.prepared_write_context = Some(sibling.retain_exact());
        let expected = LinuxWaitStatus::from_wait_encoding(7 << 8);
        let exit = root
            .kernel()
            .prepare_task_exit_key(root.task().key(), expected, None)
            .unwrap();
        let publication = owner
            .commit_terminal_child_tid(&kernel, &mut engine, || exit.retire_notifying(|_| {}))
            .unwrap()
            .unwrap();
        publication.publish().unwrap();
        assert!(!root.kernel().task_key_is_live(root.task().key()));
        assert_eq!(engine.guest_memory[&VA], [0; 4]);
        assert!(!registry.is_clear_child_tid_addr(VA));
        assert_eq!(*status.0.lock(), vec![expected]);
        assert_eq!(engine.prepared_commits, 1 + usize::from(owner_has_clear));
        assert_eq!(
            owner_wakes.load(Ordering::SeqCst),
            usize::from(owner_has_clear)
        );
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn serial_host_unadopted_child_tid_is_captured_without_runtime_member() {
        let (kernel, root) = clear_kernel(72_540);
        let sibling = clear_sibling(&root);
        assert!(sibling.thread().execution_state().generation().is_none());
        sibling.thread().control_slot().set_clear_child_tid(VA);
        let root_tid = ThreadId::from_kernel_thread_identity(root.thread().key().tid.raw());
        let registry = Arc::new(ThreadRegistry::new(root_tid));
        let threads = VcpuThreadRegistry::new();
        let mut owner = clear_state(&kernel, &root, registry.clone(), threads.clone());
        let receipt = kernel.try_claim_persistent_process_exit(root_tid).unwrap();
        assert_eq!(receipt.claim, super::terminal::ProcessExitClaim::Owner);
        // No runtime row, scheduler activation or member completion exists for
        // this born thread. The closed-admission graph census is its authority.
        owner.publish_persistent_sibling_stop(&kernel).unwrap();
        owner.publish_persistent_sibling_stop(&kernel).unwrap();
        assert_eq!(threads.1.lock().pending.len(), 1);
        let dependency = Arc::new(ClearDependency::default());
        dependency.0.store(true, Ordering::Release);
        let mut engine = clear_engine(&sibling, &dependency);
        let (wakes, _subscription) = clear_wakes(&owner.futex);
        assert!(owner.drain_child_tid_clears(&kernel, &mut engine).is_ok());
        assert!(!sibling.exact_thread_is_live());
        assert_eq!(engine.guest_memory[&VA], [0; 4]);
        assert_eq!(engine.prepared_commits, 1);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert!(!registry.is_clear_child_tid_addr(VA));
    }

    #[test]
    fn serial_host_retired_loser_child_tid_moves_to_live_drain_before_completion() {
        let (kernel, root) = clear_kernel(72_530);
        let sibling = clear_sibling(&root);
        let root_tid = ThreadId::from_kernel_thread_identity(root.thread().key().tid.raw());
        let tid = ThreadId::from_kernel_thread_identity(sibling.thread().key().tid.raw());
        let registry = Arc::new(ThreadRegistry::new(root_tid));
        registry.register_child_with_tid(tid, VA);
        let threads = VcpuThreadRegistry::new();
        let mut loser = clear_state(&kernel, &sibling, registry.clone(), threads.clone());
        let mut owner = clear_state(&kernel, &root, registry.clone(), threads.clone());
        let dependency = Arc::new(ClearDependency::default());
        let mut engine = clear_engine(&sibling, &dependency);
        let (wakes, _subscription) = clear_wakes(&owner.futex);
        loser.capture_child_tid_clear().unwrap();
        registry.remove_all_except(root_tid);
        root.kernel().exit_thread(&sibling, None).unwrap();
        loser.handoff_child_tid_clear();
        drop(loser);
        assert!(matches!(
            owner.drain_child_tid_clears(&kernel, &mut engine),
            Err(PersistentThreadExitDisposition::Memory(
                carrick_guest_mem::MemoryPrepareError::Physical(_)
            ))
        ));
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        assert!(registry.is_clear_child_tid_addr(VA));
        assert!(
            threads.take_drained_clears().is_empty(),
            "retry must retain its batch, not reclaim the population"
        );
        dependency.0.store(true, Ordering::Release);
        assert!(owner.drain_child_tid_clears(&kernel, &mut engine).is_ok());
        assert!(owner.drain_child_tid_clears(&kernel, &mut engine).is_ok());
        assert_eq!(engine.guest_memory[&VA], [0; 4]);
        assert_eq!(engine.prepared_commits, 1);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert!(!registry.is_clear_child_tid_addr(VA));
    }

    /// #685 fixture: a zeroed zone (the valid empty state the host maps),
    /// leaked for the 'static the carrier's mapping has.
    fn leaked_zone() -> &'static carrick_el1_abi::ZoneTables {
        let layout = std::alloc::Layout::new::<carrick_el1_abi::ZoneTables>();
        // SAFETY: all-zero is the valid empty zone state.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<carrick_el1_abi::ZoneTables>();
            assert!(!ptr.is_null());
            &*ptr
        }
    }

    #[test]
    fn native_terminal_wake_keeps_exception_member_out_of_host_run_queue() {
        use crate::vcpu_loop::tests::{
            EndpointTestSignalArrival, EndpointTestSignalPump, RuntimeTestExecutorKick,
            test_carrier_graph_with_dispatcher,
        };
        use carrick_kernel::dispatch::SyscallDispatcher;
        use carrick_kernel::kernel::objects::{BlockedReason, ThreadExecutionState};
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken, OwnerEntry};

        let (_runtime, scheduler, kernel, root, _process, _) =
            test_carrier_graph_with_dispatcher!(72_450, SyscallDispatcher::new());
        root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
        let sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(72_451))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        assert_eq!(root.task().threads().len(), 2);
        let worker = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let running = scheduler.take(&worker).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();
        let zone = leaked_zone();
        let key = root.thread().key();
        let record = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm: root.shared().mm().id().raw(),
                file_table: root.resources().files().id().raw(),
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let record = zone.record_ref(record);
        let custody =
            carrick_core::lifecycle::MemberControlCustody::retain(root.thread().control_slot())
                .unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        let wait_key = ObjectWaitKey::native_service(record).unwrap();
        zone.bind_object_wait(wait_key, &carrick_sched_core::ShortLockSpin, &|owned| {
            carrick_sched_core::LockWait::complete_object_wake(
                &carrick_kernel::el1_zone::HostLockWait,
                owned.zone(),
                owned,
            )
        })
        .unwrap();
        let queue = zone
            .object_wait(wait_key, &carrick_sched_core::ShortLockSpin, &|owned| {
                carrick_sched_core::LockWait::complete_object_wake(
                    &carrick_kernel::el1_zone::HostLockWait,
                    owned.zone(),
                    owned,
                )
            })
            .unwrap();
        let snapshot = queue.snapshot();
        queue
            .park_owner_until(
                snapshot,
                record.id,
                OperationToken::new(1, 1).unwrap(),
                0,
                OwnerEntry::Exception,
            )
            .unwrap();
        drop(queue);
        root.thread().control_slot().bind_zone_record(record);
        root.thread().control_slot().request_host_exit();
        root.lifecycle_page().publish_exit_wait(
            carrick_core_abi::EntryMmKey::from_raw(root.shared().mm().id().raw()),
            0x1000,
        );
        crate::host_globals_tests::with_test_zone(zone, || {
            // Before a zone continuation is enrolled, real generic/control
            // wakes still must not offer the native exception to host load.
            scheduler.wake(root.thread().key()).unwrap();
            scheduler.wake_control(root.thread().key()).unwrap();
            assert_eq!(kernel.wake_native_terminal_members(&sibling).unwrap(), 0);
        });
        assert!(
            matches!(
                root.thread().execution_state(),
                ThreadExecutionState::Blocked { .. }
            ),
            "native fault cancellation must run its terminal checkpoint, not host load"
        );
        assert_eq!(scheduler.queued_len(), 0);
        assert!(
            scheduler.try_take(&worker).unwrap().is_none(),
            "fault member was offered to load"
        );
        scheduler.unregister_executor(&worker).unwrap();
        scheduler.close();
    }

    #[test]
    fn native_runnable_settlement_publishes_blocked_generation_until_host_handback() {
        use crate::vcpu_loop::tests::{
            EndpointTestSignalArrival, EndpointTestSignalPump, RuntimeTestExecutorKick,
            test_carrier_graph_with_dispatcher,
        };
        use carrick_kernel::dispatch::SyscallDispatcher;
        use carrick_kernel::kernel::objects::{BlockedReason, ThreadExecutionState};
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken, OwnerEntry};

        let (_runtime, scheduler, _kernel, root, _process, _) =
            test_carrier_graph_with_dispatcher!(72_455, SyscallDispatcher::new());
        root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
        let _sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(72_456))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        assert_eq!(root.task().threads().len(), 2);
        let worker = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let running = scheduler.try_take(&worker).unwrap().expect("root row");
        let zone = leaked_zone();
        let key = root.thread().key();
        let record = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm: root.shared().mm().id().raw(),
                file_table: root.resources().files().id().raw(),
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let record = zone.record_ref(record);
        let custody =
            carrick_core::lifecycle::MemberControlCustody::retain(root.thread().control_slot())
                .unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        let wait_key = ObjectWaitKey::native_service(record).unwrap();
        zone.bind_object_wait(wait_key, &carrick_sched_core::ShortLockSpin, &|owned| {
            carrick_sched_core::LockWait::complete_object_wake(
                &carrick_kernel::el1_zone::HostLockWait,
                owned.zone(),
                owned,
            )
        })
        .unwrap();
        let queue = zone
            .object_wait(wait_key, &carrick_sched_core::ShortLockSpin, &|owned| {
                carrick_sched_core::LockWait::complete_object_wake(
                    &carrick_kernel::el1_zone::HostLockWait,
                    owned.zone(),
                    owned,
                )
            })
            .unwrap();
        let snapshot = queue.snapshot();
        queue
            .park_owner_until(
                snapshot,
                record.id,
                OperationToken::new(1, 1).unwrap(),
                0,
                OwnerEntry::Exception,
            )
            .unwrap();
        drop(queue);
        root.thread().control_slot().bind_zone_record(record);
        crate::host_globals_tests::with_test_zone(zone, || {
            scheduler.settle_runnable(running).unwrap();
            scheduler.wake(root.thread().key()).unwrap();
            scheduler.wake_control(root.thread().key()).unwrap();
            assert!(matches!(
                root.thread().execution_state(),
                ThreadExecutionState::Blocked { .. }
            ));
            assert_eq!(scheduler.queued_len(), 0);
            assert_eq!(root.thread().linux_run_state(), Some('S'));
            assert_eq!(
                zone.claim_for_host(
                    record,
                    None,
                    carrick_el1_abi::Handback::Woken,
                    &carrick_kernel::el1_zone::HostLockWait,
                    &|owned| carrick_sched_core::LockWait::complete_object_wake(
                        &carrick_kernel::el1_zone::HostLockWait,
                        owned.zone(),
                        owned
                    ),
                    &carrick_sched_core::OwedPasses::new()
                ),
                carrick_el1_abi::HostClaim::Claimed
            );
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                slot,
                root.shared().mm().id().raw(),
                Some(0),
                0,
                &carrick_sched_core::OwedPasses::new(),
            );
            let space = zone
                .spaces
                .publish_closed(root.shared().mm().id().raw(), 0x1000, 0)
                .unwrap();
            zone.spaces.open(space);
            zone.requeue_on(slot, record.id, &carrick_sched_core::OwedPasses::new())
                .unwrap();
            assert_eq!(root.thread().linux_run_state(), Some('R'));
            assert_eq!(
                zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                    .unwrap(),
                record.id
            );
            assert_eq!(root.thread().linux_run_state(), Some('R'));
            let _ = zone
                .running_record(slot, record.id)
                .is_some_and(|running| running.unswitch(&carrick_sched_core::OwedPasses::new()));
            assert_eq!(
                zone.claim_for_host(
                    record,
                    None,
                    carrick_el1_abi::Handback::Woken,
                    &carrick_kernel::el1_zone::HostLockWait,
                    &|owned| carrick_sched_core::LockWait::complete_object_wake(
                        &carrick_kernel::el1_zone::HostLockWait,
                        owned.zone(),
                        owned
                    ),
                    &carrick_sched_core::OwedPasses::new()
                ),
                carrick_el1_abi::HostClaim::Claimed
            );
            // SAFETY: this fixture now owns the exact Host checkpoint.
            unsafe {
                assert!(zone.record(record.id).take_object_operation().is_some());
                zone.record(record.id).consume_owner_continuation();
            }
            scheduler.publish_zone_handback(record);
            let resumed = scheduler
                .try_take(&worker)
                .unwrap()
                .expect("native handback must pass the real runtime generation auditor");
            assert_eq!(resumed.thread_key(), root.thread().key());
            scheduler
                .settle_blocked(resumed, BlockedReason::HostWait)
                .unwrap();
        });
        scheduler.unregister_executor(&worker).unwrap();
        scheduler.close();
    }

    /// A joiner parked in the zone queue of `mm` on the CLEARTID word, as EL1
    /// parks a shared join wait it serves (or the host's `zone_park`).
    fn park_zone_joiner(
        zone: &carrick_el1_abi::ZoneTables,
        joiner: &carrick_kernel::kernel::KernelContext,
        mm: carrick_kernel::kernel::MmId,
    ) -> carrick_el1_abi::RecordId {
        let key = joiner.thread().key();
        park_zone_waiter(
            zone,
            u64::try_from(key.tid.raw()).unwrap(),
            key.serial.raw(),
            mm,
        )
    }

    fn park_zone_waiter(
        zone: &carrick_el1_abi::ZoneTables,
        tid: u64,
        serial: u64,
        mm: carrick_kernel::kernel::MmId,
    ) -> carrick_el1_abi::RecordId {
        let key = carrick_personality_linux::sched::MmFutexKey::shared_private(
            carrick_guest_arch::UserVa::new(VA),
        )
        .unwrap();
        let guard = zone
            .lock(
                carrick_el1_abi::ZoneTables::bucket_of_with_context(
                    mm.raw(),
                    key.scheduler_address(),
                ),
                &carrick_kernel::el1_zone::HostLockWait,
            )
            .unwrap();
        let record = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid,
                serial,
                mm: mm.raw(),
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let seq = zone.next_seq(record);
        zone.enqueue(
            &guard,
            record,
            seq,
            mm.raw(),
            key.scheduler_address(),
            u32::MAX,
            0,
        )
        .unwrap();
        zone.publish_park(record, seq);
        record
    }

    fn zone_joiner_parked(
        zone: &carrick_el1_abi::ZoneTables,
        record: carrick_el1_abi::RecordId,
    ) -> bool {
        matches!(
            zone.record(record).claim(),
            carrick_el1_abi::Claim::Parked { .. }
        )
    }

    /// #685 production witness: a job with no zone key (`zone_mm: None`, a
    /// host-born member cancelled at the loop top before its first
    /// `refresh_zone_key`) retires a sibling through the real
    /// `handle_persistent_thread_exit`; the joiner parked in the zone queue
    /// of that mm must be woken.
    #[test]
    fn serial_host_zone_joiner_woken_by_unkeyed_thread_exit() {
        let zone = leaked_zone();
        crate::host_globals_tests::with_test_zone(zone, || {
            let (kernel, root) = clear_kernel(72_610);
            let sibling = clear_sibling(&root);
            let tid = ThreadId::from_kernel_thread_identity(sibling.thread().key().tid.raw());
            let registry = Arc::new(ThreadRegistry::new(tid));
            registry.set_clear_child_tid(tid, VA);
            let mut state = clear_state(&kernel, &sibling, registry, VcpuThreadRegistry::new());
            state.zone_mm = None;
            // Two distinct joiners of the mm; the CLEARTID wake count is 1.
            let joiner = park_zone_joiner(zone, &root, sibling.shared().mm().id());
            let second = park_zone_waiter(zone, 9_999, 99_990, sibling.shared().mm().id());
            let dependency = Arc::new(ClearDependency::default());
            dependency.0.store(true, Ordering::Release);
            let mut engine = clear_engine(&sibling, &dependency);
            let (table_wakes, _subscription) = clear_wakes(&state.futex);
            assert!(matches!(
                state.handle_persistent_thread_exit(&kernel, &mut engine, 0, 0),
                PersistentThreadExitDisposition::Done(VcpuLoopOutcome::ThreadDone)
            ));
            assert_eq!(engine.guest_memory[&VA], [0; 4]);
            assert!(
                !zone_joiner_parked(zone, joiner),
                "lost wake: the exit woke a queue other than the mm's zone queue"
            );
            assert!(
                zone_joiner_parked(zone, second),
                "the exit delivered more than its one CLEARTID wake"
            );
            assert_eq!(table_wakes.load(Ordering::SeqCst), 0);
        });
    }

    /// #685 production witness, terminal variant: the last thread's
    /// `commit_terminal_child_tid` from a job with no zone key wakes the
    /// zone joiner of its mm (a CLONE_VM peer sharing it).
    #[test]
    fn serial_host_zone_joiner_woken_by_unkeyed_terminal_commit() {
        let zone = leaked_zone();
        crate::host_globals_tests::with_test_zone(zone, || {
            let (kernel, root) = clear_kernel(72_620);
            let tid = ThreadId::from_kernel_thread_identity(root.thread().key().tid.raw());
            let registry = Arc::new(ThreadRegistry::new(tid));
            registry.set_clear_child_tid(tid, VA);
            let mut state = clear_state(&kernel, &root, registry, VcpuThreadRegistry::new());
            state.zone_mm = None;
            state.capture_child_tid_clear().unwrap();
            let joiner = park_zone_joiner(zone, &root, root.shared().mm().id());
            let dependency = Arc::new(ClearDependency::default());
            dependency.0.store(true, Ordering::Release);
            let mut engine = clear_engine(&root, &dependency);
            let (table_wakes, _subscription) = clear_wakes(&state.futex);
            state.withdraw_persistent_terminal_owner_runtime(&kernel);
            let graph_exit = root
                .kernel()
                .prepare_task_exit_key(
                    root.task().key(),
                    carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
                    None,
                )
                .unwrap();
            let publication = state
                .commit_terminal_child_tid(&kernel, &mut engine, || {
                    graph_exit.retire_notifying(|_| {})
                })
                .unwrap()
                .unwrap();
            // Publish before asserting: an abandoned publication is fatal.
            publication.publish().unwrap();
            assert_eq!(engine.guest_memory[&VA], [0; 4]);
            assert!(
                !zone_joiner_parked(zone, joiner),
                "lost wake: the terminal clear woke a queue other than the mm's zone queue"
            );
            assert_eq!(table_wakes.load(Ordering::SeqCst), 0);
        });
    }

    /// #685 production witness, drain variant: the exit owner's
    /// `drain_child_tid_clears` from a job with no zone key retires an
    /// unadopted sibling and wakes the zone joiner of its mm.
    #[test]
    fn serial_host_zone_joiner_woken_by_unkeyed_clear_drain() {
        let zone = leaked_zone();
        crate::host_globals_tests::with_test_zone(zone, || {
            let (kernel, root) = clear_kernel(72_630);
            let sibling = clear_sibling(&root);
            sibling.thread().control_slot().set_clear_child_tid(VA);
            let root_tid = ThreadId::from_kernel_thread_identity(root.thread().key().tid.raw());
            let registry = Arc::new(ThreadRegistry::new(root_tid));
            let threads = VcpuThreadRegistry::new();
            let mut owner = clear_state(&kernel, &root, registry, threads.clone());
            owner.zone_mm = None;
            let receipt = kernel.try_claim_persistent_process_exit(root_tid).unwrap();
            assert_eq!(receipt.claim, super::terminal::ProcessExitClaim::Owner);
            owner.publish_persistent_sibling_stop(&kernel).unwrap();
            assert_eq!(threads.1.lock().pending.len(), 1);
            let joiner = park_zone_joiner(zone, &root, sibling.shared().mm().id());
            let dependency = Arc::new(ClearDependency::default());
            dependency.0.store(true, Ordering::Release);
            let mut engine = clear_engine(&sibling, &dependency);
            let (table_wakes, _subscription) = clear_wakes(&owner.futex);
            assert!(owner.drain_child_tid_clears(&kernel, &mut engine).is_ok());
            assert!(!sibling.exact_thread_is_live());
            assert_eq!(engine.guest_memory[&VA], [0; 4]);
            assert!(
                !zone_joiner_parked(zone, joiner),
                "lost wake: the drain woke a queue other than the mm's zone queue"
            );
            assert_eq!(table_wakes.load(Ordering::SeqCst), 0);
        });
    }

    /// #685: an in-zone exit that cleared and woke the word, then had its
    /// release requeued by a host claim, marks the control slot. The host
    /// lane that then retires the thread must neither clear the word again
    /// (the joiner may already have released that stack) nor wake again.
    #[test]
    fn serial_host_zone_cleared_child_tid_is_not_cleared_or_woken_again() {
        let zone = leaked_zone();
        crate::host_globals_tests::with_test_zone(zone, || {
            let (kernel, root) = clear_kernel(72_640);
            let sibling = clear_sibling(&root);
            let tid = ThreadId::from_kernel_thread_identity(sibling.thread().key().tid.raw());
            let registry = Arc::new(ThreadRegistry::new(tid));
            registry.set_clear_child_tid(tid, VA);
            let slot = sibling.thread().control_slot();
            slot.set_clear_child_tid(VA);
            slot.mark_child_tid_cleared_in_zone(VA);
            let mut state = clear_state(&kernel, &sibling, registry, VcpuThreadRegistry::new());
            state.zone_mm = None;
            // A second joiner that parked after the in-zone wake.
            let joiner = park_zone_joiner(zone, &root, sibling.shared().mm().id());
            let dependency = Arc::new(ClearDependency::default());
            dependency.0.store(true, Ordering::Release);
            let mut engine = clear_engine(&sibling, &dependency);
            let before = engine.guest_memory[&VA].clone();
            let (table_wakes, _subscription) = clear_wakes(&state.futex);
            assert!(matches!(
                state.handle_persistent_thread_exit(&kernel, &mut engine, 0, 0),
                PersistentThreadExitDisposition::Done(VcpuLoopOutcome::ThreadDone)
            ));
            assert!(!sibling.exact_thread_is_live());
            assert_eq!(engine.guest_memory[&VA], before, "a second clear");
            assert_eq!(engine.prepared_commits, 0);
            assert!(zone_joiner_parked(zone, joiner), "a second wake");
            assert_eq!(table_wakes.load(Ordering::SeqCst), 0);
        });
    }
}
